import datetime as _dt
from contextlib import nullcontext
from email.utils import parsedate_to_datetime
import random
import time
import hashlib
import json
import logging
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Callable, Dict, Any, Mapping, Optional, List
# 設定檔的 yaml 在 core/settings.py 才延遲匯入；這裡仍在匯入時載入它，缺少 yaml 的安裝才會在 main() 的防護內被認出是
# 安裝不完整（exit 5 並說明如何重新安裝），而不是在讀設定檔時才當掉
# yaml is imported lazily in core/settings.py; it is still loaded here at import time so an install without yaml is
# recognised as broken inside main()'s guard (exit 5 with reinstall instructions) instead of crashing while reading the config
import yaml  # noqa: F401

from vibeharness.core.models import AgentCallRecord, CallKind
from vibeharness.core.untrusted_io import MAX_REPORT_BYTES, read_untrusted_bytes
# 模型呼叫走 core/transport.py 的接縫；只有那裡知道 litellm ／ model calls go through the seam in core/transport.py; only it knows litellm
from vibeharness.core.transport import LiteLLMTransport, ModelReply, ModelRequest, ModelTransport, is_model_timeout
# 回答的解析與形狀檢查在 core/model_output.py；REASON_NOT_VALID_JSON 以舊名稱重新匯出
# Parsing and shape checking of answers live in core/model_output.py; REASON_NOT_VALID_JSON is re-exported under its old name
from vibeharness.core.model_output import (  # noqa: F401
    REASON_NOT_VALID_JSON, OutputSchema, check_output, mark_cached, parse_json_object, verifier_response_format,
)
# 設定檔的預設值、載入與政策都在 core/settings.py ／ the config defaults, loading and policy live in core/settings.py
from vibeharness.core.settings import (  # noqa: F401
    ConfigError, DEFAULT_CONFIG_PATH, DEFAULT_MAX_CONCURRENT_CALLS, DEFAULT_MAX_OUTPUT_TOKENS,
    DEFAULT_MAX_RETRIES, DEFAULT_RETRY_INVALID_OUTPUT, DEFAULT_TEMPERATURE, DEFAULT_TIMEOUT_SECONDS,
    GatewaySettings,
    Overrides, RESERVED_EXTRA_PARAMS,
    Settings, UNCONFIGURED_ALIAS,
    is_reserved_extra_param,
    load_settings, sends_temperature,
    prepare_cache_dir,
)
from vibeharness.core.i18n import bi, en_only, zh_only
from vibeharness.core.sanitize import clean_model_text, redact_secrets


logger = logging.getLogger("VibeHarness.LLMGateway")

# 屬於端點身分的模型設定：任一個不同就是不同的服務端點，回應快取不得共用
# Model settings that identify the endpoint: if any differs it is a different service, so the response cache must not be shared
_ENDPOINT_IDENTITY_KEYS = ("api_base", "aws_region_name", "aws_profile_name", "api_key_env")


class ResponseCache:
    """回應快取：可用的模型回答以請求為鍵存在快取目錄，重新執行時直接取用，不呼叫供應商、不扣預算。
    閘道（`LLMGateway.generate`）決定什麼時候讀、什麼時候寫（Execution mode、`--cache-only`、重新詢問）；
    鍵怎麼算、檔案怎麼讀寫，以及重新詢問的回答要存哪幾把鍵，都在這裡。
    The response cache: usable model answers stored in the cache directory keyed by the request, served on a re-run
    without a provider call or budget. The gateway (`LLMGateway.generate`) decides when to read and when to write
    (the Execution mode, `--cache-only`, re-asks); how the key is computed, how files are read and written, and which
    keys a re-asked answer is stored under, live here."""

    def __init__(self, cache_dir: Optional[str] = None):
        self.cache_dir = cache_dir

    @staticmethod
    def key(model_alias: str, model_info: Mapping[str, Any], temperature: float, max_output_tokens: int,
            system_prompt: str, user_prompt: str, json_output: bool = True) -> str:
        """一個請求的快取鍵：把模型別名、模型設定（模型、fallback 模型、額外參數、端點身分）、溫度、閘道決定的
        輸出 token 上限、是否要求 JSON 輸出（#297），以及兩段提示接在一起，整串算一次 sha256。
        The cache key of a request: the sha256 of the model alias, the model settings (model, fallback model, extra
        parameters, endpoint identity), the temperature, the output-token limit the gateway resolves, whether JSON
        output is requested (#297), and both prompts."""
        # 端點身分（api_base、AWS 區域／設定檔、金鑰環境變數）也在鍵內：同一個模型字串
        # 指向另一個端點或帳號時，不得取用前一個端點的回答
        # The endpoint identity (api_base, AWS region / profile, key env var) is part of the key: the same
        # model string pointed at another endpoint or account must not be served the previous endpoint's answer
        endpoint = json.dumps({k: model_info.get(k) for k in _ENDPOINT_IDENTITY_KEYS}, sort_keys=True, default=str)
        # send_temperature: false 的請求不帶 temperature（#429）：鍵裡換成固定的標記，和帶 temperature 的請求分開，
        # 也不隨沒送出的代理 temperature 改變；其他請求的鍵維持原樣，既有快取照樣命中
        # A request with send_temperature: false carries no temperature (#429): the key holds a fixed tag instead,
        # apart from requests with temperature and unchanged by the agent temperature that is never sent; every other
        # request keeps its key, so existing cache entries still hit
        temperature_part = "temperature=not sent" if not sends_temperature(model_info) else repr(float(temperature))
        items = [
            model_alias, str(model_info.get("model")), str(model_info.get("fallback_model")),
            temperature_part, str(max_output_tokens),
            json.dumps(model_info.get("extra_params") or {}, sort_keys=True, default=str), endpoint,
            system_prompt, user_prompt,
        ]
        # 預設 json_output=True 維持既有快取鍵不變；純文字呼叫（json_output=False）另加區隔避免碰撞（#297）
        # Default json_output=True keeps existing cache keys intact; plain-text calls add a tag to avoid collisions (#297)
        if model_info.get("classification_recovery_effort"):
            items.append("singleton-recovery=" + model_info["classification_recovery_effort"])
        if not json_output:
            items.append("json_output=False")
        parts = "\x00".join(items)
        return hashlib.sha256(parts.encode("utf-8")).hexdigest()

    def lookup(self, cache_key: str) -> Optional[Dict[str, Any]]:
        """快取目錄裡這把鍵的項目；沒有快取目錄、鍵格式不合法、沒有檔案、是符號連結／非一般檔案、超過大小上限，
        或檔案毀損／形狀不對（不是物件、`raw_text` 不是字串）時為 None。
        The entry stored under the key in the cache directory; None without a cache directory, for an invalid key,
        without a file, for a symlink / non-regular / oversized file, or for a corrupt or wrongly shaped file."""
        if not self.cache_dir or not isinstance(cache_key, str) or not re.fullmatch(r"[0-9a-f]{64}", cache_key):
            return None
        path = os.path.join(self.cache_dir, f"{cache_key}.json")
        data, reason, _ = read_untrusted_bytes(path, max_bytes=MAX_REPORT_BYTES)
        if data is None or reason is not None:
            return None
        try:
            entry = json.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):
            return None
        return entry if isinstance(entry, dict) and isinstance(entry.get("raw_text"), str) else None

    def store(self, cache_key: str, *, agent_id: str, model: str, raw_text: str,
              finish_reason: Optional[str], prompt_sha256: str, reask_key: Optional[str] = None) -> None:
        """把一個可用的回答寫進快取；沒有快取目錄時什麼都不做，寫不進去時只記警告。重新詢問後拿到的回答
        存在重新詢問那次提示的鍵（`reask_key`）下，也存在原始提示的鍵（`cache_key`）下：否則重新執行
        （尤其是 --cache-only）對第一次嘗試永遠未命中，因為重新詢問的提示取決於第一次那個無法使用的回答。
        Stores one usable answer; does nothing without a cache directory and only warns when it cannot write. An
        answer obtained after a re-ask is stored under the re-ask prompt's key (`reask_key`) and also under the
        original prompt's key (`cache_key`): otherwise a re-run (especially --cache-only) always misses the first
        attempt, because the re-ask prompt depends on the unusable first answer."""
        if not self.cache_dir:
            return
        entry = {
            "agent_id": agent_id, "model": model, "finish_reason": finish_reason, "raw_text": raw_text,
            "prompt_sha256": prompt_sha256, "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
        }
        for k in [cache_key] + ([reask_key] if reask_key else []):
            self._write(k, entry)

    def _write(self, cache_key: str, entry: Dict[str, Any]) -> None:
        assert self.cache_dir is not None
        tmp: Optional[str] = None
        try:
            # 原子性發佈：並行的代理可能寫入相同的鍵，讀取端絕不能看到寫到一半的檔案
            # Atomic publish: concurrent agents may write the same key, readers must never see a torn file
            fd, tmp = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=self.cache_dir)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(entry, f, ensure_ascii=False)
            os.replace(tmp, os.path.join(self.cache_dir, f"{cache_key}.json"))
        except OSError as e:
            if tmp is not None:
                # 刪不掉就留著：下面的警告已經回報這次寫入失敗，`lookup` 也從不讀 `.tmp-*.json`（#145）
                # Left in place when it cannot be removed: the warning below already reports the failed write, and
                # `lookup` never reads `.tmp-*.json` (#145)
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
            logger.warning(bi(f"無法寫入回應快取項目：{e}", f"Could not write the response cache entry: {e}"))


@dataclass(frozen=True)
class ModelAnswer:
    """generate 的回答：模型回答的 JSON 物件（`data`；json_output=False 時是空的，原文在 `text`），以及它的來源：
    `mode` 是 "live"（真實模型或回應快取，`cached` 標明後者）、"simulated"（代理自己的模擬輸出；`reason` 說明為何
    沒有呼叫模型）或 "invalid"（模型有回答但重新詢問後仍無法使用；`data` 是空的，`reason` 說明原因），`model` 是
    模型字串。來源不再混進回答的資料裡。
    generate's answer: the JSON object the model answered (`data`; empty with json_output=False, where the raw reply
    is in `text`), and its provenance: `mode` is "live" (a real model or the response cache, which `cached` marks),
    "simulated" (the agent's own Simulated output; `reason` says why no model was called) or "invalid" (the model
    answered but the answer was still unusable after the re-asks; `data` is empty and `reason` says why), and
    `model` is the model string. The provenance is no longer mixed into the answer's data."""
    mode: str
    model: str
    data: Mapping[str, Any] = field(default_factory=dict)
    text: Optional[str] = None
    reason: Optional[str] = None
    cached: bool = False
    retries_used: int = 0
    truncated: bool = False

    def __post_init__(self) -> None:
        # `data` 是淺層唯讀的：回答在呼叫端之間共用（NO_ANSWER 是單一實例），任何一處都不能改到別處看到的內容
        # `data` is shallowly read-only: answers are shared between callers (NO_ANSWER is a single instance), so no
        # caller can change what another one sees
        object.__setattr__(self, "data", MappingProxyType(dict(self.data)))

    @property
    def simulated(self) -> bool:
        return self.mode == "simulated"

    @property
    def usable(self) -> bool:
        """有可用的回答（真實模型或模擬輸出）時為 True；回答無法使用，或根本沒有回答（NO_ANSWER）時為 False。
        True when there is a usable answer (a real model's or Simulated output); False when the answer could not be
        used or there was no answer at all (NO_ANSWER)."""
        return self.mode in ("live", "simulated")


# 沒有拿到閘道回答的呼叫（例如在閘道之外當掉，由 fan_out 記成無效呼叫）：沒有資料、不是模擬，也不可用
# A call that got no answer from the gateway (e.g. it crashed outside it, booked as an invalid call by fan_out): no
# data, not simulated, and not usable
NO_ANSWER = ModelAnswer(mode="none", model="")



BUDGET_EXHAUSTED_REASON = bi("max_model_calls 預算已用盡", "max_model_calls budget exhausted")
# --cache-only：快取沒有答案時不發出任何網路呼叫；與預算用盡一樣處理（hybrid 改用模擬、live 失敗），並列為證據缺口
# --cache-only: a call the cache cannot answer makes no network call; handled like an exhausted budget
# (simulation in hybrid, failure in live) and reported as an evidence gap
CACHE_MISS_REASON = bi("--cache-only 模式下回應快取未命中", "cache miss in --cache-only mode")
REASON_CALL_CRASHED = bi("代理呼叫在產生輸出前就當掉", "agent call crashed before producing output")
# 閘道已經回答（live 回答或模擬輸出）、代理在 `ask` 裡處理回答（宣告的略過訊息、mapper）時才失敗：那次呼叫已經有一筆
# live 或 simulated 紀錄，這筆 invalid 不能說它沒有輸出（#413）
# The gateway answered (a live answer or Simulated output) and the agent failed while handling it in `ask` (its declared
# skip messages, the mapper): that call already has a live or simulated record, so this invalid one must not say it
# produced no output (#413)
REASON_ANSWER_HANDLING_FAILED = bi("代理處理拿到的回答時失敗", "agent failed while handling the answer it received")
# 附加到重新詢問的使用者提示之後，讓模型知道第一次回答哪裡有問題
# （模型提示：維持英文；雙語原因會先經過 en_only）
# Appended to the user prompt of a re-ask so the model knows what was wrong with its first answer
# (model prompt: stays English; the bilingual reason goes through en_only first)
_RETRY_SUFFIX = (
    "\n\nYour previous answer could not be used ({reason}). Answer again with ONLY the JSON object described "
    "in the instructions: no prose, no code fence, and include every required key."
)


class LLMGatewayError(RuntimeError):
    """在嚴格的 'live' 模式下，當真實模型呼叫不可能或失敗時拋出。
    Raised in strict 'live' mode when a real model invocation is impossible or fails."""




# 呼叫紀錄的分類：閘道的屬性與品質閘門都用這些函式，原因字串只在這裡比對
# Call-log classification: both the gateway's properties and the quality gate use these, so the reason strings are
# matched in one place
def budget_exhausted_calls(call_log: List[AgentCallRecord]) -> List[AgentCallRecord]:
    return [rec for rec in call_log if rec.reason == BUDGET_EXHAUSTED_REASON]


def cache_miss_calls(call_log: List[AgentCallRecord]) -> List[AgentCallRecord]:
    """--cache-only 模式下快取沒有答案的呼叫（證據缺口；hybrid 改用模擬）。
    Calls the cache could not answer in --cache-only mode (an evidence gap; simulated in hybrid)."""
    return [rec for rec in call_log if rec.reason == CACHE_MISS_REASON]


def simulated_calls(call_log: List[AgentCallRecord]) -> List[AgentCallRecord]:
    return [rec for rec in call_log if rec.mode == "simulated"]


def invalid_calls(call_log: List[AgentCallRecord]) -> List[AgentCallRecord]:
    return [rec for rec in call_log if rec.mode == "invalid"]


def _dropped_items(data: Mapping[str, Any], schema: Optional[OutputSchema]) -> int:
    """一個可用的 JSON 回答裡因為不可用而丟掉的清單項目數（`extract_items` 的不是物件的加上不可用的物件，#406）；
    沒有宣告 schema 時是 0。
    How many list items of a usable JSON answer were dropped as unusable (the non-objects plus the unusable objects of
    `extract_items`, #406); 0 without a declared schema."""
    if schema is None:
        return 0
    _, malformed, skipped = schema.extract_items(data)
    return len(malformed) + skipped


_TRANSIENT_HTTP = (429, 502, 503, 504)


def _retry_delay(error: Exception) -> Optional[float]:
    """尊重服務端等待時間，超過三十秒或無法解析時放棄本次重試。
    Honor the server delay. Skip this retry if the wait exceeds thirty seconds or cannot be parsed."""
    headers = getattr(getattr(error, "response", None), "headers", {}) or {}
    value = headers.get("Retry-After", headers.get("retry-after"))
    if value is None:
        return random.uniform(0.5, 1.5)
    try:
        text = str(value).strip()
        if text.isascii() and text.isdigit():
            delay = float(text)
        else:
            when = parsedate_to_datetime(text)
            if when.tzinfo is None:
                return None
            delay = max(0.0, when.timestamp() - time.time())
        return delay if delay <= 30 else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None


@dataclass(frozen=True)
class TransportAttempt:
    """一次可觀測的轉接器請求，不含提示、金鑰或例外文字。
    One observable adapter request without prompts, credentials or exception text."""
    alias: str
    model: str
    kind: Optional[CallKind]
    purpose: str
    fallback: bool
    failed: bool
    prompt_tokens: Optional[int]
    completion_tokens: Optional[int]
    reasoning_tokens: Optional[int]
    cost_usd: Optional[float]


class LLMGateway:
    """
    統一閘道，負責協調對異質 LLM 的呼叫（預設為 Claude、GLM、DeepSeek 與 Gemini）。
    執行模式：
    - live：  只做真實 API 呼叫；任何缺少的金鑰或失敗都會拋出 LLMGatewayError。
    - hybrid：可能時做真實 API 呼叫，否則使用離線模擬引擎（記錄為 simulated）。
    - mock：  只使用模擬引擎。
    每次呼叫都記錄在 `call_log` 中，讓報告能揭露哪些結果是模擬的。
    Unified gateway for orchestrating calls to heterogeneous LLMs (by default Claude, GLM, DeepSeek and Gemini).
    Execution modes:
    - live:   real API calls only; any missing key or failure raises LLMGatewayError.
    - hybrid: real API calls when possible, otherwise the offline simulation engine (recorded as simulated).
    - mock:   simulation engine only.
    Every call is recorded in `call_log` so reports can disclose which results are simulated.
    """

    def __init__(self, config_path: str = DEFAULT_CONFIG_PATH, execution_mode: Optional[str] = None, *,
                 settings: Optional[Settings] = None, transport: Optional[ModelTransport] = None):
        """`settings` 是 load_settings 驗證過的設定；省略時以 `config_path`（視為指定的設定檔）與 `execution_mode` 載入。
        `transport` 是模型呼叫的接縫（core/transport.py）；省略時是 LiteLLMTransport。
        `settings` are the settings load_settings validated; when omitted they are loaded from `config_path` (as an
        Explicit config) and `execution_mode`. `transport` is the model-call seam (core/transport.py); LiteLLMTransport
        when omitted."""
        self.transport: ModelTransport = transport if transport is not None else LiteLLMTransport()
        if settings is None:
            settings = load_settings(config_path, origin="explicit", overrides=Overrides(execution_mode=execution_mode))
        self.settings: GatewaySettings = settings.gateway
        self.execution_mode = self.settings.execution_mode
        # models_config 與 agents_config 直接透過下方 property 讀取 self.settings（唯讀，形狀與設定檔相同），
        # 不再於建構子重複拆出副本。
        # models_config and agents_config read self.settings directly via properties below (read-only, the same shape as the config file).
        self.call_log: List[AgentCallRecord] = []
        # 成本防護：每次執行允許的線上模型呼叫次數（單次呼叫的 litellm 重試／fallback_model
        # 不另外計算）。None 表示不限制。
        # Cost guard: live model invocations allowed per run (litellm retries / fallback_model of one
        # invocation are not counted separately). None means unlimited.
        self.max_model_calls = self.settings.max_model_calls
        # 代理把呼叫分散到最多這麼多個工作者的執行緒池上
        # Agents fan their calls out on a thread pool of at most this many workers
        self.max_concurrent_calls = self.settings.max_concurrent_calls
        self.live_calls_attempted = 0
        self._budget_lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._response_ids: set[bytes] = set()
        self._transport_log: List[TransportAttempt] = []
        self._classification_limits = {
            alias: threading.BoundedSemaphore(min(info["classification_concurrency"], self.max_concurrent_calls))
            for alias, info in self.models_config.items() if "classification_concurrency" in info
        }
        self.retry_invalid_output = self.settings.retry_invalid_output
        # 以模型 + 提示為鍵、存放可用線上回答的磁碟快取：以相同設定重新執行相同目標
        # 不需任何花費，且得到相同的回答。None 表示停用。
        # On-disk cache of usable live answers keyed by model + prompt: a re-run of the same target with
        # the same config costs nothing and gives the same answers. None disables it.
        self.cache = ResponseCache(self.settings.cache_dir)
        # --cache-only：每次模型呼叫都只從回應快取取用，未命中時絕不呼叫供應商（見 CACHE_MISS_REASON）
        # --cache-only: every model call is served from the response cache only; a miss never calls a provider (see CACHE_MISS_REASON)
        self.cache_only = self.settings.cache_only

    def reset_run_state(self) -> None:
        """重設單次執行的呼叫紀錄與預算計數，讓同一個 gateway／Commander 實例可安全重複執行（#317）。
        Resets per-run call log and budget counters so one gateway / Commander instance is safely reentrant (#317)."""
        with self._log_lock:
            self.call_log.clear()
            self._transport_log.clear()
        with self._budget_lock:
            self.live_calls_attempted = 0

    @property
    def cache_dir(self) -> Optional[str]:
        return self.cache.cache_dir

    @cache_dir.setter
    def cache_dir(self, value: Optional[str]) -> None:
        self.cache.cache_dir = value

    def set_cache_dir(self, path: str) -> None:
        """在 `path` 啟用回應快取（不存在時會建立；見 prepare_cache_dir）。
        Enables the response cache in `path` (created if missing; see prepare_cache_dir)."""
        self.cache.cache_dir = prepare_cache_dir(path)

    @staticmethod
    def safe_reason(text: str) -> str:
        """可供記錄或列入報告的供應商錯誤文字：憑證已遮蔽（HTTP 用戶端
        可能回聲出帶有 API 金鑰的請求 URL 或標頭），終端機跳脫序列與控制字元由 clean_model_text 移除；
        redact_secrets 比對前先剔除不可見字元，插在金鑰中間的不可見字元不會讓後半段留下（#457）。
        Provider error text as it may be logged or reported: credentials redacted (an HTTP client
        can echo a request URL or header carrying the API key), terminal escapes and control characters removed by
        clean_model_text; redact_secrets strips invisible characters before it matches (#457)."""
        cleaned = redact_secrets(clean_model_text(str(text)))
        # 限流錯誤可能直接附上沒有引號的金鑰或其識別碼。 ／ Quota errors may echo an unquoted key or identifier.
        return re.sub(r"(?i)(\bapi[_-]?key\s*[:=]\s*)(?!<REDACTED:)[^\s,;\"'<>]+",
                      r"\1<REDACTED:api-key>", cleaned)

    def _reserve_live_call(self) -> bool:
        """從預算中認領一次線上呼叫（執行緒安全）；預算用盡時為 False。
        Claims one live invocation from the budget (thread-safe); False when it is exhausted."""
        with self._budget_lock:
            if self.max_model_calls is not None and self.live_calls_attempted >= self.max_model_calls:
                return False
            self.live_calls_attempted += 1
            return True

    @property
    def budget_exhausted_calls(self) -> List[AgentCallRecord]:
        return budget_exhausted_calls(self.snapshot_call_log())

    @property
    def cache_miss_calls(self) -> List[AgentCallRecord]:
        return cache_miss_calls(self.snapshot_call_log())

    @property
    def used_simulation(self) -> bool:
        return bool(simulated_calls(self.snapshot_call_log()))

    @property
    def invalid_calls(self) -> List[AgentCallRecord]:
        return invalid_calls(self.snapshot_call_log())

    @property
    def retried_calls(self) -> List[AgentCallRecord]:
        """回答無法使用而被重新詢問的首次嘗試（會揭露，但不是證據缺口）。
        First attempts whose answer was unusable and that were re-asked (disclosed, not an evidence gap)."""
        return [rec for rec in self.snapshot_call_log() if rec.mode == "retried"]

    def model_candidates(self, model_alias: str) -> List[str]:
        """別名依序會嘗試的模型字串：主要模型，再來是設定了的 `fallback_model`。正式執行與 `--check-models`（#370）共用。
        The model strings an alias tries in order: the primary, then the `fallback_model` when one is configured.
        Shared by the run and `--check-models` (#370)."""
        model_info = self.models_config.get(model_alias) or {}
        primary = model_info.get("model") or f"(no model configured for alias '{model_alias}')"
        return [str(primary)] + ([str(model_info["fallback_model"])] if model_info.get("fallback_model") else [])

    def live_unavailable_reason(self, model_alias: str) -> Optional[str]:
        """為什麼這個別名現在不能呼叫真實模型（轉接器不可用、或沒有憑證）；可以呼叫時是 None。正式執行與 `--check-models`
        （#370）共用。
        Why this alias cannot call a real model now (the transport is unavailable, or there are no credentials); None
        when it can. Shared by the run and `--check-models` (#370)."""
        if self.transport.unavailable_reason is not None:
            return self.transport.unavailable_reason
        if not self.is_live_configured(model_alias):
            env_var = (self.models_config.get(model_alias) or {}).get("api_key_env") or "<no api_key_env configured>"
            return bi(f"未設定 API 金鑰環境變數 {env_var}", f"API key env var {env_var} is not set")
        return None

    def is_live_configured(self, model_alias: str) -> bool:
        """檢查所要求的模型是否具備憑證：其 API 金鑰，或 AWS 設定檔
        （Bedrock 透過 AWS 憑證鏈驗證，而非 API 金鑰）。
        Checks whether the requested model has credentials: its API key, or an AWS profile
        (Bedrock authenticates through the AWS credential chain, not an API key)."""
        model_info = self.models_config.get(model_alias) or {}
        if model_info.get("aws_profile_name"):
            return True
        env_var = model_info.get("api_key_env")
        return bool(env_var and os.getenv(env_var))

    def generate(
        self,
        agent_id: str,
        system_prompt: str,
        user_prompt: str,
        json_output: bool = True,
        schema: Optional[OutputSchema] = None,
        simulated: Optional[Callable[[str], Dict[str, Any]]] = None,
        kind: Optional[CallKind] = None,
        split_on_length: bool = False,
        single_attempt: bool = False,
        split_child: bool = False,
        singleton: bool = False,
        purpose: str = "initial",
        claim_retry: Optional[Callable[[int], bool]] = None,
    ) -> ModelAnswer:
        """
        針對指定代理所設定的 LLM 執行提示。
        線上回應若不是有效的 JSON，或不合代理宣告的 `schema`（core/model_output.py 的 `OutputSchema`：
        `required` 的鍵全部都必須存在、`any_of` 至少要有一個存在），重新詢問之後仍不合時會以 mode "invalid" 記錄，
        回傳 mode "invalid"、`data` 為空的 ModelAnswer，讓呼叫端與品質閘門絕不會把無法使用的回答誤認為真正的空結果
        （以 `usable` 判斷）。json_output=False 時不檢查形狀，回答原文放在 `text`。
        Executes a prompt targeting the designated agent's configured LLM.
        A live response that is not valid JSON or does not fit the agent's `schema` (an `OutputSchema` from
        core/model_output.py: every `required` key must be present, at least one `any_of` key must be) is, when it
        still does not fit after the re-asks, recorded with mode "invalid" and returned as a ModelAnswer with mode
        "invalid" and empty `data`, so callers and the quality gate never mistake an unusable answer for a genuine
        empty result (check `usable`). With json_output=False the shape is not checked and the raw reply is in `text`.
        `simulated(model_alias)` 是代理自己的模擬輸出（不呼叫模型時回傳的固定備援回答，每次呼叫都是新的 dict）；
        省略時是一個通用的狀態 dict。閘道把它放進 mode "simulated" 的 ModelAnswer，並登記為 simulated。
        `simulated(model_alias)` is the agent's own Simulated output (the fixed fallback answer given without calling a
        model, a new dict on every call); when omitted it is a generic status dict. The gateway puts it in a ModelAnswer
        with mode "simulated" and books the call as simulated.
        """
        model_alias = self.settings.alias_for(agent_id)
        temperature = self.temperature_for(agent_id)
        model_info = self.models_config.get(model_alias) or {}
        if (singleton and kind == CallKind.HARDENING and purpose in ("missing", "final")
                and model_info.get("classification_recovery_effort")):
            model_info = {**model_info, "extra_params": {
                **model_info["extra_params"], "reasoning_effort": model_info["classification_recovery_effort"]}}
        if json_output and kind == CallKind.VERIFIER and model_alias in self.settings.schema_verifiers:
            # 快取鍵和請求共用這次呼叫的格式，同一別名的其他代理維持原設定。
            # Use the same effective format for cache and request, leaving other roles of the alias unchanged.
            extra = {**(model_info.get("extra_params") or {}), "response_format": verifier_response_format()}
            model_info = {**model_info, "extra_params": extra}
        model_name = self.model_candidates(model_alias)[0]
        # 重新詢問一律從主要模型開始：model_name 之後會改成實際回答的模型（可能是 fallback），
        # 若拿它當下一次的主要模型，主要模型會被跳過、fallback 被呼叫兩次
        # A re-ask always starts from the primary: model_name later becomes the model that actually answered
        # (possibly the fallback); using it as the next primary would skip the primary and call the fallback twice
        primary_model = model_name
        system_prompt = redact_secrets(system_prompt)
        user_prompt = redact_secrets(user_prompt)
        prompt_hash = hashlib.sha256(f"{system_prompt}\x00{user_prompt}".encode("utf-8")).hexdigest()

        # 決定要呼叫線上 API 還是模擬引擎
        # Decide whether to invoke live API or mock engine
        fallback_reason: Optional[str] = None
        if self.execution_mode == "mock":
            fallback_reason = bi("execution_mode 為 'mock'", "execution_mode is 'mock'")
        elif self.cache_only:
            # 只讀快取不需要 litellm 或金鑰：命中直接取用，未命中在下方登記為 CACHE_MISS_REASON
            # Reading the cache needs neither litellm nor a key: a hit is served, a miss is booked below as CACHE_MISS_REASON
            pass
        else:
            fallback_reason = self.live_unavailable_reason(model_alias)
        cached: Optional[Dict[str, Any]] = None
        cache_key = ""
        # 這次邏輯呼叫的第幾次詢問，登記在每筆紀錄上，讓 sorted_call_log 保留時間順序
        # Which ask of this logical call is current, booked on every record so sorted_call_log keeps the chronology
        attempt = 0
        retries = self.retry_invalid_output
        if split_child:
            # 分類在第一個無效回答即拆半，四次額度可讓每半各送兩次。其他代理每半只送一次。
            # Classification splits on the first invalid answer. Four slots fund two attempts per half.
            # Other agents get one attempt per half.
            retries = int(kind == CallKind.HARDENING and retries >= 4)
        if fallback_reason is None:
            cache_key = self.cache.key(model_alias, model_info, temperature, self._max_output_tokens(model_info),
                                       system_prompt, user_prompt, json_output=json_output)
            cached = self.cache.lookup(cache_key)
            if cached is not None and not json_output and not cached["raw_text"].strip():
                cached = None
            if cached is None and self.cache_only:
                # 不呼叫網路、不扣預算；之後與預算用盡相同：live 拋出 LLMGatewayError，hybrid 改用模擬
                # No network call and no budget spent; then the same as an exhausted budget: live raises LLMGatewayError, hybrid simulates
                fallback_reason = CACHE_MISS_REASON
            elif cached is None and not self._reserve_live_call():
                fallback_reason = BUDGET_EXHAUSTED_REASON

        if fallback_reason is None:
            logger.info(bi(f"將 [{agent_id}] 派送至線上 LLM：{model_name}（別名：{model_alias}）",
                           f"Dispatching [{agent_id}] to Live LLM: {model_name} (Alias: {model_alias})"))
            # 無法使用的回答（以散文取代 JSON、缺少鍵、安全過濾器造成的空白回應）
            # 會在登記為 `invalid` 之前，附上問題說明重新詢問最多 retry_invalid_output 次：
            # 在線上執行中，多數這類回答只是一次性的格式失誤，而過去每一筆都會讓
            # 整次執行變成 INCONCLUSIVE。重新詢問是計入預算的真實呼叫。
            # An unusable answer (prose instead of JSON, a missing key, an empty response from a safety
            # filter) is re-asked up to retry_invalid_output times, naming the problem, before it is
            # booked as `invalid`: in live runs most such answers are one-off format slips, and each
            # one used to turn the whole run INCONCLUSIVE. Re-asks are real calls against the budget.
            prompt_text = user_prompt
            singleton_failures = 0
            recovery = model_info.get("classification_recovery_effort") if singleton and kind == CallKind.HARDENING else None
            while True:
                messages = [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": prompt_text}
                ]
                prompt_tokens: Optional[int] = None
                completion_tokens: Optional[int] = None
                reasoning_tokens: Optional[int] = None
                try:
                    if cached is not None and attempt == 0:
                        raw_text, model_name = cached["raw_text"], str(cached.get("model") or model_name)
                        finish_reason = cached.get("finish_reason") if isinstance(cached.get("finish_reason"), str) else None
                        logger.info(bi(f"[{agent_id}] 回答取自回應快取（{model_name}）",
                                       f"[{agent_id}] answer served from the response cache ({model_name})"))
                    else:
                        (raw_text, model_name, finish_reason,
                         prompt_tokens, completion_tokens, reasoning_tokens) = self._complete(
                            agent_id, model_alias, model_info, primary_model, messages, temperature, kind,
                            "retry" if attempt else "split" if split_child else purpose,
                        )
                except Exception as e:
                    status = getattr(e, "status_code", None)
                    if (kind == CallKind.HARDENING and (is_model_timeout(e) or status in _TRANSIENT_HTTP)
                            and self.execution_mode == "live" and not self.cache_only):
                        # 僅重送逾時的批次一次。額度不足或再次失敗時保留其他批次及證據缺口。
                        # Retry only this batch once. Preserve siblings and record any unresolved gap.
                        reason = bi("分類請求逾時", "Classification request timed out")
                        delay = 0.0
                        if status in _TRANSIENT_HTTP:
                            reason = bi(f"分類服務暫時無法使用（HTTP {status}）",
                                        f"Classification temporarily unavailable (HTTP {status})")
                            wait = _retry_delay(e)
                            delay = wait if wait is not None else -1.0
                        retry = (delay >= 0 and not single_attempt and attempt == 0 and retries > 0
                                 and (claim_retry is None or claim_retry(1)) and self._reserve_live_call())
                        self._record(agent_id, model_alias, model_name, "retried" if retry else "invalid",
                                     reason, prompt_sha256=prompt_hash, attempt=attempt, kind=kind)
                        if retry:
                            if delay:
                                time.sleep(delay)
                            attempt += 1
                            retries = attempt
                            continue
                        return ModelAnswer(mode="invalid", model=model_name, reason=reason, retries_used=attempt)
                    fallback_reason = f"{bi('線上呼叫失敗', 'live invocation failed')}: {self.safe_reason(str(e))}"
                    if self.execution_mode == "live":
                        raise LLMGatewayError(f"[{agent_id}] {model_name}: {fallback_reason}") from None
                    logger.warning(bi(f"{agent_id}（{model_name}）線上呼叫失敗：{fallback_reason}。改用模擬邏輯。",
                                      f"Live invocation failed for {agent_id} ({model_name}): {fallback_reason}. "
                                      "Falling back to simulation logic."))
                    break
                # 上方只防護網路呼叫：解析／驗證／登記中的錯誤
                # 必須明確失敗，而不是被掩蓋成退回模擬。
                # Only the network call is guarded above: a bug in parsing/validation/booking
                # must fail loudly instead of being masked as a fallback to simulation.
                raw_text = redact_secrets(raw_text)
                result = parse_json_object(raw_text) if json_output else ({} if raw_text.strip() else None)
                if json_output and result is None:
                    shown = self.safe_reason(raw_text.strip())[:200]
                    logger.error(bi(f"JSON 解析錯誤：無法擷取有效的 JSON。原始內容：{shown}",
                                    f"JSON parsing error: could not extract valid JSON. Raw content: {shown}"))
                problem = check_output(result, schema) if json_output else None
                if json_output and not problem and schema and schema.live_check and result is not None:
                    problem = schema.live_check(result)
                if json_output and result is not None and finish_reason == "length":
                    problem = bi("JSON 回應未完成", "JSON response was incomplete")
                if not json_output and result is not None and finish_reason == "length":
                    # 純文字回應（例如修復呼叫）若因達 max_output_tokens 而截斷，不可快取或視為有效 live 回答（#388）
                    # A plain-text reply (e.g. a heal call) cut off at max_output_tokens must not be cached or booked as live (#388)
                    problem = bi("純文字回應未完成", "plain-text response was incomplete")
                call_cost = self._call_cost_usd(model_info, model_name, prompt_tokens, completion_tokens)
                if problem is None and result is not None:
                    from_cache = cached is not None and attempt == 0
                    if not from_cache:
                        reask_key = None if attempt == 0 else self.cache.key(
                            model_alias, model_info, temperature, self._max_output_tokens(model_info),
                            system_prompt, prompt_text, json_output=json_output)
                        self.cache.store(cache_key, agent_id=agent_id, model=model_name,
                                         raw_text=raw_text, finish_reason=finish_reason,
                                         prompt_sha256=prompt_hash, reask_key=reask_key)
                    self._record(agent_id, model_alias, model_name, "live", prompt_sha256=prompt_hash,
                                 cached=from_cache, attempt=attempt, kind=kind,
                                 dropped_items=_dropped_items(result, schema) if json_output else 0,
                                 prompt_tokens=None if from_cache else prompt_tokens,
                                 completion_tokens=None if from_cache else completion_tokens,
                                 reasoning_tokens=None if from_cache else reasoning_tokens,
                                 cost_usd=None if from_cache else call_cost)
                    if not json_output:
                        return ModelAnswer(mode="live", model=model_name, text=raw_text, cached=from_cache)
                    return ModelAnswer(mode="live", model=model_name, data=result, cached=from_cache, retries_used=attempt)
                reason = problem or REASON_NOT_VALID_JSON
                if not raw_text.strip():
                    # 例如供應商的安全過濾器阻擋了攻擊測試程式碼；finish reason 會說明是哪一種
                    # e.g. a provider safety filter blocking attack-test code; the finish reason says which
                    reason = bi(f"模型回傳空白回應（finish_reason: {finish_reason or 'unknown'}）",
                                f"model returned an empty response (finish_reason: {finish_reason or 'unknown'})")
                if finish_reason == "length":
                    # 推理模型會把部分預算花在思考上；要說明這點，而不是歸咎於格式
                    # Reasoning models spend part of the budget thinking; say so instead of blaming the format
                    limit = self._max_output_tokens(model_info)
                    reason = bi(
                        f"輸出在 max_output_tokens 上限（{limit}）被截斷；{zh_only(reason)}。"
                        "請提高此模型的 max_output_tokens（推理 token 也計入此上限）",
                        f"output truncated at the max_output_tokens limit ({limit}); "
                        f"{en_only(reason)}. Raise max_output_tokens for this model (reasoning tokens count against it)"
                    )
                # 取自回應快取的回答（舊版本存下、現在形狀已不合）在登記的原因中標明來源；重新詢問的提示仍只帶原因本身
                # An answer from the response cache (stored by an older version, no longer the right shape) names its
                # source in the booked reason; a re-ask prompt still carries only the reason itself
                booked = mark_cached(reason) if cached is not None and attempt == 0 else reason
                # --cache-only 絕不重新詢問：重新詢問是網路呼叫
                # --cache-only never re-asks: a re-ask is a network call
                from_cache = cached is not None and attempt == 0
                # 僅保留完整 JSON 中已核對的票。缺漏照常記錄，不寫入快取。
                # Retain validated items only from complete JSON. Record the omission and skip caching.
                if (kind == CallKind.HARDENING and split_on_length and not split_child and not single_attempt
                        and retries == 5 and attempt == 0 and not from_cache and finish_reason == "stop"
                        and schema and schema.recoverable and result and schema.recoverable(result)):
                    self._record(agent_id, model_alias, model_name, "invalid", booked, prompt_sha256=prompt_hash,
                                 attempt=attempt, kind=kind, prompt_tokens=prompt_tokens,
                                 completion_tokens=completion_tokens, reasoning_tokens=reasoning_tokens,
                                 cost_usd=call_cost)
                    return ModelAnswer(mode="partial", model=model_name, data=result)
                # 拆半也受原本的重試上限約束。 ／ Splits stay within the original retry allowance.
                if (split_on_length and not single_attempt and not self.cache_only
                        and (finish_reason == "length" or kind == CallKind.HARDENING)
                        and (retries - attempt >= 2 or (split_child and retries == 1 and attempt == 0))
                        and (claim_retry is None or claim_retry(1 if split_child else 2))):
                    self._record(agent_id, model_alias, model_name, "retried", booked, prompt_sha256=prompt_hash,
                                 attempt=attempt, kind=kind, cached=from_cache,
                                 prompt_tokens=None if from_cache else prompt_tokens,
                                 completion_tokens=None if from_cache else completion_tokens,
                                 reasoning_tokens=None if from_cache else reasoning_tokens,
                                 cost_usd=None if from_cache else call_cost)
                    return ModelAnswer(mode="split", model=model_name, reason=booked, truncated=finish_reason == "length")
                if (not single_attempt and not self.cache_only and json_output and attempt < retries
                        and (claim_retry is None or claim_retry(1))):
                    if self._reserve_live_call():
                        self._record(agent_id, model_alias, model_name, "retried", booked, prompt_sha256=prompt_hash,
                                     attempt=attempt, kind=kind,
                                     prompt_tokens=None if from_cache else prompt_tokens,
                                     completion_tokens=None if from_cache else completion_tokens,
                                     reasoning_tokens=None if from_cache else reasoning_tokens,
                                     cost_usd=None if from_cache else call_cost)
                        attempt += 1
                        logger.warning(bi(f"[{agent_id}] {model_name} 回傳無法使用的輸出（{booked}）；重新詢問（{attempt}/{retries}）",
                                          f"[{agent_id}] {model_name} returned unusable output ({booked}); re-asking ({attempt}/{retries})"))
                        # 提示維持英文：只有原因的英文部分會送達模型
                        # The prompt stays English: only the English half of the reason reaches the model
                        if singleton and kind == CallKind.HARDENING and finish_reason in ("length", "stop"):
                            singleton_failures += 1
                            # 拆出的單題只剩一次重問。保留原始證據，不沿用截斷片段。
                            # A split singleton has just one retry. Retain evidence and discard the fragment.
                            if recovery and (split_child or singleton_failures >= 2 or attempt == retries):
                                model_info = {**model_info, "extra_params": {
                                    **model_info["extra_params"], "reasoning_effort": recovery}}
                            prompt_text = user_prompt + (
                                f"\nSingleton recovery {attempt}. Return only verdicts with one item at index 0. "
                                'Wrap the complete vote in {"verdicts":[...]} using a verdict of defect, functional, '
                                'hardening or unsure. Use unsure with basis conflict for contradictory declarations. '
                                "Do not recompute the observed result. Check conflicting declarations first, then "
                                "security impact and documented behavior. Keep the reason under eight words. "
                                "Include required evidence. If unsupported, vote unsure."
                            )
                        else:
                            prompt_text = user_prompt + _RETRY_SUFFIX.format(reason=en_only(reason))
                        continue
                    logger.error(bi(f"[{agent_id}] {model_name} 重新詢問時呼叫預算已用盡（先前的失敗：{booked}）",
                                    f"[{agent_id}] {model_name} exhausted call budget before re-ask (prior failure: {booked})"))
                    self._record(agent_id, model_alias, model_name, "invalid", BUDGET_EXHAUSTED_REASON,
                                 prompt_sha256=prompt_hash, attempt=attempt, kind=kind,
                                 prompt_tokens=None if from_cache else prompt_tokens,
                                 completion_tokens=None if from_cache else completion_tokens,
                                 reasoning_tokens=None if from_cache else reasoning_tokens,
                                 cost_usd=None if from_cache else call_cost)
                    if self.execution_mode == "live":
                        raise LLMGatewayError(
                            f"[{agent_id}] {bi(f'無法以 {model_name} 執行線上模式', f'cannot run live with {model_name}')}: {BUDGET_EXHAUSTED_REASON}"
                        )
                    return ModelAnswer(mode="invalid", model=model_name, reason=BUDGET_EXHAUSTED_REASON)
                logger.error(bi(f"[{agent_id}] {model_name} 回傳無法使用的輸出：{booked}",
                                f"[{agent_id}] {model_name} returned unusable output: {booked}"))
                self._record(agent_id, model_alias, model_name, "invalid", booked, prompt_sha256=prompt_hash,
                             attempt=attempt, kind=kind,
                             prompt_tokens=None if from_cache else prompt_tokens,
                             completion_tokens=None if from_cache else completion_tokens,
                             reasoning_tokens=None if from_cache else reasoning_tokens,
                             cost_usd=None if from_cache else call_cost)
                return ModelAnswer(mode="invalid", model=model_name, reason=booked, retries_used=attempt)
        elif self.execution_mode == "live":
            raise LLMGatewayError(f"[{agent_id}] {bi(f'無法以 {model_name} 執行線上模式', f'cannot run live with {model_name}')}: {fallback_reason}")

        # 離線／模擬退回路徑
        # Offline / Mock Fallback
        logger.info(bi(f"將 [{agent_id}] 派送至模擬引擎（模型別名：{model_alias}；原因：{fallback_reason}）",
                       f"Dispatching [{agent_id}] to Simulation Engine (Model Alias: {model_alias}; reason: {fallback_reason})"))
        self._record(agent_id, model_alias, model_name, "simulated", fallback_reason, prompt_sha256=prompt_hash,
                     attempt=attempt, kind=kind)
        if simulated is not None:
            result = simulated(model_alias)
        else:
            result = {"status": "ok", "message": bi(f"{agent_id} 的模擬輸出", f"Simulated output for {agent_id}")}
        return ModelAnswer(mode="simulated", model=model_name, data=result, reason=fallback_reason)

    def snapshot_transport_log(self) -> List[TransportAttempt]:
        """逐次列出可觀測請求。SDK 內部重試不可見。
        List observable requests. SDK-internal retries are not visible."""
        with self._log_lock:
            return list(self._transport_log)

    def complete_request(self, request: ModelRequest, purpose: str = "probe") -> ModelReply:
        """預檢與正式請求共用校準查核。識別碼只保留摘要。
        Apply the same calibration checks to probes and live calls. Retain only ID digests."""
        info = self.models_config[request.model_alias]
        reply = None
        try:
            limiter = self._classification_limits.get(request.model_alias) if request.kind == CallKind.HARDENING else None
            with limiter or nullcontext():
                reply = self.transport.complete(request)
        finally:
            prompt = reply.prompt_tokens if reply else None
            completion = reply.completion_tokens if reply else None
            record = TransportAttempt(
                request.model_alias, request.model, request.kind, purpose, request.model != info["model"],
                reply is None, prompt, completion, reply.reasoning_tokens if reply else None,
                self._call_cost_usd(info, request.model, prompt, completion),
            )
            with self._log_lock:
                self._transport_log.append(record)
        expected = info.get("calibration_backend")
        if expected:
            if reply.backend != expected or not reply.cache_miss:
                raise LLMGatewayError(bi("無法核實校準後端或快取未命中",
                                         "Unverified calibration backend or cache miss"))
            if not isinstance(reply.response_id, str) or not reply.response_id.strip():
                raise LLMGatewayError(bi("缺少校準回應識別碼", "Missing calibration response ID"))
            digest = hashlib.sha256(reply.response_id.encode()).digest()
            with self._log_lock:
                if digest in self._response_ids:
                    raise LLMGatewayError(bi("校準回應識別碼重複", "Repeated calibration response ID"))
                self._response_ids.add(digest)
        return reply

    def _complete(self, agent_id: str, model_alias: str, model_info: Dict[str, Any], model_name: str,
                  messages: List[Dict[str, str]], temperature: float, kind: Optional[CallKind] = None,
                  purpose: str = "initial"):
        """
        呼叫主要模型（含 litellm 自身的重試），主要模型失敗時再呼叫一次 `fallback_model`。
        API 金鑰會明確傳入，因此 litellm 預設環境變數與 `api_key_env` 不同的供應商
        （例如 GLM 的 Z.AI）仍能通過驗證。
        回傳 (text, model_actually_used, finish_reason)；finish_reason 為 "length" 表示 token 上限截斷了輸出。
        Calls the primary model (with litellm's own retries), then `fallback_model` once if the primary fails.
        The API key is passed explicitly, so providers whose litellm default env var differs from
        `api_key_env` (e.g. Z.AI for GLM) still authenticate.
        Returns (text, model_actually_used, finish_reason); finish_reason "length" means the token limit cut it off.
        """
        if self.cache_only:
            # 縱深防禦：generate 在 --cache-only 下不會走到這裡；萬一走到，也絕不發出網路呼叫
            # Defense in depth: generate never gets here under --cache-only; if it ever did, no network call is made
            raise LLMGatewayError(bi("--cache-only 模式下不允許網路呼叫", "network calls are not allowed in --cache-only mode"))
        kwargs = self.request_params(model_info, model_name, temperature)

        if kind == CallKind.HARDENING and self.execution_mode == "live":
            kwargs["num_retries"] = 0
        candidates = [model_name] + self.model_candidates(model_alias)[1:]
        last_error: Optional[Exception] = None
        for candidate in candidates:
            try:
                reply = self.complete_request(ModelRequest(
                    agent_id=agent_id, model_alias=model_alias, model=candidate, messages=messages, params=dict(kwargs),
                    kind=kind), purpose)
                return (reply.text, candidate, reply.finish_reason,
                        reply.prompt_tokens, reply.completion_tokens, reply.reasoning_tokens)
            except Exception as e:
                if (kind == CallKind.HARDENING and self.execution_mode == "live"
                        and (is_model_timeout(e) or getattr(e, "status_code", None) in (401, 403, *_TRANSIENT_HTTP))):
                    raise
                last_error = e
                logger.warning(bi(f"模型 {candidate} 失敗：{self.safe_reason(str(e))}",
                                  f"Model {candidate} failed: {self.safe_reason(str(e))}"))
        if last_error is None:
            # 實務上不會執行到：candidates 絕不會是空的，但絕不拋出 Optional
            # Unreachable in practice: candidates is never empty, but never raise an Optional
            raise LLMGatewayError(bi(f"模型 {model_name}：沒有任何候選模型可以嘗試",
                                     f"Model {model_name}: no candidate model could be attempted"))
        raise last_error

    def temperature_for(self, agent_id: str) -> float:
        """代理的 temperature；null 與省略相同（預設值），None 絕不會送進 litellm 或快取鍵。
        The agent's temperature; null means omitted (the default), so None never reaches litellm or the cache key."""
        raw = (self.agents_config.get(agent_id) or {}).get("temperature")
        return DEFAULT_TEMPERATURE if raw is None else raw

    def request_params(self, model_info: Dict[str, Any], model_name: str, temperature: float) -> Dict[str, Any]:
        """一次模型嘗試的 litellm 參數（`ModelRequest.params`），正式執行與 `--check-models`（#370）共用同一份：
        temperature、drop_params、逾時、重試、max_tokens、憑證與端點、過濾後的 extra_params。模型沒有設定憑證時拋出
        LLMGatewayError。
        The litellm keyword arguments of one model attempt (`ModelRequest.params`), the one copy the run and
        `--check-models` (#370) share: temperature, drop_params, timeout, retries, max_tokens, credentials and
        endpoint, the filtered extra_params. Raises LLMGatewayError when the model has no credentials configured."""
        env_var = model_info.get("api_key_env")
        aws_profile = model_info.get("aws_profile_name")
        if not env_var and not aws_profile:
            # 以可採取行動的訊息失敗，而不是讓下方的設定查詢拋出 KeyError
            # Fail with an actionable message instead of a KeyError from the config lookup below
            raise LLMGatewayError(bi(
                f"模型 '{model_name}' 未設定 'api_key_env'（Bedrock 則為 'aws_profile_name'）；"
                "請在代理設定檔的 models 區段設定後才能進行線上呼叫。",
                f"Model '{model_name}' has no 'api_key_env' (or 'aws_profile_name' for Bedrock) configured; "
                "set it in the models section of the agents config to make live calls."
            ))
        kwargs: Dict[str, Any] = {
            "temperature": temperature,
            # 較新的模型會拒絕取樣參數（Bedrock 上的 Claude Opus 5.5 只接受 temperature=1；
            # Gemini 3 正在棄用它們）：捨棄模型不支援的參數，而不是讓呼叫失敗
            # Newer models reject sampling knobs (Claude Opus 5.5 on Bedrock accepts only temperature=1;
            # Gemini 3 is deprecating them): drop what a model does not support rather than failing the call
            "drop_params": True,
            # null 已在載入設定時換成預設值：timeout=None 對 litellm 代表不限時，絕不傳出
            # null was already replaced by the default when the settings were loaded: timeout=None means no limit to litellm and is never passed
            "timeout": self.settings.timeout_seconds,
            "num_retries": self.settings.max_retries,
            "max_tokens": self._max_output_tokens(model_info),
        }
        # 有些模型拒絕 temperature（`claude-sonnet-5-5`：「`temperature` is deprecated for this model」），litellm 卻不知道，
        # drop_params 拿不掉它：send_temperature: false 時主模型與 fallback 都不送（#429）
        # Some models reject temperature (`claude-sonnet-5-5`: "`temperature` is deprecated for this model") and litellm
        # does not know it, so drop_params cannot remove it: with send_temperature: false neither the primary nor the fallback
        # gets it (#429)
        if not sends_temperature(model_info):
            del kwargs["temperature"]
        if env_var:
            kwargs["api_key"] = os.getenv(env_var)
        if aws_profile:
            kwargs["aws_profile_name"] = aws_profile
            if model_info.get("aws_region_name"):
                kwargs["aws_region_name"] = model_info["aws_region_name"]
        if model_info.get("api_base"):
            kwargs["api_base"] = model_info["api_base"]
        # 逐模型的 litellm 直通參數，例如 {thinking: {type: disabled}} 或 {reasoning_effort: low}，
        # 讓推理模型不會把整個輸出預算花在思考上（啟動時驗證為對應表）
        # Per-model litellm passthrough, e.g. {thinking: {type: disabled}} or {reasoning_effort: low} so a
        # reasoning model does not spend the whole output budget thinking (validated as a mapping at start-up)
        # 保留參數（端點、憑證、逾時、重試、請求內容）已在啟動時拒絕；這裡再過濾一次作為縱深防禦
        # Reserved parameters (endpoint, credentials, timeout, retries, request content) are rejected at
        # start-up; they are filtered again here as defense in depth
        kwargs.update({k: v for k, v in (model_info.get("extra_params") or {}).items() if not is_reserved_extra_param(k)})
        if model_info.get("calibration_backend"):
            kwargs["num_retries"] = 0
            kwargs["extra_headers"] = {"Cache-Control": "no-cache, no-store"}
        return kwargs

    def output_limit(self, model_alias: str) -> int:
        """規劃批次與送出請求使用同一個輸出上限。
        Use the request's effective output limit for batch planning."""
        return self._max_output_tokens(self.models_config.get(model_alias) or {})

    def _max_output_tokens(self, model_info: Mapping[str, Any]) -> int:
        """逐模型的 `max_output_tokens` 會覆寫全域設定：推理模型（GLM、DeepSeek、
        Gemini 3）會把思考 token 計入此上限，因此需要較大的預算。
        Per-model `max_output_tokens` overrides the global one: reasoning models (GLM, DeepSeek,
        Gemini 3) count thinking tokens against this limit and need a larger budget.
        逐模型值省略或為 null 時採用全域值；全域值省略或為 null 時採用 DEFAULT_MAX_OUTPUT_TOKENS。
        A per-model value that is omitted or null falls back to the global one; an omitted or null global
        value falls back to DEFAULT_MAX_OUTPUT_TOKENS."""
        value = model_info.get("max_output_tokens")
        if value is None:
            value = self.settings.max_output_tokens
        return int(value)

    def record_failure(self, agent_id: str, reason: str, kind: Optional[CallKind] = None,
                       after_answer: bool = False) -> None:
        """登記一次當掉的代理呼叫（例如呼叫端執行緒池批次中的例外）。記錄為 `invalid` 呼叫，讓品質閘門把缺少的結果
        視為證據缺口，而不是把沉默誤認為「沒有發現」。`after_answer` 表示閘道已經回答（並記下一筆 live 或
        simulated 紀錄）、代理處理回答時才失敗，原因改用 REASON_ANSWER_HANDLING_FAILED；否則是 REASON_CALL_CRASHED（#413）。
        Books an agent call that crashed (e.g. an exception in the caller's thread-pool batch). Recorded as an
        `invalid` call so the quality gate sees the missing result as an evidence gap instead of mistaking silence for
        "nothing found". `after_answer` says the gateway had answered (and booked a live or simulated record) and the agent failed
        while handling the answer, so the reason is REASON_ANSWER_HANDLING_FAILED; otherwise REASON_CALL_CRASHED
        (#413)."""
        model_alias = self.settings.alias_for(agent_id)
        model_name = self.model_candidates(model_alias)[0]
        prefix = REASON_ANSWER_HANDLING_FAILED if after_answer else REASON_CALL_CRASHED
        self._record(agent_id, model_alias, model_name, "invalid", f"{prefix}: {reason}", kind=kind)

    def _call_cost_usd(self, model_info: Mapping[str, Any], model_name: str, prompt_tokens: Optional[int],
                       completion_tokens: Optional[int]) -> Optional[float]:
        """依模型單價與實際 token 計算單次呼叫花費（美元）；缺少單價或 token 資訊時為 None（#294）。
        Computes one call's USD cost from model pricing and actual tokens; None when pricing or usage is absent (#294)."""
        if model_name != model_info.get("model"):
            rates = {(info.get("price_per_million_input"), info.get("price_per_million_output"))
                     for info in self.models_config.values() if info.get("model") == model_name
                     and all(info.get(k) == model_info.get(k) for k in _ENDPOINT_IDENTITY_KEYS)}
            if len(rates) != 1:
                return None
            in_price, out_price = rates.pop()
        else:
            in_price = model_info.get("price_per_million_input")
            out_price = model_info.get("price_per_million_output")
        if in_price is None or out_price is None or prompt_tokens is None or completion_tokens is None:
            return None
        return round((prompt_tokens * float(in_price) + completion_tokens * float(out_price)) / 1_000_000, 6)

    def snapshot_call_log(self) -> List[AgentCallRecord]:
        """在鎖內複製一份目前的呼叫紀錄，供多執行緒環境安全讀取（#297）。
        Returns a thread-safe shallow copy of the current call log under `_log_lock` (#297)."""
        with self._log_lock:
            return list(self.call_log)

    def _record(
        self, agent_id: str, model_alias: str, model_name: str, mode: str,
        reason: Optional[str] = None, prompt_sha256: Optional[str] = None, cached: bool = False, attempt: int = 0,
        kind: Optional[CallKind] = None, prompt_tokens: Optional[int] = None,
        completion_tokens: Optional[int] = None, reasoning_tokens: Optional[int] = None,
        cost_usd: Optional[float] = None, dropped_items: int = 0,
    ):
        record = AgentCallRecord(
            agent_id=agent_id, model_alias=model_alias, model_name=model_name, mode=mode,
            reason=self.safe_reason(reason) if reason is not None else None,
            prompt_sha256=prompt_sha256, cached=cached, attempt=attempt, kind=kind,
            prompt_tokens=prompt_tokens, completion_tokens=completion_tokens,
            reasoning_tokens=reasoning_tokens, cost_usd=cost_usd, dropped_items=dropped_items,
        )
        with self._log_lock:
            self.call_log.append(record)

    @property
    def cached_calls(self) -> List[AgentCallRecord]:
        return [rec for rec in self.snapshot_call_log() if rec.cached]

    @property
    def models_config(self) -> Mapping[str, Any]:
        """唯讀的模型設定表，直接取自 self.settings.models。
        Read-only models configuration mapping, read directly from self.settings.models."""
        return self.settings.models

    @property
    def agents_config(self) -> Mapping[str, Any]:
        """唯讀的代理設定表，直接取自 self.settings.agents。
        Read-only agents configuration mapping, read directly from self.settings.agents."""
        return self.settings.agents
