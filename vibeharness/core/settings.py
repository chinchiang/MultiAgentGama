"""設定：載入一次、套用預設一次、驗證一次。

`load_settings` 讀取代理設定檔（global、models、agents），依來源套用政策（探索到的設定檔只能調低花費、不得設定安全敏感的鍵），
套用預設值、依啟動時的順序驗證每個鍵，再套用 CLI 已檢查過的覆寫值，回傳凍結的 `Settings`。每個預設值都在這裡定義；
舊位置（閘道、harness、擷取器、突變測試、沙盒）以同名重新匯出。本模組在匯入時不載入任何第三方套件（yaml 延遲匯入）。
Settings: load once, default once, validate once.

`load_settings` reads the agent config file (global, models, agents), applies its origin's policy (a discovered config
may only lower spend and may set no security-sensitive key), applies the defaults, validates every key in start-up
order, then applies the overrides the CLI has already checked, and returns a frozen `Settings`. Every default is defined
here; the old locations (the gateway, the harness, the extractor, mutation testing, the sandbox) re-export it under the
same name. This module loads no third-party package at import time (yaml is imported lazily)."""
import ipaddress
import math
import os
import posixpath
import re
import socket
import stat
import tempfile
import unicodedata
import urllib.parse
from dataclasses import dataclass, field, replace
from typing import Any, Dict, FrozenSet, List, Literal, Mapping, NoReturn, Optional, Sequence, Tuple

from vibeharness.core.i18n import bi
from vibeharness.core.untrusted_io import read_untrusted_bytes

DEFAULT_CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "agents_config.yaml"
)

DEFAULT_MAX_CONCURRENT_CALLS = 6
# 這是上限而非花費：威脅模型 JSON 與推理模型的思考 token 在線上執行時都曾超過 4096
# A cap, not a spend: threat-model JSON and reasoning models' thinking tokens both overflowed 4096 in live runs
DEFAULT_MAX_OUTPUT_TOKENS = 16384
# 單次 LLM 請求的逾時（秒）與 litellm 層級的重試次數；設定為 null 時也採用這些值
# Per-request LLM timeout (seconds) and litellm-level retry count; a null setting also means these values
DEFAULT_TIMEOUT_SECONDS = 180
DEFAULT_MAX_RETRIES = 2

# 無法使用的線上回答（非 JSON、缺少鍵、空白）在登記為 `invalid` 之前
# 會被重新詢問的次數；每次重新詢問都是真實呼叫，會計入 max_model_calls
# How many times an unusable live answer (not JSON, missing keys, empty) is re-asked before it is
# booked as `invalid`; each re-ask is a real call that counts against max_model_calls
DEFAULT_RETRY_INVALID_OUTPUT = 1
# agents.<id>.temperature 省略或為 null 時的取樣溫度 ／ sampling temperature when agents.<id>.temperature is omitted or null
DEFAULT_TEMPERATURE = 0.2

# 沙盒與 Node 沙盒共用的預設值 ／ defaults shared by the sandbox and the Node sandbox
# local_subprocess 沙盒的位址空間上限（MB）；0 表示停用
# Address-space cap for the local_subprocess sandbox (MB); 0 disables
DEFAULT_SANDBOX_MEMORY_MB = 2048
# 突變測試的預設值：變異體上限與低於幾分（百分比）算證據缺口 ／ mutation-testing defaults: the mutant cap and the score (percent) below which an evidence gap is added
DEFAULT_MUTATION_MAX_MUTANTS = 20
DEFAULT_MUTATION_MIN_SCORE = 70.0
# 沙盒逾時與 docker 程序數上限的預設值 ／ defaults for the sandbox timeouts and the docker process limit
DEFAULT_SANDBOX_TIMEOUT_SECONDS = 120
DEFAULT_PER_TEST_TIMEOUT_SECONDS = 30
DEFAULT_DOCKER_PIDS_LIMIT = 256
DEFAULT_SANDBOX_PROVIDER = "local_subprocess"
DEFAULT_DOCKER_IMAGE = "vibeharness-sandbox:latest"
DEFAULT_DOCKER_NODE_IMAGE = "vibeharness-sandbox-node:latest"
# 複本大小上限（MB）：單一檔案目標會以所在目錄為工作目錄，可能很大；超過就略過並記原因
# Size cap (MB) of the scratch copy: a single-file target uses its whole directory, which may be large;
# above it the step is skipped with a reason
DEFAULT_MAX_COPY_MB = 200

DEFAULT_MAX_FILES = 50
# 單一原始碼檔案超過此大小就略過（回報為證據缺口）：壓縮過的 bundle 與
# 產生的程式碼無法審查，而且 JS/TS 詞法分析器是逐字元的 Python 迴圈
# A single source file above this size is skipped (reported as an evidence gap): minified bundles and
# generated code are not reviewable, and the JS/TS lexer is a character-by-character Python loop
DEFAULT_MAX_FILE_BYTES = 1_000_000
# 目錄走訪與突變測試複本絕不進入的目錄名稱（再加上任何以 '.' 開頭的名稱）
# Directory names never descended into by the directory walk or mutation scratch copies (plus any name starting with '.')
SKIPPED_DIRS = {"venv", "__pycache__", "node_modules", "dist", "build", "site-packages"}


def is_unsafe_file(path: str, real_root: str) -> bool:
    """目錄走訪與突變測試複本都不讀的檔案：解析後不是一般檔案（FIFO、裝置、懸空連結），或是解析到 `real_root`
    （已 realpath 的目標）之外的連結。後者會把目標之外的內容（例如 /proc/self/environ 裡的金鑰）送給模型或複製進
    沙盒，前者可能永遠讀不完（/dev/zero）。
    A file neither the directory walk nor the mutation scratch copy reads: one that does not resolve to a regular file
    (a FIFO, a device, a dangling link), or a link resolving outside `real_root` (the realpath'd target). The latter
    would send content from outside the target (e.g. the keys in /proc/self/environ) to the models or copy it into
    the sandbox; the former may never finish reading (/dev/zero)."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return True
    except OSError:
        return True
    # 一律核對 realpath 是否仍在 real_root 之內（連同父目錄為外部符號連結的情況一起攔截；#340）
    # Always check that realpath stays inside real_root (catching external ancestor symlinks too; #340)
    real = os.path.realpath(path)
    root = real_root.rstrip(os.sep)
    return not (real == root or real.startswith(root + os.sep))

# 設定檔中缺少的代理會解析為此別名，它沒有模型也沒有金鑰：hybrid 模式
# 會模擬它們，而 live 模式會明確失敗，而不是悄悄地把它們導向某個真實供應商
# Agents missing from the config resolve to this alias, which has no model and no key: hybrid mode
# simulates them and live mode fails loudly, instead of silently routing them to some real provider
UNCONFIGURED_ALIAS = "unconfigured"

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}

# `extra_params` 不得覆寫的 litellm 參數：端點與憑證（會繞過 api_base 的 https 檢查，
# 把目標原始碼送到任意主機）、harness 自己設定的請求內容與重試／逾時控制，以及會讓
# 回應解析失效的 stream。這些都有專用的設定鍵（或由 harness 決定），放進 extra_params 即為 ConfigError。
# litellm parameters `extra_params` must not override: endpoints and credentials (they would bypass
# the https check on api_base and send the target source code to an arbitrary host), the request
# content and the retry / timeout controls the harness sets itself, and stream, which would break
# response parsing. Each has a dedicated setting (or is the harness's call); in extra_params it is a ConfigError.
RESERVED_EXTRA_PARAMS = frozenset({
    "model", "messages", "api_base", "base_url", "api_key", "api_version", "timeout", "request_timeout",
    "num_retries", "max_retries", "fallbacks", "stream", "aws_profile_name", "aws_region_name",
    "aws_access_key_id", "aws_secret_access_key", "aws_session_token", "aws_bedrock_runtime_endpoint",
    "aws_role_name", "aws_web_identity_token", "custom_llm_provider",
    # 輸出 token 上限只能用 max_output_tokens 設定：這些鍵會覆寫它，--estimate 與快取鍵也會看錯上限；
    # extra_query 也能在查詢字串中附加任意參數（例如 API key 或路由參數）
    # The output-token cap is set only through max_output_tokens: these keys would override it, and
    # --estimate and the cache key would see the wrong cap; extra_query could also append arbitrary query parameters
    "max_tokens", "max_completion_tokens", "max_output_tokens", "extra_query",
    # litellm 的罐頭回應鍵：完全不連網就回傳 mock_completion 的假答案，模擬的輸出會被登記成 live 證據
    # litellm's canned-response keys: they return mock_completion's fake answer with no network call at all,
    # so simulated output would be booked as live evidence
    "mock_response", "mock_tool_calls", "mock_timeout", "mock_delay",
    # TLS 驗證只能維持開啟：關掉後 api_base 的 https 檢查就失去意義
    # TLS verification stays on: turning it off would make the https check on api_base meaningless
    "ssl_verify",
    # litellm 其他會改變目的地或憑證的參數（依 litellm 的 completion() 與各 provider 讀取的鍵整理）：
    # 別名式的金鑰與端點、Azure／Vertex／watsonx／OCI／GigaChat 等雲端憑證與專案、代理與部署路由、
    # 可覆寫 Authorization 的標頭，以及自備的 HTTP 用戶端
    # Other litellm parameters that change the destination or the credentials (collected from litellm's
    # completion() and the keys its providers read): alias spellings of the key and the endpoint, Azure / Vertex /
    # watsonx / OCI / GigaChat cloud credentials and projects, proxy and deployment routing, headers that could
    # override Authorization, and a caller-supplied HTTP client
    "apikey", "token", "model_list", "deployment_id", "engine", "organization", "extra_headers", "headers",
    "provider_specific_header", "client", "shared_session", "use_litellm_proxy", "use_xai_oauth",
    "use_psc_endpoint_format", "use_bearer_for_custom_base", "tenant_id", "client_id", "client_secret",
    "azure_ad_token", "azure_ad_token_provider", "azure_username", "azure_password", "azure_scope",
    "vertex_project", "vertex_location", "vertex_credentials", "vertex_ai_project", "vertex_ai_location",
    "vertex_ai_credentials", "vertex_count_tokens_location", "watsonx_project", "watsonx_credentials", "project_id",
    "account_id", "predibase_tenant_id", "gigachat_access_token", "gigachat_auth_url", "gigachat_scope",
    "aws_external_id", "aws_session_name", "aws_session_tags", "aws_sts_endpoint", "aws_bedrock_project_id",
    "aws_bedrock_client", "sagemaker_base_url", "custom_endpoint", "deployment_url", "oci_endpoint_id", "oci_region",
    "oci_key", "oci_key_file", "zen_api_key", "gemini_api_key", "_litellm_internal_model_credentials",
    "litellm_logging_obj", "logger_fn", "proxy_server_request",
    # litellm 的記錄／callback 參數（litellm 1.103 的 StandardCallbackDynamicParams、
    # initialize_dynamic_callback_params 與 Logging 讀取的 kwargs）：它們會把完整的提示與回答（也就是受稽核的原始碼）
    # 轉送給第三方的觀測服務（Langfuse、LangSmith、Datadog、GCS／S3 bucket、Slack webhook……）。
    # metadata／litellm_metadata 也在內：litellm 會從其中讀取同一組 callback 參數（例如 metadata.langfuse_host）
    # litellm's logging / callback parameters (the kwargs litellm 1.103 reads through StandardCallbackDynamicParams,
    # initialize_dynamic_callback_params and Logging): they forward the full prompt and answer (that is, the audited
    # source code) to third-party observability services (Langfuse, LangSmith, Datadog, GCS / S3 buckets, a Slack
    # webhook, ...). metadata / litellm_metadata are included: litellm reads the same callback parameters from them
    # (e.g. metadata.langfuse_host)
    "callbacks", "success_callback", "failure_callback", "_async_success_callback", "_async_failure_callback",
    "litellm_disabled_callbacks", "litellm_trusted_callback_vars", "metadata", "litellm_metadata", "litellm_params",
    "lunary_public_key", "litellm_request_debug", "verbose",
    # 會改寫請求內容或改送到別的模型的參數：litellm 的提示管理（從第三方服務取回提示）、系統提示注入、
    # 模型別名對應、context window 的備援模型、路由與重試策略，以及其他逾時控制
    # Parameters that rewrite the request or reroute it to another model: litellm's prompt management (fetches the
    # prompt from a third-party service), system-prompt injection, model alias mapping, the context-window fallback
    # model, routing and retry policies, and other timeout controls
    "prompt_id", "prompt_variables", "prompt_version", "prompt_environment", "litellm_system_prompt",
    "model_alias_map", "custom_prompt_dict", "context_window_fallback_dict", "routing_strategy", "_router_weights",
    "retry_policy", "retry_strategy", "force_timeout", "client_side_timeout", "azure", "data_residency",
})
# 名單之外的同類鍵（litellm 新版本或少見的 provider）以名稱樣式保留：雲端憑證與觀測服務整合的前綴，以及含有金鑰、
# 密碼、憑證、端點、URL、代理、標頭、callback、webhook、主機或 bucket 字樣的名稱
# Keys of the same kind outside the list (newer litellm versions or rare providers) are reserved by name
# pattern: cloud credential and observability-integration prefixes, and names containing key, secret, password,
# credential, endpoint, URL, proxy, header, callback, webhook, host or bucket parts
_RESERVED_EXTRA_PARAM_RE = re.compile(
    r"^(?:aws|azure|vertex|oci|watsonx|gigachat"
    r"|langfuse|langsmith|gcs|s3|dd|datadog|helicone|lunary|humanloop|arize|posthog|braintrust|slack|newrelic"
    r"|wandb|weave|otel|opik|mlflow|logfire|sentry|phoenix|galileo|athina|literalai|openmeter|greenscale|traceloop|signoz)_"
    r"|callback"
    r"|(?:^|_)(?:api_?key|secret|password|credentials?|endpoint|url|api_base|base_url|proxy|headers?|webhook|host|bucket)(?:$|_)",
    re.IGNORECASE,
)
# 名稱含有 token 的部分另外判斷：access_token、api_token、id_token、token 等都是憑證而保留；只改價格的成本覆寫
# （input_cost_per_token、cache_read_input_token_cost……）不改變目的地，允許
# A `token` name part is judged separately: access_token, api_token, id_token, token and the like are credentials and
# reserved; cost overrides (input_cost_per_token, cache_read_input_token_cost, ...) only change the price, not the
# destination, so they are allowed
_TOKEN_NAME_PART_RE = re.compile(r"(?:^|_)token(?:$|_)", re.IGNORECASE)
_COST_NAME_PART_RE = re.compile(r"(?:^|_)cost(?:$|_)", re.IGNORECASE)
# 名稱含有 key 的部分同樣另外判斷：signoz_ingestion_key（litellm 1.105）、public_key 等都是憑證而保留；只指名快取項目的
# cache_key（prompt_cache_key）不改變目的地，允許
# A `key` name part is judged the same way: signoz_ingestion_key (litellm 1.105), public_key and the like are
# credentials and reserved; cache_key (prompt_cache_key) only names a cache entry, not a destination, so it is allowed
_KEY_NAME_PART_RE = re.compile(r"(?:^|_)key(?:$|_)", re.IGNORECASE)
_CACHE_KEY_NAME_PART_RE = re.compile(r"(?:^|_)cache_key(?:$|_)", re.IGNORECASE)


def _is_reserved_param_name(name: str) -> bool:
    """名稱符合端點／憑證／callback 樣式（不看 RESERVED_EXTRA_PARAMS 名單）。
    The name matches an endpoint / credential / callback pattern (without consulting RESERVED_EXTRA_PARAMS)."""
    if _RESERVED_EXTRA_PARAM_RE.search(name):
        return True
    if _KEY_NAME_PART_RE.search(name) and not _CACHE_KEY_NAME_PART_RE.search(name):
        return True
    return bool(_TOKEN_NAME_PART_RE.search(name)) and not _COST_NAME_PART_RE.search(name)


def is_reserved_extra_param(name: str) -> bool:
    """`extra_params` 不得設定的 litellm 參數：在 RESERVED_EXTRA_PARAMS 裡，或名稱符合端點／憑證／callback 樣式。
    A litellm parameter `extra_params` must not set: listed in RESERVED_EXTRA_PARAMS, or named like an endpoint,
    a credential or a callback."""
    return name in RESERVED_EXTRA_PARAMS or _is_reserved_param_name(name)
# 上面屬於輸出 token 上限的保留鍵；錯誤訊息會指向 max_output_tokens
# The reserved keys above that are the output-token cap; the error message points at max_output_tokens
_TOKEN_CAP_PARAMS = frozenset({"max_tokens", "max_completion_tokens", "max_output_tokens"})


class ConfigError(ValueError):
    """代理設定檔缺少或無法解析時拋出。

    繼承自 ValueError，使防範錯誤設定值的程式碼（與測試）得以繼續運作。
    vibeharness/cli.py 會把它對應到專用的「harness 設定錯誤」結束碼，因此絕不會
    被誤認為針對受稽核目標的 NEEDS_FIXES 判定結果。
    Raised when the agent configuration file is missing or unparseable.

    Subclasses ValueError so code (and tests) that guard against bad config values keeps working.
    vibeharness/cli.py maps this to a dedicated 'harness misconfigured' exit code so it can never be
    mistaken for a NEEDS_FIXES verdict about the audited target.
    """


def _read_discovered_config_text(path: str, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> str:
    """安全讀取自動發現的設定檔：複用 `read_untrusted_bytes` 拒絕 symlink／重新剖析點、FIFO／目錄等非一般檔案與超過
    max_bytes 的檔案（允許硬連結，讓共用物件快取的 checkout 仍可運作）。
    Safely reads a discovered config file via `read_untrusted_bytes`, refusing symlinks / reparse points, non-regular
    files and files above max_bytes (hard links stay allowed for shared-cache checkouts)."""
    raw, problem, exists = read_untrusted_bytes(path, max_bytes, allow_hardlinks=True)
    if not exists:
        raise ConfigError(bi(f"找不到代理設定檔：{path}", f"Agent config not found: {path}"))
    if problem is not None or raw is None:
        zh, en = problem or ("無法讀取", "it is unreadable")
        raise ConfigError(bi(
            f"拒絕讀取自動發現的代理設定檔（{path}）：{zh}；若信任此檔案請改傳 --config",
            f"Refused to read discovered agent config ({path}): {en}; pass --config explicitly if trusted",
        ))
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ConfigError(bi(f"無法讀取代理設定檔（{path}）：{e}",
                             f"Agent config cannot be read ({path}): {e}")) from e


def load_config_file(path: str, *, untrusted: bool = False) -> Dict[str, Any]:
    """讀取並檢查代理設定檔的結構；缺少、無法解析或結構錯誤時拋出 ConfigError。
    Reads an agent config file and checks its structure; raises ConfigError when it is missing, unparseable or malformed."""
    # 缺少或無法解析的設定檔會悄悄地丟掉所有模型／代理對應，因此
    # 以 ConfigError 明確失敗，而不是外洩原始的 FileNotFoundError/YAMLError
    # A missing or unparseable config would silently drop every model/agent mapping, so
    # fail loudly with ConfigError instead of leaking raw FileNotFoundError/YAMLError
    if untrusted:
        raw_text = _read_discovered_config_text(path, DEFAULT_MAX_FILE_BYTES)
        import yaml
        try:
            config = yaml.safe_load(raw_text)
        except yaml.YAMLError as e:
            raise ConfigError(bi(f"代理設定檔不是有效的 YAML（{path}）：{e}",
                                 f"Agent config is not valid YAML ({path}): {e}")) from e
    else:
        if not os.path.exists(path):
            raise ConfigError(bi(f"找不到代理設定檔：{path}", f"Agent config not found: {path}"))
        # 延遲匯入：只匯入常數的模組（擷取器、沙盒）不必載入 yaml
        # Lazy import: modules that only import constants (the extractor, the sandbox) need not load yaml
        import yaml
        try:
            with open(path, "r", encoding="utf-8") as f:
                config = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise ConfigError(bi(f"代理設定檔不是有效的 YAML（{path}）：{e}",
                                 f"Agent config is not valid YAML ({path}): {e}")) from e
        except (OSError, UnicodeDecodeError) as e:
            # 例如把目錄、無法讀取的檔案或二進位檔當成 --config 傳入
            # e.g. a directory, an unreadable file or a binary file passed as --config
            raise ConfigError(bi(f"無法讀取代理設定檔（{path}）：{e}",
                                 f"Agent config cannot be read ({path}): {e}")) from e
    if config is None:
        return {}
    if not isinstance(config, dict):
        raise ConfigError(bi(f"代理設定檔的最上層必須是 YAML 對應表，目前為 {type(config).__name__}（{path}）",
                             f"Agent config must be a YAML mapping at the top level, got {type(config).__name__} ({path})"))
    for section in ("global", "models", "agents"):
        value = config.get(section)
        if value is not None and not isinstance(value, dict):
            raise ConfigError(bi(f"代理設定檔的 '{section}' 區段必須是對應表，目前為 {type(value).__name__}（{path}）",
                                 f"Agent config section '{section}' must be a mapping, got {type(value).__name__} ({path})"))
    # 每個模型與代理項目本身也必須是對應表（或留空）：否則之後的 .get() 會在執行中途當掉
    # Every model and agent entry must itself be a mapping (or empty): otherwise a later .get() crashes mid-run
    for section in ("models", "agents"):
        for name, entry in (config.get(section) or {}).items():
            if entry is not None and not isinstance(entry, dict):
                raise ConfigError(bi(f"{section}.{name} 必須是對應表，目前為 {type(entry).__name__}（{path}）",
                                     f"{section}.{name} must be a mapping, got {type(entry).__name__} ({path})"))
    return config


# 自動發現的設定檔（目前目錄的 ./vibeharness.yaml、./.vibeharness.yaml，沒有以 --config 明確指定）可能來自
# 不可信的 checkout（例如 PR）。它不得設定下列安全敏感的 global 鍵：可執行檔路徑（*_bin，啟動時就會被執行）、
# 沙盒的選擇與 docker／node 設定，以及回應快取（預先放好的快取項目會被當成 live 回答）。除非值與套件內的預設相同
# A discovered config (./vibeharness.yaml or ./.vibeharness.yaml in the current directory, not passed with --config)
# may come from an untrusted checkout (e.g. a PR). It must not set these security-sensitive global keys: executable
# paths (*_bin, run at start-up), the sandbox choice and its docker / node settings, and the response cache
# (pre-planted cache entries would be served as live answers). Unless the value equals the bundled default
_DISCOVERED_SENSITIVE_GLOBAL_KEYS = frozenset({
    "sandbox_provider", "sandbox_node_provider", "cache_dir",
    # 採信哪些宣告文件是操作者的決定，不是目標的（#431，docs/adr/0003）
    # Which declaration documents count is the operator's decision, not the target's (#431, docs/adr/0003)
    "trust_boundary_docs", "tiered_verification",
})
_DISCOVERED_SENSITIVE_GLOBAL_PREFIXES = ("docker_", "node_")
# 套件內的預設設定沒寫、但 harness 有內建預設值的鍵 ／ keys the bundled config omits but the harness defaults
_BUILTIN_GLOBAL_DEFAULTS: Dict[str, Any] = {"docker_bin": "docker", "node_bin": "node", "sandbox_provider": "local_subprocess"}
# 除了預設值以外也允許的值：改用 docker 沙盒只會更嚴格（映像與 docker_bin 仍必須是預設值）
# Values allowed besides the default: switching to the docker sandbox only makes it stricter (the image and
# docker_bin must still be the defaults)
_DISCOVERED_ALLOWED_GLOBAL_VALUES: Dict[str, Any] = {
    "sandbox_provider": ("local_subprocess", "docker"), "sandbox_node_provider": ("local_subprocess", "docker"),
}
# models.<alias> 裡決定目的地或憑證的鍵：端點、金鑰環境變數、AWS 設定檔／區域，以及原樣傳給 litellm 的 extra_params
# Keys of models.<alias> that decide the destination or the credentials: the endpoint, the key's environment
# variable, the AWS profile / region, and extra_params, which is passed straight to litellm
_DISCOVERED_SENSITIVE_MODEL_KEYS = frozenset({"api_base", "base_url", "api_key_env", "aws_profile_name", "aws_region_name",
                                              "extra_params", "verifier_json_schema", "classification_batch_size",
                                              "classification_tokens_per_test", "classification_p95_tokens_per_test",
                                              "classification_concurrency", "calibration_backend", "classification_recovery_effort"})
# models.<alias> 裡決定「送到哪個模型」的鍵：litellm 的模型字串本身就帶供應商路由（例如 openai/...），換掉它就能把
# 套件內設定的金鑰送到另一家供應商，所以自動發現的設定檔只能沿用同一別名的內建值
# Keys of models.<alias> that decide which model is called: a litellm model string carries the provider routing itself
# (e.g. openai/...), so swapping it could send a bundled key to another provider; a discovered config may only keep
# the bundled value of the same alias
_DISCOVERED_PINNED_MODEL_KEYS = frozenset({"model", "fallback_model"})
# 先前版本內建設定曾經使用過、但目前版本已換掉的 models.<alias> 值（依每個 v* tag 的
# vibeharness/config/agents_config.yaml 與舊路徑 config/agents_config.yaml 整理；tests/test_r5_gateway_harness.py 會
# 逐一比對每個 tag）。自動發現的設定檔若是舊版 --init-config 寫出的覆本，同一別名的這些值也接受：它們都曾是內建值，
# 不會把金鑰送到別家供應商；新版本換掉內建模型字串時，請把舊值加進這裡
# models.<alias> values a previous release's bundled config used and the current one has replaced (collected from
# vibeharness/config/agents_config.yaml, and the old path config/agents_config.yaml, at every v* tag;
# tests/test_r5_gateway_harness.py checks each tag). A discovered config that is a copy written by an older
# --init-config may keep these values for the same alias: each was a bundled value, so none sends a key to another
# provider. When a release replaces a bundled model string, add the old value here
_PREVIOUS_BUNDLED_MODELS: Dict[str, Dict[str, FrozenSet[str]]] = {
    "claude": {"model": frozenset({"claude-sonnet-5"})},  # v0.1.0 至 v0.2.0 的內建值 ／ bundled in v0.1.0 to v0.2.0
}
# 會增加花費的 global 數值上限：自動發現的設定檔只能把它們調低（或保持內建值），不能調高。值為 null 或省略時
# 採用 harness 的預設值；這些鍵的 0 也代表預設值（max_model_calls 的 0／null 是不限制）
# Global numeric limits that raise spend: a discovered config may only lower them (or keep the bundled value), never
# raise them. null or omitted means the harness default; for these keys 0 means the default too (0 / null is
# unlimited for max_model_calls)
_DISCOVERED_COST_LIMIT_KEYS = (
    "max_model_calls", "max_concurrent_calls", "max_output_tokens", "retry_invalid_output", "max_retries",
    "max_files", "max_file_bytes", "timeout_seconds", "sandbox_memory_mb", "sandbox_timeout_seconds",
    "per_test_timeout_seconds", "mutation_max_mutants", "mutation_max_copy_mb", "mutation_timeout_seconds",
    "sandbox_max_copy_mb",
)
_ZERO_MEANS_DEFAULT_KEYS = frozenset({
    "max_model_calls", "max_concurrent_calls", "max_files", "max_file_bytes",
    "sandbox_timeout_seconds", "per_test_timeout_seconds", "mutation_max_copy_mb", "sandbox_max_copy_mb",
})
# 每個 whitebox_reviewer_* 代理都會審查每個符號，新增一個就多一整輪付費呼叫；其 name 與 focus 會直接拼入系統提示詞，
# 自動發現的設定檔只能沿用同一代理的內建值（或省略／設為 null）；驗證者則依模型別名去重，數量有上限
# Every whitebox_reviewer_* agent reviews every symbol, so a new one adds a whole round of paid calls, and its name
# and focus are interpolated straight into its system prompt, so a discovered config may only keep the bundled values
# of that agent (or omit / null them); verifiers are de-duplicated per model alias, so their number is bounded
_DISCOVERED_REVIEWER_PREFIX = "whitebox_reviewer_"
_DISCOVERED_PINNED_REVIEWER_KEYS = frozenset({"name", "focus"})


def _builtin_cost_default(key: str) -> Optional[int]:
    """`_DISCOVERED_COST_LIMIT_KEYS` 的 harness 內建預設值；None 表示不限制。
    The harness's built-in default for a `_DISCOVERED_COST_LIMIT_KEYS` key; None means unlimited."""
    defaults: Dict[str, Optional[int]] = {
        "max_model_calls": None, "max_concurrent_calls": DEFAULT_MAX_CONCURRENT_CALLS,
        "max_output_tokens": DEFAULT_MAX_OUTPUT_TOKENS, "retry_invalid_output": DEFAULT_RETRY_INVALID_OUTPUT,
        "max_retries": DEFAULT_MAX_RETRIES, "max_files": DEFAULT_MAX_FILES, "max_file_bytes": DEFAULT_MAX_FILE_BYTES,
        "timeout_seconds": DEFAULT_TIMEOUT_SECONDS, "sandbox_memory_mb": DEFAULT_SANDBOX_MEMORY_MB,
        "sandbox_timeout_seconds": DEFAULT_SANDBOX_TIMEOUT_SECONDS,
        "per_test_timeout_seconds": DEFAULT_PER_TEST_TIMEOUT_SECONDS,
        "mutation_max_mutants": DEFAULT_MUTATION_MAX_MUTANTS, "mutation_max_copy_mb": DEFAULT_MAX_COPY_MB,
        "mutation_timeout_seconds": DEFAULT_PER_TEST_TIMEOUT_SECONDS, "sandbox_max_copy_mb": DEFAULT_MAX_COPY_MB,
    }
    return defaults[key]


def _effective_cost_limit(key: str, value: Any) -> Any:
    """設定值實際代表的上限：null（以及 _ZERO_MEANS_DEFAULT_KEYS 的 0）換成內建預設值；None 表示不限制。
    sandbox_memory_mb 的 0 代表停用記憶體上限（即 None）。非數值原樣回傳，由啟動時的驗證回報。
    The limit a setting actually means: null (and 0 for _ZERO_MEANS_DEFAULT_KEYS) becomes the built-in default;
    None means unlimited, and 0 for sandbox_memory_mb disables the memory cap (None). A non-number is returned as is."""
    if key == "sandbox_memory_mb" and value == 0 and not isinstance(value, bool):
        return None
    if value is None or (value == 0 and not isinstance(value, bool) and key in _ZERO_MEANS_DEFAULT_KEYS):
        return _builtin_cost_default(key)
    return value


def _raises_limit(value: Any, reference: Any) -> bool:
    """`value` 比 `reference` 寬鬆（None 表示不限制）；非數值不在這裡判斷，交給啟動時的驗證。
    `value` is looser than `reference` (None means unlimited); non-numbers are left to the start-up validation."""
    if reference is None:
        return False
    if value is None:
        return True
    numeric = (int, float)
    if isinstance(value, bool) or not isinstance(value, numeric) or isinstance(reference, bool) or not isinstance(reference, numeric):
        return False
    return value > reference


def _is_sensitive_global_key(key: str) -> bool:
    """自動發現的設定檔不得自訂的 global 鍵 ／ A global key a discovered config must not customize."""
    return key in _DISCOVERED_SENSITIVE_GLOBAL_KEYS or key.endswith("_bin") or key.startswith(_DISCOVERED_SENSITIVE_GLOBAL_PREFIXES)


def _is_sensitive_model_key(key: str) -> bool:
    """自動發現的設定檔不得自訂的 models.<alias> 鍵 ／ A models.<alias> key a discovered config must not customize."""
    return key in _DISCOVERED_SENSITIVE_MODEL_KEYS or _is_reserved_param_name(key)


def discovered_config_violations(config: Dict[str, Any], reference: Dict[str, Any]) -> List[str]:
    """自動發現的 `config` 中設定了安全敏感鍵的位置（例如 "global.docker_bin"），依序排列；空清單表示可以採用。
    與 `reference`（套件內的預設設定）相同的值、null 以及省略都允許，所以 --init-config 寫出的覆本照樣可用。
    models 區段只能使用預設設定裡已有的別名（新別名記為 "models.<alias>"）；每個別名的 model、fallback_model、
    api_key_env 與端點鍵都必須與預設設定中「同一個別名」的值相同，或是先前版本內建設定的同一別名值
    （_PREVIOUS_BUNDLED_MODELS；不能把 ANTHROPIC_API_KEY 接到別的供應商）。agent 仍可在內建別名之間重新指派，
    但不能新增 whitebox_reviewer_* 代理，也不能自訂其 name 或 focus。花費相關的設定只能調低：execution_mode 不能是 live，
    _DISCOVERED_COST_LIMIT_KEYS 與 models.<alias>.max_output_tokens 的實際值（省略或 null 即 harness 預設值）不能高於預設設定。
    The places where the discovered `config` sets a security-sensitive key (e.g. "global.docker_bin"), sorted;
    an empty list means the config may be used. A value equal to `reference` (the bundled default), null and
    omission are allowed, so a copy written by --init-config still works. The models section may only use aliases
    the default config has (a new alias is reported as "models.<alias>"); each alias's model, fallback_model,
    api_key_env and endpoint keys must equal the default config's value for the same alias, or a previous release's
    bundled value for that alias (_PREVIOUS_BUNDLED_MODELS; so ANTHROPIC_API_KEY cannot be wired to another
    provider). Agents may still be reassigned among the bundled aliases, but no whitebox_reviewer_* agent may be
    added and its name and focus may not be customized. Cost-related settings may only be lowered: execution_mode must
    not be live, and neither the _DISCOVERED_COST_LIMIT_KEYS nor models.<alias>.max_output_tokens may exceed the default
    config in effect (omitted or null means the harness default)."""
    problems: List[str] = []
    ref_global = reference.get("global") or {}
    cfg_global = config.get("global") or {}
    for key, value in cfg_global.items():
        key = str(key)
        if key == "execution_mode":
            # 只能維持內建模式或改成 mock：live 在缺金鑰或呼叫失敗時也不會退回模擬，只會繼續付費呼叫或失敗
            # Only the bundled mode or mock: live never falls back to simulation, it keeps making paid calls or fails
            if value is not None and value != ref_global.get(key) and value != "mock":
                problems.append(f"global.{key}")
            continue
        if key == "mutation_testing":
            # 不可信的探索設定檔不得開啟突變測試（會倍增沙盒執行次數）；維持內建值、false 或 null 仍允許
            # An untrusted discovered config may not turn mutation_testing on; false, null or matching reference stays allowed
            if value is True and not bool(ref_global.get(key)):
                problems.append(f"global.{key}")
            continue
        if key == "mutation_min_score":
            continue
        if key in _DISCOVERED_COST_LIMIT_KEYS:
            continue
        if value is None or not _is_sensitive_global_key(key):
            continue
        if value != ref_global.get(key, _BUILTIN_GLOBAL_DEFAULTS.get(key)) and value not in _DISCOVERED_ALLOWED_GLOBAL_VALUES.get(key, ()):
            problems.append(f"global.{key}")
    # 自動發現的設定檔是整份取代內建設定（不會合併），所以省略的上限代表 harness 預設值，也要比較
    # A discovered config replaces the bundled one as a whole (no merge), so an omitted limit means the harness
    # default and is compared too
    for key in _DISCOVERED_COST_LIMIT_KEYS:
        if _raises_limit(_effective_cost_limit(key, cfg_global.get(key)), _effective_cost_limit(key, ref_global.get(key))):
            problems.append(f"global.{key}")
    cfg_min_score = DEFAULT_MUTATION_MIN_SCORE if cfg_global.get("mutation_min_score") is None else cfg_global.get("mutation_min_score")
    ref_min_score = DEFAULT_MUTATION_MIN_SCORE if ref_global.get("mutation_min_score") is None else ref_global.get("mutation_min_score")
    if (isinstance(cfg_min_score, (int, float)) and not isinstance(cfg_min_score, bool)
            and isinstance(ref_min_score, (int, float)) and not isinstance(ref_min_score, bool)
            and math.isfinite(cfg_min_score) and cfg_min_score < ref_min_score):
        problems.append("global.mutation_min_score")
    ref_models = reference.get("models") or {}
    cfg_output_cap = _effective_cost_limit("max_output_tokens", cfg_global.get("max_output_tokens"))
    ref_output_cap = _effective_cost_limit("max_output_tokens", ref_global.get("max_output_tokens"))
    for alias, info in (config.get("models") or {}).items():
        if alias not in ref_models:
            problems.append(f"models.{alias}")
            continue
        ref_info = ref_models.get(alias) or {}
        previous = _PREVIOUS_BUNDLED_MODELS.get(str(alias), {})
        # 逐模型的上限省略時跟隨 global；不論是否明寫都與預設設定中同一別名的實際上限比較（#340）
        # A per-model cap that is omitted follows global; compare effective cap unconditionally (#340)
        raw_cap = (info or {}).get("max_output_tokens")
        ref_cap = ref_output_cap if ref_info.get("max_output_tokens") is None else ref_info.get("max_output_tokens")
        if _raises_limit(cfg_output_cap if raw_cap is None else raw_cap, ref_cap):
            problems.append(f"models.{alias}.max_output_tokens")
        for key, value in (info or {}).items():
            key = str(key)
            if key == "max_output_tokens":
                continue
            if value is None or not (key in _DISCOVERED_PINNED_MODEL_KEYS or _is_sensitive_model_key(key)):
                continue
            if value == ref_info.get(key) or (isinstance(value, str) and value in previous.get(key, frozenset())):
                continue
            problems.append(f"models.{alias}.{key}")
    ref_agents = reference.get("agents") or {}
    for agent_id, meta in (config.get("agents") or {}).items():
        if not str(agent_id).startswith(_DISCOVERED_REVIEWER_PREFIX):
            continue
        if agent_id not in ref_agents:
            problems.append(f"agents.{agent_id}")
            continue
        ref_meta = ref_agents.get(agent_id) or {}
        if isinstance(meta, dict):
            for key, value in meta.items():
                key = str(key)
                if value is not None and key in _DISCOVERED_PINNED_REVIEWER_KEYS and value != ref_meta.get(key):
                    problems.append(f"agents.{agent_id}.{key}")
    return sorted(problems)


def check_discovered_config(path: str, reference_path: str = DEFAULT_CONFIG_PATH) -> None:
    """自動發現的設定檔設定了安全敏感鍵時拋出 ConfigError（CLI 以 exit 5 結束），訊息列出那些鍵並說明：
    信任這個檔案就以 --config 明確指定；若是其他版本寫出的覆本，就以 --init-config --force 重新產生。
    Raises ConfigError (the CLI exits 5) when a discovered config sets a security-sensitive key; the message
    names those keys and says to pass the file explicitly with --config if it is trusted, or to regenerate it with
    --init-config --force if another version wrote it."""
    problems = discovered_config_violations(load_config_file(path, untrusted=True), load_config_file(reference_path))
    if problems:
        raise ConfigError(_discovered_config_message(path, problems))


def _discovered_config_message(path: str, problems: List[str]) -> str:
    """列出安全敏感鍵並說明如何處理 ／ Names the security-sensitive keys and says what to do about them."""
    names = ", ".join(problems)
    return bi(
        f"自動發現的設定檔 {path} 設定了安全敏感的鍵：{names}。自動發現的設定檔可能來自不可信的 checkout，"
        "不得設定可執行檔路徑、沙盒／docker／node 設定、回應快取、新的模型別名或 whitebox_reviewer_* 代理、"
        "模型的 model／fallback_model、端點、金鑰環境變數與 extra_params（必須與內建設定的同一別名相同），"
        "也不得調高花費（execution_mode: live，或高於內建值的 max_model_calls、max_concurrent_calls、max_output_tokens、"
        "retry_invalid_output、max_retries、max_files、max_file_bytes）。"
        "這個檔案是較舊或較新版本的 VibeHarness 寫出的嗎？如果信任這個檔案，請以 "
        f"--config {path} 明確指定；否則請以 vibeharness --init-config {path} --force 重新產生",
        f"the discovered config {path} sets security-sensitive key(s): {names}. A discovered config may come "
        "from an untrusted checkout, so it must not set executable paths, sandbox / docker / node settings, the "
        "response cache, new model aliases or whitebox_reviewer_* agents, or a model's model / fallback_model, "
        "endpoint, key environment variable or extra_params (they must equal the bundled config's same alias), "
        "and it must not raise spend (execution_mode: live, or max_model_calls, max_concurrent_calls, "
        "max_output_tokens, retry_invalid_output, max_retries, max_files or max_file_bytes above the bundled "
        "value). Was this file written by an older or newer VibeHarness version? If you trust this file, pass "
        f"it explicitly with --config {path}; otherwise regenerate it with vibeharness --init-config {path} --force",
    )


def relative_executable_warnings(config: Dict[str, Any]) -> List[str]:
    """global.*_bin 是相對路徑（含目錄分隔字元但不是絕對路徑，例如 ./node）時的警告：它會相對於目前目錄
    （通常是受稽核的 checkout）解析並在啟動時執行。請用絕對路徑，或在 PATH 上解析的裸名稱。
    Warnings for a global.*_bin that is a relative path (has a directory separator but is not absolute, e.g.
    ./node): it resolves against the current directory (usually the audited checkout) and runs at start-up.
    Use an absolute path, or a bare name resolved on PATH."""
    warnings: List[str] = []
    for key, value in sorted((config.get("global") or {}).items(), key=lambda kv: str(kv[0])):
        if not str(key).endswith("_bin") or not isinstance(value, str):
            continue
        has_sep = "/" in value or (os.sep in value) or bool(os.altsep and os.altsep in value)
        if has_sep and not os.path.isabs(value):
            warnings.append(bi(
                f"global.{key} 是相對路徑 {value!r}：它相對於目前目錄解析並會被執行；請改用絕對路徑或 PATH 上的名稱",
                f"global.{key} is a relative path {value!r}: it resolves against the current directory and is "
                "executed; use an absolute path or a name on PATH",
            ))
    return warnings


# 設定檔裡 harness 認得的鍵；其他的鍵沒有任何作用，多半是拼錯（`max_filez`），所以啟動時印出警告
# The keys of the config file the harness knows; any other key has no effect and is most likely a typo (`max_filez`),
# so a warning is printed at start-up
KNOWN_TOP_LEVEL_KEYS = frozenset({"global", "models", "agents"})
KNOWN_GLOBAL_KEYS = frozenset({
    "cache_dir", "docker_bin", "docker_cpus", "docker_image", "docker_memory", "docker_network", "docker_node_image",
    "docker_pids_limit", "exclude", "execution_mode", "include", "max_concurrent_calls", "max_file_bytes", "max_files",
    "max_model_calls", "max_output_tokens", "max_retries", "mutation_max_copy_mb", "mutation_max_mutants",
    "mutation_min_score", "mutation_testing", "mutation_timeout_seconds", "node_bin", "per_test_timeout_seconds",
    "python_paths", "retry_invalid_output", "sandbox_max_copy_mb", "sandbox_memory_mb", "sandbox_node_provider", "sandbox_provider",
    "sandbox_timeout_seconds",
    "timeout_seconds", "trust_boundary_docs", "tiered_verification",
})
KNOWN_MODEL_KEYS = frozenset({
    "model", "fallback_model", "provider", "api_key_env", "api_base", "base_url", "aws_profile_name", "aws_region_name",
    "extra_params", "max_output_tokens", "price_per_million_input", "price_per_million_output", "send_temperature",
    "verifier_json_schema", "classification_batch_size", "classification_tokens_per_test",
    "classification_p95_tokens_per_test", "classification_concurrency", "calibration_backend", "classification_recovery_effort",
})
KNOWN_AGENT_KEYS = frozenset({"model_alias", "name", "focus", "role", "temperature"})


def sends_temperature(model_info: Mapping[str, Any]) -> bool:
    """這個別名的呼叫會不會帶 temperature：只有 `send_temperature: false` 不帶（#429）。請求參數、快取鍵與啟動時的
    檢查都用這一個判斷，三處不會各說各話。
    Whether this alias's calls carry temperature: only `send_temperature: false` leaves it out (#429). The request
    params, the cache key and the start-up check all use this one test, so they cannot disagree."""
    return model_info.get("send_temperature") is not False


def unknown_key_warnings(config: Mapping[str, Any]) -> List[str]:
    """設定檔中 harness 不認得的鍵（最上層、global、每個 models.<alias> 與 agents.<id>），每個一則警告，依路徑排序。
    One warning per key the harness does not know (top level, global, each models.<alias> and agents.<id>), sorted
    by path."""
    unknown: List[str] = [str(k) for k in config if k not in KNOWN_TOP_LEVEL_KEYS]
    unknown += [f"global.{k}" for k in (config.get("global") or {}) if k not in KNOWN_GLOBAL_KEYS]
    for section, known in (("models", KNOWN_MODEL_KEYS), ("agents", KNOWN_AGENT_KEYS)):
        for name, entry in (config.get(section) or {}).items():
            unknown += [f"{section}.{name}.{k}" for k in (entry or {}) if k not in known]
    return [bi(f"設定檔中未知的鍵 {key}：它沒有任何作用（拼錯了嗎？）",
               f"Unknown config key {key}: it has no effect (a typo?)") for key in sorted(unknown)]


# --- 唯讀的 models／agents ／ read-only models / agents --------------------------------------------

def _read_only(*args: Any, **kwargs: Any) -> NoReturn:
    raise TypeError(bi("設定在載入後是唯讀的", "settings are read-only once loaded"))


class FrozenDict(dict):
    """載入後不可修改的 dict：與 dict 同型（json.dumps、isinstance(x, dict)、**展開都照常），但任何修改都是 TypeError。
    A dict that cannot be changed once loaded: the same type as dict (json.dumps, isinstance(x, dict) and ** unpacking
    keep working), but any change is a TypeError."""
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _read_only  # type: ignore[assignment]

    def __reduce__(self) -> Tuple[Any, ...]:
        return (FrozenDict, (dict(self),))


class FrozenList(list):
    """載入後不可修改的 list（例如 extra_params 裡的 stop 序列）／ A list that cannot be changed once loaded (e.g. stop
    sequences in extra_params)."""
    __setitem__ = __delitem__ = __iadd__ = __imul__ = append = extend = insert = pop = remove = clear = sort = reverse = _read_only  # type: ignore[assignment]

    def __reduce__(self) -> Tuple[Any, ...]:
        return (FrozenList, (list(self),))


def freeze(value: Any) -> Any:
    """把巢狀的 dict／list 換成唯讀版本 ／ Replaces nested dicts / lists with read-only versions."""
    if isinstance(value, dict):
        return FrozenDict({k: freeze(v) for k, v in value.items()})
    if isinstance(value, list):
        return FrozenList(freeze(v) for v in value)
    return value


# --- 驗證規則 ／ validation rules -------------------------------------------------------------------

def positive_int(value: Any, key: str) -> Optional[int]:
    """選用的正整數設定；None/0 表示「未設定」。
    An optional positive integer setting; None/0 mean "not set"."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ConfigError(bi(f"global.{key} 必須是非負整數，目前為 {value!r}",
                             f"global.{key} must be a non-negative integer, got {value!r}"))
    return None if value == 0 else value


def number(value: Any, key: str, minimum: float, maximum: Optional[float] = None, integer: bool = False) -> None:
    # NaN 與任何上下限比較都是 False、Inf 在沒有上限時也過得去：兩者都不是有限的數值，一律拒絕（YAML 的 .nan／.inf）
    # NaN compares False against any bound and Inf passes when there is no maximum: neither is a finite number, so
    # both are refused (YAML .nan / .inf)
    ok = isinstance(value, (int, float)) and not isinstance(value, bool) and (not integer or isinstance(value, int)) \
        and math.isfinite(value)
    if not ok or value < minimum or (maximum is not None and value > maximum):
        kind = "an integer" if integer else "a number"
        kind_zh = "整數" if integer else "數值"
        bounds = f">= {minimum}" if maximum is None else f"between {minimum} and {maximum}"
        bounds_zh = f">= {minimum}" if maximum is None else f"介於 {minimum} 與 {maximum} 之間"
        raise ConfigError(bi(f"{key} 必須是 {bounds_zh} 的{kind_zh}，目前為 {value!r}",
                             f"{key} must be {kind} {bounds}, got {value!r}"))


def _setting_or_default(global_cfg: Mapping[str, Any], key: str, default: Any) -> Any:
    """`global.<key>`；省略或為 null 時是 `default`（與其他鍵一致，null 保留預設值）。
    `global.<key>`; `default` when it is omitted or null (like the other keys, null keeps the default)."""
    value = global_cfg.get(key)
    return default if value is None else value


def prepare_cache_dir(path: str) -> str:
    """回應快取目錄的絕對路徑（不存在時會建立）；無法建立或不可寫入時是 ConfigError。該目錄存放原始的模型回答，
    其中可能引用受稽核的程式碼：請把它當成報告一樣看待。
    The response cache directory's absolute path (created if missing); a ConfigError when it cannot be created or
    written. The directory holds raw model answers, which can quote the audited code: treat it like the reports."""
    target = os.path.abspath(path)
    try:
        os.makedirs(target, exist_ok=True)
    except OSError as e:
        raise ConfigError(bi(f"cache_dir {path!r} 無法建立：{e}", f"cache_dir {path!r} cannot be created: {e}")) from e
    if not os.access(target, os.W_OK):
        raise ConfigError(bi(f"cache_dir {path!r} 不可寫入", f"cache_dir {path!r} is not writable"))
    return target


def check_cache_dir_location(cache_dir: Optional[str], target: str) -> None:
    """回應快取目錄不可位於受稽核的目標之內，在 GitHub Actions 上也不可位於 GITHUB_WORKSPACE（PR 的 checkout）之內，
    否則是 ConfigError：快取命中的回答會被當成線上回答使用、閘門不記任何缺口，所以目標或 PR 一起提交的快取檔
    就能偽造每一個模型回答。
    The response cache directory must not lie inside the audited target, nor on GitHub Actions inside
    GITHUB_WORKSPACE (the PR's checkout), else a ConfigError: a cache hit is used as a live answer with no gap, so
    cache files committed with the target or the PR could forge every model answer."""
    if not cache_dir:
        return
    cache = os.path.realpath(cache_dir)
    roots = [("target", os.path.realpath(target))]
    workspace = os.environ.get("GITHUB_WORKSPACE")
    if os.environ.get("GITHUB_ACTIONS") == "true" and workspace:
        roots.append(("GITHUB_WORKSPACE", os.path.realpath(workspace)))
    for label, root in roots:
        if cache == root or cache.startswith(root.rstrip(os.sep) + os.sep):
            raise ConfigError(bi(
                f"cache_dir {cache_dir!r} 位於 {label}（{root}）之內：那裡的檔案可能來自受稽核的程式碼，"
                "請改用目標之外的目錄（GitHub Actions 上用 $RUNNER_TEMP）",
                f"cache_dir {cache_dir!r} is inside the {label} ({root}): files there may come from the audited "
                "code; use a directory outside the target ($RUNNER_TEMP on GitHub Actions)"))


# --- 設定 ／ Settings --------------------------------------------------------------------------------

Origin = Literal["explicit", "discovered", "bundled"]


@dataclass(frozen=True)
class Overrides:
    """CLI 旗標的值，CLI 已依自己的規則檢查過；None 表示沒有給這個旗標。
    The CLI flags' values, already checked by the CLI's own rules; None means the flag was not given."""
    execution_mode: Optional[str] = None
    max_files: Optional[int] = None
    max_model_calls: Optional[int] = None  # 0 表示不限制 ／ 0 means unlimited
    mutation_testing: Optional[bool] = None
    mutation_max_mutants: Optional[int] = None
    include: Optional[Tuple[str, ...]] = None
    exclude: Optional[Tuple[str, ...]] = None
    changed_since: Optional[str] = None
    cache_dir: Optional[str] = None
    cache_only: bool = False
    sandbox_provider: Optional[str] = None


@dataclass(frozen=True)
class GatewaySettings:
    execution_mode: str
    max_model_calls: Optional[int]  # None 表示不限制 ／ None means unlimited
    max_concurrent_calls: int
    retry_invalid_output: int
    timeout_seconds: float
    max_retries: int
    max_output_tokens: int
    cache_dir: Optional[str]
    cache_only: bool
    models: Mapping[str, Any]  # 唯讀，形狀與設定檔相同 ／ read-only, the same shape as the config file
    agents: Mapping[str, Any]

    tiered_verification: bool = False
    schema_verifiers: FrozenSet[str] = frozenset()

    def alias_for(self, agent_id: str) -> str:
        """代理的模型別名；沒有 model_alias（或為 null）的代理是 UNCONFIGURED_ALIAS（hybrid 模擬、live 失敗）。
        The agent's model alias; an agent without a model_alias (or a null one) is UNCONFIGURED_ALIAS (simulated in
        hybrid, a failure in live)."""
        meta = self.agents.get(agent_id)
        alias = meta.get("model_alias") if isinstance(meta, dict) else None
        return str(alias or UNCONFIGURED_ALIAS)

    def model_for(self, alias: str) -> str:
        """別名實際呼叫的模型（`models.<alias>.model`）；沒有這個別名或沒有模型字串時就是別名本身。兩個指向同一個
        模型的別名是同一個模型：多樣性與「不裁決自家發現」都依它判斷，而不是依別名。
        The model an alias actually calls (`models.<alias>.model`); the alias itself when there is no such alias or no
        model string. Two aliases pointing at one model are one model: diversity and "never rule on your own finding"
        go by it, not by the alias."""
        info = self.models.get(alias)
        model = info.get("model") if isinstance(info, dict) else None
        return model if isinstance(model, str) and model.strip() else alias

    def distinct_model_labels(self, aliases: Sequence[str]) -> List[str]:
        """每個不同的模型一個標籤（已排序）：指向同一模型的別名以 "/" 併成一個，例如 "claude/claude_alt"。
        One label per distinct model (sorted): aliases pointing at the same model join with "/", e.g.
        "claude/claude_alt"."""
        groups: Dict[str, List[str]] = {}
        for alias in dict.fromkeys(aliases):
            groups.setdefault(self.model_for(alias), []).append(alias)
        return sorted("/".join(sorted(group)) for group in groups.values())


@dataclass(frozen=True)
class DockerSettings:
    """只在任一沙盒用 docker 時才驗證；否則是預設值 ／ Validated only when either sandbox uses docker; otherwise the defaults."""
    pids_limit: int = DEFAULT_DOCKER_PIDS_LIMIT
    network: str = "none"
    memory: str = "1g"
    cpus: str = "2"
    bin: str = "docker"
    image: str = DEFAULT_DOCKER_IMAGE


@dataclass(frozen=True)
class SandboxSettings:
    provider: str
    timeout: int
    per_test_timeout: int
    memory_mb: int  # 0 表示停用上限 ／ 0 disables the cap
    docker: DockerSettings = field(default_factory=DockerSettings)
    # 本機沙盒的目標副本上限（MB），稽核開始前檢查（#351） ／ the local sandboxes' target-copy cap (MB), checked before the audit (#351)
    max_copy_mb: int = DEFAULT_MAX_COPY_MB
    # global.python_paths（#374）：相對於工作目錄、以 / 分隔的正規化目錄；在目錄內、存在與否在稽核開始前檢查
    # global.python_paths (#374): directories relative to the work directory, normalized with / separators; whether
    # they lie inside it and exist is checked before the audit
    python_paths: Tuple[str, ...] = ()


@dataclass(frozen=True)
class NodeSettings:
    provider: str
    node_bin: str
    image: str


@dataclass(frozen=True)
class MutationSettings:
    enabled: bool
    max_mutants: int
    timeout: int
    min_score: float
    max_copy_mb: int


# global.trust_boundary_docs 的預設（#431） ／ The default global.trust_boundary_docs (#431)
DEFAULT_TRUST_BOUNDARY_DOCS: Tuple[str, ...] = ("SECURITY.md",)


@dataclass(frozen=True)
class ScopeSettings:
    max_files: int
    max_file_bytes: int
    include: Tuple[str, ...] = ()
    exclude: Tuple[str, ...] = ()
    changed_since: Optional[str] = None
    # 來自自動發現設定檔且未經 CLI 覆寫的篩選樣式；實際排除檔案時記為證據缺口
    # Filter patterns from a discovered config not overridden on the CLI; recorded as an evidence gap when they exclude files
    untrusted_include: bool = False
    untrusted_exclude: bool = False
    # global.trust_boundary_docs（#431，docs/adr/0003）：操作者指定的宣告文件，相對於目標、以 / 分隔正規化
    # global.trust_boundary_docs (#431, docs/adr/0003): the declaration documents the operator names, relative to the
    # target and normalized with / separators
    trust_boundary_docs: Tuple[str, ...] = DEFAULT_TRUST_BOUNDARY_DOCS

    def trusted_baseline(self) -> Optional[Tuple[Tuple[str, ...], Tuple[str, ...]]]:
        """有來自自動發現設定檔且未經 CLI 覆寫的篩選樣式時，回傳受信任的 (include, exclude) 基準；否則為 None。
        The trusted (include, exclude) baseline when an un-overridden discovered filter is active; None otherwise."""
        if not (self.untrusted_include or self.untrusted_exclude):
            return None
        return (() if self.untrusted_include else self.include,
                () if self.untrusted_exclude else self.exclude)


@dataclass(frozen=True)
class Settings:
    path: str
    origin: Origin
    gateway: GatewaySettings
    sandbox: SandboxSettings
    node: NodeSettings
    mutation: MutationSettings
    scope: ScopeSettings
    warnings: Tuple[str, ...] = ()
    # 回報用的值來源：目前只有 mutation_testing（RunMetadata.mutation_source）
    # Where a reported value came from: for now only mutation_testing (RunMetadata.mutation_source)
    sources: Mapping[str, str] = field(default_factory=dict)


def load_settings(path: str, *, origin: Origin, overrides: Optional[Overrides] = None,
                  reference_path: str = DEFAULT_CONFIG_PATH, prepare_cache: bool = True) -> Settings:
    """載入並驗證設定檔，套用 CLI 覆寫值。錯誤一律是 ConfigError（CLI 以 exit 5 結束）。各鍵依過去啟動時的順序驗證
    （閘道，然後是沙盒、Node、突變測試與檔案上限），所以同一個檔案裡有多個錯誤時，最先回報的錯誤不變。
    `discovered` 的設定檔先與 `reference_path`（內建設定檔）比較，見 discovered_config_violations。
    Loads and validates a config file and applies the CLI overrides. Every error is a ConfigError (the CLI exits 5).
    Keys are validated in the former start-up order (the gateway, then the sandbox, Node, mutation testing and the
    file limits), so the first error reported for a file with several problems is unchanged. A `discovered` config is
    first compared with `reference_path` (the bundled config), see discovered_config_violations."""
    overrides = overrides or Overrides()
    config = load_config_file(path, untrusted=(origin == "discovered"))
    if origin == "discovered":
        _raise_discovered_violations(path, discovered_config_violations(config, load_config_file(reference_path)))
    warnings = tuple(relative_executable_warnings(config)) + tuple(unknown_key_warnings(config))
    # 空的 `global:` 會載入成 None：當成空對應表 ／ An empty `global:` loads as None: treat it as an empty mapping
    g: Dict[str, Any] = config.get("global") or {}
    models: Dict[str, Any] = config.get("models") or {}
    agents: Dict[str, Any] = config.get("agents") or {}

    gateway = _gateway_settings(g, models, agents, overrides)
    sandbox_cfg = (
        {**g, "sandbox_provider": overrides.sandbox_provider, "sandbox_node_provider": overrides.sandbox_provider}
        if overrides.sandbox_provider is not None else g
    )
    sandbox, node = _sandbox_settings(sandbox_cfg)
    if origin == "discovered" and sandbox.provider == "docker" and node.provider != "docker":
        raise ConfigError(bi("自動發現的設定不可透過 sandbox_node_provider 改回本機，請明確指定 --config",
                             "A discovered sandbox_node_provider cannot switch back to local execution. Use --config explicitly."))
    mutation = _mutation_settings(g, sandbox.per_test_timeout)
    scope = ScopeSettings(
        max_files=positive_int(g.get("max_files"), "max_files") or DEFAULT_MAX_FILES,
        max_file_bytes=positive_int(g.get("max_file_bytes"), "max_file_bytes") or DEFAULT_MAX_FILE_BYTES,
        include=_pattern_list(g.get("include"), "include"),
        exclude=_pattern_list(g.get("exclude"), "exclude"),
        trust_boundary_docs=(DEFAULT_TRUST_BOUNDARY_DOCS if "trust_boundary_docs" not in g
                             else _trust_boundary_docs(g.get("trust_boundary_docs"))),
    )

    # 覆寫值在檔案的值都驗證之後才套用，順序與 CLI 過去在建構之後設定的順序相同。CLI 已經檢查過自己的旗標，
    # 但函式庫呼叫端可以直接建構 Overrides：數值欄位在這裡依同樣的規則再驗證一次
    # Overrides apply after every file value is validated, in the order the CLI used to set them after construction.
    # The CLI has checked its own flags, but a library caller can build Overrides directly: the numeric fields are
    # validated here again by the same rules
    for name, minimum in (("max_files", 1), ("max_model_calls", 0), ("mutation_max_mutants", 1)):
        value = getattr(overrides, name)
        if value is not None:
            number(value, name, minimum=minimum, integer=True)
    if overrides.max_files is not None:
        scope = replace(scope, max_files=overrides.max_files)
    if overrides.max_model_calls is not None:
        gateway = replace(gateway, max_model_calls=overrides.max_model_calls or None)
    if overrides.mutation_testing is not None:
        mutation = replace(mutation, enabled=overrides.mutation_testing)
    if overrides.mutation_max_mutants is not None:
        mutation = replace(mutation, max_mutants=overrides.mutation_max_mutants)
    if overrides.include is not None:
        scope = replace(scope, include=tuple(overrides.include))
    if overrides.exclude is not None:
        scope = replace(scope, exclude=tuple(overrides.exclude))
    if origin == "discovered":
        scope = replace(
            scope,
            untrusted_include=overrides.include is None and bool(scope.include),
            untrusted_exclude=overrides.exclude is None and bool(scope.exclude),
        )
    if overrides.changed_since:
        scope = replace(scope, changed_since=overrides.changed_since)
    if overrides.cache_dir:
        gateway = replace(gateway, cache_dir=os.path.abspath(overrides.cache_dir))
    if any("calibration_backend" in info for info in gateway.models.values()):
        if gateway.cache_dir or gateway.execution_mode != "live":
            raise ConfigError(bi("後端校準需要線上模式並停用本機快取",
                                 "calibration_backend requires live mode without local caching"))
    if prepare_cache and gateway.cache_dir:
        gateway = replace(gateway, cache_dir=prepare_cache_dir(gateway.cache_dir))
    if overrides.cache_only:
        if not gateway.cache_dir:
            raise ConfigError(bi("--cache-only 需要回應快取：請指定 --cache-dir 或設定 global.cache_dir",
                                 "--cache-only needs a response cache: pass --cache-dir or set global.cache_dir"))
        gateway = replace(gateway, cache_only=True)

    if overrides.mutation_testing is not None:
        mutation_source = "cli"
    else:
        mutation_source = "config" if g.get("mutation_testing") is not None else "default"
    return Settings(path=path, origin=origin, gateway=gateway, sandbox=sandbox, node=node, mutation=mutation,
                    scope=scope, warnings=warnings + _cache_only_warnings(gateway), sources=FrozenDict({"mutation_testing": mutation_source}))


def _raise_discovered_violations(path: str, problems: List[str]) -> None:
    if problems:
        raise ConfigError(_discovered_config_message(path, problems))


def _gateway_settings(g: Dict[str, Any], models: Dict[str, Any], agents: Dict[str, Any],
                      overrides: Overrides) -> GatewaySettings:
    """閘道的設定，依過去 LLMGateway.__init__ 的順序驗證 ／ The gateway's settings, validated in LLMGateway.__init__'s former order."""
    execution_mode = overrides.execution_mode or g.get("execution_mode") or "hybrid"
    if execution_mode not in ("live", "hybrid", "mock"):
        raise ConfigError(bi(f"未知的 execution_mode '{execution_mode}'（應為 live、hybrid 或 mock）",
                             f"Unknown execution_mode '{execution_mode}' (expected live, hybrid or mock)"))
    # 成本防護：每次執行允許的線上模型呼叫次數（單次呼叫的 litellm 重試／fallback_model
    # 不另外計算）。None 或 0 表示不限制。
    # Cost guard: live model invocations allowed per run (litellm retries / fallback_model of one
    # invocation are not counted separately). None or 0 means unlimited.
    max_model_calls = positive_int(g.get("max_model_calls"), "max_model_calls")
    max_concurrent_calls = positive_int(
        g.get("max_concurrent_calls", DEFAULT_MAX_CONCURRENT_CALLS), "max_concurrent_calls"
    ) or DEFAULT_MAX_CONCURRENT_CALLS
    # null 與未設定相同，都用預設值（與 timeout_seconds、max_retries 一致）；只有明確的 0 才關閉
    # null means the same as unset, the default (consistent with timeout_seconds, max_retries); only an explicit 0 disables
    retries = g.get("retry_invalid_output")
    retry_invalid_output = DEFAULT_RETRY_INVALID_OUTPUT if retries is None else retries
    # 先保留路徑字串，等套用 overrides.cache_dir 與位置檢查後再建立目錄（#297）；拒絕非字串設定值（#340）
    # Keep the normalized path first; create the directory only after overrides.cache_dir and location checks (#297); reject non-strings (#340)
    raw_cache_dir = g.get("cache_dir")
    if raw_cache_dir is not None and not isinstance(raw_cache_dir, str):
        raise ConfigError(bi(f"global.cache_dir 必須是字串或 null，目前為 {raw_cache_dir!r}",
                             f"global.cache_dir must be a string or null, got {raw_cache_dir!r}"))
    cache_dir = os.path.abspath(raw_cache_dir) if raw_cache_dir else None
    _validate_endpoints(models)
    timeout_seconds = _setting_or_default(g, "timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    number(timeout_seconds, "global.timeout_seconds", minimum=1)
    max_retries = _setting_or_default(g, "max_retries", DEFAULT_MAX_RETRIES)
    number(max_retries, "global.max_retries", minimum=0, integer=True)
    max_output_tokens = _setting_or_default(g, "max_output_tokens", DEFAULT_MAX_OUTPUT_TOKENS)
    number(max_output_tokens, "global.max_output_tokens", minimum=1, integer=True)
    _validate_models_and_agents(models, agents, retry_invalid_output)
    tiered = g.get("tiered_verification", False)
    if not isinstance(tiered, bool):
        raise ConfigError(bi("global.tiered_verification 必須是布林值", "global.tiered_verification must be boolean"))
    return GatewaySettings(
        tiered_verification=tiered,
        schema_verifiers=frozenset(alias for alias, info in models.items() if info.get("verifier_json_schema")),
        execution_mode=execution_mode, max_model_calls=max_model_calls, max_concurrent_calls=max_concurrent_calls,
        retry_invalid_output=retry_invalid_output, timeout_seconds=timeout_seconds, max_retries=max_retries,
        max_output_tokens=max_output_tokens, cache_dir=cache_dir, cache_only=False,
        models=freeze(models), agents=freeze(agents),
    )


_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog", "instance-data"})
_AWS_IPV6_IMDS = ipaddress.IPv6Address("fd00:ec2::254")


def is_disallowed_metadata_host(host: str) -> bool:
    """主機名稱或 IP 若指向雲端執行個體中繼資料服務（例如 169.254.169.254、metadata.google.internal、
    fd00:ec2::254）或 link-local 位址（含 IPv4-mapped IPv6 如 ::ffff:169.254.169.254）則回傳 True。
    True when `host` names a cloud instance metadata service (e.g. 169.254.169.254, metadata.google.internal,
    fd00:ec2::254) or a link-local address (including IPv4-mapped IPv6 such as ::ffff:169.254.169.254)."""
    bare = host.strip().rstrip(".").lower()
    if not bare:
        return False
    if bare in _METADATA_HOSTS:
        return True
    # 剝除 IPv6 zone identifier（例如 fe80::1%eth0） ／ Strip IPv6 zone identifier (e.g. fe80::1%eth0)
    bare_ip = bare.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(bare_ip)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_link_local or ip == _AWS_IPV6_IMDS


def resolve_allowed_probe_ip(host: str, port: Optional[int] = None) -> Tuple[Optional[str], bool]:
    """解析探測主機並核對所有回傳 IP 都不指向雲端中繼資料或 link-local 位址，回傳 `(ip, blocked)`（#578）。
    `blocked=True` 代表主機名稱本身或任一解析結果被封鎖；`blocked=False` 且 `ip` 非 None 時，呼叫端可直接連向該 IP
    （保留原始 `Host` 標頭與 TLS SNI），消除檢查與連線之間的 DNS rebinding TOCTOU 視窗。
    Resolve a probe host and verify none of its IPs target cloud metadata or link-local addresses, returning
    `(ip, blocked)` (#578). `blocked=True` means the host or any resolved IP is disallowed; when `blocked=False`
    and `ip` is not None, callers can connect directly to that IP (preserving the `Host` header and TLS SNI) to
    eliminate the DNS-rebinding TOCTOU window between check and connect."""
    if is_disallowed_metadata_host(host):
        return None, True
    bare = host.strip().rstrip(".").lower()
    if not bare:
        return None, False
    try:
        ipaddress.ip_address(bare.split("%", 1)[0])
        return bare, False
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(bare, port or 0, type=socket.SOCK_STREAM)
    except OSError:
        return None, False
    addrs = [str(info[4][0]) for info in infos if info[4]]
    if any(is_disallowed_metadata_host(addr) for addr in addrs):
        return None, True
    return (addrs[0] if addrs else None), False


def resolves_to_disallowed_metadata_host(host: str, port: Optional[int] = None) -> bool:
    """主機名稱本身，或透過 DNS（`socket.getaddrinfo`）解析出的任一個 IP，指向雲端中繼資料或 link-local 位址時回傳 True
    （#568）。已經是 IP 字面值或查無 DNS 時不觸發誤判（前者已由 `is_disallowed_metadata_host` 判定）。
    True when `host` itself, or any IP address returned by `socket.getaddrinfo`, targets a cloud metadata or
    link-local address (#568). IP literals skip DNS (already decided by `is_disallowed_metadata_host`), and DNS
    resolution failures return False so callers handle unreachable hosts normally."""
    return resolve_allowed_probe_ip(host, port)[1]


def _validate_endpoints(models: Dict[str, Any]) -> None:
    """每個自訂的 api_base 都必須是 https（純 http 只允許連到 loopback），且不得指向雲端 metadata／link-local 位址：
    目標原始碼與提示會傳送到這些端點，因此打錯字或惡意設定不得把它們以明文送到任意主機或觸發 SSRF
    （OWASP LLM04:2026；允許清單內的模型端點）。
    Every custom api_base must be https (plain http only to loopback) and must not target cloud metadata /
    link-local addresses: target source code and prompts travel to these endpoints, so a typo or a hostile
    config must not send them in clear text to an arbitrary host or trigger SSRF (OWASP LLM04:2026)."""
    for alias, info in models.items():
        base = info.get("api_base") if isinstance(info, dict) else None
        if not base:
            continue
        try:
            parts = urllib.parse.urlsplit(str(base))
            host = (parts.hostname or "").lower()
        except ValueError as e:
            raise ConfigError(bi(f"models.{alias}.api_base 不是有效的 URL：{base!r}",
                                 f"models.{alias}.api_base is not a valid URL: {base!r}")) from e
        if is_disallowed_metadata_host(host):
            raise ConfigError(bi(
                f"models.{alias}.api_base 不得指向雲端中繼資料或 link-local 位址：{base!r}",
                f"models.{alias}.api_base must not target a cloud metadata or link-local address: {base!r}",
            ))
        if parts.scheme == "https" and host:
            continue
        if parts.scheme == "http" and host in _LOOPBACK_HOSTS:
            continue
        raise ConfigError(bi(
            f"models.{alias}.api_base 必須是 https:// URL（只有回送位址可用 http://），目前為 {base!r}",
            f"models.{alias}.api_base must be an https:// URL (http:// only for loopback hosts), got {base!r}"
        ))


def _validate_models_and_agents(models: Dict[str, Any], agents: Dict[str, Any], retry_invalid_output: Any) -> None:
    """models 與 agents 的檢查，依過去 _validate_settings 的順序；model／fallback_model 會就地去掉前後空白。
    The models and agents checks, in _validate_settings's former order; model / fallback_model are stripped in place."""
    for alias, info in models.items():
        # 每個模型項目都必須有 litellm 模型字串：否則指向它的 agent 會悄悄改用模擬（hybrid）或在 live 中途失敗
        # Every model entry needs a litellm model string: otherwise an agent pointing at it silently simulates
        # (hybrid) or fails mid-run (live)
        info = info if isinstance(info, dict) else {}
        model = info.get("model")
        if not isinstance(model, str) or not model.strip():
            raise ConfigError(bi(f"models.{alias}.model 必須是非空的 litellm 模型字串，目前為 {model!r}",
                                 f"models.{alias}.model must be a non-empty litellm model string, got {model!r}"))
        fallback = info.get("fallback_model")
        if fallback is not None and (not isinstance(fallback, str) or not fallback.strip()):
            raise ConfigError(bi(f"models.{alias}.fallback_model 必須是非空字串或 null，目前為 {fallback!r}",
                                 f"models.{alias}.fallback_model must be a non-empty string or null, got {fallback!r}"))
        # 檢查的是去掉前後空白的值，保存的也必須是它：否則 " claude-sonnet-5-5" 會原樣送進 litellm 與快取鍵
        # The check is on the stripped value, so the stripped value is what is kept: otherwise " claude-sonnet-5-5"
        # would reach litellm and the cache key as written
        info["model"] = model.strip()
        if fallback is not None:
            info["fallback_model"] = fallback.strip()
        # base_url 不會被讀取（端點是 api_base）：留著它會讓使用者以為呼叫送到了自訂端點
        # base_url is never read (the endpoint is api_base): keeping it would make users think calls go to a custom endpoint
        if info.get("base_url") is not None:
            raise ConfigError(bi(f"models.{alias}.base_url 不會被讀取；自訂端點請改用 models.{alias}.api_base",
                                 f"models.{alias}.base_url is not read; use models.{alias}.api_base for a custom endpoint"))
        if info.get("max_output_tokens") is not None:
            number(info["max_output_tokens"], f"models.{alias}.max_output_tokens", minimum=1, integer=True)
        # send_temperature 只能是 true／false：sends_temperature 用 `is not False` 判斷，其他值（"no"、0、null）不能悄悄算成「送」（#429）
        # send_temperature is true / false only: sends_temperature tests `is not False`, so any other value ("no", 0, null)
        # must not pass silently as "send" (#429)
        if "send_temperature" in info and not isinstance(info["send_temperature"], bool):
            raise ConfigError(bi(f"models.{alias}.send_temperature 必須是 true 或 false，目前為 {info['send_temperature']!r}",
                                 f"models.{alias}.send_temperature must be true or false, got {info['send_temperature']!r}"))
        # extra_params 在不送 temperature 之後才併入請求，裡面的 temperature 會把它加回去：兩個設定互相矛盾（#429 審查）
        # extra_params is merged into the request after temperature is left out, so a temperature there would put it
        # back: the two settings contradict each other (#429 review)
        extra = info.get("extra_params")
        if "calibration_backend" in info:
            backend = info["calibration_backend"]
            if fallback or not isinstance(backend, str) or not re.fullmatch(r"[A-Za-z0-9._/-]{1,128}", backend):
                raise ConfigError(bi("校準需要單一後端名稱且不得設定備援",
                                     "calibration_backend requires one backend name and no fallback_model"))
        if "classification_batch_size" in info:
            number(info["classification_batch_size"], f"models.{alias}.classification_batch_size",
                   minimum=1, maximum=5, integer=True)
        if "classification_recovery_effort" in info:
            if (info["classification_recovery_effort"] != "low" or fallback or not isinstance(extra, Mapping)
                    or extra.get("reasoning_effort") not in ("medium", "high")):
                raise ConfigError(bi("單題復原限低推理、一般推理為中或高，且不可備援",
                                     "classification_recovery_effort must be low with medium or high baseline effort and no fallback_model"))
        if "classification_concurrency" in info:
            number(info["classification_concurrency"], f"models.{alias}.classification_concurrency",
                   minimum=1, integer=True)
        if "classification_p95_tokens_per_test" in info:
            number(info["classification_p95_tokens_per_test"], f"models.{alias}.classification_p95_tokens_per_test",
                   minimum=1, integer=True)
        if "classification_tokens_per_test" in info:
            number(info["classification_tokens_per_test"], f"models.{alias}.classification_tokens_per_test",
                   minimum=1, integer=True)
        native = info.get("verifier_json_schema", False)
        if not isinstance(native, bool):
            raise ConfigError(bi(f"models.{alias}.verifier_json_schema 必須是布林值",
                                 f"models.{alias}.verifier_json_schema must be boolean"))
        if native and isinstance(extra, Mapping) and "response_format" in extra:
            raise ConfigError(bi(f"models.{alias}.verifier_json_schema 與 extra_params.response_format 不可同時設定",
                                 f"models.{alias}.verifier_json_schema conflicts with extra_params.response_format"))
        if not sends_temperature(info) and isinstance(extra, Mapping) and "temperature" in extra:
            raise ConfigError(bi(f"models.{alias}.send_temperature 是 false，extra_params 卻設了 temperature；請刪掉其中一個",
                                 f"models.{alias}.send_temperature is false but extra_params sets temperature; "
                                 "remove one of them"))
        # 端點與憑證欄位在呼叫時才被讀：型別錯誤（例如 list）過去要到第一次呼叫才失敗，aws_profile_name 只要是 truthy
        # 就讓 live 以為已設定
        # The endpoint and credential fields are read at call time: a wrong type (e.g. a list) used to fail only at
        # the first call, and any truthy aws_profile_name made live think it was configured
        for key in ("api_key_env", "aws_profile_name", "aws_region_name"):
            value = info.get(key)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ConfigError(bi(f"models.{alias}.{key} 必須是非空字串或 null，目前為 {value!r}",
                                     f"models.{alias}.{key} must be a non-empty string or null, got {value!r}"))
    for agent_id, meta in agents.items():
        # 打錯字的 model_alias 過去會悄悄解析成 unconfigured：hybrid 改用模擬，live 則在已付費的呼叫之後才中途失敗。
        # 省略或 null 仍是刻意的 unconfigured；明確寫出的別名必須存在於 models
        # A misspelled model_alias used to resolve silently to unconfigured: hybrid simulated it, live failed mid-run
        # after paid calls. Omitted or null is still a deliberate unconfigured; an alias that is written must exist in models
        model_alias = meta.get("model_alias") if isinstance(meta, dict) else None
        if model_alias is not None and model_alias != UNCONFIGURED_ALIAS and (
                not isinstance(model_alias, str) or model_alias not in models):
            known = ", ".join(sorted(str(a) for a in models)) or "-"
            raise ConfigError(bi(
                f"agents.{agent_id}.model_alias {model_alias!r} 不在 models 區段中（已定義：{known}）",
                f"agents.{agent_id}.model_alias {model_alias!r} is not defined in the models section (defined: {known})",
            ))
        if isinstance(meta, dict) and meta.get("temperature") is not None:
            number(meta["temperature"], f"agents.{agent_id}.temperature", minimum=0, maximum=2)
    number(retry_invalid_output, "global.retry_invalid_output", minimum=0, maximum=5, integer=True)
    for alias, info in models.items():
        for key in ("price_per_million_input", "price_per_million_output"):
            if isinstance(info, dict) and info.get(key) is not None:
                number(info[key], f"models.{alias}.{key}", minimum=0)
        extra = info.get("extra_params") if isinstance(info, dict) else None
        if extra is not None and (not isinstance(extra, dict) or not all(isinstance(k, str) for k in extra)):
            raise ConfigError(bi(f"models.{alias}.extra_params 必須是 litellm 參數名稱的對應表，目前為 {extra!r}",
                                 f"models.{alias}.extra_params must be a mapping of litellm parameter names, got {extra!r}"))
        reserved = sorted(k for k in (extra or {}) if is_reserved_extra_param(k))
        if reserved and set(reserved) <= _TOKEN_CAP_PARAMS:
            names = ", ".join(reserved)
            raise ConfigError(bi(
                f"models.{alias}.extra_params 不可設定輸出 token 上限：{names}"
                f"（請改用 models.{alias}.max_output_tokens 或 global.max_output_tokens）",
                f"models.{alias}.extra_params must not set the output-token cap: {names} "
                f"(use models.{alias}.max_output_tokens or global.max_output_tokens instead)"
            ))
        if reserved:
            names = ", ".join(reserved)
            raise ConfigError(bi(
                f"models.{alias}.extra_params 不可設定保留的 litellm 參數：{names}"
                "（端點、憑證、逾時與重試請用 models.<alias> 或 global 的專用設定鍵；輸出 token 上限請用 max_output_tokens）",
                f"models.{alias}.extra_params must not set reserved litellm parameter(s): {names} "
                "(use the dedicated models.<alias> / global settings for endpoints, credentials, timeouts and "
                "retries, and max_output_tokens for the output-token cap)"
            ))


def _sandbox_provider(g: Mapping[str, Any]) -> str:
    """`sandbox_provider`；省略或為 null 時是 local_subprocess（與其他鍵一致，null 保留預設值）。
    `sandbox_provider`; local_subprocess when omitted or null (like the other keys, null keeps the default)."""
    value = g.get("sandbox_provider")
    return DEFAULT_SANDBOX_PROVIDER if value is None else str(value)


def _sandbox_node_provider(g: Mapping[str, Any]) -> str:
    """`sandbox_node_provider`；省略或為 null 時跟隨 sandbox_provider。
    `sandbox_node_provider`; follows sandbox_provider when omitted or null."""
    value = g.get("sandbox_node_provider")
    return _sandbox_provider(g) if value is None else str(value)


def _per_test_timeout(g: Mapping[str, Any]) -> int:
    """`per_test_timeout_seconds`，與 sandbox_timeout_seconds 同一套規則：null／0 保留預設值，負數或非整數是
    ConfigError（exit 5）。執行器與突變測試都從這裡取值，兩者不會各自解讀。
    `per_test_timeout_seconds` under the same rule as sandbox_timeout_seconds: null / 0 keep the default, a
    negative or non-integer value is a ConfigError (exit 5). The executor and mutation testing both read it from
    here, so they never interpret the value differently."""
    return positive_int(g.get("per_test_timeout_seconds"), "per_test_timeout_seconds") or DEFAULT_PER_TEST_TIMEOUT_SECONDS


def _sandbox_settings(g: Mapping[str, Any]) -> Tuple[SandboxSettings, NodeSettings]:
    """Python 與 Node 沙盒的設定，依過去 VibeHarnessCommander.__init__ 的順序驗證：共用的逾時與記憶體、docker_*（只在任一
    沙盒用 docker 時才驗證：純本機的設定檔裡殘留的 docker 鍵不會擋住啟動）、sandbox_provider 與 docker_image、
    per_test_timeout_seconds，然後是 Node 的 provider 與映像檔。
    The Python and Node sandboxes' settings, validated in VibeHarnessCommander.__init__'s former order: the shared
    timeout and memory, docker_* (validated only when either sandbox uses docker: stale docker keys in a local-only
    config never block start-up), sandbox_provider and docker_image, per_test_timeout_seconds, then the Node provider
    and image."""
    provider = _sandbox_provider(g)
    node_provider = _sandbox_node_provider(g)
    need_docker = provider == "docker" or node_provider == "docker"
    timeout = positive_int(g.get("sandbox_timeout_seconds"), "sandbox_timeout_seconds") or DEFAULT_SANDBOX_TIMEOUT_SECONDS
    raw_memory = g.get("sandbox_memory_mb")
    memory_mb = DEFAULT_SANDBOX_MEMORY_MB if raw_memory is None else (positive_int(raw_memory, "sandbox_memory_mb") or 0)
    docker = _docker_settings(g) if need_docker else DockerSettings()
    if provider not in ("local_subprocess", "docker"):
        raise ConfigError(bi(
            f"sandbox_provider '{provider}' 尚未實作；支援：'local_subprocess'、'docker'",
            f"sandbox_provider '{provider}' is not implemented; supported: 'local_subprocess', 'docker'"
        ))
    image = _setting_or_default(g, "docker_image", DEFAULT_DOCKER_IMAGE)
    if provider == "docker" and (not isinstance(image, str) or not image.strip()):
        raise ConfigError(bi("docker_image 必須是非空字串", "docker_image must be a non-empty string"))
    if isinstance(image, str) and image.strip().startswith("-"):
        raise ConfigError(bi("docker_image 不得以 '-' 開頭", "docker_image must not start with '-'"))
    if isinstance(image, str) and image.strip():
        docker = replace(docker, image=image.strip())
    per_test = _per_test_timeout(g)
    if node_provider not in ("local_subprocess", "docker"):
        raise ConfigError(bi(
            f"sandbox_node_provider '{node_provider}' 尚未實作；支援：'local_subprocess'、'docker'",
            f"sandbox_node_provider '{node_provider}' is not implemented; supported: 'local_subprocess', 'docker'"
        ))
    node_image = _setting_or_default(g, "docker_node_image", DEFAULT_DOCKER_NODE_IMAGE)
    if node_provider == "docker" and (not isinstance(node_image, str) or not node_image.strip()):
        raise ConfigError(bi("docker_node_image 必須是非空字串", "docker_node_image must be a non-empty string"))
    if isinstance(node_image, str) and node_image.strip().startswith("-"):
        raise ConfigError(bi("docker_node_image 不得以 '-' 開頭", "docker_node_image must not start with '-'"))
    raw_node_bin = g.get("node_bin")
    if raw_node_bin is not None and (not isinstance(raw_node_bin, str) or not raw_node_bin.strip()):
        raise ConfigError(bi(f"global.node_bin 必須是非空字串或 null，目前為 {raw_node_bin!r}",
                             f"global.node_bin must be a non-empty string or null, got {raw_node_bin!r}"))
    node = NodeSettings(
        provider=node_provider, node_bin=raw_node_bin.strip() if isinstance(raw_node_bin, str) else "node",
        image=node_image.strip() if isinstance(node_image, str) else DEFAULT_DOCKER_NODE_IMAGE,
    )
    max_copy_mb = positive_int(g.get("sandbox_max_copy_mb"), "sandbox_max_copy_mb") or DEFAULT_MAX_COPY_MB
    sandbox = SandboxSettings(provider=provider, timeout=timeout, per_test_timeout=per_test, memory_mb=memory_mb, docker=docker,
                              max_copy_mb=max_copy_mb, python_paths=_python_paths(g.get("python_paths")))
    return sandbox, node


def _docker_settings(g: Mapping[str, Any]) -> DockerSettings:
    pids = g.get("docker_pids_limit")
    if isinstance(pids, bool) or not (pids is None or isinstance(pids, int)) or (pids or 0) < -1:
        raise ConfigError(bi(f"global.docker_pids_limit 必須是整數（-1 = 不限制），目前為 {pids!r}",
                             f"global.docker_pids_limit must be an integer (-1 = unlimited), got {pids!r}"))
    pids = pids or DEFAULT_DOCKER_PIDS_LIMIT
    network = _setting_or_default(g, "docker_network", "none")
    if not isinstance(network, str) or not network.strip():
        raise ConfigError(bi("global.docker_network 必須是非空字串（例如 \"none\"、\"host\"）",
                             "global.docker_network must be a non-empty string (e.g. \"none\", \"host\")"))
    if network.strip().startswith("-"):
        raise ConfigError(bi("global.docker_network 不得以 '-' 開頭", "global.docker_network must not start with '-'"))
    memory = _setting_or_default(g, "docker_memory", "1g")
    if not isinstance(memory, str) or not re.fullmatch(r"\d+(?:\.\d+)?\s*(?:[bkmgt]|[kmgt]i?b)?", memory.strip(), re.IGNORECASE):
        raise ConfigError(bi(f"global.docker_memory 必須是 Docker 記憶體字串（例如 \"1g\"、\"512m\"），目前為 {memory!r}",
                             f"global.docker_memory must be a Docker memory string (e.g. \"1g\", \"512m\"), got {memory!r}"))
    cpus = _setting_or_default(g, "docker_cpus", "2")
    try:
        cpus_value = float(cpus) if not isinstance(cpus, bool) else float("nan")
    except (TypeError, ValueError):
        cpus_value = float("nan")
    if not math.isfinite(cpus_value) or cpus_value <= 0:
        raise ConfigError(bi(f"global.docker_cpus 必須是正數，目前為 {cpus!r}", f"global.docker_cpus must be a positive number, got {cpus!r}"))
    docker_bin = _setting_or_default(g, "docker_bin", "docker")
    if not isinstance(docker_bin, str) or not docker_bin.strip():
        raise ConfigError(bi("global.docker_bin 必須是非空字串", "global.docker_bin must be a non-empty string"))
    return DockerSettings(pids_limit=pids, network=network.strip(), memory=memory.strip(), cpus=str(cpus).strip(),
                          bin=docker_bin.strip())


def _mutation_settings(g: Mapping[str, Any], per_test: int) -> MutationSettings:
    """突變測試的設定。與其他鍵一致：null 保留預設值（max_mutants 20、min_score 70）；mutation_timeout_seconds／
    mutation_max_copy_mb 的 null 或 0 保留預設值，負數是 ConfigError。
    The mutation-testing settings. Like the other keys, null keeps the default (max_mutants 20, min_score 70); null or
    0 for mutation_timeout_seconds / mutation_max_copy_mb keeps the default, a negative value is a ConfigError."""
    enabled = g.get("mutation_testing")
    if enabled is not None and not isinstance(enabled, bool):
        raise ConfigError(bi(f"global.mutation_testing 必須是 true 或 false，目前為 {enabled!r}",
                             f"global.mutation_testing must be true or false, got {enabled!r}"))
    max_mutants = g.get("mutation_max_mutants")
    if max_mutants is None:
        max_mutants = DEFAULT_MUTATION_MAX_MUTANTS
    if isinstance(max_mutants, bool) or not isinstance(max_mutants, int) or max_mutants < 1:
        raise ConfigError(bi(f"global.mutation_max_mutants 必須是至少 1 的整數，目前為 {max_mutants!r}",
                             f"global.mutation_max_mutants must be an integer >= 1, got {max_mutants!r}"))
    timeout = positive_int(g.get("mutation_timeout_seconds"), "mutation_timeout_seconds") or per_test
    min_score = g.get("mutation_min_score")
    if min_score is None:
        min_score = DEFAULT_MUTATION_MIN_SCORE
    number(min_score, "global.mutation_min_score", 0, 100)
    max_copy_mb = positive_int(g.get("mutation_max_copy_mb"), "mutation_max_copy_mb") or DEFAULT_MAX_COPY_MB
    return MutationSettings(enabled=bool(enabled), max_mutants=max_mutants, timeout=timeout, min_score=float(min_score),
                            max_copy_mb=max_copy_mb)


def normalize_relative_path(raw: str) -> str:
    """設定與引文出處共用的相對路徑寫法（#374、#431）：去掉頭尾空白，`\\` 換成 `/`，再以 posixpath.normpath 正規化；
    開頭的 `/` 與磁碟代號（`C:`）都保留，讓呼叫端拒絕絕對路徑。
    The relative-path form settings and quote sources share (#374, #431): surrounding whitespace stripped, `\\` turned
    into `/`, then normalized with posixpath.normpath; a leading `/` and a drive letter (`C:`) are kept, so the caller
    can refuse absolute paths."""
    return posixpath.normpath(raw.strip().replace("\\", "/"))


def _is_absolute(path: str) -> bool:
    """`normalize_relative_path` 的結果是絕對路徑（`/` 開頭或有磁碟代號）。
    A `normalize_relative_path` result is absolute (it starts with `/` or has a drive letter)."""
    return path.startswith("/") or bool(re.match(r"^[A-Za-z]:", path))


def _python_paths(value: Any) -> Tuple[str, ...]:
    """global.python_paths（#374）：非空字串的清單，每一項都是相對路徑（`/` 與 `\\` 都接受），以 `/` 分隔正規化後不得重複。
    global.python_paths (#374): a list of non-empty strings, each a relative path (`/` and `\\` both accepted), with no two
    the same once normalized with `/` separators."""
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(bi(f"global.python_paths 必須是相對於目標的目錄清單，實際得到 {value!r}",
                             f"global.python_paths must be a list of directories relative to the target, got {value!r}"))
    normalized: List[str] = []
    for raw in value:
        path = normalize_relative_path(raw)
        if _is_absolute(path):
            raise ConfigError(bi(f"global.python_paths 的項目必須是相對於目標的路徑，實際得到 {raw!r}",
                                 f"global.python_paths entries must be relative to the target, got {raw!r}"))
        if path in normalized:
            raise ConfigError(bi(f"global.python_paths 重複列出同一個目錄：{path!r}",
                                 f"global.python_paths lists the same directory twice: {path!r}"))
        normalized.append(path)
    return tuple(normalized)


def _trust_boundary_docs(value: Any) -> Tuple[str, ...]:
    """global.trust_boundary_docs（#431）：非空字串的清單，每一項都是目標內的相對路徑（`/` 與 `\\` 都接受），以 `/`
    分隔正規化；正規化後跑出目標（以 `..` 開頭）的路徑與重複列出的檔案都不接受。null 表示不讀任何宣告文件。
    global.trust_boundary_docs (#431): a list of non-empty strings, each a relative path inside the target (`/` and
    `\\` both accepted), normalized with `/` separators; a path that leaves the target once normalized (starts with
    `..`) is refused, and so is the same file listed twice. null reads no declaration document."""
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(bi(f"global.trust_boundary_docs 必須是相對於目標的檔案清單，實際得到 {value!r}",
                             f"global.trust_boundary_docs must be a list of files relative to the target, got {value!r}"))
    normalized: List[str] = []
    for raw in value:
        path = normalize_relative_path(raw)
        if _is_absolute(path) or path == ".." or path.startswith("../"):
            raise ConfigError(bi(f"global.trust_boundary_docs 的項目必須是目標內的相對路徑，實際得到 {raw!r}",
                                 f"global.trust_boundary_docs entries must be relative paths inside the target, "
                                 f"got {raw!r}"))
        if path in normalized:
            raise ConfigError(bi(f"global.trust_boundary_docs 重複列出同一個檔案：{path!r}",
                                 f"global.trust_boundary_docs lists the same file twice: {path!r}"))
        normalized.append(path)
    return tuple(normalized)


def _pattern_list(value: Any, key: str) -> Tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
        raise ConfigError(bi(f"global.{key} 必須是 glob 樣式的清單，實際得到 {value!r}",
                             f"global.{key} must be a list of glob patterns, got {value!r}"))
    return tuple(v.strip() for v in value)


# 沒有 --config 時，依序在目前目錄尋找這些檔名；都沒有就用套件內的預設設定
# Without --config these file names are looked for in the current directory, in order; if none exists the bundled default is used
DISCOVERED_CONFIG_NAMES = ("vibeharness.yaml", ".vibeharness.yaml")


def resolve_config(explicit: Optional[str] = None, cwd: Optional[str] = None) -> Tuple[str, str, Origin]:
    """決定要用的設定檔、它的來源說明與來源政策（Origin）。優先序：--config ＞ ./vibeharness.yaml ＞ ./.vibeharness.yaml ＞ 套件內的預設。
    Decides which config file is used, describes where it came from, and returns its Origin policy. Precedence:
    --config > ./vibeharness.yaml > ./.vibeharness.yaml > the bundled default."""
    if explicit is not None:
        return explicit, "--config", "explicit"
    base = cwd or os.getcwd()
    for name in DISCOVERED_CONFIG_NAMES:
        candidate = os.path.join(base, name)
        if os.path.lexists(candidate):
            return candidate, bi(f"在目前目錄找到 {name}", f"found {name} in the current directory"), "discovered"
    return DEFAULT_CONFIG_PATH, bi("套件內的預設設定", "bundled default"), "bundled"


def _cache_only_warnings(gateway: GatewaySettings) -> Tuple[str, ...]:
    """--cache-only 搭配 mock 模式時的雙語警告：mock 模式根本不讀快取。
    Bilingual warning when --cache-only is combined with mock mode: mock mode never reads the cache."""
    if gateway.cache_only and gateway.execution_mode == "mock":
        return (bi(
            "--cache-only 在 mock 模式下沒有作用：每次呼叫都是模擬的，不會讀取回應快取（要重播快取請用 --mode hybrid 或 live）",
            "--cache-only has no effect in mock mode: every call is simulated and the response cache is never "
            "read (use --mode hybrid or live to replay the cache)",
        ),)
    return ()


def _same_output_file(first: str, second: str) -> bool:
    if first == second:
        return True
    try:
        return os.path.samefile(first, second)
    except FileNotFoundError:
        pass
    parent, name = os.path.split(first)
    other_parent, other_name = os.path.split(second)
    if unicodedata.normalize("NFD", name).casefold() != unicodedata.normalize("NFD", other_name).casefold():
        return False
    try:
        if not os.path.samefile(parent, other_parent):
            return False
    except FileNotFoundError:
        return False
    if name == other_name:
        return True
    # 在相同目錄下測試這兩種拼法，保留尚未建立的輸出路徑。
    # Test both spellings on the destination volume without creating either requested output.
    with tempfile.TemporaryDirectory(dir=parent) as probe:
        with open(os.path.join(probe, name), "xb"):
            pass
        try:
            return os.path.samefile(os.path.join(probe, name), os.path.join(probe, other_name))
        except FileNotFoundError:
            return False


def check_output_paths(report: Optional[str], sarif: Optional[str], summary: Optional[str] = None) -> None:
    """稽核產物須寫入不同檔案，包括當機時的部分報告。
    Audit artifacts need distinct destinations, including the partial report written on a crash."""
    paths = {"--output": report, "--sarif": sarif, "--summary-json": summary,
             "--output (.partial.json)": f"{report}.partial.json" if report else None}
    seen: Dict[str, str] = {}
    for flag, path in paths.items():
        if not path:
            continue
        resolved = os.path.realpath(path)
        for previous, other in seen.items():
            try:
                same = _same_output_file(resolved, other)
            except OSError as exc:
                raise ValueError(bi(f"無法比對 {previous} 與 {flag} 的輸出路徑",
                                    f"Cannot compare output paths for {previous} and {flag}")) from exc
            if same:
                raise ValueError(bi(f"{previous} 與 {flag} 指向同一個輸出檔案",
                                    f"{previous} and {flag} refer to the same output file"))
        seen[flag] = resolved
