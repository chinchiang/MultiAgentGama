"""模型呼叫的接縫：一次模型嘗試的請求與回覆，以及預設的 litellm 轉接器。

閘道（core/llm_gateway.py）保有所有政策：模式、預算、回應快取、主要／備援模型的嘗試順序、重新詢問與來源紀錄；
它對每個候選模型呼叫一次 `ModelTransport.complete`。轉接器失敗時直接拋出例外，由閘道改試下一個候選模型。
本模組是唯一知道 litellm 存在的地方。
The model-call seam: the request and reply of one model attempt, and the default litellm adapter.

The gateway (core/llm_gateway.py) keeps all of the policy: the mode, the budget, the response cache, the order of the
primary / fallback model attempts, re-asks and provenance; it calls `ModelTransport.complete` once per candidate model.
An adapter that fails raises, and the gateway tries the next candidate. This module is the only one that knows
litellm exists."""
import logging
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Protocol

from vibeharness.core.i18n import bi
from vibeharness.core.models import CallKind

# litellm 在匯入時就會以 HTTPS 從 GitHub 抓取模型價格表（失敗還會重試、拖慢啟動），即使是 mock 或 --estimate
# 這種完全不呼叫模型的執行也一樣。改用 litellm 套件內附的本機價格表；使用者自己設定的環境變數優先（setdefault）
# litellm fetches its model cost map from GitHub over HTTPS at import time (and retries on failure, slowing start-up),
# even for a mock or --estimate run that never calls a model. Use the cost map bundled with litellm instead; a value
# the user set in the environment wins (setdefault)
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

try:
    import litellm
except ImportError:  # pragma: no cover - litellm 是選用的執行期相依套件 ／ litellm is an optional runtime dependency
    litellm = None  # type: ignore[assignment]
else:
    # litellm 匯入時會替自家 logger 掛上獨立 handler 並保留 propagate，造成重複輸出與繞過 SafeLogFormatter；
    # 這裡依目前 root logger 等級一併收斂並於非 DEBUG 時停用 feedback banner（#382）
    # litellm attaches its own handlers on import while leaving propagation on, duplicating records outside SafeLogFormatter;
    # align them with the active root level and suppress the feedback banner unless DEBUG is enabled (#382)
    _verbose = logging.getLogger().level <= logging.DEBUG
    litellm.suppress_debug_info = not _verbose
    for _ll_name in ("LiteLLM", "LiteLLM Router", "LiteLLM Proxy"):
        _ll_logger = logging.getLogger(_ll_name)
        _ll_logger.handlers.clear()
        _ll_logger.propagate = True
        _ll_logger.setLevel(logging.DEBUG if _verbose else logging.WARNING)


@dataclass(frozen=True)
class ModelRequest:
    """一次模型嘗試：哪個代理、哪個模型別名、這次嘗試的候選模型字串（主要或備援），以及 litellm 的參數。
    One model attempt: which agent, which model alias, this attempt's candidate model string (primary or fallback),
    and the litellm parameters."""
    agent_id: str
    model_alias: str
    model: str
    messages: List[Dict[str, str]]
    # 原樣的 litellm 參數（temperature、timeout、num_retries、max_tokens、端點與憑證、過濾後的 extra_params）
    # The litellm keyword arguments as is (temperature, timeout, num_retries, max_tokens, endpoint and credentials,
    # the filtered extra_params)
    params: Dict[str, Any]
    # 這次呼叫的種類（代理宣告的）；轉接器不使用它，測試的 transport 可依它回答
    # This call's kind (as the agent declared it); adapters do not use it, a test transport may answer by it
    kind: Optional[CallKind] = None


@dataclass(frozen=True)
class ModelReply:
    text: str
    finish_reason: Optional[str] = None
    prompt_tokens: Optional[int] = None
    completion_tokens: Optional[int] = None
    reasoning_tokens: Optional[int] = None
    backend: Optional[str] = None
    cache_miss: bool = False
    response_id: Optional[str] = field(default=None, repr=False)


class ModelTransport(Protocol):
    """閘道與模型供應商之間的接縫。`complete` 失敗時拋出例外；`unavailable_reason` 不是 None 時，閘道改用模擬輸出
    （hybrid）或失敗（live），完全不呼叫 `complete`。
    The seam between the gateway and the model providers. `complete` raises on failure; when `unavailable_reason` is
    not None the gateway uses Simulated output (hybrid) or fails (live) and never calls `complete`."""

    @property
    def unavailable_reason(self) -> Optional[str]: ...

    def complete(self, request: ModelRequest) -> ModelReply: ...


def is_model_timeout(error: Exception) -> bool:
    """只依型別辨認逾時，避免誤判其他錯誤的訊息。
    Identify timeouts by type without interpreting other exception messages."""
    sdk_timeout = getattr(litellm, "Timeout", None)
    return isinstance(error, TimeoutError) or (isinstance(sdk_timeout, type) and isinstance(error, sdk_timeout))


class LiteLLMTransport:
    """預設轉接器：每次嘗試呼叫一次 `litellm.completion`（litellm 自己的重試在 `params["num_retries"]` 內）。
    The default adapter: one `litellm.completion` call per attempt (litellm's own retries are in
    `params["num_retries"]`)."""

    @property
    def unavailable_reason(self) -> Optional[str]:
        return bi("未安裝 litellm", "litellm is not installed") if litellm is None else None

    def complete(self, request: ModelRequest) -> ModelReply:
        response = litellm.completion(model=request.model, messages=request.messages, **request.params)
        choice = response.choices[0]
        finish_reason = getattr(choice, "finish_reason", None)
        usage = getattr(response, "usage", None)

        def _int_or_none(value: Any) -> Optional[int]:
            return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None

        prompt_tokens = _int_or_none(getattr(usage, "prompt_tokens", None)) if usage is not None else None
        completion_tokens = _int_or_none(getattr(usage, "completion_tokens", None)) if usage is not None else None
        details = getattr(usage, "completion_tokens_details", None) if usage is not None else None
        reasoning_tokens = _int_or_none(getattr(details, "reasoning_tokens", None)) if details is not None else None
        hidden = getattr(response, "_hidden_params", None)
        headers = hidden.get("additional_headers") if isinstance(hidden, dict) else None
        headers = headers if isinstance(headers, dict) else {}
        return ModelReply(
            text=choice.message.content or "",
            finish_reason=finish_reason if isinstance(finish_reason, str) else None,
            backend=headers.get("x-litellm-model-name"),
            cache_miss=headers.get("x-litellm-cache-hit") == "false",
            response_id=getattr(response, "id", None),
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            reasoning_tokens=reasoning_tokens,
        )
