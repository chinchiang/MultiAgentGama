"""`--check-models`（#370）：正式執行前，對每個代理用到的模型送一次短請求，看模型接不接受這次執行要送的參數。
不跑任何階段、不需要目標與沙盒、不寫報告。
`--check-models` (#370): before a live run, one short request per model an agent uses, to see whether the model
accepts the parameters the run will send. Runs no phase, needs no target and no sandbox, writes no report."""
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from vibeharness.core.i18n import bi
from vibeharness.core.llm_gateway import LLMGateway
from vibeharness.core.transport import ModelRequest

# 檢查用的短請求 ／ The short request a check sends
_PING = [{"role": "system", "content": "You are a connectivity check."},
         {"role": "user", "content": "Reply with the single word OK."}]


@dataclass(frozen=True)
class ModelCheck:
    """一次檢查：別名、模型字串、用到它的代理，以及結果（成功時的 finish_reason 與 token，或失敗的原因）。
    One check: the alias, the model string, the agents using it, and the outcome (finish_reason and tokens when it
    succeeded, or why it failed)."""
    alias: str
    model: str
    agents: Tuple[str, ...]
    ok: bool
    detail: str


@dataclass
class _Group:
    """同一個別名、同一份參數（或同一個不能呼叫的原因）的代理 ／ The agents of one alias with one set of params (or one
    reason it cannot be called)."""
    agents: List[str]
    params: Optional[Dict[str, Any]] = None
    unavailable: Optional[str] = None


def check_models(gateway: LLMGateway) -> List[ModelCheck]:
    """每個代理用到的別名，每組不同的參數對主要模型與 `fallback_model` 各送一次短請求，參數和正式執行對那個代理送的
    一樣（`LLMGateway.request_params`）；別名不能呼叫時（`LLMGateway.live_unavailable_reason`）整個別名一行失敗、不送
    請求。依第一次出現的順序。
    One short request to the primary and one to the `fallback_model` per alias an agent uses and per distinct params,
    the params the run sends for that agent (`LLMGateway.request_params`); an alias that cannot be called
    (`LLMGateway.live_unavailable_reason`) is one failed line for the whole alias and sends nothing. In the order they
    first appear."""
    groups: Dict[Tuple[str, str], _Group] = {}
    for agent_id in gateway.agents_config:
        alias = gateway.settings.alias_for(agent_id)
        unavailable = gateway.live_unavailable_reason(alias)
        if unavailable is not None:
            groups.setdefault((alias, ""), _Group([], unavailable=unavailable)).agents.append(agent_id)
            continue
        info = dict(gateway.models_config.get(alias) or {})
        params = gateway.request_params(info, gateway.model_candidates(alias)[0], gateway.temperature_for(agent_id))
        key = (alias, json.dumps(params, sort_keys=True, default=str))
        groups.setdefault(key, _Group([], params=params)).agents.append(agent_id)
    checks: List[ModelCheck] = []
    for (alias, _), group in groups.items():
        candidates = gateway.model_candidates(alias)
        if group.params is None:
            checks.append(ModelCheck(alias, candidates[0], tuple(group.agents), False,
                                     f"LLMGatewayError: {group.unavailable}"))
            continue
        # 備援模型在正式執行時只在主要模型失敗後才被呼叫，所以這裡照樣檢查 ／ a run calls the fallback only after the
        # primary fails, so it is checked here regardless
        for model in candidates:
            checks.append(_check_one(gateway, alias, model, tuple(group.agents), group.params))
    return checks


def _attempts_note(params: Dict[str, Any]) -> str:
    """該次檢查依設定允許的嘗試上限（`num_retries + 1`），標示於送出請求後失敗的檢查行（#383）。
    The attempt budget allowed by the run's settings (`num_retries + 1`), shown on failed check lines (#383)."""
    raw = params.get("num_retries", 0)
    retries = raw if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0 else 0
    attempts = retries + 1
    unit_en = "attempt" if attempts == 1 else "attempts"
    return bi(f"最多 {attempts} 次嘗試", f"up to {attempts} {unit_en}")


def _check_one(gateway: LLMGateway, alias: str, model: str, agents: Tuple[str, ...],
               params: Dict[str, Any]) -> ModelCheck:
    """對一個候選模型送一次短請求 ／ One short request to one candidate model."""
    try:
        reply = gateway.transport.complete(ModelRequest(
            agent_id=agents[0], model_alias=alias, model=model, messages=_PING, params=dict(params)))
    except Exception as e:  # 供應商錯誤就是這次檢查要回報的結果 ／ a provider error is what this check reports
        # 先遮罩整段再取第一行：金鑰不會因為被截斷而漏掉遮罩 ／ redact the whole text before taking its first line, so
        # cutting it cannot leave a key unredacted
        first_line = (LLMGateway.safe_reason(str(e)).splitlines() or [""])[0]
        return ModelCheck(alias, model, agents, False, f"{type(e).__name__}: {first_line} ({_attempts_note(params)})")
    usage = (f"finish_reason={reply.finish_reason}, prompt={reply.prompt_tokens}, "
             f"completion={reply.completion_tokens}, reasoning={reply.reasoning_tokens}")
    if not reply.text.strip():
        return ModelCheck(alias, model, agents, False, bi("空白回答", "empty answer") + f" ({usage})")
    if reply.finish_reason == "length":
        return ModelCheck(alias, model, agents, False,
                          bi("輸出被 token 上限截斷", "cut off by the token limit") + f", finish_reason: length ({usage})")
    return ModelCheck(alias, model, agents, True, usage)


def check_lines(checks: List[ModelCheck]) -> List[str]:
    """每次檢查一行 ／ One line per check."""
    return [f"{c.alias} {c.model} ({', '.join(c.agents)}): "
            + (bi("正常", "OK") if c.ok else bi("失敗", "FAILED")) + f" {c.detail}" for c in checks]
