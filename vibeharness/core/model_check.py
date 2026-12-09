"""`--check-models`（#370）：正式執行前，對每個代理用到的模型送一次短請求，看模型接不接受這次執行要送的參數。
不跑任何階段、不需要目標與沙盒、不寫報告。
`--check-models` (#370): before a live run, one short request per model an agent uses, to see whether the model
accepts the parameters the run will send. Runs no phase, needs no target and no sandbox, writes no report."""
import json
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

from vibeharness.core.i18n import bi
from vibeharness.core.llm_gateway import LLMGateway, LLMGatewayError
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


def check_models(gateway: LLMGateway) -> List[ModelCheck]:
    """每個代理用到的別名，每組不同的參數送一次短請求，參數和正式執行對那個代理送的一樣（`LLMGateway.request_params`）；
    依第一次出現的順序。
    One short request per alias an agent uses and per distinct params, the params the run sends for that agent
    (`LLMGateway.request_params`); in the order they first appear."""
    groups: Dict[Tuple[str, str], List[str]] = {}
    params_of: Dict[Tuple[str, str], Dict[str, Any]] = {}
    failures: List[ModelCheck] = []
    for agent_id in gateway.agents_config:
        alias = gateway.settings.alias_for(agent_id)
        info = dict(gateway.models_config.get(alias) or {})
        model = str(info.get("model") or alias)
        unavailable = gateway.live_unavailable_reason(alias)
        if unavailable is not None:
            failures.append(ModelCheck(alias, model, (agent_id,), False, unavailable))
            continue
        try:
            params = gateway.request_params(info, model, gateway.temperature_for(agent_id))
        except LLMGatewayError as e:
            failures.append(ModelCheck(alias, model, (agent_id,), False, LLMGateway._safe_reason(str(e))))
            continue
        key = (alias, json.dumps(params, sort_keys=True, default=str))
        groups.setdefault(key, []).append(agent_id)
        params_of[key] = params
    checks = list(failures)
    for key, agents in groups.items():
        alias = key[0]
        info = gateway.models_config.get(alias) or {}
        # 備援模型在正式執行時只在主要模型失敗後才被呼叫，所以這裡照樣檢查 ／ a run calls the fallback only after the
        # primary fails, so it is checked here regardless
        candidates = [str(info.get("model") or alias)] + ([str(info["fallback_model"])] if info.get("fallback_model") else [])
        for model in candidates:
            checks.append(_check_one(gateway, alias, model, tuple(agents), params_of[key]))
    return checks


def _check_one(gateway: LLMGateway, alias: str, model: str, agents: Tuple[str, ...],
               params: Dict[str, Any]) -> ModelCheck:
    """對一個候選模型送一次短請求 ／ One short request to one candidate model."""
    try:
        reply = gateway.transport.complete(ModelRequest(
            agent_id=agents[0], model_alias=alias, model=model, messages=_PING, params=dict(params)))
    except Exception as e:  # 供應商錯誤就是這次檢查要回報的結果 ／ a provider error is what this check reports
        first_line = (str(e).splitlines() or [""])[0]
        return ModelCheck(alias, model, agents, False, f"{type(e).__name__}: {LLMGateway._safe_reason(first_line)}")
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
