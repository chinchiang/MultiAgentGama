"""模型呼叫的接縫（core/transport.py）：閘道對每個候選模型送出一個 ModelRequest，轉接器失敗時改試下一個候選模型。
The model-call seam (core/transport.py): the gateway sends one ModelRequest per candidate model and tries the next
candidate when the adapter fails."""
import os
from types import SimpleNamespace

import pytest

from vibeharness.core.llm_gateway import NO_ANSWER, LLMGateway, LLMGatewayError
from vibeharness.core.transport import LiteLLMTransport, ModelReply, ModelRequest
from vibeharness.core.model_output import ANY, OutputSchema

CONFIG = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vibeharness", "config", "agents_config.yaml")


class _Recording:
    """記錄每個請求；`fail` 裡的模型字串拋出例外 ／ Records every request; model strings in `fail` raise."""

    def __init__(self, text='{"ok": 1}', fail=(), unavailable=None):
        self.text, self.fail, self.requests, self._unavailable = text, set(fail), [], unavailable

    @property
    def unavailable_reason(self):
        return self._unavailable

    def complete(self, request: ModelRequest) -> ModelReply:
        self.requests.append(request)
        if request.model in self.fail:
            raise RuntimeError(f"{request.model} is down")
        return ModelReply(self.text, "stop")


@pytest.fixture
def keys(monkeypatch):
    for var in ("ANTHROPIC_API_KEY", "ZAI_API_KEY", "DEEPSEEK_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.setenv(var, "test-key")


def test_an_answers_data_is_read_only_so_the_shared_no_answer_cannot_change(keys):
    gw = LLMGateway(CONFIG, execution_mode="live", transport=_Recording())
    answer = gw.generate("whitebox_reviewer_claude", "s", "u")

    with pytest.raises(TypeError):
        answer.data["ok"] = 2
    with pytest.raises(TypeError):
        NO_ANSWER.data["ok"] = 2
    assert answer.data["ok"] == 1 and dict(NO_ANSWER.data) == {}


def test_each_attempt_is_one_request_carrying_the_agent(keys):
    transport = _Recording()
    gw = LLMGateway(CONFIG, execution_mode="live", transport=transport)
    resp = gw.generate("whitebox_reviewer_claude", "system", "user", schema=OutputSchema(required={"ok": ANY}))
    assert resp.data["ok"] == 1 and not resp.simulated
    (request,) = transport.requests
    model = gw.models_config["claude"]
    assert (request.agent_id, request.model_alias, request.model) == ("whitebox_reviewer_claude", "claude", model["model"])
    assert request.messages == [{"role": "system", "content": request.messages[0]["content"]}, {"role": "user", "content": "user"}]
    assert request.params["api_key"] == "test-key" and request.params["timeout"] == 180 and "messages" not in request.params


def test_a_failed_primary_is_retried_on_the_fallback_model(keys):
    gw = LLMGateway(CONFIG, execution_mode="live")
    primary, fallback = gw.models_config["claude"]["model"], gw.models_config["claude"]["fallback_model"]
    gw.transport = transport = _Recording(fail={primary})
    gw.generate("whitebox_reviewer_claude", "system", "user", schema=OutputSchema(required={"ok": ANY}))
    assert [r.model for r in transport.requests] == [primary, fallback]
    assert gw.call_log[-1].model_name == fallback and gw.call_log[-1].mode == "live"


def test_an_unavailable_transport_means_simulated_output_or_a_live_failure(keys):
    reason = "the provider SDK is missing"
    hybrid = LLMGateway(CONFIG, execution_mode="hybrid", transport=_Recording(unavailable=reason))
    assert hybrid.generate("whitebox_reviewer_claude", "s", "u").simulated
    assert hybrid.call_log[-1].mode == "simulated" and hybrid.call_log[-1].reason == reason
    live = LLMGateway(CONFIG, execution_mode="live", transport=_Recording(unavailable=reason))
    with pytest.raises(LLMGatewayError, match=reason):
        live.generate("whitebox_reviewer_claude", "s", "u")


def test_litellm_adapter_reads_the_reply(monkeypatch):
    seen = {}

    def completion(**kwargs):
        seen.update(kwargs)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=None), finish_reason=3)])
    monkeypatch.setattr("vibeharness.core.transport.litellm", SimpleNamespace(completion=completion))
    reply = LiteLLMTransport().complete(ModelRequest("a", "x", "m-1", [{"role": "user", "content": "hi"}], {"temperature": 0.2}))
    assert reply == ModelReply("", None)
    assert seen == {"model": "m-1", "messages": [{"role": "user", "content": "hi"}], "temperature": 0.2}
    assert LiteLLMTransport().unavailable_reason is None
    monkeypatch.setattr("vibeharness.core.transport.litellm", None)
    assert "litellm is not installed" in LiteLLMTransport().unavailable_reason


def test_simulated_output_comes_from_the_caller():
    """閘道不再依代理名稱編造模擬輸出：由呼叫端提供，省略時是通用的狀態 dict。
    The gateway no longer makes up Simulated output by agent name: the caller provides it, and a generic status dict
    is used when it is omitted."""
    gw = LLMGateway(CONFIG, execution_mode="mock")
    seen = []

    def simulated(alias):
        seen.append(alias)
        return {"findings": []}
    first = gw.generate("whitebox_reviewer_claude", "s", "u", simulated=simulated)
    second = gw.generate("whitebox_reviewer_claude", "s", "u", simulated=simulated)
    assert seen == ["claude", "claude"] and first is not second
    assert first.data["findings"] == [] and first.simulated and first.mode == "simulated"
    default = gw.generate("whitebox_reviewer_claude", "s", "u")
    assert set(default.data) == {"status", "message"} and default.simulated
    assert "whitebox_reviewer_claude" in default.data["message"]


def test_scripted_answers_by_agent_and_raises_like_a_provider(scripted):
    """`scripted` 夾具：完全相符的代理 id 優先於 glob；腳本裡的例外在那次嘗試中拋出，閘道改試備援模型。
    The `scripted` fixture: an exact agent id wins over a glob; an exception in the script is raised in that attempt and
    the gateway tries the fallback model."""
    attempts = iter([RuntimeError("primary is down"), {"ok": 2}])
    transport = scripted({"whitebox_reviewer_*": {"ok": 1}, "whitebox_reviewer_glm": lambda request: next(attempts)})
    gw = LLMGateway(CONFIG, execution_mode="live", transport=transport)
    assert gw.generate("whitebox_reviewer_claude", "s", "u", schema=OutputSchema(required={"ok": ANY})).data["ok"] == 1
    assert gw.generate("whitebox_reviewer_glm", "s", "u", schema=OutputSchema(required={"ok": ANY})).data["ok"] == 2
    glm = gw.models_config["glm"]
    assert [r.model for r in transport.requests[1:]] == [glm["model"], glm["fallback_model"]]
    assert transport.prompts("whitebox_reviewer_glm") == [(transport.requests[1].messages[0]["content"], "u")] * 2


def test_litellm_transport_and_gateway_track_actual_tokens_and_usd_cost(tmp_path, monkeypatch):
    """`LiteLLMTransport` 擷取 `response.usage` 並經 `LLMGateway` 記錄實際 token 與 USD 花費，快取命中不重複計費（#294）。
    `LiteLLMTransport` extracts `response.usage` and `LLMGateway` records actual tokens and USD spend without
    double-counting cache hits (#294)."""
    import types
    import yaml
    from vibeharness.core.llm_gateway import DEFAULT_CONFIG_PATH, LLMGateway
    from vibeharness.core.transport import LiteLLMTransport, ModelReply, ModelRequest
    from vibeharness.reports.report_generator import ReportGenerator
    from vibeharness.core.models import MultiModelDebateResult, ThreatModelReport, VibeHarnessSummary

    fake_resp = types.SimpleNamespace(
        choices=[types.SimpleNamespace(message=types.SimpleNamespace(content='{"ok": true}'), finish_reason="stop")],
        usage=types.SimpleNamespace(
            prompt_tokens=1000, completion_tokens=500,
            completion_tokens_details=types.SimpleNamespace(reasoning_tokens=100),
        ),
    )
    monkeypatch.setattr("vibeharness.core.transport.litellm", types.SimpleNamespace(completion=lambda **kw: fake_resp))
    reply = LiteLLMTransport().complete(ModelRequest("a", "claude", "m", [{"role": "user", "content": "hi"}], {}))
    assert (reply.prompt_tokens, reply.completion_tokens, reply.reasoning_tokens) == (1000, 500, 100)

    with open(DEFAULT_CONFIG_PATH, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    cfg["models"]["claude"]["price_per_million_input"] = 3.0
    cfg["models"]["claude"]["price_per_million_output"] = 15.0
    cfg_path = tmp_path / "priced.yaml"
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")

    class _UsageTransport:
        unavailable_reason = None

        def complete(self, request):
            return ModelReply('{"ok": true}', "stop", prompt_tokens=1000, completion_tokens=500, reasoning_tokens=100)

    gw = LLMGateway(str(cfg_path), execution_mode="live", transport=_UsageTransport())
    gw.set_cache_dir(str(tmp_path / "cache"))
    gw.generate("whitebox_reviewer_claude", "sys", "usr")
    gw.generate("whitebox_reviewer_claude", "sys", "usr")  # 快取命中 ／ cache hit
    live_rec, cached_rec = gw.call_log[0], gw.call_log[1]
    assert (live_rec.prompt_tokens, live_rec.completion_tokens, live_rec.reasoning_tokens) == (1000, 500, 100)
    assert live_rec.cost_usd == 0.0105
    assert cached_rec.cached is True and cached_rec.prompt_tokens is None and cached_rec.cost_usd is None

    md = ReportGenerator().generate_markdown_report(
        summary=VibeHarnessSummary(
            overall_status="READY_TO_SHIP", total_whitebox_findings=0, distinct_whitebox_findings=0,
            confirmed_whitebox_bugs=0, whitebox_tests_generated=0, whitebox_tests_passed=0, whitebox_tests_failed=0,
            total_threats_modeled=0, critical_threats_count=0,
            blackbox_tests_executed=0, blackbox_tests_passed=0,
            blackbox_security_breaches=0, actual_prompt_tokens=1000, actual_completion_tokens=500,
            actual_reasoning_tokens=100, actual_cost_usd=0.0105,
        ),
        debate_result=MultiModelDebateResult(consensus_summary="c", arbitration_applied=True),
        threat_model=ThreatModelReport(system_description="s"),
        whitebox_results=[], blackbox_results=[], target_path=str(tmp_path),
    )
    assert "Actual model usage" in md and "1,000" in md and "$0.0105 USD" in md


def test_retried_and_invalid_live_calls_record_token_usage_and_cost(tmp_path):
    """`retried` 與 `invalid` 的真實模型呼叫也必須記錄 token 與美元費用（#319）。
    `retried` and `invalid` live LLM calls must also record token usage and USD cost (#319)."""
    from vibeharness.core.llm_gateway import LLMGateway
    from vibeharness.core.settings import load_settings
    from vibeharness.core.transport import ModelReply

    class _BadTransport:
        unavailable_reason = None

        def complete(self, request):
            return ModelReply(text="not json", finish_reason="length",
                              prompt_tokens=200, completion_tokens=100, reasoning_tokens=40)

    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(
        "global:\n  execution_mode: hybrid\n  retry_invalid_output: 1\n"
        "models:\n  claude:\n    model: anthropic/claude-test\n    api_key_env: __TEST_KEY__\n"
        "    price_per_million_input: 10.0\n    price_per_million_output: 20.0\n"
        "agents:\n  whitebox_reviewer_claude:\n    model_alias: claude\n",
        encoding="utf-8",
    )
    import os
    os.environ["__TEST_KEY__"] = "sk-test"
    try:
        gw = LLMGateway(settings=load_settings(str(cfg), origin="explicit"), transport=_BadTransport())
        gw.generate("whitebox_reviewer_claude", "sys", "usr", json_output=True)
        assert [r.mode for r in gw.call_log] == ["retried", "invalid"]
        for rec in gw.call_log:
            assert (rec.prompt_tokens, rec.completion_tokens, rec.reasoning_tokens) == (200, 100, 40)
            assert rec.cost_usd == 0.004
    finally:
        os.environ.pop("__TEST_KEY__", None)


@pytest.mark.parametrize("fallback_prices, expected", [(True, 0.005), (False, None)])
def test_fallback_usage_uses_its_own_rates(tmp_path, keys, fallback_prices, expected):
    from config_files import load_config, write_config

    cfg = load_config()
    primary = cfg["models"]["claude"]
    primary.update(price_per_million_input=30, price_per_million_output=100)
    if fallback_prices:
        cfg["models"]["secondary"] = dict(primary, model=primary["fallback_model"],
                                          price_per_million_input=1, price_per_million_output=4)

    class Usage(_Recording):
        def complete(self, request):
            super().complete(request)
            return ModelReply('{"ok": true}', "stop", prompt_tokens=1000, completion_tokens=1000)

    transport = Usage(fail={primary["model"]})
    gateway = LLMGateway(write_config(tmp_path, cfg), execution_mode="live", transport=transport)
    gateway.generate("whitebox_reviewer_claude", "s", "u")
    assert [r.model for r in transport.requests] == [primary["model"], primary["fallback_model"]]
    assert gateway.call_log[-1].cost_usd == expected


def test_blank_text_is_invalid_and_does_not_poison_cache(tmp_path, keys):
    transport = _Recording(text="  ")
    gateway = LLMGateway(CONFIG, execution_mode="live", transport=transport)
    gateway.set_cache_dir(str(tmp_path))
    args = ("whitebox_test_generator", "system", "user")
    assert gateway.generate(*args, json_output=False).mode == "invalid"
    assert not list(tmp_path.glob("*.json"))
    transport.text = "usable text"
    assert gateway.generate(*args, json_output=False).text == "usable text"
    assert gateway.generate(*args, json_output=False).cached
    assert len(transport.requests) == 2


def test_old_blank_text_cache_entry_is_a_miss_even_in_cache_only_mode(tmp_path, keys):
    import json

    transport = _Recording(text="valid")
    gateway = LLMGateway(CONFIG, execution_mode="live", transport=transport)
    gateway.set_cache_dir(str(tmp_path))
    args = ("whitebox_test_generator", "system", "user")
    gateway.generate(*args, json_output=False)
    entry_path, = tmp_path.glob("*.json")
    entry = json.loads(entry_path.read_text(encoding="utf-8"))
    entry_path.write_text(json.dumps(dict(entry, raw_text=" \t")), encoding="utf-8")
    gateway.cache_only = True
    with pytest.raises(LLMGatewayError):
        gateway.generate(*args, json_output=False)
    assert len(transport.requests) == 1
    gateway.cache_only = False
    assert gateway.generate(*args, json_output=False).text == "valid"
    assert len(transport.requests) == 2


def test_primary_fallback_cache_and_mock_keep_the_same_data_boundary(keys, tmp_path):
    secret = "sk-" + "proj-" + "Zq7" * 12
    gw = LLMGateway(CONFIG, execution_mode="live")
    model = gw.models_config["claude"]
    gw.transport = transport = _Recording(text='{"ok":"evidence ' + secret + '"}', fail={model["model"]})
    gw.set_cache_dir(str(tmp_path))
    args = ("whitebox_reviewer_claude", "system " + secret, "keep this " + secret)
    answer = gw.generate(*args)
    assert [r.model for r in transport.requests] == [model["model"], model["fallback_model"]]
    for request in transport.requests:
        assert secret not in str(request.messages)
        assert "keep this" in request.messages[-1]["content"]
    assert "evidence" in answer.data["ok"] and secret not in answer.data["ok"]
    assert gw.generate(*args).cached
    assert secret not in str(gw.call_log)
    cache, = tmp_path.glob("*.json")
    assert secret not in cache.read_text(encoding="utf-8")
    mock = LLMGateway(CONFIG, execution_mode="mock", transport=transport)
    mock.set_cache_dir(str(tmp_path))
    assert mock.generate(*args).simulated
    assert len(transport.requests) == 2


def test_legacy_cache_masks_credentials_without_contacting_a_provider(keys, tmp_path):
    """只讀舊快取時仍要遮蔽憑證。 ／ Redact credentials even on cache-only reads of legacy entries."""
    import json

    transport = _Recording()
    gateway = LLMGateway(CONFIG, execution_mode="live", transport=transport)
    gateway.set_cache_dir(str(tmp_path))
    args = ("whitebox_reviewer_claude", "system", "user")
    gateway.generate(*args)
    entry_path, = tmp_path.glob("*.json")
    entry = json.loads(entry_path.read_text(encoding="utf-8"))
    secret = "s3" + "cret-db-pass"
    entry["raw_text"] = json.dumps({"ok": f"keep postgres://app:{secret}@db/prod"})
    entry_path.write_text(json.dumps(entry), encoding="utf-8")
    gateway.cache_only = True
    reply = gateway.generate(*args)
    assert reply.cached and len(transport.requests) == 1
    assert "keep" in reply.data["ok"] and secret not in reply.data["ok"]


def test_unreadable_cache_respects_offline_policy_then_repairs(tmp_path, keys, monkeypatch):
    """解析不了的快取必須視為未命中，允許呼叫後才以新回應修復。
    An unreadable entry is a miss and is repaired only when requests are allowed."""
    import json

    transport = _Recording(text="first")
    gateway = LLMGateway(CONFIG, execution_mode="live", transport=transport)
    gateway.set_cache_dir(str(tmp_path))
    args = ("whitebox_test_generator", "system", "user")
    assert gateway.generate(*args, json_output=False).text == "first"
    entry, = tmp_path.glob("*.json")
    damaged = '{"raw_text":"stale","extra":[[]]}'
    entry.write_text(damaged, encoding="utf-8")
    loads = json.loads
    faults = []

    # 各平台 JSON 解碼深度上限不同，僅對損毀的項目模擬超過上限。
    # Decoder nesting limits vary by platform. Inject the limit only for the damaged entry.
    def decode(text, *args, **kwargs):
        if text == damaged:
            faults.append(text)
            raise RecursionError("JSON nesting limit")
        return loads(text, *args, **kwargs)

    monkeypatch.setattr(json, "loads", decode)
    gateway.cache_only = True
    with pytest.raises(LLMGatewayError):
        gateway.generate(*args, json_output=False)
    assert len(transport.requests) == 1 and entry.read_text(encoding="utf-8") == damaged

    gateway.cache_only = False
    transport.text = "recovered"
    fresh = gateway.generate(*args, json_output=False)
    assert fresh.text == "recovered" and not fresh.cached
    gateway.cache_only = True
    replay = gateway.generate(*args, json_output=False)
    assert replay.cached and replay.text == "recovered"
    assert len(transport.requests) == 2
    assert faults == [damaged, damaged]


def test_timeout_then_recovery_never_caches_simulated_evidence(scripted, tmp_path):
    """模型與備援均逾時後，下次呼叫仍能取得真實傳輸結果，只有成功的回應可重播。
    After both candidates time out, retry the transport on the next call and replay only its success."""
    agent = "whitebox_reviewer_claude"
    replies = iter([TimeoutError("primary timeout"), TimeoutError("fallback timeout"), {"ok": 2}])
    transport = scripted({agent: lambda request: next(replies)})
    gateway = LLMGateway(CONFIG, execution_mode="hybrid", transport=transport)
    gateway.set_cache_dir(str(tmp_path))
    schema = OutputSchema(required={"ok": ANY})

    def ask():
        return gateway.generate(agent, "system", "user", schema=schema)

    assert ask().simulated
    assert len(transport.requests) == 2 and "fallback timeout" in gateway.call_log[0].reason
    assert not list(tmp_path.glob("*.json"))
    assert ask().data == {"ok": 2}
    gateway.cache_only = True
    assert ask().data == {"ok": 2}
    assert len(transport.requests) == 3
    assert [(call.mode, call.cached) for call in gateway.call_log] == [
        ("simulated", False), ("live", False), ("live", True),
    ]


def test_calibration_cli_summary_exposes_retry_and_incomplete_pricing():
    """重試也計入，未知費用不能當成免費。 ／ Include retries and distinguish missing pricing from free calls."""
    import json
    from vibeharness.core.models import AgentCallRecord, VibeHarnessSummary
    from vibeharness.cli import _summary_json

    calls = [AgentCallRecord(agent_id="r", model_alias="a", model_name="m", mode=mode, prompt_tokens=30,
                             completion_tokens=10, cost_usd=price)
             for mode, price in [("retried", None), ("live", 0.05)]]
    summary = VibeHarnessSummary.model_construct(overall_status="NEEDS_FIXES", agent_calls=calls)
    usage = json.loads(_summary_json(summary, "live"))["usage"]
    assert usage["attempts"] == 2 and usage["prompt_tokens"] == 60 and usage["completion_tokens"] == 20
    assert usage["unpriced_attempts"] == 1 and usage["known_cost_usd"] == 0.05
