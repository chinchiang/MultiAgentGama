"""呼叫紀錄帶著每次呼叫的種類：代理宣告的 kind 經閘道寫進每一筆紀錄與每個送給 transport 的請求，
在閘道之外當掉的呼叫也一樣，JSON 報告與 partial 報告的 agent_calls 都看得到。
The call log carries each call's kind: the kind an agent declares goes through the gateway into every record and
every request sent to the transport, including a call that crashed outside the gateway, and the JSON and partial
reports' agent_calls show it."""
import json
from collections import Counter

import pytest

from config_files import CONFIG
from vibeharness.core.harness import VibeHarnessCommander
from vibeharness.core.models import CallKind

_APP = "def greet(name):\n    if name is None:\n        raise ValueError('name required')\n    return 'hi ' + name\n"
_VALID_TEST = ("import pytest\nfrom app import greet\n\ndef test_none():\n"
               "    with pytest.raises(ValueError):\n        greet(None)\n")
_THREAT = {
    "threat_id": "T1", "stride_category": "Tampering", "title": "t", "description": "d", "asset_at_risk": "a",
    "attack_vector": "greet", "trust_boundary_crossed": "b", "severity": "HIGH", "attack_scenario": "s",
    "test_verification_goal": "g",
}
# 每個代理、每種呼叫應有的紀錄筆數 ／ How many records each agent should have of each kind of call
_EXPECTED = Counter({
    ("whitebox_reviewer_claude", "reviewer"): 1, ("whitebox_reviewer_deepseek", "reviewer"): 1,
    ("whitebox_reviewer_glm", "reviewer"): 1, ("whitebox_reviewer_gemini", "reviewer"): 1,
    ("whitebox_verifier_deepseek", "verifier"): 1, ("whitebox_verifier_glm", "verifier"): 1,
    ("whitebox_verifier_gemini", "verifier"): 1,
    ("whitebox_test_generator", "test_generator"): 1, ("whitebox_test_generator", "heal"): 1,
    ("blackbox_threat_modeler", "threat_modeler"): 1,
    ("blackbox_test_synthesizer", "synthesizer"): 1,
})


def _target(tmp_path):
    target = tmp_path / "app"
    target.mkdir()
    (target / "app.py").write_text(_APP, encoding="utf-8")
    return target


def _run(scripted, tmp_path, crashes):
    """以腳本化的模型跑完整個流程；`crashes` 裡的（代理, 種類）在閘道之外當掉（transport 表達不了），
    讓 fan_out 以 record_failure 記錄。回傳 transport 與閘道的 call_log。
    Runs the whole pipeline against scripted models; the (agent, kind) pairs in `crashes` crash outside the gateway
    (the transport cannot express that), so fan_out books them through record_failure. Returns the transport and the
    gateway's call_log."""
    def test_generator(request):
        # 第一次產生的程式碼無效，觸發修復；修復呼叫回有效的程式碼
        # The first generated code is invalid, which triggers a heal; the heal call answers with valid code
        return _VALID_TEST if request.kind is CallKind.HEAL else {"tests": [{"code": "def test_broken(:\n"}]}

    transport = scripted({
        "whitebox_reviewer_claude": {"findings": [{
            "symbol_name": "greet", "severity": "HIGH", "title": "None crash", "description": "d",
            "root_cause": "r", "suspected_vibe_flaw": "v", "suggested_test_scenario": "call greet(None)",
        }]},
        "whitebox_reviewer_*": {"findings": []},
        "whitebox_verifier_*": {"verdicts": [{"index": 0, "verdict": "confirm", "reason": "real"}]},
        "whitebox_test_generator": test_generator,
        "blackbox_threat_modeler": {"threats": [_THREAT]},
    })
    commander = VibeHarnessCommander(config_path=CONFIG, execution_mode="live", transport=transport)
    generate = commander.gateway.generate

    def crashing(agent_id, *args, **kwargs):
        if (agent_id, kwargs.get("kind")) in crashes:
            raise RuntimeError(f"{kwargs['kind'].value} exploded")
        return generate(agent_id, *args, **kwargs)
    commander.gateway.generate = crashing

    commander.run_full_pipeline(target_dir=str(_target(tmp_path)), output_report_path=str(tmp_path / "r.md"))
    return transport, commander.gateway.call_log


_SYNTHESIS_CRASH = {("blackbox_test_synthesizer", CallKind.SYNTHESIZER)}


def test_every_record_and_request_carries_its_calls_kind_including_a_heal_and_a_crash(scripted, tmp_path):
    transport, log = _run(scripted, tmp_path, _SYNTHESIS_CRASH)

    assert Counter((r.agent_id, r.kind) for r in log) == _EXPECTED
    (crash,) = [r for r in log if r.agent_id == "blackbox_test_synthesizer"]
    assert crash.mode == "invalid" and "synthesizer exploded" in (crash.reason or "")
    # 每個送給 transport 的請求都帶著和它的紀錄相同的種類（當掉的合成沒有送出請求）
    # Every request sent to the transport carries the same kind as its record (the crashed synthesis sent none)
    assert Counter((r.agent_id, r.kind) for r in transport.requests) == \
        Counter((r.agent_id, r.kind) for r in log if r.agent_id != "blackbox_test_synthesizer")


def test_a_heal_that_crashes_outside_the_gateway_is_booked_as_a_test_generator_call(scripted, tmp_path):
    # 修復在閘道之外當掉時，當掉的是測試產生這次呼叫：fan_out 以它的種類記錄，而不是修復
    # When the heal crashes outside the gateway, what crashed is the test-generation call: fan_out books it under
    # that call's kind, not the heal's
    _transport, log = _run(scripted, tmp_path, _SYNTHESIS_CRASH | {("whitebox_test_generator", CallKind.HEAL)})

    records = [r for r in log if r.agent_id == "whitebox_test_generator"]
    assert [(r.kind, r.mode) for r in records] == [("test_generator", "live"), ("test_generator", "invalid")]
    assert "heal exploded" in (records[1].reason or "")


def test_the_json_and_partial_reports_show_each_calls_kind(tmp_path, monkeypatch):
    target = _target(tmp_path)
    commander = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    commander.run_full_pipeline(target_dir=str(target), output_report_path=str(tmp_path / "r.json"),
                                output_format="json")
    complete = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    calls = complete["summary"]["agent_calls"]
    assert {(c["agent_id"], c["kind"]) for c in calls} >= {
        ("whitebox_reviewer_claude", "reviewer"), ("blackbox_threat_modeler", "threat_modeler"),
        ("blackbox_test_synthesizer", "synthesizer"),
    }
    assert all(c["kind"] for c in calls)

    crashing = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    secret = "sk-proj-" + "1234567890abcdef" * 2
    failure = RuntimeError(f"provider melted OPENAI_API_KEY={secret}")

    def stop_before_threat_model(*args, **kwargs):
        raise failure

    monkeypatch.setattr(crashing.threat_modeler, "model_system", stop_before_threat_model)
    with pytest.raises(RuntimeError) as caught:
        crashing.run_full_pipeline(target_dir=str(target), output_report_path=str(tmp_path / "p.md"))
    assert caught.value is failure
    raw = (tmp_path / "p.md.partial.json").read_text(encoding="utf-8")
    assert secret not in raw
    partial = json.loads(raw)
    assert partial["error"]["message"].startswith("provider melted") and "<REDACTED:" in partial["error"]["message"]
    assert partial["partial"] is True and partial["phase_reached"] == 3
    for field in ("tool", "schema_version", "target_path"):
        assert partial[field] == complete[field]
    for field in ("harness_version", "execution_mode"):
        assert partial[field] == complete["summary"]["run"][field]
    assert partial["whitebox_tests"] == complete["whitebox"]["generated_tests"]
    results = [(r["test_id"], r["status"]) for r in partial["whitebox_results"]]
    assert results and results == [(r["test_id"], r["status"]) for r in complete["whitebox"]["test_results"]]
    # 威脅建模當掉之前只跑了白箱的代理 ／ Only the white-box agents ran before the threat modeler crashed
    assert partial["agent_calls"]
    agents = [c["agent_id"] for c in partial["agent_calls"]]
    assert agents == [c["agent_id"] for c in calls if c["agent_id"].startswith("whitebox_")]
    assert agents == sorted(agents)
    assert {c["kind"] for c in partial["agent_calls"]} <= {"reviewer", "verifier", "test_generator", "heal"}
