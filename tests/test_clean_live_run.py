"""`clean_live_run` 夾具本身的基準：乾淨小目標在 live 模式＋假 litellm 下是 READY_TO_SHIP，沒有任何證據缺口。
建在這個夾具上的測試（例如 #195 的 `--baseline` 測試）用它斷言判定本身；mock 模式一定有 `simulated` 缺口，做不到（#200）。
The baseline of the `clean_live_run` fixture itself: the clean small target is READY_TO_SHIP in live mode with the
fake litellm, with no evidence gap. Tests built on the fixture (such as #195's `--baseline` test) assert the Verdict
itself with it, which mock mode, always carrying the `simulated` gap, cannot (#200)."""
import json

import pytest
import yaml

import clean_live
from vibeharness.cli import _summary_json
from vibeharness.core import gate


def test_the_clean_target_is_ready_to_ship_with_no_evidence_gap(clean_live_run):
    """乾淨目標跑完是 READY_TO_SHIP、沒有缺口、沒有阻擋的命中；之後若有新缺口在乾淨目標上成立，這裡先紅，而不是讓建在
    夾具上的測試悄悄失去意義（#200）。它用的設定至少有兩個不同的審查與驗證模型、突變測試關閉，這些缺口不成立是夾具
    保證的，不是剛好。沒有測試因為缺套件而沒跑成，summary JSON 的 missing_target_packages 是 {}，不是沒有這個鍵（#372）。
    The clean target ends READY_TO_SHIP with no gap and no blocking hit; a future gap that fires on the clean target
    turns this red first, instead of quietly weakening every test built on the fixture (#200). The config it ran with
    has at least two distinct reviewer and verifier models and mutation testing off, so those gaps are false by the
    fixture, not by chance. No test was stopped by a missing package, so the summary JSON's missing_target_packages is
    {}, not an absent key (#372)."""
    summary = clean_live_run()
    with open(clean_live_run.config_path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    aliases = {kind: {a["model_alias"] for name, a in cfg["agents"].items() if name.startswith(f"whitebox_{kind}_")}
               for kind in ("reviewer", "verifier")}
    assert len(aliases["reviewer"]) >= 2 and len(aliases["verifier"]) >= 2, aliases
    assert cfg["global"]["mutation_testing"] is False
    assert summary.inconclusive_reasons == []
    assert summary.overall_status == "READY_TO_SHIP"
    assert summary.blocking_rule_hits == 0 and summary.whitebox_tests_failed == 0
    assert summary.blackbox_security_breaches == 0
    assert json.loads(_summary_json(summary, "live"))["missing_target_packages"] == {}


def test_a_config_edit_reaches_the_run(clean_live_run):
    """`config` 改的設定確實用在這次執行：只留一位驗證者時，交叉驗證不成立，乾淨目標變成 INCONCLUSIVE（#200）。
    A `config` edit is really used by the run: with one verifier left, cross-verification cannot happen and the clean
    target becomes INCONCLUSIVE (#200)."""
    def one_verifier(cfg):
        for name in [n for n in cfg["agents"] if n.startswith("whitebox_verifier_")][1:]:
            del cfg["agents"][name]

    summary = clean_live_run(config=one_verifier)
    assert summary.overall_status == "INCONCLUSIVE"
    assert any("verif" in reason for reason in summary.inconclusive_reasons), summary.inconclusive_reasons


def _dropping(kind):
    """乾淨回答，只有一處多了丟掉的項目：`review` 時 Claude 審查者的回答多一筆沒有 title／description 的 CRITICAL 發現
    與一個不是物件的項目，`threat` 時威脅模型的回答多一個不是物件的項目（威脅的 schema 留下每個物件，所以它丟掉的就是
    不是物件的項目）。
    The clean answers with dropped items in one place: for `review` the Claude reviewer's answer also holds a CRITICAL
    finding without title / description and an entry that is not an object, for `threat` the threat model's answer
    also holds an entry that is not an object (the threat schema keeps every object, so a non-object is what it
    drops)."""
    def answer(system, user):
        if kind == "review" and "white-box AI code auditor" in system and "(Claude)" in system:
            return json.dumps({"findings": [clean_live._FINDING, {"severity": "CRITICAL", "symbol_name": "add"},
                                            "garbage"]})
        if kind == "threat" and "Threat Modeling Specialist" in system:
            return json.dumps({"system_description": "A calculator.", "entrypoints": ["add"],
                               "trust_boundaries": ["caller to calc"], "assets": ["results"],
                               "threats": [clean_live._THREAT, "garbage"]})
        return clean_live.respond(system, user)
    return answer


def _dropped_reasons(summary, agent):
    """點名 `agent` 丟掉項目的那幾筆缺口原因（#406）。
    The gap reasons naming `agent` for dropped items (#406)."""
    return [r for r in summary.inconclusive_reasons if "dropped" in r and agent in r]


def test_a_finding_dropped_from_a_reviewer_answer_is_an_evidence_gap(clean_live_run):
    """審查者的回答裡有一筆不可用的 CRITICAL 發現被丟掉：只測了那筆良性的發現就不能算可以出貨，丟掉的數字是證據缺口，
    點名代理與數量（#406）。
    A reviewer answer holding an unusable CRITICAL finding that was dropped: having tested only the benign finding is
    not ready to ship, the drop is an evidence gap naming the agent and the count (#406)."""
    summary = clean_live_run(responder=_dropping("review"))
    assert summary.overall_status == "INCONCLUSIVE", summary.inconclusive_reasons
    # 新的 GapCode 成員用 hasattr 讀：master 上先失敗在判定 ／ The new GapCode member is read with hasattr: master fails
    # on the Verdict first
    assert hasattr(gate.GapCode, "DROPPED_ITEMS")
    reasons = _dropped_reasons(summary, "whitebox_reviewer_claude")
    assert len(reasons) == 1 and "2 item(s)" in reasons[0], summary.inconclusive_reasons


def test_a_threat_dropped_from_a_threat_model_answer_is_an_evidence_gap(clean_live_run):
    """威脅模型的回答裡有一筆不可用的威脅被丟掉：未測威脅的缺口看不到它，所以丟掉的數字本身是證據缺口（#406）。
    A threat-model answer holding an unusable threat that was dropped: the untested-threats gap cannot see it, so the
    drop itself is an evidence gap (#406)."""
    summary = clean_live_run(responder=_dropping("threat"))
    assert summary.overall_status == "INCONCLUSIVE", summary.inconclusive_reasons
    assert hasattr(gate.GapCode, "DROPPED_ITEMS")
    reasons = _dropped_reasons(summary, "blackbox_threat_modeler")
    assert len(reasons) == 1 and "1 item(s)" in reasons[0], summary.inconclusive_reasons


def test_a_cache_only_replay_of_dropped_items_gives_the_same_gap(clean_live_run, fake_live, tmp_path):
    """同一組丟掉項目的回答先以回應快取跑一次，再以 --cache-only 重播（供應商一被呼叫就失敗）：重播也是 INCONCLUSIVE，
    缺口點名同一個代理與數量（#406）。
    The same answers with dropped items run once into the response cache, then replayed with --cache-only (a provider
    call fails the test): the replay is INCONCLUSIVE too, its gap naming the same agent and count (#406)."""
    from vibeharness.core.harness import VibeHarnessCommander

    def cached(cfg):
        cfg["global"]["cache_dir"] = str(tmp_path.parent / (tmp_path.name + "_cache"))
    first = clean_live_run(responder=_dropping("review"), config=cached)
    fake_live(lambda system, user: pytest.fail("the cache-only replay called the provider"))
    commander = VibeHarnessCommander(config_path=clean_live_run.config_path, execution_mode="live")
    commander.gateway.cache_only = True
    replay = commander.run_full_pipeline(target_dir=str(clean_live_run.target),
                                         output_report_path=str(tmp_path / "replay.md"))
    assert replay.overall_status == "INCONCLUSIVE", replay.inconclusive_reasons
    reasons = _dropped_reasons(replay, "whitebox_reviewer_claude")
    assert len(reasons) == 1 and "2 item(s)" in reasons[0], replay.inconclusive_reasons
    assert reasons == _dropped_reasons(first, "whitebox_reviewer_claude")


def _failing_build(model):
    """取代 `model` 建構的函式：照樣拋出 pydantic 真正的 ValidationError，模擬 mapper 的 bug（#410）。
    Stands in for building `model`: raises pydantic's real ValidationError, as a bug in the mapper would (#410)."""
    def build(**fields):
        return model.model_validate({})
    return build


@pytest.mark.parametrize("module, model, agent", [
    ("vibeharness.agents.whitebox.multi_reviewer", "ReviewFinding", "whitebox_reviewer_claude"),
    ("vibeharness.agents.blackbox.threat_modeler", "ThreatItem", "blackbox_threat_modeler"),
])
def test_a_finding_or_threat_the_mapper_fails_to_build_is_not_skipped_quietly(clean_live_run, monkeypatch, module,
                                                                             model, agent):
    """mapper 建不出發現或威脅（這裡強制讓建構拋出 ValidationError）不再記一行警告、悄悄略過那一項：錯誤往外拋，整個批次
    記成當掉的呼叫，INVALID_OUTPUT 缺口點名代理與 ValidationError，判定是 INCONCLUSIVE（#410）。
    A finding or threat the mapper fails to build (here building is forced to raise ValidationError) is no longer
    skipped quietly after a warning: the error propagates, the batch is booked as a crashed call, and the
    INVALID_OUTPUT gap names the agent and ValidationError, so the verdict is INCONCLUSIVE (#410)."""
    import importlib
    target = importlib.import_module(module)
    monkeypatch.setattr(target, model, _failing_build(getattr(target, model)))
    summary = clean_live_run()
    assert summary.overall_status == "INCONCLUSIVE", summary.inconclusive_reasons
    crashed = [r for r in summary.inconclusive_reasons if "crashed before answering" in r]
    assert len(crashed) == 1 and agent in crashed[0] and "ValidationError" in crashed[0], summary.inconclusive_reasons
    # 模型已經回答：那一段的原因說代理處理回答時失敗，不是產生輸出前就當掉（#413）
    # The model had answered: the entry's reason says the agent failed while handling the answer, not that it
    # crashed before producing output (#413)
    assert "agent failed while handling the answer it received" in crashed[0], crashed[0]
    assert "agent call crashed before producing output" not in crashed[0], crashed[0]
