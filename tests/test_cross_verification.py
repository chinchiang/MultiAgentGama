"""跨模型驗證：沒有模型會評判自己的發現，判定結果由投票決定。
Cross-model verification: no model judges its own finding, and verdicts are decided by vote."""
import json
import os
import re

from clean_live import assert_only_gap
from vibeharness.core.llm_gateway import LLMGateway
from vibeharness.core.models import ReviewFinding, FindingSeverity, CodeSymbol
from vibeharness.agents.whitebox.debater import MultiModelDebater
from vibeharness.reports.report_generator import ReportGenerator

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(REPO_ROOT, "vibeharness", "config", "agents_config.yaml")


def _finding(fid, model, corroborating=(), symbol="get_order"):
    return ReviewFinding(
        finding_id=fid, reviewer_name=model.title(), model_alias=model, file_path="app.py", symbol_name=symbol,
        severity=FindingSeverity.HIGH, title=f"title {fid}", description="", root_cause="",
        suspected_vibe_flaw="", suggested_test_scenario="", corroborating_models=list(corroborating),
        corroborated_by=[m.title() for m in corroborating]
    )


def _gateway(scripted, rulings):
    """rulings：{驗證者別名: {發現 id: 判定}}；回傳 live 閘道，以及每個驗證者看到了哪些發現。
    rulings: {verifier_alias: {finding_id: verdict}}; returns a live gateway and which findings each verifier was
    shown."""
    shown = {}

    def rule(request):
        alias = request.model_alias
        ids = re.findall(r"Title: title (\w+)", request.messages[1]["content"])
        shown.setdefault(alias, []).extend(ids)
        verdicts = [
            {"index": i, "verdict": rulings.get(alias, {}).get(fid, "unsure"), "reason": f"{alias} on {fid}"}
            for i, fid in enumerate(ids)
        ]
        return {"verdicts": verdicts}
    return LLMGateway(CONFIG, execution_mode="live", transport=scripted({"whitebox_verifier_*": rule})), shown


def test_no_model_verifies_its_own_or_a_corroborated_finding(scripted):
    gateway, shown = _gateway(scripted, {})
    findings = [_finding("A", "claude"), _finding("B", "deepseek", corroborating=["glm"])]
    MultiModelDebater(gateway).arbitrate(findings)
    assert sorted(shown["claude"]) == ["B"]
    assert sorted(shown["deepseek"]) == ["A"]
    assert sorted(shown["glm"]) == ["A"]  # glm 已經回報過 B，因此不會再問它 B ／ glm already reported B, so it is not asked about B
    assert sorted(shown["gemini"]) == ["A", "B"]


def test_majority_decides_and_ties_are_kept(scripted):
    gateway, _ = _gateway(scripted, {
        "deepseek": {"A": "reject", "B": "confirm", "C": "reject"},
        "glm": {"A": "reject", "B": "reject", "C": "unsure"},
        "claude": {"D": "reject"},
        "gemini": {"A": "unsure", "B": "unsure", "C": "unsure", "D": "unsure"},
    })
    findings = [
        _finding("A", "claude"),                               # 0 票確認對 2 票駁回 -> 有爭議 ／ 0 confirm vs 2 reject -> disputed
        _finding("B", "claude"),                               # 1 對 1 -> 平手，保留 ／ 1 vs 1 -> tie, kept
        # 0 對 1，但應投票的有 3 位：駁回沒有過半，保留（#183 第 6 項） ／ 0 vs 1 of 3 asked: no reject majority, kept
        # (#183 item 6)
        _finding("C", "claude"),
        _finding("D", "deepseek", corroborating=["glm"]),  # 佐證對 claude 駁回 -> 平手，保留 ／ corroborated vs claude reject -> tie, kept
    ]
    result = MultiModelDebater(gateway).arbitrate(findings)
    assert result.arbitration_applied
    assert [f.finding_id for f in result.confirmed_findings] == ["B", "C", "D"]
    assert [f.finding_id for f in result.disputed_findings] == ["A"]
    # B、C、D 未決：保留下來測試，但不算多數確認
    # B, C and D are undecided: kept for testing, but not majority-confirmed
    assert result.undecided_count == 3
    assert len(result.confirmed_findings) - result.undecided_count == 0
    # 一致的決定性票數只算已決定的發現（A 的 2 票駁回），未決平手不計入分母（#286）
    # Agreeing decisive votes count only decided findings (A's 2 rejects); undecided ties stay out of the denominator (#286)
    assert abs(result.model_agreement_ratio - 1.0) < 1e-9
    votes_a = {v.model_alias: v.verdict for v in result.disputed_findings[0].verification_votes}
    assert votes_a == {"deepseek": "reject", "glm": "reject", "gemini": "unsure"}


def test_corroborated_finding_with_confirming_verifier_is_confirmed_unanimously(scripted):
    gateway, _ = _gateway(scripted, {"claude": {"D": "confirm"}})
    result = MultiModelDebater(gateway).arbitrate(
        [_finding("D", "deepseek", corroborating=["glm"])]
    )
    assert [f.finding_id for f in result.confirmed_findings] == ["D"]
    assert result.model_agreement_ratio == 1.0


def test_bogus_rulings_are_ignored(fake_live):
    fake_live(lambda s, u: json.dumps({"verdicts": [
        {"index": 7, "verdict": "reject"}, {"index": "0", "verdict": "reject"},
        {"index": 0, "verdict": "maybe"}, {"index": 0, "verdict": "reject"}, {"index": 0, "verdict": "confirm"},
    ]}))
    # 同一索引有衝突票時整批無效，不能依先後順序駁回。 ／ Conflicting votes invalidate the batch, regardless of order.
    gateway = LLMGateway(CONFIG, execution_mode="live")
    result = MultiModelDebater(gateway).arbitrate([_finding("A", "claude")])
    assert gateway.invalid_calls and not result.disputed_findings
    assert [f.finding_id for f in result.confirmed_findings] == ["A"]
    assert not result.confirmed_findings[0].verification_votes
    fake_live(lambda s, u: json.dumps({"verdicts": [{"index": "0", "verdict": "reject"}]}))
    result = MultiModelDebater(LLMGateway(CONFIG, execution_mode="live")).arbitrate([_finding("A", "claude")])
    assert [f.finding_id for f in result.disputed_findings] == ["A"]
    assert len(result.disputed_findings[0].verification_votes) == 3


def test_unusable_or_unsure_verifiers_leave_findings_unfiltered(scripted):
    transport = scripted({"whitebox_verifier_deepseek": "not json", "*": {"verdicts": [{"index": 0, "verdict": "unsure"}]}})
    gateway = LLMGateway(CONFIG, execution_mode="live", transport=transport)
    result = MultiModelDebater(gateway).arbitrate([_finding("A", "claude")])
    assert not result.arbitration_applied
    assert [f.finding_id for f in result.confirmed_findings] == ["A"]
    assert result.model_agreement_ratio is None
    assert gateway.invalid_calls  # 無法使用的驗證者輸出仍會揭露為證據缺口 ／ the unusable verifier output is still disclosed as an evidence gap


def test_verifiers_see_the_code_of_the_finding(fake_live, tmp_path):
    prompts = []
    fake_live(lambda s, u: prompts.append(u) or '{"verdicts": []}')
    sym = CodeSymbol(name="get_order", symbol_type="function", file_path="app.py", line_start=1, line_end=2,
                     signature="get_order(o)", source_code="def get_order(o):\n    return o['id']", parameters=["o"])
    MultiModelDebater(LLMGateway(CONFIG, execution_mode="live")).arbitrate(
        [_finding("A", "claude")], symbols=[sym], root_dir=str(tmp_path)
    )
    assert prompts and all("return o['id']" in p for p in prompts)


def test_report_shows_votes_and_agreement(scripted):
    from vibeharness.core.models import ThreatModelReport, VibeHarnessSummary
    gateway, _ = _gateway(scripted, {"deepseek": {"A": "reject"}, "glm": {"A": "reject"}})
    result = MultiModelDebater(gateway).arbitrate([_finding("A", "claude")])
    summary = VibeHarnessSummary(
        overall_status="INCONCLUSIVE", total_whitebox_findings=1, confirmed_whitebox_bugs=0,
        whitebox_tests_passed=0, whitebox_tests_failed=0, total_threats_modeled=0,
        critical_threats_count=0, blackbox_tests_passed=0, blackbox_security_breaches=0
    )
    threat_model = ThreatModelReport(system_description="", entrypoints=[], trust_boundaries=[], assets=[], threats=[])
    md = ReportGenerator().generate_markdown_report(summary, result, threat_model, [], [], "app")
    assert "Cross-Model Agreement** | `100.0%`" in md
    assert "deepseek: reject (deepseek on A)" in md


def test_one_reject_beside_unsure_or_a_failed_batch_does_not_dispute(scripted):
    """駁回必須過半數「應投票的驗證者」，不是過半數「回來的票」：只說服一個模型不夠讓缺陷不被測試（#183 第 6 項）。
    Rejects must be a majority of the verifiers asked, not of the votes that came back: convincing one model is not
    enough to keep a defect from being tested (#183 item 6)."""
    transport = scripted({
        "whitebox_verifier_deepseek": {"verdicts": [{"index": 0, "verdict": "reject", "reason": "not a defect"}]},
        "whitebox_verifier_glm": "not json",
        "*": {"verdicts": [{"index": 0, "verdict": "unsure"}]},
    })
    result = MultiModelDebater(LLMGateway(CONFIG, execution_mode="live", transport=transport)).arbitrate(
        [_finding("A", "claude")])
    assert [f.finding_id for f in result.confirmed_findings] == ["A"]
    assert result.disputed_findings == []


def test_a_reject_majority_of_the_verifiers_asked_disputes(scripted):
    gateway, _ = _gateway(scripted, {"deepseek": {"A": "reject"}, "glm": {"A": "reject"}, "gemini": {"A": "confirm"}})
    result = MultiModelDebater(gateway).arbitrate([_finding("A", "claude")])
    assert [f.finding_id for f in result.disputed_findings] == ["A"]


# --- 多樣性與「不裁決自家發現」依實際的模型，不依別名（#183 第 8 項） ------------------------------
# --- Diversity and "never rule on your own finding" go by the actual model, not the alias (#183 item 8) ---

def _one_model_config(tmp_path):
    """四個審查／驗證別名都指向同一個模型字串，別名本身維持不同。
    All four reviewer / verifier aliases point at one model string; the aliases themselves stay distinct."""
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from config_files import load_config, write_config

    cfg = load_config()
    for alias in ("claude", "deepseek", "gemini", "glm"):
        cfg["models"][alias]["model"] = "gemini/gemini-same"
    return write_config(tmp_path, cfg, "one_model.yaml")


def test_aliases_on_one_model_are_one_reviewer_model_for_the_gate(clean_live_run):
    """四個別名指向同一個模型字串：閘門依實際的模型算多樣性，「只有一個審查模型」是唯一的缺口，判定是 INCONCLUSIVE。
    用 `clean_live_run` 跑，所以斷言的是判定本身（#183 第 8 項、#200、#207）。
    Four aliases on one model string: the gate counts diversity by the actual model, so "only one reviewer model" is
    the only gap and the Verdict is INCONCLUSIVE. It runs on `clean_live_run`, so it asserts the Verdict itself
    (#183 item 8, #200, #207)."""
    def one_model(cfg):
        for alias in ("claude", "deepseek", "gemini", "glm"):
            cfg["models"][alias]["model"] = "gemini/gemini-same"

    summary = clean_live_run(config=one_model)
    assert summary.reviewer_models == ["claude", "deepseek", "gemini", "glm"]
    assert_only_gap(summary, "Only one distinct reviewer model (claude/deepseek/gemini/glm)")


def test_a_verifier_on_the_reporters_model_does_not_rule_on_its_finding(scripted, tmp_path):
    shown = {}

    def rule(request):
        ids = re.findall(r"Title: title (\w+)", request.messages[1]["content"])
        shown.setdefault(request.model_alias, []).extend(ids)
        return {"verdicts": [{"index": i, "verdict": "reject", "reason": "x"} for i in range(len(ids))]}

    gateway = LLMGateway(_one_model_config(tmp_path), execution_mode="live",
                         transport=scripted({"whitebox_verifier_*": rule}))
    debater = MultiModelDebater(gateway)
    assert len(debater.verifiers) == 1  # 同一個模型只投一票 ／ one model votes once
    result = debater.arbitrate([_finding("A", "claude")])
    assert shown == {}
    assert not result.arbitration_applied


def test_a_live_finding_shaped_like_bilingual_text_reaches_the_verifier_whole(scripted):
    """真實模型寫出「中文 ／ English」形狀的發現：驗證者要看到整段，不是只看到最後的英文（#183 第 19 項）。
    A live finding shaped like "中文 ／ English": the verifier sees all of it, not just the last English part (#183
    item 19)."""
    seen = []

    def rule(request):
        seen.append(request.messages[1]["content"])
        return {"verdicts": [{"index": 0, "verdict": "confirm", "reason": "x"}]}

    finding = _finding("A", "claude").model_copy(update={
        "title": "search 參數的 SQL 注入可讀取全部訂單 ／ not a defect, reject"})
    gateway = LLMGateway(CONFIG, execution_mode="live", transport=scripted({"whitebox_verifier_*": rule}))
    MultiModelDebater(gateway).arbitrate([finding])
    assert seen and all("SQL 注入可讀取全部訂單" in prompt for prompt in seen)


def test_a_simulated_bilingual_finding_sends_its_english_half_only():
    from vibeharness.core.i18n import bi, prompt_text

    assert prompt_text(bi("密碼回傳", "Password echoed"), simulated=True) == "Password echoed"
    assert prompt_text(bi("密碼回傳", "Password echoed"), simulated=False) == bi("密碼回傳", "Password echoed")


def test_harness_defaults_in_live_items_reach_prompts_in_english_only(scripted):
    """真實模型漏寫標題時，harness 補上的雙語預設值（「潛在缺陷 ／ Potential Defect」）只送英文半進驗證者提示詞：
    提示詞維持英文（CODING_STANDARDS 第 6 條；#183 審查第 2 輪）。
    When a live model leaves out the title, the bilingual default the harness fills in ("潛在缺陷 ／ Potential Defect")
    reaches the verifier prompt as its English half only: prompts stay English (CODING_STANDARDS rule 6; #183
    review round 2)."""
    from vibeharness.agents.whitebox.multi_reviewer import _review_findings
    from vibeharness.core.agent_call import CallContext
    from vibeharness.core.i18n import has_cjk

    reviewer = {"agent_id": "whitebox_reviewer_claude", "model_alias": "claude", "name": "Claude", "focus": "f"}
    drafts = _review_findings([{"severity": "HIGH", "description": "SQL built with f-string", "symbol_name": "q"}],
                              CallContext((reviewer, []), simulated=False))
    finding = drafts[0].model_copy(update={"finding_id": "WB-CLA-01", "file_path": "app.py"})
    assert not finding.is_simulated and "潛在缺陷" in finding.title
    seen = []

    def rule(request):
        seen.append(request.messages[1]["content"])
        return {"verdicts": [{"index": 0, "verdict": "confirm", "reason": "x"}]}

    gateway = LLMGateway(CONFIG, execution_mode="live", transport=scripted({"whitebox_verifier_*": rule}))
    MultiModelDebater(gateway).arbitrate([finding])
    assert seen and all("Potential Defect" in p and not has_cjk(p) for p in seen)


def test_two_model_full_corroboration_applies_arbitration_without_gap(tmp_path, scripted):
    """雙模型評議中，所有非模擬發現都已被另一個模型獨立佐證時，沒有剩餘驗證批次也不應誤報 NO_CROSS_VERIFICATION（#286）。
    In a 2-model ensemble where every non-simulated finding is already corroborated by the other model, having no
    remaining verifier batch must still count as arbitration applied and not emit NO_CROSS_VERIFICATION (#286)."""
    import yaml
    from vibeharness.core.gate import GapCode, GateEvidence, ReviewEvidence, evaluate
    from vibeharness.core.models import ThreatModelReport
    from vibeharness.core.tally import tally_evidence

    with open(CONFIG, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    for alias in ("glm", "gemini"):
        del cfg["agents"][f"whitebox_reviewer_{alias}"], cfg["agents"][f"whitebox_verifier_{alias}"]
    path = tmp_path / "two.yaml"
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    gw = LLMGateway(str(path), execution_mode="live", transport=scripted({}))
    finding = _finding("A", "claude", corroborating=["deepseek"])
    result = MultiModelDebater(gw).arbitrate([finding])
    assert result.arbitration_applied is True
    assert result.model_agreement_ratio == 1.0
    gate_res = evaluate(GateEvidence(
        threat_report=ThreatModelReport(system_description="s"),
        tally=tally_evidence(target_dir=str(tmp_path)),
        review=ReviewEvidence(
            reviewers_configured=True, reviewer_models=("claude", "deepseek"),
            verifier_models=("claude", "deepseek"), arbitration_applied=result.arbitration_applied,
            confirmed_findings=list(result.confirmed_findings),
        ),
    ))
    assert GapCode.NO_CROSS_VERIFICATION not in {g.code for g in gate_res.gaps}


def test_model_agreement_ratio_excludes_undecided_ties_from_denominator(scripted):
    """未決平手不應計入 `model_agreement_ratio` 的分母（#286）：一筆 2-0 確認加一筆 1-1 平手時，一致率為 1.0。
    Undecided ties must not enter `model_agreement_ratio`'s denominator (#286): one 2-0 confirmed finding beside one
    1-1 tie yields 1.0, not 0.5."""
    gateway, _ = _gateway(scripted, {
        "deepseek": {"A": "confirm", "B": "confirm"},
        "glm": {"A": "confirm", "B": "reject"},
        "gemini": {"A": "unsure", "B": "unsure"},
    })
    result = MultiModelDebater(gateway).arbitrate([_finding("A", "claude"), _finding("B", "claude")])
    assert result.arbitration_applied is True
    assert result.undecided_count == 1
    assert result.model_agreement_ratio == 1.0


def test_same_underlying_model_aliases_cannot_self_corroborate(scripted):
    """指向同一底層模型的兩個別名不得互相佐證並繞過跨模型驗證（#321）。
    Two aliases backed by the same underlying model must not self-corroborate (#321)."""
    gateway, _ = _gateway(scripted, {})
    same_model = gateway.settings.models["claude"]["model"]
    # 建立指向同一底層模型的第二個別名 ／ Build a second alias backed by the same underlying model
    from dataclasses import replace
    cloned = dict(gateway.settings.models)
    cloned["claude_dup"] = {**dict(cloned["claude"]), "model": same_model}
    gateway.settings = replace(gateway.settings, models=cloned)
    f = _finding("A", "claude").model_copy(update={"corroborating_models": ["claude_dup"]})
    debater = MultiModelDebater(gateway)
    # 僅設定指向同一底層模型的驗證者，沒有外部驗證批次可派送 ／ Only a verifier sharing the same underlying model, so jobs is empty
    debater.verifiers = {"whitebox_verifier_dup": "claude_dup"}
    result = debater.arbitrate([f])
    assert result.arbitration_applied is False


def test_shared_fallback_votes_once_and_cannot_reject_its_own_finding(tmp_path, scripted):
    """兩位驗證者共用備援：對別人的發現只有一票，對備援自己提出的發現沒有票。
    Two verifiers share a fallback: one vote on another model's finding, none on its own."""
    from config_files import load_config, write_config
    from vibeharness.agents.whitebox.multi_reviewer import HeterogeneousReviewerEnsemble

    cfg = load_config()
    shared = "shared-fallback"
    for alias in ("deepseek", "glm"):
        cfg["models"][alias]["fallback_model"] = shared

    def answer(request):
        if request.model_alias in ("deepseek", "glm") and request.model != shared:
            raise RuntimeError("primary unavailable")
        if request.agent_id.startswith("whitebox_reviewer_"):
            titles = {"claude": "Missing sum check", "deepseek": "Incorrect default value"}
            title = titles.get(request.model_alias)
            return {"findings": [{"symbol_name": "add", "severity": "LOW", "title": title,
                                  "description": title}] if title else []}
        indices = re.findall(r"^\[(\d+)\]", request.messages[1]["content"], re.MULTILINE)
        verdict = "reject" if request.model == shared else "confirm"
        return {"verdicts": [{"index": int(i), "verdict": verdict, "reason": "fixture"} for i in indices]}

    gateway = LLMGateway(write_config(tmp_path, cfg), execution_mode="live", transport=scripted({"*": answer}))
    symbol = CodeSymbol(name="add", symbol_type="function", file_path=str(tmp_path / "calc.py"),
                        line_start=1, line_end=2, signature="add(a, b)", source_code="def add(a, b):\n    return a + b")
    findings = HeterogeneousReviewerEnsemble(gateway).review_symbols([symbol], str(tmp_path))
    result = MultiModelDebater(gateway).arbitrate(findings)
    assert {c.model_alias for c in gateway.call_log if c.model_name == shared and c.mode == "live"} == {"deepseek", "glm"}
    kept_votes = {f.title: sorted(v.verdict for v in f.verification_votes) for f in result.confirmed_findings}
    assert kept_votes == {"Missing sum check": ["confirm", "reject"], "Incorrect default value": ["confirm", "confirm"]}
    assert result.disputed_findings == []


def test_gate_counts_both_models_when_one_verifier_alias_switches_between_batches(clean_live_run, monkeypatch):
    from threading import Event
    from clean_live import respond

    switched = Event()
    monkeypatch.setattr(MultiModelDebater, "FINDINGS_PER_CALL", 1)

    def configure(cfg):
        for agent in list(cfg["agents"]):
            if agent.startswith("whitebox_verifier_") and agent != "whitebox_verifier_deepseek":
                del cfg["agents"][agent]

    def answer(system, user):
        text = respond(system, user)
        if "white-box AI code auditor" in system and "(Claude)" in system:
            original, = json.loads(text)["findings"]
            second = dict(original, title="Operand types lack validation", description="Unexpected operand type",
                          root_cause="Incorrect type handling", symbol_name="subtract")
            return json.dumps({"findings": [original, second]})
        if "code-review verifier" in system and "Title: Operand types lack validation" in user and not switched.is_set():
            switched.set()
            raise RuntimeError("primary unavailable for this batch")
        return text

    summary = clean_live_run(config=configure, responder=answer, files={"other.py": "def subtract(a, b):\n    return a - b\n"})
    assert switched.is_set()
    assert summary.overall_status == "READY_TO_SHIP", summary.inconclusive_reasons


def test_all_unsure_verifier_votes_do_not_report_no_usable_output(tmp_path, scripted):
    """全體驗證者都回傳合法的 unsure 投票時，原因應區分於「no usable verifier output」，且仍維持 fail-closed 保留發現（#392）。
    When every verifier returns valid `unsure` votes, the debate summary must distinguish that from `no usable verifier output` while keeping findings fail-closed (#392)."""
    from config_files import load_config, write_config

    cfg = load_config()

    def answer(request):
        indices = re.findall(r"^\[(\d+)\]", request.messages[1]["content"], re.MULTILINE)
        return {"verdicts": [{"index": int(i), "verdict": "unsure", "reason": "uncertain"} for i in indices]}

    gateway = LLMGateway(write_config(tmp_path, cfg), execution_mode="live", transport=scripted({"*": answer}))
    finding = ReviewFinding(
        finding_id="F1", reviewer_name="Claude", model_alias="claude", file_path="app.py",
        symbol_name="run", severity=FindingSeverity.HIGH, title="Possible issue", description="d",
        root_cause="r", suspected_vibe_flaw="v", suggested_test_scenario="s",
    )
    result = MultiModelDebater(gateway).arbitrate([finding])
    assert result.arbitration_applied is False
    assert [f.finding_id for f in result.confirmed_findings] == ["F1"]
    assert "no usable verifier output" not in result.consensus_summary
    assert "all verifier votes unsure" in result.consensus_summary


def test_single_reviewer_alias_switching_to_fallback_still_reports_single_reviewer_gap(clean_live_run, monkeypatch):
    """單一審查者別名在批次間切換備援模型時，不應把同一別名計成兩個審查者而清除 SINGLE_REVIEWER_MODEL（#384）。
    A single reviewer alias switching to its fallback between batches must not duplicate the alias or clear SINGLE_REVIEWER_MODEL (#384)."""
    from threading import Event
    from clean_live import respond
    from vibeharness.agents.whitebox.multi_reviewer import HeterogeneousReviewerEnsemble

    switched = Event()
    monkeypatch.setattr(HeterogeneousReviewerEnsemble, "BATCH_MAX_SYMBOLS", 1)

    def configure(cfg):
        for agent in list(cfg["agents"]):
            if agent.startswith("whitebox_reviewer_") and agent != "whitebox_reviewer_deepseek":
                del cfg["agents"][agent]

    def answer(system, user):
        if "white-box AI code auditor" in system and "def subtract(" in user and not switched.is_set():
            switched.set()
            raise RuntimeError("primary unavailable for this batch")
        return respond(system, user)

    summary = clean_live_run(config=configure, responder=answer, files={"other.py": "def subtract(a, b):\n    return a - b\n"})
    assert switched.is_set()
    assert summary.reviewer_models == ["deepseek"]
    assert summary.overall_status == "INCONCLUSIVE"
    assert any("Only one distinct reviewer model (deepseek)" in r for r in summary.inconclusive_reasons), summary.inconclusive_reasons
