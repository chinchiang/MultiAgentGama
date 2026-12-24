"""品質閘門（core/gate.py）：多數測試只透過 evaluate()，不需要 pipeline、閘道或沙盒；以 `clean_live_run` 為參數的
測試（擷取器與設定上限的接線、混合語言、突變測試）跑完整個 pipeline，確認各來源的事實確實送進閘門，並改變判定。
The quality gate (core/gate.py): most tests go through evaluate() only, with no pipeline, gateway or sandbox; the
tests taking `clean_live_run` (the extractor and limit wiring, the mixed-language and the mutation cases) run the
whole pipeline to check that each source's facts actually reach the gate and change the Verdict."""
import json
import os
from dataclasses import replace

import pytest

from clean_live import assert_only_gap, respond_with
from node_marks import node_only
from vibeharness.core.baseline import Baseline, breach_key, finding_key, static_key
from vibeharness.core.gate import (
    ExecutionEvidence, GapCode, GateEvidence, GateLimits, ReviewEvidence, ScopeDisclosure,
)
from vibeharness.core import models as _models
from vibeharness.core.gate import evaluate as gate_evaluate
from vibeharness.core.llm_gateway import BUDGET_EXHAUSTED_REASON, CACHE_MISS_REASON
from vibeharness.core.models import (
    AgentCallRecord, CallKind, FindingSeverity, GeneratedTest, MutantResult, MutationReport, ReviewFinding, STRIDECategory,
    StaticFinding, TestExecutionResult, TestStatus, ThreatItem, ThreatModelReport,
)
from vibeharness.core.tally import tally_evidence
from vibeharness.core.verdict import Verdict


TARGET = "/srv/app"


def _threat(tid="THREAT-01", title="Mass assignment"):
    return ThreatItem(
        threat_id=tid, stride_category=STRIDECategory.TAMPERING, title=title, description="d", asset_at_risk="a",
        attack_vector="POST /users", trust_boundary_crossed="t", severity=FindingSeverity.HIGH,
        attack_scenario="s", test_verification_goal="g",
    )


def _result(tid, status=TestStatus.PASSED, exploit=False, source_ref=None, test_type="whitebox_unit"):
    return TestExecutionResult(test_id=tid, test_type=test_type, status=status, is_security_exploit_confirmed=exploit,
                               source_ref=source_ref, failure_reason=f"{tid} failed" if status == TestStatus.FAILED else None)


def _test(tid, language="python", source_ref=None):
    return GeneratedTest(test_id=tid, test_type="whitebox_unit", target_component="c", title="t", code="",
                         rationale="r", expected_outcome="e", language=language, source_ref=source_ref)


def _rule_hit(severity=FindingSeverity.HIGH, integrity=False, evidence="pickle.load(f)"):
    return StaticFinding(rule_id="VH-AI-001", title="Unsafe load", severity=severity, file_path=f"{TARGET}/app.py",
                         line_number=3, evidence=evidence, remediation="use safetensors", owasp_mapping="LLM05",
                         affects_review_integrity=integrity)


def _finding(fid="WB-GPT-01"):
    return ReviewFinding(finding_id=fid, reviewer_name="r", model_alias="gpt", file_path=f"{TARGET}/app.py",
                         symbol_name="update_user", severity=FindingSeverity.HIGH, title="No null check",
                         description="d", root_cause="rc", suspected_vibe_flaw="f", suggested_test_scenario="s")


def _call(mode="live", reason=None, agent="whitebox_reviewer_gpt"):
    return AgentCallRecord(agent_id=agent, model_alias="gpt", model_name="gpt-x", mode=mode, reason=reason)


def clean(**changes):
    """一次沒有任何缺口、也沒有任何已執行缺陷的執行：判定結果是 READY_TO_SHIP。
    A run with no gap and no executed defect: the verdict is READY_TO_SHIP."""
    evidence = GateEvidence(
        threat_report=ThreatModelReport(system_description="app", threats=[_threat()]),
        tally=tally_evidence(),  # 由 evaluate() 依最後的證據重建 ／ rebuilt by evaluate() from the final evidence
        limits=GateLimits(max_model_calls=10, max_files=200, max_file_bytes=1000, mutation_min_score=80.0),
        call_log=[_call()],
        review=ReviewEvidence(
            reviewers_configured=True, reviewer_models=["gpt", "claude"], arbitration_applied=True,
            **({"verifier_models": ["gpt", "claude"]} if "verifier_models" in ReviewEvidence.__dataclass_fields__ else {}),
        ),
        scope=ScopeDisclosure(symbols_found=True, detected_langs=["Python"]),
        execution=ExecutionEvidence(wb_tests=[_test("WB-T-01")], wb_results=[_result("WB-T-01")],
                                    bb_tests=[_test("BB-T-01", source_ref="THREAT-01")], bb_results=[_result("BB-T-01", test_type="blackbox_security")]),
    )
    return replace(evidence, **changes)


def evaluate(evidence, baseline=None):
    """像 harness 一樣，從證據本身建出證據計數（含未測試的威脅與基準比對），再交給品質閘門。
    Like the harness, build the Evidence tally from the evidence itself (untested threats and the baseline comparison
    included), then hand it to the Quality Gate."""
    ex = evidence.execution
    tally = tally_evidence(wb_results=ex.wb_results, bb_tests=ex.bb_tests, bb_results=ex.bb_results,
                           static_findings=evidence.static_findings, threats=evidence.threat_report.threats,
                           confirmed_findings=evidence.review.confirmed_findings, target_dir=TARGET, baseline=baseline)
    return gate_evaluate(replace(evidence, tally=tally))


def _with_threat(evidence, tid):
    """加一個沒有任何黑箱測試指向的威脅（未測試的威脅）。
    Add a threat no black-box test points at (an untested threat)."""
    report = evidence.threat_report
    return replace(evidence, threat_report=report.model_copy(update={"threats": [*report.threats, _threat(tid, f"{tid} title")]}))


def _with(evidence, part, **changes):
    return replace(evidence, **{part: replace(getattr(evidence, part), **changes)})


def _codes(result):
    return [gap.code for gap in result.gaps]


# --- 判定階梯 ／ the verdict ladder ---------------------------------------------------------------

def test_clean_run_is_ready_to_ship():
    result = evaluate(clean())
    assert result.verdict is Verdict.READY_TO_SHIP
    assert result.gaps == [] and result.reasons == []
    assert len(result.recommendations) == 1 and "regression guards" in result.recommendations[0]


def test_a_breach_blocks_even_with_failures_and_gaps():
    evidence = _with(_with_threat(clean(), "THREAT-09"), "execution",
                     wb_results=[_result("WB-T-01", TestStatus.FAILED)],
                     bb_results=[_result("BB-T-01", TestStatus.FAILED, exploit=True, source_ref="THREAT-01")])
    result = evaluate(evidence)
    assert result.verdict is Verdict.BLOCKED_CRITICAL_RISK


def test_a_failed_whitebox_test_needs_fixes():
    result = evaluate(_with(clean(), "execution", wb_results=[_result("WB-T-01", TestStatus.FAILED)]))
    assert result.verdict is Verdict.NEEDS_FIXES


@pytest.mark.parametrize("severity, verdict", [
    (FindingSeverity.CRITICAL, Verdict.NEEDS_FIXES),
    (FindingSeverity.HIGH, Verdict.NEEDS_FIXES),
    (FindingSeverity.MEDIUM, Verdict.READY_TO_SHIP),
    (FindingSeverity.LOW, Verdict.READY_TO_SHIP),
])
def test_only_high_or_critical_rule_hits_block(severity, verdict):
    result = evaluate(clean(static_findings=[_rule_hit(severity)]))
    assert result.verdict is verdict


def test_model_findings_alone_never_fail_the_gate():
    """沒有測試確認的模型發現只是假設 ／ A model finding no test confirmed is a hypothesis."""
    result = evaluate(_with(clean(), "review", confirmed_findings=[_finding()]))
    assert result.verdict is Verdict.READY_TO_SHIP


# --- 證據缺口 ／ evidence gaps ---------------------------------------------------------------------

# master 沒有 CappedHits：用 getattr 取，測試模組在 master 上照樣收集得到（#195）
# master has no CappedHits: getattr keeps this test module collectable on master (#195)
_capped = getattr(_models, "CappedHits", lambda *fields: fields)
# master 沒有 OrderDependentImport（#375）：同樣用 getattr 取 ／ master has no OrderDependentImport (#375): getattr again
_order_import_model = getattr(_models, "OrderDependentImport", None)


def _order_import(test_id, added_by, entry, added_during="import"):
    return _order_import_model(test_id=test_id, added_by=added_by, entry=entry, added_during=added_during)


def _import_order(leaks=(), unchecked_modules=0):
    return _models.ImportOrderEvidence(leaks=list(leaks), unchecked_modules=unchecked_modules)

GAP_CASES = {
    GapCode.BUDGET_EXHAUSTED: lambda e: replace(e, call_log=[_call("simulated", BUDGET_EXHAUSTED_REASON)]),
    GapCode.CACHE_MISS: lambda e: replace(e, call_log=[_call("simulated", CACHE_MISS_REASON)]),
    GapCode.SIMULATED: lambda e: replace(e, call_log=[_call("simulated", "mock")]),
    GapCode.INVALID_OUTPUT: lambda e: replace(e, call_log=[_call("invalid", "missing keys")]),
    **({GapCode.DROPPED_ITEMS: lambda e: replace(e, call_log=[
        _call().model_copy(update={"kind": CallKind.REVIEWER, "dropped_items": 2})])}
       if hasattr(GapCode, "DROPPED_ITEMS") else {}),
    GapCode.FINDINGS_WITHOUT_MODEL_TESTS: lambda e: _with(e, "review", findings_without_model_tests=["WB-GPT-01"]),
    **({GapCode.UNRESOLVED_FINDINGS: lambda e: _with(e, "review", unresolved_findings=["WB-GPT-02"])}
       if hasattr(GapCode, "UNRESOLVED_FINDINGS") else {}),
    GapCode.REVIEW_INTEGRITY: lambda e: replace(e, static_findings=[_rule_hit(FindingSeverity.MEDIUM, integrity=True)]),
    GapCode.NO_REVIEWERS: lambda e: _with(e, "review", reviewers_configured=False, reviewer_models=[]),
    GapCode.SINGLE_REVIEWER_MODEL: lambda e: _with(e, "review", reviewer_models=["gpt"]),
    **({GapCode.NO_CROSS_VERIFICATION: lambda e: _with(e, "review", verifier_models=["gpt"])}
       if hasattr(GapCode, "NO_CROSS_VERIFICATION") else {}),
    **({GapCode.TRUNCATED_SYMBOLS: lambda e: _with(e, "review", truncated_symbols=["app.py:huge"])}
       if hasattr(GapCode, "TRUNCATED_SYMBOLS") else {}),
    GapCode.NO_SYMBOLS: lambda e: _with(e, "scope", symbols_found=False),
    GapCode.PARSE_FAILURES: lambda e: _with(e, "scope", parse_failures=["bad.py"]),
    GapCode.INCOMPLETE_SCAN: lambda e: _with(e, "scope", incomplete_files=["huge.py"]),
    **({GapCode.STATIC_HITS_CAPPED: lambda e: _with(e, "scope", capped_hits=[_capped("/srv/app/loads.py", "VH-AI-001", 3)])}
       if hasattr(GapCode, "STATIC_HITS_CAPPED") else {}),
    GapCode.OVERSIZED_FILES: lambda e: _with(e, "scope", oversized_files=["/srv/app/big.py"]),
    **({GapCode.UNSAFE_FILES_SKIPPED: lambda e: _with(e, "scope", unsafe_files=["/srv/app/leak.py"])}
       if hasattr(GapCode, "UNSAFE_FILES_SKIPPED") else {}),
    GapCode.MAX_FILES_SKIPPED: lambda e: _with(e, "scope", skipped_files=["z.py"]),
    **({GapCode.DISCOVERED_SCOPE_FILTERED: lambda e: _with(e, "scope", discovered_filtered_count=2)}
       if hasattr(GapCode, "DISCOVERED_SCOPE_FILTERED") else {}),
    GapCode.TESTS_NOT_RUN: lambda e: _with(e, "execution", wb_results=[_result("WB-T-01", TestStatus.ERROR)]),
    **({GapCode.MISSING_TARGET_PACKAGES: lambda e: _with(e, "execution", wb_results=[_missing_module("WB-T-01", "fastapi")])}
       if hasattr(GapCode, "MISSING_TARGET_PACKAGES") else {}),
    **({GapCode.RUNNER_SHADOWED: lambda e: _with(e, "execution", runner_shadows=["/srv/app/pytest.py"])}
       if hasattr(GapCode, "RUNNER_SHADOWED") else {}),
    **({GapCode.ORDER_DEPENDENT_IMPORTS: lambda e: _with(e, "execution", import_order=_import_order([
        _order_import("WB-T-01", "BB-T-01", "/srv/app/lib")]))}
       if hasattr(GapCode, "ORDER_DEPENDENT_IMPORTS") else {}),
    **({GapCode.IMPORT_ORDER_UNCHECKED: lambda e: _with(e, "execution", import_order=_import_order(unchecked_modules=2))}
       if hasattr(GapCode, "IMPORT_ORDER_UNCHECKED") else {}),
    GapCode.MUTATION_NO_CONCLUSION: lambda e: _with(e, "execution", mutation_report=MutationReport(skipped_reason="no tests")),
    GapCode.MUTATION_BELOW_THRESHOLD: lambda e: _with(e, "execution", mutation_report=MutationReport(score=50.0, survived=1)),
    **({GapCode.MUTATION_MOSTLY_INVALID: lambda e: _with(e, "execution", mutation_report=MutationReport(
        score=100.0, total=51, killed=1, invalid=50))}
       if hasattr(GapCode, "MUTATION_MOSTLY_INVALID") else {}),
    GapCode.MUTATION_TRUNCATED: lambda e: _with(e, "execution", mutation_report=MutationReport(score=100.0, truncated=True)),
    **({GapCode.PYTHON_NO_TESTS: lambda e: _with(_with(e, "scope", detected_langs=["Python", "TypeScript/JavaScript"]),
                                             "execution", wb_tests=[_test("WB-T-01", "javascript")])}
       if hasattr(GapCode, "PYTHON_NO_TESTS") else {}),
    GapCode.JS_NO_TESTS: lambda e: _with(e, "scope", detected_langs=["Python", "TypeScript/JavaScript"]),
    GapCode.JS_TESTS_NOT_RUN: lambda e: _with(_with(e, "scope", detected_langs=["TypeScript/JavaScript"]), "execution",
                                              wb_tests=[_test("WB-T-01", "javascript")], js_runner_problem="no node"),
    GapCode.TS_TESTS_NOT_RUN: lambda e: _with(_with(e, "scope", detected_langs=["TypeScript/JavaScript"]), "execution",
                                              wb_tests=[_test("WB-T-01", "typescript")], ts_problem="node 20"),
    GapCode.UNSUPPORTED_LANGUAGES: lambda e: _with(e, "scope", unsupported_count=3, unsupported_languages={"Go": 3},
                                                   unsupported_files=["a.go"]),
    GapCode.CONFIG_FILES_NOT_SCANNED: lambda e: _with(e, "scope", config_files_not_fully_scanned=[".env"]),
    GapCode.UNCLASSIFIED_BLACKBOX_FAILURES: lambda e: _with(e, "execution", bb_results=[
        _result("BB-T-01", TestStatus.FAILED, test_type="blackbox_security")]),
    GapCode.NO_WHITEBOX_TESTS: lambda e: _with(e, "execution", wb_results=[]),
    GapCode.NO_THREATS: lambda e: replace(e, threat_report=ThreatModelReport(system_description="app")),
    GapCode.UNTESTED_THREATS: lambda e: _with_threat(e, "THREAT-02"),
}


def test_every_gap_code_has_a_case():
    assert set(GAP_CASES) == set(GapCode)


@pytest.mark.parametrize("code", list(GapCode), ids=lambda c: c.value)
def test_each_gap_makes_an_otherwise_clean_run_inconclusive(code):
    result = evaluate(GAP_CASES[code](clean()))
    assert code in _codes(result)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert result.reasons == [gap.message for gap in result.gaps]
    assert "Close the evidence gaps" in result.recommendations[-1]


def test_gaps_come_in_declaration_order():
    evidence = clean()
    for code in reversed(list(GapCode)):
        evidence = GAP_CASES[code](evidence)
    order = list(GapCode)
    codes = _codes(evaluate(evidence))
    assert len(codes) > 10
    assert codes == sorted(codes, key=order.index)


def test_js_gaps_are_exclusive():
    """沒有 JS 測試、無法執行、TS 不支援三者只報最先成立的一個 ／ Only the first of no tests / cannot run / no TS is reported."""
    evidence = _with(_with(clean(), "scope", detected_langs=["TypeScript/JavaScript"]), "execution",
                     wb_tests=[_test("WB-T-01", "typescript")], js_runner_problem="no node", ts_problem="node 20")
    codes = _codes(evaluate(evidence))
    assert GapCode.JS_TESTS_NOT_RUN in codes and GapCode.TS_TESTS_NOT_RUN not in codes


def test_no_reviewers_is_not_also_reported_as_a_single_model():
    codes = _codes(evaluate(GAP_CASES[GapCode.NO_REVIEWERS](clean())))
    assert GapCode.NO_REVIEWERS in codes and GapCode.SINGLE_REVIEWER_MODEL not in codes


@pytest.mark.parametrize("arbitration, word", [(True, "confirmed"), (False, "unverified")])
def test_findings_without_model_tests_say_whether_they_were_verified(arbitration, word):
    evidence = _with(clean(), "review", findings_without_model_tests=["WB-GPT-01"], arbitration_applied=arbitration)
    gap = next(g for g in evaluate(evidence).gaps if g.code is GapCode.FINDINGS_WITHOUT_MODEL_TESTS)
    assert f"1 {word} finding(s)" in gap.message


def test_order_dependent_import_gaps_name_the_tests_the_adding_test_and_the_entry():
    """#375：order_dependent_imports 的訊息寫出受影響的測試數、前 5 個 id、加上路徑的測試與路徑；import_order_unchecked
    寫出無法確認的模組數。
    #375: the order_dependent_imports message gives the number of affected tests, the first 5 ids, the adding test and
    the entry; import_order_unchecked gives the number of unchecked modules."""
    # WB-T-01 有兩筆（兩條路徑）：仍然算一個測試、只列第一筆 ／ WB-T-01 has two (two entries): still one test, first listed
    leaks = [_order_import("WB-T-01", "WB-T-00", "/srv/app/lib"), _order_import("WB-T-01", "WB-T-00", "/srv/app/more"),
             *(_order_import(f"WB-T-0{i}", "WB-T-00", "/srv/app/lib") for i in range(2, 7))]
    evidence = _with(clean(), "execution", import_order=_import_order(leaks, unchecked_modules=3))
    gaps = {g.code: g.message for g in evaluate(evidence).gaps}
    leak = gaps[GapCode.ORDER_DEPENDENT_IMPORTS]
    assert "6 generated test(s) imported a module only through a sys.path entry another test of the batch added" in leak
    assert "WB-T-01 (via /srv/app/lib, added by WB-T-00 at import)" in leak and "WB-T-05" in leak, leak
    in_test = _with(clean(), "execution", import_order=_import_order([_order_import("WB-T-01", "WB-T-00", "/l", "test")]))
    assert "added by WB-T-00 in a test" in next(g.message for g in evaluate(in_test).gaps
                                                 if g.code is GapCode.ORDER_DEPENDENT_IMPORTS)
    assert "WB-T-06" not in leak and "/srv/app/more" not in leak and leak.endswith(" …"), leak
    assert "3 Python test module(s)" in gaps[GapCode.IMPORT_ORDER_UNCHECKED], gaps[GapCode.IMPORT_ORDER_UNCHECKED]


def _missing_module(tid, module, test_type="whitebox_unit"):
    # 真實 pytest 的寫法（本機與 docker 沙盒相同，白箱與黑箱也相同） ／ the shape real pytest gives (the same in the local
    # and the docker sandbox, and for white-box and black-box tests)
    return TestExecutionResult(test_id=tid, test_type=test_type, status=TestStatus.ERROR,
                               failure_reason="測試無法正常執行 ／ Test could not run correctly: "
                                              f"ModuleNotFoundError: No module named '{module}'")


def test_tests_stopped_by_missing_packages_name_the_packages_and_the_image():
    """#372：產生的測試因為沙盒裡沒有目標的相依套件而 ERROR 時，缺口要列出缺的模組與各擋下幾個測試（多的在前），並指出
    docker_image；只給計數時，使用者看不出原因是映像檔。
    #372: when generated tests are ERROR because the sandbox lacks the target's dependencies, a gap names each missing
    module with how many tests it stopped (most first) and points at docker_image; counts alone do not tell the user
    the cause is the image."""
    results = [_missing_module("WB-T-01", "fastapi"), _missing_module("WB-T-02", "feedparser"),
               _missing_module("WB-T-03", "feedparser")]
    res = evaluate(_with(clean(), "execution", wb_tests=[_test(r.test_id) for r in results], wb_results=results))
    gaps = {g.code.value: g.message for g in res.gaps}
    assert "missing_target_packages" in gaps, sorted(gaps)
    assert "feedparser (2), fastapi (1)" in gaps["missing_target_packages"]
    assert "docker_image" in gaps["missing_target_packages"]
    assert "tests_not_run" in gaps


def test_black_box_tests_stopped_by_a_missing_package_count_too():
    """#372：白箱與黑箱的結果都算：兩個黑箱測試缺 feedparser、一個白箱測試缺 fastapi，缺口是 feedparser (2), fastapi (1)。
    #372: white-box and black-box results both count: two black-box tests lacking feedparser and one white-box test
    lacking fastapi give feedparser (2), fastapi (1)."""
    bb = [_missing_module(f"BB-T-0{i}", "feedparser", "blackbox_security") for i in (1, 2)]
    wb = [_missing_module("WB-T-01", "fastapi")]
    res = evaluate(_with(clean(), "execution", wb_tests=[_test("WB-T-01")], wb_results=wb,
                         bb_tests=[_test(r.test_id, source_ref="THREAT-01") for r in bb], bb_results=bb))
    gaps = {g.code.value: g.message for g in res.gaps}
    assert "missing_target_packages" in gaps, sorted(gaps)
    assert "feedparser (2), fastapi (1)" in gaps["missing_target_packages"], gaps["missing_target_packages"]
    assert res.missing_target_packages == {"feedparser": 2, "fastapi": 1}


def test_the_gap_lists_ten_missing_packages_then_an_ellipsis_and_the_counts_keep_them_all():
    """#372：缺口最多列 10 個，多的在前，同數時照結果出現的順序，之後接「…」；GateResult（summary JSON 的來源）保留全部。
    12 個缺的套件，結果依 pkg_k 到 pkg_a 的倒序出現（出現順序和字母順序不同），最後是擋下 2 個測試的 pkg_l：pkg_l 排第一，
    pkg_k 到 pkg_c 各 1 個接在後面，pkg_b 與 pkg_a 不列出。
    #372: the gap lists at most 10, most first, ties in the order the results show them, then "…"; GateResult (the
    summary JSON's source) keeps them all. Twelve missing packages, the results showing pkg_k down to pkg_a (so the
    order they appear in differs from the alphabetical one), then pkg_l, which stopped 2 tests: pkg_l comes first,
    pkg_k to pkg_c with 1 each follow, pkg_b and pkg_a are not listed."""
    names = [f"pkg_{c}" for c in "kjihgfedcba"]
    results = [_missing_module(f"WB-T-{i:02d}", name) for i, name in enumerate([*names, "pkg_l", "pkg_l"])]
    res = evaluate(_with(clean(), "execution", wb_tests=[_test(r.test_id) for r in results], wb_results=results))
    gap = next(g.message for g in res.gaps if g.code.value == "missing_target_packages")
    shown = "pkg_l (2), " + ", ".join(f"pkg_{c} (1)" for c in "kjihgfedc") + " …;"
    assert shown in gap, gap
    assert "pkg_b" not in gap and "pkg_a" not in gap, gap
    assert list(res.missing_target_packages) == ["pkg_l", *names], res.missing_target_packages
    assert res.missing_target_packages["pkg_l"] == 2 and len(res.missing_target_packages) == 12


def test_a_missing_submodule_of_an_imported_package_is_not_a_missing_package():
    """#372：`No module named 'pytest.vh_missing_sub'` 表示 pytest 已經 import 成功、只缺子模組，不是映像檔缺套件：
    缺口不列 pytest（取頂層名稱會叫使用者安裝已經有的套件），這個測試只算進 tests_not_run。
    #372: `No module named 'pytest.vh_missing_sub'` means pytest imported and only a submodule is missing, not a package
    missing from the image: the gap does not list pytest (taking the top-level part would tell the user to install a
    package they have), and the test counts in tests_not_run only."""
    results = [_missing_module("WB-T-01", "feedparser"), _missing_module("WB-T-02", "pytest.vh_missing_sub")]
    res = evaluate(_with(clean(), "execution", wb_tests=[_test(r.test_id) for r in results], wb_results=results))
    gaps = {g.code.value: g.message for g in res.gaps}
    # 前提：缺口存在，所以「沒有 pytest」不是因為整個缺口沒出現 ／ premise: the gap exists, so "no pytest" is not
    # because the whole gap is missing
    assert "missing_target_packages" in gaps, sorted(gaps)
    assert "feedparser (1)" in gaps["missing_target_packages"]
    # 不寫 `"pytest" not in`：缺口的說明文字可能提到 pytest ／ not `"pytest" not in`: the gap's advice may name pytest
    assert "pytest (" not in gaps["missing_target_packages"], gaps["missing_target_packages"]
    assert "vh_missing_sub" not in gaps["missing_target_packages"], gaps["missing_target_packages"]
    assert "2 generated test(s) errored" in gaps["tests_not_run"], gaps["tests_not_run"]


def test_a_generated_test_module_is_not_a_missing_package():
    """#372：`No module named 'test_vh_other'` 是一個產生的測試 import 另一個產生的測試模組（每個測試模組各自執行時
    找不到），不是映像檔缺套件：缺口不列它，這個測試只算進 tests_not_run。
    #372: `No module named 'test_vh_other'` is a generated test importing another generated test module (each test
    module runs on its own and does not find it), not a package missing from the image: the gap does not list it, and
    the test counts in tests_not_run only."""
    results = [_missing_module("WB-T-01", "feedparser"), _missing_module("WB-T-02", "test_vh_other")]
    res = evaluate(_with(clean(), "execution", wb_tests=[_test(r.test_id) for r in results], wb_results=results))
    gaps = {g.code.value: g.message for g in res.gaps}
    # 前提：缺口存在 ／ premise: the gap exists
    assert "missing_target_packages" in gaps, sorted(gaps)
    assert "feedparser (1)" in gaps["missing_target_packages"]
    assert "test_vh_other" not in gaps["missing_target_packages"], gaps["missing_target_packages"]
    assert "2 generated test(s) errored" in gaps["tests_not_run"], gaps["tests_not_run"]


def test_a_module_of_the_target_itself_is_not_a_missing_package():
    """#372：`No module named 'test_lifecycle_and_review'`（#372 的實際執行裡，目標自己的測試模組）是目標根目錄底下的
    模組，映像檔裝什麼都補不了它：缺口不列它，這個測試只算進 tests_not_run。目標的模組名稱由 harness 從目標目錄算出、
    放進 ExecutionEvidence，閘門只比對名稱（同 runner_shadows）。
    #372: `No module named 'test_lifecycle_and_review'` (a test module of the target itself in #372's live run) is a
    module under the target root, which no image can supply: the gap does not list it, and the test counts in
    tests_not_run only. The harness works out the target's module names from the target directory and puts them in
    ExecutionEvidence; the gate only compares names (as for runner_shadows)."""
    results = [_missing_module("WB-T-01", "feedparser"), _missing_module("WB-T-02", "test_lifecycle_and_review")]
    # 欄位在 master 上還不存在：先檢查，紅燈才會出在斷言而不是 TypeError ／ the field does not exist on master yet:
    # checked first, so the red is an assertion and not a TypeError
    own = ({"target_modules": ["test_lifecycle_and_review", "app"]}
           if "target_modules" in ExecutionEvidence.__dataclass_fields__ else {})
    res = evaluate(_with(clean(), "execution", wb_tests=[_test(r.test_id) for r in results], wb_results=results,
                         **own))
    gaps = {g.code.value: g.message for g in res.gaps}
    # 前提：缺口存在 ／ premise: the gap exists
    assert "missing_target_packages" in gaps, sorted(gaps)
    assert "feedparser (1)" in gaps["missing_target_packages"]
    assert "test_lifecycle_and_review" not in gaps["missing_target_packages"], gaps["missing_target_packages"]
    assert "2 generated test(s) errored" in gaps["tests_not_run"], gaps["tests_not_run"]


def test_gap_messages_quote_the_limits():
    evidence = _with(clean(), "scope", oversized_files=["/srv/app/big.py"], skipped_files=["z.py"])
    reasons = " ".join(evaluate(evidence).reasons)
    assert "max_file_bytes (1000)" in reasons and "big.py" in reasons and "max_files limit (200)" in reasons


def test_gap_messages_name_the_budget_the_model_and_each_invalid_call():
    evidence = _with(clean(call_log=[
        _call("simulated", BUDGET_EXHAUSTED_REASON),
        _call("invalid", "agent call crashed before producing output: ValueError: boom", agent="whitebox_reviewer_glm"),
        _call("invalid", None, agent="blackbox_threat_modeler"),
    ]), "review", reviewer_models=["gemini"])
    result = evaluate(replace(evidence, limits=replace(evidence.limits, max_model_calls=1)))
    reasons = {gap.code: gap.message for gap in result.gaps}
    assert "max_model_calls budget (1) was exhausted; 1 later agent call(s)" in reasons[GapCode.BUDGET_EXHAUSTED]
    assert "Only one distinct reviewer model (gemini)" in reasons[GapCode.SINGLE_REVIEWER_MODEL]
    assert reasons[GapCode.INVALID_OUTPUT].endswith(
        ": blackbox_threat_modeler; whitebox_reviewer_glm (agent call crashed before producing output: ValueError: boom)")


def _dropping_call(kind, dropped, agent):
    return _call(agent=agent).model_copy(update={"kind": kind, "dropped_items": dropped})


def test_the_dropped_items_gap_sums_each_agents_calls():
    """同一個代理的每一次呼叫丟掉的項目加總成一筆，代理依名稱排序（#406）。
    Every call of one agent adds to that agent's one entry, agents sorted by name (#406)."""
    if not hasattr(GapCode, "DROPPED_ITEMS"):
        pytest.fail("GapCode.DROPPED_ITEMS is missing")
    result = evaluate(clean(call_log=[
        _dropping_call(CallKind.REVIEWER, 2, "whitebox_reviewer_gpt"),
        _dropping_call(CallKind.THREAT_MODELER, 1, "blackbox_threat_modeler"),
        _dropping_call(CallKind.REVIEWER, 3, "whitebox_reviewer_gpt"),
    ]))
    reasons = {gap.code: gap.message for gap in result.gaps}
    assert reasons[GapCode.DROPPED_ITEMS].endswith(
        ": blackbox_threat_modeler: 1 item(s); whitebox_reviewer_gpt: 5 item(s)"), reasons


def test_items_dropped_from_verifier_or_test_generator_answers_are_not_a_gap():
    """驗證者、測試產生器、修復與攻擊合成的回答丟掉項目不算這個缺口：它們的缺口在下游看得到（#406 的 Out of scope）。
    Items dropped from verifier, test-generator, heal or attack-synthesis answers are not this gap: their gaps show
    downstream (#406, Out of scope)."""
    kinds = [CallKind.VERIFIER, CallKind.TEST_GENERATOR, CallKind.HEAL, CallKind.SYNTHESIZER]
    result = evaluate(clean(call_log=[_dropping_call(kind, 2, f"agent_{kind.value}") for kind in kinds]))
    assert result.gaps == [], [gap.message for gap in result.gaps]


def test_unsupported_language_gap_counts_per_language_in_both_languages():
    evidence = _with(clean(), "scope", unsupported_count=3, unsupported_languages={"java": 1, "go": 2},
                     unsupported_files=["/srv/app/a.go", "/srv/app/b.go", "/srv/app/c.java"])
    gap = next(g for g in evaluate(evidence).gaps if g.code is GapCode.UNSUPPORTED_LANGUAGES)
    assert "3 source file(s) in unsupported languages (go: 2, java: 1) were not analyzed: a.go, b.go, c.java" in gap.message
    assert "不支援語言" in gap.message


def test_no_js_gap_when_no_js_was_detected():
    evidence = _with(clean(), "scope", detected_langs=["Python", "Go"], unsupported_count=1, unsupported_languages={"go": 1})
    assert not any("JS/TS" in reason for reason in evaluate(evidence).reasons)


def test_modeled_critical_threats_alone_never_block():
    """建模出的威脅是假設：只有已確認的突破能阻擋 ／ Modeled threats are hypotheses: only a confirmed breach blocks."""
    threats = [_threat(f"THREAT-0{i}") for i in range(4)]
    for t in threats:
        t.severity = FindingSeverity.CRITICAL
    # 每個威脅都有攻擊測試，所以唯一的缺口是無效的模型回答 ／ Every threat has an attack test, so the only gap is the invalid answer
    attacks = [_test(f"BB-T-0{i}", source_ref=t.threat_id) for i, t in enumerate(threats)]
    evidence = _with(clean(threat_report=ThreatModelReport(system_description="app", threats=threats),
                           call_log=[_call("invalid", "not json", agent="blackbox_threat_modeler")]),
                     "execution", bb_tests=attacks, bb_results=[_result(t.test_id, test_type="blackbox_security") for t in attacks])
    result = evaluate(evidence)
    assert result.verdict is Verdict.INCONCLUSIVE
    assert _codes(result) == [GapCode.INVALID_OUTPUT]


def test_mutation_at_the_threshold_is_not_a_gap():
    evidence = _with(clean(), "execution", mutation_report=MutationReport(score=80.0))
    assert evaluate(evidence).verdict is Verdict.READY_TO_SHIP


# --- 基準 ／ baseline -----------------------------------------------------------------------------

def test_known_breach_and_new_blocking_rule_hit_needs_fixes():
    threat = _threat()
    breach = _result("BB-T-01", TestStatus.FAILED, exploit=True, source_ref=threat.threat_id, test_type="blackbox_security")
    baseline = Baseline(path="old.json", breaches={breach_key(breach, threat)})
    evidence = _with(clean(static_findings=[_rule_hit()]), "execution", bb_results=[breach])
    result = evaluate(evidence, baseline=baseline)
    assert result.verdict is Verdict.NEEDS_FIXES
    assert not any("Fix confirmed security breach" in r for r in result.recommendations)
    assert "already in the baseline" in result.recommendations[-1] and "`BB-T-01`" in result.recommendations[-1]


def test_a_known_whitebox_failure_and_rule_hit_do_not_count():
    finding, hit = _finding(), _rule_hit()
    failed = _result("WB-T-01", TestStatus.FAILED, source_ref=finding.finding_id)
    baseline = Baseline(path="old.json", findings={finding_key(finding, TARGET)}, static={static_key(hit, TARGET)})
    evidence = _with(_with(clean(static_findings=[hit]), "review", confirmed_findings=[finding]),
                     "execution", wb_results=[failed])
    result = evaluate(evidence, baseline=baseline)
    assert result.verdict is Verdict.READY_TO_SHIP
    assert "already in the baseline" in result.recommendations[-1]


def test_a_new_problem_still_counts_under_a_baseline():
    baseline = Baseline(path="old.json", static={"something-else"})
    result = evaluate(clean(static_findings=[_rule_hit()]), baseline=baseline)
    assert result.verdict is Verdict.NEEDS_FIXES
    assert not any("already in the baseline" in r for r in result.recommendations)


# --- 建議 ／ recommendations ---------------------------------------------------------------------

def test_recommendations_are_most_urgent_first():
    evidence = _with(_with_threat(clean(static_findings=[_rule_hit()]), "THREAT-02"), "execution",
                     wb_results=[_result("WB-T-01", TestStatus.FAILED)],
                     bb_results=[_result("BB-T-02", TestStatus.FAILED, test_type="blackbox_security"),
                                 _result("BB-T-01", TestStatus.FAILED, exploit=True, source_ref="THREAT-01")])
    recs = evaluate(evidence).recommendations
    prefixes = ["Fix confirmed security breach", "Fix `VH-AI-001`", "Fix defect exposed by", "Investigate black-box crash",
                "Write or synthesize tests", "Close the evidence gaps"]
    for rec, prefix in zip(recs, prefixes, strict=True):
        assert prefix in rec
    assert "THREAT-01 Mass assignment" in recs[0]


def test_surviving_mutants_get_a_recommendation():
    mutants = [MutantResult(file="app.py", line=n, operator="comparison", original="a", mutated="b", status="survived")
               for n in (1, 2, 3, 4)]
    evidence = _with(clean(), "execution", mutation_report=MutationReport(score=90.0, survived=4, mutants=mutants))
    result = evaluate(evidence)
    assert result.verdict is Verdict.READY_TO_SHIP
    assert "app.py:1, app.py:2, app.py:3 so the tests catch these 4 surviving mutant(s)" in result.recommendations[-1]


# --- pipeline 接線 ／ pipeline wiring ------------------------------------------------------------

def _one_reviewer_alias(cfg):
    """每位審查者與驗證者都用 gemini 這個別名 ／ Every reviewer and verifier uses the gemini alias."""
    for agent_id, meta in cfg["agents"].items():
        if agent_id.startswith(("whitebox_reviewer_", "whitebox_verifier_")):
            meta["model_alias"] = "gemini"


def _set_limits(**limits):
    """回傳把 global 的上限改成 limits 的設定修改函式 ／ Returns a config edit setting the global limits in `limits`."""
    return lambda cfg: cfg["global"].update(limits)


# 每個案例：加進乾淨目標的檔案、設定修改、預期的唯一缺口（英文片段）
# Each case: the files added to the clean target, the config edit, and the expected only gap (an English fragment)
_WIRING_CASES = {
    "single_reviewer_model": ({}, _one_reviewer_alias, "Only one distinct reviewer model (gemini)"),
    "parse_error": ({"bad.py": "def broken(:\n"}, None, "1 source file(s) could not be parsed"),
    "oversized_file": ({"big.py": "x = 1\n" * 400}, _set_limits(max_file_bytes=1000),
                       "1 source file(s) exceed max_file_bytes (1000) and were not analyzed: big.py"),
    "max_files": ({"m1.py": "def f1(x):\n    return x\n", "m2.py": "def f2(x):\n    return x\n"},
                  _set_limits(max_files=2), "1 source file(s) were skipped by the max_files limit (2)"),
    "config_not_fully_scanned": ({"big.json": '{"k": "' + "v" * 2000 + '"}'}, _set_limits(max_file_bytes=1000),
                                 "1 configuration-like file(s) were not fully secret-scanned"),
}


@pytest.mark.parametrize("case", list(_WIRING_CASES))
def test_pipeline_wires_scope_limits_and_review_facts_into_the_gate(case, clean_live_run):
    """擷取器、設定上限與審查名單的事實各自送進閘門：乾淨目標加上一個案例的條件，那個缺口是唯一的一筆，判定是
    INCONCLUSIVE（訊息規則本身由上面的測試涵蓋）。掃描器沒掃完的缺口見下一個測試，不支援語言的缺口見
    `tests/test_r5_languages_secrets.py`。原本是一次 mock 執行裡同時觸發全部缺口，拿掉任何一個判定都不變；改用
    `clean_live_run` 一次一個（#200、#207）。
    The facts of the extractor, the configured limits and the reviewer roster each reach the gate: the clean target
    plus one case's condition has that gap as the only one and the Verdict INCONCLUSIVE (the message rules themselves
    are covered by the tests above). The scanner's incomplete-scan gap is in the next test, the unsupported-language
    gap in `tests/test_r5_languages_secrets.py`. This used to be one mock run raising every gap at once, where removing
    any one left the Verdict as it was; it now runs one case at a time on `clean_live_run` (#200, #207)."""
    files, config, expected = _WIRING_CASES[case]
    assert_only_gap(clean_live_run(files, config=config), expected)


def test_pipeline_wires_an_incomplete_static_scan_into_the_gate(clean_live_run, monkeypatch):
    """掃描器把乾淨目標的 calc.py 記成沒掃完：`incomplete_scan` 是唯一的缺口，判定是 INCONCLUSIVE（#200、#207）。
    The scanner marks the clean target's calc.py as not fully scanned: `incomplete_scan` is the only gap and the
    Verdict is INCONCLUSIVE (#200, #207)."""
    from vibeharness.agents.whitebox.ai_static_scanner import AISecurityStaticScanner
    original = AISecurityStaticScanner.scan_files
    marked = []

    def scan_files(self, paths):
        findings = original(self, paths)
        self.incomplete_files = [p for p in paths if p.endswith("calc.py")]
        marked.extend(self.incomplete_files)
        return findings
    monkeypatch.setattr(AISecurityStaticScanner, "scan_files", scan_files)

    summary = clean_live_run()
    assert [os.path.basename(p) for p in marked] == ["calc.py"]
    assert_only_gap(summary, "could not fully scan 1 source file(s)")


def test_discovered_config_scope_filtering_is_an_evidence_gap():
    """探索到的設定檔實際排除了目標檔案時，記為 DISCOVERED_SCOPE_FILTERED 證據缺口並阻擋 READY_TO_SHIP。
    When a discovered config filters out target files, DISCOVERED_SCOPE_FILTERED forbids READY_TO_SHIP (#169)."""
    base = clean()
    assert evaluate(base).verdict == Verdict.READY_TO_SHIP
    filtered = clean(scope=replace(base.scope, discovered_filtered_count=2))
    res = evaluate(filtered)
    assert res.verdict == Verdict.INCONCLUSIVE
    assert [g.code for g in res.gaps] == [GapCode.DISCOVERED_SCOPE_FILTERED]
    assert "2 file(s)" in res.reasons[0] and "--config" in res.reasons[0]


def test_cross_verification_gap_requires_two_verifiers_and_decisive_rulings_on_real_findings():
    """多模型白箱審查必須至少有兩個不同驗證模型，且真實發現必須經過有效裁決；模擬發現或零發現的乾淨執行不誤報。
    Multi-model white-box review requires at least two distinct verifier models and decisive rulings on real findings;
    simulated findings or zero-finding clean runs do not trigger a false gap."""
    code = GapCode.NO_CROSS_VERIFICATION

    # 1. 獨立驗證模型少於兩個（含重複同別名或第二個是 unconfigured）：即使零發現也阻擋 READY_TO_SHIP
    # Fewer than two distinct configured verifier models (duplicate alias or unconfigured included): forbids READY_TO_SHIP even with zero findings
    for verifiers in ([], ["gpt"], ["gpt", "gpt"], ["gpt", "unconfigured"]):
        res = evaluate(_with(clean(), "review", verifier_models=verifiers, arbitration_applied=False))
        assert res.verdict == Verdict.INCONCLUSIVE and [g.code for g in res.gaps] == [code]

    # 2. 有兩個驗證模型且零發現：arbitration_applied=False 仍允許 READY_TO_SHIP
    # Two verifier models and zero findings: arbitration_applied=False still permits READY_TO_SHIP
    zero_findings = _with(clean(), "review", verifier_models=["gpt", "claude"], confirmed_findings=[], arbitration_applied=False)
    assert evaluate(zero_findings).verdict == Verdict.READY_TO_SHIP

    # 3. 有非模擬發現但 arbitration_applied=False（例如驗證者全投 unsure）：阻擋 READY_TO_SHIP
    # Non-simulated findings with arbitration_applied=False (e.g. all verifiers voted unsure): forbids READY_TO_SHIP
    unverified_real = _with(
        clean(), "review", verifier_models=["gpt", "claude"], confirmed_findings=[_finding()], arbitration_applied=False
    )
    res_unverified = evaluate(unverified_real)
    assert res_unverified.verdict == Verdict.INCONCLUSIVE and [g.code for g in res_unverified.gaps] == [code]

    # 4. 純模擬發現不另外觸發 NO_CROSS_VERIFICATION（由 SIMULATED 缺口負責）
    # Simulated-only findings do not separately trigger NO_CROSS_VERIFICATION (covered by SIMULATED)
    sim_finding = _finding().model_copy(update={"is_simulated": True})
    sim_only = _with(
        clean(), "review", verifier_models=["gpt", "claude"], confirmed_findings=[sim_finding], arbitration_applied=False
    )
    assert code not in _codes(evaluate(sim_only))


def test_hits_dropped_by_the_per_file_cap_are_an_evidence_gap_naming_the_count_and_files():
    """每檔上限略過的命中是證據缺口：沒人看過的命中不能當成乾淨；訊息寫出略過的筆數、（規則, 檔案）組數與檔名（#195）。
    Hits dropped by the per-file cap are an evidence gap, since hits nobody looked at are not clean; the message gives
    the dropped count, the number of (rule, file) pairs and the file names (#195)."""
    capped = [_capped("/srv/app/loads.py", "VH-AI-001", 3), _capped("/srv/app/other.py", "VH-AI-008", 2)]
    result = evaluate(_with(clean(), "scope", capped_hits=capped))
    assert [c.value for c in _codes(result)] == ["static_hits_capped"]
    assert result.verdict is Verdict.INCONCLUSIVE
    assert "5 deterministic rule hit(s)" in result.reasons[0] and "2 rule/file pair(s)" in result.reasons[0]
    assert "loads.py (VH-AI-001)" in result.reasons[0] and "other.py (VH-AI-008)" in result.reasons[0]


def test_a_score_on_mostly_decided_mutants_is_no_gap():
    """有結論的變異體不少於無效的時，分數照常採信（#183 第 22 項）。
    When decided mutants are at least as many as invalid ones, the score stands (#183 item 22)."""
    report = MutationReport(score=100.0, total=4, killed=2, invalid=2)
    result = evaluate(_with(clean(), "execution", mutation_report=report))
    assert "mutation_mostly_invalid" not in [c.value for c in _codes(result)]


def test_python_black_box_tests_do_not_mask_python_without_white_box_tests():
    """黑箱的 HTTP 攻擊測試一律是 Python：白箱全是 JS/TS 時仍要記 python_no_tests（#183 審查第 2 輪）。
    Black-box HTTP attack tests are always Python: with all-JS/TS white-box tests, python_no_tests is still recorded
    (#183 review round 2)."""
    evidence = _with(_with(clean(), "scope", detected_langs=["Python", "TypeScript/JavaScript"]), "execution",
                     wb_tests=[_test("WB-T-01", "javascript")])
    result = evaluate(evidence)
    assert "python_no_tests" in [c.value for c in _codes(result)]
    assert result.verdict is Verdict.INCONCLUSIVE


# --- clean_live_run 上的混合語言與突變測試缺口（#183 第 17、22 項） ---------------------------------
# --- Mixed-language and mutation gaps on clean_live_run (#183 items 17 and 22) -----------------------


_LOGIN_JS = "export function login(user) {\n  if (!user) return 'error';\n  return 'ok';\n}\n"
_LOGIN_FINDING = {
    "symbol_name": "login", "severity": "LOW", "title": "An empty user is never checked",
    "description": "No test checks an empty user.", "root_cause": "No test.", "suspected_vibe_flaw": "Happy path only.",
    "suggested_test_scenario": "Log in with an empty user.", "owasp_mapping": "",
}


def _login_node_test(user_prompt):
    """匯入提示詞給的 URL、檢查空使用者的 node:test ／ A node:test importing the URL the prompt gives, checking an empty user."""
    url = next(line.split(": ", 1)[1] for line in user_prompt.splitlines() if line.startswith("Import URL"))
    return ('import { test } from "node:test";\nimport assert from "node:assert/strict";\n'
            f'import {{ login }} from "{url}";\n\n'
            'test("an empty user is an error", () => {\n  assert.equal(login(""), "error");\n});\n')


@node_only
def test_a_mixed_target_whose_only_white_box_test_is_js_lacks_python_tests(clean_live_run, tmp_path):
    """乾淨目標（Python）加上一個 JS 模組，唯一的發現在 JS 函式上：唯一的白箱測試是 node:test，Python 程式碼沒有任何
    白箱測試。黑箱的攻擊測試是 Python，但不能遮掉這個缺口：`python_no_tests` 是唯一的一筆，判定是 INCONCLUSIVE
    （#183 第 17 項、#200、#207）。
    The clean (Python) target plus a JS module, with the only finding on the JS function: the only white-box test is a
    node:test, and the Python code got no white-box test. The black-box attack test is Python but must not mask the
    gap: `python_no_tests` is the only one and the Verdict is INCONCLUSIVE (#183 item 17, #200, #207)."""
    summary = clean_live_run({"auth.mjs": _LOGIN_JS}, report="r.json", output_format="json",
                             responder=respond_with(finding=_LOGIN_FINDING, whitebox_code=_login_node_test))
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    assert [(r["test_id"], r["language"], r["status"]) for r in report["whitebox"]["test_results"]] == [
        ("WB-TEST-01", "javascript", "PASSED")]
    assert [r["language"] for r in report["blackbox_test_results"]] == ["python"]
    assert_only_gap(summary, "Python code got no white-box test")


# `return a + b + 1 - 1` 的 5 個變異體，算出 -1、3、4、7 與 6；測試在結果是 6 時斷言失敗（殺死），其他不是 5 的結果
# 在測試模組裡呼叫一個未定義的名稱（NameError 是測試端的錯誤，變異體無效）
# The 5 mutants of `return a + b + 1 - 1` compute -1, 3, 4, 7 and 6; the test fails its assertion on 6 (killed) and
# calls an undefined name in the test module on any other result but 5 (a NameError is a test-side error, so the
# mutant is invalid)
_ADD_PLUS_ONE_MINUS_ONE = 'def add(a, b):\n    """Return the sum of a and b."""\n    return a + b + 1 - 1\n'
_MOSTLY_INVALID_TEST = (
    "from calc import add\n\n\ndef test_two_plus_three_is_five():\n    total = add(2, 3)\n"
    "    if total == 6:\n        assert total == 5\n    if total != 5:\n        undefined_helper()\n")


def test_a_mutation_score_on_mostly_invalid_mutants_is_an_evidence_gap(clean_live_run, tmp_path):
    """突變測試打開：5 個變異體裡 4 個無效、1 個殺死，分數 100% 只根據 1 個有結論的變異體。`mutation_mostly_invalid`
    是唯一的一筆，判定是 INCONCLUSIVE；變異體的結果從 JSON 報告讀回，證明它們真的這樣執行（#183 第 22 項、#200、#207）。
    Mutation testing on: of 5 mutants 4 are invalid and 1 is killed, so the 100% score rests on 1 decided mutant.
    `mutation_mostly_invalid` is the only gap and the Verdict is INCONCLUSIVE; the mutant outcomes are read back from
    the JSON report, showing they really ran that way (#183 item 22, #200, #207)."""
    def mutation_on(cfg):
        cfg["global"]["mutation_testing"] = True

    summary = clean_live_run({"calc.py": _ADD_PLUS_ONE_MINUS_ONE}, config=mutation_on, report="r.json",
                             output_format="json", responder=respond_with(whitebox_code=lambda _: _MOSTLY_INVALID_TEST))
    mutation = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["summary"]["mutation"]
    assert [m["mutated"].split("return ")[1] + " " + m["status"] for m in mutation["mutants"]] == [
        "a - b + 1 - 1 invalid", "a + b - 1 - 1 invalid", "a + b + 0 - 1 invalid", "a + b + 1 + 1 invalid",
        "a + b + 1 - 0 killed"]
    assert (mutation["score"], mutation["killed"], mutation["invalid"]) == (100.0, 1, 4)
    assert_only_gap(summary, "4 of 5 mutant(s) were invalid")


_NO_DEFECTS = "No defects were exposed"


def _one_item_of(kind_type, kind):
    """`Split[kind_type]` 的一筆項目與建議句該點名的 id ／ One item of `Split[kind_type]` and the id a recommendation should name."""
    item_id = f"ID-{kind}"
    if kind_type is TestExecutionResult:
        return _result(item_id, TestStatus.FAILED, source_ref=f"SRC-{kind}"), item_id
    if kind_type is StaticFinding:
        return _rule_hit().model_copy(update={"rule_id": item_id}), item_id
    if kind_type is str:
        return item_id, item_id
    raise AssertionError(f"no sample item for Split[{kind_type!r}] ({kind}): add one here")


def test_every_tally_kind_that_fails_the_verdict_has_a_recommendation_naming_it():
    """證據計數裡每一種會讓判定成為 NEEDS_FIXES 或 BLOCKED_CRITICAL_RISK 的計數，各放一筆新的項目：建議要點名它，而且
    不能說「No defects were exposed」（#230 一開始只有強化建議時，判定是 NEEDS_FIXES，建議卻說沒有缺陷）。計數的種類
    從 `EvidenceTally` 的欄位讀出，新增的種類也會被檢查。
    For each kind in the Evidence tally that makes the Verdict NEEDS_FIXES or BLOCKED_CRITICAL_RISK, one new item: a
    recommendation names it, and none says "No defects were exposed" (when #230 first had only a Hardening
    recommendation, the Verdict was NEEDS_FIXES while the recommendation said no defect was exposed). The kinds are
    read from `EvidenceTally`'s fields, so a new kind is checked too."""
    import dataclasses
    import typing

    from vibeharness.core.tally import EvidenceTally, Split

    hints = typing.get_type_hints(EvidenceTally)
    failing = {}
    for field in dataclasses.fields(EvidenceTally):
        if typing.get_origin(hints[field.name]) is not Split:
            continue
        (kind_type,) = typing.get_args(hints[field.name])
        item, item_id = _one_item_of(kind_type, field.name)
        tally = replace(tally_evidence(), **{field.name: Split(all=(item,), new=(item,), known=())})
        result = gate_evaluate(replace(clean(), tally=tally))
        if result.verdict in (Verdict.NEEDS_FIXES, Verdict.BLOCKED_CRITICAL_RISK):
            failing[field.name] = result
            named = [rec for rec in result.recommendations if item_id in rec]
            assert named, f"{field.name}: {result.verdict}, but no recommendation names {item_id}: {result.recommendations}"
            assert not any(_NO_DEFECTS in rec for rec in result.recommendations), (
                f"{field.name}: {result.verdict}, but a recommendation says {_NO_DEFECTS!r}")
    # 前提：至少找到現在會讓判定失敗的四種 ／ Premise: at least the four kinds that fail the Verdict today were found
    assert {"breaches", "hardening_recommendations", "whitebox_failures", "blocking_rule_hits"} <= set(failing), failing


def test_evaluate_default_review_evidence_does_not_raise_index_error():
    """預設的 `ReviewEvidence()`（`reviewers_configured=True, reviewer_models=()`）交給 `evaluate()` 時不得拋出 IndexError（#340）。
    Passing default `ReviewEvidence()` (`reviewers_configured=True, reviewer_models=()`) to `evaluate()` must not raise IndexError (#340)."""
    from vibeharness.core.gate import GateEvidence, ReviewEvidence
    from vibeharness.core.models import ThreatModelReport

    res = gate_evaluate(GateEvidence(
        threat_report=ThreatModelReport(system_description="s"),
        tally=tally_evidence(),
        review=ReviewEvidence(),
    ))
    assert any(g.code == GapCode.SINGLE_REVIEWER_MODEL for g in res.gaps)


def test_harness_git_disables_fsmonitor_and_hooks(monkeypatch, tmp_path):
    """`VibeHarnessCommander._git()` 在不可信目標目錄執行 git 時必須停用 `core.fsmonitor` 與 `core.hooksPath`（#340）。
    `VibeHarnessCommander._git()` must disable `core.fsmonitor` and `core.hooksPath` when running git in an untrusted target (#340)."""
    import subprocess
    from types import SimpleNamespace
    from vibeharness.core.harness import VibeHarnessCommander

    seen = []

    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return SimpleNamespace(returncode=0, stdout="abc123\n")

    monkeypatch.setattr(subprocess, "run", fake_run)
    assert VibeHarnessCommander._git(["rev-parse", "HEAD"], str(tmp_path)) == "abc123\n"
    assert seen and seen[0][:5] == ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"]


def test_r3_p2_settings_validation_and_unsafe_ancestor_symlink(tmp_path):
    """`is_unsafe_file` 必須攔截父目錄為外部符號連結的檔案；`discovered_config_violations` 檢查省略的 per-model 上限；
    `load_settings` 拒絕非字串 `cache_dir`/`node_bin` 與 `-` 開頭的 Docker 參數（#340）。
    `is_unsafe_file` must reject files behind an external ancestor symlink; `discovered_config_violations` checks
    omitted per-model caps; `load_settings` rejects non-string `cache_dir`/`node_bin` and leading-`-` Docker values (#340)."""
    import os
    from vibeharness.core.settings import ConfigError, discovered_config_violations, is_unsafe_file, load_settings

    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.py"
    secret.write_text("x = 1\n", encoding="utf-8")
    root = tmp_path / "target"
    root.mkdir()
    link_dir = root / "sub"
    os.symlink(str(outside), str(link_dir))
    assert is_unsafe_file(str(link_dir / "secret.py"), os.path.realpath(str(root))) is True

    ref = {"global": {"max_output_tokens": 8192}, "models": {"m": {"max_output_tokens": 1024}}}
    disc = {"global": {"max_output_tokens": 4096}, "models": {"m": {}}}
    assert "models.m.max_output_tokens" in discovered_config_violations(disc, ref)

    for bad_yaml in (
        "global:\n  cache_dir: [1, 2]\n",
        "global:\n  node_bin: 123\n",
        "global:\n  sandbox_provider: docker\n  docker_image: --privileged\n",
        "global:\n  sandbox_node_provider: docker\n  docker_node_image: -v\n",
        "global:\n  sandbox_provider: docker\n  docker_network: --host\n",
    ):
        cfg = tmp_path / "bad.yaml"
        cfg.write_text(bad_yaml, encoding="utf-8")
        with pytest.raises(ConfigError):
            load_settings(str(cfg), origin="explicit")


@pytest.mark.parametrize("failed", [False, True])
@pytest.mark.parametrize("gap", [False, True])
@pytest.mark.parametrize("outcome", ["pass", "breach", "not_run"])
def test_gate_precedence_with_mixed_execution_evidence(failed, gap, outcome):
    evidence = clean()
    if gap:
        evidence = _with_threat(evidence, "THREAT-EXTRA")
    status = {"pass": TestStatus.PASSED, "breach": TestStatus.FAILED, "not_run": TestStatus.ERROR}[outcome]
    evidence = _with(evidence, "execution",
                     wb_results=[_result("WB-T-01", TestStatus.FAILED if failed else TestStatus.PASSED)],
                     bb_results=[_result("BB-T-01", status, exploit=outcome != "pass", test_type="blackbox_security")])
    result = evaluate(evidence)
    if outcome == "breach":
        assert result.verdict is Verdict.BLOCKED_CRITICAL_RISK
    elif failed:
        assert result.verdict is Verdict.NEEDS_FIXES
    elif gap or outcome == "not_run":
        assert result.verdict is Verdict.INCONCLUSIVE
    else:
        assert result.verdict is Verdict.READY_TO_SHIP
    assert bool(result.gaps) == (gap or outcome == "not_run")


@pytest.mark.parametrize("final", ["live", "invalid", "simulated"])
def test_retry_does_not_change_baseline_multiplicity_or_hide_final_gaps(final):
    """重試計入用量，只以最終回覆判斷缺口，基準只抵扣一次。
    Bill the retry, assess the final response and offset only one occurrence."""
    from vibeharness.core.models import count_model_calls, model_usage

    calls = [_call("retried").model_copy(update={"prompt_tokens": 3}),
             _call(final).model_copy(update={"prompt_tokens": 2 if final != "simulated" else 0})]
    counts = count_model_calls(calls)
    assert counts.total == 1 and getattr(counts, final) == 1
    assert counts.all_simulated == (final == "simulated")
    assert model_usage(calls).prompt_tokens == (3 if final == "simulated" else 5)

    hit = _rule_hit()
    baseline = Baseline(path="prior.json", static={static_key(hit, TARGET): 1})
    known = clean(static_findings=[hit], call_log=calls)
    result = evaluate(known, baseline=baseline)
    assert result.verdict is (Verdict.READY_TO_SHIP if final == "live" else Verdict.INCONCLUSIVE)
    repeated = replace(known, static_findings=[hit, hit.model_copy()])
    assert evaluate(repeated, baseline=baseline).verdict is Verdict.NEEDS_FIXES
    assert evaluate(known, baseline=baseline).verdict is result.verdict
