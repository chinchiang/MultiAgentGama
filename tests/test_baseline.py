"""--baseline：只有前一份報告未包含的問題才決定判定結果。
--baseline: only problems the previous report did not contain decide the verdict."""
import json
import os
import sys

import pytest
import yaml

from clean_live import assert_only_gap
from vibeharness.core import baseline as bl
from vibeharness.core.harness import VibeHarnessCommander
from vibeharness.core.models import (
    FindingSeverity, ReviewFinding, STRIDECategory, StaticFinding, TestExecutionResult, TestStatus, ThreatItem,
)
from vibeharness.runners.test_executor import SuiteResult

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(REPO_ROOT, "vibeharness", "config", "agents_config.yaml")
EXAMPLES = os.path.join(REPO_ROOT, "examples")


def _finding(fid="WB-CLA-01", title="Unchecked null in get_user", symbol="get_user_profile", path=None):
    return ReviewFinding(
        finding_id=fid, reviewer_name="Claude", model_alias="claude", file_path=path or os.path.join(EXAMPLES, "vibe_sample_app.py"),
        symbol_name=symbol, line_number=33, severity=FindingSeverity.HIGH, title=title, description="d", root_cause="r",
        suspected_vibe_flaw="v", suggested_test_scenario="s",
    )


def _threat(tid="THREAT-01", title="BOLA on update", vector="PUT /api/users/{id}"):
    return ThreatItem(
        threat_id=tid, stride_category=STRIDECategory.ELEVATION_OF_PRIVILEGE, title=title, description="",
        asset_at_risk="a", attack_vector=vector, trust_boundary_crossed="b", severity=FindingSeverity.CRITICAL,
        attack_scenario="", test_verification_goal="",
    )


# --- 載入 ------------------------------------------------------------------------------------
# --- Loading ---------------------------------------------------------------------------------

def test_load_baseline_rejects_partial_reports_and_foreign_files(tmp_path):
    partial = tmp_path / "r.md.partial.json"
    partial.write_text(json.dumps({"tool": "vibeharness-mas", "partial": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="partial report"):
        bl.load_baseline(str(partial))
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"tool": "something-else"}), encoding="utf-8")
    with pytest.raises(ValueError, match="not a VibeHarness JSON report"):
        bl.load_baseline(str(other))
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        bl.load_baseline(str(bad))
    with pytest.raises(ValueError, match="cannot be read"):
        bl.load_baseline(str(tmp_path / "missing.json"))


def test_a_report_without_fingerprint_fields_is_recomputed(tmp_path):
    """0.3.0 的報告早於指紋欄位出現：相同的鍵值由它們的欄位推導出來。
    0.3.0 reports predate the fingerprint field: the same keys are derived from their fields."""
    finding = _finding()
    threat = _threat()
    breach = TestExecutionResult(test_id="BB-TEST-THREAT-01", test_type="blackbox_security", status=TestStatus.FAILED,
                                 is_security_exploit_confirmed=True, source_ref="THREAT-01")
    static = StaticFinding(rule_id="VH-AI-007", title="t", severity=FindingSeverity.HIGH,
                           file_path=os.path.join(EXAMPLES, "m.py"), line_number=3, evidence="aws-access-key literal")
    probe = TestExecutionResult(test_id="WB-PROBE-01", test_type="whitebox_probe", status=TestStatus.FAILED, source_ref="get_user_profile")
    failed_for_finding = TestExecutionResult(test_id="WB-TEST-01", test_type="whitebox_unit", status=TestStatus.FAILED,
                                             source_ref=finding.finding_id)
    defended = finding.model_copy(update={"finding_id": "WB-CLA-02", "title": "a defended finding"})
    passed_for_defended = TestExecutionResult(test_id="WB-TEST-02", test_type="whitebox_unit", status=TestStatus.PASSED,
                                              source_ref=defended.finding_id)
    payload = {
        "tool": "vibeharness-mas", "schema_version": "1", "target_path": EXAMPLES,
        "summary": {"static_findings": [static.model_dump()], "run": {"generated_at": "2026-10-09T00:00:00+00:00"}},
        "whitebox": {"debate": {"confirmed_findings": [finding.model_dump(), defended.model_dump()]},
                     "test_results": [probe.model_dump(), failed_for_finding.model_dump(), passed_for_defended.model_dump()]},
        "threat_model": {"threats": [threat.model_dump()]},
        "blackbox_test_results": [breach.model_dump()],
    }
    path = tmp_path / "old.json"
    path.write_text(json.dumps(payload, default=str), encoding="utf-8")
    loaded = bl.load_baseline(str(path))
    assert loaded.generated_at == "2026-10-09T00:00:00+00:00" and loaded.size == 4
    assert bl.finding_key(finding, EXAMPLES) in loaded.findings and bl.probe_key(probe) in loaded.findings
    # 上次測試通過（防線守住）的確認發現不進基準線：它這次若失敗就是新問題
    # A confirmed finding whose test passed (boundary defended) is not seeded: a failure for it next time is new
    assert bl.finding_key(defended, EXAMPLES) not in loaded.findings
    assert bl.static_key(static, EXAMPLES) in loaded.static
    assert bl.breach_key(breach, threat) in loaded.breaches


def test_a_failed_whitebox_item_with_a_fingerprint_is_known_even_if_it_does_not_parse(tmp_path):
    """帶指紋的 FAILED 白箱項目即使其他欄位解析不成結果（舊版或手改的報告）也算已知；其他狀態不算。
    A FAILED white-box item with a fingerprint counts as known even when its other fields do not parse into a result
    (an older or hand-edited report); other statuses do not."""
    payload = {
        "tool": "vibeharness-mas", "schema_version": "1", "target_path": EXAMPLES,
        "summary": {"run": {"generated_at": "2026-10-09T00:00:00+00:00"}},
        "whitebox": {"test_results": [
            {"status": "FAILED", "fingerprint": "FP-FAILED-UNPARSEABLE"},
            {"status": "PASSED", "fingerprint": "FP-PASSED"},
            {"status": "ERROR", "fingerprint": "FP-ERROR"},
            {"fingerprint": "FP-NO-STATUS"},
        ]},
    }
    path = tmp_path / "old.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert bl.load_baseline(str(path)).findings == {"FP-FAILED-UNPARSEABLE": 1}


# --- 經過關卡的端對端 -------------------------------------------------------------------------
# --- End to end through the gate ---------------------------------------------------------------

def _forced_outcomes(breach_ids, wb_fail=True):
    def fake_execute(tests, working_dir=".", collect_coverage=False):
        if collect_coverage:
            status = TestStatus.FAILED if wb_fail else TestStatus.PASSED
            return SuiteResult([TestExecutionResult(test_id="WB-PROBE-01", test_type="whitebox_probe", status=status,
                                                    failure_reason="AssertionError: crashed",
                                                    source_ref="get_user_profile")], python_coverage_pct=50.0)
        return SuiteResult([TestExecutionResult(test_id=f"BB-TEST-{tid}", test_type="blackbox_security",
                                                status=TestStatus.FAILED, failure_reason="AssertionError: breached",
                                                is_security_exploit_confirmed=True, source_ref=tid)
                            for tid in breach_ids])
    return fake_execute


def test_known_problems_are_reported_but_no_longer_decide_the_verdict(tmp_path, monkeypatch):
    first = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    monkeypatch.setattr(first.executor, "execute_test_suite", _forced_outcomes(["THREAT-01"]))
    summary = first.run_full_pipeline(target_dir=EXAMPLES, output_report_path=str(tmp_path / "base.json"), output_format="json")
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK" and summary.baseline_path is None
    payload = json.loads((tmp_path / "base.json").read_text(encoding="utf-8"))
    assert payload["blackbox_test_results"][0]["fingerprint"] and payload["whitebox"]["test_results"][0]["fingerprint"]
    assert all("fingerprint" in f for f in payload["whitebox"]["debate"]["confirmed_findings"])

    # 同樣的問題再次出現：全部已知，判定結果落到證據缺口（mock 模式）
    # Same problems again: all known, verdict falls through to the evidence gaps (mock mode)
    second = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    second.baseline = bl.load_baseline(str(tmp_path / "base.json"))
    monkeypatch.setattr(second.executor, "execute_test_suite", _forced_outcomes(["THREAT-01"]))
    summary = second.run_full_pipeline(target_dir=EXAMPLES, output_report_path=str(tmp_path / "r.md"))
    assert summary.overall_status == "INCONCLUSIVE"
    # 沒有前綴的計數算全部，new_ 只算新的（#111；過去前者只算新的） ／ Unprefixed counts are all, new_ only the new
    # ones (#111; the former used to count only the new ones)
    assert (summary.blackbox_security_breaches, summary.new_blackbox_security_breaches) == (1, 0)
    assert (summary.whitebox_tests_failed, summary.new_whitebox_tests_failed) == (1, 0)
    assert sorted(s.kind for s in summary.baseline_suppressed) == ["breach", "whitebox_failure"]
    assert summary.baseline_path == str(tmp_path / "base.json")
    md = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "Known from baseline (not counted)" in md and "BB-TEST-THREAT-01" in md
    assert any("already in the baseline" in rec for rec in summary.key_recommendations)

    # 基準線不認得的突破仍會阻擋
    # A breach the baseline does not know still blocks
    third = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    third.baseline = bl.load_baseline(str(tmp_path / "base.json"))
    monkeypatch.setattr(third.executor, "execute_test_suite", _forced_outcomes(["THREAT-01", "THREAT-02"]))
    summary = third.run_full_pipeline(target_dir=EXAMPLES, output_report_path=str(tmp_path / "r2.md"))
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK"
    assert (summary.blackbox_security_breaches, summary.new_blackbox_security_breaches) == (2, 1)
    assert (summary.whitebox_tests_failed, summary.new_whitebox_tests_failed) == (1, 0)
    assert [s.id for s in summary.baseline_suppressed] == ["WB-PROBE-01", "BB-TEST-THREAT-01"]


def _remote_code_loads(n):
    """n 行各自不同的 `trust_remote_code=True` 載入（每行一筆 VH-AI-001，HIGH）。
    n distinct `trust_remote_code=True` loads (one VH-AI-001 HIGH hit per line)."""
    return "from transformers import AutoModel\n\n" + "".join(
        f"m{i} = AutoModel.from_pretrained('acme/m{i}', revision='abc', trust_remote_code=True)\n" for i in range(n))


def test_a_new_hit_the_per_file_cap_drops_behind_known_hits_makes_the_run_inconclusive(clean_live_run, tmp_path):
    """基準報告已有一個檔案的 20 筆 HIGH；之後在它們後面多一筆 HIGH：每檔上限留下 20 筆已知的、略過新的那筆，新的阻擋
    命中是 0。閘門把略過的命中記成 `static_hits_capped` 證據缺口，判定是 INCONCLUSIVE；沒有超過上限的同一個目標是
    READY_TO_SHIP。用 `clean_live_run`（live 模式＋假 litellm）跑，所以斷言的是判定本身（#195、#200）。
    The baseline report holds 20 HIGH hits of one file; then a 21st HIGH hit follows them: the per-file cap keeps the
    20 known ones and drops the new one, leaving 0 new blocking hits. The gate records the dropped hit as the
    `static_hits_capped` evidence gap and the Verdict is INCONCLUSIVE; the same target without the overflow is
    READY_TO_SHIP. It runs on `clean_live_run` (live mode with the fake litellm), so it asserts the Verdict itself
    (#195, #200)."""
    first = clean_live_run({"loads.py": _remote_code_loads(20)}, report="base.json", output_format="json")
    assert first.overall_status == "NEEDS_FIXES" and first.new_blocking_rule_hits == 20
    baseline = bl.load_baseline(str(tmp_path / "base.json"))

    known = clean_live_run({"loads.py": _remote_code_loads(20)}, baseline=baseline, report="known.md")
    assert (known.overall_status, known.inconclusive_reasons) == ("READY_TO_SHIP", [])

    capped = clean_live_run({"loads.py": _remote_code_loads(21)}, baseline=baseline, report="capped.md")
    assert capped.new_blocking_rule_hits == 0 and capped.blocking_rule_hits == 20
    reasons = assert_only_gap(capped, "1 deterministic rule hit(s) over the per-file cap in 1 rule/file pair(s)")
    assert "loads.py (VH-AI-001)" in reasons, reasons
    assert "over the per-file cap in 1 rule/file pair(s)" in (tmp_path / "capped.md").read_text(encoding="utf-8")


def test_cli_baseline_flag_is_validated_before_the_run(monkeypatch, tmp_path):
    from vibeharness import cli
    monkeypatch.setattr(sys, "argv", ["vibeharness", "-t", str(tmp_path), "-m", "mock", "--baseline", str(tmp_path / "none.json")])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == cli.USAGE_ERROR_EXIT_CODE
    seen = {}

    def run(self, **kwargs):
        seen["baseline"] = self.baseline
        from vibeharness.core.models import VibeHarnessSummary
        return VibeHarnessSummary(
            overall_status="INCONCLUSIVE", total_whitebox_findings=0, confirmed_whitebox_bugs=0, whitebox_tests_passed=0,
            whitebox_tests_failed=0, total_threats_modeled=0, critical_threats_count=0, blackbox_tests_passed=0,
            blackbox_security_breaches=0,
        )

    good = tmp_path / "base.json"
    good.write_text(json.dumps({"tool": "vibeharness-mas", "target_path": str(tmp_path)}), encoding="utf-8")
    monkeypatch.setattr(cli.VibeHarnessCommander, "run_full_pipeline", run)
    monkeypatch.setattr(sys, "argv", ["vibeharness", "-t", str(tmp_path), "-m", "mock", "--baseline", str(good)])
    with pytest.raises(SystemExit):
        cli.main()
    assert seen["baseline"].path == str(good) and seen["baseline"].size == 0


# --- action.yml（複合動作定義）-----------------------------------------------------------------
# --- action.yml --------------------------------------------------------------------------------

def test_composite_action_is_well_formed():
    with open(os.path.join(REPO_ROOT, "action.yml"), encoding="utf-8") as f:
        action = yaml.safe_load(f)
    assert action["runs"]["using"] == "composite"
    assert {"target", "mode", "max-model-calls", "baseline", "sarif", "fail-on"} <= set(action["inputs"])
    assert {"verdict", "exit-code", "report", "sarif"} <= set(action["outputs"])
    steps = action["runs"]["steps"]
    assert all("@" in s["uses"] and len(s["uses"].split("@")[1].split()[0]) == 40 for s in steps if "uses" in s), "actions must be SHA-pinned"
    assert any(s.get("id") == "audit" for s in steps)


def test_old_simulated_reports_without_per_item_flags_still_match():
    """只在 threat_model／debate 層級標 is_simulated 的舊報告，重算 key 時會把旗標補到每個項目，與這一輪的模擬項目相符。
    An old report flagged is_simulated only at the threat_model / debate level gets the flag propagated to every item
    when keys are recomputed, so it matches this run's simulated items."""
    from vibeharness.core.i18n import bi
    title = bi("大量指派管理員欄位", "Mass assignment of admin fields")
    old_threat = _threat().model_copy(update={"title": title})  # is_simulated 預設 False ／ defaults to False
    breach = TestExecutionResult(test_id="BB-TEST-THREAT-01", test_type="blackbox_security", status=TestStatus.FAILED,
                                 is_security_exploit_confirmed=True, source_ref="THREAT-01")
    payload = {"tool": "vibeharness-mas", "schema_version": "1", "target_path": EXAMPLES, "summary": {},
               "whitebox": {"debate": {"confirmed_findings": []}, "test_results": []},
               "threat_model": {"threats": [old_threat.model_dump(exclude={"is_simulated"})], "is_simulated": True},
               "blackbox_test_results": [breach.model_dump()]}
    loaded = bl._keys_from_report(payload)
    new_threat = _threat().model_copy(update={"title": title, "is_simulated": True})
    assert bl.breach_key(breach, new_threat) in loaded.breaches


def test_container_level_simulated_flag_never_overrides_an_items_own_flag():
    """混合執行的舊報告：threat_model.is_simulated 為 True（any_simulated），但 live 的威脅自己帶 is_simulated=False，
    重算 key 時以項目為準。
    An old mixed-run report: threat_model.is_simulated is True (any_simulated) while a live threat carries its own
    is_simulated=False; the item's flag wins when keys are recomputed."""
    from vibeharness.core.i18n import bi
    title = bi("真實", "Real threat with a slash")
    live_threat = _threat().model_copy(update={"title": title, "is_simulated": False})
    breach = TestExecutionResult(test_id="BB-TEST-THREAT-01", test_type="blackbox_security", status=TestStatus.FAILED,
                                 is_security_exploit_confirmed=True, source_ref="THREAT-01")
    payload = {"tool": "vibeharness-mas", "schema_version": "1", "target_path": EXAMPLES, "summary": {},
               "whitebox": {"debate": {"confirmed_findings": []}, "test_results": []},
               "threat_model": {"threats": [live_threat.model_dump()], "is_simulated": True},
               "blackbox_test_results": [breach.model_dump()]}
    loaded = bl._keys_from_report(payload)
    assert bl.breach_key(breach, live_threat) in loaded.breaches


# --- 報告的規則命中列與判定結果一致 ---------------------------------------------------------------
# --- The report's rule-hit row agrees with the verdict -------------------------------------------

def _rule_row(**summary_fields):
    return _summary_row("Deterministic AI-Security Rule Hits", **summary_fields)


def _summary_row(label, **summary_fields):
    from vibeharness.core.models import MultiModelDebateResult, ThreatModelReport, VibeHarnessSummary
    from vibeharness.reports.report_generator import ReportGenerator
    hits = [StaticFinding(rule_id=f"VH-AI-00{n}", title="t", severity=FindingSeverity.HIGH, file_path="app.py", line_number=n)
            for n in (1, 2, 3)]
    summary = VibeHarnessSummary(
        overall_status="READY_TO_SHIP", total_whitebox_findings=0, confirmed_whitebox_bugs=0, whitebox_tests_passed=0,
        whitebox_tests_failed=0, total_threats_modeled=0, critical_threats_count=0, blackbox_tests_passed=0,
        static_findings=hits, **{"blackbox_security_breaches": 0, **summary_fields},
    )
    md = ReportGenerator().generate_markdown_report(summary, MultiModelDebateResult(consensus_summary=""),
                                                    ThreatModelReport(system_description=""), [], [], "app")
    return next(line for line in md.splitlines() if label in line)


def test_report_rule_hit_row_reads_known_hits_from_the_known_problems_under_a_baseline():
    """--baseline 下報告列的已知數量讀 baseline_suppressed 中的規則命中，不再用減法算（#111）。這裡故意讓兩者不一致：
    3 個 HIGH 命中減掉 1 個新的會得出 2，清單裡只有 1 個已知的規則命中。
    Under --baseline the report row reads the known count from the rule hits in baseline_suppressed, no longer by
    subtraction (#111). The two disagree on purpose here: 3 HIGH hits minus 1 new gives 2, the list holds 1 known
    rule hit."""
    from vibeharness.core.models import BaselineSuppressedItem
    known = [BaselineSuppressedItem(kind="static", id="VH-AI-001@app.py:1", title="t", fingerprint="s1"),
             BaselineSuppressedItem(kind="breach", id="BB-1", title="t", fingerprint="b1")]
    row = _rule_row(baseline_path="old.json", new_blocking_rule_hits=1, baseline_suppressed=known)
    assert "`3` (" in row and "1 HIGH+ new, 1 known from baseline" in row and "0 new HIGH+" in row


@pytest.mark.parametrize("fields", [{}, {"new_blocking_rule_hits": 3}, {"baseline_path": "old.json"}])
def test_report_rule_hit_row_without_a_baseline_is_unchanged(fields):
    assert _rule_row(blocking_rule_hits=3, **fields).endswith("| `3` (3 HIGH+) | 0 HIGH+ |")


def test_report_rule_hit_row_leaves_out_the_blocking_count_the_gate_did_not_produce():
    """沒有 blocking_rule_hits（不是品質閘門產生的摘要）時不顯示 HIGH+ 數，報告不自己從 static_findings 重算（#111）。
    Without blocking_rule_hits (a summary the Quality Gate did not produce) the row shows no HIGH+ count; the report
    does not recount static_findings itself (#111)."""
    assert _rule_row().endswith("| `3` | 0 HIGH+ |")


def _rule_hit_target(root, *files):
    # torch.load 是 HIGH 以上的規則命中；import 放在函式裡，目標本身才匯入得了
    # torch.load is a HIGH+ rule hit; the import sits inside the function so the target itself still imports
    root.mkdir(exist_ok=True)
    for name, arg in files:
        (root / name).write_text(f"def load_{arg}({arg}):\n    import torch\n    return torch.load({arg})\n", encoding="utf-8")
    return str(root)


def test_under_a_baseline_the_summary_counts_all_and_new_blocking_rule_hits(tmp_path, monkeypatch):
    """沒有前綴的 blocking_rule_hits 算全部，new_blocking_rule_hits 只算新的；已知的命中列在 baseline_suppressed（#111）。
    The unprefixed blocking_rule_hits counts all of them and new_blocking_rule_hits only the new ones; the known hit
    is listed in baseline_suppressed (#111)."""
    target = tmp_path / "target"
    first = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    monkeypatch.setattr(first.executor, "execute_test_suite", _forced_outcomes([], wb_fail=False))
    first.run_full_pipeline(target_dir=_rule_hit_target(target, ("app.py", "f")),
                            output_report_path=str(tmp_path / "base.json"), output_format="json")

    second = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    second.baseline = bl.load_baseline(str(tmp_path / "base.json"))
    monkeypatch.setattr(second.executor, "execute_test_suite", _forced_outcomes([], wb_fail=False))
    summary = second.run_full_pipeline(target_dir=_rule_hit_target(target, ("app.py", "f"), ("extra.py", "g")),
                                       output_report_path=str(tmp_path / "r.json"), output_format="json")
    assert (summary.blocking_rule_hits, summary.new_blocking_rule_hits) == (2, 1)
    assert [s.kind for s in summary.baseline_suppressed] == ["static"]


def test_report_breach_row_shows_new_and_known_breaches_under_a_baseline():
    """--baseline 下突破列比照規則命中列：全部，再列出新的與基準中已知的（已知讀已知問題清單），目標是 0 個新的突破（#111）。
    Under --baseline the Breach row reads like the rule-hit row: all of them, then the new and the known ones (the
    known ones from the Known problems), aiming at 0 new breaches (#111)."""
    from vibeharness.core.models import BaselineSuppressedItem
    known = [BaselineSuppressedItem(kind="breach", id="BB-1", title="t", fingerprint="b1"),
             BaselineSuppressedItem(kind="static", id="VH-AI-001@app.py:1", title="t", fingerprint="s1")]
    row = _summary_row("Confirmed Black-Box Security Breaches", baseline_path="old.json", blackbox_security_breaches=2,
                       new_blackbox_security_breaches=1, baseline_suppressed=known)
    assert row.endswith("| `2` (1 個新的，1 個基準中已知 ／ 1 new, 1 known from baseline) | 0 個新的突破 ／ 0 new breaches |")


@pytest.mark.parametrize("fields", [{}, {"new_blackbox_security_breaches": 2}, {"baseline_path": "old.json"}])
def test_report_breach_row_without_a_baseline_is_unchanged(fields):
    row = _summary_row("Confirmed Black-Box Security Breaches", blackbox_security_breaches=2, **fields)
    assert row.endswith("| `2` | 不容許任何突破 ／ 0 Breaches Tolerated |")


def test_report_white_box_row_calls_error_and_skipped_tests_not_run():
    """白箱列把 ERROR 與 SKIPPED 稱為「未執行」，不再說 errored（GLOSSARY；#111）。
    The white-box row calls ERROR and SKIPPED tests Not run, no longer errored (GLOSSARY; #111)."""
    row = _summary_row("White-Box Tests Passed", whitebox_tests_not_run=2)
    assert "(2 個未執行 ／ 2 not run)" in row


def test_under_a_baseline_the_console_counts_agree_with_the_summary(tmp_path, monkeypatch):
    """同一次 --baseline 執行裡，console 第 3、5 階段印的計數等於 summary 沒有前綴的同名欄位（#111；過去 summary 的白箱失敗
    與資安突破只算新的，與 console 的總數不一致）。
    In one --baseline run the counts the console prints in phases 3 and 5 equal the summary's unprefixed fields of the
    same name (#111; the summary's white-box failures and Breaches used to count only new ones, disagreeing with the
    console's totals)."""
    import io
    import re

    from rich.console import Console
    first = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    monkeypatch.setattr(first.executor, "execute_test_suite", _forced_outcomes(["THREAT-01"]))
    first.run_full_pipeline(target_dir=EXAMPLES, output_report_path=str(tmp_path / "base.json"), output_format="json")

    second = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    second.baseline = bl.load_baseline(str(tmp_path / "base.json"))
    out = io.StringIO()
    second.console = Console(file=out, force_terminal=False, width=400)
    monkeypatch.setattr(second.executor, "execute_test_suite", _forced_outcomes(["THREAT-01", "THREAT-02"]))
    summary = second.run_full_pipeline(target_dir=EXAMPLES, output_report_path=str(tmp_path / "r.json"),
                                       output_format="json")
    console = out.getvalue()

    def printed(label):
        return int(re.search(rf"(\d+) [^|]*{re.escape(label)}", console).group(1))

    assert (printed("Failed/Exposed"), printed("Confirmed Breaches")) == (1, 2)
    assert printed("Failed/Exposed") == summary.whitebox_tests_failed
    assert printed("Confirmed Breaches") == summary.blackbox_security_breaches
    assert printed("Failed (unclassified)") == summary.blackbox_tests_failed
    assert printed("Threats Not Tested") == len(summary.untested_threat_ids)
    # 最後的結果方框也一樣 ／ So does the closing panel
    assert int(re.search(r"Black-Box Breaches: (\d+)", console).group(1)) == summary.blackbox_security_breaches == 2


def test_report_separates_mixed_known_problems_from_new_hardening_counts():
    """混合基準資料中，只加總同類已知問題，零個新增項目也應顯示。
    Count only matching known problems in a mixed baseline and display a zero new count."""
    from vibeharness.core.models import BaselineSuppressedItem

    kinds = ["breach", "hardening_recommendation", "static", "hardening_recommendation", "whitebox_failure"]
    known = [BaselineSuppressedItem(kind=kind, id=str(i), title=kind, fingerprint=str(i))
             for i, kind in enumerate(kinds)]
    fields = dict(baseline_path="base.json", baseline_suppressed=known,
                  blackbox_hardening_recommendations=2, new_blackbox_hardening_recommendations=0,
                  blackbox_security_breaches=4, new_blackbox_security_breaches=3, new_blocking_rule_hits=2)
    assert "0 new, 2 known from baseline" in _summary_row("Black-Box Hardening Recommendations", **fields)
    assert "3 new, 1 known from baseline" in _summary_row("Confirmed Black-Box Security Breaches", **fields)
    assert "2 HIGH+ new, 1 known from baseline" in _rule_row(**fields)
    fields["new_blackbox_hardening_recommendations"] = None
    assert "known from baseline" not in _summary_row("Black-Box Hardening Recommendations", **fields)


@pytest.mark.parametrize("status,flag", [
    ("ERROR", True), ("SKIPPED", True), ("PASSED", True), ("FAILED", "false"), (None, True),
])
def test_baseline_counts_only_confirmed_failed_results(tmp_path, status, flag):
    valid = {"fingerprint": "same", "status": "FAILED", "is_security_exploit_confirmed": True}
    payload = {"tool": "vibeharness-mas", "blackbox_test_results": [
        valid, {**valid, "status": status, "is_security_exploit_confirmed": flag},
    ]}
    path = tmp_path / "prior.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert bl.load_baseline(str(path)).breaches == {"same": 1}
