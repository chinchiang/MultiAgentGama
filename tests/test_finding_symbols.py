"""發現 → 符號的解析（#349）：審查者、驗證者、測試產生器與 SARIF 對同一個發現看到同一段程式碼，
對不上或有歧義的名稱保持未知位置，絕不改用不相干的檔案。
Finding → symbol resolution (#349): the reviewers, the verifier, the test generator and SARIF see the same code for
one finding, and a name that does not resolve, or resolves ambiguously, stays an Unknown location instead of borrowing
an unrelated file."""
import json
import os

from vibeharness.agents.whitebox.ast_extractor import ASTExtractor
from vibeharness.agents.whitebox.test_generator import WhiteboxTestGenerator
from vibeharness.core.identity import UNKNOWN_FILE
from vibeharness.core.llm_gateway import LLMGateway
from vibeharness.core.models import FindingSeverity, ReviewFinding

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(REPO_ROOT, "vibeharness", "config", "agents_config.yaml")

UNRELATED_SOURCE = "return 'unrelated helper body'"


def _target(tmp_path):
    """兩個檔案：抽取順序第一個的是不相干的 helper，發現指的是 orders.py 的 refund。
    Two files: the first in extraction order is an unrelated helper; the finding is about orders.py's refund."""
    target = tmp_path / "app"
    target.mkdir()
    (target / "aaa_helpers.py").write_text(f"def helper(x):\n    {UNRELATED_SOURCE}\n", encoding="utf-8")
    (target / "orders.py").write_text("def refund(order):\n    return order['total'] * -1\n", encoding="utf-8")
    symbols = ASTExtractor().parse_directory(str(target))
    assert symbols[0].name == "helper", [s.name for s in symbols]  # 前提：無關檔案排第一 ／ premise: unrelated file first
    return target, symbols


def _finding(file_path, symbol_name, fid="WB-CLA-01"):
    return ReviewFinding(
        finding_id=fid, reviewer_name="r", model_alias="claude", file_path=file_path, symbol_name=symbol_name,
        severity=FindingSeverity.HIGH, title="refund sign", description="", root_cause="", suspected_vibe_flaw="",
        suggested_test_scenario="refund of 10",
    )


# --- 測試產生器 ／ Test generator --------------------------------------------------------

def test_an_unresolved_finding_gets_no_model_test_and_never_sees_an_unrelated_file(fake_live, tmp_path):
    target, symbols = _target(tmp_path)
    prompts = []

    def responder(system, user):
        prompts.append(user)
        return json.dumps({"code": "def test_x():\n    assert True\n", "title": "x"})
    fake_live(responder)

    generated = WhiteboxTestGenerator(LLMGateway(CONFIG, execution_mode="live")).generate_tests_for_findings(
        [_finding(UNKNOWN_FILE, "refund()")], symbols, root_dir=str(target)
    )

    leaked = [p for p in prompts if UNRELATED_SOURCE in p or "aaa_helpers" in p]
    assert not leaked, "the test generator showed an unrelated file (symbols[0]) for an unresolved finding:\n" + leaked[0]
    assert prompts == [], "the test generator called a model for a finding with no resolved code"
    assert [t.test_type for t in generated.tests if t.test_type == "whitebox_unit"] == []
    assert generated.unresolved_findings == ["WB-CLA-01"]
    assert generated.findings_without_model_tests == []


# --- 審查者 ／ Reviewers -----------------------------------------------------------------

def _review(scripted, tmp_path, files, reported):
    """把 files 寫進目標，每位審查者都回報一筆 `symbol_name=reported` 的發現，回傳發現與目標目錄。
    Writes files into a target, has every reviewer report one finding with `symbol_name=reported`, and returns the
    findings and the target directory."""
    from vibeharness.agents.whitebox.multi_reviewer import HeterogeneousReviewerEnsemble

    target = tmp_path / "app"
    for rel, text in files.items():
        (target / rel).parent.mkdir(parents=True, exist_ok=True)
        (target / rel).write_text(text, encoding="utf-8")
    symbols = ASTExtractor().parse_directory(str(target))
    transport = scripted({"whitebox_reviewer_*": {"findings": [
        {"symbol_name": reported, "severity": "HIGH", "title": "refund sign", "description": "d"}]}})
    findings = HeterogeneousReviewerEnsemble(LLMGateway(CONFIG, execution_mode="live", transport=transport)).review_symbols(
        symbols, root_dir=str(target))
    assert findings, "the scripted reviewers reported nothing"  # 前提 ／ premise
    return findings, target


def test_a_reported_name_with_call_parentheses_resolves_to_its_symbol(scripted, tmp_path):
    findings, target = _review(scripted, tmp_path, {"orders.py": "def checkout(cart):\n    return cart\n"}, "checkout()")
    assert {(f.file_path, f.symbol_name) for f in findings} == {(str(target / "orders.py"), "checkout")}


def test_a_module_qualified_name_resolves_to_the_one_symbol_it_ends_with(scripted, tmp_path):
    files = {"orders.py": "class OrderService:\n    def checkout(self, cart):\n        return cart\n"}
    findings, target = _review(scripted, tmp_path, files, "orders.OrderService.checkout")
    assert {(f.file_path, f.symbol_name) for f in findings} == {(str(target / "orders.py"), "OrderService.checkout")}


def test_a_name_two_files_share_in_one_batch_stays_an_unknown_location(scripted, tmp_path, caplog):
    files = {"a/views.py": "def handler(req):\n    return req\n", "b/jobs.py": "def handler(job):\n    return job\n"}
    with caplog.at_level("WARNING"):
        findings, _ = _review(scripted, tmp_path, files, "handler")
    bound = {f.file_path for f in findings if f.file_path != UNKNOWN_FILE}
    assert not bound, f"an ambiguous name was bound to {bound}"
    assert all(f.symbol_name == "handler" and f.line_number is None for f in findings)
    assert "handler" in caplog.text and "ambiguous" in caplog.text


def test_a_short_name_two_methods_end_with_stays_an_unknown_location(scripted, tmp_path):
    files = {"shop.py": "class Cart:\n    def total(self):\n        return 1\n\n\n"
                        "class Payment:\n    def total(self):\n        return 2\n"}
    findings, _ = _review(scripted, tmp_path, files, "total")
    assert {f.file_path for f in findings} == {UNKNOWN_FILE}



def test_one_file_spelled_relative_and_absolute_is_not_an_ambiguous_name(scripted, tmp_path, monkeypatch):
    """同一個檔案的相對與絕對寫法是同一個檔案：回報的名稱照樣解析，不算歧義（與 symbol_for_finding 同一條規則，#349）。
    One file spelled relative and absolute is one file: the reported name still resolves and is not ambiguous (the
    same rule as symbol_for_finding, #349)."""
    from vibeharness.agents.whitebox.multi_reviewer import HeterogeneousReviewerEnsemble
    from vibeharness.core.models import CodeSymbol

    monkeypatch.chdir(tmp_path)
    (tmp_path / "app.py").write_text("def handler(req):\n    return req\n", encoding="utf-8")

    def sym(path):
        return CodeSymbol(name="handler", symbol_type="function", file_path=path, line_start=1, line_end=2,
                          signature="handler(req)", source_code="def handler(req):\n    return req\n")
    symbols = [sym("app.py"), sym(str(tmp_path / "app.py"))]
    transport = scripted({"whitebox_reviewer_*": {"findings": [
        {"symbol_name": "handler", "severity": "HIGH", "title": "t", "description": "d"}]}})
    findings = HeterogeneousReviewerEnsemble(LLMGateway(CONFIG, execution_mode="live", transport=transport)).review_symbols(
        symbols, root_dir=str(tmp_path))
    assert findings and UNKNOWN_FILE not in {f.file_path for f in findings}, "one file's two spellings were ambiguous"


# --- 驗證者與測試產生器看到同一段程式碼 ／ The verifier and the test generator see the same code ----------

def test_the_verifier_and_the_test_generator_show_the_same_code_for_each_finding(fake_live, tmp_path):
    """兩者都經過 `symbol_for_finding`：有位置的發現兩邊都看到它的符號，未知位置的發現兩邊都看不到任何目標程式碼
    （在 master 上驗證者這一半已經成立；這支測試守住兩者共用同一條規則，#349）。
    Both go through `symbol_for_finding`: a located finding shows its symbol to both, and a finding with an Unknown
    location shows neither any target code (the verifier half already held on master; this test keeps the two on
    one rule, #349)."""
    from vibeharness.agents.whitebox.debater import MultiModelDebater

    target, symbols = _target(tmp_path)
    refund = next(s for s in symbols if s.name == "refund")
    located = _finding(refund.file_path, "refund", fid="WB-CLA-01")
    unresolved = _finding(UNKNOWN_FILE, "refund()", fid="WB-CLA-02").model_copy(update={"title": "other claim"})
    prompts = {"verifier": [], "generator": []}

    def responder(system, user):
        if "code-review verifier" in system:
            prompts["verifier"].append(user)
            return json.dumps({"verdicts": [{"index": i, "verdict": "confirm", "reason": "r"} for i in range(2)]})
        prompts["generator"].append(user)
        return json.dumps({"code": "from orders import refund\n\n\ndef test_r():\n    assert refund({'total': 1}) == -1\n"})
    fake_live(responder)
    gateway = LLMGateway(CONFIG, execution_mode="live")

    MultiModelDebater(gateway).arbitrate([located, unresolved], symbols, root_dir=str(target))
    WhiteboxTestGenerator(gateway).generate_tests_for_findings([located, unresolved], symbols, root_dir=str(target))

    assert prompts["verifier"] and prompts["generator"], prompts  # 前提：兩者都被呼叫 ／ premise: both were called
    for stage, texts in prompts.items():
        assert all("return order['total'] * -1" in t for t in texts), f"{stage} did not see refund's source"
        assert not any(UNRELATED_SOURCE in t for t in texts), f"{stage} saw the unrelated helper"


# --- SARIF 位置 ／ SARIF locations ------------------------------------------------------------

def test_sarif_places_a_finding_without_a_line_at_its_own_file_s_symbol(tmp_path):
    """沒有行號的發現，SARIF 的行號取自 `symbol_for_finding` 對到的符號：兩個檔案都叫 utils.py、都有 `f` 時，
    取發現自己那個檔案的（以前只比檔名，取到第一個；#349）。
    A finding without a line number takes its SARIF line from the symbol `symbol_for_finding` resolves: with two
    files both named utils.py, both defining `f`, it is the finding's own file (it used to compare file names only and
    took the first; #349)."""
    import json as jsonlib
    from vibeharness.core.models import MultiModelDebateResult, ThreatModelReport, VibeHarnessSummary
    from vibeharness.reports.report_generator import ReportGenerator

    target = tmp_path / "app"
    (target / "a").mkdir(parents=True)
    (target / "b").mkdir()
    (target / "a" / "utils.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    (target / "b" / "utils.py").write_text("import os\n\n\ndef f(x):\n    return os.sep + x\n", encoding="utf-8")
    symbols = ASTExtractor().parse_directory(str(target))
    assert sorted((os.path.relpath(s.file_path, target), s.line_start) for s in symbols) == [
        (os.path.join("a", "utils.py"), 1), (os.path.join("b", "utils.py"), 4)]  # 前提 ／ premise
    finding = _finding(str(target / "b" / "utils.py"), "f")
    assert finding.line_number is None  # 前提 ／ premise
    summary = VibeHarnessSummary(
        overall_status="NEEDS_FIXES", total_whitebox_findings=1, confirmed_whitebox_bugs=1, whitebox_tests_passed=0,
        whitebox_tests_failed=0, total_threats_modeled=0, critical_threats_count=0, blackbox_tests_passed=0,
        blackbox_security_breaches=0,
    )
    run = jsonlib.loads(ReportGenerator().generate_sarif_report(
        summary, MultiModelDebateResult(consensus_summary="", confirmed_findings=[finding]),
        ThreatModelReport(system_description="s"), [], [], str(target), symbols=symbols,
    ))["runs"][0]

    (location,) = run["results"][0]["locations"]
    physical = location["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "b/utils.py"
    assert physical["region"]["startLine"] == 4, "SARIF took the line of a same-named symbol in another file"
