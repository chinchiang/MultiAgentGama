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


def test_an_unresolved_finding_triggers_no_offline_probe_of_unrelated_functions(fake_live, tmp_path):
    """探針代替的是「發現所指的程式碼」；未知位置的發現沒有這段程式碼，所以不得探測目標裡不相干的函式（#349，
    #350 的未知位置那一半）。
    A probe stands in for the code a finding refers to; a finding with an Unknown location has none, so it must not
    probe the target's unrelated functions (#349, the Unknown-location half of #350)."""
    target, symbols = _target(tmp_path)
    fake_live(lambda system, user: json.dumps({"code": "def test_x():\n    assert True\n", "title": "x"}))

    generated = WhiteboxTestGenerator(LLMGateway(CONFIG, execution_mode="live")).generate_tests_for_findings(
        [_finding(UNKNOWN_FILE, "refund()")], symbols, root_dir=str(target)
    )

    probed = [t.target_component for t in generated.tests if t.test_type == "whitebox_probe"]
    assert probed == [], f"an unresolved finding probed unrelated functions: {probed}"
    assert generated.unresolved_findings == ["WB-CLA-01"]
    assert generated.findings_without_model_tests == []
