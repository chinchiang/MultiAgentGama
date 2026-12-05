"""離線探針的範圍（#350）：沒有模型測試、但有位置的發現，只探測它自己的符號；真實的未知位置發現不探測；
模擬的發現（模擬輸出的發現都是未知位置）照舊探測整個目標，模擬模式才保有白箱測試（選項 a1）。
The scope of offline probes (#350): a located finding without a model test probes only its own symbol; a real
finding with an Unknown location probes nothing; a simulated finding (every finding in Simulated output has an
Unknown location) still probes the whole target, so simulation mode keeps its white-box tests (option a1)."""
import json
import os

from vibeharness.agents.whitebox.ast_extractor import ASTExtractor
from vibeharness.agents.whitebox.test_generator import WhiteboxTestGenerator
from vibeharness.core.identity import UNKNOWN_FILE
from vibeharness.core.llm_gateway import LLMGateway
from vibeharness.core.models import FindingSeverity, ReviewFinding

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(REPO_ROOT, "vibeharness", "config", "agents_config.yaml")


def _target(tmp_path):
    """抽取順序第一個是不相干的 add(a, b)，發現指的是 orders.py 的 refund ／ add(a, b) is unrelated and comes first;
    the finding is about orders.py's refund."""
    target = tmp_path / "app"
    target.mkdir()
    (target / "aaa_utils.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (target / "orders.py").write_text("def refund(order):\n    return -(order or {}).get('total', 0)\n", encoding="utf-8")
    symbols = ASTExtractor().parse_directory(str(target))
    assert [s.name for s in symbols] == ["add", "refund"]  # 前提 ／ premise
    return target, symbols


def _finding(file_path, symbol_name, simulated=False):
    return ReviewFinding(
        finding_id="WB-CLA-01", reviewer_name="r", model_alias="claude", file_path=file_path, symbol_name=symbol_name,
        severity=FindingSeverity.HIGH, title="refund sign", description="", root_cause="", suspected_vibe_flaw="",
        suggested_test_scenario="refund of 10", is_simulated=simulated,
    )


def _generate(fake_live, target, symbols, finding):
    """測試產生器的回答沒有可用的測試，所以發現沒有模型測試 ／ The test generator answers with no usable test, so the
    finding gets no model test."""
    fake_live(lambda system, user: json.dumps({"tests": []}))
    return WhiteboxTestGenerator(LLMGateway(CONFIG, execution_mode="live")).generate_tests_for_findings(
        [finding], symbols, root_dir=str(target))


def _probed(generated):
    return [t.target_component for t in generated.tests if t.test_type == "whitebox_probe"]


def test_a_located_finding_without_a_model_test_probes_only_its_own_symbol(fake_live, tmp_path):
    target, symbols = _target(tmp_path)
    refund = next(s for s in symbols if s.name == "refund")

    generated = _generate(fake_live, target, symbols, _finding(refund.file_path, "refund"))

    assert generated.findings_without_model_tests == ["WB-CLA-01"]  # 前提 ／ premise
    assert _probed(generated) == ["refund"], f"probed unrelated functions too: {_probed(generated)}"
    (probe,) = [t for t in generated.tests if t.test_type == "whitebox_probe"]
    assert "WB-CLA-01" in probe.rationale, probe.rationale


def test_a_real_finding_with_an_unknown_location_probes_nothing(fake_live, tmp_path):
    target, symbols = _target(tmp_path)

    generated = _generate(fake_live, target, symbols, _finding(UNKNOWN_FILE, "refund()"))

    assert generated.unresolved_findings == ["WB-CLA-01"]  # 前提 ／ premise
    assert _probed(generated) == [], f"an unresolved real finding probed {_probed(generated)}"


def test_a_simulated_finding_still_probes_the_whole_target(fake_live, tmp_path):
    """選項 a1：模擬輸出的發現沒有符號，照舊探測整個目標（README 的模擬模式說明，#350）。
    Option a1: a finding in Simulated output names no symbol and still probes the whole target (the README's
    simulation-mode note, #350)."""
    target, symbols = _target(tmp_path)

    generated = _generate(fake_live, target, symbols, _finding(UNKNOWN_FILE, None, simulated=True))

    assert _probed(generated) == ["add", "refund"]


# --- 整個管線的判定 ／ The Verdict of a whole run ------------------------------------------------

def _no_model_test_for(symbol):
    """Claude 審查者對 `symbol` 回報一筆發現，測試產生器寫不出可用的測試（空的程式碼）。
    The Claude reviewer reports one finding on `symbol`, and the test generator writes no usable test (empty code)."""
    from clean_live import _FINDING, respond_with
    return respond_with(finding={**_FINDING, "symbol_name": symbol}, whitebox_code=lambda user: "")


def _probe_results(summary_path):
    with open(summary_path, encoding="utf-8") as f:
        report = json.load(f)
    return {r["test_id"]: r for r in report["whitebox"]["test_results"] if r["test_type"] == "whitebox_probe"}


def test_an_unrelated_function_that_crashes_on_none_no_longer_makes_the_run_need_fixes(clean_live_run, tmp_path):
    """issue 的重現：發現指向 refund（妥善處理 None），沒有模型測試；乾淨目標裡另有不相干的 add(a, b)，
    add(None, None) 會丟 TypeError。以前探針打到 add，判定是 NEEDS_FIXES；現在只探測 refund。
    The issue's reproduction: the finding is about refund (which handles None) and gets no model test; the clean
    target also has an unrelated add(a, b), and add(None, None) raises TypeError. Probes used to hit add and the
    Verdict was NEEDS_FIXES; now only refund is probed."""
    summary = clean_live_run({"orders.py": "def refund(order):\n    return -(order or {}).get('total', 0)\n"},
                             responder=_no_model_test_for("refund"), report="r.json", output_format="json")
    probes = _probe_results(tmp_path / "r.json")
    assert [p["status"] for p in probes.values()] == ["PASSED"], probes
    assert summary.overall_status != "NEEDS_FIXES", summary.inconclusive_reasons


def test_the_finding_s_own_symbol_crashing_on_none_still_needs_fixes(clean_live_run, tmp_path):
    """發現自己的符號被 None 打壞時，探針失敗仍是已執行的證據，判定 NEEDS_FIXES（設計文件 §10 的語意不變）。
    When the finding's own symbol crashes on None, the failed probe is still Executed evidence and the Verdict is
    NEEDS_FIXES (design section 10 unchanged)."""
    summary = clean_live_run({"orders.py": "def refund(order):\n    return -order['total']\n"},
                             responder=_no_model_test_for("refund"), report="r.json", output_format="json")
    probes = _probe_results(tmp_path / "r.json")
    assert [p["status"] for p in probes.values()] == ["FAILED"], probes
    assert summary.overall_status == "NEEDS_FIXES"
