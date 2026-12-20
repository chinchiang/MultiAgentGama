"""測試執行的輸出（失敗訊息、traceback、stdout、stderr 與重現腳本）由目標在執行期產生，可能帶著機密：它在進入結果
之前就要遮蔽，JSON／Markdown 報告、SARIF 與送往強化建議分類者的提示都只拿到遮蔽過的文字（GHSA-9h3c-796f-7xmr）。
The output of executed tests (failure message, traceback, stdout, stderr and the reproduction script) is produced by
the target at run time and can hold secrets: it is redacted before it enters the result, so the JSON / Markdown
reports, the SARIF and the prompt sent to the hardening classifiers only ever get redacted text
(GHSA-9h3c-796f-7xmr)."""

import json
import os
import re
from xml.sax.saxutils import escape, quoteattr

import pytest

from vibeharness.agents.blackbox.hardening import HardeningClassifier, on_the_floor
from vibeharness.agents.whitebox.debater import MultiModelDebater
from vibeharness.core.llm_gateway import LLMGateway
from vibeharness.core.models import (
    FindingSeverity, GeneratedTest, MultiModelDebateResult, STRIDECategory, TestStatus, ThreatItem,
    ThreatModelReport, VibeHarnessSummary,
)
from vibeharness.core.sandbox import SandboxRun
from vibeharness.reports.report_generator import ReportGenerator
from vibeharness.runners.test_executor import TestSuiteExecutor

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(REPO_ROOT, "vibeharness", "config", "agents_config.yaml")

# 假的機密，拼接而成，repo 自己的 secret scanning 不會把它們當真 ／ Fake secrets, built by concatenation so the repo's
# own secret scanning does not take them for real ones
DB_PASSWORD = "s3" + "cret-" + "db-pass"
DB_URL = "postgres://app:" + DB_PASSWORD + "@db/prod"
API_KEY = "sk-" + "proj-" + "Zq7" * 12
SECRETS = {"url-credentials": DB_PASSWORD, "openai-key": API_KEY}

_THREAT = ThreatItem(
    threat_id="T1", stride_category=STRIDECategory.TAMPERING, title="config tampering", description="",
    asset_at_risk="db", attack_vector="GET /health", trust_boundary_crossed="b", severity=FindingSeverity.HIGH,
    attack_scenario="", test_verification_goal="",
)
_TEST = GeneratedTest(
    test_id="BB-1", test_type="blackbox_security", target_component="svc.connect", title="config tampering probe",
    code="def test_a():\n    assert False\n", rationale="r", expected_outcome="e", source_ref="T1",
)


def _junit_case(message, details, stdout, stderr, name="test_a"):
    """一個以自己的斷言失敗的 testcase（pytest 的 JUnit 形狀），各欄位照原樣放進 XML。
    One testcase that failed on its own assertion (pytest's JUnit shape), each field put into the XML as given."""
    return (
        "<testsuites><testsuite>"
        f"<testcase classname='test_vh_000' name={quoteattr(name)} time='0.1'>"
        f"<failure message={quoteattr(message)}>{escape(details)}</failure>"
        f"<system-out>{escape(stdout)}</system-out><system-err>{escape(stderr)}</system-err>"
        "</testcase></testsuite></testsuites>"
    )


class _Sandbox:
    """回傳固定 JUnit 與 stderr 的沙盒；`junit` 是 None 時，沙盒沒有寫出報告。
    A sandbox returning a fixed JUnit and stderr; with `junit` None, the sandbox wrote no report."""
    timeout_seconds = 30

    def __init__(self, junit, stderr="", stdout=""):
        self.junit = junit
        self.stderr = stderr
        self.stdout = stdout

    def execute_pytest_files(self, files, **kw):
        return SandboxRun(1, self.stdout, self.stderr, 0.2, None, self.junit)


def _run(junit, tmp_path):
    """經過真正的執行器與歸因，回傳唯一的結果。
    Runs through the real executor and attribution, and returns the only result."""
    (result,) = TestSuiteExecutor(sandbox=_Sandbox(junit)).execute_test_suite([_TEST], working_dir=str(tmp_path)).results
    return result


def _leaked(text):
    """`text` 裡出現的假機密名稱（排序過）。
    The names of the fake secrets that appear in `text` (sorted)."""
    return sorted(name for name, secret in SECRETS.items() if secret in text)


def _defect_votes(request):
    """分類者的回答：對請求裡列出的每一支測試都投 defect ／ A classifier's answer: defect on every test listed."""
    listed = re.findall(r"^\[(\d+)\] ", request.messages[1]["content"], re.MULTILINE)
    return {"verdicts": [{"index": int(i), "verdict": "defect", "reason": "r"} for i in listed]}


def test_a_secret_in_test_output_reaches_no_report_sarif_or_hardening_prompt(scripted, tmp_path):
    """目標在執行期印出的機密（失敗訊息、traceback、stdout、stderr 與參數化測試名稱裡的資料庫 URL 密碼與 API 金鑰）在結果的每個欄位
    都已遮蔽，JSON 報告、Markdown 報告、SARIF 與送往每位強化建議分類者的提示裡都找不到它們，只看得到遮蔽的標記。
    A secret the target prints at run time (a database URL password and an API key in the failure message, the
    traceback, stdout and stderr, and in a parametrized test's name) is redacted in every field of the result, and none of them is found in the JSON
    report, the Markdown report, the SARIF or the prompt sent to each hardening classifier; only the redaction marker
    is."""
    result = _run(_junit_case(
        message=f"AssertionError: connect failed for {DB_URL}",
        details=f"def test_a():\n>       assert connect()\nE       AssertionError: connect failed for {DB_URL}\n"
                f"E       using key {API_KEY}\n\ntest_vh_000.py:5: AssertionError",
        stdout=f"DATABASE_URL={DB_URL}\nOPENAI_API_KEY={API_KEY}\n",
        stderr=f"warning: retrying {DB_URL} with {API_KEY}\n",
        name=f"test_a[{DB_URL}]",
    ), tmp_path)
    # 前提：這是一個資安突破，威脅不在底線上（底線上的不送分類，#231），所以會送去強化建議分類
    # Premise: it is a Breach and its threat is off the floor (threats on the floor are never classified, #231), so
    # it is sent to the hardening classification
    assert result.status == TestStatus.FAILED and result.is_security_exploit_confirmed, result
    assert not on_the_floor(_THREAT)

    fields = ("failure_reason", "traceback", "stdout", "stderr", "reproduction_poc")
    # 只列出洩漏的欄位，失敗訊息就點名它們 ／ Only the leaking fields are listed, so the failure message names them
    leaking_fields = {f: leaked for f in fields if (leaked := _leaked(getattr(result, f) or ""))}
    assert leaking_fields == {}, f"secrets in result fields: {leaking_fields}"

    summary = VibeHarnessSummary(
        overall_status="BLOCKED_CRITICAL_RISK", total_whitebox_findings=0, confirmed_whitebox_bugs=0,
        whitebox_tests_passed=0, whitebox_tests_failed=0, total_threats_modeled=1, critical_threats_count=0,
        blackbox_tests_passed=0, blackbox_security_breaches=1,
    )
    args = (summary, MultiModelDebateResult(consensus_summary="", confirmed_findings=[]),
            ThreatModelReport(system_description="s", threats=[_THREAT]), [], [result], str(tmp_path))
    generator = ReportGenerator()
    transport = scripted({"whitebox_verifier_*": _defect_votes})
    gateway = LLMGateway(CONFIG, execution_mode="live", transport=transport)
    HardeningClassifier(gateway, MultiModelDebater(gateway).verifiers).classify([result], [_TEST], [_THREAT], [], None)
    assert transport.requests, "the Breach was not sent to any hardening classifier"
    channels = {
        "json": generator.generate_json_report(*args, blackbox_tests=[_TEST]),
        "markdown": generator.generate_markdown_report(*args, blackbox_tests=[_TEST]),
        "sarif": generator.generate_sarif_report(*args),
        "hardening prompt": "\n".join(m["content"] for r in transport.requests for m in r.messages),
    }
    # 前提：每個通道都帶著這個結果的失敗訊息 ／ Premise: every channel carries this result's failure message
    assert {name: "connect failed for" in text for name, text in channels.items()} == {name: True for name in channels}
    leaking_channels = {name: leaked for name, text in channels.items() if (leaked := _leaked(text))}
    assert leaking_channels == {}, f"secrets in output channels: {leaking_channels}"
    # Markdown 把 `<` 跳脫成 `&lt;`，所以比對標記裡 `<` 之後的部分 ／ Markdown escapes `<` as `&lt;`, so the marker is
    # matched from after its `<`
    assert {name: "REDACTED:url-credentials>" in text for name, text in channels.items()} == {name: True for name in channels}
    json.loads(channels["sarif"])  # 遮蔽不會弄壞 SARIF ／ redaction does not break the SARIF


def test_a_secret_in_the_output_of_a_run_without_a_report_is_redacted(tmp_path):
    """沙盒沒有寫出報告時，結果帶著那次執行原始的 stdout 與 stderr，不經過 JUnit 的解析：它們在結果裡同樣已遮蔽。
    When the sandbox writes no report, the result carries that run's raw stdout and stderr, which never go through the
    JUnit parsing: they are redacted in the result all the same."""
    sandbox = _Sandbox(None, stdout=f"DATABASE_URL={DB_URL}\n", stderr=f"retrying with {API_KEY}\n")
    (result,) = TestSuiteExecutor(sandbox=sandbox).execute_test_suite([_TEST], working_dir=str(tmp_path)).results
    # 前提：這是「未執行」的結果，輸出確實帶進了結果 ／ Premise: a Not run result that does carry the output
    assert result.status == TestStatus.ERROR and result.stdout and result.stderr, result
    leaking_fields = {f: leaked for f in ("stdout", "stderr", "failure_reason")
                      if (leaked := _leaked(getattr(result, f) or ""))}
    assert leaking_fields == {}, f"secrets in result fields: {leaking_fields}"


def test_a_secret_cut_by_the_node_runner_output_tail_leaves_no_fragment(tmp_path):
    """Node 的檔案層級載入失敗只保留執行器 stdout 的最後 6,000 字元：機密跨在這條界線上時，先遮蔽再保留尾段，留下的
    文字裡沒有它的任何片段，尾端的錯誤訊息照樣保留。
    A Node file-level load failure keeps only the last 6,000 characters of the runner's stdout: with a secret across
    that limit, redaction comes before the tail is kept, so no fragment of it is left, and the error at the end is
    still kept."""
    from vibeharness.runners.attribution import ModuleOutcome, attribute_module

    error = "\nReferenceError: boom is not defined\n"
    # 截斷點落在金鑰裡，留下它最後 20 個字元 ／ The cut falls inside the key, keeping its last 20 characters
    after_key = " " + "y" * (6000 - 20 - 1 - len(error)) + error
    runner_stdout = "x" * 100 + " " + API_KEY + after_key
    assert len(runner_stdout) - runner_stdout.index(API_KEY) - len(API_KEY) == 6000 - 20  # 前提 ／ premise
    junit = ('<testsuite><testcase classname="test_vh_000" name="/run/test_vh_000.mjs">'
             '<failure message="fail"/></testcase></testsuite>')
    outcome = ModuleOutcome.from_sandbox(module="test_vh_000", language="javascript", exit_code=1,
                                         stdout=runner_stdout, stderr="", junit_xml=junit, timeout=30)
    js_test = _TEST.model_copy(update={"language": "javascript"})
    result = attribute_module(js_test, "BB-1", outcome)
    # 尾段照舊保留：失敗原因取自它結尾的錯誤 ／ The tail is still kept: the failure reason comes from the error at its end
    assert "boom" in (result.failure_reason or ""), (result.failure_reason or "")[:120]
    fragment = API_KEY[-20:]
    leaking = [f for f in ("traceback", "failure_reason") if fragment in (getattr(result, f) or "")]
    assert leaking == [], f"a fragment of the key is left in: {leaking}"


_STRAIGHT_CASES = {
    # 案例 -> (放機密的輸入, 檢查的結果欄位, 界線) ／ case -> (input holding the secret, result field checked, limit)
    "stdout": ("stdout", "stdout", 500),
    "stderr": ("stderr", "stderr", 500),
    "traceback": ("details", "traceback", 2000),
    # 失敗原因取失敗訊息的第一行，截成 300 字元 ／ The failure reason is the message's first line, cut to 300
    "failure message": ("message", "failure_reason", 300),
    # 沙盒沒有寫出報告時，失敗原因帶著 stderr 的前 200 字元 ／ With no report from the sandbox, the failure reason
    # carries stderr's first 200 characters
    "sandbox stderr": ("sandbox stderr", "failure_reason", 200),
}


@pytest.mark.parametrize("case", list(_STRAIGHT_CASES))
def test_a_secret_straddling_the_truncation_limit_leaves_no_recognisable_prefix(case, tmp_path):
    """機密跨在截斷的界線上（stdout、stderr 留 500 字元，traceback 留 2,000 字元，失敗原因裡的失敗訊息第一行留 300 字元、
    沙盒的 stderr 留 200 字元）：先遮蔽再截斷，留下的文字裡沒有它的任何可辨識的開頭。
    A secret straddling the truncation limit (stdout and stderr keep 500 characters, the traceback 2,000, the failure
    reason 300 of the message's first line or 200 of the sandbox's stderr): redaction comes before truncation, so no
    recognisable prefix of it is left."""
    source, field, limit = _STRAIGHT_CASES[case]
    # 金鑰前面放一個分隔字元，像真正的輸出；金鑰後面的 TAIL 證明截斷照舊
    # A separator goes before the key, as in real output; the TAIL after the key shows truncation still applies
    straddling = "x" * (limit - 13) + " " + API_KEY + " TAIL"
    if source == "sandbox stderr":
        sandbox = _Sandbox(None, stderr=straddling)
        (result,) = TestSuiteExecutor(sandbox=sandbox).execute_test_suite([_TEST], working_dir=str(tmp_path)).results
    else:
        fields = {"message": "AssertionError: boundary breached", "details": "E       AssertionError: boundary breached\n",
                  "stdout": "", "stderr": ""}
        fields[source] = straddling
        result = _run(_junit_case(**fields), tmp_path)
    kept = getattr(result, field) or ""
    assert "TAIL" not in kept, kept[-60:]  # 截斷照舊 ／ truncation still applies
    assert "sk-proj" not in kept and "Zq7" not in kept, kept[-60:]


def test_mutant_result_redacts_secrets_from_source_lines(tmp_path):
    """突變測試記錄的原始碼行與變異行在寫入 MutantResult 前必須先遮蔽機密（GHSA-xchq-65p5-52fc）。
    Original and mutated source lines stored in MutantResult must have secrets redacted before reporting (GHSA-xchq-65p5-52fc)."""
    from vibeharness.core.models import CodeSymbol, GeneratedTest, ReviewFinding, TestExecutionResult
    from vibeharness.core.mutation import run_mutation_testing

    target = tmp_path / "target"
    target.mkdir()
    src = target / "auth.py"
    src.write_text(f'def check(token):\n    return token == "{API_KEY}"\n', encoding="utf-8")
    symbol = CodeSymbol(name="check", symbol_type="function", file_path=str(src), line_start=1, line_end=2,
                        signature="check(token)", source_code=src.read_text(encoding="utf-8"))
    finding = ReviewFinding(
        finding_id="F1", reviewer_name="Claude", model_alias="claude", file_path=str(src), symbol_name="check",
        severity="HIGH", title="Auth check", description="d", root_cause="r", suspected_vibe_flaw="v",
        suggested_test_scenario="s",
    )
    test = GeneratedTest(test_id="T1", test_type="whitebox_unit", target_component="check", title="t",
                         rationale="r", expected_outcome="pass", code="def test_check():\n    assert True\n",
                         source_ref="F1")
    result = TestExecutionResult(test_id="T1", test_type="whitebox_unit", status="PASSED")

    calls = []

    def fake_run_batch(tests, work, timeout):
        calls.append(1)
        return "survived" if len(calls) == 1 else "killed"

    report = run_mutation_testing(fake_run_batch, [test], [result], [finding], [symbol],
                                  str(target), max_mutants=5, timeout_seconds=5)
    assert report.mutants
    for mutant in report.mutants:
        assert API_KEY not in mutant.original and API_KEY not in mutant.mutated
        assert "<REDACTED:" in mutant.original and "<REDACTED:" in mutant.mutated


def test_cli_crash_exit_redacts_secrets_in_exception_and_traceback(capsys):
    """CLI `_crash_exit` 輸出例外與 traceback 到 stderr 時必須遮蔽機密（GHSA-xchq-65p5-52fc）。
    CLI `_crash_exit` must redact secrets from exception messages and tracebacks written to stderr (GHSA-xchq-65p5-52fc)."""
    from vibeharness.cli import _crash_exit

    try:
        raise RuntimeError(f"upstream failed with key {API_KEY}")
    except RuntimeError as exc:
        with pytest.raises(SystemExit) as exit_info:
            _crash_exit("執行失敗", "run failed", exc)
    assert exit_info.value.code == 5
    err = capsys.readouterr().err
    assert API_KEY not in err
    assert "<REDACTED:" in err


# --- 被不可見字元切開的金鑰（#457） ---------------------------------------------------------------------
# --- A key split by an invisible character (#457) -----------------------------------------------------

# 金鑰的前後兩段，中間插一個零寬空格；以串接組成，原始碼中不出現完整權杖
# The two halves of a key with a zero-width space between them; built by concatenation so the source never holds a
# whole token
SPLIT_KEY_TAIL = "Ks1" + "Qy8Nc5Wb0Ue7Ga4Ti9Ro2Lp6Mx3Sv1Fz8Dk5"
SPLIT_KEY = "sk-" + "ant-api03-" + "Hd6Jf3Zq7Xw2Lm9Pv4Rt" + "\u200b" + SPLIT_KEY_TAIL


def test_a_key_split_by_an_invisible_character_in_test_output_is_redacted_whole(tmp_path):
    """目標印出的金鑰中間插了不可見字元：結果的失敗原因與 stdout 裡沒有它的後半段，也沒有那個不可見字元。
    A key the target prints with an invisible character inside: the result's failure reason and stdout hold neither
    its second half nor the invisible character."""
    result = _run(_junit_case(
        message=f"AssertionError: login failed with {SPLIT_KEY}",
        details=f"E       AssertionError: login failed with {SPLIT_KEY}\n",
        stdout=f"ANTHROPIC_API_KEY={SPLIT_KEY}\n", stderr="",
    ), tmp_path)
    # 前提：兩個欄位都帶著目標的輸出 ／ Premise: both fields carry the target's output
    assert "login failed" in (result.failure_reason or "") and "ANTHROPIC_API_KEY=" in result.stdout, result
    leaking = {f: getattr(result, f) for f in ("failure_reason", "stdout")
               if SPLIT_KEY_TAIL[:12] in (getattr(result, f) or "") or "\u200b" in (getattr(result, f) or "")}
    assert leaking == {}, leaking


def test_a_key_split_by_an_invisible_character_in_a_mutated_line_is_redacted_whole(tmp_path):
    """原始碼行裡的金鑰中間插了不可見字元：突變結果記下的原始行與變異行裡沒有它的後半段，也沒有那個不可見字元。
    A key with an invisible character inside, on a source line: the original and mutated lines a mutant records hold
    neither its second half nor the invisible character."""
    from vibeharness.core.models import CodeSymbol, GeneratedTest, ReviewFinding, TestExecutionResult
    from vibeharness.core.mutation import run_mutation_testing

    target = tmp_path / "target"
    target.mkdir()
    src = target / "auth.py"
    src.write_text(f'def check(token):\n    return token == "{SPLIT_KEY}"\n', encoding="utf-8")
    symbol = CodeSymbol(name="check", symbol_type="function", file_path=str(src), line_start=1, line_end=2,
                        signature="check(token)", source_code=src.read_text(encoding="utf-8"))
    finding = ReviewFinding(
        finding_id="F1", reviewer_name="Claude", model_alias="claude", file_path=str(src), symbol_name="check",
        severity="HIGH", title="Auth check", description="d", root_cause="r", suspected_vibe_flaw="v",
        suggested_test_scenario="s",
    )
    test = GeneratedTest(test_id="T1", test_type="whitebox_unit", target_component="check", title="t",
                         rationale="r", expected_outcome="pass", code="def test_check():\n    assert True\n",
                         source_ref="F1")
    result = TestExecutionResult(test_id="T1", test_type="whitebox_unit", status="PASSED")
    report = run_mutation_testing(lambda tests, work, timeout: "survived", [test], [result], [finding], [symbol],
                                  str(target), max_mutants=5, timeout_seconds=5)
    # 前提：金鑰那一行產生了突變 ／ Premise: the key's line was mutated
    assert any("<REDACTED:anthropic-key>" in m.original for m in report.mutants), report.mutants
    leaking = [(m.original, m.mutated) for m in report.mutants
               if any(SPLIT_KEY_TAIL[:12] in line or "\u200b" in line for line in (m.original, m.mutated))]
    assert leaking == [], leaking


def test_a_key_split_by_an_invisible_character_in_a_crash_is_redacted_whole(capsys):
    """例外訊息裡的金鑰中間插了不可見字元：CLI 崩潰時印到 stderr 的訊息與 traceback 裡沒有它的後半段，也沒有那個不可見字元。
    A key with an invisible character inside, in an exception message: the message and traceback the CLI prints to
    stderr on a crash hold neither its second half nor the invisible character."""
    from vibeharness.cli import _crash_exit

    try:
        raise RuntimeError(f"upstream failed with key {SPLIT_KEY}")
    except RuntimeError as exc:
        with pytest.raises(SystemExit):
            _crash_exit("執行失敗", "run failed", exc)
    err = capsys.readouterr().err
    # 前提：訊息與 traceback 都印出來了 ／ Premise: the message and the traceback were both printed
    assert "upstream failed with key" in err and "Traceback" in err, err
    assert SPLIT_KEY_TAIL[:12] not in err and "\u200b" not in err, err
