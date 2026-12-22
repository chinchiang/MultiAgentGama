"""#375：同一個 pytest 行程裡，一個產生的測試只靠另一個測試加上的 sys.path 路徑才 import 得到時，執行器記錄下來
（`SuiteResult.import_order`），閘門再記成證據缺口。
#375: in one pytest process, when a generated test's import resolves only through a sys.path entry another test
added, the executor records it (`SuiteResult.import_order`) and the gate turns it into an Evidence gap."""
import dataclasses
import os

import pytest

from vibeharness.core.models import GeneratedTest, OrderDependentImport
from vibeharness.core.sandbox import LocalSubprocessSandbox
from vibeharness.runners.test_executor import TestSuiteExecutor

# 匯入時把目標的 lib/ 插到 sys.path 最前面（以 __file__ 推算，本機副本裡插入的就是副本的路徑）
# Inserts the target's lib/ at the front of sys.path on import (derived from __file__, so in the local copy it is the
# copy's path)
_ADDER = ("import os, sys\n"
          "sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'lib'))\n")


def _test(test_id, code):
    return GeneratedTest(test_id=test_id, test_type="whitebox_unit", target_component="x",
                         title=f"t {test_id}", code=code, rationale="", expected_outcome="")


def _adder_target(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "adder.py").write_text(_ADDER, encoding="utf-8")
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "helper.py").write_text("X = 1\n", encoding="utf-8")


def test_an_import_through_an_entry_an_earlier_module_added_is_recorded(tmp_path):
    """#375：模組 A 匯入 scripts.adder（它把 lib/ 加上 sys.path），排在後面的模組 B 匯入 helper：B 只靠 A 加的路徑才
    import 得到，記成一筆，點名 B、A 與那條路徑（主機上的路徑）。
    #375: module A imports scripts.adder (which puts lib/ on sys.path) and module B, collected after it, imports
    helper: B resolves only through the entry A added, which is recorded naming B, A and the entry (as a host path)."""
    _adder_target(tmp_path)
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite([
        _test("A", "import scripts.adder\n\ndef test_a():\n    assert __name__\n"),
        _test("B", "import helper\n\ndef test_b():\n    assert helper.X == 1\n"),
    ], working_dir=str(tmp_path))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert suite.import_order.leaks == [
        OrderDependentImport(test_id="B", added_by="A", entry=str(tmp_path / "lib"), added_during="import"),
    ]


def test_a_package_imported_through_an_entry_another_module_added_is_recorded(tmp_path):
    """#375：經由汙染的路徑 import 的是套件（lib/pkg/__init__.py）時，import 根是 lib/，不是 lib/pkg/，照樣記成一筆。
    #375: when what is imported through the leaked entry is a package (lib/pkg/__init__.py), its import root is lib/,
    not lib/pkg/, and it is recorded all the same."""
    _adder_target(tmp_path)
    (tmp_path / "lib" / "pkg").mkdir()
    (tmp_path / "lib" / "pkg" / "__init__.py").write_text("P = 1\n", encoding="utf-8")
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite([
        _test("A", "import scripts.adder\n\ndef test_a():\n    assert __name__\n"),
        _test("B", "import pkg\n\ndef test_b():\n    assert pkg.P == 1\n"),
    ], working_dir=str(tmp_path))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert suite.import_order.leaks == [
        OrderDependentImport(test_id="B", added_by="A", entry=str(tmp_path / "lib"), added_during="import"),
    ]


def test_a_module_that_adds_an_entry_and_imports_through_it_itself_is_not_recorded(tmp_path):
    """#375：同一個步驟自己加上路徑、自己 import，跟順序無關，不記錄。批次裡另有一個模組，才會檢查記錄（只有一個模組的
    批次不檢查）。
    #375: a step that adds an entry and imports through it itself does not depend on order and is not recorded. The
    batch holds a second module, so the record is checked (a one-module batch is not)."""
    _adder_target(tmp_path)
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite([
        _test("A", "import scripts.adder\nimport helper\n\ndef test_a():\n    assert helper.X == 1\n"),
        _test("B", "def test_b():\n    assert 1 == 1\n"),
    ], working_dir=str(tmp_path))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert (suite.import_order.unchecked_modules, suite.import_order.leaks) == (0, [])


def test_an_entry_a_test_adds_at_run_time_is_recorded_for_a_later_test(tmp_path):
    """#375：測試函式執行時加上的路徑也算：A 的測試匯入 scripts.adder，排在後面的 B 在測試函式裡 import helper。
    #375: an entry added while a test runs counts too: A's test imports scripts.adder and B, later, imports helper
    inside its test function."""
    _adder_target(tmp_path)
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite([
        _test("A", "def test_a():\n    import scripts.adder\n    assert scripts.adder\n"),
        _test("B", "def test_b():\n    import helper\n    assert helper.X == 1\n"),
    ], working_dir=str(tmp_path))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert suite.import_order.leaks == [
        OrderDependentImport(test_id="B", added_by="A", entry=str(tmp_path / "lib"), added_during="test"),
    ]


def test_the_entries_the_header_inserts_never_trigger(tmp_path):
    """#375：header 插入的路徑（目標、上層目錄、#373 的測試目錄、#374 的 python_paths）都在基準集合裡：從那裡 import
    的模組不記錄，即使另一個模組先 import 過同一個目錄的別的模組。
    #375: the entries the header inserts (the target, its parent, a #373 test directory, a #374 python_paths entry)
    are in the baseline: modules imported from them are never recorded, even after another module imported something
    else from the same directory."""
    (tmp_path / "root_mod.py").write_text("R = 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_t.py").write_text("", encoding="utf-8")
    (tmp_path / "tests" / "sibling.py").write_text("S = 1\n", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "listed.py").write_text("L = 1\n", encoding="utf-8")
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60), python_paths=("src",))
    suite = executor.execute_test_suite([
        _test("A", "def test_a():\n    assert __name__\n"),
        _test("B", "import root_mod, sibling, listed\n\ndef test_b():\n    assert (root_mod.R, sibling.S, listed.L) == (1, 1, 1)\n"),
    ], working_dir=str(tmp_path))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert suite.import_order.leaks == []


def _two_modules():
    return [
        _test("A", "import scripts.adder\n\ndef test_a():\n    assert __name__\n"),
        _test("B", "import helper\n\ndef test_b():\n    assert helper.X == 1\n"),
    ]


@pytest.mark.parametrize("record, unchecked", [
    (None, 2),
    ("not a python literal (", 2),
    ("{'steps': 1, 'records': []}", 2),
    ("{'steps': ['test_vh_000'], 'records': [('x', 'y')]}", 2),
    # 階段只能是 import 或 test ／ the phase can only be import or test
    ("{'steps': ['test_vh_000', 'test_vh_001'], 'records': [('test_vh_001', 'test_vh_000', 'lib', 'later')]}", 2),
    # 被測程式碼可以寫出這種記錄：literal_eval 對不可雜湊的鍵拋 TypeError，不能讓整次稽核中止
    # The code under test can write such a record: literal_eval raises TypeError for an unhashable key, which must not
    # stop the audit
    ("{[]: 1}", 2),
    ("{'steps': [], 'records': [], {1}: 1}", 2),
    # 只有 A 的收集有記錄：B 沒有記錄 ／ only A's collection has a record: B has none
    ("{'steps': ['test_vh_000', 'test_vh_000'], 'records': []}", 1),
])
def test_a_missing_broken_or_partial_record_counts_the_unchecked_modules(tmp_path, monkeypatch, record, unchecked):
    """#375：記錄不存在、解析不了、形狀不對，或有模組沒有收集記錄時，算成無法確認的模組數，不從那份記錄推出任何一筆，
    也不當成「沒有汙染」。底下是真的執行，只把讀回的記錄換掉，並確認換掉了。
    #375: a missing, unparsable or wrong-shaped record, or a module without a collection record, counts as unchecked
    modules, draws no entry from that record and is never read as "no leak". The run underneath is real; only the
    record read back is replaced, and the test checks it was."""
    _adder_target(tmp_path)
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60))
    real = executor.sandbox.execute_pytest_files
    replaced = []

    def with_record(files, **kwargs):
        run = real(files, **kwargs)
        replaced.append(run.import_record)
        return dataclasses.replace(run, import_record=record)

    monkeypatch.setattr(executor.sandbox, "execute_pytest_files", with_record)
    suite = executor.execute_test_suite(_two_modules(), working_dir=str(tmp_path))
    assert replaced and replaced[0] is not None, "the real record was never produced and replaced"
    assert (suite.import_order.unchecked_modules, suite.import_order.leaks) == (unchecked, [])


def _record_capped(monkeypatch, sandbox_module):
    """只讓 import 記錄的讀回上限變成 10 位元組，JUnit 報告照常讀回：報告不見時執行器會逐一重跑（#405），這裡要測的是
    只有記錄被拒的情況。回傳沙盒讀記錄時給的上限，讓測試在執行後斷言它是 JUnit 報告的上限（在讀檔的函式裡斷言會被
    沙盒的例外處理吞掉）。
    Caps only the import record's read-back at 10 bytes and leaves the JUnit report readable: without a report the
    executor reruns each module (#405), and these tests are about the record alone being refused. Returns the limits
    the sandbox passed when reading the record, so a test can assert after the run that it is the JUnit report's cap
    (an assert inside the reader would be swallowed by the sandbox's exception handling)."""
    original = sandbox_module.read_untrusted_file
    record_limits = []

    def read(path, limit):
        if path.endswith(sandbox_module.IMPORT_RECORD_NAME):
            record_limits.append(limit)
            return original(path, 10)
        return original(path, limit)

    monkeypatch.setattr(sandbox_module, "read_untrusted_file", read)
    return record_limits


def test_a_record_over_the_size_cap_counts_every_module_as_unchecked(tmp_path, monkeypatch):
    """#375：記錄超過讀回的大小上限時，沙盒拒絕讀它，整批的模組都無法確認。
    #375: a record over the read-back size cap is refused by the sandbox, so every module of the batch is
    unchecked."""
    import vibeharness.core.sandbox as sandbox_module

    _adder_target(tmp_path)
    record_limits = _record_capped(monkeypatch, sandbox_module)
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite(
        _two_modules(), working_dir=str(tmp_path))
    assert (suite.import_order.unchecked_modules, suite.import_order.leaks) == (2, [])
    # 記錄和 JUnit 報告用同一個讀回上限 ／ The record is read back under the JUnit report's cap
    assert record_limits == [sandbox_module.MAX_REPORT_BYTES]


def test_a_refused_record_puts_its_reason_in_stderr(tmp_path, monkeypatch):
    """#375：拒絕讀回記錄的原因和 JUnit 報告的一樣併進 stderr。
    #375: the reason a record was refused goes into stderr as the JUnit report's does."""
    import vibeharness.core.sandbox as sandbox_module
    from vibeharness.runners.import_order import CONFTEST_NAME, conftest_source

    record_limits = _record_capped(monkeypatch, sandbox_module)
    target = str(tmp_path)
    run = LocalSubprocessSandbox(timeout_seconds=60).execute_pytest_files(
        {"test_vh_000.py": "def test_a():\n    assert True\n"}, working_dir=target,
        support_files={CONFTEST_NAME: conftest_source(target, [target, os.path.dirname(target)])})
    assert run.junit_xml is not None
    assert sandbox_module.IMPORT_RECORD_NAME in run.stderr, run.stderr
    assert record_limits == [sandbox_module.MAX_REPORT_BYTES]


def test_a_complete_record_leaves_no_module_unchecked(tmp_path):
    """#375：記錄齊全時沒有無法確認的模組。
    #375: with a complete record no module is unchecked."""
    _adder_target(tmp_path)
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite(
        _two_modules(), working_dir=str(tmp_path))
    assert suite.import_order.unchecked_modules == 0


def test_a_batch_timeout_with_per_module_reruns_leaves_no_module_unchecked(tmp_path):
    """#375：批次逾時後每個模組在各自的行程重跑，報告採用重跑的結果；重跑時模組之間不可能互相汙染，所以批次那份
    不完整的記錄不會讓模組被算成無法確認。
    #375: after a batch timeout each module reruns in its own process and the report takes the rerun's result; modules
    cannot leak into each other there, so the batch's incomplete record leaves no module unchecked."""
    _adder_target(tmp_path)
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=3), per_test_timeout_seconds=3)
    suite = executor.execute_test_suite([
        _test("A", "import time\n\ndef test_a():\n    time.sleep(10)\n    assert __name__\n"),
        _test("B", "def test_b():\n    assert 1 == 1\n"),
    ], working_dir=str(tmp_path))
    assert "timed out" in (suite.results[0].failure_reason or ""), suite.results[0].failure_reason
    assert (suite.import_order.unchecked_modules, suite.import_order.leaks) == (0, [])


def test_a_single_module_batch_needs_no_record(tmp_path):
    """#375：只有一個模組的批次不可能有跨模組的汙染；它逾時、沒有記錄，也不算無法確認。
    #375: a batch of one module cannot leak across modules; when it times out with no record it is not unchecked."""
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=2), per_test_timeout_seconds=2)
    suite = executor.execute_test_suite([
        _test("A", "import time\n\ndef test_a():\n    time.sleep(10)\n    assert __name__\n"),
    ], working_dir=str(tmp_path))
    assert "timed out" in (suite.results[0].failure_reason or ""), suite.results[0].failure_reason
    assert suite.import_order.unchecked_modules == 0


def test_a_target_module_named_like_a_serializer_does_not_change_the_record(tmp_path):
    """#375：目標頂層的 pickle.py 排在標準函式庫前面，pytest 自己不載入它；conftest 只用載入時就已經載入的 os、sys、
    pytest（記錄用 repr 寫、ast.literal_eval 讀），所以記錄照樣正確。（目標的 json.py 會讓 pytest 本身啟動失敗，
    那是另一個問題，不在這裡。）
    #375: a top-level pickle.py in the target sits ahead of the standard library and pytest itself does not load it;
    the conftest only uses os, sys and pytest, which are loaded by then (the record is written with repr and read with
    ast.literal_eval), so the record stays right. (A target json.py makes pytest itself fail to start, a separate
    problem not covered here.)"""
    _adder_target(tmp_path)
    (tmp_path / "pickle.py").write_text("raise RuntimeError('the target pickle module was imported')\n", encoding="utf-8")
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite(
        _two_modules(), working_dir=str(tmp_path))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert (suite.import_order.unchecked_modules, suite.import_order.leaks) == (
        0, [OrderDependentImport(test_id="B", added_by="A", entry=str(tmp_path / "lib"), added_during="import")])


def _two_findings_responder():
    """Claude 審查者回報兩個發現（在兩個符號上，才不會合併成一個）；白箱測試產生器依提示詞裡的發現標題，寫出匯入
    scripts.adder 或 helper 的測試。其餘照
    `clean_live.respond`。
    The Claude reviewer reports two findings (on two symbols, so they stay two); the white-box test generator writes a
    test importing scripts.adder or helper depending on the finding title in its prompt. Everything else follows
    `clean_live.respond`."""
    import json

    from clean_live import respond

    def finding(symbol, title):
        return {"symbol_name": symbol, "severity": "LOW", "title": title, "description": "No test checks it.",
                "root_cause": "No test.", "suspected_vibe_flaw": "Happy path only.",
                "suggested_test_scenario": "Add two small numbers.", "owasp_mapping": ""}

    adder_test = "import scripts.adder\nfrom calc import add\n\n\ndef test_first():\n    assert add(1, 1) == 2\n"
    helper_test = "import helper\n\n\ndef test_second():\n    assert helper.X == 1\n"

    def answer(system, user):
        if "white-box AI code auditor" in system:
            findings = [finding("add", "Adder path is never checked"), finding("sub", "Helper value is never checked")]
            return json.dumps({"findings": findings if "(Claude)" in system else []})
        if "QA Engineer" in system:
            code = adder_test if "Adder path" in user else helper_test
            test_id = "WB-TEST-ADDER" if "Adder path" in user else "WB-TEST-HELPER"
            return json.dumps({"test_id": test_id, "title": "Checks it", "rationale": "Checks it.",
                               "expected_outcome": "The assertion holds.", "code": code})
        return respond(system, user)
    return answer


def test_a_run_whose_tests_depend_on_batch_order_is_an_evidence_gap(clean_live_run):
    """#375：整個 pipeline 跑完：同一個白箱批次裡，一個測試只靠另一個測試加上的 lib/ 才 import 得到 helper，判定是
    INCONCLUSIVE，唯一的缺口是 order_dependent_imports，點名兩個測試與那條路徑。
    #375: the whole pipeline: in one white-box batch a test imports helper only through the lib/ another test added,
    so the Verdict is INCONCLUSIVE and the only gap is order_dependent_imports, naming both tests and the entry."""
    from clean_live import assert_only_gap

    summary = clean_live_run({"scripts/adder.py": _ADDER, "lib/helper.py": "X = 1\n",
                              "more.py": 'def sub(a, b):\n    """Return a minus b."""\n    return a - b\n'},
                             responder=_two_findings_responder())
    reason = assert_only_gap(summary, "only through a sys.path entry another test of the batch added")
    assert reason.startswith("1 generated test(s)") or "1 個產生的測試" in reason, reason
    assert f"(via {clean_live_run.target / 'lib'}, added by WB-" in reason, reason


def test_a_run_with_an_unreadable_import_record_is_an_evidence_gap(clean_live_run, monkeypatch):
    """#375：整個 pipeline 跑完：白箱批次的兩個模組讀不到 import 記錄（用只對這次觸發的假 parse_record 模擬，並確認它
    觸發了），判定是 INCONCLUSIVE，唯一的缺口是 import_order_unchecked。
    #375: the whole pipeline: the white-box batch's two modules have no readable import record (simulated by a fake
    parse_record, which the test checks fired), so the Verdict is INCONCLUSIVE and the only gap is
    import_order_unchecked."""
    import vibeharness.runners.test_executor as executor_module
    from clean_live import assert_only_gap

    fired = []

    def unreadable(text):
        fired.append(text)
        return None

    monkeypatch.setattr(executor_module, "parse_record", unreadable)
    summary = clean_live_run({"scripts/adder.py": _ADDER, "lib/helper.py": "X = 1\n",
                              "more.py": 'def sub(a, b):\n    """Return a minus b."""\n    return a - b\n'},
                             responder=_two_findings_responder())
    reason = assert_only_gap(summary, "Python test module(s) is missing or could not be read")
    assert "The import record of 2 Python test module(s)" in reason, reason
    assert fired, "the fake parse_record never fired"


def test_a_step_that_inserts_an_entry_already_added_imports_through_it_itself(tmp_path):
    """#375：B 自己也把 lib/ 插上 sys.path（A 已經加過），再 import helper：B 單獨跑也會通過，跟順序無關，不記錄。
    #375: B inserts lib/ itself too (A already added it) and then imports helper: B would pass on its own, so it does
    not depend on order and is not recorded."""
    _adder_target(tmp_path)
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite([
        _test("A", "import scripts.adder\n\ndef test_a():\n    assert __name__\n"),
        _test("B", f"import sys\nsys.path.insert(0, {str(tmp_path / 'lib')!r})\nimport helper\n\n"
                   "def test_b():\n    assert helper.X == 1\n"),
    ], working_dir=str(tmp_path))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert suite.import_order.leaks == []


def test_a_resolved_spelling_of_a_baseline_directory_does_not_trigger(tmp_path, monkeypatch):
    """#375：暫存目錄在 symlink 底下時（macOS 的 /var → /private/var），目標的腳本用 resolve() 插入的目標根目錄，和
    header 插的是同一個目錄、字串卻不同；之後從目標根目錄 import 的模組不能被當成依賴那個腳本。
    #375: with the temporary directory under a symlink (macOS's /var -> /private/var), the target root a target script
    inserts with resolve() is the directory the header inserts, spelled differently; a module later imported from the
    target root must not count as depending on that script."""
    import tempfile

    real = tmp_path / "real_tmp"
    real.mkdir()
    link = tmp_path / "link_tmp"
    try:
        os.symlink(real, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    monkeypatch.setattr(tempfile, "tempdir", str(link))
    target = tmp_path / "proj"
    (target / "scripts").mkdir(parents=True)
    (target / "scripts" / "resolver.py").write_text(
        "import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).resolve().parent.parent))\n",
        encoding="utf-8")
    (target / "root_mod.py").write_text("R = 1\n", encoding="utf-8")
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite([
        # A 在測試執行時才插入：每個模組的 header 匯入時會把目標根目錄重新插到最前面，收集時插入的會被擠到後面
        # A inserts at test time: each module's header puts the target root back at the front on import, which would
        # push an entry inserted during collection behind it
        _test("A", "def test_a():\n    import scripts.resolver\n    assert scripts.resolver\n"),
        _test("B", "def test_b():\n    import root_mod\n    assert root_mod.R == 1\n"),
    ], working_dir=str(target))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert suite.import_order.leaks == []


@pytest.mark.parametrize("entry", [
    "postgres://app:S3cretPassw0rd@db/prod/lib",
    "/srv/" + "x" * 5000 + "/postgres://app:S3cretPassw0rd@db/prod",
])
def test_a_recorded_entry_is_redacted_then_cut(tmp_path, monkeypatch, entry):
    """#375：記錄裡的路徑是被測程式碼控制的文字，會進到缺口訊息與報告：先遮罩憑證，再截到 ENTRY_MAX_CHARS，不留下能被
    辨識的憑證片段。
    #375: an entry in the record is text the code under test controls and reaches the gap message and the reports: it
    is redacted first, then cut to ENTRY_MAX_CHARS, leaving no recognisable piece of the credential."""
    from vibeharness.runners.import_order import ENTRY_MAX_CHARS

    _adder_target(tmp_path)
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60))
    real = executor.sandbox.execute_pytest_files
    replaced = []

    def with_record(files, **kwargs):
        run = real(files, **kwargs)
        replaced.append(True)
        record = {"steps": ["test_vh_000", "test_vh_001"], "records": [("test_vh_001", "test_vh_000", entry, "import")]}
        return dataclasses.replace(run, import_record=repr(record))

    monkeypatch.setattr(executor.sandbox, "execute_pytest_files", with_record)
    suite = executor.execute_test_suite(_two_modules(), working_dir=str(tmp_path))
    assert replaced, "the record was never replaced"
    [leak] = suite.import_order.leaks
    assert "S3cretPassw0rd" not in leak.entry and len(leak.entry) <= ENTRY_MAX_CHARS + 1, leak.entry[:200]
    if len(entry) < ENTRY_MAX_CHARS:
        assert "REDACTED:url-credentials>" in leak.entry, leak.entry
