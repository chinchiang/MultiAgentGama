"""#375：同一個 pytest 行程裡，一個產生的測試只靠另一個測試加上的 sys.path 路徑才 import 得到時，執行器記錄下來
（`SuiteResult.order_dependent_imports`），閘門再記成證據缺口。
#375: in one pytest process, when a generated test's import resolves only through a sys.path entry another test
added, the executor records it (`SuiteResult.order_dependent_imports`) and the gate turns it into an Evidence gap."""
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
        _test("A", "import scripts.adder\n\ndef test_a():\n    assert True\n"),
        _test("B", "import helper\n\ndef test_b():\n    assert helper.X == 1\n"),
    ], working_dir=str(tmp_path))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert suite.order_dependent_imports == [
        OrderDependentImport(test_id="B", added_by="A", entry=str(tmp_path / "lib")),
    ]


def test_a_module_that_adds_an_entry_and_imports_through_it_itself_is_not_recorded(tmp_path):
    """#375：同一個步驟自己加上路徑、自己 import，跟順序無關，不記錄。
    #375: a step that adds an entry and imports through it itself does not depend on order and is not recorded."""
    _adder_target(tmp_path)
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite([
        _test("A", "import scripts.adder\nimport helper\n\ndef test_a():\n    assert helper.X == 1\n"),
    ], working_dir=str(tmp_path))
    assert suite.results[0].status.value == "PASSED", suite.results[0].failure_reason
    assert suite.order_dependent_imports == []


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
    assert suite.order_dependent_imports == [
        OrderDependentImport(test_id="B", added_by="A", entry=str(tmp_path / "lib")),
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
        _test("A", "def test_a():\n    assert True\n"),
        _test("B", "import root_mod, sibling, listed\n\ndef test_b():\n    assert (root_mod.R, sibling.S, listed.L) == (1, 1, 1)\n"),
    ], working_dir=str(tmp_path))
    assert [r.status.value for r in suite.results] == ["PASSED", "PASSED"], [r.failure_reason for r in suite.results]
    assert suite.order_dependent_imports == []
