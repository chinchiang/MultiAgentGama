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
