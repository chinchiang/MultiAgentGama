"""#372：產生的測試因為沙盒裡沒有目標的相依套件而匯入失敗時，整個 pipeline 跑完的缺口與 summary JSON。
#372: the gap and the summary JSON after the whole pipeline, when generated tests fail to import because the sandbox
lacks the target's dependencies."""
import json

from vibeharness.cli import _summary_json


def test_a_run_whose_tests_lack_a_target_package_names_it_in_the_gap_and_the_summary_json(clean_live_run, tmp_path):
    """#372：整個 pipeline 跑完：白箱測試 import 一個沙盒裡沒有的套件而 ERROR，判定是 INCONCLUSIVE；缺口除了
    tests_not_run，還有一筆點名那個套件、擋下 1 個測試並指出 docker_image 的缺口，summary JSON 也有同樣的計數。
    #372: the whole pipeline: a white-box test imports a package missing from the sandbox and is ERROR, so the Verdict
    is INCONCLUSIVE; besides tests_not_run, one gap names that package, the 1 test it stopped and docker_image, and the
    summary JSON carries the same count."""
    from clean_live import respond_with

    code = "import vh372_missing_pkg\nfrom calc import add\n\n\ndef test_sum():\n    assert add(1, 1) == 2\n"
    summary = clean_live_run(responder=respond_with(whitebox_code=lambda user: code))
    # 前提：測試真的因為缺套件而沒跑成，報告的原因欄寫著真實的 ModuleNotFoundError（摘要不存每個測試的結果列）
    # premise: the test did not run because of the missing package, and the report's reason column has the real
    # ModuleNotFoundError (the summary keeps no per-test rows)
    assert summary.whitebox_tests_not_run == 1, summary.inconclusive_reasons
    assert "No module named 'vh372_missing_pkg'" in (tmp_path / "r.md").read_text(encoding="utf-8")
    assert summary.overall_status == "INCONCLUSIVE"
    gap = [g for g in summary.inconclusive_reasons if "vh372_missing_pkg (1)" in g]
    assert len(gap) == 1 and "docker_image" in gap[0], summary.inconclusive_reasons
    assert json.loads(_summary_json(summary, "live")).get("missing_target_packages") == {"vh372_missing_pkg": 1}



def _two_whitebox_tests_responder(first_code, second_code):
    """Claude 審查者回報兩個發現（在 add 與 sub 兩個符號上，才不會合併），白箱測試產生器依發現標題寫出 first_code 或
    second_code；其餘照 `clean_live.respond`（同 test_order_dependent_imports 的 _two_findings_responder）。
    The Claude reviewer reports two findings (on add and sub, so they stay two); the white-box test generator writes
    first_code or second_code by the finding title. Everything else follows `clean_live.respond` (as
    test_order_dependent_imports's _two_findings_responder)."""
    from clean_live import respond

    def finding(symbol, title):
        return {"symbol_name": symbol, "severity": "LOW", "title": title, "description": "No test checks it.",
                "root_cause": "No test.", "suspected_vibe_flaw": "Happy path only.",
                "suggested_test_scenario": "Add two small numbers.", "owasp_mapping": ""}

    def answer(system, user):
        if "white-box AI code auditor" in system:
            findings = [finding("add", "First path is never checked"), finding("sub", "Second path is never checked")]
            return json.dumps({"findings": findings if "(Claude)" in system else []})
        if "QA Engineer" in system:
            first = "First path" in user
            return json.dumps({"test_id": "WB-TEST-FIRST" if first else "WB-TEST-SECOND", "title": "Checks it",
                               "rationale": "Checks it.", "expected_outcome": "The assertion holds.",
                               "code": first_code if first else second_code})
        return respond(system, user)
    return answer


def test_a_test_module_of_the_target_is_not_named_as_a_missing_package(clean_live_run, tmp_path):
    """#372：整個 pipeline 跑完：目標的 tests/ 是套件，生成的測試直接 import tests/test_lifecycle_and_review.py 而
    ERROR（#372 實際執行裡的 20 列）；另一個測試缺 vh372_missing_pkg。缺口只列 vh372_missing_pkg (1)：harness 把目標的
    模組名稱交給閘門，映像檔裝什麼都補不了的模組不算缺套件。
    #372: the whole pipeline: the target's tests/ is a package, so a generated test importing
    tests/test_lifecycle_and_review.py directly is ERROR (the 20 rows of #372's live run); another test lacks
    vh372_missing_pkg. The gap lists vh372_missing_pkg (1) only: the harness hands the target's module names to the
    gate, and a module no image can supply is not a missing package."""
    missing = "import vh372_missing_pkg\nfrom calc import add\n\n\ndef test_first():\n    assert add(1, 1) == 2\n"
    own = "import test_lifecycle_and_review\n\n\ndef test_second():\n    assert test_lifecycle_and_review.X == 1\n"
    summary = clean_live_run({"more.py": 'def sub(a, b):\n    """Return a minus b."""\n    return a - b\n',
                              "tests/__init__.py": "", "tests/test_lifecycle_and_review.py": "X = 1\n"},
                             responder=_two_whitebox_tests_responder(missing, own))
    # 前提：兩個測試都因為 import 失敗而沒跑成 ／ premise: both tests did not run because an import failed
    assert summary.whitebox_tests_not_run == 2, summary.inconclusive_reasons
    report = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "No module named 'test_lifecycle_and_review'" in report and "No module named 'vh372_missing_pkg'" in report
    gap = [g for g in summary.inconclusive_reasons if "vh372_missing_pkg (1)" in g]
    assert len(gap) == 1, summary.inconclusive_reasons
    assert "test_lifecycle_and_review" not in gap[0], gap[0]
    assert json.loads(_summary_json(summary, "live")).get("missing_target_packages") == {"vh372_missing_pkg": 1}


def test_a_package_directory_of_the_target_is_not_named_as_a_missing_package(clean_live_run, tmp_path):
    """#372：目標的 tests/vh372_pkgdir/ 只是套件目錄（有 `__init__.py`、沒有同名的 `.py` 檔），tests/ 本身也是套件，
    所以生成的測試直接 import vh372_pkgdir 會失敗。它是目標自己的模組，缺口只列另一個測試缺的 vh372_missing_pkg (1)：
    排除它的只有 target_module_names 收的套件目錄名稱。
    #372: the target's tests/vh372_pkgdir/ is only a package directory (an `__init__.py`, no `.py` file of that name),
    and tests/ is a package too, so a generated test importing vh372_pkgdir directly fails. It is a module of the
    target, and the gap lists only vh372_missing_pkg (1), which the other test lacks: only the package directory names
    target_module_names collects exclude it."""
    missing = "import vh372_missing_pkg\nfrom calc import add\n\n\ndef test_first():\n    assert add(1, 1) == 2\n"
    own = "import vh372_pkgdir\n\n\ndef test_second():\n    assert vh372_pkgdir.X == 1\n"
    summary = clean_live_run({"more.py": 'def sub(a, b):\n    """Return a minus b."""\n    return a - b\n',
                              "tests/__init__.py": "", "tests/vh372_pkgdir/__init__.py": "X = 1\n"},
                             responder=_two_whitebox_tests_responder(missing, own))
    # 前提：兩個測試都因為 import 失敗而沒跑成 ／ premise: both tests did not run because an import failed
    assert summary.whitebox_tests_not_run == 2, summary.inconclusive_reasons
    report = (tmp_path / "r.md").read_text(encoding="utf-8")
    assert "No module named 'vh372_pkgdir'" in report and "No module named 'vh372_missing_pkg'" in report
    gap = [g for g in summary.inconclusive_reasons if "vh372_missing_pkg (1)" in g]
    assert len(gap) == 1, summary.inconclusive_reasons
    assert "vh372_pkgdir" not in gap[0], gap[0]
    assert summary.missing_target_packages == {"vh372_missing_pkg": 1}
