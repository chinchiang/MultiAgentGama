"""global.python_paths（#374）經過 VibeHarnessCommander：稽核開始前檢查每一項在工作目錄內、是存在的目錄，設定接到
執行器，列出的目錄也納入 runner 模組遮蔽檢查。載入時的格式規則在 `tests/test_settings.py`，header 的順序在
`tests/test_p0_regressions.py`。
global.python_paths (#374) through VibeHarnessCommander: before the audit each entry is checked to be an existing
directory inside the work directory, the setting reaches the executor, and the listed directories join the runner
module shadowing check. The load-time format rules are in `tests/test_settings.py`, the header order in
`tests/test_p0_regressions.py`."""
import json
import os

import pytest

from clean_live import assert_only_gap, respond_with
from vibeharness.core.settings import ConfigError


def _commander(tmp_path, python_paths):
    from config_files import load_config, write_config
    from vibeharness.core.harness import VibeHarnessCommander

    cfg = load_config()
    cfg["global"]["python_paths"] = python_paths
    return VibeHarnessCommander(config_path=write_config(tmp_path, cfg), execution_mode="mock")


def _target(tmp_path):
    target = tmp_path / "proj"
    (target / "app").mkdir(parents=True)
    (target / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (target / "notes.txt").write_text("not a directory\n", encoding="utf-8")
    (tmp_path / "outside").mkdir()
    return target


@pytest.mark.parametrize("entry, shown, problem", [
    ("missing", "missing", "is not a directory"),
    ("notes.txt", "notes.txt", "is not a directory"),
    (".", ".", "is the target directory itself"),
    ("..", "..", "is outside the target directory"),
    # 載入時已正規化，訊息顯示存下來的形式 ／ normalized at load, so the message shows the stored form
    ("app/../..", "..", "is outside the target directory"),
])
def test_a_python_paths_entry_that_is_not_a_directory_inside_the_target_stops_before_the_audit(tmp_path, entry, shown,
                                                                                                  problem):
    """#374：稽核開始前、任何模型呼叫之前，每一項的 realpath 都要是工作目錄內、存在、不是工作目錄本身的目錄。
    #374: before the audit and before any model call, each entry's realpath must be an existing directory inside the
    work directory and not the work directory itself."""
    target = _target(tmp_path)
    commander = _commander(tmp_path, ["app", entry])
    with pytest.raises(ConfigError) as info:
        commander.run_full_pipeline(str(target), output_report_path=str(tmp_path / "r.md"))
    message = str(info.value)
    assert f"global.python_paths entry {shown!r} {problem}" in message, message
    assert commander.gateway.call_log == [], "a model was called before python_paths were checked"


@pytest.mark.parametrize("entry", ["build/lib", ".src", "pkg/.hidden"])
def test_a_python_paths_entry_the_sandbox_copy_leaves_out_stops_before_the_audit(tmp_path, entry):
    """#374：本機沙盒與突變的副本略過 SKIPPED_DIRS 與點開頭的目錄；落在那裡的項目在副本裡不存在，所以不論哪種沙盒，
    稽核開始前都以 exit 5 結束，而不是讓測試悄悄變成 ModuleNotFoundError。
    #374: the local sandbox and mutation copies leave out SKIPPED_DIRS and dot directories; an entry under them does
    not exist in the copy, so whatever the sandbox, it ends with exit 5 before the audit instead of turning the tests
    into a silent ModuleNotFoundError."""
    target = _target(tmp_path)
    (target / entry).mkdir(parents=True)
    commander = _commander(tmp_path, [entry])
    with pytest.raises(ConfigError) as info:
        commander.run_full_pipeline(str(target), output_report_path=str(tmp_path / "r.md"))
    assert f"global.python_paths entry {entry!r} is left out of the sandbox copy" in str(info.value), str(info.value)
    assert commander.gateway.call_log == [], "a model was called before python_paths were checked"


def _case_insensitive(path):
    return os.path.exists(str(path).swapcase()) and str(path).swapcase() != str(path)


def test_two_python_paths_entries_naming_one_directory_stop_before_the_audit(tmp_path):
    """#374：載入時只比對正規化後的字串；在不分大小寫的檔案系統上 `app` 與 `APP` 是同一個目錄，稽核開始前以 exit 5 結束。
    #374: load time only compares the normalized strings; on a case-insensitive file system `app` and `APP` are one
    directory, which ends with exit 5 before the audit."""
    target = _target(tmp_path)
    if not _case_insensitive(target / "app"):
        pytest.skip("the file system is case-sensitive")
    commander = _commander(tmp_path, ["app", "APP"])
    with pytest.raises(ConfigError, match="'APP' names the same directory as 'app'"):
        commander.run_full_pipeline(str(target), output_report_path=str(tmp_path / "r.md"))


def test_an_entry_on_another_drive_stops_before_the_audit_instead_of_crashing(tmp_path, monkeypatch):
    """#374：Windows 上 junction 可以指到另一個磁碟，os.path.commonpath 對不同磁碟的路徑拋 ValueError；那是在目標之外，
    要以 exit 5 結束，不是 traceback。這裡用只對這一項觸發的假 commonpath 模擬，並確認它真的觸發了。
    #374: on Windows a junction can lead to another drive, and os.path.commonpath raises ValueError for paths on
    different drives; that is outside the target and must end with exit 5, not a traceback. A fake commonpath that
    fires for this entry only simulates it, and the test checks it fired."""
    import vibeharness.core.sandbox as sandbox_module

    target = _target(tmp_path)
    real_commonpath = os.path.commonpath
    fired = []

    def other_drive(paths):
        if any(str(p).endswith(os.sep + "app") for p in paths):
            fired.append(paths)
            raise ValueError("Paths don't have the same drive")
        return real_commonpath(paths)

    monkeypatch.setattr(sandbox_module.os.path, "commonpath", other_drive)
    commander = _commander(tmp_path, ["app"])
    with pytest.raises(ConfigError, match="'app' is outside the target directory"):
        commander.run_full_pipeline(str(target), output_report_path=str(tmp_path / "r.md"))
    assert fired, "the fake commonpath never fired"


def test_a_python_paths_symlink_inside_the_target_stops_before_the_audit(tmp_path):
    """#374：副本也略過指向目錄的 symlink，所以就算它指向目標內的目錄，也在稽核開始前以 exit 5 結束。
    #374: the copy leaves out symlinks to directories too, so even one pointing inside the target ends with exit 5
    before the audit."""
    target = _target(tmp_path)
    try:
        os.symlink(target / "app", target / "alias", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    commander = _commander(tmp_path, ["alias"])
    with pytest.raises(ConfigError, match="'alias' is left out of the sandbox copy"):
        commander.run_full_pipeline(str(target), output_report_path=str(tmp_path / "r.md"))


def test_a_python_paths_symlink_to_a_directory_outside_stops_before_the_audit(tmp_path):
    """#374：指向工作目錄外的 symlink 以 realpath 判斷，算在目錄外。
    #374: a symlink leading outside the work directory is judged by its realpath and counts as outside."""
    target = _target(tmp_path)
    try:
        os.symlink(tmp_path / "outside", target / "link", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are not available here")
    commander = _commander(tmp_path, ["link"])
    with pytest.raises(ConfigError, match="'link' is outside the target directory"):
        commander.run_full_pipeline(str(target), output_report_path=str(tmp_path / "r.md"))


def _with_python_paths(entries, exclude=()):
    def edit(cfg):
        cfg["global"]["python_paths"] = entries
        cfg["global"]["exclude"] = list(exclude)
    return edit


_IMPORT_BACKEND = "import backend.db\n\n\ndef test_backend_db_loads():\n    assert backend.db.NAME == 'db'\n"
_BACKEND = {"app/backend/__init__.py": "", "app/backend/db.py": "NAME = 'db'\n"}


@pytest.mark.parametrize("entries, exclude, expected", [
    (["app"], (), "PASSED"),
    ([], (), "ERROR"),
    # 與稽核範圍無關：被 exclude 排除的目錄照樣放上 sys.path ／ independent of the audit scope: an excluded directory
    # still goes on sys.path
    (["app"], ("app/*",), "PASSED"),
])
def test_the_configured_python_paths_reach_the_generated_tests(clean_live_run, tmp_path, entries, exclude, expected):
    """#374：設定檔的 python_paths 一路接到執行器：產生的白箱測試 `import backend.db` 經由 app/ 解析得到；沒列時是 ERROR。
    exclude 排除了 app/ 也一樣解析得到。
    #374: the config's python_paths reach the executor: a generated white-box test's `import backend.db` resolves
    through app/; unlisted, it ends as ERROR. It resolves even when exclude leaves app/ out."""
    clean_live_run(_BACKEND, config=_with_python_paths(entries, exclude), report="r.json", output_format="json",
                   responder=respond_with(whitebox_code=lambda _user: _IMPORT_BACKEND))
    report = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    [result] = report["whitebox"]["test_results"]
    assert result["status"] == expected, result


def test_a_listed_directory_holding_a_module_named_like_the_runner_is_an_evidence_gap(clean_live_run):
    """#374：列在 python_paths 的目錄也納入 runner 模組遮蔽檢查，它頂層的 pytest.py 記成缺口。
    #374: a python_paths directory joins the runner module shadowing check, so a top-level pytest.py in it is a gap."""
    summary = clean_live_run({"lib/pytest.py": "VALUE = 1\n"}, config=_with_python_paths(["lib"]))
    reason = assert_only_gap(summary, "named like the test runner's")
    assert os.path.join("lib", "pytest.py") in reason, reason


def test_outer_relative_pythonpath_resolves_against_caller_cwd_not_target_copy(tmp_path, monkeypatch):
    """呼叫端的相對與空白 PYTHONPATH 項目必須相對於 VibeHarness 啟動目錄解析，不可解析到目標複本內（#379）。
    The caller's relative and empty PYTHONPATH entries must resolve against VibeHarness's cwd, not the target copy (#379)."""
    from vibeharness.core.models import GeneratedTest
    from vibeharness.core.sandbox import LocalSubprocessSandbox
    from vibeharness.runners.test_executor import TestSuiteExecutor

    caller_cwd = tmp_path / "caller"
    caller_cwd.mkdir()
    target = tmp_path / "target"
    (target / "lib").mkdir(parents=True)
    (target / "lib" / "vh_rel_mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    abs_extra = tmp_path / "abs_extra"
    abs_extra.mkdir()

    monkeypatch.chdir(caller_cwd)
    monkeypatch.setenv("PYTHONPATH", "lib")

    test = GeneratedTest(
        test_id="T-REL", test_type="whitebox_unit", target_component="vh_rel_mod", title="rel",
        rationale="r", expected_outcome="pass",
        code="import vh_rel_mod\ndef test_import():\n    assert vh_rel_mod.VALUE == 1\n",
    )
    executor = TestSuiteExecutor(LocalSubprocessSandbox())

    # 1. 呼叫端目錄沒有 lib/：不應誤讀目標複本裡的 lib/vh_rel_mod.py，必須是 ERROR（No module named 'vh_rel_mod'）
    # Caller cwd has no lib/: must not resolve target's lib/vh_rel_mod.py, so import fails as ERROR
    res1 = executor.execute_test_suite([test], working_dir=str(target)).results[0]
    assert res1.status == "ERROR" and "No module named 'vh_rel_mod'" in (res1.failure_reason or "")

    # 2. 呼叫端目錄下建了 lib/vh_rel_mod.py：現在應解析到呼叫端目錄而 PASSED
    # Creating lib/vh_rel_mod.py under caller cwd makes the same test PASSED
    (caller_cwd / "lib").mkdir()
    (caller_cwd / "lib" / "vh_rel_mod.py").write_text("VALUE = 1\n", encoding="utf-8")
    res2 = executor.execute_test_suite([test], working_dir=str(target)).results[0]
    assert res2.status == "PASSED"

    # 3. 開頭空白項目（如 :abs_extra）應解析成 caller_cwd，且絕對項目原樣保留在順序中
    # Leading empty entry resolves to caller_cwd and absolute entry stays unchanged in order
    monkeypatch.setenv("PYTHONPATH", f"{os.pathsep}{abs_extra}")
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    _, _, env = LocalSubprocessSandbox()._build_command(str(run_dir), ["test_vh_000.py"], str(target), False, None, None)
    entries = env["PYTHONPATH"].split(os.pathsep)
    assert entries[:2] == [str(target), os.path.dirname(str(target))]
    assert entries[2:] == [os.path.abspath(str(caller_cwd)), str(abs_extra)]
