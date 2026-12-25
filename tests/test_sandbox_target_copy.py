"""本機沙盒在暫存的目標副本裡執行產生的測試（#351）：相對路徑的刪除與寫入落在副本，真正的目標逐位元組不變；
相對路徑的讀取照常可以；報告與涵蓋率仍指向真正的目標；超過複本上限的目標在開始前以用法錯誤結束。
The local sandboxes run generated tests in a throwaway copy of the target (#351): deleting and writing relative
paths lands in the copy and the real target stays byte-for-byte unchanged; relative reads still work; reports and
coverage still refer to the real target; a target over the copy cap stops as a usage error before the run."""
import os

from node_marks import node_only
from vibeharness.core.sandbox import LocalSubprocessSandbox


def _snapshot(root):
    """目標目錄的每個檔案（相對路徑 → 位元組） ／ Every file under the target (relative path → bytes)."""
    out = {}
    for directory, _, files in os.walk(root):
        for name in files:
            path = os.path.join(directory, name)
            with open(path, "rb") as f:
                out[os.path.relpath(path, root)] = f.read()
    return out


def _target(tmp_path):
    target = tmp_path / "app"
    target.mkdir()
    # 位元組寫入：Windows 的文字模式會寫成 \r\n，Node 讀的是原始內容 ／ bytes: Windows text mode would write \r\n, and Node reads raw
    (target / "data.txt").write_bytes(b"keep me\n")
    (target / "app.py").write_text("def read_data():\n    return open('data.txt').read()\n", encoding="utf-8")
    return target


# --- Python 本機沙盒 ／ Python local sandbox ------------------------------------------------------

_DESTRUCTIVE_PY = (
    "import os\n\n\n"
    "def test_cleans_up_relative_paths():\n"
    "    os.remove('data.txt')\n"
    "    with open('new.txt', 'w') as f:\n"
    "        f.write('x')\n"
    "    assert not os.path.exists('data.txt') and os.path.exists('new.txt')\n"
)


def test_a_python_test_that_deletes_and_writes_relative_paths_leaves_the_target_unchanged(tmp_path):
    target = _target(tmp_path)
    before = _snapshot(target)

    run = LocalSubprocessSandbox(timeout_seconds=60).execute_pytest_files(
        {"test_vh_destructive.py": _DESTRUCTIVE_PY}, working_dir=str(target))

    assert run.exit_code == 0, run.stdout + run.stderr  # 前提：測試真的跑了 ／ premise: the test really ran
    after = _snapshot(target)
    assert after == before, f"the real target changed: before {sorted(before)}, after {sorted(after)}"


def test_a_python_test_still_reads_target_files_by_relative_path(tmp_path):
    target = _target(tmp_path)
    code = ("from app import read_data\n\n\n"
            "def test_reads_data():\n"
            "    assert read_data() == 'keep me\\n'\n"
            "    assert open('data.txt').read() == 'keep me\\n'\n")

    run = LocalSubprocessSandbox(timeout_seconds=60).execute_pytest_files(
        {"test_vh_reads.py": code}, working_dir=str(target))

    assert run.exit_code == 0, run.stdout + run.stderr



def test_the_sandbox_output_names_the_real_target_not_the_copy(tmp_path):
    """失敗測試印出的模組路徑出現在 pytest 的 stdout：它要指向真正的目標，不是暫存副本。
    A failing test's printed module path shows up in pytest's stdout: it must name the real target, not the copy."""
    target = _target(tmp_path)
    code = ("import app\n\n\n"
            "def test_prints_its_module():\n"
            "    print('MODULE=' + app.__file__)\n"
            "    assert not app.__file__\n")

    run = LocalSubprocessSandbox(timeout_seconds=60).execute_pytest_files(
        {"test_vh_prints.py": code}, working_dir=str(target))

    assert "MODULE=" in run.stdout, run.stdout[-2000:]  # 前提：輸出裡有印出的路徑 ／ premise: the path was printed
    assert "vibe_target_" not in run.stdout, run.stdout[-2000:]
    assert "MODULE=" + str(target / "app.py") in run.stdout, run.stdout[-2000:]


def test_on_windows_a_copy_path_written_with_forward_slashes_maps_back_to_the_native_target_path():
    """Windows 上測試程式碼裡的副本路徑用正斜線（見 copy_path_mapping），所以 `__file__` 是
    `C:/…/vibe_target_x/app/app.py`；映射回去要得到真正目標的原生寫法 `C:\\work\\app\\app.py`，路徑尾端的 `/`
    也換成 `\\`（#353 第二次 CI 的 windows-latest）。
    On Windows the copy's path in test code uses forward slashes (see copy_path_mapping), so `__file__` is
    `C:/…/vibe_target_x/app/app.py`; mapping it back must give the real target's native `C:\\work\\app\\app.py`,
    the tail's `/` becoming `\\` too (#353's second CI run on windows-latest)."""
    from vibeharness.core.sandbox import map_copy_paths_back

    text = "AssertionError: C:/Users/runneradmin/AppData/Local/Temp/vibe_target_q1/app/app.py"
    mapped = map_copy_paths_back(text, "C:\\T\\vibe_target_q1", "app", "C:\\work\\app", windows=True)
    assert mapped == "AssertionError: C:\\work\\app\\app.py", mapped

# --- Node 本機沙盒 ／ Node local sandbox -----------------------------------------------------------

_DESTRUCTIVE_JS = (
    'import { test } from "node:test";\n'
    'import assert from "node:assert/strict";\n'
    'import fs from "node:fs";\n\n'
    'test("cleans up relative paths", () => {\n'
    '  fs.unlinkSync("data.txt");\n'
    '  fs.writeFileSync("new.txt", "x");\n'
    '  assert.ok(!fs.existsSync("data.txt") && fs.existsSync("new.txt"));\n'
    '});\n'
)


@node_only
def test_a_node_test_that_deletes_and_writes_relative_paths_leaves_the_target_unchanged(tmp_path):
    from vibeharness.core.sandbox import NodeSubprocessSandbox

    target = _target(tmp_path)
    before = _snapshot(target)

    run = NodeSubprocessSandbox(timeout_seconds=60, memory_mb=512).execute_pytest_files(
        {"test_vh_destructive.mjs": _DESTRUCTIVE_JS}, working_dir=str(target))

    assert run.exit_code == 0, run.stdout + run.stderr  # 前提：測試真的跑了 ／ premise: the test really ran
    after = _snapshot(target)
    assert after == before, f"the real target changed: before {sorted(before)}, after {sorted(after)}"


@node_only
def test_a_node_test_still_reads_target_files_by_relative_path(tmp_path):
    from vibeharness.core.sandbox import NodeSubprocessSandbox

    target = _target(tmp_path)
    code = ('import { test } from "node:test";\n'
            'import assert from "node:assert/strict";\n'
            'import fs from "node:fs";\n\n'
            'test("reads data", () => { assert.equal(fs.readFileSync("data.txt", "utf8"), "keep me\\n"); });\n')

    run = NodeSubprocessSandbox(timeout_seconds=60, memory_mb=512).execute_pytest_files(
        {"test_vh_reads.mjs": code}, working_dir=str(target))

    assert run.exit_code == 0, run.stdout + run.stderr


# --- 執行器與報告的路徑 ／ Executor and report paths -------------------------------------------------

def test_results_and_coverage_refer_to_the_real_target_not_the_copy(tmp_path):
    """測試程式碼裡真正目標的絕對路徑改寫成副本，輸出裡副本的路徑改寫回真正的目標：結果的每個文字欄位都看不到
    暫存副本，失敗的 traceback 指向目標檔案的那一行，涵蓋率照常算目標自己的程式碼（四行全跑到，100%）。
    The real target's absolute paths in test code are rewritten to the copy, and the copy's paths in the output back
    to the real target: no text field of a result shows the throwaway copy, a failure's traceback names the target
    file's line, and coverage still measures the target's own code (all four lines run, 100%)."""
    from vibeharness.core.models import GeneratedTest, TestStatus
    from vibeharness.runners.test_executor import TestSuiteExecutor

    target = tmp_path / "app"
    target.mkdir()
    app = target / "app.py"
    app.write_text("def ok():\n    return 1\n\n\ndef boom(x):\n    raise KeyError(x)\n", encoding="utf-8")
    passing = "from app import ok\n\n\ndef test_ok():\n    assert ok() == 1\n"
    by_path = ("import importlib.util\n"
               f"_spec = importlib.util.spec_from_file_location('vh_app', {str(app)!r})\n"
               "_app = importlib.util.module_from_spec(_spec)\n"
               "_spec.loader.exec_module(_app)\n\n\n"
               "def test_boom():\n"
               "    assert _app.boom('k') is None\n")
    # 失敗訊息帶著模組的完整絕對路徑（__file__，這種短的自訂訊息 pytest 不截短）：沒有映射回去時，它會是暫存副本的路徑
    # The failure message carries the module's full absolute path (__file__; pytest does not shorten a short custom message):
    # unmapped, it would be the throwaway copy's
    shows_path = by_path.replace("def test_boom():\n    assert _app.boom('k') is None\n",
                                 "def test_path():\n    assert not _app.__file__, _app.__file__\n")
    tests = [GeneratedTest(test_id=tid, test_type="whitebox_unit", target_component="x", title=tid, rationale="r",
                           expected_outcome="e", code=code)
             for tid, code in (("WB-OK", passing), ("WB-BOOM", by_path), ("WB-PATH", shows_path))]

    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite(
        tests, working_dir=str(target), collect_coverage=True)

    by_id = {r.test_id: r for r in suite.results}
    assert by_id["WB-OK"].status == TestStatus.PASSED, by_id["WB-OK"].failure_reason
    assert by_id["WB-BOOM"].status == TestStatus.FAILED, by_id["WB-BOOM"].failure_reason
    for result in suite.results:
        for field in ("stdout", "stderr", "traceback", "failure_reason"):
            text = getattr(result, field) or ""
            assert "vibe_target_" not in text, f"{result.test_id}.{field} shows the throwaway copy: {text[:300]}"
    assert "app.py:6: KeyError" in (by_id["WB-BOOM"].traceback or ""), by_id["WB-BOOM"].traceback
    assert by_id["WB-PATH"].status == TestStatus.FAILED and str(app) in (by_id["WB-PATH"].failure_reason or ""), \
        by_id["WB-PATH"].failure_reason
    assert suite.python_coverage_pct == 100.0


# --- 超過複本上限 ／ Over the copy cap ---------------------------------------------------------------

def _big_target(tmp_path):
    """一個約 2 MB 的目標：超過 1 MB 的上限 ／ A target of about 2 MB: over a 1 MB cap."""
    target = tmp_path / "big"
    target.mkdir()
    (target / "app.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    (target / "blob.txt").write_bytes(b"x" * (2 * 1024 * 1024))
    return target


def _commander(tmp_path, **global_overrides):
    from config_files import load_config, write_config
    from vibeharness.core.harness import VibeHarnessCommander

    cfg = load_config()
    cfg["global"].update(global_overrides)
    return VibeHarnessCommander(config_path=write_config(tmp_path, cfg), execution_mode="mock")


def test_a_target_over_the_copy_cap_stops_as_a_usage_error_before_any_model_call(tmp_path):
    import pytest
    from vibeharness.core.settings import ConfigError

    target = _big_target(tmp_path)
    commander = _commander(tmp_path, sandbox_max_copy_mb=1)
    with pytest.raises(ConfigError, match="sandbox_max_copy_mb"):
        commander.run_full_pipeline(str(target), output_report_path=str(tmp_path / "r.md"))
    assert commander.gateway.call_log == [], "a model was called before the copy cap was checked"


def test_the_docker_sandbox_needs_no_copy_and_ignores_the_cap(tmp_path):
    """容器以唯讀掛載目標，不建副本，所以上限不擋它；只檢查不開始稽核（沙盒不必真的存在）。
    The container mounts the target read-only and makes no copy, so the cap does not stop it; only the check is
    exercised, without starting an audit (the sandbox need not exist)."""
    from vibeharness.core.sandbox import check_target_copy_size

    target = _big_target(tmp_path)
    check_target_copy_size(str(target), 1, providers=("docker", "docker"))


def test_a_negative_copy_cap_fails_at_start_up(tmp_path):
    import pytest

    with pytest.raises(Exception, match="sandbox_max_copy_mb"):
        _commander(tmp_path, sandbox_max_copy_mb=-5)


def test_a_package_target_is_imported_and_measured_from_the_copy(tmp_path):
    """目標本身是套件時，匯入要經由副本的父目錄（header 與匯入說明都插入父目錄）：模組旁邊的寫入落在副本，
    涵蓋率量的是副本裡被載入的程式碼（三行全跑到，100%）。
    When the target is itself a package, imports go through the copy's parent (the header and the import
    instructions both put the parent on sys.path): a write next to the module lands in the copy, and coverage
    measures the code loaded from the copy (all three lines run, 100%)."""
    from vibeharness.core.models import GeneratedTest, TestStatus
    from vibeharness.runners.test_executor import TestSuiteExecutor

    target = tmp_path / "src" / "shop"
    target.mkdir(parents=True)
    (target / "__init__.py").write_text("", encoding="utf-8")
    (target / "app.py").write_text("def total(items):\n    return sum(items)\n", encoding="utf-8")
    before = _snapshot(target)
    code = ("import os\n"
            "import shop.app\n"
            "from shop.app import total\n\n\n"
            "def test_total():\n"
            "    with open(os.path.join(os.path.dirname(shop.app.__file__), 'side.txt'), 'w') as f:\n"
            "        f.write('x')\n"
            "    assert total([1, 2]) == 3\n")
    test = GeneratedTest(test_id="WB-PKG", test_type="whitebox_unit", target_component="x", title="t", rationale="r",
                         expected_outcome="e", code=code)

    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite(
        [test], working_dir=str(target), collect_coverage=True)

    assert suite.results[0].status == TestStatus.PASSED, suite.results[0].failure_reason
    assert _snapshot(target) == before, "the package was imported from the real target, not the copy"
    assert suite.python_coverage_pct == 100.0


def test_on_windows_the_copy_path_written_into_test_code_is_a_valid_string_literal():
    """Windows 上測試程式碼裡跳脫過的路徑（repr 形式 `'C:\\\\proj\\\\app'`）換成副本時，副本路徑用正斜線：換進去的
    反斜線路徑會在字串裡變成 `\\U` 之類的跳脫，讓測試模組編譯不過。
    On Windows, a repr-escaped path in the test code (`'C:\\\\proj\\\\app'`) is replaced by the copy's path in forward
    slashes: a backslash path dropped in would become escapes such as `\\U` and the test module would not compile."""
    from vibeharness.core.sandbox import copy_path_mapping, rewrite_host_paths

    header = "import sys\nsys.path.insert(0, " + repr("C:\\proj\\app") + ")\n"
    mapping = copy_path_mapping("C:\\proj\\app", "C:\\Users\\me\\AppData\\Local\\Temp\\vibe_target_x\\app",
                                windows=True)
    rewritten = rewrite_host_paths(header, mapping, windows=True)

    compile(rewritten, "test_vh.py", "exec")
    assert "C:/Users/me/AppData/Local/Temp/vibe_target_x/app" in rewritten, rewritten


def test_copy_paths_in_output_map_back_whatever_their_spelling():
    """輸出裡副本的路徑，不論寫法都映射回真正的目標：Windows 上可能是 8.3 短檔名（`RUNNER~1`）、混用的分隔符與
    跳脫過的反斜線，路徑尾端保留原本的分隔符。字串比對副本的完整路徑對不上這些寫法，所以 golden 情境在 Windows
    上兩次執行的輸出不同（#353 的 CI）。
    A copy path in the output maps back to the real target whatever its spelling: on Windows an 8.3 short name
    (`RUNNER~1`), mixed separators and escaped backslashes, with the tail keeping its own separators. Matching the
    copy's full path missed these spellings, so a golden scenario's two runs differed on Windows (#353's CI)."""
    from vibeharness.core.sandbox import map_copy_paths_back

    copy_root = "C:\\Users\\runneradmin\\AppData\\Local\\Temp\\vibe_target_ixgzyji1"
    base = "C:\\work\\live_json"
    text = ("ImportError: cannot import name 'refund_order' from 'shop' "
            "(C:\\\\Users/RUNNER~1/AppData/Local/Temp/vibe_target_ixgzyji1/live_json\\\\shop.py)\n"
            "AssertionError: C:\\Users\\runneradmin\\AppData\\Local\\Temp\\vibe_target_ixgzyji1\\live_json\\app.py\n"
            "/tmp/vibe_target_ixgzyji1/live_json/app.py and vibe_target_ixgzyji1x/live_json stay\n"
            "at file:///C:/Users/RUNNER~1/Temp/vibe_target_ixgzyji1/live_json/svc.mjs:3:1")

    mapped = map_copy_paths_back(text, copy_root, "live_json", base, windows=True)

    assert "(C:\\work\\live_json\\\\shop.py)" in mapped, mapped
    assert "AssertionError: C:\\work\\live_json\\app.py" in mapped, mapped
    assert "C:\\work\\live_json\\app.py and vibe_target_ixgzyji1x/live_json stay" in mapped, mapped
    assert "at file:///C:/work/live_json/svc.mjs:3:1" in mapped, mapped


def test_map_copy_paths_back_handles_adversarial_backslashes_and_slashes_in_linear_time():
    """測試輸出含有大量連續反斜線或斜線時（不論是否帶副本目錄名與目標名），map_copy_paths_back 必須在線性時間內完成，
    不會因正規表達式回溯爆炸而卡死，同時保留既有的路徑前綴與 file:// 邊界語意。
    Untrusted test output with long runs of backslashes or slashes (with or without the copy token and target name)
    must finish in linear time in map_copy_paths_back instead of hanging on regex backtracking, while preserving
    existing path prefix and file:// boundary semantics."""
    import time
    from vibeharness.core.sandbox import map_copy_paths_back

    copy_root = "/tmp/vibe_target_q1"
    base = "/real/app"
    cases = [
        # 不含副本目錄名的大串反斜線（32 個反斜線在修補前 > 1 秒，修補後 < 1 毫秒）
        # Long run of backslashes without the copy token (32 backslashes takes > 1s before the fix, < 1ms after)
        ("\\" * 32, "\\" * 32),
        # 含副本目錄名與目標名，中間夾連續反斜線但不匹配完整路徑 ／ Contains both token and name with backslash runs
        ("\\" * 12 + "/vibe_target_q1" + "\\" * 12 + "other app",
         "\\" * 12 + "/vibe_target_q1" + "\\" * 12 + "other app"),
        # 含副本目錄名與目標名且前後皆有連續反斜線的合法路徑 ／ Valid match surrounded by backslash runs
        ("\\" * 12 + "/vibe_target_q1" + "\\" * 12 + "app/mod.py", "/real/app/mod.py"),
        # 大量前綴路徑段後接合法副本路徑 ／ Many prefix path segments before a valid copy path
        ("/a" * 5000 + "/vibe_target_q1/app/mod.py", "/real/app/mod.py"),
    ]
    t0 = time.perf_counter()
    for text, expected in cases:
        assert map_copy_paths_back(text, copy_root, "app", base, windows=False) == expected
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5, f"map_copy_paths_back took {elapsed:.3f}s on adversarial inputs"

    # 驗證線性往左掃描保留磁碟機代號前緊貼的識別字、一般前綴與不合規格的 file://
    # Verify linear left-scanning preserves adjacent alnum prefixes, plain prefixes and malformed file:// URLs
    boundary_text = (
        "MODULE=C:\\vibe_target_q1\\app\\a.py "
        "fooC:\\tmp\\vibe_target_q1\\app\\b.py "
        "prefix/tmp/vibe_target_q1/app/c.py "
        "file://C:/tmp/vibe_target_q1/app/d.mjs "
        "file://a/b/vibe_target_q1/app/e.mjs"
    )
    assert map_copy_paths_back(boundary_text, "C:\\vibe_target_q1", "app", "C:\\work\\app", windows=True) == (
        "MODULE=C:\\work\\app\\a.py "
        "fooC:C:\\work\\app\\b.py "
        "prefixC:\\work\\app\\c.py "
        "file:///C:/work/app/d.mjs "
        "file://aC:\\work\\app\\e.mjs"
    )


def test_map_copy_paths_back_preserves_windows_root_file_url_and_linear_separator_scan():
    """Windows 上 `file:///vibe_target_.../app/a.mjs`（副本目錄緊接在 `file:///` 後面）必須還原成
    `file:///C:/work/app/a.mjs`，不可把 `file://` 的兩個斜線吃掉而變成 `file:C:\\work\\app\\a.mjs`；
    同時對長串連續分隔符加未命中尾端也必須維持線性掃描時間。
    On Windows, `file:///vibe_target_.../app/a.mjs` (copy token directly after `file:///`) must map back to
    `file:///C:/work/app/a.mjs` instead of consuming the `//` of `file://` into `file:C:\\work\\app\\a.mjs`,
    and long runs of separators followed by a mismatch must still scan in linear time."""
    import time
    from vibeharness.core.sandbox import map_copy_paths_back

    # 副本目錄緊接在 file:/// 後面（Windows 與 POSIX 皆保留 file:// URL 格式與正斜線）
    # Copy token immediately after file:/// (both Windows and POSIX preserve file:// URL format and forward slashes)
    assert map_copy_paths_back(
        "at file:///vibe_target_q1/app/a.mjs:10:2",
        "C:\\T\\vibe_target_q1",
        "app",
        "C:\\work\\app",
        windows=True,
    ) == "at file:///C:/work/app/a.mjs:10:2"
    assert map_copy_paths_back(
        "at FILE:////vibe_target_q1/app/sub/a.mjs",
        "C:\\T\\vibe_target_q1",
        "app",
        "C:\\work\\app",
        windows=True,
    ) == "at file:///C:/work/app/sub/a.mjs"
    assert map_copy_paths_back(
        "at file:///vibe_target_q1/app/a.mjs",
        "/tmp/vibe_target_q1",
        "app",
        "/real/app",
        windows=False,
    ) == "at file:///real/app/a.mjs"
    # file:// 只有兩個斜線時，token 位於主機名稱位置，不可破壞 file:// 前綴
    # With only two slashes after file:, the token is in the URL host position and must not corrupt file://
    assert map_copy_paths_back(
        "file://vibe_target_q1/app/a.mjs",
        "C:\\T\\vibe_target_q1",
        "app",
        "C:\\work\\app",
        windows=True,
    ) == "file://vibe_target_q1/app/a.mjs"

    # 長串分隔符未命中但後面同時出現 token 與 name：單向線性掃描不可退化成 O(N^2)
    # Long separator run followed by a mismatch while token and name appear later: single-pass scan must stay O(N)
    adversarial_slash = "/" * 20000 + "x vibe_target_q1 app"
    adversarial_bslash = "\\" * 20000 + "x vibe_target_q1 app"
    t0 = time.perf_counter()
    assert map_copy_paths_back(adversarial_slash, "/tmp/vibe_target_q1", "app", "/real/app", windows=False) == adversarial_slash
    assert map_copy_paths_back(adversarial_bslash, "C:\\T\\vibe_target_q1", "app", "C:\\work\\app", windows=True) == adversarial_bslash
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.2, f"map_copy_paths_back took {elapsed:.3f}s on long separator runs"


def test_link_node_modules_refuses_symlinks(tmp_path):
    """本機 Node 沙盒的 link_node_modules 與 Docker 沙盒一致，拒絕指向外部目錄的 node_modules 符號連結。
    The local Node sandbox's link_node_modules matches the Docker sandbox by refusing symlinked node_modules."""
    import pytest
    from vibeharness.core._sandbox_node import link_node_modules

    outside = tmp_path / "outside_nm"
    outside.mkdir()
    target = tmp_path / "target"
    target.mkdir()
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    try:
        (target / "node_modules").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are not permitted in this environment")

    assert link_node_modules(str(run_dir), str(target)) is None
    assert not (run_dir / "node_modules").exists()
