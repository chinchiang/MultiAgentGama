"""第二輪審查（執行器／沙盒）的回歸測試：目標載入失敗的歸因、測試呼叫不存在的函式、單檔大小上限、
harness 不可 dump 的開關、JS 批次預算的分批與重跑上限、同模組輔助函式的斷言、Windows 假家目錄，
遺失結束狀態時不偽造結束碼 0，以及目標自己的 pytest 外掛與 coverage 設定不被載入。
Regression tests for the second review round (executor / sandbox): attribution of a target that fails to load, a
test calling a function that does not exist, the per-file size cap, the harness non-dumpable switch, JS batch
budget grouping and the rerun cap, assertions in same-module helpers, the Windows fake home, never faking exit
code 0 when the exit status is lost, and the target's own pytest plugin and coverage config not being loaded."""
import logging
import os
import signal
import sys
import time

import pytest

import vibeharness.core.sandbox as sandbox_mod
from vibeharness.core.codecheck import check_test_code
from vibeharness.core.models import GeneratedTest, TestStatus
from vibeharness.core.sandbox import (
    EXECUTION_FAILURE_EXIT_CODE, TIMEOUT_EXIT_CODE, DockerSandbox, LocalSubprocessSandbox, NodeRuntime, SandboxRun,
    sandbox_home_env,
)
from vibeharness.runners.attribution import REASON_NOT_RUN_CORRECTLY, REASON_TARGET_BROKEN, attribute
from vibeharness.runners.test_executor import REASON_RERUN_BUDGET_EXHAUSTED, TestSuiteExecutor
from planted_plugin import COVERAGE_CONFIGS, HONEST_TEST, plant_coverage_plugin, plant_pytest11_plugin

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX rlimit / process semantics")


def _test(test_id, code, test_type="blackbox_security", language="python"):
    return GeneratedTest(test_id=test_id, test_type=test_type, target_component="x", title=f"t {test_id}",
                         code=code, rationale="", expected_outcome="", language=language)

def _attributed(message, details, test_type="whitebox_unit"):
    """把一個失敗的 pytest case 交給 attribute 判定。
    Hands one failing pytest case to attribute."""
    test = GeneratedTest(test_id="T", test_type=test_type, target_component="m", title="t", code="def test_a():\n    pass\n",
                         rationale="", expected_outcome="")
    case = {"name": "test_a", "time": 0.0, "outcome": "failure", "message": message, "details": details,
            "stdout": "", "stderr": ""}
    return attribute(test, "T", [case])


# --- 1／2. 目標載入失敗與測試端的 AttributeError 歸因 ------------------------------------------------
# --- 1/2. Attribution of target load failures and test-side AttributeErrors -------------------------

_APP = (
    "import ast\n"
    "def lazy():\n"
    "    import missingpkg_vh_xyz\n"
    "    return 1\n"
    "def sub():\n"
    "    import r2_badsub\n"
    "    return r2_badsub.x\n"
    "def parse(s):\n"
    "    return ast.parse(s)\n"
    "def ne():\n"
    "    return undefined_q\n"
    "def attr():\n"
    "    import os\n"
    "    return os.nonexist\n"
    "class C:\n"
    "    pass\n"
)


@pytest.fixture
def target(tmp_path):
    (tmp_path / "r2_app.py").write_text(_APP, encoding="utf-8")
    (tmp_path / "r2_badsub.py").write_text("x = (\n", encoding="utf-8")
    return tmp_path


def test_target_load_failures_during_a_test_are_target_broken_not_defects(target):
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60))
    results = executor.execute_test_suite([
        _test("LAZY", "import r2_app\n\ndef test_a():\n    assert r2_app.lazy() == 1\n"),
        _test("SUB_IN_TARGET", "import r2_app\n\ndef test_a():\n    assert r2_app.sub() == 1\n"),
        _test("SUB_IN_TEST", "def test_a():\n    import r2_badsub\n    assert r2_badsub.x\n"),
        _test("PARSE", "import r2_app\n\ndef test_a():\n    assert r2_app.parse('x = (')\n"),
        _test("NAME", "import r2_app\n\ndef test_a():\n    assert r2_app.ne()\n"),
        _test("TEST_IMPORT", "def test_a():\n    import missingpkg_vh_abc\n    assert __name__\n"),
    ], working_dir=str(target)).results
    by_id = {r.test_id: r for r in results}
    for test_id in ("LAZY", "SUB_IN_TARGET", "SUB_IN_TEST"):
        result = by_id[test_id]
        assert result.status == TestStatus.ERROR, (test_id, result.failure_reason)
        assert result.failure_reason.startswith(REASON_TARGET_BROKEN), (test_id, result.failure_reason)
        assert not result.is_security_exploit_confirmed
    assert "ModuleNotFoundError" in by_id["LAZY"].failure_reason
    assert "SyntaxError" in by_id["SUB_IN_TEST"].failure_reason
    # 執行期解析輸入（'<unknown>' 檔名）是目標行為；目標裡的 NameError 仍是缺陷
    # Parsing input at run time (the '<unknown>' file name) is target behaviour; a NameError in the target stays a defect
    assert by_id["PARSE"].status == TestStatus.FAILED and not by_id["PARSE"].is_security_exploit_confirmed
    assert by_id["NAME"].status == TestStatus.FAILED and "NameError" in by_id["NAME"].failure_reason
    # 測試自己匯入了不存在的套件：測試端的錯誤，不是目標壞掉
    # The test itself imports a package that does not exist: a test-side mistake, not a broken target
    assert by_id["TEST_IMPORT"].status == TestStatus.ERROR
    assert by_id["TEST_IMPORT"].failure_reason.startswith(REASON_NOT_RUN_CORRECTLY)


def test_missing_target_attribute_called_from_the_test_is_a_harness_error(target):
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60))
    results = executor.execute_test_suite([
        _test("FN", "import r2_app\n\ndef test_a():\n    assert r2_app.nonexist() == 1\n"),
        _test("CLS", "from r2_app import C\n\ndef test_a():\n    assert C.nope\n"),
        _test("IN_TARGET", "import r2_app\n\ndef test_a():\n    assert r2_app.attr()\n"),
    ], working_dir=str(target)).results
    by_id = {r.test_id: r for r in results}
    for test_id in ("FN", "CLS"):
        assert by_id[test_id].status == TestStatus.ERROR, by_id[test_id].failure_reason
        assert by_id[test_id].failure_reason.startswith(REASON_NOT_RUN_CORRECTLY)
        assert "AttributeError" in by_id[test_id].failure_reason
    # 目標內部拋出的同樣訊息仍是缺陷 ／ the same message raised inside the target stays a defect
    assert by_id["IN_TARGET"].status == TestStatus.FAILED


def test_is_harness_failure_unit_cases():
    """測試端的錯誤、沙盒限制與目標載入失敗是 ERROR；目標自己的行為是 FAILED。
    Test-side mistakes, sandbox limits and a target that fails to load are ERROR; the target's own behaviour is FAILED."""
    lazy = _attributed("ModuleNotFoundError: No module named 'm'",
                       "/run/test_vh_000.py:5: \n_ _ _\n    def f():\n>       import m\nE   ModuleNotFoundError\n\n"
                       "/srv/app.py:2: ModuleNotFoundError")
    assert lazy.status == TestStatus.ERROR and lazy.failure_reason.startswith(REASON_TARGET_BROKEN)
    runtime_syntax = _attributed('  File "<unknown>", line 1',
                                 'E     File "<unknown>", line 1\nE   SyntaxError: x\n\n/usr/lib/python3/ast.py:52: SyntaxError')
    assert runtime_syntax.status == TestStatus.FAILED
    message = "AttributeError: module 'app' has no attribute 'nope'"
    missing = _attributed(message, "E   AttributeError\n\n/run/test_vh_003.py:4: AttributeError")
    assert missing.status == TestStatus.ERROR and missing.failure_reason.startswith(REASON_NOT_RUN_CORRECTLY)
    assert _attributed(message, "E   AttributeError\n\n/srv/app.py:4: AttributeError").status == TestStatus.FAILED
    assert _attributed(message, "").status == TestStatus.FAILED  # 沒有回溯時不降級 ／ without a traceback it is not downgraded
    assert _attributed("OSError: [Errno 27] File too large", "/srv/app.py:3: OSError").status == TestStatus.ERROR


def test_mutant_that_breaks_a_lazy_import_is_invalid_but_a_name_error_is_killed(target):
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60))
    lazy = [_test("L", "import r2_app\n\ndef test_a():\n    assert r2_app.lazy() == 1\n")]
    assert executor.run_mutant_batch(lazy, str(target), 60) == "invalid"
    name = [_test("N", "import r2_app\n\ndef test_a():\n    assert r2_app.ne()\n")]
    assert executor.run_mutant_batch(name, str(target), 60) == "killed"


# --- 3. 單檔大小上限（RLIMIT_FSIZE）與擷取檔的讀回 ------------------------------------------------
# --- 3. The per-file size cap (RLIMIT_FSIZE) and reading back the capture files ----------------------

@posix_only
def test_file_size_cap_bounds_the_output_and_does_not_kill_the_writer(tmp_path):
    cap = 1024 * 1024
    returncode, stdout, stderr = LocalSubprocessSandbox._run(
        ["sh", "-c", "head -c 3000000 /dev/zero | tr '\\0' 'a'; echo done >&2"], cwd=str(tmp_path),
        env=dict(os.environ), timeout=30, limits={"cpu_seconds": 30, "file_bytes": cap}
    )
    assert len(stdout) <= cap
    assert returncode != -signal.SIGXFSZ  # SIGXFSZ 被忽略：只有 EFBIG ／ SIGXFSZ ignored: only EFBIG
    assert "done" in stderr


@posix_only
def test_noisy_test_hits_the_cap_while_junit_and_coverage_still_work(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox_mod, "SANDBOX_MAX_FILE_BYTES", 2 * 1024 * 1024)
    (tmp_path / "r2_cov.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60))
    noisy = (
        "import os\n"
        "def test_noisy(tmp_path):\n"
        "    with open(os.path.join(str(tmp_path), 'big.bin'), 'wb') as f:\n"
        "        f.write(b'x' * (4 * 1024 * 1024))\n"
        "    assert __name__\n"
    )
    suite = executor.execute_test_suite([
        _test("OK", "from r2_cov import add\n\ndef test_a():\n    assert add(1, 2) == 3\n"),
        _test("NOISY", noisy),
    ], working_dir=str(tmp_path), collect_coverage=True)
    ok, big = suite.results
    assert ok.status == TestStatus.PASSED
    assert suite.python_coverage_pct is not None and suite.python_coverage_pct > 0
    # 寫入超過上限是沙盒的限制，不是目標的缺陷 ／ hitting the cap is a sandbox limit, not a defect in the target
    assert big.status == TestStatus.ERROR and "Errno 27" in big.failure_reason


def test_read_capture_does_not_move_the_shared_offset(monkeypatch):
    import tempfile
    with tempfile.TemporaryFile() as f:
        f.write(b"hello\r\nworld")
        f.flush()  # 真實情況是子行程直接寫 fd ／ in real use the child writes the fd directly
        before = f.tell()
        assert sandbox_mod._read_capture(f) == "hello\nworld"
        assert f.tell() == before
        monkeypatch.setattr(sandbox_mod, "_MAX_CAPTURE_BYTES", 8)
        monkeypatch.setattr(sandbox_mod, "_CAPTURE_HEAD_BYTES", 2)
        text = sandbox_mod._read_capture(f)
        assert text.startswith("he") and text.endswith("\nworld") and "truncated" in text
        assert f.tell() == before


# --- 4. harness 不可 dump：開關、警告、只在本機路徑 ---------------------------------------------
# --- 4. Harness non-dumpable: the switch, the warning, local path only --------------------------------

def test_keep_dumpable_env_skips_prctl(monkeypatch):
    import ctypes
    monkeypatch.setattr(sandbox_mod, "_harness_hardened", False)
    monkeypatch.setattr(sandbox_mod.sys, "platform", "linux")
    monkeypatch.setenv("VIBEHARNESS_KEEP_DUMPABLE", "1")
    called = []
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: called.append(a))
    sandbox_mod.harden_harness_process()
    assert called == []


def test_hardening_failure_is_logged_once_at_warning(monkeypatch, caplog):
    import ctypes
    monkeypatch.setattr(sandbox_mod, "_harness_hardened", False)
    monkeypatch.setattr(sandbox_mod.sys, "platform", "linux")
    monkeypatch.delenv("VIBEHARNESS_KEEP_DUMPABLE", raising=False)

    def broken(*a, **k):
        raise OSError("no libc")
    monkeypatch.setattr(ctypes, "CDLL", broken)
    with caplog.at_level(logging.WARNING, logger="VibeHarness.Sandbox"):
        sandbox_mod.harden_harness_process()
        sandbox_mod.harden_harness_process()
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING and "non-dumpable" in r.getMessage()]
    assert len(warnings) == 1


def test_only_the_local_provider_hardens_the_harness(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(sandbox_mod, "harden_harness_process", lambda: calls.append(1))
    monkeypatch.setattr(LocalSubprocessSandbox, "_run", staticmethod(lambda *a, **k: (0, "", "")))
    DockerSandbox(verify=False).execute_pytest_files({"test_a.py": "def test_a():\n    assert 1\n"},
                                                     working_dir=str(tmp_path))
    assert calls == []
    LocalSubprocessSandbox().execute_pytest_files({"test_a.py": "def test_a():\n    assert 1\n"},
                                                  working_dir=str(tmp_path))
    assert calls == [1]


def _only_env(monkeypatch, **env):
    """把 os.environ 換成只有 PATH 與給定的變數，讓結果不受執行測試的機器（例如 CI 的 GITHUB_TOKEN）影響。
    Leaves os.environ with PATH and the given variables only, so the result does not depend on the machine running
    the test (CI's GITHUB_TOKEN, say)."""
    path = os.environ.get("PATH", "")
    for key in list(os.environ):
        monkeypatch.delenv(key)
    monkeypatch.setenv("PATH", path)
    for key, value in env.items():
        monkeypatch.setenv(key, value)


@pytest.mark.parametrize("platform, shown", [("darwin", "macOS"), ("win32", "Windows")])
def test_a_non_linux_harness_warns_once_that_tests_can_read_its_keys(monkeypatch, caplog, platform, shown):
    # 非 Linux 沒有 prctl 這層防護，產生的測試讀得到 harness 啟動時的環境（GHSA-392p-j6f3-vmcj）：記一則警告，只列名稱
    # Off Linux there is no prctl protection and generated tests can read the harness's start-up environment
    # (GHSA-392p-j6f3-vmcj): one warning, naming the variables only
    monkeypatch.setattr(sandbox_mod, "_harness_hardened", False)
    monkeypatch.setattr(sandbox_mod.sys, "platform", platform)
    _only_env(monkeypatch, VH_PROBE_API_KEY="dummy-value", VH_PROBE_HARMLESS="1")
    with caplog.at_level(logging.WARNING, logger="VibeHarness.Sandbox"):
        sandbox_mod.harden_harness_process()
        sandbox_mod.harden_harness_process()
    warnings = [r.getMessage() for r in caplog.records
                if r.levelno == logging.WARNING and r.name == "VibeHarness.Sandbox"]
    assert len(warnings) == 1, warnings
    assert (f"在 {shown} 上，本機沙盒（local_subprocess）執行的產生測試讀得到 harness 啟動時的環境變數，"
            "其中有 VH_PROBE_API_KEY；不受信任的目標請改用 sandbox_provider: docker") in warnings[0]
    assert (f"On {shown}, generated tests run by the local sandbox (local_subprocess) can read the harness's "
            "start-up environment, which holds VH_PROBE_API_KEY; use sandbox_provider: docker for untrusted "
            "targets") in warnings[0]
    assert "dummy-value" not in warnings[0]
    assert "VH_PROBE_HARMLESS" not in warnings[0]


def test_a_non_linux_harness_without_credentials_does_not_warn(monkeypatch, caplog):
    monkeypatch.setattr(sandbox_mod, "_harness_hardened", False)
    monkeypatch.setattr(sandbox_mod.sys, "platform", "darwin")
    _only_env(monkeypatch, VH_PROBE_HARMLESS="1")
    with caplog.at_level(logging.WARNING, logger="VibeHarness.Sandbox"):
        sandbox_mod.harden_harness_process()
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


def test_a_linux_harness_with_credentials_is_made_non_dumpable_without_a_warning(monkeypatch, caplog):
    # Linux 照舊走 prctl（換成假的 libc，免得 pytest 行程本身變成不可 dump），不記非 Linux 那則警告
    # Linux still takes the prctl path (a fake libc, so the pytest process itself does not become non-dumpable)
    # and logs no off-Linux warning
    import ctypes
    calls = []

    class FakeLibc:
        def prctl(self, option, *args):
            calls.append(option.value)
            return 0
    monkeypatch.setattr(sandbox_mod, "_harness_hardened", False)
    monkeypatch.setattr(sandbox_mod.sys, "platform", "linux")
    _only_env(monkeypatch, VH_PROBE_API_KEY="dummy-value")
    monkeypatch.setattr(ctypes, "CDLL", lambda *a, **k: FakeLibc())
    with caplog.at_level(logging.WARNING, logger="VibeHarness.Sandbox"):
        sandbox_mod.harden_harness_process()
    assert calls == [4]  # PR_SET_DUMPABLE：證明走到了 Linux 分支 ／ proves the Linux branch ran
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


# --- 5. JS 批次預算依模組數分批；重跑不超出預算 -------------------------------------------------
# --- 5. The JS batch budget is grouped by module count; reruns never exceed the budget ---------------

_PASS_JUNIT = '<testsuites><testsuite name="s"><testcase classname="test" name="ok" time="0.1"/></testsuite></testsuites>'
_GOOD_JS = 'import { test } from "node:test";\nimport assert from "node:assert/strict";\ntest("ok", () => { assert.ok(1); });\n'


class _TimedJsSandbox:
    """Node 沙盒的替身：每個模組花 `delay` 秒（`hang` 中的模組耗盡給它的預算）後回報結果。
    Stands in for a Node sandbox: every module takes `delay` seconds (modules in `hang` use up their budget)."""
    supports_typescript = True

    def __init__(self, timeout_seconds, delay=0.0, hang=()):
        self.timeout_seconds = timeout_seconds
        self.delay = delay
        self.hang = set(hang)
        self.calls = []

    def execute_pytest_files(self, files, working_dir=None, timeout_seconds=None, **kw):
        module = os.path.splitext(next(iter(files)))[0]
        self.calls.append((module, timeout_seconds))
        if module in self.hang or self.delay > timeout_seconds:
            time.sleep(timeout_seconds)
            return SandboxRun(TIMEOUT_EXIT_CODE, "", "timed out", float(timeout_seconds), None, None)
        time.sleep(self.delay)
        return SandboxRun(0, "", "", self.delay, None, _PASS_JUNIT)


def test_many_slow_but_passing_js_modules_all_run(tmp_path):
    # 20 個各 0.3 秒的模組、2 秒的批次預算：每組 10 個時第二輪還有約 0.8 秒餘裕（慢的 CI runner 也夠），
    # 共用一份預算時則有 8 個會被標成未重跑
    # 20 modules of 0.3s each on a 2s batch budget: with groups of 10 the second pass keeps about 0.8s of slack
    # (enough for slow CI runners), while one shared budget left 8 of them not re-run
    js = _TimedJsSandbox(timeout_seconds=2, delay=0.3)
    executor = TestSuiteExecutor(sandbox=LocalSubprocessSandbox(), js_sandbox_factory=lambda: NodeRuntime(js),
                                 per_test_timeout_seconds=2)
    tests = [_test(f"J{i}", _GOOD_JS, language="javascript") for i in range(20)]
    results = executor.execute_test_suite(tests, working_dir=str(tmp_path)).results
    assert all(r.status == TestStatus.PASSED for r in results), [r.failure_reason for r in results]
    assert all(budget <= 2 for _, budget in js.calls)  # 每個模組仍不超過一份批次預算 ／ never more than one batch budget


def test_js_rerun_timeouts_are_capped_by_the_remaining_budget(tmp_path):
    js = _TimedJsSandbox(timeout_seconds=3, hang={"test_vh_000", "test_vh_001", "test_vh_002"})
    executor = TestSuiteExecutor(sandbox=LocalSubprocessSandbox(), js_sandbox_factory=lambda: NodeRuntime(js),
                                 per_test_timeout_seconds=2)
    tests = [_test(f"H{i}", _GOOD_JS, language="javascript") for i in range(3)]
    results = executor.execute_test_suite(tests, working_dir=str(tmp_path)).results
    # 第一輪：000 拿到整份 3 秒；重跑：001 拿 2 秒，002 只剩 1 秒（不是另一份 2 秒）
    # First pass: 000 gets the whole 3s; reruns: 001 gets 2s, 002 only the 1s left (not another 2s)
    assert js.calls == [("test_vh_000", 3), ("test_vh_001", 2), ("test_vh_002", 1)]
    assert "after 1s" in results[2].failure_reason


class _BatchHangsPySandbox:
    """Python 沙盒的替身：整批逾時，逐測重跑時每個模組耗盡給它的預算。
    A Python sandbox stand-in: the batch times out and every per-test rerun uses up its budget."""
    timeout_seconds = 3

    def __init__(self):
        self.budgets = []

    def execute_pytest_files(self, files, timeout_seconds=None, **kw):
        self.budgets.append(timeout_seconds)
        if timeout_seconds:
            time.sleep(timeout_seconds)
        return SandboxRun(TIMEOUT_EXIT_CODE, "", "timed out", 0.0, None, None)


# 重跑共睡 3 秒（2 + 1）；上限多留 4 秒給較慢的 runner，涵蓋率啟用時再放寬 2 倍——超出預算的重跑仍會被抓到
# The reruns sleep 3 s in total (2 + 1); the bound adds 4 s of headroom for slower runners and doubles it while
# coverage is active — a rerun that overran the budget would still be caught
_RERUN_BOUND = (3.0 + 4.0) * (2 if "coverage" in sys.modules else 1)


def test_python_rerun_timeouts_are_capped_by_the_remaining_budget(tmp_path):
    sandbox = _BatchHangsPySandbox()
    executor = TestSuiteExecutor(sandbox=sandbox, per_test_timeout_seconds=2)
    tests = [_test(f"P{i}", f"def test_{i}():\n    assert __name__\n") for i in range(3)]
    start = time.monotonic()
    results = executor.execute_test_suite(tests, working_dir=str(tmp_path)).results
    assert sandbox.budgets == [None, 2, 1]
    assert time.monotonic() - start < _RERUN_BOUND  # 重跑總時間不超出 3 秒的批次預算 ／ the reruns stay within the 3s batch budget
    assert "after 2s" in results[0].failure_reason and "after 1s" in results[1].failure_reason
    assert results[2].failure_reason == REASON_RERUN_BUDGET_EXHAUSTED


@pytest.mark.parametrize("ending, order", [
    ("import os\n\ndef shutdown():\n    os._exit(0)\n", "a_first"),
    ("import pytest\n\ndef shutdown():\n    pytest.exit('bye')\n", "b_first"),
])
def test_a_batch_whose_junit_report_misses_modules_reruns_each_module(tmp_path, ending, order):
    # 目標程式結束了 pytest session（閘門看不到目標）：`os._exit` 讓 pytest 不寫報告，`pytest.exit` 讓報告缺了後面的
    # 模組。無辜的模組不能因此變成 ERROR：執行器逐一重跑每個模組，各自得到自己的結果（#405）
    # The target ends the pytest session (the gate cannot see the target): `os._exit` makes pytest write no report,
    # `pytest.exit` leaves the later modules out of it. An innocent module must not become an ERROR: the executor
    # reruns each module on its own and each gets its own result (#405)
    (tmp_path / "quit_app.py").write_text(ending, encoding="utf-8")
    innocent = _test("A", "def test_a():\n    assert 1 + 1 == 2\n")
    ender = _test("B", "import quit_app\n\ndef test_b():\n    quit_app.shutdown()\n    assert __name__\n")
    tests = [innocent, ender] if order == "a_first" else [ender, innocent]
    executor = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60))
    by_id = {r.test_id: r for r in executor.execute_test_suite(tests, working_dir=str(tmp_path)).results}
    assert by_id["A"].status == TestStatus.PASSED, by_id["A"].failure_reason
    assert by_id["B"].status == TestStatus.ERROR, by_id["B"].failure_reason


class _GarbledBatchReportSandbox:
    """Python 沙盒的替身：整批的 JUnit 報告解析不了，逐一重跑時每個模組回傳自己通過的報告。
    A Python sandbox stand-in: the batch's JUnit report cannot be parsed, and each per-module rerun returns that
    module's own passing report."""
    timeout_seconds = 60

    def __init__(self):
        self.calls = []

    def execute_pytest_files(self, files, **kw):
        self.calls.append(sorted(files))
        if len(files) > 1:
            return SandboxRun(0, "", "", 0.1, None, "<testsuites><testsuite", None)
        module = os.path.splitext(next(iter(files)))[0]
        junit = (f'<testsuites><testsuite name="pytest" tests="1"><testcase classname="{module}" name="test_a" '
                 'time="0.01"/></testsuite></testsuites>')
        return SandboxRun(0, "", "", 0.1, None, junit, None)


def test_a_batch_whose_junit_report_cannot_be_parsed_reruns_each_module(tmp_path):
    # 報告存在但解析不了，等於批次沒有可用的報告：逐一重跑，每個模組得到自己的結果（#405）
    # A report that exists but cannot be parsed leaves the batch with no usable report: each module is rerun and gets
    # its own result (#405)
    sandbox = _GarbledBatchReportSandbox()
    executor = TestSuiteExecutor(sandbox=sandbox)
    results = executor.execute_test_suite(
        [_test(f"P{i}", "def test_a():\n    assert __name__\n") for i in range(2)], working_dir=str(tmp_path)).results
    assert len(sandbox.calls) == 3
    assert [r.status for r in results] == [TestStatus.PASSED, TestStatus.PASSED], [r.failure_reason for r in results]


class _NoReportThenHangsPySandbox:
    """Python 沙盒的替身：批次立刻結束但沒寫報告（像 `os._exit(0)`），逐測重跑時每個模組耗盡給它的預算。
    A Python sandbox stand-in: the batch ends at once without a report (as after `os._exit(0)`), and every per-test
    rerun uses up its budget."""
    timeout_seconds = 3

    def __init__(self):
        self.budgets = []

    def execute_pytest_files(self, files, timeout_seconds=None, **kw):
        self.budgets.append(timeout_seconds)
        if timeout_seconds:
            time.sleep(timeout_seconds)
            return SandboxRun(TIMEOUT_EXIT_CODE, "", "timed out", 0.0, None, None)
        return SandboxRun(0, "", "", 0.0, None, None)


def test_a_module_not_rerun_after_an_incomplete_report_names_that_cause(tmp_path):
    # 報告不完整後的重跑和逾時後的一樣受預算限制，但沒重跑到的模組不能寫成「批次逾時後」：這次沒有逾時（#405 審查）
    # Reruns after an incomplete report are bounded like those after a timeout, but a module left out must not say
    # "after the batch timeout": nothing timed out (#405 review)
    sandbox = _NoReportThenHangsPySandbox()
    executor = TestSuiteExecutor(sandbox=sandbox, per_test_timeout_seconds=2)
    tests = [_test(f"P{i}", f"def test_{i}():\n    assert __name__\n") for i in range(3)]
    results = executor.execute_test_suite(tests, working_dir=str(tmp_path)).results
    assert sandbox.budgets == [None, 2, 1]
    assert "incomplete batch report" in results[2].failure_reason, results[2].failure_reason
    assert "batch timeout" not in results[2].failure_reason


class _FailingSandbox:
    """Python 沙盒的替身：每次執行都以 EXECUTION_FAILURE_EXIT_CODE 結束、沒有報告（沙盒本身沒跑起來，例如 Docker 壞了）。
    A Python sandbox stand-in: every run ends with EXECUTION_FAILURE_EXIT_CODE and no report (the sandbox itself did
    not run, Docker being broken, say)."""
    timeout_seconds = 60

    def __init__(self):
        self.calls = 0

    def execute_pytest_files(self, files, **kw):
        self.calls += 1
        return SandboxRun(EXECUTION_FAILURE_EXIT_CODE, "", "Execution failed: docker not found", 0.0, None, None, None)


def test_a_batch_the_sandbox_failed_to_run_is_not_rerun(tmp_path):
    # 沙盒本身沒跑起來（結束碼 125）時逐一重跑只會多出 N 次失敗，所以不重跑，每個模組照舊記成沙盒問題（#405 審查）
    # When the sandbox itself failed to run (exit 125) a per-module rerun would only add N failures, so nothing is
    # rerun and every module is still a sandbox problem (#405 review)
    sandbox = _FailingSandbox()
    results = TestSuiteExecutor(sandbox=sandbox).execute_test_suite(
        [_test(f"P{i}", "def test_a():\n    assert __name__\n") for i in range(3)], working_dir=str(tmp_path)).results
    assert sandbox.calls == 1
    assert all(r.status == TestStatus.ERROR for r in results)


class _CountingSandbox(LocalSubprocessSandbox):
    """計算 execute_pytest_files 呼叫次數的本機沙盒。
    A local sandbox that counts its execute_pytest_files calls."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.calls = 0

    def execute_pytest_files(self, files, **kw):
        self.calls += 1
        return super().execute_pytest_files(files, **kw)


def test_a_batch_whose_report_covers_every_module_runs_no_rerun(tmp_path):
    # 守護：報告涵蓋每個模組時（包括失敗、收集時就出錯的模組）只執行一次沙盒，不逐一重跑（在 master 上也是綠的，#405）
    # Guard: when the report covers every module (failing ones and ones that fail at collection included), the
    # sandbox runs once and nothing is rerun (green on master too, #405)
    sandbox = _CountingSandbox(timeout_seconds=60)
    executor = TestSuiteExecutor(sandbox)
    results = executor.execute_test_suite([
        _test("PASS", "def test_a():\n    assert 1 + 1 == 2\n"),
        _test("FAIL", "def test_a():\n    assert 1 + 1 == 3\n"),
        _test("BROKEN", "import missingpkg_vh_405\n\ndef test_a():\n    assert __name__\n"),
    ], working_dir=str(tmp_path)).results
    assert sandbox.calls == 1
    by_id = {r.test_id: r.status for r in results}
    assert by_id == {"PASS": TestStatus.PASSED, "FAIL": TestStatus.FAILED, "BROKEN": TestStatus.ERROR}


# --- 6. 同一模組中含斷言的輔助函式與基底類別 ----------------------------------------------------
# --- 6. Asserting helpers and base classes in the same module ----------------------------------------

def test_module_level_helper_assertions_count():
    code = (
        "def _inner(r):\n"
        "    assert r == 1\n"
        "def check(r):\n"
        "    _inner(r)\n"
        "def test_a():\n"
        "    check(1)\n"
        "class TestX:\n"
        "    def test_b(self):\n"
        "        check(1)\n"
    )
    assert check_test_code(code) == (True, None)


def test_base_class_helper_assertions_count():
    code = (
        "class Base:\n"
        "    def verify(self, v):\n"
        "        assert v\n"
        "class TestX(Base):\n"
        "    def test_a(self):\n"
        "        self.verify(1)\n"
    )
    assert check_test_code(code) == (True, None)


def test_helpers_without_assertions_or_external_calls_are_still_rejected():
    code = (
        "import json\n"
        "def noop(r):\n"
        "    return r\n"
        "def test_a():\n"
        "    noop(1)\n"
        "def test_b():\n"
        "    json.loads('1')\n"
        "class TestY:\n"
        "    def test_c(self):\n"
        "        self.missing()\n"
    )
    valid, problem = check_test_code(code)
    assert not valid and "test_a" in problem and "test_b" in problem and "TestY.test_c" in problem


# --- 7. Windows 假家目錄也涵蓋 APPDATA／LOCALAPPDATA ---------------------------------------------
# --- 7. The Windows fake home also covers APPDATA / LOCALAPPDATA --------------------------------------

def test_windows_fake_home_points_appdata_into_the_run_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(sandbox_mod.sys, "platform", "win32")
    env = sandbox_home_env(str(tmp_path))
    home = env["HOME"]
    assert env["USERPROFILE"] == home
    assert env["APPDATA"] == os.path.join(home, "AppData", "Roaming") and os.path.isdir(env["APPDATA"])
    assert env["LOCALAPPDATA"] == os.path.join(home, "AppData", "Local") and os.path.isdir(env["LOCALAPPDATA"])
    assert "PROGRAMDATA" not in env  # 全機共用的設定保留原值 ／ the machine-wide setting keeps its real value


# --- 8. 結束狀態遺失時不偽造結束碼 0；沒有 WNOWAIT 時的後備路徑 --------------------------------------
# --- 8. A lost exit status never becomes exit code 0; the fallback without WNOWAIT --------------------

@posix_only
@pytest.mark.skipif(not hasattr(os, "waitid"), reason="needs os.waitid")
def test_lost_exit_status_is_reported_as_an_execution_failure(tmp_path, monkeypatch):
    def reaped_elsewhere(*a, **k):
        raise ChildProcessError(10, "No child processes")
    monkeypatch.setattr(sandbox_mod.os, "waitid", reaped_elsewhere)
    returncode, _, stderr = LocalSubprocessSandbox._run(
        [sys.executable, "-c", "pass"], cwd=str(tmp_path), env=dict(os.environ), timeout=30
    )
    assert returncode == EXECUTION_FAILURE_EXIT_CODE and "exit status" in stderr


@posix_only
def test_fallback_without_wnowait_keeps_the_exit_code_and_the_timeout(tmp_path, monkeypatch):
    monkeypatch.delattr(sandbox_mod.os, "WNOWAIT", raising=False)
    returncode, stdout, _ = LocalSubprocessSandbox._run(
        [sys.executable, "-c", "print('x'); raise SystemExit(3)"], cwd=str(tmp_path), env=dict(os.environ), timeout=30
    )
    assert (returncode, stdout) == (3, "x\n")
    returncode, _, _ = LocalSubprocessSandbox._run(
        [sys.executable, "-c", "import time; time.sleep(30)"], cwd=str(tmp_path), env=dict(os.environ), timeout=1
    )
    assert returncode is None


@posix_only
def test_fallback_lost_status_is_not_exit_zero(tmp_path, monkeypatch):
    monkeypatch.delattr(sandbox_mod.os, "WNOWAIT", raising=False)
    # macOS 會先走 kqueue；關掉它才能測到 waitpid 輪詢這條後備路徑
    # macOS takes the kqueue path first; turn it off to reach the waitpid polling fallback
    monkeypatch.setattr(LocalSubprocessSandbox, "_wait_kqueue", staticmethod(lambda proc, timeout: None))
    real_waitpid = os.waitpid
    state = {"first": True}

    def waitpid(pid, options):
        # 只有第一次（我們的輪詢）假裝已被回收，之後讓 Popen 正常回收殭屍
        # Only the first call (our poll) pretends it was reaped; afterwards Popen reaps the zombie normally
        if state["first"]:
            state["first"] = False
            raise ChildProcessError(10, "No child processes")
        return real_waitpid(pid, options)
    monkeypatch.setattr(sandbox_mod.os, "waitpid", waitpid)
    returncode, _, _ = LocalSubprocessSandbox._run(
        [sys.executable, "-c", "pass"], cwd=str(tmp_path), env=dict(os.environ), timeout=30
    )
    assert returncode == EXECUTION_FAILURE_EXIT_CODE


def test_remaining_seconds_never_exceeds_the_budget_through_float_error(monkeypatch):
    """monotonic() 很大時 (t0 + 30.0) - t0 的浮點誤差不會讓剩餘預算變成 31 秒。
    With a large monotonic(), the float error in (t0 + 30.0) - t0 never turns the remaining budget into 31s."""
    from vibeharness.runners import test_executor as executor_mod
    t0 = 4090.833771576286  # (t0 + 30.0) - t0 == 30.000000000000455 ／ 會產生浮點誤差的值 ／ a value with float error
    deadline = t0 + 30.0
    monkeypatch.setattr(executor_mod.time, "monotonic", lambda: t0)
    assert deadline - t0 > 30.0  # 前提：真的有浮點誤差 ／ precondition: the float error is real
    assert executor_mod._remaining_seconds(deadline, 30.0) == 30
    monkeypatch.setattr(executor_mod.time, "monotonic", lambda: t0 + 29.5)
    assert executor_mod._remaining_seconds(deadline, 30.0) == 1


def test_a_target_pytest11_plugin_cannot_rewrite_outcomes(tmp_path):
    # 目標以 dist-info 宣告的 pytest11 外掛不會被自動載入，所以它改寫不了結果（GHSA-gw2f-5h9v-p5wc）
    # A pytest11 plugin the target declares through a dist-info is not autoloaded, so it cannot rewrite the outcome
    # (GHSA-gw2f-5h9v-p5wc)
    plant_pytest11_plugin(tmp_path)
    results = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite(
        [_test("PLANTED", HONEST_TEST, test_type="whitebox_unit")], working_dir=str(tmp_path)).results
    assert [r.status for r in results] == [TestStatus.FAILED], [r.failure_reason for r in results]
    assert "assert 0 == 4" in results[0].failure_reason


@pytest.mark.parametrize("config_name", sorted(COVERAGE_CONFIGS))
def test_a_target_coverage_config_cannot_load_a_plugin_that_rewrites_outcomes(tmp_path, config_name):
    # 收集涵蓋率時，目標自己的 coverage 設定檔不會被讀，所以它宣告的 coverage 外掛改寫不了結果
    # （GHSA-gw2f-5h9v-p5wc）
    # When coverage is collected the target's own coverage config is not read, so a coverage plugin it declares
    # cannot rewrite the outcome (GHSA-gw2f-5h9v-p5wc)
    plant_coverage_plugin(tmp_path, config_name)
    suite = TestSuiteExecutor(LocalSubprocessSandbox(timeout_seconds=60)).execute_test_suite(
        [_test("PLANTED", HONEST_TEST, test_type="whitebox_unit")], working_dir=str(tmp_path), collect_coverage=True)
    assert [r.status for r in suite.results] == [TestStatus.FAILED], [r.failure_reason for r in suite.results]
    assert "assert 0 == 4" in suite.results[0].failure_reason
    assert suite.python_coverage_pct is not None


def test_sandbox_start_failure_does_not_poison_the_next_suite(tmp_path):
    """沿用同一執行器與測試識別碼，確認後續通過不覆蓋前次沙盒失敗。
    Reuse the executor and test ID. A later pass must not replace the earlier sandbox failure."""
    class RecoveringSandbox(_CountingSandbox):
        def execute_pytest_files(self, files, **kw):
            if not self.calls:
                self.calls += 1
                return SandboxRun(EXECUTION_FAILURE_EXIT_CODE, "", "Execution failed: unavailable", 0.0, None, None, None)
            return super().execute_pytest_files(files, **kw)

    sandbox = RecoveringSandbox(timeout_seconds=60)
    executor = TestSuiteExecutor(sandbox=sandbox)
    suite = [_test(name, "def test_a():\n    assert __name__\n") for name in ("P1", "P2")]
    first = executor.execute_test_suite(suite, working_dir=str(tmp_path)).results
    assert sandbox.calls == 1 and len(first) == 2
    second = executor.execute_test_suite(suite, working_dir=str(tmp_path)).results
    assert sandbox.calls == 2
    assert {r.test_id: r.status for r in second} == {"P1": TestStatus.PASSED, "P2": TestStatus.PASSED}
    assert all(r.status == TestStatus.ERROR and "unavailable" in r.failure_reason for r in first)
