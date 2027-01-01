import json
import subprocess
import tempfile
import os
import sys
import time
import re
import shutil  # noqa: F401  # 供呼叫端與測試透過 sandbox.shutil 修補 ／ kept for callers and tests patching sandbox.shutil
import signal
import logging
from dataclasses import dataclass
from typing import AbstractSet, Any, Dict, FrozenSet, Optional, Protocol, Sequence, Tuple, List

from vibeharness.core.i18n import bi
from vibeharness.core.jscoverage import JsLineCoverage
from vibeharness.core.untrusted_io import MAX_REPORT_BYTES, read_untrusted_file

logger = logging.getLogger("VibeHarness.Sandbox")

# pytest 執行超過時間預算時回傳的結束碼。
# 124 遵循 GNU timeout 慣例；落在 1..-31 訊號範圍之外的值，絕不會與
# 因訊號而死亡的測試行程混淆（例如 SIGHUP 對應到 returncode -1）。
# Exit code returned when the pytest run exceeds its time budget.
# 124 follows GNU timeout convention; values outside the 1..-31 signal range can never be
# confused with a test process that died from a signal (e.g. SIGHUP maps to returncode -1).
TIMEOUT_EXIT_CODE = 124
# 沙盒本身無法執行測試時回傳的結束碼（例如 broken pipe、OSError）
# Exit code returned when the sandbox itself failed to run the tests (e.g. broken pipe, OSError)
EXECUTION_FAILURE_EXIT_CODE = 125

# 砍掉行程群組後最多等多久讓主行程被回收。輸出寫進暫存檔，所以已 daemon 化到
# 新 session、在砍殺後存活的孫行程不會讓 harness 卡住；這只是回收主行程的上限。
# How long to wait for the main process to be reaped after its group was killed. Output goes to temp
# files, so a grandchild that daemonized into a new session and survives the kill cannot hang the
# harness; this only caps reaping the main process.
_POST_KILL_DRAIN_SECONDS = 5.0

# 會轉送給產生的測試程式碼的環境變數。其他所有變數（API 金鑰、雲端
# 憑證、權杖）都會被扣住，因為產生的測試是不受信任的模型輸出。
# Environment variables forwarded to generated test code. Everything else (API keys, cloud
# credentials, tokens) is withheld, because generated tests are untrusted model output.
_SAFE_ENV_VARS = {
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "OS",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
    "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
    "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",  # Windows 的使用者 site-packages 位於 APPDATA 底下 ／ Windows user site-packages live under APPDATA
    "LANG", "LANGUAGE", "TZ", "TERM",
    "VIRTUAL_ENV", "CONDA_PREFIX", "PYTHONHOME", "PYTHONPATH", "PYTHONIOENCODING", "PYTHONUTF8",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
}


class SandboxUnavailableError(RuntimeError):
    """設定的沙盒無法在這台機器上執行（例如缺少 Docker 或其映像檔）。
    The configured sandbox cannot run on this machine (e.g. Docker or its image is missing)."""


REASON_JS_COVERAGE_UNSUPPORTED = bi("這個 JS/TS 沙盒不收集行涵蓋率", "this JS/TS sandbox does not collect line coverage")


@dataclass(frozen=True)
class SandboxRun:
    """一次沙盒執行的結果。`exit_code` 可能是 TIMEOUT_EXIT_CODE 或 EXECUTION_FAILURE_EXIT_CODE；`coverage_pct` 與
    `js_coverage` 只有 collect_coverage 時才有值；`junit_xml` 是讀回的 JUnit 報告文字，沒有報告時為 None。
    The outcome of one sandbox run. `exit_code` may be TIMEOUT_EXIT_CODE or EXECUTION_FAILURE_EXIT_CODE; `coverage_pct`
    and `js_coverage` are only set with collect_coverage; `junit_xml` is the JUnit report text read back, else None."""
    exit_code: int
    stdout: str
    stderr: str
    duration: float
    coverage_pct: Optional[float] = None
    junit_xml: Optional[str] = None
    js_coverage: Optional[JsLineCoverage] = None
    # 有 support_files 時讀回的 import 記錄檔（IMPORT_RECORD_NAME，#375） ／ the import record read back when support_files
    # were given (IMPORT_RECORD_NAME, #375)
    import_record: Optional[str] = None


# harness 的 conftest 在執行目錄寫下的 import 記錄（#375） ／ the import record the harness conftest writes in the run directory (#375)
IMPORT_RECORD_NAME = "vh_import_record.txt"


class Sandbox(Protocol):
    """執行器與沙盒之間的接縫。`timeout_seconds` 是一個批次的預算；`supports_typescript` 與 `js_coverage_problem`
    只對執行 JS/TS 的沙盒有意義（LocalSubprocessSandbox 提供預設值：可以執行、不收集涵蓋率）。
    The seam between the executor and the sandboxes. `timeout_seconds` is one batch's budget; `supports_typescript` and
    `js_coverage_problem` only matter for a sandbox that runs JS/TS (LocalSubprocessSandbox provides the defaults: it
    can run them, and collects no coverage)."""

    timeout_seconds: int
    supports_typescript: bool

    def js_coverage_problem(self) -> Optional[str]: ...

    # 執行測試的 Python 啟動時載入、目標模組可能取代的模組；None 表示量不到（見 startup_imported_modules）
    # The modules the Python running the tests loads at start-up, which a target module may replace; None when they
    # cannot be measured (see startup_imported_modules)
    def startup_modules(self) -> Optional[FrozenSet[str]]: ...

    # JS/TS 逐行涵蓋率透過回傳值 SandboxRun.js_coverage 傳回 ／ JS/TS per-line coverage is returned on SandboxRun.js_coverage
    def execute_pytest_files(
        self,
        files: Dict[str, str],
        custom_env: Optional[Dict[str, str]] = None,
        working_dir: Optional[str] = None,
        collect_coverage: bool = False,
        coverage_target: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        support_files: Optional[Dict[str, str]] = None,
    ) -> SandboxRun: ...


# custom_env 中無論大小寫怎麼拼都絕不轉送的鍵：
# 憑證（允許清單已擋住主機的機密，但呼叫端可能自己傳入），
# 以及產生的測試可能濫用、在 import 時逃逸到 shell 的注入途徑。
# Keys in custom_env that are never forwarded, however they are spelled (uppercase or not):
# credentials (the allowlist already keeps host secrets out, but callers could pass their own)
# and injection vectors a generated test could abuse to escape into a shell on import.
# 憑證名稱（不分大小寫）；harden_harness_process 在非 Linux 上也用它找出 harness 環境裡的憑證
# Credential names (any case); harden_harness_process also uses it off Linux to find the credentials in the
# harness's environment
_CREDENTIAL_NAME = r"API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL"
_CREDENTIAL_NAME_RE = re.compile(_CREDENTIAL_NAME, re.IGNORECASE)
_CUSTOM_ENV_DENY_RE = re.compile(
    r"(" + _CREDENTIAL_NAME + r"|^BASH_ENV$|^ENV$|^LD_PRELOAD$|^LD_LIBRARY_PATH$|^LD_AUDIT$|"
    r"^DYLD_|^PYTHONPATH$|^PYTHONINSPECT$|^PYTHONSTARTUP$|^PYTHONUSERBASE$|^PYTHONHOME$|"
    r"^PYTEST_ADDOPTS$|^PYTEST_PLUGINS$|^NODE_OPTIONS$|^NODE_REPL_EXTERNAL_MODULE$|^NODE_PATH$|^NODE_EXTRA_CA_CERTS$|"
    r"^HTTP_PROXY$|^HTTPS_PROXY$|^ALL_PROXY$|^NO_PROXY$|"
    # 直譯器啟動時就會匯入模組的變數（coverage 的 .pth 讀的 COVERAGE_PROCESS_*、PYTHONWARNINGS 的警告類別），
    # 以及舊版 pytest-cov 的子行程設定 COV_CORE_*（GHSA-gw2f-5h9v-p5wc）
    # Variables that import a module at interpreter start (the COVERAGE_PROCESS_* that coverage's .pth reads, a
    # PYTHONWARNINGS category), and COV_CORE_*, the subprocess settings of older pytest-cov versions
    # (GHSA-gw2f-5h9v-p5wc)
    r"^COVERAGE_PROCESS_|^COV_CORE_|^PYTHONWARNINGS$)",
    re.IGNORECASE,
)


def filter_custom_env(custom_env: Optional[Dict[str, str]]) -> Dict[str, str]:
    """從呼叫端提供的環境變數附加項中，剔除看起來像憑證以及會注入直譯器的鍵。
    Drops credential-looking and interpreter-injection keys from caller-supplied env additions."""
    if not custom_env:
        return {}
    kept, dropped = {}, []
    for key, value in custom_env.items():
        if _CUSTOM_ENV_DENY_RE.search(key):
            dropped.append(key)
        else:
            kept[key] = value
    if dropped:
        logger.warning(bi(f"拒絕把憑證／注入類環境變數轉送進沙盒：{', '.join(sorted(dropped))}",
                          f"Refused to forward credential/injection env vars into the sandbox: {', '.join(sorted(dropped))}"))
    return kept


def apply_custom_env(env: Dict[str, str], custom_env: Optional[Dict[str, str]]) -> None:
    """把過濾後的 custom_env 併入沙盒環境，絕不覆蓋沙盒已設定的鍵（如 HOME、TMPDIR、PATH；不分大小寫，GHSA-xchq-65p5-52fc）。
    Merges filtered custom_env into the sandbox env without overriding keys already set by the sandbox (such as HOME,
    TMPDIR, PATH; case-insensitive, GHSA-xchq-65p5-52fc)."""
    if not custom_env:
        return
    existing = {k.upper() for k in env}
    for key, value in filter_custom_env(custom_env).items():
        if key.upper() not in existing:
            env[key] = value
            existing.add(key.upper())


def build_safe_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """目前環境變數的允許清單副本，再加上 `extra` 覆寫。
    Allowlisted copy of the current environment, plus `extra` overrides."""
    env = {k: v for k, v in os.environ.items() if k.upper() in _SAFE_ENV_VARS or k.upper().startswith("LC_")}
    if extra:
        env.update(extra)
    return env


def sandbox_home_env(run_dir: str) -> Dict[str, str]:
    """讓本機沙盒子行程的家目錄指向每次執行專用的暫存目錄，而不是真正的家目錄，
    以免產生的測試順手讀走 ~/.aws/credentials、~/.netrc、~/.config/... 之類的憑證。
    XDG_* 本來就不在允許清單內，所以會退回這個假家目錄。若真正的使用者 site-packages 存在，
    以 PYTHONUSERBASE 保留它（pytest／pytest-cov 可能是 `pip install --user` 裝的）。
    盡力而為、不是資安邊界：產生的程式碼仍以同一個使用者執行，知道路徑就能讀取真正的家目錄。
    Points the local sandbox child's home at the per-run temp directory instead of the real home, so a
    generated test cannot casually read ~/.aws/credentials, ~/.netrc, ~/.config/... and similar credentials.
    XDG_* are not on the allowlist, so they fall back to this fake home. The real user site-packages is kept
    through PYTHONUSERBASE when it exists (pytest / pytest-cov may have been installed with `pip install --user`).
    Best effort, NOT a security boundary: generated code still runs as the same user and can read the real
    home if it knows the path."""
    home = os.path.join(run_dir, "home")
    os.makedirs(home, exist_ok=True)
    env = {"HOME": home}
    if sys.platform == "win32":
        env["USERPROFILE"] = home
        # Windows 的每使用者設定與憑證快取（gh、Azure CLI、git-credential、瀏覽器設定檔…）放在 APPDATA／LOCALAPPDATA
        # 底下：也指到假家目錄裡（照 Windows 的版面）。真正的使用者 site-packages 已在下面以 PYTHONUSERBASE
        # 保留（它是從 harness 自己真正的 APPDATA 算出來的）。PROGRAMDATA 刻意保留：那是全機共用、非個人的
        # 設定（各使用者都能讀），有些工具鏈需要它，指走反而會讓它們壞掉
        # Windows keeps per-user settings and credential caches (gh, Azure CLI, git-credential, browser profiles...)
        # under APPDATA / LOCALAPPDATA: those point into the fake home too (in the Windows layout). The real user
        # site-packages is still kept through PYTHONUSERBASE below (computed from the harness's own real APPDATA).
        # PROGRAMDATA is deliberately kept: it is machine-wide, not personal, configuration (readable by every
        # user) that some toolchains need, and pointing it away would only break them
        for key, *parts in (("APPDATA", "AppData", "Roaming"), ("LOCALAPPDATA", "AppData", "Local")):
            env[key] = os.path.join(home, *parts)
            os.makedirs(env[key], exist_ok=True)
    try:
        import site
        if site.ENABLE_USER_SITE and os.path.isdir(site.getusersitepackages()):
            env["PYTHONUSERBASE"] = os.environ.get("PYTHONUSERBASE") or site.getuserbase()
    except Exception:
        pass  # site 在嵌入式直譯器中可能不完整；沒有使用者 site 也能執行 ／ site may be incomplete in embedded interpreters; running without a user site is fine
    return env


def sandbox_temp_env(run_dir: str) -> Dict[str, str]:
    """讓本機沙盒子行程的暫存目錄（TMPDIR／TMP／TEMP）落在執行目錄底下的 tmp/。執行目錄在每次執行結束（包括
    逾時被砍掉）後整個刪除，所以被砍掉的行程來不及自己清理的暫存檔也不會留在主機的 /tmp：例如 Node 的
    --experimental-test-coverage 在 os.tmpdir() 建立的 node-coverage-XXXX、pytest 的 tmp_path 基底目錄，以及產生的
    測試自己用 tempfile 建立的檔案。容器沙盒不需要：容器內的 /tmp 是 tmpfs，隨容器一起消失。
    Points the local sandbox child's temp directory (TMPDIR / TMP / TEMP) at tmp/ inside the run directory. The run
    directory is removed after every run (including one killed on a timeout), so temp files a killed process had no
    chance to clean up do not stay behind in the host's /tmp: e.g. the node-coverage-XXXX Node's
    --experimental-test-coverage creates in os.tmpdir(), pytest's tmp_path base directory, and files the generated
    test creates with tempfile. Container sandboxes do not need it: /tmp inside the container is a tmpfs that goes
    away with the container."""
    temp = os.path.join(run_dir, "tmp")
    os.makedirs(temp, exist_ok=True)
    return {"TMPDIR": temp, "TMP": temp, "TEMP": temp}


def _caller_pythonpath() -> List[str]:
    """呼叫端 PYTHONPATH 的各個項目，相對路徑與空白項目一律相對於 VibeHarness 啟動時的工作目錄解析，避免落進目標
    複本（#379）。
    The entries of the caller's PYTHONPATH, relative and empty ones resolved against VibeHarness's cwd, never the
    target copy (#379)."""
    existing = os.environ.get("PYTHONPATH", "")
    if not existing:
        return []
    caller_cwd = os.getcwd()
    return [entry if os.path.isabs(entry) else os.path.abspath(os.path.join(caller_cwd, entry))
            for entry in existing.split(os.pathsep)]


def _without_real_home(env: Dict[str, str]) -> Dict[str, str]:
    """移除仍指向真正家目錄的 Windows 變數（HOMEDRIVE／HOMEPATH 會拼出真正的家目錄）。
    Drops the Windows variables that still spell the real home (HOMEDRIVE / HOMEPATH)."""
    return {k: v for k, v in env.items() if k.upper() not in ("HOMEDRIVE", "HOMEPATH")}


# PR_SET_DUMPABLE 的 prctl 選項編號（linux/prctl.h）
# The prctl option number of PR_SET_DUMPABLE (linux/prctl.h)
_PR_SET_DUMPABLE = 4
_harness_hardened = False
# 設成 1 時 harness 保持可 dump，讓 py-spy／gdb／psutil 之類的除錯工具能附加（代價是同一使用者的
# 產生測試能讀到 /proc/<harness>/environ）；只用於除錯
# Set to 1 to keep the harness dumpable so debuggers such as py-spy / gdb / psutil can attach (at the cost of a
# same-uid generated test being able to read /proc/<harness>/environ); for debugging only
KEEP_DUMPABLE_ENV = "VIBEHARNESS_KEEP_DUMPABLE"
# 警告裡顯示的平台名稱；其他平台照 sys.platform 原樣顯示
# Platform names shown in the warning; other platforms are shown as sys.platform
_PLATFORM_NAMES = {"darwin": "macOS", "win32": "Windows"}


def _warn_readable_start_up_env() -> None:
    """非 Linux 上沒有 prctl 這層防護：同一使用者的產生測試讀得到 harness 啟動時的環境（macOS 的 KERN_PROCARGS2、
    Windows 的行程環境區塊；GHSA-392p-j6f3-vmcj）。環境裡有憑證名稱的變數時記一則 WARNING，只列名稱、絕不列值。
    Off Linux there is no prctl protection: a same-uid generated test can read the harness's start-up environment
    (KERN_PROCARGS2 on macOS, the process environment block on Windows; GHSA-392p-j6f3-vmcj). Logs one WARNING when
    the environment holds variables with credential names, naming them only, never their values."""
    names = sorted(key for key in os.environ if _CREDENTIAL_NAME_RE.search(key))
    if not names:
        return
    shown = _PLATFORM_NAMES.get(sys.platform, sys.platform)
    listed = ", ".join(names)
    logger.warning(bi(
        f"在 {shown} 上，本機沙盒（local_subprocess）執行的產生測試讀得到 harness 啟動時的環境變數，其中有 {listed}；"
        "不受信任的目標請改用 sandbox_provider: docker",
        f"On {shown}, generated tests run by the local sandbox (local_subprocess) can read the harness's start-up "
        f"environment, which holds {listed}; use sandbox_provider: docker for untrusted targets"))


def harden_harness_process() -> None:
    """在啟動本機沙盒子行程之前（只做一次、盡力而為），讓 harness 行程在 Linux 上變成不可 dump
    （prctl(PR_SET_DUMPABLE, 0)）。這會讓 /proc/<harness>/environ、/proc/<harness>/mem 變成 root 擁有，
    同一使用者的產生測試就不能透過 /proc/{os.getppid()}/environ 讀走 harness 啟動時的 API 金鑰——
    清理 os.environ 不會改變 /proc/<pid>/environ，它反映的是行程啟動時的環境。
    副作用：harness 不會產生 core dump，也不能被非 root 的除錯器附加。
    這不是資安邊界：同一使用者的其他行程（例如啟動 harness 的 shell）的 environ 仍然可讀；
    不受信任的目標請用 docker 沙盒。
    Makes the harness process non-dumpable on Linux (prctl(PR_SET_DUMPABLE, 0)), once and best effort,
    before local sandbox children are launched. That makes /proc/<harness>/environ and /proc/<harness>/mem
    root-owned, so a same-uid generated test cannot read the harness's start-up API keys through
    /proc/{os.getppid()}/environ — scrubbing os.environ does not change /proc/<pid>/environ, which reflects
    the environment the process started with.
    Side effects: the harness writes no core dump and a non-root debugger cannot attach to it.
    NOT a security boundary: other same-uid processes (e.g. the shell that launched the harness) keep a
    readable environ; use the docker sandbox for untrusted targets.
    只由本機沙盒的執行路徑呼叫（docker 沙盒的子行程在容器裡，讀不到 harness 的 /proc）；
    設定 VIBEHARNESS_KEEP_DUMPABLE=1 可跳過（除錯用）。失敗時記一次 WARNING。
    非 Linux 上沒有這層防護，改由 _warn_readable_start_up_env 在環境裡有憑證時記一則 WARNING。
    Only called from the local sandbox's run path (a docker sandbox's children live in a container and cannot
    reach the harness's /proc); VIBEHARNESS_KEEP_DUMPABLE=1 skips it (for debugging). A failure is logged once at
    WARNING. Off Linux there is no such protection; _warn_readable_start_up_env logs one WARNING instead when the
    environment holds credentials."""
    global _harness_hardened
    if _harness_hardened:
        return
    _harness_hardened = True
    if not sys.platform.startswith("linux"):
        _warn_readable_start_up_env()
        return
    if os.environ.get(KEEP_DUMPABLE_ENV) == "1":
        logger.info(bi(f"{KEEP_DUMPABLE_ENV}=1：harness 行程保持可 dump（產生的測試可讀到它的 /proc environ）",
                       f"{KEEP_DUMPABLE_ENV}=1: the harness process stays dumpable (generated tests can read its "
                       "/proc environ)"))
        return
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        # prctl 是可變參數函式（int option, unsigned long ...）：明確給 C 型別，不靠 ctypes 預設的 int 轉換
        # prctl is variadic (int option, unsigned long ...): pass explicit C types instead of ctypes' default int
        zero = ctypes.c_ulong(0)
        if libc.prctl(ctypes.c_int(_PR_SET_DUMPABLE), zero, zero, zero, zero) != 0:
            errno = ctypes.get_errno()
            logger.warning(bi(f"prctl(PR_SET_DUMPABLE, 0) 失敗（errno {errno}）；產生的測試可能讀到 harness 的 /proc environ",
                              f"prctl(PR_SET_DUMPABLE, 0) failed (errno {errno}); generated tests may be able to read "
                              "the harness's /proc environ"))
    except Exception as e:  # 沒有 libc／ctypes 的環境：維持原狀 ／ no libc / ctypes: leave things as they are
        logger.warning(bi(f"無法讓 harness 行程變成不可 dump：{e}", f"Could not make the harness process non-dumpable: {e}"))


# 每個輸出串流最多讀回多少位元組；超過時保留開頭與結尾（涵蓋率表格在結尾）
# How many bytes of each output stream are read back at most; beyond that the head and the tail are kept
# (the coverage table is at the end)
_MAX_CAPTURE_BYTES = 16 * 1024 * 1024
_CAPTURE_HEAD_BYTES = 1024 * 1024
# 本機沙盒子行程能寫出的單一檔案大小上限（RLIMIT_FSIZE，POSIX）：擋住一個 print 迴圈把 GB 級的輸出寫進
# tmpfs（等於吃掉主機記憶體）。上限是「每個檔案」的：pytest 的擷取暫存檔、junit.xml、.coverage 與測試自己
# 寫的檔案各自受限，正常的報告（KB～MB 級）遠低於它；比讀回上限 _MAX_CAPTURE_BYTES 大，讀回時的截斷仍照常
# 生效。超過上限的寫入得到 EFBIG（OSError errno 27；SIGXFSZ 在子行程中被忽略，所以行程不會因此被殺）。
# docker 沙盒也用同一個上限：容器以 --ulimit fsize 限制，主機上的 docker CLI 以 RLIMIT_FSIZE 限制（見 OUTPUT_CAP_NOTE）
# The largest single file a local sandbox child may write (RLIMIT_FSIZE, POSIX): stops a print loop from writing
# gigabytes into tmpfs (that is, into host memory). The cap is per file: pytest's capture temp files, junit.xml,
# .coverage and files the test writes are each bounded, and normal reports (KB to MB) are far below it; it is larger
# than the read-back cap _MAX_CAPTURE_BYTES, so the read-back truncation still applies. A write beyond it gets EFBIG
# (OSError errno 27; SIGXFSZ is ignored in the child, so the process is not killed by it). The docker sandbox uses the
# same cap: the container through --ulimit fsize, the docker CLI on the host through RLIMIT_FSIZE (see OUTPUT_CAP_NOTE)
SANDBOX_MAX_FILE_BYTES = 64 * 1024 * 1024
# 擷取到的 stdout／stderr 達到單檔上限時，_run 接在 stderr 最後的說明（POSIX；子行程之後的輸出得到 EFBIG 而被丟棄）。
# docker 沙盒的 docker CLI 也受這個上限約束：它寫不下輸出就先結束了，容器會被移除、結果記成無法正常執行
# The note _run appends at the very end of stderr when the captured stdout / stderr reached the per-file cap (POSIX;
# the child's later output got EFBIG and was dropped). The docker sandbox's docker CLI is bounded by the same cap: it
# quits when it cannot write the output, so the container is removed and the outcome is recorded as not run correctly
OUTPUT_CAP_NOTE = bi("擷取到的輸出達到單檔大小上限，之後的輸出被丟棄（結果可能不完整）",
                     "The captured output reached the per-file size cap and anything after it was dropped "
                     "(the outcome may be incomplete)")


def _read_capture(stream: Any) -> str:
    """讀回暫存檔裡擷取到的輸出（UTF-8、換行正規化成 \\n，與先前文字模式的管線一致）。
    POSIX 上用 os.pread：子行程（以及可能存活的孫行程）與我們共用同一個檔案描述的偏移量，seek 會把它們
    之後的寫入挪到檔案中間，而 pread 完全不動那個偏移量。
    Reads back the output captured in a temp file (UTF-8, newlines normalised to \\n like the former text-mode pipes).
    On POSIX this uses os.pread: the child (and a grandchild that may survive) shares the open file description's
    offset with us, and a seek would move their later writes into the middle of the file, while pread never
    touches that offset."""
    fd = stream.fileno()
    size = os.fstat(fd).st_size

    def read_at(offset: int, length: int) -> bytes:
        if not hasattr(os, "pread"):  # Windows：沒有 pread，也沒有存活的孫行程共用偏移量 ／ Windows: no pread, no surviving grandchild sharing the offset
            stream.seek(offset)
            return stream.read(length)
        chunks = []
        while length > 0:
            chunk = os.pread(fd, length, offset)
            if not chunk:
                break
            chunks.append(chunk)
            offset += len(chunk)
            length -= len(chunk)
        return b"".join(chunks)

    if size > _MAX_CAPTURE_BYTES:
        tail = _MAX_CAPTURE_BYTES - _CAPTURE_HEAD_BYTES
        marker = "\n... " + bi("（輸出過長，已截斷）", "(output too long, truncated)") + " ...\n"
        data = read_at(0, _CAPTURE_HEAD_BYTES) + marker.encode("utf-8") + read_at(size - tail, tail)
    else:
        data = read_at(0, size)
    return data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")


# 測試執行器本身在目標之後才匯入、目標卻排在 sys.path 前面的模組：pytest 與它的相依和外掛（Windows 上還有 colorama，
# GHSA-7w9x-2hhm-qqwp）、涵蓋率，以及 Python 啟動時自動匯入的 sitecustomize／usercustomize。目標頂層有同名模組時，
# 它就取代了執行器，能自己寫出 JUnit 報告
# Modules the test runner imports while the target sits ahead of them on sys.path: pytest with its dependencies and
# plugins (colorama too on Windows, GHSA-7w9x-2hhm-qqwp), coverage, and the sitecustomize / usercustomize Python
# imports at start-up. A top-level module of the same name in the target replaces the runner and can write its own
# JUnit report
RUNNER_MODULES = (
    "pytest", "_pytest", "pluggy", "iniconfig", "packaging", "py", "pygments", "colorama", "coverage", "pytest_cov",
    "hypothesis", "sitecustomize", "usercustomize",
)
# 名稱隨平台而變、所以以前綴比對的執行器模組：涵蓋率執行在啟動時匯入 _sysconfigdata_<平台>（GHSA-7w9x-2hhm-qqwp）
# Runner modules whose name varies by platform, so they are matched by prefix: coverage runs import
# _sysconfigdata_<platform> at start-up (GHSA-7w9x-2hhm-qqwp)
RUNNER_MODULE_PREFIXES = ("_sysconfigdata_",)
# 目標也排在標準函式庫前面，所以頂層與標準函式庫同名的模組，可能在 pytest 與 coverage 的行程裡取代它們之後才匯入的
# 標準函式庫模組，即使沒有任何產生的測試匯入它（GHSA-86c5-866c-99h6）。名稱來自執行 harness 的 Python
# The target also sits ahead of the standard library, so a top-level module named like a standard-library one can
# replace the standard-library module that pytest and coverage import after start-up, even when no generated test
# imports it (GHSA-86c5-866c-99h6). The names come from the Python running the harness
_SHADOWED_NAMES = frozenset(RUNNER_MODULES) | sys.stdlib_module_names
_EXTENSION_SUFFIXES = (".so", ".pyd")


def _is_shadowed_name(name: str, startup_modules: AbstractSet[str] = frozenset()) -> bool:
    """`name` 是否與 RUNNER_MODULES、RUNNER_MODULE_PREFIXES、標準函式庫或 `startup_modules` 裡的模組同名。
    Whether `name` is named like a module in RUNNER_MODULES, RUNNER_MODULE_PREFIXES, the standard library or
    `startup_modules`."""
    return name in _SHADOWED_NAMES or name in startup_modules or name.startswith(RUNNER_MODULE_PREFIXES)


# 量啟動時載入的模組的時間上限：Python 啟動一次通常不到 1 秒，留寬是為了慢的 CI 機器
# The time limit for measuring the modules loaded at start-up: starting Python once usually takes under a second, and
# the slack is for slow CI machines
_STARTUP_PROBE_SECONDS = 30.0
_STARTUP_PROBE_MARK = "VH_STARTUP_MODULES="
# 一段原始碼：把 sys.modules 裡標準函式庫以外、以自己的名稱從檔案載入的頂層模組排序後存進 TOP（需要先匯入 sys）。
# __main__／__mp_main__ 的 spec 名稱是別的模組或沒有 spec，$coverage 沒有來自檔案的 spec，都不會從 sys.path 匯入。
# 這裡的探針與漂移測試的探針共用它，兩者量的是同一條規則
# A source fragment that stores in TOP, sorted, the top-level modules in sys.modules outside the standard library
# that were loaded from a file under their own name (sys must be imported first). The spec of __main__ / __mp_main__
# names another module or is missing, and $coverage has no spec from a file, so none of them is imported from
# sys.path. The probe here and the drift test's probe share it, so both measure by the same rule
_TOP_MODULES_SOURCE = (
    "def _from_file(name):\n"
    "    spec = getattr(sys.modules.get(name), '__spec__', None)\n"
    "    return spec is not None and spec.name == name and spec.origin not in (None, 'built-in', 'frozen')\n"
    "TOP = sorted(m for m in list(sys.modules) if '.' not in m and m not in sys.stdlib_module_names\n"
    "             and _from_file(m))\n"
)
# 印出 TOP ／ Prints TOP
_STARTUP_PROBE = "import json, sys\n" + _TOP_MODULES_SOURCE + f"print({_STARTUP_PROBE_MARK!r} + json.dumps(TOP))\n"


def startup_imported_modules(python: str, env: Dict[str, str]) -> Optional[FrozenSet[str]]:
    """以 `env` 在全新的空暫存目錄啟動一次 `python`，回傳它啟動後已載入、標準函式庫以外、以自己的名稱從檔案載入的
    頂層模組。本機沙盒用 harness 自己的 Python 執行 pytest，這些模組（.pth 檔的 import 行匯入的，以及它們再匯入的）
    在任何測試之前就已載入，目標頂層的同名模組會取代它們（GHSA-7w9x-2hhm-qqwp）。無法啟動、結束碼不是 0、逾時或
    輸出讀不懂時回傳 None：呼叫端無法列出它們，要 fail closed。
    Starts `python` once with `env` in a fresh empty temporary directory and returns the top-level modules outside
    the standard library that are loaded after start-up from a file under their own name. The local sandbox runs pytest
    with the harness's own Python, so these modules (those the import lines of .pth files import, and whatever those
    import) are loaded before any test, and a top-level target module of the same name replaces them
    (GHSA-7w9x-2hhm-qqwp). Returns None when it cannot start, exits non-zero, times out or prints unreadable output:
    the caller cannot list them and must fail closed."""
    try:
        with tempfile.TemporaryDirectory(prefix="vibe_startup_") as cwd:
            proc = subprocess.run([python, "-c", _STARTUP_PROBE], cwd=cwd, env=env, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", timeout=_STARTUP_PROBE_SECONDS)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    lines = [line for line in proc.stdout.splitlines() if line.startswith(_STARTUP_PROBE_MARK)]
    try:
        names = json.loads(lines[-1][len(_STARTUP_PROBE_MARK):]) if lines else None
    except ValueError:
        return None
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        return None
    return frozenset(names)


# 兩個沙盒都關掉 pytest 的外掛自動載入，所以 sys.path 上（包括目標裡）以 pytest11 entry point 宣告的外掛都不會
# 被載入（GHSA-gw2f-5h9v-p5wc）；需要的外掛（涵蓋率）以 -p 明確載入
# Both sandboxes turn pytest's plugin autoloading off, so no plugin declared through a pytest11 entry point on
# sys.path (the target included) is loaded (GHSA-gw2f-5h9v-p5wc); the plugin they need (coverage) is loaded
# explicitly with -p
PYTEST_PLUGIN_ENV = {"PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}

# coverage 一律讀空的設定檔：pytest 的工作目錄是目標，沒有明確指定時 coverage 會讀目標的 .coveragerc、setup.cfg、
# tox.ini 或 pyproject.toml，而其中的 `[run] plugins` 會從 sys.path 匯入目標自己的模組（GHSA-gw2f-5h9v-p5wc）。
# POSIX 與容器用 /dev/null；Windows 沒有它，改寫執行目錄裡的空檔（COVERAGE_CONFIG_NAME），與 pytest.ini 同理
# coverage always reads an empty config: pytest's working directory is the target, and without an explicit file
# coverage reads the target's .coveragerc, setup.cfg, tox.ini or pyproject.toml, whose `[run] plugins` imports the
# target's own module from sys.path (GHSA-gw2f-5h9v-p5wc). POSIX and the container use /dev/null; Windows has none,
# so an empty file in the run directory (COVERAGE_CONFIG_NAME) is written instead, as for pytest.ini
COVERAGE_CONFIG_NAME = "vh-coveragerc"


def empty_coverage_config(run_dir: str) -> str:
    """空 coverage 設定檔的路徑：POSIX 是 /dev/null，Windows 則在執行目錄寫入 COVERAGE_CONFIG_NAME 並回傳其路徑。
    The path of an empty coverage config: /dev/null on POSIX; on Windows COVERAGE_CONFIG_NAME is written into the run
    directory and its path returned."""
    if sys.platform != "win32":
        return "/dev/null"
    path = os.path.join(run_dir, COVERAGE_CONFIG_NAME)
    with open(path, "w", encoding="utf-8") as f:
        f.write("")
    return path


def coverage_plugin_options(config_path: str) -> List[str]:
    """收集涵蓋率時的 pytest 選項：以 -p 明確載入 pytest_cov（自動載入已關閉），並指定空的設定檔 `config_path`。
    The pytest options for collecting coverage: pytest_cov loaded explicitly with -p (autoloading is off), and the
    empty config file `config_path`."""
    return ["-p", "pytest_cov", f"--cov-config={config_path}"]


# 本機沙盒的測試行程最多能比啟動時多開幾個行程（同一使用者的全部行程一起算）
# How many more processes than at start-up the local sandbox's test process may have (all of the user's processes
# count together)
SANDBOX_PROCESS_HEADROOM = 1024


def _user_process_count() -> Optional[int]:
    """目前這個使用者（real uid）有幾個執行緒：Linux 的 RLIMIT_NPROC 計的是執行緒（task），不是行程。只在 Linux 從
    /proc/<pid>/task 數，其他平台或 root（不受 RLIMIT_NPROC 限制）為 None。
    How many threads the current user (real uid) has: Linux's RLIMIT_NPROC counts threads (tasks), not processes.
    Counted from /proc/<pid>/task on Linux only, None elsewhere or for root (RLIMIT_NPROC does not bind root)."""
    if not sys.platform.startswith("linux") or not hasattr(os, "getuid") or os.getuid() == 0:
        return None
    uid, count = os.getuid(), 0
    try:
        entries = os.listdir("/proc")
    except OSError:
        return None
    for entry in entries:
        if entry.isdigit():
            try:
                if os.stat(f"/proc/{entry}").st_uid == uid:
                    count += len(os.listdir(f"/proc/{entry}/task"))
            except OSError:
                continue
    return count


def python_path_dirs(work_dir: str, python_paths: Sequence[str]) -> List[str]:
    """global.python_paths（#374，以 `/` 分隔的相對路徑）在 `work_dir` 底下的絕對路徑，照設定的順序；header、runner 遮蔽
    檢查與稽核前的檢查共用這一份。
    The global.python_paths (#374, `/`-separated relative paths) as absolute paths under `work_dir`, in configured
    order; shared by the header, the runner shadowing check and the pre-audit check."""
    root = os.path.abspath(work_dir)
    return [os.path.normpath(os.path.join(root, p)) for p in python_paths]


def shadowed_runner_modules(base_dir: str, include_parent: bool = True, python_paths: Sequence[str] = (),
                            startup_modules: AbstractSet[str] = frozenset()) -> List[str]:
    """`base_dir`（以及 include_parent 時它的父目錄，本機沙盒把兩者都放進 PYTHONPATH；還有 `python_paths`，相對於 base_dir
    的 global.python_paths，#374）頂層與 RUNNER_MODULES、RUNNER_MODULE_PREFIXES 的前綴、`startup_modules`（沙盒的
    startup_modules() 回報的，GHSA-7w9x-2hhm-qqwp）或標準函式庫（sys.stdlib_module_names）同名的模組，
    以 "<目錄>/<項目>" 列出並排序：`name.py`、`name.pyc`、含 `__init__.py` 的目錄，或 `name.*.so`／`.pyd` 擴充模組
    （沒有 `__init__.py` 的目錄是命名空間套件，敵不過已安裝的一般套件或標準函式庫）。讀不到的目錄略過。
    The top-level modules of `base_dir` (and, with include_parent, its parent: the local sandbox puts both on
    PYTHONPATH; and `python_paths`, the global.python_paths relative to base_dir, #374) named like RUNNER_MODULES, a
    RUNNER_MODULE_PREFIXES prefix, `startup_modules` (what the sandbox's startup_modules() reports,
    GHSA-7w9x-2hhm-qqwp) or the standard library (sys.stdlib_module_names), listed sorted as "<dir>/<entry>": `name.py`, `name.pyc`, a
    directory with `__init__.py`, or a `name.*.so` / `.pyd` extension (a directory without `__init__.py` is a
    namespace package, which loses to an installed regular package or the standard library). An unreadable directory
    is skipped."""
    dirs = [os.path.abspath(base_dir)]
    if include_parent:
        dirs.append(os.path.dirname(dirs[0]))
    dirs.extend(python_path_dirs(base_dir, python_paths))
    found = set()
    for directory in dict.fromkeys(dirs):
        try:
            entries = os.listdir(directory)
        except OSError:
            continue
        for entry in entries:
            path = os.path.join(directory, entry)
            stem, ext = os.path.splitext(entry)
            if ext in (".py", ".pyc") and _is_shadowed_name(stem, startup_modules) and os.path.isfile(path):
                found.add(path)
            elif ext in _EXTENSION_SUFFIXES and _is_shadowed_name(entry.split(".", 1)[0], startup_modules):
                found.add(path)
            elif _is_shadowed_name(entry, startup_modules) and os.path.isfile(os.path.join(path, "__init__.py")):
                found.add(path)
    return sorted(found)


def _inside(root: str, path: str) -> bool:
    """`path` 是否在 `root` 底下；Windows 上兩者在不同磁碟時 commonpath 拋 ValueError，算在外面。
    Whether `path` lies under `root`; on Windows commonpath raises ValueError for two drives, which counts as outside."""
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:
        return False


def same_directory(a: str, b: str) -> bool:
    """`a` 與 `b` 是不是同一個目錄：用 samefile 比較，在不分大小寫的檔案系統上 `app` 與 `APP` 也算同一個；讀不到時比較字串。
    Whether `a` and `b` are one directory: compared with samefile, so on a case-insensitive file system `app` and
    `APP` count as one; when either cannot be read, the strings are compared."""
    try:
        return os.path.samefile(a, b)
    except OSError:
        return a == b


def _left_out_of_the_copy(work_dir: str, entry: str) -> bool:
    """`entry`（以 `/` 分隔的相對路徑）是否落在目標副本略過的地方（`_copy_ignore`）：路徑上有 SKIPPED_DIRS 或以 `.` 開頭的
    名稱，或有一段是 symlink。
    Whether `entry` (a `/`-separated relative path) falls where the target copy leaves things out (`_copy_ignore`): a
    SKIPPED_DIRS or dot name on the way, or a part that is a symlink."""
    from vibeharness.core.settings import SKIPPED_DIRS
    prefix = os.path.abspath(work_dir)
    for part in entry.split("/"):
        prefix = os.path.join(prefix, part)
        if part in SKIPPED_DIRS or part.startswith(".") or os.path.islink(prefix):
            return True
    return False


def check_python_paths(work_dir: str, python_paths: Sequence[str]) -> None:
    """稽核開始前的檢查（#374）：global.python_paths 的每一項，realpath 都要在工作目錄內、不是工作目錄本身、不落在目標副本
    略過的地方（SKIPPED_DIRS、以 `.` 開頭的目錄、symlink；不論用哪種沙盒，同一份設定的結果都一樣），而且是存在的目錄，
    否則以 ConfigError（exit 5）結束。指向外面的 symlink 依 realpath 算在目錄外。
    The pre-audit check (#374): each global.python_paths entry's realpath must lie inside the work directory, not be
    the work directory itself, not fall where the target copy leaves things out (SKIPPED_DIRS, dot directories,
    symlinks; whatever the sandbox, so one config behaves the same under both), and be an existing directory; otherwise
    a ConfigError (exit 5). A symlink leading outside counts as outside by its realpath."""
    from vibeharness.core.settings import ConfigError
    root = os.path.realpath(work_dir)
    checked: List[Tuple[str, str]] = []
    for entry, path in zip(python_paths, python_path_dirs(work_dir, python_paths), strict=True):
        same = next((prev for prev, prev_path in checked if same_directory(prev_path, path)), None)
        resolved = os.path.realpath(path)
        if resolved == root:
            zh, en = "就是目標目錄本身", "is the target directory itself"
        elif not _inside(root, resolved):
            zh, en = "在目標目錄之外", "is outside the target directory"
        elif _left_out_of_the_copy(work_dir, entry):
            zh, en = ("不在沙盒的副本裡（路徑上有 SKIPPED_DIRS、以 . 開頭的目錄或 symlink）",
                      "is left out of the sandbox copy (a SKIPPED_DIRS or dot directory, or a symlink, on its path)")
        elif not os.path.isdir(resolved):
            zh, en = "不是目錄", "is not a directory"
        elif same is not None:
            zh, en = f"和 {same!r} 是同一個目錄", f"names the same directory as {same!r}"
        else:
            checked.append((entry, path))
            continue
        raise ConfigError(bi(f"global.python_paths 的項目 {entry!r} {zh}", f"global.python_paths entry {entry!r} {en}"))


def check_target_copy_size(work_dir: str, max_copy_mb: int, providers: Sequence[str]) -> None:
    """稽核開始前的檢查（#351）：`providers`（Python 與 Node 沙盒）有任一是 local_subprocess 時，每次執行都會複製
    目標，所以複本（略過的項目與 `_copy_target` 相同）超過 `max_copy_mb` 就以 ConfigError（exit 5）結束，不會跑到
    一半、也不會退回在目標裡原地執行。都用 docker 時不需要副本，不檢查。
    The pre-audit check (#351): when either of `providers` (the Python and the Node sandbox) is local_subprocess, every
    run copies the target, so a copy (leaving out what `_copy_target` leaves out) over `max_copy_mb` ends with a
    ConfigError (exit 5) instead of failing midway or falling back to running inside the target. With docker for
    both no copy is made and nothing is checked."""
    if "local_subprocess" not in providers:
        return
    from vibeharness.core.mutation import _copy_size
    from vibeharness.core.settings import ConfigError
    limit = max(1, max_copy_mb) * 1024 * 1024
    if _copy_size(work_dir, limit) > limit:
        raise ConfigError(bi(
            f"目標（略過 SKIPPED_DIRS 後）超過本機沙盒的複本上限 {max_copy_mb} MB：本機沙盒在目標的暫存副本裡執行測試；"
            "請調高 global.sandbox_max_copy_mb，或改用 --sandbox docker",
            f"the target (after SKIPPED_DIRS) exceeds the local sandbox's {max_copy_mb} MB copy cap: the local sandbox "
            "runs tests in a throwaway copy of the target; raise global.sandbox_max_copy_mb or use --sandbox docker"))


def copy_path_mapping(base_dir: str, exec_dir: str, windows: Optional[bool] = None) -> List[Tuple[str, str]]:
    """測試程式碼裡要改寫成副本的路徑（給 rewrite_host_paths）：目標（以及它的 realpath）對到副本；目標本身是套件
    （有 `__init__.py`）時，父目錄也對到副本的父目錄，因為 header 與匯入說明都把父目錄放上 sys.path，否則
    `from shop.app import x` 會經由真正的父目錄載入真正的套件。Windows 上副本路徑用正斜線：它會被換進跳脫過的字串
    （repr 形式）與 file URL，反斜線在那裡會變成 `\\U` 之類的跳脫（#351）。
    The paths in test code to rewrite to the copy (for rewrite_host_paths): the target (and its realpath) to the copy;
    when the target is itself a package (has `__init__.py`), its parent to the copy's parent as well, because the header
    and the import instructions put the parent on sys.path, and `from shop.app import x` would otherwise load the real
    package through the real parent. On Windows the copy's path uses forward slashes: it is dropped into repr-escaped
    strings and file URLs, where backslashes would become escapes such as `\\U` (#351)."""
    windows = sys.platform == "win32" if windows is None else windows
    dest = exec_dir.replace("\\", "/") if windows else exec_dir
    dest_parent = dest.rsplit("/", 1)[0] if windows else os.path.dirname(exec_dir)
    sources = [base_dir]
    if os.path.exists(base_dir) and os.path.realpath(base_dir) != base_dir:
        sources.append(os.path.realpath(base_dir))
    mapping = [(source, dest) for source in sources]
    if os.path.isfile(os.path.join(base_dir, "__init__.py")):
        mapping += [(os.path.dirname(source), dest_parent) for source in sources]
    return mapping


def _copy_path_start(text: str, sep_pos: int, limit: int) -> tuple[int, bool]:
    """從 `token` 前分隔符的位置 `sep_pos` 往左線性掃描路徑起點（不越過 `limit`），
    回傳 `(start, is_file_url)`，避免前綴正規表達式的回溯爆炸。
    Linearly scans left from `sep_pos` (the separator before `token`, bounded by `limit`) to find the
    path start, returning `(start, is_file_url)` without prefix-regex backtracking."""
    path_start = sep_pos
    i = sep_pos
    while i > limit:
        if i - limit >= 7 and text[i - 7 : i].lower() == "file://":
            # file:// 後面只能直接接分隔符（i == path_start）或磁碟機代號（[A-Za-z]:）
            # file:// must be followed directly by a separator (i == path_start) or a drive letter ([A-Za-z]:)
            if i == path_start:
                return i - 7, True
            if (
                path_start - i == 2
                and text[i].isascii()
                and text[i].isalpha()
                and text[i + 1] == ":"
            ):
                return i - 7, True
            break
        ch = text[i - 1]
        if ch.isspace() or ch in "'\"()<>|,;=":
            break
        i -= 1
        if ch in ("/", "\\"):
            path_start = i
    # 檢查最左邊分隔符之前是否緊接著磁碟機代號（[A-Za-z]:，且前面不是 ASCII 字母或數字）
    # Check for a drive letter ([A-Za-z]:) immediately before the leftmost separator, not preceded by ASCII alnum
    if (
        path_start - limit >= 2
        and text[path_start - 1] == ":"
        and text[path_start - 2].isascii()
        and text[path_start - 2].isalpha()
    ):
        prev_idx = path_start - 3
        if prev_idx < 0 or not (text[prev_idx].isascii() and text[prev_idx].isalnum()):
            path_start -= 2
            if path_start - limit >= 7 and text[path_start - 7 : path_start].lower() == "file://":
                return path_start - 7, True
    return path_start, False


_COPY_PATH_TAIL_STOP = frozenset("'\"()<>|,;=\\/:")


def _is_name_boundary(text: str, pos: int) -> bool:
    """檢查 `pos` 是否不是路徑檔名的續接字元（`[A-Za-z0-9_.-]`）。
    Return True when `pos` is at end of text or not followed by a path-name continuation character (`[A-Za-z0-9_.-]`)."""
    if pos >= len(text):
        return True
    ch = text[pos]
    return not (ch.isascii() and (ch.isalnum() or ch in "_.-"))


def map_copy_paths_back(text: str, copy_root: str, name: str, base_dir: str, windows: Optional[bool] = None) -> str:
    """把輸出裡副本的路徑（`<任何寫法>/<copy_root 的名稱>/<name>`）換回真正的目標 `base_dir`，路徑尾端保留原本的分隔符
    （#351）。只比對隨機的副本目錄名稱與目標名稱，前面接什麼都算：Windows 上同一個暫存目錄可能寫成 8.3 短檔名
    （`RUNNER~1`）、混用分隔符或跳脫過的反斜線，比對完整路徑會漏掉它們。Windows 上路徑尾端的單一 `/` 換成 `\\`：
    測試程式碼裡的副本路徑用正斜線（copy_path_mapping），`__file__` 因此是 `C:/…/app/app.py`，真正目標的路徑卻是
    `C:\\…\\app\\app.py`；`file://` URL 保留 `/`。
    Replaces copy paths in the output (`<any spelling>/<copy_root's name>/<name>`) with the real target `base_dir`, the
    tail keeping its own separators (#351). Only the random copy directory's name and the target's name are matched,
    whatever comes before them: on Windows one temp directory may be spelled with an 8.3 short name (`RUNNER~1`),
    mixed separators or escaped backslashes, which matching the full path would miss. On Windows a single `/` in the
    tail becomes `\\`: the copy's path in test code uses forward slashes (copy_path_mapping), so `__file__` comes back
    as `C:/…/app/app.py`, while the real target's path is `C:\\…\\app\\app.py`; a `file://` URL keeps its `/`."""
    raw_token = re.split(r"[\\/]", copy_root.rstrip("/\\"))[-1]
    if not text or not raw_token or not name:
        return text
    # 快速線性篩選：不含副本目錄名或目標名就不必掃描
    # Fast linear check: skip scanning when the copy directory name or target name is absent
    lower_text = text.lower()
    lower_token = raw_token.lower()
    lower_name = name.lower()
    if lower_token not in lower_text or lower_name not in lower_text:
        return text

    windows = sys.platform == "win32" if windows is None else windows
    url_path = base_dir.replace("\\", "/")
    if not url_path.startswith("/"):
        url_path = "/" + url_path

    # 以單向線性掃描定位 `<sep>+<token><sep>+<name><tail>`，避免任何正規表達式在長串連續分隔符上回溯；
    # 每個命中先辨識緊鄰的 `file://` URL 前綴，再由 `_copy_path_start` 往左線性找路徑起點（不越過 last_end）
    # Locate `<sep>+<token><sep>+<name><tail>` with a single-pass linear scan so long separator runs never
    # trigger regex backtracking; detect an adjacent `file://` URL prefix before scanning left with `_copy_path_start`
    n = len(text)
    token_len = len(lower_token)
    name_len = len(lower_name)
    parts: List[str] = []
    last_end = 0
    search_pos = 0
    while True:
        tok_pos = lower_text.find(lower_token, search_pos)
        if tok_pos < 0:
            break
        if tok_pos <= last_end or text[tok_pos - 1] not in ("/", "\\"):
            search_pos = tok_pos + 1
            continue
        after_tok = tok_pos + token_len
        sep_after = after_tok
        while sep_after < n and text[sep_after] in ("/", "\\"):
            sep_after += 1
        name_end = sep_after + name_len
        if (
            sep_after == after_tok
            or not lower_text.startswith(lower_name, sep_after)
            or not _is_name_boundary(text, name_end)
        ):
            search_pos = tok_pos + 1
            continue

        # 往左掃過緊鄰 token 的分隔符，先檢查是否直接接在 `file://` 後面（如 `file:///vibe_target_.../app/...`）
        # Scan left across the separators before token, checking for an adjacent `file://` URL prefix first
        sep_start = tok_pos
        while sep_start > last_end and text[sep_start - 1] in ("/", "\\"):
            sep_start -= 1
        if (
            sep_start - last_end >= 5
            and lower_text[sep_start - 5 : sep_start] == "file:"
            and text[sep_start : sep_start + 2] == "//"
            and (
                sep_start - 5 == last_end
                or not (text[sep_start - 6].isascii() and text[sep_start - 6].isalnum())
            )
        ):
            if tok_pos == sep_start + 2:
                # 只有兩個斜線時 token 位於 URL 主機位置，不可破壞 `file://`
                # With only two slashes the token is in the URL host position; leave `file://` intact
                search_pos = tok_pos + 1
                continue
            start, is_url = sep_start - 5, True
        else:
            start, is_url = _copy_path_start(text, sep_start, last_end)

        # 單向往右掃描路徑尾端，遇到結尾懸空分隔符則不納入尾端
        # Scan the path tail strictly forward without consuming trailing dangling separators
        end = name_end
        while end < n:
            seg_sep_start = end
            while end < n and text[end] in ("/", "\\"):
                end += 1
            if end == seg_sep_start:
                break
            seg_body_start = end
            while end < n and not text[end].isspace() and text[end] not in _COPY_PATH_TAIL_STOP:
                end += 1
            if end == seg_body_start:
                end = seg_sep_start
                break

        parts.append(text[last_end:start])
        tail = text[name_end:end]
        if is_url:
            parts.append("file://" + url_path + tail)
        else:
            if windows:
                tail = re.sub(r"(?<!/)/(?!/)", lambda _m: "\\", tail)
            parts.append(base_dir + tail)
        last_end = end
        search_pos = end

    if last_end == 0:
        return text
    parts.append(text[last_end:])
    return "".join(parts)


def _copy_name(base_dir: str) -> str:
    """目標副本的目錄名稱：與目標相同，讓套件形式的目標（目標目錄本身是套件）照樣以原名匯入。
    The target copy's directory name: the target's own, so a package target (the target directory is itself a
    package) is still imported under its name."""
    return os.path.basename(base_dir.rstrip("/\\")) or "target"


class LocalSubprocessSandbox:
    """
    用來執行測試腳本與動態酬載的子行程沙盒。
    提供行程隔離、允許清單式的環境變數（不含 API 金鑰或憑證）、
    會砍掉整個行程樹的逾時強制、逐一測試的 JUnit XML 回報，
    以及自動蒐集程式碼涵蓋率。
    產生的測試檔與涵蓋率資料放在用完即丟的暫存目錄裡，絕不會放進目標程式碼庫；
    測試在目標的暫存副本裡執行，相對路徑的寫入與刪除只會落在副本（#351）。
    注意：這不是資安邊界。產生的程式碼仍以目前使用者的身分執行，且擁有
    檔案系統與網路存取；不受信任的目標請改用 DockerSandbox（sandbox_provider: docker）。
    Subprocess sandbox for executing test scripts and dynamic payloads.
    Provides process isolation, an allowlisted environment (no API keys or credentials),
    timeout enforcement that kills the whole process tree, per-test JUnit XML reporting,
    and automatic code coverage collection.
    Generated test files and coverage data are kept in a throwaway temp directory, never inside the target
    codebase; tests run in a throwaway copy of the target, so relative-path writes and deletes land in the copy (#351).
    NOTE: this is NOT a security boundary. Generated code still runs as the current user with
    filesystem and network access; use DockerSandbox (sandbox_provider: docker) for untrusted targets.
    """

    # 本機子行程與 harness 同一使用者，能讀 /proc/<harness>/environ：執行前先讓 harness 不可 dump
    # （見 harden_harness_process）。容器沙盒覆寫成 False
    # Local children share the harness's uid and could read /proc/<harness>/environ: make the harness non-dumpable
    # before running (see harden_harness_process). Container sandboxes override this with False
    _hardens_harness = True
    # 能否執行 TypeScript 測試；Node 沙盒依 Node 版本設定。Python 沙盒不會收到 JS/TS 測試，這個預設值只讓
    # 當作 JS 沙盒的替身能執行它們
    # Whether TypeScript tests can run; the Node sandboxes set it from the Node version. A Python sandbox never gets
    # a JS/TS test, so this default only lets a stand-in used as the JS sandbox run them
    supports_typescript = True

    def __init__(self, timeout_seconds: int = 30, memory_mb: int = 0):
        self.timeout_seconds = timeout_seconds
        # pytest 行程樹的位址空間上限（RLIMIT_AS，僅限 POSIX）；0 表示停用。這不是資安
        # 邊界，但能阻止產生的測試吃光主機的記憶體或 CPU 時間。
        # Address-space cap (RLIMIT_AS, POSIX only) for the pytest process tree; 0 disables. Not a security
        # boundary, but it stops a generated test from eating the host's memory or CPU time.
        self.memory_mb = int(memory_mb or 0)

    def js_coverage_problem(self) -> Optional[str]:
        """收集不到 JS/TS 行涵蓋率的原因；Node 沙盒依版本覆寫。
        Why JS/TS line coverage cannot be collected; the Node sandboxes override it by version."""
        return REASON_JS_COVERAGE_UNSUPPORTED

    def startup_modules(self) -> Optional[FrozenSet[str]]:
        """本機沙盒用 harness 自己的 Python（sys.executable）執行 pytest：實際啟動它一次，量它啟動時載入的模組
        （GHSA-7w9x-2hhm-qqwp）。環境取 _build_command 裡會影響啟動時匯入的部分：允許清單的環境變數
        （build_safe_env）、只含呼叫端項目的 PYTHONPATH（不含目標與它的父目錄）、假家目錄（sandbox_home_env，
        包括 PYTHONUSERBASE）與暫存目錄（sandbox_temp_env）。_build_command 另外設的 COVERAGE_FILE、COVERAGE_RCFILE、
        PYTHONDONTWRITEBYTECODE、PYTEST_PLUGIN_ENV 只有 coverage、pytest 或寫 bytecode 時才讀，custom_env 又擋掉了會在
        啟動時匯入模組的變數（filter_custom_env），所以這裡不帶。目標不在 PYTHONPATH 上，量到的是 harness 的環境，
        不是目標的模組。量不到時回傳 None，包括假家目錄或暫存目錄建不起來（OSError）。
        The local sandbox runs pytest with the harness's own Python (sys.executable): starts it once for real and
        measures the modules it loads at start-up (GHSA-7w9x-2hhm-qqwp). The environment takes the parts of
        _build_command's that affect start-up imports: the allowlisted variables (build_safe_env), a PYTHONPATH holding
        only the caller's entries (not the target or its parent), the fake home (sandbox_home_env, PYTHONUSERBASE
        included) and the temp directory (sandbox_temp_env). The COVERAGE_FILE, COVERAGE_RCFILE,
        PYTHONDONTWRITEBYTECODE and PYTEST_PLUGIN_ENV that _build_command also sets are read only by coverage, pytest
        or the bytecode writer, and custom_env already has the variables that import a module at start-up filtered
        out (filter_custom_env), so none of them is set here. The target is not on PYTHONPATH, so this measures the
        harness's environment, not the target's modules. Returns None when they cannot be measured, including when
        the fake home or the temp directory cannot be made (OSError)."""
        try:
            with tempfile.TemporaryDirectory(prefix="vibe_startup_env_") as run_dir:
                env = build_safe_env({"PYTHONPATH": os.pathsep.join(_caller_pythonpath()),
                                      **sandbox_home_env(run_dir), **sandbox_temp_env(run_dir)})
                return startup_imported_modules(sys.executable, _without_real_home(env))
        except OSError:
            return None

    def execute_pytest_files(
        self,
        files: Dict[str, str],
        custom_env: Optional[Dict[str, str]] = None,
        working_dir: Optional[str] = None,
        collect_coverage: bool = False,
        coverage_target: Optional[str] = None,
        timeout_seconds: Optional[int] = None,
        support_files: Optional[Dict[str, str]] = None,
    ) -> SandboxRun:
        """
        把每個 {filename: code} 項目寫成獨立的測試模組，並在同一個 pytest 行程中執行。
        `support_files` 同樣寫進執行目錄、經過同樣的路徑改寫，但不交給 pytest 收集（例如 harness 的 conftest.py）；
        有它們時，執行後讀回 IMPORT_RECORD_NAME 放在 SandboxRun.import_record（#375）。
        某一模組的收集錯誤不會中止其他模組。
        Node 沙盒在 collect_coverage 時，把這次執行的逐行 JS/TS 涵蓋率放在
        SandboxRun.js_coverage 回傳，讓呼叫端能跨模組合併；逾時的執行不會回傳涵蓋率。
        Writes each {filename: code} entry as a separate test module and runs them in one pytest process.
        `support_files` are written into the run directory too, with the same path rewriting, but not handed to pytest
        to collect (the harness's conftest.py, say); when given, IMPORT_RECORD_NAME is read back afterwards into
        SandboxRun.import_record (#375).
        A collection error in one module does not abort the others.
        In Node sandboxes, with collect_coverage, this run's per-line JS/TS coverage is returned on
        SandboxRun.js_coverage so the caller can combine modules;
        a timed-out run returns no coverage.
        """
        timeout = self._effective_timeout(timeout_seconds)
        base_dir = os.path.abspath(working_dir or os.getcwd())

        run_dir = tempfile.mkdtemp(prefix="vibe_sandbox_")
        # 測試在目標的暫存副本裡執行（容器沙盒改用唯讀掛載，回傳 None）：測試程式碼裡真正目標的路徑改寫成副本，
        # 輸出裡副本的路徑再改寫回真正的目標（#351）
        # Tests run in a throwaway copy of the target (container sandboxes use their read-only mount and return None):
        # the real target's paths in the test code are rewritten to the copy, and the copy's paths in the output back
        # to the real target (#351)
        copy_root: Optional[str] = None
        exec_dir = base_dir
        junit_path = os.path.join(run_dir, "junit.xml")

        start_time = time.time()
        if self._hardens_harness:
            harden_harness_process()
        cmd: Optional[List[str]] = None
        try:
            # 複製與寫入都在 try 裡：任何一步失敗或被中斷，finally 都會刪掉執行目錄與副本
            # Copying and writing both happen inside the try: whichever step fails or is interrupted, the finally
            # removes the run directory and the copy
            copy_root = self._copy_target(base_dir, exclude=[run_dir])
            to_copy: List[Tuple[str, str]] = []
            if copy_root is not None:
                exec_dir = os.path.join(copy_root, _copy_name(base_dir))
                to_copy = copy_path_mapping(base_dir, exec_dir)
            for filename, code in {**(support_files or {}), **files}.items():
                with open(os.path.join(run_dir, filename), "w", encoding="utf-8") as f:
                    f.write(self._prepare_code(rewrite_host_paths(code, to_copy), exec_dir))
            if coverage_target and to_copy:
                coverage_target = rewrite_host_paths(os.path.abspath(coverage_target), to_copy)
            # 執行時間不含複製 ／ the run's duration leaves the copy out
            start_time = time.time()
            cmd, cwd, env = self._build_command(
                run_dir, list(files), exec_dir, collect_coverage, coverage_target, custom_env, timeout
            )
            try:
                returncode, stdout, stderr = self._run(
                    cmd, cwd=cwd, env=env, timeout=timeout, limits=self._limits(timeout)
                )
            except BaseException:
                # 中斷（例如 Ctrl+C）與逾時一樣：容器必須在刪執行目錄前先移除，否則會在背景繼續跑
                # An interrupt (e.g. Ctrl+C) needs the same cleanup as a timeout: remove the container before rmtree
                if cmd is not None:
                    self._after_timeout(cmd)
                raise
            duration = time.time() - start_time
            if collect_coverage:
                stderr = self._clean_coverage_stderr(stderr)
            if copy_root is not None:
                stdout = map_copy_paths_back(stdout, copy_root, _copy_name(base_dir), base_dir)
                stderr = map_copy_paths_back(stderr, copy_root, _copy_name(base_dir), base_dir)
            if returncode is None:
                self._after_timeout(cmd)
                return SandboxRun(TIMEOUT_EXIT_CODE, stdout, (
                    f"Execution timed out after {timeout} seconds; module(s) attempted: {', '.join(sorted(files))}."
                ), duration)
            if returncode == EXECUTION_FAILURE_EXIT_CODE:
                return SandboxRun(returncode, stdout, stderr, duration)
            if stderr.endswith(OUTPUT_CAP_NOTE) and self._after_output_cap(cmd):
                # 輸出超過上限、結果不可信（例如 docker CLI 寫不下輸出就先結束了，容器可能還在寫報告）：不讀報告
                # The output exceeded the cap and the outcome cannot be trusted (e.g. the docker CLI quit when it could
                # not write the output, while the container may still be writing the reports): no report is read
                return SandboxRun(EXECUTION_FAILURE_EXIT_CODE, stdout, stderr, duration)

            coverage_percent, js_coverage = self._collect_coverage(
                run_dir, stdout, exec_dir, coverage_target
            ) if collect_coverage else (None, None)
            import_record = None
            if support_files:
                # 記錄同樣是被測程式碼碰得到的檔案：安全讀回，拒絕的原因放進 stderr；先讀記錄，JUnit 報告的原因才會在最前面
                # The record is reachable by the code under test too: read safely, with a refusal's reason in stderr; the
                # record is read first so the JUnit report's reason stays at the front
                import_record, refusal = read_untrusted_file(os.path.join(run_dir, IMPORT_RECORD_NAME), MAX_REPORT_BYTES)
                if refusal:
                    stderr = f"{refusal}\n{stderr}" if stderr else refusal
            # 被測程式碼可以把 junit.xml 換成 symlink、FIFO 或巨大的檔案：安全地讀回，拒絕時把原因放在 stderr 最前面
            # （「沙盒沒有產生報告」的原因只顯示 stderr 的開頭）
            # The code under test can swap junit.xml for a symlink, a FIFO or a huge file: it is read back safely, and a
            # refusal puts its reason at the front of stderr (the "sandbox produced no report" reason only shows the
            # start of stderr)
            junit_xml, refusal = read_untrusted_file(junit_path, MAX_REPORT_BYTES)
            if refusal:
                stderr = f"{refusal}\n{stderr}" if stderr else refusal
            if junit_xml is not None and copy_root is not None:
                junit_xml = map_copy_paths_back(junit_xml, copy_root, _copy_name(base_dir), base_dir)
            return SandboxRun(returncode, stdout, stderr, duration, coverage_percent, junit_xml, js_coverage,
                              import_record)
        except Exception as e:
            duration = time.time() - start_time
            return SandboxRun(EXECUTION_FAILURE_EXIT_CODE, "", f"Execution failed: {str(e)}", duration)
        finally:
            shutil.rmtree(run_dir, ignore_errors=True)
            if copy_root is not None:
                shutil.rmtree(copy_root, ignore_errors=True)

    def _copy_target(self, base_dir: str, exclude: Sequence[str] = ()) -> Optional[str]:
        """把目標複製進一個新的暫存目錄（`<暫存目錄>/<目標名稱>`），回傳暫存目錄；測試的相對路徑寫入與刪除只會落在
        複本（#351）。略過的項目與突變測試的複本相同（`_copy_ignore`：SKIPPED_DIRS、點開頭的目錄、指向目錄的連結、
        不安全的檔案），目標的 node_modules 以連結接回，讓 Node 照舊解析得到。複本大小由 harness 在稽核開始前以
        `sandbox_max_copy_mb` 檢查。`exclude` 是不複製的目錄（這次執行的執行目錄）。
        Copies the target into a fresh temp directory (`<temp dir>/<target name>`) and returns the temp directory; a
        test's relative-path writes and deletes land in the copy only (#351). What is left out matches the mutation
        copy (`_copy_ignore`: SKIPPED_DIRS, dot directories, links to directories, unsafe files); the target's
        node_modules is linked back so Node still resolves it. The harness checks the copy size against
        `sandbox_max_copy_mb` before the audit. `exclude` lists directories not to copy (this run's run directory)."""
        from vibeharness.core.mutation import _copy_ignore
        copy_root = tempfile.mkdtemp(prefix="vibe_target_")
        try:
            copy_dir = os.path.join(copy_root, _copy_name(base_dir))
            skipped = _copy_ignore(os.path.realpath(base_dir))
            # 暫存目錄可能在目標底下（TMPDIR 指進目標）：副本與執行目錄本身不複製，否則 copytree 會把自己複製進自己
            # The temp directory may sit under the target (TMPDIR pointing into it): the copy and the run directories
            # themselves are not copied, or copytree would copy itself into itself
            own = {os.path.realpath(copy_root), *(os.path.realpath(d) for d in exclude)}

            def ignore(directory: str, names: List[str]) -> List[str]:
                return skipped(directory, names) + [
                    n for n in names if os.path.realpath(os.path.join(directory, n)) in own]
            shutil.copytree(base_dir, copy_dir, ignore=ignore)
            link_node_modules(copy_dir, base_dir)
        except BaseException:
            shutil.rmtree(copy_root, ignore_errors=True)
            raise
        return copy_root

    def _effective_timeout(self, timeout_seconds: Optional[int]) -> int:
        """這次執行實際的逾時（秒）：沒給或非正數（設定驗證交給 harness）時退回沙盒自己的批次預算，
        所以逾時訊息不會出現「0 秒後逾時」。
        This run's actual timeout (seconds): missing or non-positive (config validation is the harness's job)
        falls back to the sandbox's own batch budget, so a timeout message never says "after 0 seconds"."""
        if isinstance(timeout_seconds, (int, float)) and timeout_seconds > 0:
            return max(1, int(timeout_seconds))
        return self.timeout_seconds

    # --- 由容器沙盒覆寫的掛鉤 ---------------------------------------------------
    # --- Hooks overridden by container sandboxes ------------------------------------

    def _prepare_code(self, code: str, base_dir: str) -> str:
        return code

    def _build_command(
        self,
        run_dir: str,
        filenames: List[str],
        base_dir: str,
        collect_coverage: bool,
        coverage_target: Optional[str],
        custom_env: Optional[Dict[str, str]],
        timeout_seconds: Optional[int] = None
    ) -> Tuple[List[str], str, Dict[str, str]]:
        """回傳對 run_dir 內各模組執行一次 pytest 所需的 (command, cwd, env)。
        Returns (command, cwd, env) for one pytest run over the modules in run_dir."""
        # 把路徑注入 PYTHONPATH，讓目標模組能可靠地被解析
        # Inject paths into PYTHONPATH to resolve target modules reliably
        paths_to_inject = [base_dir, os.path.dirname(base_dir), *_caller_pythonpath()]
        coverage_config = empty_coverage_config(run_dir)
        env = build_safe_env({
            "PYTHONPATH": os.pathsep.join(paths_to_inject),
            # 讓涵蓋率資料不落在目標目錄裡
            # Keep coverage data out of the target directory
            "COVERAGE_FILE": os.path.join(run_dir, ".coverage"),
            # coverage 的設定檔固定是空檔，custom_env 蓋不掉（見 empty_coverage_config）
            # coverage's config is pinned to an empty file, which custom_env cannot override (see empty_coverage_config)
            "COVERAGE_RCFILE": coverage_config,
            # 匯入目標時不能在裡面留下 __pycache__
            # Importing the target must not leave __pycache__ behind in it
            "PYTHONDONTWRITEBYTECODE": "1",
            # 不自動載入 sys.path 上的 pytest11 外掛（見 PYTEST_PLUGIN_ENV）
            # No autoloading of the pytest11 plugins on sys.path (see PYTEST_PLUGIN_ENV)
            **PYTEST_PLUGIN_ENV,
            # 假家目錄：不讓產生的測試順手讀到真正家目錄裡的憑證（見 sandbox_home_env）
            # Fake home: keeps the real home's credentials out of casual reach (see sandbox_home_env)
            **sandbox_home_env(run_dir),
            # 暫存檔留在執行目錄裡（見 sandbox_temp_env） ／ temp files stay inside the run directory (see sandbox_temp_env)
            **sandbox_temp_env(run_dir),
        })
        env = _without_real_home(env)
        apply_custom_env(env, custom_env)
        if sys.platform == "win32":
            cfg_path = os.path.join(run_dir, "pytest.ini")
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write("[pytest]\n")
        else:
            cfg_path = "/dev/null"
        cmd = [sys.executable, "-m", "pytest", *[os.path.join(run_dir, f) for f in filenames]]
        cmd += self._pytest_options(run_dir, os.path.join(run_dir, "junit.xml"), cfg_path)
        if collect_coverage:
            cmd.extend([*coverage_plugin_options(coverage_config),
                        f"--cov={coverage_target or base_dir}", "--cov-report=term-missing"])
        return cmd, base_dir, env

    def _collect_coverage(
        self, run_dir: str, stdout: str, base_dir: str, coverage_target: Optional[str]
    ) -> Tuple[Optional[float], Optional[JsLineCoverage]]:
        """一次（未逾時的）執行結束、執行目錄刪除之前呼叫：回傳 (行涵蓋率百分比, JS/TS 行涵蓋率)。Python 從 pytest-cov 的
        輸出表格讀；Node 沙盒覆寫成讀 lcov 報告並回傳 JsLineCoverage。
        Called once a (non-timed-out) run finished, before the run directory is removed: returns (line coverage
        percentage, JS/TS line coverage). Python reads pytest-cov's output table; the Node sandboxes override it to read
        the lcov report and return JsLineCoverage."""
        # Python 沙盒沒有 JS/TS 涵蓋率物件 ／ Python sandboxes have no JS/TS coverage object
        return self._extract_coverage_percent(stdout), None

    def _clean_coverage_stderr(self, stderr: str) -> str:
        """收集涵蓋率的執行結束後整理 stderr：預設原樣回傳；Node 沙盒拿掉涵蓋率篩選引起的實驗功能警告。
        Tidies stderr after a run that collected coverage: returned as is by default; the Node sandboxes remove the
        experimental-feature warning the coverage filters cause."""
        return stderr

    def _after_timeout(self, cmd: List[str]):
        """在逾時指令的行程樹被砍掉之後，以該指令呼叫。
        Called with the timed-out command after its process tree has been killed."""

    def _after_output_cap(self, cmd: List[str]) -> bool:
        """擷取到的輸出達到單檔上限（stderr 以 OUTPUT_CAP_NOTE 結尾）時呼叫：回傳 True 表示這次結果不可信、不讀報告。
        本機沙盒的測試行程只是寫不下更多輸出（EFBIG），報告照常讀回，所以回傳 False；docker 沙盒覆寫它。
        Called when the captured output reached the per-file cap (stderr ends with OUTPUT_CAP_NOTE): True means this
        outcome cannot be trusted and no report is read. A local sandbox's test process merely cannot write more output
        (EFBIG) and its reports are read back as usual, so False; the docker sandbox overrides it."""
        return False

    @staticmethod
    def _pytest_options(rootdir: str, junit_path: str, config_path: str = "/dev/null") -> List[str]:
        return [
            "-v",
            "--continue-on-collection-errors",
            "-p", "no:cacheprovider",
            "-o", "junit_logging=all",
            "-c", config_path,
            f"--rootdir={rootdir}",
            # 只載入執行目錄裡的 conftest.py：`-c /dev/null` 讓 confcutdir 落在 /dev，於是執行目錄的任何上層目錄
            # （例如 /tmp，主機上的其他使用者或前一批目標都能寫入）裡的 conftest.py 都會被載入並改寫結果
            # Load conftest.py from the run directory only: `-c /dev/null` puts confcutdir at /dev, so a conftest.py
            # in any ancestor of the run directory (e.g. /tmp, writable by other users on the host or by an earlier
            # target) would be loaded and could rewrite outcomes
            f"--confcutdir={rootdir}",
            f"--junitxml={junit_path}",
        ]

    # --- 行程控制 --------------------------------------------------------------------
    # --- Process control ------------------------------------------------------------

    def _limits(self, timeout: int) -> Dict[str, int]:
        """測試行程的資源限制：記憶體（若有設定）與 CPU 秒數（批次預算
        再加上寬裕量，讓對訊號無反應的忙碌迴圈仍會死掉）。
        Resource limits for the test process: memory (if configured) and CPU seconds (the batch budget
        plus slack, so a busy loop that ignores signals still dies)."""
        limits: Dict[str, int] = {"cpu_seconds": int(timeout) + 10}
        if self.memory_mb > 0:
            limits["memory_bytes"] = self.memory_mb * 1024 * 1024
        processes = _user_process_count()
        if processes is not None:
            # RLIMIT_NPROC 計的是這個使用者的全部行程：上限是目前的數量加上寬裕量，擋住 fork bomb 而不搶走其他工作
            # RLIMIT_NPROC counts all of this user's processes: the cap is today's count plus headroom, which stops a
            # fork bomb without starving other work
            limits["processes"] = processes + SANDBOX_PROCESS_HEADROOM
        return limits

    @staticmethod
    def _apply_limits(limits: Dict[str, int], status_fd: int):
        """在子行程（POSIX）中套用 `limits` 的 preexec_fn；失敗時透過獨立檔案回報。單檔大小上限（RLIMIT_FSIZE）
        一律套用：`limits["file_bytes"]`，預設 SANDBOX_MAX_FILE_BYTES；SIGXFSZ 被忽略，讓超過上限的寫入
        只得到 EFBIG 而不是殺掉行程（Python 與 Node 本來就都忽略它；這裡是為了 sh、coreutils 等其他子行程，它們會被預設處置殺掉）。
        preexec_fn applying `limits` in the child (POSIX); failures go to a separate file. The per-file size cap
        (RLIMIT_FSIZE) always applies: `limits["file_bytes"]`, SANDBOX_MAX_FILE_BYTES by default; SIGXFSZ is ignored
        so a write beyond the cap only gets EFBIG instead of killing the process (Python and Node both ignore it
        already; this is for other children such as sh and coreutils, which the default disposition would kill)."""
        file_bytes = limits.get("file_bytes") or SANDBOX_MAX_FILE_BYTES

        def apply() -> None:
            try:
                import resource
            except ImportError:  # pragma: no cover - 僅限 POSIX ／ POSIX only
                os.write(status_fd, b"resource ")
                return
            if hasattr(signal, "SIGXFSZ"):
                try:
                    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)  # 忽略的處置會跨 exec 繼承 ／ an ignored disposition survives exec
                except (ValueError, OSError):
                    # 不在主執行緒（harness 從工作執行緒啟動沙盒）：改用遮罩擋住，遮罩同樣跨 exec 繼承
                    # Not on the main thread (the harness launched the sandbox from a worker): block it instead, the
                    # mask survives exec too
                    try:
                        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGXFSZ})
                    except (ValueError, OSError, AttributeError):
                        pass
            for name, value in (("RLIMIT_AS", limits.get("memory_bytes")), ("RLIMIT_CPU", limits.get("cpu_seconds")),
                                ("RLIMIT_FSIZE", file_bytes), ("RLIMIT_NPROC", limits.get("processes"))):
                if not value:
                    continue
                try:
                    soft, hard = resource.getrlimit(getattr(resource, name))
                    cap = value if hard == resource.RLIM_INFINITY else min(value, hard)
                    resource.setrlimit(getattr(resource, name), (cap, hard))
                except (AttributeError, ValueError, OverflowError, OSError):
                    os.write(status_fd, name.encode("ascii") + b" ")
        return apply

    @staticmethod
    def _run(
        cmd: List[str], cwd: str, env: Dict[str, str], timeout: int, limits: Optional[Dict[str, int]] = None
    ) -> Tuple[Optional[int], str, str]:
        """在自己的行程群組中執行 cmd；逾時時砍掉整棵行程樹並回傳 returncode None。
        輸出寫進暫存檔而不是管線：只等主行程結束，絕不等管線 EOF。測試留下的子行程
        （例如繼承了 stdout 的 Popen 伺服器）若佔住管線，communicate() 會一直卡到逾時，
        把一次其實已結束（甚至通過）的執行誤判成逾時。主行程結束後（無論正常或逾時），
        剩下的行程群組一律砍掉，讓殘留的子行程活不過這次執行（POSIX；Windows 上主行程
        結束後 taskkill /T 已找不到子行程，只有逾時時才砍得到整棵樹）。
        Runs cmd in its own process group; on timeout kills the whole tree and returns returncode None.
        Output goes to temp files instead of pipes: only the main process's exit is awaited, never pipe EOF.
        A child left behind by a test (e.g. a Popen server inheriting stdout) holding the pipes made
        communicate() block until the timeout and turned a finished (even passing) run into a timeout.
        Once the main process is gone (normally or on timeout) the rest of its process group is killed so
        stray children never outlive the run (POSIX; on Windows taskkill /T no longer finds the children
        after the main process exited, so the whole tree is only reached on a timeout).
        主行程的結束狀態遺失時（已被別處回收，例如 SIGCHLD 被設成 SIG_IGN），回傳 EXECUTION_FAILURE_EXIT_CODE，
        絕不偽造成 0。
        When the main process's exit status was lost (reaped elsewhere, e.g. SIGCHLD set to SIG_IGN), returns
        EXECUTION_FAILURE_EXIT_CODE, never a fake 0."""
        popen_kwargs: Dict[str, Any] = {}
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True
        with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file, tempfile.TemporaryFile() as status:
            # 只供 exec 前的子行程寫入，避免在 fork 後取得日誌鎖，或把目標輸出誤認成狀態。
            # Only the pre-exec child writes here. Avoid logging locks after fork and keep target output separate.
            if limits and sys.platform != "win32":
                popen_kwargs["preexec_fn"] = LocalSubprocessSandbox._apply_limits(limits, status.fileno())
            proc = subprocess.Popen(
                cmd, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=out_file, stderr=err_file, **popen_kwargs
            )
            try:
                status.seek(0)
                failed = status.read(128).decode("ascii").strip()
                if failed:
                    logger.warning(bi(f"沙盒無法設定資源上限：{failed}", f"Could not set sandbox resource limits: {failed}"))
                finished = LocalSubprocessSandbox._wait_for_exit(proc, timeout)
            except BaseException:
                LocalSubprocessSandbox._kill_tree(proc)
                try:
                    proc.wait(timeout=_POST_KILL_DRAIN_SECONDS)
                except subprocess.TimeoutExpired:
                    pass
                raise
            if not finished or sys.platform != "win32":
                LocalSubprocessSandbox._kill_tree(proc)
            try:
                proc.wait(timeout=_POST_KILL_DRAIN_SECONDS)
            except subprocess.TimeoutExpired:
                pass  # SIGKILL 之後主行程仍未結束（例如卡在不可中斷的 I/O）：不再等它 ／ still alive after SIGKILL (e.g. uninterruptible I/O): stop waiting
            # 開了新 session 的孫行程可能存活並繼續寫入檔案；我們只讀回目前已有的內容
            # A grandchild that started a new session may survive and keep writing; only what is there now is read
            stdout, stderr = _read_capture(out_file), _read_capture(err_file)
            cap = (limits.get("file_bytes") or SANDBOX_MAX_FILE_BYTES) if "preexec_fn" in popen_kwargs and limits else 0
            if cap and max(os.fstat(out_file.fileno()).st_size, os.fstat(err_file.fileno()).st_size) >= cap:
                stderr = f"{stderr}\n{OUTPUT_CAP_NOTE}" if stderr else OUTPUT_CAP_NOTE
        if finished is None:
            note = bi("沙盒無法取得測試行程的結束狀態（已被其他地方回收）；結果不可信",
                      "The sandbox could not obtain the test process's exit status (it was reaped elsewhere); "
                      "the outcome is unknown")
            return EXECUTION_FAILURE_EXIT_CODE, stdout, f"{stderr}\n{note}" if stderr else note
        # macOS 無法可靠限制位址空間。 ／ macOS cannot reliably limit address space.
        failures = [name for name in failed.split() if not (sys.platform == "darwin" and name == "RLIMIT_AS")]
        if finished and failures:
            note = bi("沙盒無法設定資源上限", "Could not set sandbox resource limits")
            return EXECUTION_FAILURE_EXIT_CODE, stdout, f"{note}: {' '.join(failures)}\n{stderr}"
        return (proc.returncode if finished else None), stdout, stderr

    @staticmethod
    def _wait_for_exit(proc: subprocess.Popen, timeout: float) -> Optional[bool]:
        """等主行程結束（最多 timeout 秒）：結束了回傳 True，逾時回傳 False，結束了但結束狀態已遺失
        （已被別處回收）回傳 None——呼叫端不得把它當成結束碼 0。
        POSIX 上優先只觀察、不回收：waitid(WNOWAIT)（Linux；macOS 自 Python 3.13 起），否則 kqueue 的
        EVFILT_PROC/NOTE_EXIT（macOS／BSD 的舊版 Python）。主行程維持殭屍狀態，行程群組 ID 就不會被重用，
        隨後的 killpg 不可能誤殺無關的行程。兩者都沒有時退回 waitpid(WNOHANG) 輪詢，它會回收主行程：
        回收與 killpg 之間只剩極短的窗口——而且只有群組裡已沒有任何成員、行程 ID 又剛好繞回被重用時，
        killpg 才可能打到無關的行程（群組還有成員時，核心不會把該 ID 配給新行程）。
        Waits (at most timeout seconds) for the main process to exit: True when it did, False on a timeout, None
        when it exited but its exit status was lost (reaped elsewhere) — the caller must not report that as exit 0.
        On POSIX it prefers observing without reaping: waitid(WNOWAIT) (Linux; macOS from Python 3.13), else a
        kqueue EVFILT_PROC/NOTE_EXIT (macOS / BSD on older Pythons). The leader stays a zombie, so its process-group
        id cannot be reused and the following killpg can never hit an unrelated process. Without either it falls
        back to polling waitpid(WNOHANG), which reaps the leader: only a tiny window is left between the reap and
        the killpg — and killpg can only hit an unrelated process if the group has no member left AND the pid has
        just wrapped around to be reused (the kernel does not hand out an id still used by a group)."""
        if sys.platform == "win32":
            try:
                proc.wait(timeout=timeout)
                return True
            except subprocess.TimeoutExpired:
                return False
        deadline = time.monotonic() + timeout
        if hasattr(os, "waitid") and hasattr(os, "WNOWAIT"):
            delay = 0.0005
            while True:
                try:
                    if os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None:
                        return True
                except ChildProcessError:
                    return None  # 已被別處回收：結束狀態遺失 ／ reaped elsewhere: the exit status is lost
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                delay = min(delay * 2, remaining, 0.05)
                time.sleep(delay)
        observed = LocalSubprocessSandbox._wait_kqueue(proc, timeout)
        if observed is not None:
            return observed
        delay = 0.0005
        while True:
            try:
                pid, status = os.waitpid(proc.pid, os.WNOHANG)
            except ChildProcessError:
                return None
            if pid:
                # 我們自己回收了：把結束碼交給 Popen，之後的 proc.wait() 不會再回收（也不會偽造成 0）
                # We reaped it ourselves: hand the exit code to Popen, so a later proc.wait() neither reaps again
                # nor fakes 0
                proc.returncode = os.waitstatus_to_exitcode(status)
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            delay = min(delay * 2, remaining, 0.05)
            time.sleep(delay)

    @staticmethod
    def _wait_kqueue(proc: subprocess.Popen, timeout: float) -> Optional[bool]:
        """以 kqueue（EVFILT_PROC/NOTE_EXIT）等待主行程結束而不回收它：True 結束、False 逾時；沒有 kqueue、
        或註冊失敗（例如行程已是殭屍，ESRCH）時回傳 None，由呼叫端退回 waitpid 輪詢（會立刻看到它）。
        Waits for the main process to exit through kqueue (EVFILT_PROC/NOTE_EXIT) without reaping it: True when it
        exited, False on a timeout; None without kqueue or when registering failed (e.g. the process is already a
        zombie, ESRCH), and the caller falls back to polling waitpid (which sees it at once)."""
        import select as select_module
        select: Any = select_module  # kqueue 的名稱只在 macOS／BSD 上存在（型別檢查在 Linux 上跑） ／ the kqueue names exist on macOS / BSD only (type checks run on Linux)
        if not (hasattr(select, "kqueue") and hasattr(select, "KQ_FILTER_PROC")):
            return None
        try:
            kq = select.kqueue()
        except OSError:
            return None
        try:
            event = select.kevent(proc.pid, filter=select.KQ_FILTER_PROC,
                                  flags=select.KQ_EV_ADD | select.KQ_EV_ONESHOT, fflags=select.KQ_NOTE_EXIT)
            events = kq.control([event], 1, max(0.0, timeout))
        except OSError:
            return None
        finally:
            kq.close()
        if any(e.flags & select.KQ_EV_ERROR for e in events):
            return None  # 註冊失敗（ESRCH：已結束）：交給 waitpid 輪詢 ／ registration failed (ESRCH: exited): left to the waitpid poll
        return bool(events)

    @staticmethod
    def _kill_tree(proc: subprocess.Popen):
        """砍掉該行程及其衍生的所有子行程（例如測試啟動的伺服器）。
        Kills the process and any children it spawned (e.g. servers started by a test)."""
        try:
            if sys.platform == "win32":
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
            else:
                os.killpg(proc.pid, signal.SIGKILL)
            proc.kill()
        except Exception:
            pass

    def _extract_coverage_percent(self, stdout: str) -> Optional[float]:
        """從 pytest-cov 的輸出表格（陳述式或分支版面）擷取總涵蓋率百分比。
        Extracts total coverage percentage from pytest-cov output table (statement or branch layout)."""
        match = re.search(r"^TOTAL\s+(?:\d+\s+)+(\d+(?:\.\d+)?)%", stdout, re.MULTILINE)
        if match:
            try:
                return float(match.group(1))
            except ValueError:
                pass
        return None


# --- Docker 與 Node 沙盒的公開再匯出 -------------------------------------------------
# --- Public re-exports for Docker and Node sandboxes ---------------------------------
from vibeharness.core._sandbox_docker import (  # noqa: E402, F401
    CONTAINER_RUN_DIR,
    CONTAINER_WORK_ROOT,
    _DOCKER_CLI_ENV_VARS,
    _NOBODY_ID,
    DockerSandbox,
    container_target_dir,
    rewrite_host_paths,
)
from vibeharness.core._sandbox_node import (  # noqa: E402, F401
    MIN_NODE_VERSION,
    MIN_NODE_VERSION_TS,
    NODE_TEST_FILE_EXT,
    NodeDockerSandbox,
    NodeRuntime,
    NodeSubprocessSandbox,
    _NodeCoverageMixin,
    build_node_sandbox,
    detect_node,
    link_node_modules,
    node_test_command,
    parse_node_version,
)
from vibeharness.core.settings import DEFAULT_DOCKER_IMAGE, DEFAULT_DOCKER_NODE_IMAGE, SandboxSettings  # noqa: E402, F401
