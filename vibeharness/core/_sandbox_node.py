"""Node（JavaScript／TypeScript）沙盒與執行環境偵測實作（由 `vibeharness/core/sandbox.py` 公開再匯出）。
Node (JavaScript / TypeScript) sandbox and runtime detection implementation (re-exported publicly from `vibeharness/core/sandbox.py`).
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from vibeharness.core import sandbox as _sandbox
from vibeharness.core._sandbox_docker import (
    CONTAINER_RUN_DIR,
    DockerSandbox,
    container_target_dir,
    rewrite_host_paths,
)
from vibeharness.core.i18n import bi
from vibeharness.core.jscoverage import (
    LCOV_REPORT_NAME,
    JsLineCoverage,
    node_coverage_args,
    node_coverage_problem,
    read_lcov_file,
    strip_coverage_glob_warning,
)
from vibeharness.core.settings import DEFAULT_DOCKER_NODE_IMAGE, SandboxSettings
from vibeharness.core.untrusted_io import _reparse_point

MIN_NODE_VERSION = (20, 0, 0)
MIN_NODE_VERSION_TS = (22, 6, 0)  # --experimental-strip-types 所需 ／ --experimental-strip-types
NODE_TEST_FILE_EXT = ".mjs"


def parse_node_version(text: str) -> Optional[Tuple[int, int, int]]:
    """'v22.6.0' -> (22, 6, 0)；其他任何輸入回傳 None。
    'v22.6.0' -> (22, 6, 0); None for anything else."""
    m = re.match(r"\s*v?(\d+)\.(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def detect_node(node_bin: str = "node") -> Tuple[Optional[str], Optional[Tuple[int, int, int]], Optional[str]]:
    """(解析後的路徑, 版本, 問題)：前兩者為 None 時，problem 會說明缺了什麼。
    (resolved path, version, problem): the problem names what is missing when the first two are None."""
    path = shutil.which(node_bin)
    if not path:
        minimum = '.'.join(map(str, MIN_NODE_VERSION))
        return None, None, bi(f"找不到 node_bin {node_bin!r} 可用的 Node 執行環境（需要 Node >= {minimum}）",
                              f"no usable Node runtime found for node_bin {node_bin!r} (need Node >= {minimum})")
    try:
        result = subprocess.run([path, "--version"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                                env=_sandbox.build_safe_env(), timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, None, bi(f"{node_bin} --version 執行失敗：{e}", f"{node_bin} --version failed: {e}")
    version = parse_node_version(result.stdout)
    if version is None:
        return None, None, bi(f"{node_bin} --version 回傳 {result.stdout.strip()!r}，不是版本號",
                              f"{node_bin} --version returned {result.stdout.strip()!r}, not a version")
    if version < MIN_NODE_VERSION:
        found, minimum = '.'.join(map(str, version)), '.'.join(map(str, MIN_NODE_VERSION))
        return None, version, bi(f"Node v{found} 低於最低需求 {minimum}", f"Node v{found} is below the minimum {minimum}")
    return path, version, None


def node_test_command(node: str, files: List[str], junit_path: str, strip_types: bool,
                      collect_coverage: bool, max_old_space_mb: int, lcov_path: Optional[str] = None,
                      node_version: Optional[Tuple[int, int, int]] = None,
                      coverage_include_root: Union[str, Sequence[str], None] = None,
                      coverage_windows: Optional[bool] = None) -> List[str]:
    """`node --test`，spec 報告器輸出到 stdout，junit 報告器寫入 junit_path。collect_coverage 加上
    --experimental-test-coverage；再給 lcov_path 與 node_version 時（呼叫端已確認版本支援涵蓋率所需的旗標，見
    jscoverage.node_coverage_problem），多一組 lcov 報告器寫到 lcov_path，Node >= 22.5 時再加上限制在
    coverage_include_root 的涵蓋率篩選（可以是同一目錄的幾種拼法；coverage_windows 決定路徑規則，見
    jscoverage.node_coverage_args）。spec／junit 兩組報告器維持原樣。
    `node --test` with the spec reporter on stdout and the junit reporter into junit_path. collect_coverage adds
    --experimental-test-coverage; with lcov_path and node_version as well (the caller has checked that the version supports
    the flags coverage needs, see jscoverage.node_coverage_problem) an lcov reporter writes into lcov_path, and Node >= 22.5
    also gets coverage filters limited to coverage_include_root (possibly several spellings of one directory;
    coverage_windows picks the path rules, see jscoverage.node_coverage_args). The spec / junit reporter pairs stay as
    they are."""
    cmd = [node]
    if max_old_space_mb > 0:
        cmd.append(f"--max-old-space-size={max_old_space_mb}")
    if strip_types:
        cmd.append("--experimental-strip-types")
    lcov = collect_coverage and lcov_path is not None and node_version is not None
    options, filters = (node_coverage_args(node_version, coverage_include_root, coverage_windows)
                        if lcov and node_version else ([], []))
    cmd += options
    cmd += ["--test", "--test-reporter=spec", "--test-reporter-destination=stdout",
            "--test-reporter=junit", f"--test-reporter-destination={junit_path}"]
    if lcov:
        cmd += ["--test-reporter=lcov", f"--test-reporter-destination={lcov_path}", *filters]
    elif collect_coverage:
        cmd.append("--experimental-test-coverage")
    cmd += files
    return cmd


class _NodeCoverageMixin:
    """兩個 Node 沙盒共用的 JS/TS 行涵蓋率邏輯：依 Node 版本決定能不能收集（`js_coverage_problem`），執行結束後
    讀回執行目錄裡的 lcov 報告、只留下目標自己的檔案並併入 coverage_sink。子類別提供 `_coverage_paths`
    （lcov 的 SF 要對照的根目錄、解析相對路徑用的 cwd，以及路徑規則）。
    The JS/TS line-coverage logic shared by both Node sandboxes: whether the Node version can collect it
    (`js_coverage_problem`), and after a run reading the lcov report back from the run directory, keeping the target's
    own files and merging them into coverage_sink. Subclasses provide `_coverage_paths` (the roots the lcov SF values
    are matched against, the cwd relative paths resolve from, and the path rules)."""

    node_version: Optional[Tuple[int, int, int]] = None

    def _node_version_for_coverage(self) -> Optional[Tuple[int, int, int]]:
        return self.node_version

    def js_coverage_problem(self) -> Optional[str]:
        """收集不到 JS/TS 行涵蓋率的原因；可以收集時為 None（絕不讓測試執行因此失敗）。
        Why JS/TS line coverage cannot be collected; None when it can (it never makes the test run fail)."""
        return node_coverage_problem(self._node_version_for_coverage())

    def _coverage_paths(self, base_dir: str, coverage_target: Optional[str]) -> Tuple[List[str], str, bool]:
        raise NotImplementedError

    def _clean_coverage_stderr(self, stderr: str) -> str:
        """拿掉 Node >= 22.5 處理涵蓋率 glob 篩選時印出的 ExperimentalWarning（見 strip_coverage_glob_warning）。
        Removes the ExperimentalWarning Node >= 22.5 prints for the coverage glob filters (see
        strip_coverage_glob_warning)."""
        return strip_coverage_glob_warning(stderr)

    def _collect_coverage(
        self, run_dir: str, stdout: str, base_dir: str, coverage_target: Optional[str]
    ) -> Tuple[Optional[float], Optional[JsLineCoverage]]:
        """讀 `run_dir` 裡的 lcov 報告：回傳 (這次執行自己的百分比, 逐行 JsLineCoverage)。
        沒有報告或無法收集涵蓋率時回傳 (None, None)。
        Reads the lcov report in `run_dir`: returns (this run's own percentage, per-line JsLineCoverage).
        Returns (None, None) when there is no report or coverage cannot be collected."""
        if self.js_coverage_problem() is not None:
            return None, None
        text = read_lcov_file(os.path.join(run_dir, LCOV_REPORT_NAME))
        if text is None:
            return None, None
        roots, cwd, windows = self._coverage_paths(base_dir, coverage_target)
        run = JsLineCoverage()
        run.add_lcov(text, roots, cwd, windows=windows)
        # 由呼叫端將回傳的 JsLineCoverage 跨模組合併
        # The caller merges the returned JsLineCoverage across modules
        return run.percent(), run


def link_node_modules(run_dir: str, base_dir: str) -> Optional[str]:
    """讓目標的 node_modules 能從執行目錄被解析到（裸露的模組指定符會從匯入檔往上
    逐層尋找）：建立 symlink，在 Windows 上則建立 junction，否則回傳 None（呼叫端會退回
    NODE_PATH，而只有 CommonJS 會遵循它）。拒絕目標目錄中的符號連結與重新剖析點（與 Docker 沙盒一致），
    只接受 `_copy_target` 已驗證過所建立的暫存副本連結（`vibe_target_*`）。
    Makes the target's node_modules resolvable from the run directory (bare specifiers resolve by
    walking up from the importing file): a symlink, a junction on Windows, else None (the caller falls
    back to NODE_PATH, which only CommonJS honours). Refuses symlinks and reparse points in targets
    (matching the Docker sandbox), allowing only links inside a validated `_copy_target` copy (`vibe_target_*`)."""
    source = os.path.join(base_dir, "node_modules")
    try:
        nm_stat = os.lstat(source)
    except OSError:
        return None
    is_validated_copy = os.path.basename(os.path.dirname(os.path.abspath(base_dir))).startswith("vibe_target_")
    if not is_validated_copy and (os.path.islink(source) or _reparse_point(nm_stat)):
        return None
    if not os.path.isdir(source):
        return None
    link = os.path.join(run_dir, "node_modules")
    try:
        os.symlink(source, link, target_is_directory=True)
        return link
    except (OSError, NotImplementedError):
        pass
    if sys.platform == "win32":
        try:
            # 直接呼叫 Win32 API，避免透過 cmd /c mklink 展開路徑中的 &、|、^ 或 %VAR%
            # Call the Win32 API directly instead of cmd /c mklink so &, |, ^ or %VAR% in paths are never expanded
            import _winapi
            _winapi.CreateJunction(source, link)
            return link
        except (ImportError, OSError):
            pass
    return None


class NodeSubprocessSandbox(_NodeCoverageMixin, _sandbox.LocalSubprocessSandbox):
    """用 Node 內建的執行器執行 `node:test` 模組（ESM，test_vh_NNN.mjs）。驅動方式與逾時處理
    和 Python 沙盒相同；不使用 RLIMIT_AS（V8 啟動時會保留很大的位址空間，受限時會中止），
    改以 --max-old-space-size 限制堆積大小。
    Runs `node:test` modules (ESM, test_vh_NNN.mjs) with Node's built-in runner. Same driver and
    timeout handling as the Python sandbox; no RLIMIT_AS (V8 reserves a large address space at
    start-up and aborts under one), the heap is capped with --max-old-space-size instead."""

    def __init__(self, timeout_seconds: int = 30, memory_mb: int = 0, node_bin: str = "node", strip_types: bool = False,
                 supports_typescript: bool = True, node_version: Optional[Tuple[int, int, int]] = None):
        super().__init__(timeout_seconds, memory_mb=memory_mb)
        self.node = shutil.which(node_bin) or node_bin
        self.strip_types = strip_types
        self.supports_typescript = supports_typescript
        # harness 從 detect_node 傳入；沒給時第一次需要涵蓋率才執行 `node --version`（只做一次）
        # Passed by the harness from detect_node; without it `node --version` runs the first time coverage is needed
        # (once)
        self.node_version = node_version
        self._node_version_probed = node_version is not None

    def _node_version_for_coverage(self) -> Optional[Tuple[int, int, int]]:
        if not self._node_version_probed:
            self._node_version_probed = True
            try:
                result = subprocess.run([self.node, "--version"], capture_output=True, text=True, encoding="utf-8",
                                        errors="replace", env=_sandbox.build_safe_env(), timeout=10)
                self.node_version = parse_node_version(result.stdout) if result.returncode == 0 else None
            except (OSError, subprocess.TimeoutExpired):
                self.node_version = None
        return self.node_version

    def _coverage_paths(self, base_dir: str, coverage_target: Optional[str]) -> Tuple[List[str], str, bool]:
        # Node 寫的 SF 是相對於行程 cwd（實體路徑）或模組的實體路徑：兩種根目錄（abspath 與 realpath）都接受
        # Node writes SF relative to the process cwd (a physical path) or as the module's physical path: both root
        # spellings (abspath and realpath) are accepted
        root = os.path.abspath(coverage_target or base_dir)
        return [root, os.path.realpath(root)], os.path.realpath(base_dir), sys.platform == "win32"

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
        extra: Dict[str, str] = {"NODE_ENV": "test"}
        nm_dir = os.path.join(base_dir, "node_modules")
        # 副本目錄的 node_modules 由 _copy_target 預先驗證（原始目標的 symlink 已被拒絕）
        # The copy's node_modules was already validated by _copy_target (symlinks in the real target were refused)
        if _sandbox.link_node_modules(run_dir, base_dir) is None and os.path.isdir(nm_dir):
            extra["NODE_PATH"] = nm_dir
        extra.update(_sandbox.sandbox_home_env(run_dir))  # 假家目錄，見 sandbox_home_env ／ fake home, see sandbox_home_env
        extra.update(_sandbox.sandbox_temp_env(run_dir))  # 暫存目錄，見 sandbox_temp_env ／ temp directory, see sandbox_temp_env
        env = _sandbox._without_real_home(_sandbox.build_safe_env(extra))
        _sandbox.apply_custom_env(env, custom_env)
        coverage = collect_coverage and self.js_coverage_problem() is None
        if coverage:
            # V8 的原始涵蓋率資料也固定在執行目錄裡（即使呼叫端的 custom_env 指到別處），逾時被砍掉也會一起刪除
            # V8's raw coverage data is pinned inside the run directory too (even when the caller's custom_env points
            # elsewhere), so it is removed along with it after a kill on a timeout
            env["NODE_V8_COVERAGE"] = os.path.join(run_dir, "v8-coverage")
        # 兩種拼法（abspath 與 realpath，與 _coverage_paths 的篩選相同）各給一個 include：Node 在 POSIX 上回報實體路徑，
        # 但匯入時的拼法也可能是 abspath。Windows 上兩者不同（對應的網路磁碟機、目錄名稱大小寫、junction）時不加
        # include，只靠排除模式與自己的篩選（見 jscoverage._glob_include_roots）
        # One include per spelling (abspath and realpath, the same as the filtering in _coverage_paths): Node reports the
        # physical path on POSIX, but the module may be imported through the abspath spelling. On Windows, when the two
        # differ (a mapped network drive, directory-name case, a junction), no include is given and only the excludes
        # and our own filtering apply (see jscoverage._glob_include_roots)
        include_root = os.path.abspath(coverage_target or base_dir)
        include_roots = [include_root, os.path.realpath(include_root)]
        cmd = node_test_command(self.node, [os.path.join(run_dir, f) for f in filenames],
                                os.path.join(run_dir, "junit.xml"), self.strip_types, coverage, self.memory_mb,
                                lcov_path=os.path.join(run_dir, LCOV_REPORT_NAME) if coverage else None,
                                node_version=self.node_version, coverage_include_root=include_roots,
                                coverage_windows=sys.platform == "win32")
        return cmd, base_dir, env

    def _limits(self, timeout: int) -> Dict[str, int]:
        # V8 啟動時保留大片虛擬位址空間，不能套 RLIMIT_AS（改由 --max-old-space-size 限制），但保留 CPU 與 RLIMIT_NPROC（#290）
        # V8 reserves large virtual address space on startup, so omit RLIMIT_AS (capped via --max-old-space-size),
        # while keeping CPU and RLIMIT_NPROC (#290)
        limits = super()._limits(timeout)
        limits.pop("memory_bytes", None)
        return limits

    def _extract_coverage_percent(self, stdout: str) -> Optional[float]:
        return None  # Node 沒有 pytest-cov 的表格；JS/TS 涵蓋率從 lcov 報告讀（見 _collect_coverage） ／ Node has no pytest-cov table; JS/TS coverage is read from the lcov report (see _collect_coverage)


class NodeDockerSandbox(_NodeCoverageMixin, DockerSandbox):
    """容器沙盒的 Node 版本：同樣的強化措施，換成 Node 映像檔（docker/sandbox-node.Dockerfile）。
    The Node flavour of the container sandbox: same hardening, a Node image (docker/sandbox-node.Dockerfile)."""

    def __init__(
        self,
        timeout_seconds: int = 120,
        image: str = DEFAULT_DOCKER_NODE_IMAGE,
        network: str = "none",
        memory: str = "1g",
        cpus: str = "2",
        pids_limit: int = 256,
        docker_bin: str = "docker",
        verify: bool = True,
        strip_types: bool = False,
        supports_typescript: bool = True,
        node_version: Optional[Tuple[int, int, int]] = None,
    ):
        self.strip_types = strip_types
        self.supports_typescript = supports_typescript
        # 映像檔內的 Node 版本（with_probed_node 以 probe_node_version 探測後設定）；未知時不收集涵蓋率，也不另外探測
        # The Node version inside the image (set by with_probed_node from probe_node_version); unknown means no
        # coverage, and no extra probe
        self.node_version = node_version
        super().__init__(timeout_seconds, image, network, memory, cpus, pids_limit, docker_bin, verify)

    def _verify_available(self):
        try:
            super()._verify_available()
        except _sandbox.SandboxUnavailableError as e:
            raise _sandbox.SandboxUnavailableError(str(e).replace("docker/sandbox.Dockerfile", "docker/sandbox-node.Dockerfile")) from e

    @classmethod
    def with_probed_node(cls, has_typescript: bool, **kwargs: Any) -> "NodeDockerSandbox":
        """建立沙盒（確認映像檔存在，否則拋出 SandboxUnavailableError），再用與測試相同的 docker run 前綴在容器內讀
        Node 版本：它決定 JS/TS 涵蓋率旗標與 TypeScript 的型別剝除（只在目標有 TypeScript 時開）；讀不到就不猜。
        Builds the sandbox (the image must exist, or SandboxUnavailableError is raised), then reads the Node version
        inside the container with the same docker run prefix as the tests: it decides the JS/TS coverage flags and
        TypeScript type stripping (on only when the target has TypeScript); no guessing when it cannot be read."""
        sandbox = cls(**kwargs)
        sandbox.node_version = sandbox.probe_node_version()
        sandbox.supports_typescript = sandbox.node_version is not None and sandbox.node_version >= MIN_NODE_VERSION_TS
        sandbox.strip_types = has_typescript and sandbox.supports_typescript
        return sandbox

    def probe_node_version(self) -> Optional[Tuple[int, int, int]]:
        """映像檔內的 Node 版本：用與測試相同的 `docker run` 前綴（同樣的使用者、掛載與限制）執行 `node --version`，
        查不到時為 None。映像檔已由建構時的 `image inspect` 確認存在，不會觸發 pull；容器內有 `timeout` 兜底，
        主機端逾時則移除容器（與測試批次相同）。
        The Node version inside the image: `node --version` run with the same `docker run` prefix as the tests
        (same user, mounts and limits), or None when it cannot be read. The image's presence was confirmed by the
        `image inspect` at construction, so no pull is triggered; an in-container `timeout` backstops the command and
        a host-side timeout removes the container (as a test batch does)."""
        try:
            with tempfile.TemporaryDirectory(prefix="vibe_node_probe_") as run_dir, \
                    tempfile.TemporaryDirectory(prefix="vibe_node_target_") as base_dir:
                cmd = self._docker_run_prefix(run_dir, base_dir, {"HOME": "/tmp"}) + [
                    self.image, "timeout", "--kill-after=5", "20", "node", "--version"]
                try:
                    result = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
                                            env=self._cli_env())
                except subprocess.TimeoutExpired:
                    self._after_timeout(cmd)
                    return None
                except Exception:
                    raise
                except BaseException:
                    self._after_timeout(cmd)
                    raise
        except OSError:
            return None
        return parse_node_version(result.stdout) if result.returncode == 0 else None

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
        target = container_target_dir(base_dir)
        env = {"HOME": "/tmp", "NODE_ENV": "test", "NODE_PATH": f"{target}/node_modules"}
        _sandbox.apply_custom_env(env, custom_env)
        cmd = self._docker_run_prefix(run_dir, base_dir, env)
        # 若目標含有 node_modules，以唯讀 bind 掛載至 /sandbox/node_modules，讓容器內 ESM 測試可解析裸 specifier（#300）
        # When the target has node_modules, mount it read-only at /sandbox/node_modules so ESM tests in /sandbox
        # resolve bare specifiers (#300)
        host_nm = os.path.join(os.path.abspath(base_dir), "node_modules")
        try:
            nm_stat = os.lstat(host_nm)
        except OSError:
            nm_stat = None
        if nm_stat is not None and os.path.isdir(host_nm) and not os.path.islink(host_nm) and not _reparse_point(nm_stat):
            cmd += ["--mount", self._bind(host_nm, f"{CONTAINER_RUN_DIR}/node_modules", readonly=True)]
        cmd += [self.image, "timeout", "--kill-after=5", str(self._effective_timeout(timeout_seconds))]
        coverage = collect_coverage and self.js_coverage_problem() is None
        cmd += node_test_command("node", [f"{CONTAINER_RUN_DIR}/{f}" for f in filenames],
                                 f"{CONTAINER_RUN_DIR}/junit.xml", self.strip_types, coverage, 0,
                                 lcov_path=f"{CONTAINER_RUN_DIR}/{LCOV_REPORT_NAME}" if coverage else None,
                                 node_version=self.node_version,
                                 coverage_include_root=self._container_coverage_root(base_dir, coverage_target),
                                 coverage_windows=False)  # 容器內一律 POSIX ／ always POSIX inside the container
        return cmd, run_dir, self._cli_env()

    def _container_coverage_root(self, base_dir: str, coverage_target: Optional[str]) -> str:
        """涵蓋率根目錄在容器內的路徑：coverage_target 在掛載的目標底下時改寫成容器路徑，否則就是目標掛載點。
        The coverage root's path inside the container: coverage_target rewritten to the container when it lies under
        the mounted target, the target mount point otherwise."""
        target = container_target_dir(base_dir)
        if coverage_target:
            rewritten = rewrite_host_paths(os.path.abspath(coverage_target), self._path_mapping(base_dir))
            if rewritten == target or rewritten.startswith(target + "/"):
                return rewritten
        return target

    def _coverage_paths(self, base_dir: str, coverage_target: Optional[str]) -> Tuple[List[str], str, bool]:
        # 容器內：cwd 是目標掛載點（-w），SF 是容器路徑（/work/<name>/...，或相對於它）；目標相對路徑與主機無關，
        # 所以不必改寫回主機路徑就能和本機執行的結果合併；/sandbox 底下的測試模組不在根目錄內，自然被排除
        # Inside the container: the cwd is the target mount point (-w) and SF values are container paths
        # (/work/<name>/..., or relative to it); target-relative paths do not depend on the host, so they merge with
        # local results without being rewritten back to host paths; the test modules under /sandbox are outside the
        # root and drop out
        return [self._container_coverage_root(base_dir, coverage_target)], container_target_dir(base_dir), False


@dataclass(frozen=True)
class NodeRuntime:
    """JS/TS 測試的 Node 執行環境。`sandbox` 為 None 時沒有可用的執行環境，原因在 `problem`；`label` 是
    RunMetadata.node_runtime（例如 "node v22.9.0"），只有沙盒建立成功時才有值；`ts_problem` 是目標有 TypeScript、
    執行環境卻無法剝除型別時的證據缺口。
    The Node runtime for the JS/TS tests. With `sandbox` None there is no usable runtime and `problem` says why;
    `label` is RunMetadata.node_runtime (e.g. "node v22.9.0") and is only set once the sandbox exists; `ts_problem` is
    the evidence gap when the target has TypeScript but the runtime cannot strip types."""
    sandbox: Optional[_sandbox.Sandbox]
    label: Optional[str] = None
    problem: Optional[str] = None
    ts_problem: Optional[str] = None


def build_node_sandbox(provider: str, node_bin: str, image: str, sandbox: SandboxSettings,
                       has_typescript: bool) -> NodeRuntime:
    """供 `node:test` 模組使用的沙盒：缺少執行環境是 JS/TS 測試的證據缺口，絕不是啟動失敗（docker 映像檔不存在時
    拋出 SandboxUnavailableError，由執行器揭露）。docker provider 用映像檔自帶的 Node，不需要主機上的 node。
    The sandbox for `node:test` modules: a missing runtime is an evidence gap for the JS/TS tests, never a start-up
    failure (a missing docker image raises SandboxUnavailableError, which the executor discloses). The docker provider
    uses the image's own Node and needs no node binary on the host."""
    node_sandbox: _sandbox.Sandbox
    version: Optional[Tuple[int, int, int]]
    if provider == "docker":
        docker = sandbox.docker
        docker_sandbox = NodeDockerSandbox.with_probed_node(
            has_typescript, timeout_seconds=sandbox.timeout, image=image, network=docker.network, memory=docker.memory,
            cpus=docker.cpus, pids_limit=docker.pids_limit, docker_bin=docker.bin,
        )
        version, supports_ts = docker_sandbox.node_version, docker_sandbox.supports_typescript
        label = f"docker {image}" + (f" (node v{'.'.join(map(str, version))})" if version else "")
        node_sandbox = docker_sandbox
    else:
        path, version, problem = _sandbox.detect_node(node_bin)
        if path is None or version is None:
            return NodeRuntime(sandbox=None, problem=problem)
        label = f"node v{'.'.join(map(str, version))}"
        supports_ts = version >= MIN_NODE_VERSION_TS
        node_sandbox = NodeSubprocessSandbox(
            timeout_seconds=sandbox.timeout, memory_mb=sandbox.memory_mb, node_bin=node_bin,
            strip_types=has_typescript and supports_ts, supports_typescript=supports_ts, node_version=version,
        )
    ts_problem: Optional[str] = None
    if has_typescript and not supports_ts:
        min_ts = '.'.join(map(str, MIN_NODE_VERSION_TS))
        found = label if version is not None else bi(f"無法讀取 {label} 內的 Node 版本", f"the Node version inside {label} could not be read")
        ts_problem = bi(
            f"TypeScript 測試需要 Node >= {min_ts}（型別剝除）；找到的是 {found}",
            f"TypeScript tests need Node >= {min_ts} (type stripping); found {found}"
        )
    return NodeRuntime(sandbox=node_sandbox, label=label, ts_problem=ts_problem)
