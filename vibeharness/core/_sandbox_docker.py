"""Docker 容器沙盒實作（由 `vibeharness/core/sandbox.py` 公開再匯出）。
Docker container sandbox implementation (re-exported publicly from `vibeharness/core/sandbox.py`).
"""

import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from vibeharness.core import sandbox as _sandbox
from vibeharness.core.i18n import bi
from vibeharness.core.settings import DEFAULT_DOCKER_IMAGE

CONTAINER_WORK_ROOT = "/work"      # 目標掛載在 /work/<目標名稱> ／ the target is mounted at /work/<target name>
CONTAINER_RUN_DIR = "/sandbox"     # 產生的測試模組、JUnit XML 與涵蓋率資料 ／ generated test modules, JUnit XML and coverage data
# 容器裡 coverage 的空設定檔（容器一定是 Linux；見 sandbox.empty_coverage_config）
# The empty coverage config inside the container (the container is always Linux; see sandbox.empty_coverage_config)
CONTAINER_COVERAGE_CONFIG = "/dev/null"
# 轉送給 docker CLI 本身（絕不進入容器），讓遠端 daemon／context 能繼續運作
# Forwarded to the docker CLI itself (never into the container) so remote daemons / contexts keep working
_DOCKER_CLI_ENV_VARS = {"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"}
# 容器在 Windows 主機與 root harness 下使用的 nobody uid／gid ／ The nobody uid / gid the container uses on Windows hosts and under a root harness
_NOBODY_ID = 65534


def container_target_dir(host_dir: str) -> str:
    """目標目錄在容器內的掛載位置。
    Where the target directory is mounted inside the container."""
    name = os.path.basename(os.path.normpath(host_dir))
    if name in (".", "..") or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        name = "target"
    return f"{CONTAINER_WORK_ROOT}/{name}"


def rewrite_host_paths(text: str, mapping: List[Tuple[str, str]], windows: Optional[bool] = None) -> str:
    """
    把每個已對應主機目錄底下的主機路徑，換成對應的容器路徑。
    本機沙盒也用它把目標對到暫存副本，再把副本對回目標（#351）。
    產生的測試內嵌有主機的絕對路徑（sys.path 插入、importlib 的檔案位置）；在容器內
    這些路徑必須指向掛載點。在 Windows 上，路徑的原始、repr 跳脫與正斜線三種形式
    都以不分大小寫方式比對，而反斜線分隔符會變成 '/'。
    Replaces host paths under each mapped host directory with the corresponding container path.
    The local sandboxes use it too, to map the target to its throwaway copy and the copy back (#351).
    Generated tests embed absolute host paths (sys.path inserts, importlib file locations); inside the
    container those must point at the mount. On Windows the raw, repr-escaped and forward-slash forms of
    the path are matched case-insensitively and backslash separators become '/'.
    """
    windows = sys.platform == "win32" if windows is None else windows
    alternatives: List[Tuple[str, str]] = []
    for host, container in mapping:
        variants = {host}
        if windows:
            variants |= {host.replace("\\", "\\\\"), host.replace("\\", "/")}
        alternatives += [(v, container) for v in variants]
    if not alternatives:
        return text
    # 最長的優先，讓已對應的目錄在同一位置勝過其已對應的父目錄
    # Longest first so a mapped directory wins over its mapped parent at the same position
    alternatives.sort(key=lambda a: len(a[0]), reverse=True)
    separator = r"(?:\\\\|\\|/)" if windows else "/"
    name_char = r"[^\\/'\"\s]" if windows else r"[^/'\"\s]"
    pattern = re.compile(
        "(?:" + "|".join(f"(?P<g{i}>{re.escape(v)})" for i, (v, _) in enumerate(alternatives)) + ")"
        # 比對必須結束在路徑邊界：C:\proj 不能比對到 C:\proj2
        # The match must end at a path boundary: C:\proj must not match C:\proj2
        + r"(?![A-Za-z0-9_.-])"
        + f"(?P<tail>(?:{separator}{name_char}*)*)",
        re.IGNORECASE if windows else 0
    )

    def replace(match: "re.Match") -> str:
        container = next(c for i, (_, c) in enumerate(alternatives) if match.group(f"g{i}") is not None)
        return container + re.sub(separator, "/", match.group("tail"))

    # Windows 的檔案 URL 在 authority 之後帶著磁碟機代號（file:///C:/proj/x.mjs）；一旦
    # 磁碟機路徑變成 /work/proj，URL 必須正好保留三個斜線（file:///work/proj/x.mjs）
    # A Windows file URL carries the drive after the authority (file:///C:/proj/x.mjs); once the
    # drive path becomes /work/proj the URL must keep exactly three slashes (file:///work/proj/x.mjs)
    return pattern.sub(replace, text).replace("file:////", "file:///")


class DockerSandbox(_sandbox.LocalSubprocessSandbox):
    """
    在用完即丟的 Docker 容器中執行每個 pytest 批次，而這「是」一道隔離邊界：
    （預設）無網路、唯讀的根檔案系統與唯讀的目標掛載、卸除所有 capability、
    禁止提權、非特權使用者、記憶體／CPU／PID 限制，且只有此處明確設定的
    環境變數。只有每次執行專用的暫存目錄可寫入。
    目標掛載在 /work/<name>；產生的程式碼中的主機路徑會被改寫成該位置。
    映像檔必須已經包含 pytest、pytest-cov 與目標的相依套件，因為容器沒有網路
    可以安裝它們（見 docker/sandbox.Dockerfile）。
    Runs each pytest batch in a throwaway Docker container, which IS an isolation boundary:
    no network (by default), read-only root filesystem and read-only target mount, all capabilities
    dropped, no privilege escalation, an unprivileged user, memory / CPU / PID limits, and only the
    environment variables set explicitly here. Only the per-run temp directory is writable.
    The target is mounted at /work/<name>; host paths in generated code are rewritten to it.
    The image must already contain pytest, pytest-cov and the target's dependencies, because the
    container has no network to install them (see docker/sandbox.Dockerfile).
    """
    # 容器裡的程式碼看不到 harness 的 /proc：不需要（也不該為此犧牲除錯能力）讓 harness 不可 dump
    # Code in the container cannot see the harness's /proc: no need to make the harness non-dumpable (and lose
    # debuggability for it)
    _hardens_harness = False

    def startup_modules(self) -> Optional[FrozenSet[str]]:
        """容器裡的 Python 是映像檔的，不是 harness 的，這裡不量：只查固定清單（RUNNER_MODULES 與標準函式庫）。
        映像檔啟動時的匯入由 Docker 版的漂移測試保證都在固定清單裡（GHSA-7w9x-2hhm-qqwp）。
        The Python in the container is the image's, not the harness's, so nothing is measured here: only the fixed
        lists (RUNNER_MODULES and the standard library) are checked. The Docker drift test keeps the image's start-up
        imports on those lists (GHSA-7w9x-2hhm-qqwp)."""
        return frozenset()

    def __init__(
        self,
        timeout_seconds: int = 120,
        image: str = DEFAULT_DOCKER_IMAGE,
        network: str = "none",
        memory: str = "1g",
        cpus: str = "2",
        pids_limit: int = 256,
        docker_bin: str = "docker",
        verify: bool = True
    ):
        super().__init__(timeout_seconds, memory_mb=0)
        self.image = image
        self.network = network
        self.memory = memory
        self.cpus = str(cpus)
        self.pids_limit = int(pids_limit)
        self.docker = shutil.which(docker_bin) or docker_bin
        if verify:
            self._verify_available()

    def _verify_available(self):
        if not shutil.which(self.docker):
            raise _sandbox.SandboxUnavailableError(bi(
                "sandbox_provider 'docker' 需要 PATH 上有 docker CLI；請安裝 Docker 或改用 'local_subprocess'。",
                "sandbox_provider 'docker' needs the docker CLI on PATH; install Docker or use 'local_subprocess'."
            ))
        try:
            result = subprocess.run(
                [self.docker, "image", "inspect", self.image],
                capture_output=True, text=True, encoding="utf-8", errors="replace", env=self._cli_env(), timeout=60
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise _sandbox.SandboxUnavailableError(bi(f"Docker 無法使用：{e}", f"Docker is not usable: {e}")) from e
        if result.returncode != 0:
            raise _sandbox.SandboxUnavailableError(bi(
                f"Docker 映像檔 '{self.image}' 無法取得（或 Docker 服務未啟動）：{result.stderr.strip()}",
                f"Docker image '{self.image}' is not available (or the Docker daemon is not running): "
                f"{result.stderr.strip()}"
            ) + f"\n{bi('建置指令', 'Build it with')}: docker build -t {self.image} -f docker/sandbox.Dockerfile .")

    @staticmethod
    def _cli_env() -> Dict[str, str]:
        env = _sandbox.build_safe_env()
        env.update({k: v for k, v in os.environ.items() if k.upper() in _DOCKER_CLI_ENV_VARS})
        return env

    @staticmethod
    def _path_mapping(base_dir: str) -> List[Tuple[str, str]]:
        # 只有目標被掛載，所以只有目標自己的路徑能被改寫成容器路徑。
        # 父目錄是刻意「不」對應的：把同層目錄的路徑改寫成
        # /work/<sibling> 會指向容器內不存在的檔案，而
        # 保留主機路徑則讓失敗（及其原因）一目了然。
        # Only the target is mounted, so only the target's own paths can be rewritten to the
        # container. The parent directory is deliberately NOT mapped: rewriting a sibling path
        # to /work/<sibling> would point at a file that does not exist in the container, while
        # leaving the host path intact makes the failure (and its cause) obvious.
        dest = container_target_dir(base_dir)
        mapping = [(base_dir, dest)]
        # 若目標路徑經過符號連結，同步對應解析後的 realpath，讓內嵌實路徑的測試與探針在容器內也能改寫（#386）
        # When base_dir goes through a symlink, map its realpath too so tests and probes embedding the resolved path rewrite inside the container (#386)
        if os.path.exists(base_dir):
            real = os.path.realpath(base_dir)
            if real != base_dir:
                mapping.append((real, dest))
        return mapping

    def _prepare_code(self, code: str, base_dir: str) -> str:
        return rewrite_host_paths(code, self._path_mapping(base_dir))

    def _copy_target(self, base_dir: str, exclude: Sequence[str] = ()) -> Optional[str]:
        # 容器以唯讀掛載目標並以它為工作目錄：寫入會失敗，不需要副本（#351）
        # The container mounts the target read-only as its working directory: writes fail, so no copy is needed (#351)
        return None

    @staticmethod
    def _csv_mount_field(key: str, value: str) -> str:
        # Docker `--mount` 由 Go encoding/csv 解析：CR 與 NUL 無法安全表示（CRLF 會被改寫成 LF），
        # 而逗號、雙引號與換行則需將欄位以雙引號包住並把 `"` 加倍為 `""`
        # Docker `--mount` is parsed by Go's encoding/csv: CR and NUL cannot be represented faithfully (CRLF is
        # normalized to LF), while commas, quotes and newlines require RFC-4180 quoting with doubled `""`
        if "\r" in value or "\x00" in value:
            raise ValueError(f"Docker mount {key} path cannot contain CR or NUL: {value!r}")
        field = f"{key}={value}"
        if any(ch in value for ch in (",", '"', "\n")):
            escaped = field.replace('"', '""')
            return f'"{escaped}"'
        return field

    @staticmethod
    def _bind(source: str, target: str, readonly: bool) -> str:
        src = DockerSandbox._csv_mount_field("source", source)
        dst = DockerSandbox._csv_mount_field("target", target)
        return f"type=bind,{src},{dst}" + (",readonly" if readonly else "")

    @staticmethod
    def _user() -> str:
        # POSIX 上使用主機使用者，讓寫入執行目錄的檔案仍可刪除；否則使用 nobody。
        # 以 root 執行的 harness（CI 中很常見）否則會默默跑出 root 容器，與
        # 文件所述的非 root 隔離相牴觸；因此改用 nobody，並把執行目錄交給它。
        # The host user on POSIX, so files written to the run directory stay removable; otherwise nobody.
        # A root harness (common in CI) would otherwise silently run a root container, contradicting
        # the documented non-root isolation; nobody is used instead and the run dir is handed to it.
        if sys.platform == "win32":
            return f"{_NOBODY_ID}:{_NOBODY_ID}"
        if os.getuid() == 0:
            return f"{_NOBODY_ID}:{_NOBODY_ID}"
        return f"{os.getuid()}:{os.getgid()}"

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
        env = {
            "PYTHONPATH": f"{target}:{CONTAINER_WORK_ROOT}",
            "COVERAGE_FILE": f"{CONTAINER_RUN_DIR}/.coverage",
            # coverage 的設定檔固定是空檔（見 CONTAINER_COVERAGE_CONFIG）
            # coverage's config is pinned to an empty file (see CONTAINER_COVERAGE_CONFIG)
            "COVERAGE_RCFILE": CONTAINER_COVERAGE_CONFIG,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONIOENCODING": "utf-8",
            "HOME": "/tmp",
            # 不自動載入 sys.path 上的 pytest11 外掛（見 sandbox.PYTEST_PLUGIN_ENV）
            # No autoloading of the pytest11 plugins on sys.path (see sandbox.PYTEST_PLUGIN_ENV)
            **_sandbox.PYTEST_PLUGIN_ENV,
        }
        _sandbox.apply_custom_env(env, custom_env)
        cmd = self._docker_run_prefix(run_dir, base_dir, env)
        cmd += [self.image, "timeout", "--kill-after=5", str(self._effective_timeout(timeout_seconds)),
                "python", "-m", "pytest", *[f"{CONTAINER_RUN_DIR}/{f}" for f in filenames]]
        cmd += self._pytest_options(CONTAINER_RUN_DIR, f"{CONTAINER_RUN_DIR}/junit.xml", "/dev/null")
        if collect_coverage:
            cov = target
            if coverage_target:
                cov = rewrite_host_paths(os.path.abspath(coverage_target), self._path_mapping(base_dir))
            cmd.extend([*_sandbox.coverage_plugin_options(CONTAINER_COVERAGE_CONFIG),
                        f"--cov={cov}", "--cov-report=term-missing"])
        return cmd, run_dir, self._cli_env()

    def _docker_run_prefix(self, run_dir: str, base_dir: str, env: Dict[str, str]) -> List[str]:
        """帶有強化旗標、掛載與環境變數的 `docker run`，到映像檔之前（不含映像檔）為止。
        `docker run` with the hardening flags, mounts and environment, up to (not including) the image."""
        target = container_target_dir(base_dir)
        if hasattr(os, "getuid") and os.getuid() == 0:
            # 容器會以 nobody 身分把 junit.xml／涵蓋率寫進執行目錄（見 _user）；root 擁有的 0755 目錄會讓每次執行都失敗
            # 且沒有報告。把目錄交給 nobody（0700）而不是開放給所有人（0777）：主機上的其他使用者不能在裡面放檔案或
            # 換掉報告；root harness 本來就讀得到、也刪得掉。執行目錄裡沒有容器要寫入的子目錄（Node 的 V8 涵蓋率暫存
            # 在容器的 /tmp tmpfs），我們寫入的測試模組維持 root 擁有、0644，nobody 讀得到。
            # 注意：啟用 userns-remap 的 daemon 會把容器的 nobody 對應到另一個主機 uid，root harness 需要停用它
            # （或以非 root 執行 harness，容器就以同一個 uid 執行）
            # The container writes junit.xml/coverage into the run dir as nobody (see _user); a root-owned 0755 dir would
            # make every run fail with no report. The dir is handed to nobody (0700) rather than opened to everyone
            # (0777): other host users cannot drop files into it or swap the reports; the root harness can read and
            # remove it anyway. The run dir has no sub-directory the container writes into (Node keeps its V8 coverage
            # scratch data in the container's /tmp tmpfs), and the test modules we write stay root-owned 0644, readable
            # by nobody.
            # NOTE: a daemon with userns-remap maps the container's nobody to another host uid; a root harness needs it
            # disabled (or run the harness as non-root, and the container runs as that same uid)
            os.chown(run_dir, _NOBODY_ID, _NOBODY_ID)
            os.chmod(run_dir, 0o700)

        # `timeout` 是容器內的最後防線：如果主機端的清理（docker rm -f）
        # 失敗了，pytest 仍會死掉而不是永遠跑下去。它的 124 結束碼與 TIMEOUT_EXIT_CODE 一致。
        # 它使用這次執行自己的預算：逐一測試的重跑不能拿到整個批次的預算。
        # `timeout` is the in-container backstop: if the host-side cleanup (docker rm -f) ever
        # fails, pytest still dies instead of running forever. Its 124 exit matches TIMEOUT_EXIT_CODE.
        # It uses this run's own budget: a per-test rerun must not get the whole batch budget.
        cmd = [
            self.docker, "run", "--rm",
            "--name", f"vibeharness-{uuid.uuid4().hex[:12]}",
            "--network", self.network,
            "--read-only", "--tmpfs", "/tmp:rw,nosuid,noexec,size=256m",
            "--memory", self.memory, "--memory-swap", self.memory, "--cpus", self.cpus, "--pids-limit", str(self.pids_limit),
            # 容器寫進可寫入 bind（即主機磁碟）的單一檔案與本機沙盒同樣以 64 MiB 為上限；不留 daemon 端的日誌
            # （預設的 json-file 會把容器的全部輸出另外寫到主機的 /var/lib/docker，沒有上限）。附加模式的
            # `docker run` 照樣把輸出串流給 CLI
            # A single file the container writes into the writable bind (that is, the host disk) is capped at 64 MiB like
            # in the local sandbox; no daemon-side log (the default json-file writes all of the container's output
            # again into the host's /var/lib/docker, without a cap). An attached `docker run` still streams the output
            # to the CLI
            "--ulimit", f"fsize={_sandbox.SANDBOX_MAX_FILE_BYTES}", "--log-driver", "none",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", self._user(),
            "--mount", self._bind(base_dir, target, readonly=True),
            # 注意：noexec／nosuid 無法套用在這個可寫入的 bind 上：--mount type=bind
            # 不接受裸的掛載旗標，而 -v 的模式欄位只接受 ro／propagation／selinux。
            # 可寫入區域仍受非 root 使用者、no-new-privileges、資源
            # 限制與唯讀根檔案系統所約束。
            # NOTE: noexec/nosuid cannot be applied to this writable bind: --mount type=bind
            # rejects bare mount flags and the -v mode field only accepts ro/propagation/selinux.
            # The writable area stays bounded by non-root user, no-new-privileges, resource
            # limits and the read-only root filesystem.
            "--mount", self._bind(run_dir, CONTAINER_RUN_DIR, readonly=False),
            "-w", target,
        ]
        for key, value in env.items():
            cmd += ["-e", f"{key}={value}"]
        return cmd

    def _limits(self, timeout: int) -> Dict[str, int]:
        # 容器自帶 --memory／--cpus 與容器內的 `timeout`；主機上的 docker CLI 只受單檔大小上限約束（POSIX），讓它寫進
        # 擷取暫存檔的 stdout／stderr 不會無限成長（見 _after_output_cap）
        # The container carries --memory/--cpus and the in-container `timeout`; the docker CLI on the host is only bound
        # by the per-file size cap (POSIX), so the stdout / stderr it writes into the capture temp files cannot grow
        # without bound (see _after_output_cap)
        return {"file_bytes": _sandbox.SANDBOX_MAX_FILE_BYTES}

    def _after_output_cap(self, cmd: List[str]) -> bool:
        """docker CLI 寫不下超過上限的輸出（EFBIG，SIGXFSZ 已被忽略）就以錯誤結束，容器卻還在跑、可能還在寫報告：
        移除容器（與逾時相同），這次結果記成無法正常執行。
        The docker CLI exits with an error once it cannot write output beyond the cap (EFBIG, SIGXFSZ is ignored), while
        the container keeps running and may still be writing the reports: the container is removed (as on a timeout) and
        this outcome is recorded as not run correctly."""
        self._after_timeout(cmd)
        return True

    def _after_timeout(self, cmd: List[str]):
        # 砍掉 docker CLI 不會停止容器；要明確移除它。容器建立時帶 --rm，若 daemon 正同步移除中則短暫重試（#578）
        # Killing the docker CLI does not stop the container; remove it explicitly. Containers run with --rm, so retry
        # briefly if the daemon reports removal is already in progress (#578)
        name = cmd[cmd.index("--name") + 1]
        attempts = 4
        try:
            for attempt in range(attempts):
                result = subprocess.run([self.docker, "rm", "-f", name], capture_output=True, env=self._cli_env(), timeout=60)
                if getattr(result, "returncode", 0) == 0:
                    return
                raw_err = getattr(result, "stderr", None) or b""
                err = raw_err.decode("utf-8", errors="replace") if isinstance(raw_err, (bytes, bytearray)) else str(raw_err)
                low = err.lower()
                if "no such container" in low:
                    return
                if "removal of container" in low and "in progress" in low and attempt < attempts - 1:
                    time.sleep(0.25)
                    continue
                _sandbox.logger.warning(bi(f"'{self.docker} rm -f {name}' 失敗（rc={result.returncode}）；"
                                           "容器受其內部逾時限制，但可能殘留。",
                                           f"'{self.docker} rm -f {name}' failed (rc={result.returncode}); "
                                           "the container is bounded by its in-container timeout but may linger."))
                return
        except (OSError, subprocess.TimeoutExpired) as e:
            _sandbox.logger.warning(bi(f"逾時後無法移除容器 {name}：{e}", f"Could not remove container {name} after timeout: {e}"))
