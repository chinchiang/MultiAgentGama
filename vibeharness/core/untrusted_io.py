"""不受信任檔案的安全讀取原語：拒絕 symlink／重新剖析點、FIFO／裝置等非一般檔案、硬連結（可選）與超過上限的檔案。
`read_untrusted_bytes` 只檢查路徑的最後一段；相對於某個 root 的路徑用 `read_untrusted_under`，它檢查每一段（#434）。
供設定檔自動探索（`settings.py`）、沙盒報告讀回（`sandbox.py`）、JS 涵蓋率 lcov 讀回（`jscoverage.py`）、引文出處的
目標程式碼檔（`agents/blackbox/hardening.py`）與宣告文件（`declarations.py`）共用，避免設定載入器反向依賴 JS 涵蓋率模組。
Safe read primitives for untrusted files: refuses symlinks / reparse points, non-regular files such as FIFOs /
devices, hard links (optional) and oversized files. `read_untrusted_bytes` checks only the last component of its
path; a path relative to a root goes through `read_untrusted_under`, which checks every component (#434). Shared by
config auto-discovery (`settings.py`), sandbox report readback (`sandbox.py`), JS coverage lcov readback
(`jscoverage.py`), the target code files read as quote sources (`agents/blackbox/hardening.py`) and the declaration
documents (`declarations.py`), eliminating the inverted settings -> jscoverage dependency."""
import errno
import logging
import os
import re
import stat
from typing import List, Optional, Tuple

from vibeharness.core.i18n import bi

logger = logging.getLogger("VibeHarness.UntrustedIO")

# 讀回的 junit.xml／lcov 報告的大小上限：與本機沙盒（RLIMIT_FSIZE）和 docker 沙盒（--ulimit fsize）寫檔的上限相同，
# 正常寫出的報告不會超過它
# The size cap of a junit.xml / lcov report read back: the same as the cap on writing a file in the local sandbox
# (RLIMIT_FSIZE) and the docker sandbox (--ulimit fsize), so a report written normally never exceeds it
MAX_REPORT_BYTES = 64 * 1024 * 1024


_SYMLINK = ("它是 symlink／重新剖析點", "it is a symbolic link / reparse point")


def _reparse_point(st: os.stat_result) -> bool:
    """Windows 的重新剖析點（symlink、junction 等）；其他平台一律 False。
    A Windows reparse point (symlink, junction and so on); always False elsewhere."""
    return bool(getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _read_open_fd(
    fd: int,
    max_bytes: int,
    *,
    allow_hardlinks: bool = False,
    expected_identity: Optional[Tuple[int, int]] = None,
) -> Tuple[Optional[bytes], Optional[Tuple[str, str]], bool]:
    """檢查已開啟的檔案描述子並讀出位元組（一律關閉 `fd`）：只接受一般檔案、單一硬連結（除非允許）與不超過 `max_bytes`。
    Validates an open file descriptor and reads its bytes (always closing `fd`): accepts only regular files, a single
    hard link (unless allowed), and at most `max_bytes`."""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, ("它不是一般檔案", "it is not a regular file"), True
        if expected_identity is not None and (st.st_dev, st.st_ino) != expected_identity:
            return None, ("檢查之後被換掉了", "it was replaced after being checked"), True
        if not allow_hardlinks and st.st_nlink > 1:
            return None, ("它有其他硬連結", "it has other hard links"), True
        if st.st_size > max_bytes:
            return None, (f"超過 {max_bytes} 位元組的上限", f"it exceeds the {max_bytes}-byte cap"), True
        chunks: List[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        if remaining <= 0:
            return None, (f"超過 {max_bytes} 位元組的上限", f"it exceeds the {max_bytes}-byte cap"), True
    except OSError as e:
        return None, (f"無法讀取（{e}）", f"it is unreadable ({e})"), True
    finally:
        os.close(fd)
    return b"".join(chunks), None, True


def read_untrusted_bytes(
    path: str, max_bytes: int, *, allow_hardlinks: bool = False
) -> Tuple[Optional[bytes], Optional[Tuple[str, str]], bool]:
    """安全讀取不受信任來源的檔案位元組：回傳 `(bytes, None, True)`；檔案不存在時 `(None, None, False)`；
    被拒絕或無法讀取時 `(None, (中文原因, 英文原因), True)`。POSIX 以 `O_NOFOLLOW | O_NONBLOCK` 開啟，Windows 則在開啟前
    以 `lstat` 拒絕 symlink／重新剖析點並在開啟後比對 `(st_dev, st_ino)`；只接受不超過 `max_bytes` 的一般檔案。兩者都只
    檢查 `path` 的最後一段：中間的目錄是 symlink 時會被跟著走，相對於 root 的路徑請用 `read_untrusted_under`（#434）。
    Safely reads bytes from an untrusted file: returns `(bytes, None, True)`; `(None, None, False)` when missing;
    `(None, (zh_reason, en_reason), True)` when refused or unreadable. Opens with `O_NOFOLLOW | O_NONBLOCK` on POSIX
    and verifies `lstat` / `fstat` identity, accepting only regular files up to `max_bytes`. On POSIX and on Windows
    alike only the last component of `path` is checked: a directory on the way that is a symlink is followed, so a
    path relative to a root belongs in `read_untrusted_under` (#434)."""
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return None, None, False
    except OSError as e:
        return None, (f"無法讀取（{e}）", f"it is unreadable ({e})"), True
    if stat.S_ISLNK(before.st_mode) or _reparse_point(before):
        return None, _SYMLINK, True
    if not stat.S_ISREG(before.st_mode):
        return None, ("它不是一般檔案", "it is not a regular file"), True
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
    flags |= getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, None, False
    except OSError as e:
        if e.errno == errno.ELOOP:  # 檢查之後才被換成 symlink ／ swapped for a symlink after the check
            return None, _SYMLINK, True
        return None, (f"無法讀取（{e}）", f"it is unreadable ({e})"), True
    return _read_open_fd(
        fd, max_bytes, allow_hardlinks=allow_hardlinks, expected_identity=(before.st_dev, before.st_ino)
    )


_SYMLINKED_DIRECTORY = ("路徑上的目錄是符號連結", "a directory on the path is a symlink")
_OUTSIDE_ROOT = ("它在 root 之外", "it lies outside the root")
_NOT_RELATIVE = ("它不是相對路徑", "it is not a relative path")
_SUPPORTS_DIR_FD = os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")


def _read_untrusted_under_dir_fd(
    base: str, parts: List[str], max_bytes: int
) -> Tuple[Optional[bytes], Optional[Tuple[str, str]], bool]:
    """POSIX 逐層 `openat`（`dir_fd`）讀取（#566）：先開啟 `base`（`root` 本身可為 symlink），再以
    `O_DIRECTORY | O_NOFOLLOW` 逐層開啟每個中間目錄，最後以 `O_NOFOLLOW | O_NONBLOCK` 經父目錄 `dir_fd` 開啟目標檔案，
    全程不再以路徑字串重開，消除目錄抽換的 TOCTOU 競態視窗。
    POSIX per-level `openat` (`dir_fd`) read (#566): opens `base` once (`root` itself may be a symlink), steps through
    each intermediate directory with `O_DIRECTORY | O_NOFOLLOW`, then opens the leaf via its parent `dir_fd` with
    `O_NOFOLLOW | O_NONBLOCK` without re-resolving string paths, eliminating the directory-swap TOCTOU window."""
    if parts == ["."]:
        return None, ("它不是一般檔案", "it is not a regular file"), True
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(base, dir_flags)
    except FileNotFoundError:
        return None, None, False
    except OSError as e:
        return None, (f"無法讀取（{e}）", f"it is unreadable ({e})"), True
    try:
        for part in parts[:-1]:
            try:
                next_fd = os.open(part, dir_flags | os.O_NOFOLLOW, dir_fd=dir_fd)
            except FileNotFoundError:
                return None, None, False
            except OSError as e:
                if e.errno == errno.ELOOP:
                    return None, _SYMLINKED_DIRECTORY, True
                if e.errno == errno.ENOTDIR:
                    try:
                        if stat.S_ISLNK(os.lstat(part, dir_fd=dir_fd).st_mode):
                            return None, _SYMLINKED_DIRECTORY, True
                    except OSError:
                        pass
                return None, (f"無法讀取（{e}）", f"it is unreadable ({e})"), True
            os.close(dir_fd)
            dir_fd = next_fd
        leaf_flags = (
            os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(parts[-1], leaf_flags, dir_fd=dir_fd)
        except FileNotFoundError:
            return None, None, False
        except OSError as e:
            if e.errno == errno.ELOOP:
                return None, _SYMLINK, True
            return None, (f"無法讀取（{e}）", f"it is unreadable ({e})"), True
    finally:
        os.close(dir_fd)
    return _read_open_fd(fd, max_bytes, allow_hardlinks=False)


def read_untrusted_under(
    root: str, relative: str, max_bytes: int
) -> Tuple[Optional[bytes], Optional[Tuple[str, str]], bool]:
    """讀 `root` 底下以 `/` 分隔的相對路徑 `relative`（#434、#566），回傳值與 `read_untrusted_bytes` 相同（硬連結同樣拒絕）。
    `relative` 以 `/`、`\\` 開頭或帶磁碟代號時，不是相對路徑；正規化後的路徑上任何一段（每一層目錄與檔案本身）是
    symlink／重新剖析點，或路徑（字面上或 realpath）跑出 `root`，都拒絕並寫出原因；`root` 本身是 symlink 沒關係。
    POSIX 上逐層以 `openat`（`dir_fd`）開啟目錄與目標檔案，消除目錄抽換的 TOCTOU 視窗；無 `dir_fd` 的平台（Windows）
    維持逐段 `lstat` 與 `realpath` 後以 `read_untrusted_bytes` 讀取。
    Reads the `/`-separated `relative` path under `root` (#434, #566), with the same return as `read_untrusted_bytes`
    (hard links refused too). A `relative` starting with `/` or `\\`, or carrying a drive letter, is not a relative
    path; a symlink / reparse point on any component of the normalized path (each directory on the way and the file
    itself), or a path that leaves `root` (literally or by realpath), is refused with the reason; `root` itself may be
    a symlink. On POSIX every intermediate directory and the leaf are opened via `openat` (`dir_fd`) to eliminate the
    directory-swap TOCTOU window; platforms without `dir_fd` (Windows) fall back to per-component `lstat`, `realpath`
    and `read_untrusted_bytes`."""
    if relative.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", relative):
        return None, _NOT_RELATIVE, True
    base = os.path.abspath(root)
    path = os.path.normpath(os.path.join(base, *relative.split("/")))
    if os.path.commonpath([base, path]) != base:
        return None, _OUTSIDE_ROOT, True
    parts = os.path.relpath(path, base).split(os.sep)
    if _SUPPORTS_DIR_FD:
        return _read_untrusted_under_dir_fd(base, parts, max_bytes)
    prefix = base
    for depth, part in enumerate(parts, 1):
        prefix = os.path.join(prefix, part)
        try:
            st = os.lstat(prefix)
        except FileNotFoundError:
            return None, None, False
        except OSError as e:
            return None, (f"無法讀取（{e}）", f"it is unreadable ({e})"), True
        if stat.S_ISLNK(st.st_mode) or _reparse_point(st):
            return None, _SYMLINK if depth == len(parts) else _SYMLINKED_DIRECTORY, True
    real_root = os.path.realpath(base)
    if os.path.commonpath([real_root, os.path.realpath(path)]) != real_root:
        return None, _OUTSIDE_ROOT, True
    return read_untrusted_bytes(path, max_bytes)


def read_untrusted_file(path: str, max_bytes: int) -> Tuple[Optional[str], Optional[str]]:
    """讀回沙盒裡不受信任的程式碼可以改寫的檔案（junit.xml、lcov 報告）：(文字, None)；檔案不存在時 (None, None)；
    拒絕或讀不了時 (None, 雙語原因)。被測程式碼（容器裡的 nobody，或本機沙盒的同一使用者）可以把報告換成指向
    主機檔案的 symlink、FIFO 或裝置，所以：POSIX 上以 O_NOFOLLOW 開啟（最後一段是 symlink 就失敗）並加上
    O_NONBLOCK（FIFO 不會讓 harness 卡住）；Windows 沒有 O_NOFOLLOW，改為開啟前以 lstat 拒絕 symlink／重新剖析點，
    開啟後再比對 fstat 與 lstat 是同一個檔案。開啟後只接受一般檔案（S_ISREG）、只有一個硬連結（不能是主機檔案的
    硬連結），且不超過 max_bytes（最多讀 max_bytes + 1 位元組，讀的過程中變大也會被拒絕）。換行正規化成 \\n。
    Reads back a file the untrusted code in the sandbox can rewrite (junit.xml, the lcov report): (text, None); (None,
    None) when it does not exist; (None, bilingual reason) when it is refused or unreadable. The code under test (nobody
    in the container, or the same user in the local sandbox) can replace a report with a symlink to a host file, a
    FIFO or a device, so: on POSIX it is opened with O_NOFOLLOW (fails when the last component is a symlink) plus
    O_NONBLOCK (a FIFO cannot hang the harness); Windows has no O_NOFOLLOW, so a symlink / reparse point is refused
    with lstat before opening and fstat is compared with lstat after opening (the same file). Once open only a regular
    file (S_ISREG) with a single hard link (not a hard link to a host file) of at most max_bytes is accepted (at most
    max_bytes + 1 bytes are read, so growing while being read is refused too). Newlines are normalised to \\n."""
    name = os.path.basename(path)
    raw, problem, exists = read_untrusted_bytes(path, max_bytes, allow_hardlinks=False)
    if not exists:
        return None, None
    if problem is not None or raw is None:
        zh, en = problem or ("無法讀取", "it is unreadable")
        reason = bi(f"拒絕讀回沙盒產生的 {name}：{zh}", f"Refused to read back the sandbox's {name}: {en}")
        logger.warning(reason)
        return None, reason
    return raw.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n"), None
