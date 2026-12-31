"""`read_untrusted_under`（#434、#566）：讀一個相對於 root 的路徑，路徑上任何一段是 symlink（目錄或檔案本身）、或 realpath
跑出 root 時拒絕並寫出原因；POSIX 上逐層以 `openat`（`dir_fd`）開啟目錄與目標檔案，消除目錄抽換的 TOCTOU 競態視窗；
其他情況與 `read_untrusted_bytes` 相同。
`read_untrusted_under` (#434, #566): reads a path relative to a root, refusing with the reason when any component (a
directory or the file itself) is a symlink or the realpath leaves the root; on POSIX each directory and leaf is opened
via `openat` (`dir_fd`) to eliminate the directory-swap TOCTOU window; otherwise it reads as `read_untrusted_bytes` does."""
import os
import sys

import pytest

from vibeharness.core.untrusted_io import read_untrusted_under

# 建 symlink 的測試在 Windows 需要權限，只有它們跳過 ／ Only the tests that create symlinks skip on Windows, where that
# needs privileges
needs_symlinks = pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
needs_dir_fd = pytest.mark.skipif(
    sys.platform == "win32" or os.open not in os.supports_dir_fd,
    reason="POSIX openat (dir_fd) is unavailable on this platform",
)


@pytest.fixture
def tree(tmp_path):
    """root/ 裡有一般檔案 docs/spec.md；root 外有 outside/spec.md。
    root/ holds a plain docs/spec.md; outside/spec.md lies outside root."""
    root, outside = tmp_path / "root", tmp_path / "outside"
    (root / "docs").mkdir(parents=True)
    outside.mkdir()
    (root / "docs" / "spec.md").write_bytes(b"inside")
    (outside / "spec.md").write_bytes(b"outside")
    return root, outside


def test_a_plain_file_inside_the_root_is_read(tree):
    root, _ = tree
    assert read_untrusted_under(str(root), "docs/spec.md", 100) == (b"inside", None, True)


def test_a_missing_file_reports_it_does_not_exist(tree):
    root, _ = tree
    assert read_untrusted_under(str(root), "docs/none.md", 100) == (None, None, False)


@needs_symlinks
def test_a_symlinked_directory_on_the_way_is_refused(tree):
    root, outside = tree
    (root / "linked").symlink_to(outside, target_is_directory=True)
    data, reason, exists = read_untrusted_under(str(root), "linked/spec.md", 100)
    assert (data, reason, exists) == (None, ("路徑上的目錄是符號連結", "a directory on the path is a symlink"), True)


@needs_symlinks
def test_a_symlinked_file_is_refused(tree):
    root, outside = tree
    (root / "docs" / "link.md").symlink_to(outside / "spec.md")
    data, reason, exists = read_untrusted_under(str(root), "docs/link.md", 100)
    assert data is None and exists and reason and "symbolic link" in reason[1], reason


@pytest.mark.parametrize("relative", ["../outside/spec.md", "docs/../../outside/spec.md"])
def test_a_path_whose_realpath_leaves_the_root_is_refused(tree, relative):
    root, _ = tree
    data, reason, exists = read_untrusted_under(str(root), relative, 100)
    assert data is None and exists and reason and "outside" in reason[1], reason


@needs_symlinks
def test_a_root_that_is_itself_a_symlink_still_reads_inside_it(tree, tmp_path):
    """root 本身是 symlink（例如 /tmp 指到 /private/tmp）時，比對的是兩邊的 realpath，裡面的檔案照樣讀得到。
    When the root itself is a symlink (/tmp to /private/tmp, say), both realpaths are compared, so a file inside it
    still reads."""
    root, _ = tree
    alias = tmp_path / "alias"
    alias.symlink_to(root, target_is_directory=True)
    assert read_untrusted_under(str(alias), "docs/spec.md", 100) == (b"inside", None, True)


@pytest.mark.parametrize("relative", ["/etc/passwd", "C:/x.md", "C:x.md", "c:\\x.md"])
def test_an_absolute_or_drive_relative_path_is_refused_with_the_reason(tree, relative):
    """`relative` 必須是相對路徑：開頭是 `/` 或帶磁碟代號時，在任何平台都附上原因拒絕，不丟例外、也不改讀別的檔案。
    `relative` must be relative: one starting with `/` or carrying a drive letter is refused with the reason on every
    platform, neither raising nor reading another file."""
    root, _ = tree
    data, reason, exists = read_untrusted_under(str(root), relative, 100)
    assert data is None and exists and reason and "not a relative path" in reason[1], reason


@needs_dir_fd
def test_a_mid_traversal_directory_swap_to_outside_symlink_never_reads_outside(tree, monkeypatch):
    """POSIX 上逐層以 `dir_fd`（`openat`）開啟目錄：即使檢查過後中間目錄 `docs` 被抽換成指向 root 之外的 symlink，
    也不會讀到外部檔案（#566）。錯誤注入會記錄是否觸發，確保測試不會在未觸發時靜默通過。
    On POSIX each directory is opened via `dir_fd` (`openat`): even if the intermediate directory `docs` is swapped
    for a symlink to an outside directory mid-traversal, the outside file is never read (#566). The fault injector
    records whether it fired so the test fails if the injection stops triggering."""
    root, outside = tree
    docs = root / "docs"
    moved = root.parent / "moved_docs"
    swapped = False
    real_open = os.open
    real_realpath = os.path.realpath

    def do_swap() -> None:
        nonlocal swapped
        if swapped:
            return
        swapped = True
        docs.rename(moved)
        docs.symlink_to(outside, target_is_directory=True)

    def hooked_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        # 修正版走 dir_fd 打開中間目錄 `docs` 後立刻抽換 ／ Fixed code opens `docs` via dir_fd; swap right after
        if path == "docs" and kwargs.get("dir_fd") is not None:
            do_swap()
        return fd

    def hooked_realpath(path, *args, **kwargs):
        result = real_realpath(path, *args, **kwargs)
        # 舊版在 realpath(root/docs/spec.md) 後才進 read_untrusted_bytes 開檔；此時抽換會觸發 TOCTOU
        # Old code calls read_untrusted_bytes after realpath(root/docs/spec.md); swapping here triggers the TOCTOU
        if str(path).endswith(os.path.join("docs", "spec.md")):
            do_swap()
        return result

    monkeypatch.setattr(os, "open", hooked_open)
    monkeypatch.setattr(os.path, "realpath", hooked_realpath)

    data, reason, exists = read_untrusted_under(str(root), "docs/spec.md", 100)
    assert swapped, "fault injection did not trigger"
    assert data != b"outside", "TOCTOU race followed swapped directory symlink outside root"
    assert (data, reason, exists) == (b"inside", None, True)


@needs_dir_fd
def test_read_untrusted_under_uses_dir_fd_for_intermediate_and_leaf_opens(tree, monkeypatch):
    """POSIX 上 `read_untrusted_under` 透過 `dir_fd` 開啟每一層目錄與目標檔案，絕不以完整路徑字串重開（#566）。
    On POSIX `read_untrusted_under` opens each intermediate directory and the leaf file through `dir_fd`, never
    re-opening by full string path (#566)."""
    root, _ = tree
    calls = []
    real_open = os.open

    def record_open(path, flags, *args, **kwargs):
        calls.append((path, kwargs.get("dir_fd")))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", record_open)
    assert read_untrusted_under(str(root), "docs/spec.md", 100) == (b"inside", None, True)
    dir_fd_names = [p for p, dfd in calls if dfd is not None]
    assert dir_fd_names == ["docs", "spec.md"], calls
