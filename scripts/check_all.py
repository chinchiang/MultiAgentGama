"""依序跑開 PR 前的完整檢查，把每一步的結束碼與關鍵行寫進摘要 log（完整檢查的單一來源）。

步驟與參數在 `steps()`：`scripts/check_venv_lock.py`（執行這個 script 的 Python 裝的版本要等於 requirements.lock，
否則後面每一步跑的是另一組依賴）、pytest 與覆蓋率、ruff、mypy、pip-audit、`scripts/test_sdist.py`、`scripts/check_bi_english.py`、
`scripts/recite_design_refs.py --check`、`scripts/golden/run.py --against <rev>` 與
`scripts/check_new_tests_red_on_base.py --against <rev>`，全部用執行這個 script 的 Python 跑。mypy 與 pytest 覆蓋率
的參數要和 `.github/workflows/tests.yml` 相同（`tests/test_repo_docs.py` 會檢查）。

摘要 log（預設 `scratch/checks-<HEAD 短 SHA>.log`）在每一步開始跑之前寫一行 `running <步驟>`，所以跑到一半時最後一行就是
正在跑的步驟（#426；`--skip` 的步驟沒有這一行）；每一步跑完再寫入：結束碼，加上該步的關鍵行（pytest 的
`TOTAL` 覆蓋率與通過數、golden 的差異數與每一種差異、red-on-base 的 `red=N green=M skipped=K hang=H` 與每一行結果，
不截斷）；某一步失敗卻沒有任何關鍵行時，留它的最後 20 行。摘要的倒數第二行是結論行，最後一行是 `exit=<結束碼>`：
`grep '^exit='` 就知道跑完了沒，中斷時沒有這一行（步驟輸出裡以 `exit=` 開頭的行，摘要裡前面加兩個空白）。
每一步的完整輸出寫在同名的 `.full.log`。stdout 與 stderr 要導到別的檔案（例如
`> scratch/checks-<sha>.stdout 2>&1`）：導到摘要 log 或 `.full.log` 本身時，兩個寫入者會互相覆蓋，連最後的 `exit=`
行都可能被蓋掉，所以 script 在開檔之前就拒絕，一步都不跑（#427）。

golden、test_sdist 與 red-on-base 都讀工作目錄，跑的時候不要改檔案。每一個有跑的步驟跑完，都比對 HEAD、
`git diff HEAD` 與未追蹤檔案的清單和內容（git 忽略的不算，例如 `scratch/` 裡的 log；script 自己寫的 log 放在哪裡
都不算）；和開始時不同就停在那一步，摘要的結論行與 `.full.log` 的最後一行寫出是哪一步跑的時候變的（#216）。比對用的
ref 指到的 commit 也一樣比對：golden 與 red-on-base 比對 `--against` 的 ref，bi_english 一律比對 `origin/master`；
它們移動了（例如另一個終端機 `git fetch` 或 `git fetch . origin/master:master`；被建立或刪除也算），比對的
merge-base 就跟著變，結論行寫「`<ref>` moved during <步驟>」。兩個都移動時只點名 `--against` 的 ref；同一步裡
工作目錄也變了時，只寫工作目錄。未追蹤的 symlink 比對它指向的文字（git 追蹤的就是它），未追蹤的目錄（例如巢狀的
git repo，git 列成 `x/`）只比對名稱，裡面的改動看不到。開始時就有讀不到的未追蹤檔案（例如權限不足），或 `git
ls-files` 列出未追蹤檔案時有警告（例如打不開的目錄、讀不到的 `.gitignore`：可能有檔案沒被列出，或忽略規則和預期
不同）時，一步都不跑：那些檔案的改動看不出來，結論行寫「`<檔名>` cannot be read (<例外名稱>)」或「git warned
while listing untracked files: <git 的警告>」。git 的警告每一行各算一個，照 git 印出的順序排在讀不到的檔案前面；
不只一個時只點名第一個，後面加「(+N more)」。

結束碼：0 每一個有跑的步驟都是 0；1 有步驟不是 0 或逾時（red-on-base 有綠燈或略過的測試時也是 1，要讀 log 判斷
那些是不是預期中的守護）；2 無法檢查：跑的期間工作目錄、HEAD、`--against` 的 ref 或 `origin/master` 變了，或開始時
就有讀不到的未追蹤檔案、或 git 列出未追蹤檔案時有警告，或 stdout／stderr 就是自己的摘要 log 或 `.full.log`。

用法：
    python scripts/check_all.py [--against master] [--guard NODEID ...] [--skip STEP ...] [--timeout 1800] [--log PATH]

Runs the full check before a PR in order and writes each step's exit code and key lines to a summary log (the single
source of the full check).

The steps and their arguments are in `steps()`: `scripts/check_venv_lock.py` (the Python running this script must
have requirements.lock's versions installed, or every later step runs on another set of dependencies), pytest with
coverage, ruff, mypy, pip-audit, `scripts/test_sdist.py`, `scripts/check_bi_english.py`,
`scripts/recite_design_refs.py --check`, `scripts/golden/run.py --against <rev>` and
`scripts/check_new_tests_red_on_base.py --against <rev>`, all run with the Python running this script. The mypy and
pytest coverage arguments must equal those in `.github/workflows/tests.yml` (`tests/test_repo_docs.py` checks).

The summary log (default `scratch/checks-<short HEAD SHA>.log`) gets a `running <step>` line before each step runs,
so mid-run its last line names the step in progress (#426; a `--skip` step gets none); as each step finishes it gets
the exit code plus the step's key lines (pytest's `TOTAL` coverage and counts, golden's difference count and each
difference, red-on-base's `red=N green=M skipped=K hang=H` and every result line, never cut); a failed step with no key
line keeps its last 20 lines. The summary's last line but one is the verdict and its last line is `exit=<exit code>`, so
`grep '^exit='` tells whether the run is over; an interrupted run has no such line (a line of step output starting
with `exit=` is indented by two spaces in the summary). Each step's full output goes to
the `.full.log` of the same name. Send stdout and stderr to another file (for example
`> scratch/checks-<sha>.stdout 2>&1`): sent to the summary log or the `.full.log` itself, the two writers overwrite
each other, the final `exit=` line included, so the script refuses before opening either log and runs no step (#427).

golden, test_sdist and red-on-base read the working tree: change no file while they run. After each step that
runs, the script compares HEAD, `git diff HEAD` and the list and content of untracked files (not those git ignores,
such as the logs in `scratch/`, nor the logs the script writes, wherever they are) with the start; when they differ it stops after that step, and the verdict line
of the summary and the last line of the `.full.log` name the step during which the tree changed (#216). The commits the refs
compared against point at are compared too: golden and red-on-base compare against the `--against` ref, bi_english
always against `origin/master`. When one moves (another terminal running `git fetch` or
`git fetch . origin/master:master`, say; being created or deleted counts), the merge-base compared against moves with
it, and the verdict line reads "`<ref>` moved during <step>". When both moved, only the `--against` ref is named; when
the working tree changed in the same step, only that is named. An untracked symlink is compared by the text it
points at (what git tracks), and an untracked directory (a nested git repo, which git lists as `x/`) by its name
alone, so changes inside it go unseen. When an untracked file cannot be read at the start (no permission, say), or
`git ls-files` warns while listing the untracked files (a directory it cannot open, or a `.gitignore` it cannot
read, say: files may go unlisted or be ignored by other rules than meant), no step runs, as a change to them would go
unseen, and the verdict line reads "`<name>` cannot be read (<exception name>)" or "git warned while listing untracked
files: <git's warning>". Each warning line from git counts as one, placed before the unreadable files in the order
git printed them; when there is more than one, the first is named and "(+N more)" follows.

Exit code: 0 every step that ran exited 0; 1 some step did not or timed out (red-on-base also exits 1 when a test is
green, mixed, skipped or an unmet guard); 2 it could not check: the working
tree, HEAD, the `--against` ref or `origin/master` changed during the run, or at the start an untracked file could
not be read or git warned while listing the untracked files, or stdout / stderr is its own summary log or `.full.log`.

Usage:
    python scripts/check_all.py [--against master] [--guard NODEID ...] [--skip STEP ...] [--timeout 1800] [--log PATH]
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import signal
import stat
import subprocess
import sys
from typing import Callable, List, NamedTuple, Optional, Sequence, Tuple

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 失敗卻沒有關鍵行時留下的最後幾行 ／ The last lines kept for a failed step with no key line
TAIL_LINES = 20
# 逾時後送 SIGINT，讓子行程的 finally 清掉 worktree，等這麼久再強制結束
# After a timeout SIGINT goes first so the child's finally removes its worktree; this long before a forced kill
_GRACE_SECONDS = 30

# pytest 與 sdist 的關鍵行：失敗與錯誤、覆蓋率總計、最後的計數
# pytest's and the sdist's key lines: failures and errors, the coverage total, the final counts
_PYTEST_KEYS = re.compile(r"^(FAILED|ERROR) |^TOTAL\s|^\d+ (passed|failed|errors?|skipped)\b|Required test coverage")
# 每一步要留在摘要裡的行；None 表示整份輸出都留（輸出本身就是摘要）
# The lines each step keeps in the summary; None keeps the whole output (the output is the summary)
_KEYS = {
    "venv_lock": None,
    "pytest": _PYTEST_KEYS,
    "ruff": re.compile(r"All checks passed|^Found \d+ error"),
    "mypy": re.compile(r"^Success: |^Found \d+ error"),
    "pip_audit": None,
    "test_sdist": _PYTEST_KEYS,
    "bi_english": None,
    "recite_check": None,
    "golden": None,
    "red_on_base": None,
}
# red-on-base 的每一行結果 ／ red-on-base's result lines
_RED_ON_BASE_LINE = re.compile(r"^(red|green|skipped|hang|guard|mixed)\s")


def steps(python: str, against: str) -> List[Tuple[str, List[str]]]:
    """完整檢查的步驟：名稱與要跑的命令，依執行順序。
    The full check's steps: name and command, in run order."""
    return [
        ("venv_lock", [python, os.path.join("scripts", "check_venv_lock.py")]),
        ("pytest", [python, "-m", "pytest", "-q", "--cov=vibeharness", "--cov-fail-under=93", "--cov-precision=2"]),
        ("ruff", [python, "-m", "ruff", "check", "."]),
        ("mypy", [python, "-m", "mypy", "vibeharness/", "main.py"]),
        ("pip_audit", [python, "-m", "pip_audit", "-r", "requirements.lock", "-r", "docker/sandbox-requirements.txt",
                       "-r", "requirements-dev.lock", "-r", "requirements-build.txt", "-r", "requirements-pip.txt",
                       "--disable-pip", "--require-hashes"]),
        ("test_sdist", [python, os.path.join("scripts", "test_sdist.py")]),
        ("bi_english", [python, os.path.join("scripts", "check_bi_english.py")]),
        ("recite_check", [python, os.path.join("scripts", "recite_design_refs.py"), "--check"]),
        ("golden", [python, os.path.join("scripts", "golden", "run.py"), "--against", against]),
        ("red_on_base", [python, os.path.join("scripts", "check_new_tests_red_on_base.py"), "--against", against]),
    ]


STEP_NAMES = tuple(name for name, _ in steps(sys.executable, "master"))


def key_lines(name: str, output: str, failed: bool) -> List[str]:
    """一步的輸出裡要寫進摘要的行；red-on-base 另外在最前面加上紅、綠、略過與 hang 的數量。以 `exit=` 開頭的行前面
    加兩個空白，摘要裡以 `exit=` 開頭的就只有最後的結束碼那一行。
    The lines of a step's output that go into the summary; red-on-base also gets its red, green, skipped and hang counts
    first. A line starting with `exit=` is indented by two spaces, so the exit-code line at the end is the only summary
    line that starts with `exit=`."""
    lines = [line.rstrip() for line in output.splitlines() if line.strip()]
    pattern = _KEYS.get(name)
    kept = lines if pattern is None else [line for line in lines if pattern.search(line)]
    if name == "red_on_base":
        statuses = [m.group(1) for m in map(_RED_ON_BASE_LINE.match, lines) if m]
        labels = ["red", "green", "skipped", "hang"]
        labels.extend(s for s in ("guard", "mixed") if s in statuses)
        counts = " ".join(f"{s}={statuses.count(s)}" for s in labels)
        kept = [counts, *kept]
    if failed and (not kept or (name == "red_on_base" and len(kept) == 1)):
        kept += lines[-TAIL_LINES:]
    return [f"  {line}" if line.startswith("exit=") else line for line in kept]


Runner = Callable[[Sequence[str], str, Optional[float]], Tuple[Optional[int], str]]


def run_command(cmd: Sequence[str], cwd: str, timeout: Optional[float]) -> Tuple[Optional[int], str]:
    """跑一個命令，回傳（結束碼, stdout 與 stderr 合併的輸出）；逾時的結束碼是 None。
    Run a command and return (exit code, stdout and stderr combined); a timeout's exit code is None."""
    posix = os.name == "posix"
    proc = subprocess.Popen(list(cmd), cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            encoding="utf-8", errors="replace", start_new_session=posix)
    try:
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, out
    except subprocess.TimeoutExpired:
        # 整個行程群組都要停：golden 與 red-on-base 會再開子行程
        # The whole process group stops: golden and red-on-base start children of their own
        if posix:
            os.killpg(proc.pid, signal.SIGINT)
        else:
            proc.kill()
        try:
            out, _ = proc.communicate(timeout=_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            if posix:
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
            out, _ = proc.communicate()
        return None, out


def _short_head(repo: str) -> str:
    """HEAD 的短 SHA；不是 git repo 時回傳 `nohead`。
    HEAD's short SHA; `nohead` outside a git repo."""
    done = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=repo, capture_output=True, encoding="utf-8")
    return done.stdout.strip() if done.returncode == 0 else "nohead"


def _dirty(repo: str) -> bool:
    """工作目錄有沒有未 commit 的改動。
    Whether the working tree has uncommitted changes."""
    done = subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, encoding="utf-8")
    return bool(done.stdout.strip())


class TreeProblem(NamedTuple):
    """`_tree_state` 讀不到的東西：path 是讀不到的未追蹤檔案（例外名稱在 error），None 時是 `git ls-files` 列出未追蹤
    檔案時印出的一行警告（那一行在 error）。
    What `_tree_state` could not read: path is an untracked file it could not read (the exception's name in error),
    or None for a line `git ls-files` warned with while listing the untracked files (the line in error)."""
    path: Optional[str]
    error: str


def _describe(problems: Sequence[TreeProblem]) -> str:
    """停下的原因：點名第一個問題，其餘只寫個數。
    The reason the run stops: the first problem named, the rest only counted."""
    first = problems[0]
    text = (f"git warned while listing untracked files: {first.error}" if first.path is None
            else f"`{first.path}` cannot be read ({first.error})")
    return text + (f" (+{len(problems) - 1} more)" if len(problems) > 1 else "")


def _tree_state(repo: str, own_files: Sequence[str] = ()) -> Tuple[str, List[TreeProblem]]:
    """工作目錄目前狀態的雜湊：HEAD、`git diff HEAD`（已追蹤檔案的 staged 與未 staged 改動），以及 git 沒忽略的
    未追蹤檔案的清單與內容。git 忽略的檔案（`.venv/`、快取、`scratch/`）不在其中，那裡的改動看不到；own_files
    （script 自己寫的 log，`--log` 可以指到 repo 裡任何地方）也不算（#216）。不是 git repo 時每次都一樣。不算
    `git status --porcelain`：已追蹤或未被忽略的檔案的每一個改動，這三部分都已看得到，它只多看出不動任何內容的
    `git add`。`git diff` 不用使用者設定的外部 diff 與 textconv，輸出才只取決於內容。
    A hash of the working tree's current state: HEAD, `git diff HEAD` (staged and unstaged changes to tracked files)
    and the list and content of untracked files git does not ignore. Files git ignores (`.venv/`, caches, `scratch/`)
    are not part of it, so a change there goes unseen; `own_files` (the logs the script writes, which `--log` can put
    anywhere in the repo) are left out too (#216). Outside a git repo it reads the same every time.
    `git status --porcelain` is left out: these three parts already see every change to tracked or non-ignored files,
    and it adds only a `git add` that changes no content. `git diff` runs without the user's external diff and
    textconv, so its output depends on the content alone.
    未追蹤的 symlink 雜湊它指向的文字，目錄（巢狀的 git repo）只雜湊名稱，其他照內容雜湊。回傳 (雜湊, 問題)：每個
    問題是一個讀不到的未追蹤檔案（只有例外名稱進了雜湊），或 `git ls-files` 的警告（有些檔案沒被列出），它們的改動
    都看不出來，呼叫的一方要以無法檢查停下（#216 第一輪審查 Standards 第 3 條）。
    An untracked symlink is hashed by the text it points at, a directory (a nested git repo) by its name alone, and
    anything else by its content. Returns (the hash, the problems): each problem is an untracked file it could not
    read (only the exception's name goes into the hash) or a warning from `git ls-files` (some files went unlisted);
    a change to them would go unseen either way, so the caller must stop as could not check (#216 round-1 review,
    standards item 3)."""
    # 只排除 repo 裡的路徑（Windows 上不同磁碟的路徑沒有相對路徑，也不在 repo 裡）；pathspec 用 literal，
    # 檔名裡的 `*` 之類不會被當成萬用字元
    # Only paths inside the repo are left out (on Windows a path on another drive has no relative path and is not in
    # the repo either); the pathspecs are literal, so a `*` in a file name is no wildcard
    pathspec = ["."]
    for path in own_files:
        try:
            rel = os.path.relpath(path, repo)
        except ValueError:
            continue
        if rel != os.pardir and not rel.startswith(os.pardir + os.sep):
            pathspec.append(f":(exclude,literal){rel}")
    digest = hashlib.sha256()
    problems: List[TreeProblem] = []
    for args in (["rev-parse", "HEAD"],
                 ["diff", "HEAD", "--no-ext-diff", "--no-textconv", "--binary", "--", *pathspec],
                 ["ls-files", "-z", "--others", "--exclude-standard", "--", *pathspec]):
        # C 語系：git 的警告是英文，停下時引用的那一行才不隨使用者的語系變
        # The C locale keeps git's warnings in English, so the line quoted when the run stops does not vary by locale
        done = subprocess.run(["git", *args], cwd=repo, capture_output=True, env={**os.environ, "LC_ALL": "C"})
        digest.update(b"%d\0%s\0%s\0" % (done.returncode, done.stdout, done.stderr))
        if args[0] == "ls-files" and done.returncode == 0:
            # 結束碼 0 卻有警告（例如打不開的目錄、讀不到的 `.gitignore`）：可能有檔案沒被列出，或忽略規則和預期不同，
            # 它們的改動看不到；每一行警告各算一個問題，照 git 印出的順序
            # A warning with exit code 0 (a directory it cannot open, a `.gitignore` it cannot read, say): files may go
            # unlisted or be ignored by other rules than meant, so a change to them would go unseen; each warning line
            # is a problem of its own, in the order git printed them
            for warning in done.stderr.decode("utf-8", "replace").splitlines():
                if warning.strip():
                    problems.append(TreeProblem(None, warning.strip()))
            for name in filter(None, done.stdout.split(b"\0")):
                path = os.path.join(repo, os.fsdecode(name))
                try:
                    mode = os.lstat(path).st_mode
                    # symlink 雜湊目標文字（git 追蹤的就是它）；目錄（巢狀的 git repo，列成 `x/`）只雜湊名稱
                    # A symlink is hashed by its target text (what git tracks); a directory (a nested git repo, listed
                    # as `x/`) by its name alone
                    if stat.S_ISLNK(mode):
                        kind, data = b"l", os.fsencode(os.readlink(path))
                    elif stat.S_ISDIR(mode):
                        kind, data = b"d", b""
                    else:
                        with open(path, "rb") as f:
                            kind, data = b"f", f.read()
                    digest.update(name + b"\0" + kind + hashlib.sha256(data).digest())
                except OSError as e:
                    digest.update(name + b"\0" + type(e).__name__.encode())
                    problems.append(TreeProblem(os.fsdecode(name), type(e).__name__))
    return digest.hexdigest(), problems


# `scripts/check_bi_english.py` 沒給 `--base` 時比對的 ref（它的 merge-base 和 HEAD）
# The ref `scripts/check_bi_english.py` compares against when given no `--base` (its merge-base with HEAD)
BI_ENGLISH_BASE = "origin/master"


def _ref_state(repo: str, ref: str) -> str:
    """`ref` 目前指到的 commit（`git rev-parse` 的結束碼、輸出與錯誤）；ref 不存在時每次都一樣。
    The commit `ref` points at now (`git rev-parse`'s exit code, output and error); the same every time when the ref
    does not exist."""
    done = subprocess.run(["git", "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], cwd=repo,
                          capture_output=True, text=True)
    return f"{done.returncode}\0{done.stdout}\0{done.stderr}"


def _stream_on(paths: Sequence[str]) -> str:
    """stdout 或 stderr 開著的就是 `paths` 裡某個檔案時，回傳「<stdout|stderr> is <path>」，否則回傳空字串（#427）。
    比對裝置與 inode（`os.path.samestat`）。沒有作業系統 fd 的串流（例如 pytest 的 CaptureIO）或已經關閉的 fd 不可能是
    那個檔案，所以略過；`os.stat` 讀不到的路徑（例如還不存在）也略過：不存在的路徑不可能是它，其他 stat 錯誤在接下來
    開檔時就會出現。
    "<stdout|stderr> is <path>" when stdout or stderr has one of `paths` open, else an empty string (#427), compared by
    device and inode (`os.path.samestat`). A stream with no OS file descriptor (pytest's CaptureIO, say) or a closed
    descriptor cannot be that file, so it is passed over; so is a path `os.stat` cannot read (one that does not exist
    yet, say): a missing path cannot be that file, and any other stat error shows up when the log is opened next."""
    for name in ("stdout", "stderr"):
        try:
            opened = os.fstat(getattr(sys, name).fileno())
        except (AttributeError, OSError, ValueError):
            continue
        for path in paths:
            try:
                on_disk = os.stat(path)
            except OSError:
                continue
            if os.path.samestat(opened, on_disk):
                return f"{name} is {path}"
    return ""


def main(argv: Optional[List[str]] = None, repo: str = _REPO, run: Runner = run_command) -> int:
    """命令列進入點，回傳結束碼。
    Command-line entry point; returns the exit code."""
    parser = argparse.ArgumentParser(description="Run the full check before a PR and write a summary log.")
    parser.add_argument("--against", default="master", metavar="REV",
                        help="the revision golden and red-on-base compare with (default: master)")
    parser.add_argument("--skip", action="append", default=[], choices=STEP_NAMES, metavar="STEP",
                        help=f"leave a step out (repeatable): {', '.join(STEP_NAMES)}")
    parser.add_argument("--timeout", type=float, default=1800, metavar="SECONDS",
                        help="stop a step after this long and report it as timed out (default: 1800)")
    parser.add_argument("--log", metavar="PATH", help="the summary log (default: scratch/checks-<short HEAD>.log)")
    parser.add_argument("--guard", action="append", default=[], metavar="NODEID",
                        help="expect this exact test or case to pass during red_on_base (repeatable)")
    args = parser.parse_args(argv)
    if args.guard and "red_on_base" in args.skip:
        parser.error("--guard requires red_on_base")
    head = _short_head(repo)
    log = args.log or os.path.join(repo, "scratch", f"checks-{head}.log")
    full = os.path.splitext(log)[0] + ".full.log"
    # stdout／stderr 就是自己的 log 時（`> scratch/checks-<sha>.log 2>&1`），兩個寫入者會互相覆蓋，連最後的 `exit=`
    # 行都可能被蓋掉：在開檔（清空）之前就停下（#427）
    # When stdout / stderr is one of its own logs (`> scratch/checks-<sha>.log 2>&1`), the two writers overwrite each
    # other, the final `exit=` line included: stop before either log is opened (and truncated) (#427)
    clash = _stream_on((log, full))
    if clash:
        print(f"could not check: {clash}; send stdout and stderr to another file "
              f"(for example `> scratch/checks-<sha>.stdout 2>&1`) or pass --log", file=sys.stderr, flush=True)
        return 2
    os.makedirs(os.path.dirname(os.path.abspath(log)), exist_ok=True)
    header = f"== HEAD {head} against {args.against}" + (" (uncommitted changes in the working tree)"
                                                          if _dirty(repo) else "")
    failed_steps: List[str] = []
    could_not_check_reason = ""
    own_files = (os.path.abspath(log), os.path.abspath(full))
    start, problems = _tree_state(repo, own_files)
    # golden 與 red-on-base 比對 `--against`，bi_english 一律比對 `origin/master`；同一個 ref 只比一次
    # golden and red-on-base compare against `--against`, bi_english always against `origin/master`; each ref is
    # compared once
    watched = list(dict.fromkeys([args.against, BI_ENGLISH_BASE]))
    refs_start = {ref: _ref_state(repo, ref) for ref in watched}
    with open(log, "w", encoding="utf-8") as summary, open(full, "w", encoding="utf-8") as everything:
        # 檔頭立刻寫進檔案：第一步（pytest）要跑好幾分鐘，這段時間 log 不能看起來是空的（#191）
        # The header reaches the files at once: the first step (pytest) runs for minutes, and the log must not look
        # empty meanwhile (#191)
        for f in (summary, everything):
            f.write(header + "\n")
            f.flush()
        print(header, flush=True)
        # 開始時就有讀不到的未追蹤檔案，或 git 列出時有警告：它們的改動看不出來，一步都不跑（#216 第一輪審查
        # Standards 第 3 條）
        # Untracked files that cannot be read, or git warning while listing them, at the start: a change to them would
        # go unseen, so no step runs (#216 round-1 review, standards item 3)
        if problems:
            could_not_check_reason = _describe(problems)
        else:
            for name, cmd in steps(sys.executable, args.against):
                if name == "red_on_base":
                    for node_id in args.guard:
                        cmd.extend(["--guard", node_id])
                if name in args.skip:
                    lines = [f"{name} skipped (--skip)"]
                else:
                    # 跑之前先寫一行：跑到一半時 log 的最後一行就是正在跑的步驟（#426）；不以 `exit=` 開頭
                    # A line before the step runs: mid-run the log's last line names the step in progress (#426); it
                    # never starts with `exit=`
                    summary.write(f"running {name}\n")
                    summary.flush()
                    code, out = run(cmd, repo, args.timeout)
                    status = f"timeout after {args.timeout:g}s" if code is None else f"exit={code}"
                    if code != 0:
                        failed_steps.append(name)
                    lines = [f"{name} {status}", *key_lines(name, out, code != 0)]
                    everything.write(f"== {name} {status}: {' '.join(cmd)}\n{out}\n")
                    everything.flush()
                summary.write("\n".join(lines) + "\n")
                summary.flush()
                print(lines[0], flush=True)
                # 讀工作目錄的步驟（test_sdist、golden、red_on_base）會讀到途中的改動：狀態一變就停，
                # 後面的結果不可信（#216）
                # The steps that read the working tree (test_sdist, golden, red_on_base) would read a change made meanwhile:
                # stop as soon as the state differs, as later results could not be trusted (#216)
                # 比對用的 ref 移動了（含被建立或刪除），前後步驟比的就不是同一個基準，也停下；工作目錄也變了時只寫工作目錄
                # （#216 第一輪審查 Spec (c)2）
                # When a ref compared against moves (being created or deleted included), the steps no longer share one
                # base, so the run stops too; when the working tree changed as well, only that is named (#216 round-1
                # review, spec (c)2)
                if name in args.skip:
                    continue
                moved = [ref for ref in watched if _ref_state(repo, ref) != refs_start[ref]]
                if _tree_state(repo, own_files)[0] != start:
                    could_not_check_reason = f"the working tree changed during {name}"
                elif moved:
                    could_not_check_reason = f"`{moved[0]}` moved during {name}"
                if could_not_check_reason:
                    break
        if could_not_check_reason:
            verdict, exit_code = f"== could not check: {could_not_check_reason}", 2
        elif failed_steps:
            verdict, exit_code = "== not 0: " + ", ".join(failed_steps), 1
        else:
            verdict, exit_code = "== all steps exited 0", 0
        # 最後一行是結束碼：`grep '^exit='` 就知道跑完了沒，中斷時沒有這一行
        # The last line is the exit code: `grep '^exit='` tells whether the run is over; an interrupted run has no such
        # line
        summary.write(f"{verdict}\nexit={exit_code}\n")
        if could_not_check_reason:
            everything.write(verdict + "\n")
    print(f"{verdict}\nsummary: {log}\nfull output: {full}")
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
