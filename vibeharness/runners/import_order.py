"""同一批次裡測試之間的 sys.path 汙染（#375）：harness 寫進執行目錄的 conftest 原始碼，以及讀回它的記錄。

一個步驟是一個產生的測試模組的收集（它的 import），或它的一個測試的 setup／call／teardown；步驟以模組名稱命名，所以同一個
模組的 import 與它的測試算同一個步驟（模組裡的順序由它自己的程式碼決定，換批次順序或拆開重跑都不變）。步驟 M 加上、不在
基準集合裡的路徑，若是較晚、屬於另一個模組的步驟 N 載入的模組的 import 根（`__file__` 扣掉點分名稱的路徑），而 N 自己沒有
再加一次那條路徑，就記一筆：N 只靠 M 才 import 得到，換個順序結果就可能不同。M 載入套件、N 才載入它的子模組時也算。conftest 只 import `os`、`sys` 與 `pytest`：載入 conftest 時它們都已經載入，目標裡同名的
模組取代不了它們。
sys.path leaks between the tests of one batch (#375): the source of the conftest the harness writes into the run
directory, and reading its record back.

A step is the collection of one generated test module (its import), or one of its tests' setup / call / teardown;
steps are named by module, so a module's import and its tests count as one step (the order inside a module comes from
its own code and stays the same whatever the batch order or a split rerun). An entry that step M added and that is not
in the baseline, when it is the import root (the `__file__` minus the path of the dotted name) of a module a later step
N of another module loads, and N did not add that entry again itself, is recorded: N imports only through M, so another
order could change its result. M loading a package and N only its submodule counts too. The conftest imports only `os`, `sys` and `pytest`: all three are loaded by the time the
conftest is, so a same-named module in the target cannot replace them."""
import ast
import os
from typing import List, Optional, Sequence, Tuple

from vibeharness.core.sandbox import IMPORT_RECORD_NAME
from vibeharness.core.sanitize import redact_secrets

# 執行目錄裡 harness 的 conftest 檔名 ／ The name of the harness conftest in the run directory
CONFTEST_NAME = "conftest.py"
# 記錄裡一條路徑進到缺口訊息前最多保留的字元數（遮罩之後才截） ／ The most characters of one recorded entry kept for the
# gap message (cut after redaction)
ENTRY_MAX_CHARS = 300

_CONFTEST = '''# --- VibeHarness import-order recorder (#375) ---
import os
import sys

import pytest

_TARGET = {target!r}
_HERE = os.path.dirname(os.path.abspath(__file__))
_RECORD = os.path.join(_HERE, {record!r})


# realpath：目標腳本用 resolve() 插入的目錄，和 header 經過 symlink 插入的同一個目錄，算成同一條路徑
# realpath: a directory a target script inserts with resolve() counts as the one the header inserts through a symlink
def _norm(path):
    return os.path.normcase(os.path.realpath(path)) if path else path


_BASELINE = {{_norm(p) for p in sys.path}} | {{_norm(p) for p in {baseline!r}}} | {{_norm(_HERE)}}
_ADDED = {{}}
_STEPS = []
_RECORDS = set()


def _import_root(name, path):
    root = os.path.dirname(os.path.abspath(path))
    depth = name.count(".") + (1 if os.path.basename(path).startswith("__init__.") else 0)
    for _ in range(depth):
        root = os.path.dirname(root)
    return _norm(root)


def _entry_as_recorded(entry):
    target = _norm(_TARGET)
    try:
        inside = os.path.commonpath([target, entry]) == target
    except ValueError:
        inside = False
    return os.path.relpath(entry, target).replace(os.sep, "/") if inside else entry


def _module_name(path):
    return os.path.splitext(os.path.basename(str(path)))[0]


def _path_counts():
    counts = {{}}
    for entry in sys.path:
        entry = _norm(entry)
        if entry:
            counts[entry] = counts.get(entry, 0) + 1
    return counts


def _record_step(step, phase, path_before, modules_before):
    _STEPS.append(step)
    # 次數增加就是這個步驟加的，即使別的步驟先加過 ／ a count that grew means this step added it, even if another did first
    added_here = {{e for e, n in _path_counts().items() if n > path_before.get(e, 0) and e not in _BASELINE}}
    for entry in added_here:
        _ADDED.setdefault(entry, (step, phase))
    for name in set(sys.modules) - modules_before:
        path = getattr(sys.modules.get(name), "__file__", None)
        if not isinstance(path, str):
            continue
        root = _import_root(name, path)
        added = _ADDED.get(root)
        if added is not None and added[0] != step and root not in added_here and root not in _BASELINE:
            _RECORDS.add((step, added[0], _entry_as_recorded(root), added[1]))


@pytest.hookimpl(hookwrapper=True)
def pytest_make_collect_report(collector):
    path = getattr(collector, "path", None)
    if not isinstance(collector, pytest.Module) or not _module_name(path).startswith("test_vh_"):
        yield
        return
    path_before = _path_counts()
    modules_before = set(sys.modules)
    yield
    _record_step(_module_name(path), "import", path_before, modules_before)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    path_before = _path_counts()
    modules_before = set(sys.modules)
    yield
    _record_step(_module_name(item.path), "test", path_before, modules_before)


def pytest_sessionfinish(session, exitstatus):
    with open(_RECORD, "w", encoding="utf-8") as f:
        f.write(repr({{"steps": _STEPS, "records": sorted(_RECORDS)}}))
'''


def conftest_source(target_dir: str, baseline_dirs: Sequence[str]) -> str:
    """harness 的 conftest 原始碼。`target_dir` 與 `baseline_dirs`（header 會插入的路徑）是主機路徑，寫成 literal，
    沙盒寫入時會和測試程式碼一樣改寫成副本或容器裡的路徑。
    The harness conftest's source. `target_dir` and `baseline_dirs` (the entries the header inserts) are host paths
    written as literals, which the sandbox rewrites to the copy's or the container's paths as it does the test code."""
    return _CONFTEST.format(target=os.path.abspath(target_dir), record=IMPORT_RECORD_NAME,
                            baseline=[os.path.abspath(d) for d in baseline_dirs])


def parse_record(text: Optional[str]) -> Optional[Tuple[List[str], List[Tuple[str, str, str, str]]]]:
    """(步驟, (步驟, 加上路徑的步驟, 路徑, 階段) 的清單)；沒有記錄、解析不了或形狀不對時是 None。路徑在目標內時是以 `/`
    分隔的相對路徑，否則是絕對路徑；階段是 "import" 或 "test"。
    (steps, a list of (step, adding step, entry, phase)); None when there is no record or it cannot be parsed or has
    the wrong shape. An entry inside the target is a `/`-separated relative path, otherwise absolute; the phase is
    "import" or "test"."""
    if text is None:
        return None
    try:
        data = ast.literal_eval(text)
    except Exception:
        # 記錄是被測程式碼寫得到的檔案：任何讀不懂的形式（包括 literal_eval 對不可雜湊的鍵拋的 TypeError）都只是「沒有記錄」
        # The record is a file the code under test can write: any form that cannot be read (including the TypeError
        # literal_eval raises for an unhashable key) is just "no record"
        return None
    if not isinstance(data, dict):
        return None
    steps, records = data.get("steps"), data.get("records")
    if not isinstance(steps, list) or not all(isinstance(s, str) for s in steps):
        return None
    if not isinstance(records, list) or not all(
            isinstance(r, tuple) and len(r) == 4 and all(isinstance(x, str) for x in r) and r[3] in ("import", "test")
            for r in records):
        return None
    return steps, records


def host_entry(working_dir: str, entry: str) -> str:
    """記錄裡的路徑換回主機路徑：相對路徑接在 `working_dir` 底下。
    An entry from the record as a host path: a relative one goes under `working_dir`."""
    if os.path.isabs(entry):
        return entry
    return os.path.normpath(os.path.join(os.path.abspath(working_dir), entry))


def shown_entry(working_dir: str, entry: str) -> str:
    """記錄裡的一條路徑交給缺口訊息前的樣子：它是被測程式碼控制的文字，所以先遮罩憑證（在換成主機路徑之前：normpath 會把
    `scheme://` 的 `//` 壓成一個，格式就認不出來），再換成主機路徑，最後截到 ENTRY_MAX_CHARS。
    A recorded entry as handed to the gap message: it is text the code under test controls, so credentials are redacted
    first (before it becomes a host path: normpath would collapse the `//` of `scheme://` and the format would no
    longer be recognised), then it becomes a host path, and last it is cut to ENTRY_MAX_CHARS."""
    text = host_entry(working_dir, redact_secrets(entry))
    return text if len(text) <= ENTRY_MAX_CHARS else text[:ENTRY_MAX_CHARS] + "…"
