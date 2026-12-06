"""比對執行這個 script 的 Python 裝的版本與 requirements.lock：CI 一律以 `--require-hashes -r requirements.lock` 安裝，
本機的環境若和 lock 不同，完整檢查的綠燈就是跑在另一組依賴上（#357 時本機 venv 有 14 個套件和 lock 不同）。

逐一讀 lock 的套件行（名稱正規化、去掉 extras），marker 在這個 Python 不成立的略過；其餘的已安裝版本要等於 lock 的
版本（依 PEP 440 比較，`1.0` 等於 `1.0.0`）。只比對 lock 列出的套件：lock 只來自 `requirements.txt`，ruff、mypy 這類
開發工具不在裡面，不算差異。

結束碼：0 每個適用的套件都相同；1 有套件版本不同或沒裝，輸出列出每一個與同步的指令。

用法：
    python scripts/check_venv_lock.py [--lock requirements.lock]

Compares the versions installed in the Python running this script with requirements.lock: CI always installs with
`--require-hashes -r requirements.lock`, so when the local environment differs from the lock, a green full check ran
on another set of dependencies (during #357 the local venv differed from the lock in 14 packages).

Each package line of the lock is read (name normalized, extras dropped), and one whose marker does not hold for this
Python is skipped; for the rest the installed version must equal the lock's (compared per PEP 440, so `1.0` equals
`1.0.0`). Only the packages the lock lists are compared: the lock comes from `requirements.txt` alone, so development
tools such as ruff and mypy are not in it and are not differences.

Exit code: 0 every applicable package matches; 1 some package has another version or is missing, and the output
lists each one and the command that syncs it.

Usage:
    python scripts/check_venv_lock.py [--lock requirements.lock]
"""

from __future__ import annotations

import argparse
import importlib.metadata
import os
import re
import sys
from typing import Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

from packaging.markers import Marker
from packaging.utils import canonicalize_name
from packaging.version import Version

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 第 0 欄的套件行：名稱、可有可無的 extras、版本、可有可無的 marker，行尾可能接續到雜湊
# A package line at column 0: name, optional extras, version, optional marker, possibly continued onto the hashes
_PACKAGE_LINE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)\s*(?:;\s*([^\\]*?))?\s*\\?$")

Entry = Tuple[str, str, Optional[str]]


class Comparison(NamedTuple):
    """比對結果：差異（名稱、lock 的版本、已安裝的版本或 None）、比對了幾個、marker 不成立而略過的名稱。
    The comparison: the differences (name, the lock's version, the installed version or None), how many were checked,
    and the names skipped because their marker does not hold."""

    differences: List[Tuple[str, str, Optional[str]]]
    checked: int
    skipped: List[str]


def parse_lock(text: str) -> List[Entry]:
    """lock 的每個套件行，依出現順序：（正規化的名稱, 版本, marker 或 None）。
    Each package line of the lock, in order: (normalized name, version, marker or None)."""
    entries = []
    for line in text.splitlines():
        match = _PACKAGE_LINE.match(line)
        if match:
            entries.append((canonicalize_name(match.group(1)), match.group(2), match.group(3) or None))
    return entries


def installed_version(name: str) -> Optional[str]:
    """執行這個 script 的 Python 裝的版本；沒裝時回 None。
    The version installed in the Python running this script; None when it is not installed."""
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def compare(entries: Sequence[Entry], installed: Callable[[str], Optional[str]],
            environment: Optional[Dict[str, str]] = None) -> Comparison:
    """比對每個適用的套件；`environment` 覆寫 marker 的環境值（測試用），None 表示這個 Python 的環境。
    Compares every applicable package; `environment` overrides marker environment values (for tests), None means
    this Python's environment."""
    differences: List[Tuple[str, str, Optional[str]]] = []
    skipped = []
    checked = 0
    for name, locked, marker in entries:
        if marker is not None and not Marker(marker).evaluate(environment):
            skipped.append(name)
            continue
        checked += 1
        have = installed(name)
        if have is None or Version(have) != Version(locked):
            differences.append((name, locked, have))
    return Comparison(differences, checked, skipped)


def main(argv: Optional[Sequence[str]] = None, installed: Callable[[str], Optional[str]] = installed_version,
         environment: Optional[Dict[str, str]] = None) -> int:
    """命令列入口：印出結果，回傳結束碼。
    Command-line entry: prints the result and returns the exit code."""
    parser = argparse.ArgumentParser(description="Compare installed versions with requirements.lock.")
    parser.add_argument("--lock", default=os.path.join(_REPO, "requirements.lock"))
    args = parser.parse_args(argv)
    with open(args.lock, encoding="utf-8") as f:
        result = compare(parse_lock(f.read()), installed, environment)
    skipped = f" ({len(result.skipped)} skipped by their markers: {', '.join(result.skipped)})" if result.skipped else ""
    if not result.differences:
        print(f"All {result.checked} locked packages that apply here match {args.lock}{skipped}.")
        return 0
    print(f"{len(result.differences)} of {result.checked} locked packages differ from {args.lock} in "
          f"{sys.executable}{skipped}:")
    width = max(len(name) for name, _, _ in result.differences)
    for name, locked, have in result.differences:
        print(f"  {name:<{width}}  locked {locked}  " + (f"installed {have}" if have else "not installed"))
    print(f"Sync it with: uv pip install --python {sys.executable} --require-hashes -r {args.lock}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
