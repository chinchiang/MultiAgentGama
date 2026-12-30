"""依封存的登錄表與 GitHub Git tree 核實候選專案。詳見 docs/checks.md。
Verify candidate archives against a frozen registry and GitHub trees. See docs/checks.en.md."""
import argparse
import ast
from collections import Counter
import configparser
import csv
import hashlib
import io
from itertools import chain, islice, product
import json
from pathlib import Path
import re
import posixpath
import stat
import subprocess
import tempfile
import threading
import tomllib
import zipfile

from calibration_trial import COLUMNS, canonical, dump, self_project
from check_calibration import load, require, unique
import replay_setup


def object_id(kind, raw):
    """按 Git 物件格式計算識別碼。外部封存資料另外核對 SHA-256。
    Compute Git object IDs for interoperability. External manifests are pinned separately with SHA-256."""
    return hashlib.sha1(f"{kind} {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()


def tree_id(entries):
    ordered = sorted(entries, key=lambda e: (e["name"] + ("/" if e["mode"] == 0o40000 else "")).encode())
    return object_id("tree", b"".join(f'{e["mode"]:o} {e["name"]}\0'.encode() + bytes.fromhex(e["oid"])
                                     for e in ordered))


def inspect_tree(archive, revision, tree):
    """不解壓縮到磁碟。逐層驗證子樹，只有符合獨立根目錄清單的檔案可使用。
    Never extract to disk. Rebuild subtrees and use files only under independently matched root entries."""
    require(archive.comment == revision.encode(), "revision")
    entries = tree["entries"]
    require(tree_id(entries) == tree["oid"], "pin")
    roots = {e["name"]: (e["mode"], e["oid"]) for e in entries}
    require(len(roots) == len(entries), "pin")
    require(len(archive.filelist) <= 150000 and sum(i.file_size for i in archive.filelist) <= 3072 << 20, "size")
    dirs = {"": {}}
    files = {}
    prefix = None
    for info in archive.filelist:
        root, sep, path = info.filename.partition("/")
        prefix = prefix or root
        require(sep and root == prefix and root.endswith("-" + revision) and "\\" not in path
                and info.orig_filename == info.filename and info.file_size <= 128 << 20, "path")
        if info.is_dir():
            require(not path or not {"", ".", ".."}.intersection(path[:-1].split("/")), "directory")
            continue
        parts = path.split("/")
        require(not {"", ".", ".."}.intersection(parts) and len(parts) <= 100, "path")
        parent = ""
        for part in parts[:-1]:
            child = parent + "/" + part
            if child not in dirs:
                require(part not in dirs[parent], "duplicate")
                dirs[parent][part] = None
                dirs[child] = {}
            parent = child
        require(parts[-1] not in dirs[parent], "duplicate")
        mode = info.external_attr >> 16
        kind = 0o120000 if stat.S_ISLNK(mode) else (0o100755 if mode & 0o111 else 0o100644)
        raw = archive.read(info)
        dirs[parent][parts[-1]] = kind, object_id("blob", raw)
        if kind != 0o120000:
            files[path] = info
    for directory in reversed(dirs):
        if directory:
            parent, _, name = directory.rpartition("/")
            content = [dict(name=k, mode=v[0], oid=v[1]) for k, v in dirs[directory].items()]
            dirs[parent][name] = 0o40000, tree_id(content)
    matches = {k for k in roots if roots[k] == dirs[""].get(k)}
    verified = {p: v for p, v in files.items() if p.split("/")[0] in matches}
    checks = [dict(entry=k, expected=roots.get(k), actual=dirs[""].get(k), matched=k in matches)
              for k in sorted(roots.keys() | dirs[""].keys())]
    return dirs[""] == roots, verified, checks


def literal(node, depth=0, scope=None):
    if scope and isinstance(node, ast.Name) and node.id in scope:
        return literal(scope[node.id], depth)
    require(depth <= 5, "depth")
    if isinstance(node, ast.List):
        require(len(node.elts) <= 32, "array")
        return [literal(item, depth + 1, scope) for item in node.elts]
    if isinstance(node, ast.Dict):
        require(len(node.keys) <= 32, "object")
        pairs = []
        for key, item in zip(node.keys, node.values, strict=True):
            require(isinstance(key, ast.Constant) and isinstance(key.value, str), "key")
            pairs.append((literal(key, depth + 1), literal(item, depth + 1, scope)))
        return unique(pairs)
    require(isinstance(node, (ast.Constant, ast.UnaryOp)), "scalar")
    value = ast.literal_eval(node)
    require(type(value) in (int, str, bool, type(None)) and len(str(value)) <= 256, "literal")
    if type(value) is int:
        require(abs(value) < 2**53, "integer")
    if isinstance(value, str):
        value.encode("utf-8")
    return value


def bindings(fn):
    """最多組合三張無重名的靜態表，總計四十列。
    Combine up to three disjoint literal tables and cap the product at forty rows."""
    yield {}
    if not 1 <= len(fn.decorator_list) <= 3:
        return
    tables = [list(parameter_rows(fn, dec)) for dec in reversed(fn.decorator_list)]
    for parts in islice(product(*tables), 40):
        row = {k: v for part in parts for k, v in part.items()}
        if len(row) == sum(map(len, parts)):
            yield row


def parameter_rows(fn, dec):
    if not (isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute)
            and dec.func.attr == "parametrize" and isinstance(dec.func.value, ast.Attribute)
            and dec.func.value.attr == "mark" and isinstance(dec.func.value.value, ast.Name)
            and dec.func.value.value.id == "pytest" and len(dec.args) == 2 and not dec.keywords
            and isinstance(dec.args[1], (ast.List, ast.Tuple))):
        return
    fields, table = dec.args
    if isinstance(fields, ast.Constant) and isinstance(fields.value, str):
        names = [n.strip() for n in fields.value.split(",")]
    elif isinstance(fields, (ast.List, ast.Tuple)) and all(
            isinstance(n, ast.Constant) and isinstance(n.value, str) for n in fields.elts):
        names = [n.value for n in fields.elts]
    else:
        return
    if not names or len(set(names)) != len(names) or not set(names) <= {a.arg for a in fn.args.args}:
        return
    if any(isinstance(n, ast.Name) and n.id in names and not isinstance(n.ctx, ast.Load) for n in ast.walk(fn)):
        return
    for row in table.elts[:40]:
        if isinstance(row, ast.Call):
            if not (isinstance(row.func, ast.Attribute) and row.func.attr == "param"
                    and isinstance(row.func.value, ast.Name) and row.func.value.id == "pytest"
                    and len(row.keywords) <= 1 and all(kw.arg == "id" and isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, str) for kw in row.keywords)):
                continue
            values = row.args
        else:
            values = [row] if len(names) == 1 else row.elts if isinstance(row, (ast.List, ast.Tuple)) else []
        if len(values) == len(names):
            yield dict(zip(names, values, strict=True))


def local_literals(fn, index):
    """只用斷言前連續、無重複指派的常值。
    Read a bounded sequence of consecutive literal assignments."""
    values = {}
    for stmt in reversed(fn.body[max(0, index - 8):index]):
        if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name)):
            break
        name = stmt.targets[0].id
        if name in values or any(isinstance(arg, ast.arg) and arg.arg == name for arg in ast.walk(fn.args)):
            return {}
        try:
            literal(stmt.value)
        except (ValueError, TypeError, SyntaxError):
            break
        values[name] = stmt.value
    return values


def test_statements(fn):
    """只展開單一斷言與固定列數的迴圈。
    Expand only single-assertion loops over literal rows."""
    for index, stmt in enumerate(fn.body):
        if not isinstance(stmt, ast.For):
            yield index, stmt, None
            continue
        if (stmt.orelse or len(stmt.body) != 1 or not isinstance(stmt.body[0], ast.Assert)
                or not isinstance(stmt.iter, (ast.List, ast.Tuple))):
            continue
        single = isinstance(stmt.target, ast.Name)
        fields = [stmt.target] if single else getattr(stmt.target, "elts", [])
        names = [x.id for x in fields if isinstance(x, ast.Name)]
        if not names or len(names) > 32 or len(set(names)) != len(fields):
            continue
        for row in stmt.iter.elts[:40]:
            values = [row] if single else getattr(row, "elts", []) if isinstance(row, (ast.List, ast.Tuple)) else []
            if len(values) != len(fields):
                continue
            try:
                for value in values:
                    literal(value)
            except (ValueError, TypeError, SyntaxError):
                continue
            yield index, stmt.body[0], dict(zip(names, values, strict=True))


def python_result(target, fn, start, modules):
    """回溯相鄰指派與公開成員，僅記錄可在容器重播的步驟。
    Trace adjacent bindings and public result operations for container replay."""
    steps = []
    for _ in range(8):
        if isinstance(target, ast.Name) and start:
            stmt = fn.body[start - 1]
            if not (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name) and stmt.targets[0].id == target.id):
                break
            target = stmt.value
            start -= 1
        elif isinstance(target, ast.Subscript):
            key = literal(target.slice)
            require((type(key) is int and 0 <= key <= 1024) or isinstance(key, str), "index")
            steps.append(["index", key])
            target = target.value
        elif isinstance(target, ast.Attribute):
            require(not target.attr.startswith("_"), "attribute")
            steps.append(["attribute", target.attr])
            target = target.value
        elif isinstance(target, ast.Call) and isinstance(target.func, ast.Attribute):
            callee = target.func
            if isinstance(callee.value, ast.Name) and callee.value.id in modules:
                break
            require(not callee.attr.startswith("_") and not target.keywords and len(target.args) <= 8, "method")
            steps.append(["method", callee.attr, [literal(arg) for arg in target.args]])
            target = callee.value
        else:
            break
    require(len(steps) <= 5 and len(json.dumps(steps)) <= 1024, "steps")
    return target, start, steps[::-1]


def version_helpers(module):
    """只辨識有單一發行套件條件和原始查詢備援的版本替身。
    Recognize a single-distribution version stub with an explicit fallback."""
    helpers = {}
    for fn in module.body:
        if not (isinstance(fn, ast.FunctionDef) and not fn.decorator_list and len(fn.body) == 3
                and [a.arg for a in fn.args.args] == ["monkeypatch", "version"]):
            continue
        assign, nested, patch = fn.body
        if (not isinstance(nested, ast.FunctionDef) or nested.name != "fake_version" or nested.decorator_list
                or len(nested.body) != 1 or ast.unparse(assign) != "real_version = importlib.metadata.version"
                or ast.unparse(patch) != "monkeypatch.setattr(importlib.metadata, 'version', fake_version)"):
            continue
        match = re.fullmatch(r"return version if distribution_name == '([\w.-]{1,64})' else real_version\(distribution_name\)",
                             ast.unparse(nested.body[0]))
        if match:
            helpers[fn.name] = match[1] if fn.name not in helpers else None
    return helpers


def system_fixture(prefix, scope, helpers):
    """只描述固定的系統呼叫結果，不執行測試提供的函式。
    Describe fixed system responses without running test-supplied functions."""
    if not 1 <= len(prefix) <= 3:
        return {}
    while prefix and isinstance(prefix[-1], ast.Assert):
        prefix = prefix[:-1]
    if len(prefix) == 1:
        match = re.fullmatch(r"(\w+)\(monkeypatch, '([0-9][\w.+-]{0,80})'\)", ast.unparse(prefix[0]))
        if match and helpers.get(match[1]):
            return {"metadata": [helpers[match[1]], match[2]]}
    if len(prefix) not in (2, 3):
        return {}
    fn = prefix[-2]
    if not isinstance(fn, ast.FunctionDef) or fn.decorator_list or len(fn.body) != 1:
        return {}
    body, patch = ast.unparse(fn.body[0]), ast.unparse(prefix[-1])
    if len(prefix) == 3:
        if (ast.unparse(prefix[0]) == "monkeypatch.setattr(sys, 'platform', 'win32', raising=False)"
                and patch == f"monkeypatch.setattr(subprocess, 'run', {fn.name})"
                and body == "raise subprocess.CalledProcessError(1, args[0])" and fn.args.vararg
                and fn.args.vararg.arg == "args"):
            return {"failed_process": True}
    elif (patch == f"monkeypatch.setattr('shutil.which', {fn.name})" and body == "return which_result"
          and "which_result" in scope):
        path = literal(scope["which_result"])
        if path is None or (type(path) is str and re.fullmatch(r"/[\w/-]{1,120}", path)):
            return {"which": path}
    elif (patch == f"monkeypatch.setattr(importlib.metadata, 'version', {fn.name})"
          and body == "raise importlib.metadata.PackageNotFoundError(distribution_name)"):
        return {"metadata": [None, None]}
    return {}


def distribution_fixture(fn, start, package):
    """只比對查詢本機版本、讀取常值專案設定及模擬不存在的三種形式。
    Match version lookup, literal project fallback and explicit absence."""
    prefix = fn.body[int(ast.get_docstring(fn) is not None):start]
    if len(prefix) not in (2, 4, 6) or ast.unparse(prefix[0]) != f"import {package} as about":
        return {}
    lines = [ast.unparse(stmt) for stmt in prefix]
    version = re.fullmatch(r"monkeypatch\.setattr\('([\w.]+)\.importlib_metadata\.version', lambda _name: "
                           r"'([0-9][\w.+-]{0,80})', raising=True\)", lines[1])
    if len(prefix) == 2 and version and version[1] == package:
        return {"metadata": [package.split(".")[0], version[2]]}
    if (len(prefix) < 4 or not isinstance(prefix[1], ast.FunctionDef) or prefix[1].name != "_raise"
            or [ast.unparse(stmt) for stmt in prefix[1].body] != ["raise RuntimeError('not installed')"]
            or lines[2] != "monkeypatch.setattr('importlib.metadata.version', _raise, raising=True)"):
        return {}
    if len(prefix) == 4 and lines[3] == (
            "monkeypatch.setattr(about, '_read_pyproject_version', lambda _path: None, raising=True)"):
        return {"project_fallback": None}
    if len(prefix) == 6 and isinstance(prefix[3], ast.Expr) and isinstance(prefix[3].value, ast.Call):
        write = prefix[3].value
        if (ast.unparse(write.func) == "(tmp_path / 'pyproject.toml').write_text"
                and len(write.args) == 1 and [ast.unparse(k) for k in write.keywords] == ["encoding='utf-8'"]
                and lines[4] == f"fake_location: Path = tmp_path / '{package.split('.')[0]}' / '__about__.py'"
                and lines[5] == "monkeypatch.setattr(Path, 'resolve', lambda _self, strict=False: fake_location)"):
            text = literal(write.args[0])
            if type(text) is str and re.fullmatch(r"\[project\]\nname = '[\w-]+'\nversion = '[\w.+-]+'\n?", text):
                return {"project_fallback": text}
    return {}


def terminal_fixture(fn, start, scope, helpers):
    """只接受完整的終端機模擬或明列的色彩環境變數。
    Recognize complete terminal mocks or literal color control variables."""
    for decorator in fn.decorator_list:
        if isinstance(decorator, ast.Name) and decorator.id in ("needs_macos", "needs_windows"):
            return {"platform": decorator.id.removeprefix("needs_")}
    if (2 <= start <= 8 and [ast.unparse(d) for d in fn.decorator_list] == ["mock.patch.dict(os.environ)"]
            and isinstance(fn.body[0], ast.Assign) and len(fn.body[0].targets) == 1
            and ast.unparse(fn.body[0].targets[0]) == "base" and ast.unparse(fn.body[1]) == "os.environ = base"
            and all(isinstance(stmt, ast.Assert) for stmt in fn.body[2:start])):
        base = literal(fn.body[0].value)
        if type(base) is dict and set(base) <= {"FOO", "BAZ", "BAR"} and all(type(v) is str for v in base.values()):
            return {"base_env": base}
    if not any(a.arg == "monkeypatch" for a in fn.args.args):
        return {}
    prefix = fn.body[:start]
    if ast.get_docstring(fn) is not None:
        prefix = prefix[1:]
    if len(prefix) == 1 and ast.unparse(prefix[0]) == "monkeypatch.setattr(sys, 'platform', platform)":
        if "platform" not in scope:
            raise ValueError()
        platform = literal(scope["platform"])
        if platform not in ("linux", "win32", "darwin"):
            raise ValueError()
        return {"mock_platform": platform}
    mock = system_fixture(prefix, scope, helpers)
    if mock:
        return mock
    if prefix:
        color = re.fullmatch(r"monkeypatch\.setenv\(SHELL_VAR_CONF_IS_COLOR_NAME, '(True|False|None)'\)",
                             ast.unparse(prefix[-1]))
        if color and any(isinstance(stmt, ast.ImportFrom) and stmt.module == "beartype._data.os.dataosshell"
                         and any(a.name == "SHELL_VAR_CONF_IS_COLOR_NAME" and not a.asname for a in stmt.names)
                         for stmt in prefix):
            return {"color_control": color[1]}
        match = re.fullmatch(r"monkeypatch[.]setenv[(]'PYTHONOPTIMIZE', '([a-zA-Z0-9 .]{1,80})'[)]",
                             ast.unparse(prefix[-1]))
        if match:
            return {"env": {"PYTHONOPTIMIZE": match[1]}}
    if not 1 <= len(prefix) <= 24:
        return {}
    if any(not isinstance(s, ast.Assert) for s in prefix[3:]):
        return {}
    if len(prefix) == 2:
        first, second = map(ast.unparse, prefix)
        if first == "monkeypatch.delenv('XDG_CONFIG_HOME', raising=False)":
            match = re.fullmatch(r"monkeypatch\.setattr\('os\.path\.expanduser', lambda \w+: '(/[\w./-]+)'\)", second)
            if match:
                return {"unset_config": True, "expanduser": match[1]}
        if isinstance(prefix[0], ast.ClassDef) and second == "monkeypatch.setattr('sys.stdout', MockStdout())":
            match = re.fullmatch(r"class MockStdout: def fileno\(self\)(?: -> None)?: raise OSError "
                                 r"def isatty\(self\)(?: -> bool)?: return (\w+)", " ".join(first.split()))
            if match:
                flag = literal(ast.parse(match[1], mode="eval").body, scope=scope)
                if type(flag) is bool:
                    return {"unsupported_fileno": flag}
    if len(prefix) == 1:
        expr = prefix[0]
        if isinstance(expr, ast.Expr) and isinstance(expr.value, ast.Call):
            call = expr.value
            if ast.unparse(call.func) == "monkeypatch.setenv" and len(call.args) == 2 and not call.keywords:
                key = literal(call.args[0], scope=scope)
                if key not in ("NO_COLOR", "FORCE_COLOR", "ANSI_COLORS_DISABLED", "XDG_CONFIG_HOME"):
                    return {}
                value = literal(call.args[1], scope=scope)
                if type(value) is str and chr(0) not in value:
                    return {"env": {key: value}}
        return {}
    if len(prefix) < 3:
        return {}
    patterns = (r"monkeypatch.setattr\(os, 'isatty', lambda fd: (\w+)\)",
                r"monkeypatch.setattr\('sys.stdout.isatty', lambda: (\w+)\)",
                r"monkeypatch.setattr\('sys.stdout.fileno', lambda: (1)\)")
    matches = [re.fullmatch(pattern.replace(".", r"\."), ast.unparse(stmt))
               for pattern, stmt in zip(patterns, prefix[:3], strict=True)]
    if all(matches) and matches[0][1] == matches[1][1]:
        name = matches[0][1]
        value = literal(ast.parse(name, mode="eval").body, scope=scope)
        if type(value) is bool:
            return {"tty": value}
    return {}


def proxy_fixture(lines, start, helper):
    """僅允許同一測試內明列的代理設定，不傳遞其他環境值。
    Accept only explicit proxy controls within one test."""
    values, controls = {}, {}
    for i in range(start - 1, max(0, start - 32), -1):
        line = lines.get(i)
        if line is None:
            break
        if not line or _CHECK.fullmatch(line):
            continue
        if re.fullmatch(rf"(?:it|test)\({_VALUE},\s*\(\)\s*=>\s*\{{", line):
            return {"env": values, **controls} if values else {}
        if re.fullmatch(r"const \w+ = process\.argv\[1\];?", line):
            continue
        argv = re.fullmatch(rf"process\.argv\[1\] = ({_VALUE});?", line)
        if argv:
            path = js_literal(argv[1])
            if type(path) is not str or not re.fullmatch(r"/[\w/-]{1,100}", path):
                break
            controls.setdefault("argv1", path)
            continue
        if re.fullmatch(r"const \w+ = process\.env\.npm_(config_user_agent|execpath);?", line):
            continue
        if helper:
            call = re.fullmatch(rf"setNoProxy\(({_VALUE})\);?", line)
            if call:
                value = js_literal(call[1])
                if type(value) is not str or "@" in value or chr(0) in value:
                    break
                for key in ("no_proxy", "NO_PROXY"):
                    values.setdefault(key, value)
                continue
        unset = re.fullmatch(r"delete process\.env\.(TIMING|npm_config_user_agent|npm_execpath);?", line)
        if unset:
            values.setdefault(unset[1], None)
            continue
        match = re.fullmatch(rf"process\.env\.([A-Za-z_]+)\s*=\s*({_VALUE});?", line)
        if not match or (match[1].lower() not in ("http_proxy", "https_proxy", "all_proxy", "no_proxy")
                         and match[1] not in ("TIMING", "npm_config_user_agent", "npm_execpath")):
            break
        value = js_literal(match[2])
        if type(value) is not str or "@" in value or chr(0) in value:
            break
        values.setdefault(match[1], value)
    return {}


def checker_fixture(fn, start):
    """僅重建單一暫存原始檔、行號與固定的檢查器替身。
    Recreate one temporary source, its spans and a fixed checker stub."""
    prefix = fn.body[:start]
    if ast.get_docstring(fn) is not None:
        prefix = prefix[1:]
    if len(prefix) not in (7, 8) or [a.arg for a in fn.args.args] != ["tmp_path", "monkeypatch"]:
        return {}
    lines = [ast.unparse(x) for x in prefix]
    path = re.fullmatch(r"(\w+) = project / 'mutants' / 'src' / '(\w+[.]py)'", lines[1])
    if (not path or lines[0] != "project = tmp_path" or lines[2] != path[1] + ".parent.mkdir(parents=True)"
            or lines[5] != "monkeypatch.chdir(project)"
            or lines[-1] != "monkeypatch.setattr('mutmut.mutation.file_mutation.run_type_checker', lambda command: [error])"):
        return {}
    write = prefix[3]
    if not (isinstance(write, ast.Expr) and isinstance(write.value, ast.Call)
            and ast.unparse(write.value.func) == path[1] + ".write_text"
            and len(write.value.args) == 1 and not write.value.keywords):
        return {}
    node = write.value.args[0]
    parts = []
    for part in node.values if isinstance(node, ast.JoinedStr) else [node]:
        if isinstance(part, ast.Constant) and type(part.value) is str:
            parts.append(part.value)
        elif isinstance(part, ast.FormattedValue) and ast.unparse(part) == "{GENERATED_MARKER}":
            parts.append(None)
        else:
            return {}
    error = re.fullmatch(r"error = TypeCheckingError\(file_path=(\w+), line_number=(\d{1,4}), error_description=(.+)\)", lines[4])
    if not error or error[1] != path[1] or len(json.dumps(parts)) > 2048:
        return {}
    description = ast.literal_eval(error[3])
    if type(description) is not str or len(description) > 256:
        return {}
    stub = dict(file=path[2], parts=parts, line=int(error[2]), description=description)
    if len(lines) == 8:
        span = re.fullmatch(r"MutantLineSpans\(path='src/(\w+[.]py)', span_by_function_name=\{'(\w+)': "
                            r"LineSpan\((\d{1,4}), (\d{1,4})\)\}\)\.save\(\)", lines[6])
        if not span or span[1] != path[2]:
            return {}
        stub["span"] = [span[2], int(span[3]), int(span[4])]
    return {"checker": stub}


def database_fixture(fn, start):
    """只辨識單一明列的資料庫前置設定，重設前須先載入資料。
    Recognize a single declared database fixture and require the load before reset."""
    if len(fn.decorator_list) != 1:
        return {}
    dec = ast.unparse(fn.decorator_list[0])
    for name in ("mini_db", "mini_db_1_1"):
        if dec == f"pytest.mark.usefixtures('{name}')":
            return {"database": name}
    if dec == "pytest.mark.usefixtures('empty_db')":
        prefix = [ast.unparse(stmt) for stmt in fn.body[:start]]
        if (len(prefix) == 3 and prefix[0] == "wn.add(datadir / 'mini-lmf-1.0.xml')"
                and isinstance(fn.body[1], ast.Assert) and prefix[2] == "wn.reset_database(rebuild=False)"):
            return {"database": "empty_db"}
    return {}


def database_inputs(archive, files, name):
    """只接受核對過的資料載入順序，拒絕其他設定步驟。
    Match the exact data-loading sequence and reject other setup steps."""
    config = files.get("tests/conftest.py")
    if not config or config.file_size > 65536:
        return []
    try:
        tree = ast.parse(archive.read(config).decode())
        funcs = [ast.unparse(fn) for fn in tree.body if isinstance(fn, ast.FunctionDef)]
    except (SyntaxError, ValueError, RecursionError):
        return []
    loaders = ["mini-lmf-1.0.xml"]
    expected = ["@pytest.fixture(scope='session')\ndef datadir():\n    return Path(__file__).parent / 'data'"]
    if name == "empty_db":
        expected.append("""@pytest.fixture(scope='session')
def empty_db(tmp_path_factory):
    dir = tmp_path_factory.mktemp('wn_data_empty')
    with pytest.MonkeyPatch.context() as m:
        m.setattr(wn.config, 'data_directory', dir)
        yield""")
    else:
        suffix = name.removeprefix("mini_db")
        loaders.append("mini-lmf-1.1.xml" if suffix else "mini-ili.tsv")
        expected.extend([f"""@pytest.fixture(scope='session')
def {name}_dir(datadir, tmp_path_factory):
    dir = tmp_path_factory.mktemp('wn_data_mini{suffix}')
    with pytest.MonkeyPatch.context() as m:
        m.setattr(wn.config, 'data_directory', dir)
        wn.add(datadir / 'mini-lmf-1.0.xml')
        wn.add(datadir / '{loaders[1]}')
        wn._db.clear_connections()
    return Path(dir)""", f"""@pytest.fixture
def {name}(monkeypatch, {name}_dir):
    with monkeypatch.context() as m:
        m.setattr(wn.config, 'data_directory', {name}_dir)
        yield
        wn._db.clear_connections()"""])
    paths = ["tests/data/" + file for file in loaders]
    if (all(funcs.count(item) == 1 for item in expected)
            and all(p in files and files[p].file_size <= 65536 for p in paths)):
        return paths
    return []


def section_fixture(fn, start):
    setup = fn.body[1:start] if ast.get_docstring(fn) else fn.body[:start]
    if fn.decorator_list or len(setup) not in (2, 4) or "monkeypatch" not in [a.arg for a in fn.args.args]:
        return None
    match = re.fullmatch(r"section = Section\('([A-Za-z ]{1,40})', '([a-z_]{1,40})'\)", ast.unparse(setup[0]))
    if (not match or ast.unparse(setup[1]) !=
            "monkeypatch.setattr(numpydoc, 'DEFAULT_SECTIONS', [*numpydoc.DEFAULT_SECTIONS, section])"):
        return None
    spec = {"section": list(match.groups())}
    if len(setup) == 4:
        change = re.fullmatch(r"section.title = '([A-Za-z ]{1,40})'", ast.unparse(setup[3]))
        first = re.fullmatch(r"assert parse\(('[^']{1,256}')\)\.meta\[0\]\.key == '[a-z_]+'", ast.unparse(setup[2]))
        if not first or not change:
            return None
        spec["section"].extend([ast.literal_eval(first[1]), change[1]])
    return spec


def invalidation_fixture(module, fn, start):
    """只接受完整的狀態初始化及設定變更序列。
    Require the entire state initialization and configuration change sequence."""
    steps = function_statements(fn)[:start - int(ast.get_docstring(fn) is not None)]
    if steps[:9] != [
        "reset_state()", "monkeypatch.chdir(tmp_path)",
        "state().old_config_fingerprint = _config_for_invalidation().config_fingerprint()",
        "state().duration_by_test['test_x'] = 1.0",
        "state().tests_by_mangled_function_name['mod.x_foo'] = {'test_x'}",
        "monkeypatch.setattr(mutmut.__main__, 'config', lambda: _config_for_invalidation(pytest_add_cli_args=['-x']))",
        "_write_meta({'a': 1, 'b': 0, 'c': 36})", "force_full = _apply_config_change_invalidation({})",
        "assert force_full is True",
    ] or any(s not in ("assert all((v is None for v in _load_results().values()))",
                       "assert not state().duration_by_test") for s in steps[9:]):
        return None
    return invalidation_defaults(module)


def function_statements(func):
    return [ast.unparse(n) for n in func.body[int(ast.get_docstring(func) is not None):]]


def invalidation_defaults(module):
    helpers = [n for n in module.body if isinstance(n, ast.FunctionDef) and not n.decorator_list]
    configs = [n for n in helpers if n.name == "_config_for_invalidation"]
    writers = [n for n in helpers if n.name == "_write_meta"]
    if (len(configs) != 1 or len(writers) != 1 or ast.unparse(writers[0].args) != "exit_code_by_key, src_rel='src/mymod.py'"
            or function_statements(writers[0]) != ["src = pathlib.Path(src_rel)", "src.parent.mkdir(parents=True, exist_ok=True)",
                r"src.write_text('def foo():\n    return 1\n')", "m = SourceFileMutationData(path=src)",
                "m.exit_code_by_key = dict(exit_code_by_key)", "m.meta_path.parent.mkdir(parents=True, exist_ok=True)",
                "m.save()", "return src"]):
        return None
    config = configs[0]
    init = config.body[0]
    if (function_statements(config)[1:] != ["base.update(overrides)", "return Config(**base)"]
            or not isinstance(init, ast.Assign) or [ast.unparse(t) for t in init.targets] != ["base"]
            or not isinstance(init.value, ast.Call) or ast.unparse(init.value.func) != "dict" or init.value.args):
        return None
    options = {kw.arg: kw.value for kw in init.value.keywords}
    for key, expr in {"source_paths": "[pathlib.Path('src')]",
                      "resolved_mutated_source_paths": "[(pathlib.Path('mutants') / 'src').absolute()]",
                      "process_isolation": "ProcessIsolation.FORK", "forkserver_warmup": "ForkServerWarmup.COLLECT"}.items():
        if key not in options or ast.unparse(options.pop(key)) != expr:
            return None
    settings = {k: ast.literal_eval(v) for k, v in options.items()}
    if (all(k and (type(v) in (int, bool, float) or v is None or v == [] or v in ("warn", "mutants/mutmut-debug.log"))
            for k, v in settings.items()) and settings.get("pytest_add_cli_args") == []):
        return {"invalidation": settings}
    return None


def network_fixture(fn, name):
    """僅重播測試直接指定的命令輸出。 Replay only command output assigned directly by the test."""
    targets = {"nm_get_connection_for_interface": ("netplan_cli.cli.utils.nmcli_out", str),
               "_get_permanent_macaddress": ("subprocess.check_output", bytes)}
    if name not in targets or not fn.args.args:
        return None
    target, kind = targets[name]
    stmt = fn.body[0]
    if ([ast.unparse(d) for d in fn.decorator_list] != [f"patch('{target}')"]
            or not isinstance(stmt, ast.Assign) or not isinstance(stmt.value, ast.Constant)
            or [ast.unparse(t) for t in stmt.targets] != [fn.args.args[-1].arg + ".return_value"]
            or type(stmt.value.value) is not kind):
        return None
    output = stmt.value.value
    if kind is bytes:
        output = output.decode("ascii")
    if re.fullmatch(r"[a-zA-Z0-9: _\n.-]{1,256}", output):
        return {"network_output": output}
    return None


def skip_conditions(fn):
    """僅辨識直接比較的版本條件及明列的授權需求。
    Recognize direct version comparisons and explicit authorization requirements."""
    guards = {}
    for d in fn.decorator_list:
        if not (isinstance(d, ast.Call) and ast.unparse(d.func) == "pytest.mark.skipif" and len(d.args) == 1):
            continue
        expr = ast.unparse(d.args[0])
        match = re.fullmatch(r"sys\.version_info (<|>=) \(3, ([0-9]{1,2})\)", expr)
        if match:
            if "skip_python" in guards:
                guards["multiple_versions"] = True
            guards["skip_python"] = [match[1], 3, int(match[2])]
        if re.fullmatch(r"(?:os\.)?getenv\((?:'[A-Z_]+_API_KEY'|OpenAIGenerator\.ENV_VAR), None\) is None", expr):
            guards["requires_authorization"] = True
    return guards


def python_cases(text, paths):
    """只採用明確匯入、常值引數與單一等值比較。
    Accept explicit imports, literal arguments and one equality comparison."""
    module = ast.parse(text)
    helpers = version_helpers(module)
    fake_env = [n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "set_fake_env"]
    cohere_env = (len(fake_env) == 1 and [ast.unparse(d) for d in fake_env[0].decorator_list]
                  == ["pytest.fixture(autouse=True)"] and [ast.unparse(s) for s in fake_env[0].body
                  if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))] == [
                      "var = CohereGenerator.ENV_VAR", "orig = os.environ.get(var)",
                      "os.environ[var] = 'fake-api-key'", "yield",
                      "if orig is None:\n    os.environ.pop(var, None)\nelse:\n    os.environ[var] = orig"])
    yaml_cache = any(isinstance(n, ast.FunctionDef) and [ast.unparse(d) for d in n.decorator_list]
                     == ["pytest.fixture(autouse=True)"] and
                     [ast.unparse(stmt) for stmt in n.body if isinstance(stmt, ast.Expr)
                      and ast.unparse(stmt) in ("get_yaml_backend.cache_clear()", "yield")]
                     == ["get_yaml_backend.cache_clear()", "yield", "get_yaml_backend.cache_clear()"]
                     for n in module.body)
    temp_dirs = [n for n in module.body if isinstance(n, ast.FunctionDef) and n.name == "in_tmp_dir"]
    has_temp = (len(temp_dirs) == 1 and [ast.unparse(d) for d in temp_dirs[0].decorator_list] == ["pytest.fixture"]
                and [ast.unparse(stmt) for stmt in temp_dirs[0].body[int(ast.get_docstring(temp_dirs[0]) is not None):]]
                == ["monkeypatch.chdir(tmp_path)", "return tmp_path"])
    imports, modules = {}, {}

    def register(stmt, imports, modules):
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                base = alias.name.replace(".", "/")
                matches = [(path, parent) for parent in ("", "src/") for suffix in (".py", "/__init__.py")
                           if (path := parent + base + suffix) in paths]
                if len(matches) == 1:
                    modules[alias.asname or alias.name] = (*matches[0], alias.name)
        if isinstance(stmt, ast.ImportFrom) and not stmt.level and stmt.module:
            relative = stmt.module.replace(".", "/")
            options = [(path, parent) for parent in ("", "src/") for suffix in (".py", "/__init__.py")
                       if (path := parent + relative + suffix) in paths]
            if len(options) == 1:
                for alias in stmt.names:
                    imports[alias.asname or alias.name] = (*options[0], stmt.module, alias.name)

    for stmt in module.body:
        register(stmt, imports, modules)
    globals_ = imports, modules
    for fn in ast.walk(module):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not fn.name.startswith("test"):
            continue
        imports, modules = (table.copy() for table in globals_)
        for index, stmt, loop in test_statements(fn):
            if isinstance(stmt, (ast.Import, ast.ImportFrom)):
                register(stmt, imports, modules)
                continue
            predicate = identity = False
            if (isinstance(stmt, ast.Assert) and isinstance(stmt.test, ast.Compare)
                    and len(stmt.test.ops) == 1 and isinstance(stmt.test.ops[0], (ast.Eq, ast.Is))):
                identity = isinstance(stmt.test.ops[0], ast.Is)
                target, expected = stmt.test.left, stmt.test.comparators[0]
            elif isinstance(stmt, ast.Assert) and isinstance(stmt.test, (ast.Call, ast.Await)):
                predicate = True
                target, expected = stmt.test, ast.Constant(True)
            elif (isinstance(stmt, ast.Assert) and isinstance(stmt.test, ast.UnaryOp)
                  and isinstance(stmt.test.op, ast.Not)):
                predicate = True
                target, expected = stmt.test.operand, ast.Constant(False)
            elif (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                  and isinstance(stmt.value.func, ast.Attribute)
                  and stmt.value.func.attr in ("assertTrue", "assertFalse", "assertIsNone")
                  and isinstance(stmt.value.func.value, ast.Name) and stmt.value.func.value.id == "self"
                  and len(stmt.value.args) == 1 and not stmt.value.keywords):
                predicate = stmt.value.func.attr != "assertIsNone"
                target = stmt.value.args[0]
                expected = ast.Constant(stmt.value.func.attr == "assertTrue" if predicate else None)
            elif (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                  and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr in
                  ("assertEqual", "assertListEqual", "assertDictEqual")
                  and len(stmt.value.args) == 2):
                target, expected = stmt.value.args
                if stmt.value.func.attr == "assertListEqual" and not isinstance(expected, ast.List):
                    continue
                if stmt.value.func.attr == "assertDictEqual" and not isinstance(expected, ast.Dict):
                    continue
            else:
                continue
            if isinstance(target, ast.Name) and isinstance(expected, ast.Call):
                target, expected = expected, target
            try:
                target, start, steps = python_result(target, fn, index if loop is None else 0, modules)
            except (TypeError, ValueError, SyntaxError):
                continue
            if not steps and not isinstance(target, ast.Call) and isinstance(expected, ast.Call):
                target, expected = expected, target
            awaited = isinstance(target, ast.Await)
            if awaited:
                target = target.value
            if not isinstance(target, ast.Call):
                continue
            names = [kw.arg for kw in target.keywords]
            if None in names or len(names) != len(set(names)) or len(names) > 32:
                continue
            callee = target.func
            if isinstance(callee, ast.Name) and callee.id in imports:
                source, parent, package, name = imports[callee.id]
            elif (isinstance(callee, ast.Attribute) and isinstance(callee.value, ast.Name)
                  and callee.value.id in modules):
                source, parent, package = modules[callee.value.id]
                name = callee.attr
            else:
                continue
            nodes = [*target.args, *(kw.value for kw in target.keywords), expected]
            local = {}
            if loop is not None:
                if any(isinstance(x, ast.Name) and x.id in loop for x in ast.walk(callee)):
                    continue
                rows = [loop]
            elif (any(isinstance(x, ast.Name) for n in nodes for x in ast.walk(n))
                  or any(a.arg == "monkeypatch" for a in fn.args.args)):
                local = local_literals(fn, start)
                rows = bindings(fn)
            else:
                rows = [{}]
            for row in rows:
                try:
                    scope = {**row, **local}
                    fixture = terminal_fixture(fn, start, scope, helpers)
                    if package == "mutmut.state" and name == "state" and predicate:
                        fixture = invalidation_fixture(module, fn, start) or fixture
                    if package == "netplan_cli.cli.utils" and start == 1:
                        fixture = network_fixture(fn, name) or fixture
                    if package == "docstring_parser.numpydoc" and name == "parse":
                        fixture = section_fixture(fn, start) or fixture
                    if (package == "garak.generators.websocket" and name == "WebSocketGenerator"
                            and [ast.unparse(d) for d in fn.decorator_list]
                            == ["patch.dict('os.environ', {'TEST_API_KEY': 'env_api_key'})"]):
                        fixture = {"env": {"TEST_API_KEY": "env_api_key"}}
                    if (package == "garak.generators.cohere" and name == "CohereGenerator"
                            and cohere_env and not fn.decorator_list):
                        fixture = {"env": {"COHERE_API_KEY": "fake-api-key"}}
                    if (package == "paramiko" and name == "ProxyCommand" and start == 3
                            and steps == [["attribute", "timeout"]]
                            and [ast.unparse(d) for d in fn.decorator_list] == [
                                f"patch('paramiko.proxy.{key}')" for key in ("time.time", "subprocess.Popen", "os.read", "select")]
                            and [ast.unparse(s) for s in fn.body[:2]] == [
                                "stdout = Popen.return_value.stdout", "select.return_value = ([stdout], None, None)"]
                            and isinstance(fn.body[2], ast.Assign) and isinstance(fn.body[2].value, ast.Constant)
                            and isinstance(fn.body[2].value.value, bytes)
                            and [ast.unparse(t) for t in fn.body[2].targets] == ["os_read.return_value"]):
                        fixture = {"proxy_popen": True}
                    if yaml_cache and name == "get_yaml_backend" and start in (1, 2):
                        setup = [ast.unparse(stmt) for stmt in fn.body[:start]]
                        if setup == ["monkeypatch.setitem(sys.modules, 'ryaml', None)"]:
                            fixture = {"ryaml": False}
                        elif setup == ["mock_ryaml = MagicMock()", "monkeypatch.setitem(sys.modules, 'ryaml', mock_ryaml)"]:
                            fixture = {"ryaml": True}
                    if name == "get_version" and any(a.arg == "monkeypatch" for a in fn.args.args):
                        fixture = distribution_fixture(fn, start, package) or fixture
                    if has_temp and 1 <= start <= 2 and any(a.arg == "in_tmp_dir" for a in fn.args.args):
                        dirs = [re.fullmatch(r"\(in_tmp_dir / '(lib|src)'\)\.mkdir\(\)", ast.unparse(stmt))
                                for stmt in fn.body[:start]]
                        if all(dirs):
                            fixture = {"dirs": [d[1] for d in dirs]}
                        elif start == 2 and dirs[1] and isinstance(fn.body[0], ast.Expr):
                            write = fn.body[0].value
                            if (isinstance(write, ast.Call) and len(write.args) == 1 and not write.keywords
                                    and ast.unparse(write.func) == "(in_tmp_dir / 'pyproject.toml').write_text"
                                    and isinstance(write.args[0], ast.Constant)):
                                content = write.args[0].value
                                if (type(content) is str and len(content) <= 2048
                                        and re.fullmatch(r"\s*\[tool\.mutmut\][^\x00]*", content)):
                                    fixture = {"dirs": [dirs[1][1]], "project_config": content}
                    if package == "mutmut.mutation.file_mutation" and name == "filter_mutants_with_type_checker":
                        fixture = checker_fixture(fn, start)
                    if source == "wn/__init__.py" and package == "wn":
                        fixture = database_fixture(fn, start) or fixture
                    windows_only = any(
                        isinstance(d, ast.Call) and d.args and (
                            (ast.unparse(d.func) == "pytest.mark.skipif" and len(d.args) == 1
                             and ast.unparse(d.args[0]) in ("sys.platform != 'win32'", "platform.system() != 'Windows'"))
                            or (ast.unparse(d.func) == "unittest.skipUnless" and len(d.args) in (1, 2)
                                and ast.unparse(d.args[0]) == "sys.platform.startswith('win')"))
                        for d in fn.decorator_list)
                    *inputs, value = [literal(n, scope=scope) for n in nodes]
                    args = inputs[:len(target.args)]
                    kwargs = dict(zip(names, inputs[len(args):], strict=True))
                except (ValueError, TypeError, SyntaxError):
                    continue
                if len(json.dumps([args, value, kwargs] if kwargs else [args, value])) > 1024:
                    continue
                if identity and value is not None and type(value) is not bool:
                    continue
                yield dict(source=source, root=parent, module=package, name=name, args=args,
                           expected=value, line=stmt.lineno, runtime="python", predicate=predicate, awaited=awaited,
                           **skip_conditions(fn),
                           **({"platform_scope": "win32"} if windows_only else {}),
                           **({"fixture": fixture} if fixture else {}),
                           **({"steps": steps} if steps else {}),
                           **({"kwargs": kwargs} if kwargs else {}))


_JS = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts")
_ID = r"[a-zA-Z_$][a-zA-Z0-9_$]*"
_VALUE = (r"""(?:true|false|null|-?(?:0|[1-9][0-9]{0,14})|"""
          r"""'(?:[^'\\\r\n]|\\['"\\nrtbf]){0,256}'|"(?:[^"\\\r\n]|\\["\\nrtbf]){0,256}")""")
_CALL = rf"({_ID}(?:\.{_ID})?)\(\s*((?:{_VALUE}(?:\s*,\s*{_VALUE})*)?)\s*\)"
_CHECK = re.compile(rf"(?:expect\({_CALL}\)\.(?:toBe|toEqual|toStrictEqual|to\.equal|to\.be\.equal)\(\s*({_VALUE})\s*\)|"
                    rf"(?:assert|t)\.(?:strictEqual|deepStrictEqual|is)\(\s*{_CALL}\s*,\s*({_VALUE})\s*\))\s*;?")


_STRUCTURED = re.compile(rf"(?:expect\(({_ID}(?:\.{_ID})?)\((.*)\)\)\.(toEqual|toStrictEqual|toBe)\((.*)\)|"
                         rf"assert\.(deepStrictEqual|strictEqual)\(({_ID}(?:\.{_ID})?)\((.*)\),\s*(.*)\))\s*;?")


_JS_TOKEN = re.compile(rf"""({_VALUE})|({_ID})(?=\s*:)|([,:\[\]{{}}\s]+)""")
_TAPE = re.compile(r"""(?:import\s+\w+\s+from\s+['"]tape['"]|(?:const|var|let)\s+\w+\s*=\s*require\(['"]tape['"]\));?""")


def js_data(text):
    try:
        return json.loads(text, object_pairs_hook=unique)
    except json.JSONDecodeError:
        pass
    tokens = []
    offset = 0
    while offset < len(text):
        match = _JS_TOKEN.match(text, offset)
        require(match is not None, "literal")
        raw, name, punctuation = match.groups()
        if raw:
            tokens.append(json.dumps(js_literal(raw)))
        else:
            tokens.append(json.dumps(name) if name else punctuation)
        offset = match.end()
    return json.loads("".join(tokens), object_pairs_hook=unique)


def structured(line):
    if not ("[" in line or "{" in line) or len(line) > 1024:
        return None
    match = _STRUCTURED.fullmatch(line)
    if not match:
        return None
    alias, params, kind, expected, other, name, args, value = match.groups()
    if other:
        alias, params, kind, expected = name, args, other, value
    try:
        data = js_data("[" + params + "]")
        result = js_data(expected)
        if kind in ("toBe", "strictEqual") and isinstance(result, (list, dict)):
            return None
        if "__proto__" in json.dumps([data, result]):
            return None
        for item in (data, result):
            literal(ast.parse(repr(item), mode="eval").body)
        return alias, data, result
    except (ValueError, TypeError, SyntaxError, RecursionError):
        return None


def js_literal(token):
    return ast.literal_eval(token) if token.startswith("'") else json.loads(token)


_STRICT = re.compile(r"""(?:import\s+assert\s+from\s+['"](?:node:)?assert/strict['"]|"""
                     r"""const\s+assert\s*=\s*require\(['"](?:node:)?assert/strict['"]\));?""")


def js_lines(text):
    """略過跨行註解與樣板字串。保留原始行號。
    Skip block comments and template strings without shifting locations."""
    end = None
    for number, line in enumerate(text.splitlines(), 1):
        hidden = end is not None
        offset = 0
        while offset < len(line):
            char = line[offset]
            if end:
                if line.startswith(end, offset):
                    offset += len(end)
                    end = None
                elif end != "*/" and char == chr(92):
                    offset += 2
                else:
                    offset += 1
                continue
            if line.startswith("//", offset):
                line = line[:offset]
                break
            if line.startswith("/*", offset):
                end = "*/"
                hidden = True
                offset += 2
                continue
            if char in ("'", '"', chr(96)):
                end = char
                hidden |= char == chr(96)
            offset += 1
        if not hidden and len(line) <= 4096:
            yield number, line.strip()
        if end in ("'", '"') and not line.endswith(chr(92)):
            end = None


def statements(text):
    """只合併連續且有界的測試敘述，不跨越註解、區塊或缺行。
    Join bounded test statements without crossing hidden lines or blocks."""
    lines = list(js_lines(text))
    for i, (number, line) in enumerate(lines):
        if line.startswith(("import {", "const {", "expect(", "assert.", "t.")):
            for j in range(i + 1, min(len(lines), i + 16)):
                row, part = lines[j]
                if (row != number + j - i or len(line) + len(part) >= 4096 or
                        not (line.endswith(("(", ",", "{", "[", ".")) or part.startswith((")", "]", ".")))):
                    break
                line += part if part.startswith(".") else " " + part
        yield number, line


_ARGUMENT = rf"(?:{_ID}|{_VALUE})"
_BOUND_CALL = re.compile(rf"((?:expect|assert[.]\w+|t[.]\w+|assume)\(\s*(?:await\s+)?{_ID}(?:\.{_ID})?\()"
                         rf"\s*({_ARGUMENT}(?:\s*,\s*{_ARGUMENT}){{0,31}})\s*(\).*)")
_DECLARATION = re.compile(rf"(?:const|var)\s+({_ID})\s*=\s*({_VALUE});?")


def bound_arguments(line, number, lines):
    """僅展開相鄰的純量宣告，遇到其他敘述或不明名稱便停止。
    Substitute adjacent scalar declarations without evaluating expressions."""
    if not _DECLARATION.fullmatch(lines.get(number - 1, "")):
        return line
    call = _BOUND_CALL.fullmatch(line)
    if not call:
        return line
    values = {}
    for i in range(number - 1, number - 9, -1):
        assignment = _DECLARATION.fullmatch(lines.get(i, ""))
        if not assignment:
            break
        if assignment[1] in values or assignment[1] in ("true", "false", "null"):
            return line
        values[assignment[1]] = assignment[2]
    args = [values.get(token, token) for token in re.findall(_ARGUMENT, call[2])]
    return call[1] + ", ".join(args) + call[3]


_RESULT = re.compile(rf"((?:expect|assert[.](?:deepStrictEqual|strictEqual)|t[.](?:is|same|deepEqual))\(\s*)"
                     rf"({_ID})(\s*[,)].*)")
_RESULT_BINDING = re.compile(rf"(?:const|var)\s+({_ID})\s*=\s*({_ID}|{_ID}(?:\.{_ID})?\(.{{0,1024}}\));?")


def indirect_result(line, number, lines):
    """僅追蹤同一段連續宣告，拒絕循環別名。
    Trace only adjacent result declarations and reject cycles."""
    match = _RESULT.fullmatch(line)
    if not match:
        return line, number
    name = match[2]
    visited = set()
    for i in range(number - 1, number - 9, -1):
        binding = _RESULT_BINDING.fullmatch(lines.get(i, ""))
        if not binding or binding[1] != name or name in visited:
            break
        visited.add(name)
        name = binding[2]
        if "(" in name:
            return match[1] + name + match[3], i
    return line, number


def framework_check(line):
    """辨識常見框架的簡單比較。
    Normalize simple framework checks."""
    inline = re.fullmatch(r"""(?:it|test)\((?:'[^']*'|"[^"]*"),\s*\(\)\s*=>\s*(expect\(.*\))\);?""", line)
    if inline:
        line = inline[1]
    chai = re.fullmatch(r"(expect\(.*\))\.to\.be\.(true|false|null|ok);?", line)
    if chai:
        line = chai[1] + (".toBeTruthy()" if chai[2] == "ok" else f".toBe({chai[2]})")
    line = re.sub(r"^(expect\(.*\))\.to\.deep\.equal\(", r"\1.toStrictEqual(", line)
    line = re.sub(r"^t\.(?:same|deepEqual)\(", "assert.deepStrictEqual(", line)
    line = re.sub(r"^expect\(\s+", "expect(", line)
    return re.sub(r"\)\s+\)\.(?=to\w+\([^()]*\);?$)", ")).", line)


def navigation_fixtures(lines):
    """只還原直接相鄰且來源唯一的 userAgent 常數模擬值。
    Restore only immediately preceding userAgent mocks with a unique literal binding."""
    values, fixtures = {}, {}
    for number, text in lines.items():
        if text.startswith("const "):
            if text.endswith("="):
                text += lines.get(number + 1, "")
            item = re.fullmatch(rf"const\s+({_ID})\s*=\s*({_VALUE});?", text)
            if item:
                value = js_literal(item[2])
                values[item[1]] = value if item[1] not in values else None
        if text.startswith(("jest.spyOn(", "vi.spyOn(")):
            for size in range(1, 4):
                sample = "".join(lines.get(n, "") for n in range(number, number + size))
                call = re.fullmatch(rf"""(?:vi|jest)\.spyOn\(navigator,\s*['"]userAgent['"],\s*['"]get['"]\)"""
                                    rf"""\.mockReturnValue\(\s*({_ID})\s*\);?""", sample)
                if call and isinstance(values.get(call[1]), str):
                    fixtures[number + size] = values[call[1]]
                    break
    return fixtures


_ASSUME = re.compile(r"""(?:const|var)\s+assume\s*=\s*require\(['"]assume['"]\);?""")
_SHOULD = re.compile(rf"({_ID}(?:\.{_ID})?\(.*\)|{_ID})\.should\."
                     rf"(?:equal\(({_VALUE})\)|be\.(true|false)\(\));?")


def positive_check(line, assume):
    if assume:
        check = re.fullmatch(r"assume\((.*)\)\.to\.be\.(true|false)\(\);?", line)
        if check:
            return f"expect({check[1]}).toBe({check[2]})"
    check = _SHOULD.fullmatch(line)
    if check:
        return f"expect({check[1]}).toBe({check[2] or check[3]})"
    return line


def package_entries(archive, files):
    """只依根套件宣告解析自身匯入，拒絕萬用字元及未知條件。
    Resolve root package self imports without wildcards or unknown conditions."""
    manifest = files.get("package.json")
    if not manifest or manifest.file_size > 65536:
        return {}
    try:
        data = json.loads(archive.read(manifest), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(data, dict) or not isinstance(data.get("name"), str):
        return {}
    name = data["name"]
    if not re.fullmatch(r"(?:@[\w-]+/)?[\w-][\w.-]*", name):
        return {}
    exports = data.get("exports")
    if "exports" not in data:
        exports = {".": data.get("main", "index.js")}
    elif isinstance(exports, str) or (isinstance(exports, dict) and not any(k.startswith(".") for k in exports)):
        exports = {".": exports}
    if not isinstance(exports, dict):
        return {}
    result = {}
    for subpath, entry in exports.items():
        if subpath != "." and not re.fullmatch(r"\./[\w-][\w./-]*", subpath):
            continue
        for kind in ("import", "require"):
            target = entry
            if isinstance(entry, dict):
                if entry.keys() - {"types", "import", "require", "default"}:
                    continue
                target = next((v for k, v in entry.items() if k in (kind, "default")), None)
            if not isinstance(target, str) or ("exports" in data and not target.startswith("./")):
                continue
            path = target.removeprefix("./")
            if not re.fullmatch(r"[\w-][\w./-]*", path) or ".." in path or not path.endswith(_JS):
                continue
            if path not in files and path == "dist/index.js" and subpath == "." and kind == "import":
                config = files.get("tsdown.config.ts")
                if config and config.file_size <= 16384:
                    lines = list(js_lines(archive.read(config).decode(errors="replace")))
                    entries = [line for _, line in lines if re.match(r"entry\s*:", line)]
                    if len(entries) == 1 and re.fullmatch(r"""entry:\s*\[['"]src/index[.]ts['"]\],?""", entries[0]):
                        path = "src/index.ts"
            if path in files:
                result[kind, name + subpath[1:]] = path
    return result


def each_checks(lines):
    """僅解析常值參數表和緊接的單一比較，不執行回呼。
    Expand bounded literal tables followed by one direct comparison."""
    for number, line in lines.items():
        if not line.startswith(("test.each([", "it.each([")):
            continue
        header = line
        for i in range(number, number + 48):
            if i != number:
                if not lines.get(i) or len(header) > 8192:
                    break
                header += " " + lines[i]
            if header.endswith("=> {"):
                break
        else:
            continue
        match = re.fullmatch(rf"(?:test|it)\.each\((\[.*\])\)\(\s*{_VALUE},\s*\(([^()]{{1,180}})\)\s*=> \{{", header)
        check = re.fullmatch(rf"expect\(({_ID}(?:\.{_ID})?)\(([\w$, ]+)\)\)\.(toBe|toEqual|toStrictEqual)\(({_ID})\);?",
                             lines.get(i + 1, ""))
        if not match or not check or lines.get(i + 2) not in ("});", "})"):
            continue
        params = match[2].strip()
        obj = params.startswith("{") and params.endswith("}")
        fields = [x.strip() for x in (params[1:-1] if obj else params).split(",")]
        args = [x.strip() for x in check[2].split(",")]
        if (len(set(fields)) != len(fields) or not all(re.fullmatch(_ID, x) for x in fields)
                or not set([*args, check[4]]) <= set(fields) or check[1].split(".")[0] in fields):
            continue
        try:
            rows = js_data(re.sub(r",\s*\]$", "]", match[1]))
            for row in rows[:40]:
                if obj:
                    if not isinstance(row, dict) or not set(fields) <= row.keys():
                        continue
                    data = row
                else:
                    values = row if isinstance(row, list) else [row]
                    if len(values) != len(fields):
                        continue
                    data = dict(zip(fields, values, strict=True))
                inputs = ", ".join(json.dumps(data[x], ensure_ascii=False) for x in args)
                expected = json.dumps(data[check[4]], ensure_ascii=False)
                if len(inputs) + len(expected) <= 1024:
                    yield i + 1, f"expect({check[1]}({inputs})).{check[3]}({expected})"
        except (ValueError, RecursionError, TypeError):
            continue


def loop_checks(lines):
    """只追蹤緊鄰的常值表，不呼叫迭代器或使用未驗證的回呼。
    Reuse literal table parsing without executing iterators or callbacks."""
    for number, line in lines.items():
        if not line.startswith("for"):
            continue
        loop = re.fullmatch(r"for\s*\(const\s+\[([\w$, ]+)\]\s+of\s+(.+)\)\s*\{", line)
        if not loop or lines.get(number + 2) != "}":
            continue
        table = loop[2]
        if re.fullmatch(_ID, table):
            header = re.compile(rf"const\s+{re.escape(table)}\s*=\s*(\[.*\]);?")
            combined = ""
            for i in range(number - 1, max(0, number - 49), -1):
                if not lines.get(i) or len(combined) + len(lines[i]) > 8192:
                    break
                combined = lines[i] + " " + combined if combined else lines[i]
                binding = header.fullmatch(combined)
                if binding:
                    table = binding[1]
                    break
        if not re.match(r"\[\s*\[", table) or not table.endswith("]"):
            continue
        try:
            rows = js_data(re.sub(r",\s*\]$", "]", table))
            if not isinstance(rows, list) or not all(isinstance(row, list) for row in rows):
                continue
        except (ValueError, TypeError, RecursionError):
            continue
        yield from each_checks({number: f"test.each({table})('loop', ({loop[1]}) => {{",
                                number + 1: lines.get(number + 1, ""), number + 2: "});"})


def receiver_setup(obj, start, lines):
    """還原同一物件的啟用呼叫及最多兩次陣列快照。
    Restore one enable call and up to two array snapshots on the same receiver."""
    reads = []
    for i in range(start - 1, start - 4, -1):
        line = lines.get(i, "").removesuffix(";")
        snapshot = re.fullmatch(rf"const\s+({_ID})\s*=\s*\[\.\.\.{re.escape(obj)}\.({_ID})\]", line)
        if snapshot and snapshot[1] != obj:
            reads.append(snapshot[2])
            continue
        setup = re.fullmatch(_CALL, line)
        if setup and setup[1] == obj + ".enable":
            return dict(name="enable", args=[js_literal(v) for v in re.findall(_VALUE, setup[2])],
                        receiver=True, snapshots=reads[::-1])
        break
    return None


_JS_MEMBER = re.compile(rf"(?:\.({_ID})(?:\(([^()]*)\))?|\[(0|[1-9][0-9]{{0,2}})\])")
_JS_RESULT = re.compile(rf"expect\((new )?({_ID}(?:\([^()]*\))?)"
                        r"((?:\.|\[).*)\)\.(toBe|toStrictEqual|toEqual)\((.*)\);?")


def js_result(line, previous):
    """只解析固定索引、公開屬性及常值方法呼叫。
    Accept static indices, public properties and literal method arguments only."""
    result = _JS_RESULT.fullmatch(line)
    if not result:
        return line, {}
    construct, base, tail, comparison, expected = result.groups()
    if "(" not in base:
        binding = re.fullmatch(rf"const\s+{re.escape(base)}\s*=\s*(new )?({_ID}\(.*\));?", previous)
        if not binding or construct:
            return line, {}
        construct, base = binding.groups()
    steps = []
    while tail and len(steps) < 5:
        member = _JS_MEMBER.match(tail)
        if not member:
            return line, {}
        name, params, index = member.groups()
        if index is not None:
            steps.append(["index", int(index)])
        elif name.startswith("_") or name in ("constructor", "prototype"):
            return line, {}
        elif params is None:
            steps.append(["attribute", name])
        else:
            if not re.fullmatch(_CALL, "f(" + params + ")"):
                return line, {}
            args = [js_literal(v) for v in re.findall(_VALUE, params)]
            if len(args) > 8:
                return line, {}
            steps.append(["method", name, args])
        tail = tail[member.end():]
    if tail or len(json.dumps(steps)) > 1024:
        return line, {}
    return f"expect({base}).{comparison}({expected})", dict(steps=steps, construct=bool(construct))


def width_fixture(lines, start):
    """只接受同一測試中明列的終端機欄數和大小。
    Accept only fixed terminal dimensions within a single test."""
    prefix = []
    for i in range(start - 1, max(0, start - 12), -1):
        line = lines.get(i)
        if line is None:
            return {}
        if re.fullmatch(rf"test\({_VALUE}, function \(t\) \{{", line):
            break
        if line:
            prefix.insert(0, line)
    else:
        return {}
    text = " ".join(prefix)
    match = re.fullmatch(r"(?:process.stdout.getWindowSize = undefined; )?(process[.]stdout|tty)"
                         r"[.]getWindowSize = function \(\) \{ return (\[\d{1,4}(?:, \d{1,4})?\]); \};", text)
    if match:
        return {"width": {match[1]: json.loads(match[2])}}
    match = re.fullmatch(r"var oldWidth = process[.]stdout[.]columns; process[.]stdout[.]columns = undefined;"
                         r"(?: tty[.]getWindowSize = undefined;)?(?: process[.]env[.]CLI_WIDTH = (\d{1,4}|'foo');)?", text)
    if match:
        return {"width": {}, "env": {"CLI_WIDTH": match[1].strip("'") if match[1] else None}}
    return {}


def runtime_fixture(lines, start, name, versions, os_import):
    """只接受同一測試內的有限版本欄位、執行期選擇和環境設定。
    Accept bounded version keys, runtime selectors and environment setup within a single test."""
    prefix = []
    for i in range(start - 1, max(start - 24, 0), -1):
        line = lines.get(i)
        if line is None:
            return {}
        if re.fullmatch(rf"(?:it|test)\({_VALUE},\s*\(\)\s*=>\s*\{{", line):
            break
        if line:
            prefix.insert(0, line.removesuffix(";"))
    else:
        return {}
    if not prefix:
        return {}
    if os_import:
        cpu = re.fullmatch(r"vi[.]spyOn[(]os, 'availableParallelism'[)][.]mockReturnValue[(]([1-9][0-9]{0,2})[)]", prefix[0])
        if cpu and all(re.fullmatch(rf"expect[(]{re.escape(name)}[(]{_VALUE}[)][)][.]toBe[(]{_VALUE}[)]", line)
                       for line in prefix[1:]):
            return {"parallelism": int(cpu[1])}
    if name in ("getNonce", "getMetaValue"):
        return document_fixture(prefix, name)
    if versions:
        pairs = [re.fullmatch(r'versions\["(deno|bun|llrt)"\] = "(\d+[.]\d+[.]\d+)"', line) for line in prefix]
        if all(pairs) and len(pairs) <= 3:
            return {"versions": {m[1]: m[2] for m in pairs}}
    if name == "getRuntimeName" and len(prefix) in (2, 4):
        version = re.fullmatch(r'vi[.]stubGlobal\("process", \{ versions: \{ node: "(\d+[.]\d+[.]\d+)" \} \}\)', prefix[1])
        if version:
            flag = re.fullmatch(r'vi[.]stubGlobal\("(Bun|Deno)", \{\}\)', prefix[0])
            if flag and len(prefix) == 2:
                return {"runtime": flag[1], "node": version[1]}
            if prefix[0] == 'vi.stubGlobal("navigator", { userAgent: "Cloudflare-Workers" })' and prefix[2:] == [
                    "expect(isNode()).toBe(true)", "expect(isWorkerd()).toBe(true)"]:
                return {"runtime": "navigator", "node": version[1]}
    return {}


def document_fixture(prefix, name):
    """重建有限的中繼標籤操作，先前斷言只保留讀取動作。
    Rebuild bounded meta tag actions. Prior checks contribute reads only."""
    ops = []
    simple = {"let meta = document.createElement('meta')": "create", "document.head.appendChild(meta)": "append",
              "meta.remove()": "remove", "resetNonceCache()": "reset"}
    for line in prefix:
        if line in simple:
            ops.append([simple[line]])
            continue
        if name == "getNonce" and (line == "expect(getNonce()).toBeUndefined()" or
                                   re.fullmatch(rf"expect\(getNonce\(\)\)[.]toBe\({_VALUE}\)", line)):
            ops.append(["read"])
            continue
        attr = re.fullmatch(r"meta[.]setAttribute\('(name|property|content)', '([\w .:#-]{0,100})'\)", line)
        assign = re.fullmatch(r"(meta[.]nonce|globalThis\['__webpack_nonce__'\]) = '([\w.-]{0,100})'", line)
        if attr:
            ops.append([attr[1], attr[2]])
        elif assign:
            ops.append(["nonce" if assign[1] == "meta.nonce" else "global", assign[2]])
        else:
            return {}
    return {"document": ops}


def switch_fixture(lines, start, source, name, imports):
    """只接受相鄰的空白文件替身或同一模組的命名空間切換。
    Accept an adjacent empty document mock or same-module namespace switches."""
    if name == "isBrowser":
        for length in (3, 4):
            prefix = [lines.get(i) for i in range(start - length, start)]
            if None not in prefix and " ".join(filter(None, prefix)) == "global.window = { document: {}, } as any;":
                return {"window": True}
    if name not in ("namespaces", "enabled", "disable") or not all(
            imports.get(key) == (source, key) for key in ("enable", "disable", "enabled", "namespaces")):
        return {}
    disabled = False
    for i in range(start - 1, max(0, start - 16), -1):
        line = lines.get(i, "").removesuffix(";")
        match = re.fullmatch(rf"enable\(({_VALUE})\)", line)
        if match:
            value = js_literal(match[1])
            if type(value) is str and len(value) <= 256:
                return {"namespace": value, "disabled": disabled}
            break
        if not disabled and re.fullmatch(rf"expect\(disable\(\)\)\.toBe\({_VALUE}\)", line):
            disabled = True
        elif not re.fullmatch(rf"expect\((?:enabled\({_VALUE}\)|namespaces\(\))\)\.toBe\({_VALUE}\)", line):
            break
    return {}


def package_setters(archive, files, path, lines):
    """只追蹤上一層套件明列的來源與單層具名轉匯。
    Follow a parent package's declared source and one explicit named re-export."""
    text = "\n".join(line for _, line in lines)
    pattern = r"""(?m)^import\s*\{([\w,\s]{1,2048})\}\s*from\s*['"]\.\.['"];?$"""
    groups = re.findall(pattern, text)
    if not groups:
        return {}
    base = posixpath.dirname(posixpath.dirname(path))
    info = files.get(posixpath.join(base, "package.json"))
    if not info or info.file_size > 65536:
        return {}
    try:
        entry = json.loads(archive.read(info), object_pairs_hook=unique).get("source")
        if entry not in ("src/index.ts", "src/index.js"):
            return {}
        index = files.get(posixpath.join(base, entry))
        if not index or index.file_size > 65536:
            return {}
        code = "\n".join(line for _, line in js_lines(archive.read(index).decode()))
    except (AttributeError, ValueError, RecursionError):
        return {}
    imports = {}
    names = {name.strip() for group in groups for name in group.split(",")}
    pattern = r"""(?m)^export\s*\{([\w,\s]{1,2048})\}\s*from\s*['"]\./(\w+)['"];?$"""
    for exports, module in re.findall(pattern, code):
        targets = [posixpath.join(base, "src", module + ext) for ext in _JS]
        found = [p for p in targets if p in files]
        if len(found) == 1:
            for name in names.intersection(n.strip() for n in exports.split(",")):
                if re.fullmatch(r"set[A-Z]\w*|resetLocalTimeZone|enableDevMode", name):
                    imports[name] = (found[0], name)
    return imports


def node_cases(path, text, files, entries, archive):
    """尋找本地匯入與常值測試。只輸出供實跑確認的候選。
    Locate relative imports and literal checks. Emit candidates for execution only."""
    imports, modules = {}, {}
    required = set()
    lines = list(statements(text))
    by_line = dict(lines)
    helper = (len(re.findall(r"\bsetNoProxy\b(?!\()", text)) == 1 and
              "const setNoProxy = (value) => { process.env.no_proxy = value; process.env.NO_PROXY = value; };"
              in " ".join(line for _, line in lines))
    os_import = any(line == "import os from 'node:os';" for _, line in lines) and any(
        re.fullmatch(r"import \{ [\w, ]*\bvi\b[\w, ]* \} from 'vitest';", line) for _, line in lines)
    versions = any(line == 'import { versions } from "node:process";' for _, line in lines)
    agents = navigation_fixtures(by_line)
    tape = any(_TAPE.fullmatch(line) for _, line in lines)
    strict = any(_STRICT.fullmatch(line) for _, line in lines)
    assume = any(_ASSUME.fullmatch(line) for _, line in lines)
    for number, line in lines:
        previous = by_line.get(number - 1, "")
        if line.startswith(",") and _ASSUME.fullmatch(previous) and not previous.endswith(";"):
            line = "var " + line[1:].strip()
        match = re.fullmatch(r"""\s*import\s+(.{1,200}?)\s+from\s*['"]([^'"]+)['"];?\s*""", line)
        if not match:
            match = re.fullmatch(r"""\s*(?:const|let|var)\s+(.{1,200}?)\s*=\s*require\(['"]([^'"]+)['"]\);?\s*""",
                                 line)
        if not match:
            continue
        names, relative = match.groups()
        if relative.startswith(("./", "../")) or relative in (".", ".."):
            base = posixpath.normpath(posixpath.join(posixpath.dirname(path), relative))
        else:
            parent = posixpath.dirname(path)
            if any("/".join(parent.split("/")[:i]) + "/package.json" in files
                   for i in range(1, parent.count("/") + 2)):
                continue
            base = entries.get(("require" if "require(" in line else "import", relative))
            if not base:
                continue
        if base == ".":
            base = "index"
        targets = {base, *(base + suffix for suffix in _JS), *(base + "/index" + suffix for suffix in _JS)}
        if base.endswith(".js") and base not in files:
            targets.add(base[:-3] + ".ts")
        found = [p for p in targets if p in files and p.endswith(_JS)]
        if len(found) != 1:
            continue
        if re.fullmatch(_ID, names):
            imports[names] = (found[0], "default")
            if "require(" in line:
                modules[names] = found[0]
        elif names.startswith("* as ") and re.fullmatch(_ID, names[5:]):
            modules[names[5:]] = found[0]
        elif names.startswith("{") and names.endswith("}"):
            for name in names[1:-1].split(","):
                parts = re.split(r"\s*:\s*" if "require(" in line else r"\s+as\s+", name.strip())
                if len(parts) <= 2 and all(re.fullmatch(_ID, part) for part in parts):
                    imports[parts[-1]] = (found[0], parts[0])
                    if "require(" in line:
                        required.add((parts[-1], found[0], parts[0]))
    setters = package_setters(archive, files, path, lines)
    registrations = set()
    extensions = {}
    for _, text_line in lines:
        if not text_line:
            continue
        if text_line.startswith("import "):
            side = re.fullmatch(r"""import\s+['"](\.[^'"]+)['"];?""", text_line)
            if side:
                local = posixpath.normpath(posixpath.join(posixpath.dirname(path), side[1]))
                resolved = [p for p in (local, local + ".js") if p in files]
                if len(resolved) == 1:
                    registrations.add(resolved[0])
            continue
        enable = re.fullmatch(rf"({_ID})((?:\.extend\({_ID}\)){{1,4}});?", text_line)
        if not enable:
            break
        plugins = [imports.get(alias) for alias in re.findall(rf"\.extend\(({_ID})\)", enable[2])]
        if all(plugin and plugin[1] == "default" and re.fullmatch(r"src/plugin/[\w-]+/index[.]js", plugin[0])
               for plugin in plugins):
            extensions.setdefault(enable[1], []).extend(plugin[0] for plugin in plugins)
    for number, line in chain(lines, each_checks(by_line), loop_checks(by_line)):
        if tape and line.startswith(("t.equal(", "t.deepEqual(", "t.same(")):
            line = line.replace("t.equal(", "t.strictEqual(", 1) if line.startswith("t.equal(") else line
        line, access = js_result(framework_check(positive_check(line, assume)), by_line.get(number - 1, ""))
        line, start = indirect_result(line, number, by_line)
        if tape and line.startswith(("t.strictEqual(", "assert.deepStrictEqual(")) and not _CHECK.fullmatch(line):
            line = re.sub(r""",\s*(?:'[^'\\]*'|"[^"\\]*")\);?$""", ")", line)
        line = bound_arguments(line, start, by_line)
        resolved = re.fullmatch(r"await (expect[(].*[)])\.resolves(\.to\w+[(].*[)];?)", line)
        if resolved:
            line = resolved[1] + resolved[2]
        line, awaited = re.subn(r"^((?:expect|assert\.strictEqual|t\.is)[(])await\s+", r"\1", line)
        if strict and line.startswith("assert.equal("):
            line = "assert.strictEqual(" + line[len("assert.equal("):]
        predicate = re.fullmatch(r"expect[(](.*)[)][.]toBe(Truthy|Falsy)[(][)];?", line)
        if predicate:
            token = "true" if predicate[2] == "Truthy" else "false"
            line = f"expect({predicate[1]}).toBe({token})"
        check = _CHECK.fullmatch(line)
        if check:
            alias, params, token = [v for v in check.groups() if v is not None]
            args = [js_literal(v) for v in re.findall(_VALUE, params)]
            expected = js_literal(token)
        else:
            parsed = structured(line)
            if not parsed:
                continue
            alias, args, expected = parsed
        obj, _, method = alias.partition(".")
        if alias in imports:
            source, name = imports[alias]
        elif method and obj in modules:
            source, name = modules[obj], method
        else:
            continue
        context = access
        if isinstance(expected, dict) and ").toEqual(" in line:
            context["structural_map"] = True
        if method and imports.get(obj) == (source, "default") and modules.get(obj) == source:
            context["object_method"] = True
        if (alias, source, name) in required:
            context["required"] = True
        if name == "default" and source == "src/index.js" and "package.json" in files:
            for step in access.get("steps", []):
                if (step[:2] == ["method", "locale"] and len(step[2]) == 1 and type(step[2][0]) is str
                        and re.fullmatch(r"[a-zA-Z-]{1,32}", step[2][0])):
                    locale = f"src/locale/{step[2][0]}.js"
                    if (locale, "default") in imports.values() or locale in registrations:
                        plugins = extensions.get(obj, [])
                        if len(plugins) <= 4:
                            context["locale"] = {"path": locale, "plugins": plugins}
        fixture = (proxy_fixture(by_line, start, helper)
                   or (width_fixture(by_line, start) if tape and name == "default" else {})
                   or runtime_fixture(by_line, start, name, versions, os_import)
                   or switch_fixture(by_line, start, source, name, imports))
        if fixture:
            context["fixture"] = fixture
        if number in agents:
            context["user_agent"] = agents[number]
        if method == "disable" and imports.get(obj) == (source, "default") and modules.get(obj) == source:
            state = receiver_setup(obj, start, by_line)
            if state:
                context["setup"] = state
        prior = by_line.get(start - 1, "").removesuffix(";")
        prior = re.sub(r"^(\w+\()null as any(?=,|\))", r"\1null", prior)
        preceding = by_line.get(start - 2, "") if by_line.get(start - 1) == "" else prior
        intercept = re.fullmatch(rf"externalDataInterceptor\.(interceptFile|interceptToken)\(({_VALUE}),\s*({_VALUE})\)", preceding.removesuffix(";"))
        imported = imports.get("externalDataInterceptor")
        if (intercept and imported and imported[1] == "externalDataInterceptor"
                and posixpath.dirname(imported[0]) == posixpath.dirname(source)
                and (intercept[1], name) in (("interceptFile", "readFile"), ("interceptToken", "getSSOTokenFromFile"))):
            key, value = js_literal(intercept[2]), js_literal(intercept[3])
            if args == [key] and type(key) is str and type(value) is str and len(value) <= 256:
                context["fixture"] = {"intercept": [imported[0], intercept[1], key, value]}
        setup = re.fullmatch(_CALL, prior)
        if setup and (setup[1] in imports or setup[1] in setters):
            other, setter = imports.get(setup[1]) or setters[setup[1]]
            if other == source and re.fullmatch(r"set[A-Z]\w*|enableDevMode|resetLocalTimeZone", setter):
                context["setup"] = dict(name=setter, args=[js_literal(v) for v in re.findall(_VALUE, setup[2])])
        yield dict(source=source, name=name, args=args, expected=expected, line=number, runtime="node", **context,
                   predicate=bool(predicate), awaited=bool(awaited or resolved))


_TEST_PATH = re.compile(r"(?i)(?:^|[/_.-])(?:tests?|spec|__tests__)(?:[/_.-]|$)")


def location(case):
    return fingerprint([case["test"], case["line"], case["source"], case["name"], case["args"],
                        case.get("predicate", False), list(case.get("kwargs", {}).items()),
                        case.get("steps"), case.get("construct")])


def literal_search_path(fn, case):
    """辨識固定命令清單及不含目前目錄的搜尋路徑。
    Recognize literal commands in a search directory or an excluded working directory."""
    if fn.decorator_list or case.get("fixture") or not case.get("unresolved_path"):
        return
    before = [stmt for stmt in fn.body if stmt.lineno < case["line"]]
    while before and isinstance(before[-1], ast.Assert):
        before.pop()
    if len(before) not in (4, 6):
        return
    cwd = len(before) == 6
    lines = list(map(ast.unparse, before))
    directory = re.fullmatch(r"(\w+) = tmp_path / '([\w\[\]-]{1,48})'", lines[0])
    if not directory:
        return
    var, name = directory.groups()
    if (var in ("tmp_path", "monkeypatch", "sys") or lines[1] != f"{var}.mkdir()"
            or lines[-1] != f"monkeypatch.setenv('PATH', str({var}))"):
        return
    if cwd and lines[3:5] != ["monkeypatch.chdir(tmp_path)", "monkeypatch.delenv('EDITOR', raising=False)"]:
        return
    call = before[2]
    if not isinstance(call, ast.Expr) or not isinstance(call.value, ast.Call):
        return
    expr = call.value
    if (ast.unparse(expr.func) != "make_exes" or expr.keywords or len(expr.args) != 2
            or ast.unparse(expr.args[0]) != ("tmp_path" if cwd else var)):
        return
    names = expr.args[1]
    if isinstance(names, ast.IfExp) and ast.unparse(names.test) == "sys.platform == 'win32'":
        names = names.orelse
    if not isinstance(names, (ast.Tuple, ast.List)) or not 1 <= len(names.elts) <= 16:
        return
    if not all(isinstance(e, ast.Constant) and isinstance(e.value, str)
               and re.fullmatch(r"[\w-][\w.-]{0,47}", e.value) for e in names.elts):
        return
    commands = [e.value for e in names.elts]
    if len(set(commands)) == len(commands) and not (cwd and name in commands):
        case["search_path"] = dict(directory=name, cwd=cwd, commands=commands)
        del case["unresolved_path"]


def parameterized_path(fn, line):
    """只接受兩種完整的參數表與目錄設定。
    Accept only the two complete parameter tables and directory setups."""
    if len(fn.decorator_list) != 2:
        return None
    skip, params = fn.decorator_list
    if (not isinstance(skip, ast.Call) or ast.unparse(skip.func) != "pytest.mark.skipif"
            or len(skip.args) != 1 or ast.unparse(skip.args[0]) != "sys.platform == 'win32'"):
        return None
    before = [stmt for stmt in fn.body if stmt.lineno < line]
    while before and isinstance(before[-1], ast.Assert):
        before.pop()
    setup = list(map(ast.unparse, before))
    if (ast.unparse(params) == "pytest.mark.parametrize('dir_name', ['bin*', 'bin?'])" and setup == [
            "for cur_dir, exe_name in ((dir_name, 'mytool'), ('bin2', 'decoy')):\n"
            "    bin_dir = tmp_path / cur_dir\n    bin_dir.mkdir()\n    make_exes(bin_dir, [exe_name])",
            "monkeypatch.setenv('PATH', str(tmp_path / dir_name))"]):
        return "wildcard-bin"
    if (ast.unparse(params) == "pytest.mark.parametrize('unusable_entry', ['', 'relative_bin'])" and setup == [
            "bin_dir = tmp_path / 'bin'", "bin_dir.mkdir()", "make_exes(bin_dir, ['mytool'])",
            "cwd = tmp_path / 'cwd'", "cwd.mkdir()", "monkeypatch.chdir(cwd)", "cwd.rmdir()",
            "monkeypatch.setenv('PATH', os.pathsep.join([str(bin_dir), unusable_entry]))"]):
        return "removed-cwd"
    return None


def stage_path_variants(root, profile):
    folder = Path(tempfile.mkdtemp(dir=root))
    folder.chmod(0o755)
    for index, name in enumerate(("bin*", "bin?")):
        base = folder / str(index)
        base.mkdir(mode=0o755)
        base.chmod(0o755)
        dirs = [(name, "mytool"), ("bin2", "decoy")] if profile == "wildcard-bin" else [("bin", "mytool")]
        for directory, command in dirs:
            path = base / directory
            path.mkdir()
            path.chmod(0o755)
            (path / command).touch(exist_ok=False)
            (path / command).chmod(0o555)
    return folder.name


def command_fixture(archive, files, path, text, case):
    """只重建可靜態驗證的 pytest 空執行檔與 PATH 目錄連結。
    Recreate only verified empty command files and a temporary PATH symlink."""
    helper = posixpath.join(posixpath.dirname(path), "conftest.py")
    if "make_exes" not in text:
        return
    module = ast.parse(text)
    for fn in module.body:
        if isinstance(fn, ast.FunctionDef) and fn.lineno < case["line"] <= fn.end_lineno:
            if any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                   and node.func.id == "make_exes" and node.lineno < case["line"] for node in ast.walk(fn)):
                case["unresolved_path"] = True
    if helper not in files or files[helper].file_size > 256000:
        return
    if not any(ast.unparse(s) == "from .conftest import make_exes" for s in module.body if isinstance(s, ast.ImportFrom)):
        return
    functions = [s for s in ast.parse(archive.read(files[helper])).body
                 if isinstance(s, ast.FunctionDef) and s.name == "make_exes"]
    if len(functions) != 1 or functions[0].decorator_list:
        return
    body = functions[0].body
    if ast.get_docstring(functions[0]) is not None:
        body = body[1:]
    if len(body) != 1 or ast.unparse(body[0]) != (
            "for name in names:\n    exe = directory / name\n    exe.touch()\n    exe.chmod(493)"):
        return
    for fn in module.body:
        if not isinstance(fn, ast.FunctionDef) or not (fn.lineno < case["line"] <= fn.end_lineno):
            continue
        prefix = [ast.unparse(stmt) for stmt in fn.body if stmt.lineno < case["line"]]
        if case.get("unresolved_path") and case["name"] == "get_exes_in_path":
            scenario = parameterized_path(fn, case["line"])
            if scenario:
                return scenario
        literal_search_path(fn, case)
        if "search_path" in case:
            return
        if len(prefix) not in (6, 8):
            continue
        setup = "\n".join(prefix[:6])
        match = re.fullmatch(
            r"(?P<real>\w+) = tmp_path / '(?P<bin>[\w-]+)'\n(?P=real)\.mkdir\(\)\n"
            r"make_exes\((?P=real), \['(?P<command>[a-zA-Z0-9_-]{1,48})'\]\)\n"
            r"(?P<link>\w+) = tmp_path / '(?P<alias>[\w-]+)'\n"
            r"(?P=link)\.symlink_to\((?P=real), target_is_directory=True\)\n"
            r"monkeypatch\.setenv\('PATH', str\((?P=link)\)\)", setup)
        if not match or match["bin"] == match["alias"] or match["real"] == match["link"]:
            continue
        real, link = match["real"], match["link"]
        if len(prefix) == 8 and (not isinstance(fn.body[6], ast.Assert) or prefix[7] !=
                f"monkeypatch.setenv('PATH', os.pathsep.join([str({real}), str({link}), str({real})]))"):
            continue
        case["command"] = match["command"]
        case["path_mode"] = "repeated" if len(prefix) == 8 else "link"
        return
    for fn in module.body:
        if not (isinstance(fn, ast.FunctionDef) and len(fn.body) == 8 and fn.body[-1].lineno == case["line"]):
            continue
        setup = "\n".join(map(ast.unparse, fn.body[:-1]))
        match = re.fullmatch(
            r"(?P<real>\w+) = tmp_path / '(?P<bin>[\w-]+)'\n(?P=real)\.mkdir\(\)\n"
            r"make_exes\((?P=real), \['(?P<command>[a-zA-Z0-9_-]{1,48})'\]\)\n"
            r"(?P<link>\w+) = tmp_path / '(?P<alias>[\w-]+)'\n"
            r"(?P=link)\.symlink_to\((?P=real), target_is_directory=True\)\n"
            r"monkeypatch\.delenv\('EDITOR', raising=False\)\nmonkeypatch\.setenv\('PATH', str\((?P=link)\)\)", setup)
        if match and match["bin"] != match["alias"] and match["real"] != match["link"]:
            case["command"] = match["command"]


def test_kind(path, text):
    """依測試檔名、型別專用標記及執行期語法分類。無法確定時留待複核。
    Classify test signals conservatively and retain ambiguous files for review."""
    if path.endswith((".d.ts", ".d.cts", ".d.mts", ".test-d.ts", ".test-d.mts", ".test-d.cts")):
        return "compile_only"
    if not text.strip():
        return "not_applicable"
    if path.endswith(".py"):
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return "unknown"
        if any(isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)) and x.name.startswith("test")
               for x in ast.walk(tree)):
            return "runtime"
        if all(isinstance(x, (ast.Import, ast.ImportFrom, ast.Pass)) for x in tree.body):
            return "not_applicable"
    else:
        source = "\n".join(line for _, line in js_lines(text) if line)
        if re.search(r"\b(?:test|it|expect|describe|assert|assume|tape|suite)(?:\.\w+)*\s*\(", source):
            return "runtime"
        if re.search(r"""\bfrom\s*['"](?:tsd|type-assertions)['"]""", source) or (
                path.endswith((".type.test.ts", ".types.test.ts")) and "import type " in source):
            return "compile_only"
        if source and all(re.fullmatch(rf"export\s+const\s+{_ID}\s*=\s*(?:\(\)\s*=>\s*)?{_VALUE};?", line)
                          for line in source.splitlines()):
            return "not_applicable"
    return "unknown"


def platform_scope(archive, files, case):
    """僅在非空整數直接回傳且不經平台分支時保留跨平台呼叫。
    Keep only an explicit integer returned directly without entering the platform branch."""
    info = files[case["source"]]
    if (info.file_size > 256000 or len(case["args"]) != 1 or type(case["args"][0]) is not int
            or any(k in case for k in ("steps", "kwargs", "fixture")) or case["awaited"] or case["predicate"]):
        return "win32"
    try:
        module = ast.parse(archive.read(info).decode("utf-8"))
    except (ValueError, SyntaxError, RecursionError):
        return "win32"
    candidates = [f for f in module.body if isinstance(f, ast.FunctionDef) and f.name == case["name"]]
    if len(candidates) != 1 or candidates[0].decorator_list:
        return "win32"
    fn = candidates[0]
    if len(fn.args.args) != 1 or fn.args.posonlyargs or fn.args.kwonlyargs or fn.args.vararg or fn.args.kwarg:
        return "win32"
    body = fn.body[1:] if ast.get_docstring(fn) is not None else fn.body
    arg = fn.args.args[0].arg
    if (len(body) == 1 and isinstance(body[0], ast.If) and ast.unparse(body[0].test) == f"{arg} is None"
            and [ast.unparse(s) for s in body[0].orelse] == [f"return {arg}"]):
        return "independent_return"
    return "win32"


def watch_fixture(archive, files, path, text, case):
    """從相鄰的測試設定擷取單次變更；不載入測試程式。
    Extract a single change from adjacent setup without importing test code."""
    if case["module"] != "watchfiles" or case["name"] != "run_process" or "fixture" in case:
        return
    config = files.get(posixpath.join(posixpath.dirname(path), "conftest.py"))
    if not config or config.file_size > 256000:
        return
    raw = archive.read(config)
    if (b"def mock_rust_notify(mocker):" not in raw or b"exit_code: str = 'stop'" not in raw
            or b"mocker.patch('watchfiles.main.RustNotify', return_value=m)" not in raw):
        return
    module = ast.parse(text)
    for fn in module.body:
        if not isinstance(fn, ast.FunctionDef) or fn.decorator_list or "mock_rust_notify" not in [a.arg for a in fn.args.args]:
            continue
        for i, stmt in enumerate(fn.body):
            if stmt.lineno != case["line"] or not 3 <= i <= 5:
                continue
            setup = [ast.unparse(s) for s in fn.body[:i]]
            if setup[0] == "caplog.set_level('DEBUG', 'watchfiles')":
                setup.pop(0)
            if setup.pop(0) != "mock_spawn_process = mocker.patch('watchfiles.run.spawn_context.Process', return_value=FakeProcess())":
                return
            command = len(setup) == 3
            if command and setup.pop(0) != "mock_popen = mocker.patch('watchfiles.run.subprocess.Popen', return_value=FakePopen())":
                return
            if len(setup) != 2 or setup[0].removeprefix("mock_kill = ") != "mocker.patch('watchfiles.run.os.kill')":
                return
            event = re.fullmatch(r"mock_rust_notify\(\[\{\(([123]), '(/[a-zA-Z0-9_./-]{1,256})'\)\}\]\)", setup[1])
            if not event:
                return
            cls = "FakePopen" if command else "FakeProcess"
            constructors = [m for c in module.body if isinstance(c, ast.ClassDef) and c.name == cls
                            for m in c.body if isinstance(m, ast.FunctionDef) and m.name == "__init__"]
            if len(constructors) != 1:
                return
            sig = constructors[0].args
            if ([a.arg for a in sig.args] != ["self", "is_alive", "returncode" if command else "exitcode", "pid"]
                    or len(sig.defaults) != 3 or any(not isinstance(d, ast.Constant) for d in sig.defaults)):
                return
            alive, code, pid = (d.value for d in sig.defaults)
            if alive is True and type(code) is int and type(pid) is int and 0 < pid <= 65535:
                case["fixture"] = {"watch_event": [int(event[1]), event[2]], "command_process": command,
                                   "pid": pid, "exit_code": code, "conftest": hashlib.sha256(raw).hexdigest()}
            return


def spawn_fixture(path, text, files, case):
    """只重播相鄰的單次 pnpm 模擬，資料檔限單一服務的套件清單。
    Replay adjacent one-shot pnpm mocks with package manifests for one service only."""
    if case["name"] not in ("executeActions", "isVersionPublished"):
        return None
    source = posixpath.join(posixpath.dirname(case["source"]), "spawn.js")
    if source not in files or source != posixpath.normpath(posixpath.join(posixpath.dirname(path), "../src/spawn.js")):
        return None
    lines = [s.strip() for s in text.splitlines()[:case["line"] - 1]]
    declaration = 'vi.mock("../src/spawn.js", async () => {'
    if lines.count(declaration) != 1 or case["source"] == source:
        return None
    mock = lines[lines.index(declaration) + 1:]
    if case["name"] == "isVersionPublished" and lines[-3:] == [
            "vi.mocked(spawnPnpmWithOutput).mockImplementationOnce(() => {", 'throw new Error("E404");', "});"]:
        if "spawnPnpmWithOutput: vi.fn()," in mock[:4]:
            return {"spawn_module": source, "spawn_error": "E404"}
    if (case["name"] != "executeActions" or len(lines) < 2 or "spawnPnpm: vi.fn()," not in mock[:4]
            or not lines[-1].startswith("const resultCode = executeActions(") or len(case["args"]) != 4):
        return None
    match = re.fullmatch(r"vi\.mocked\(spawnPnpm\)\.mockReturnValueOnce\(([0-9]{1,3})\);", lines[-2])
    services = case["args"][1]
    if (not match or not isinstance(services, list) or len(services) != 1 or not isinstance(services[0], str)
            or not re.fullmatch("[a-zA-Z0-9_-]+", services[0])):
        return None
    pattern = rf"sdk/{services[0]}/[a-zA-Z0-9_-]+/package\.json"
    paths = sorted(p for p in files if re.fullmatch(pattern, p))
    if 0 < len(paths) <= 64 and sum(files[p].file_size for p in paths) <= 1048576:
        fixture = {"spawn_module": source, "spawn_status": int(match[1]), "manifests": paths}
        if 'vi.stubEnv("TF_BUILD", "");' in lines:
            fixture["env"] = {"TF_BUILD": ""}
        return fixture
    return None


def connectivity_fixture(archive, files, text, case):
    """只重播上游自動套用的連線檢查替身。 Replay only the upstream automatic connectivity stub."""
    path = "tests/generators/conftest.py"
    if (case["test"] != "tests/generators/test_guardrails.py" or case["module"] != "garak.generators.guardrails"
            or case["name"] != "NeMoGuardrailsServer" or case.get("steps") != [["attribute", "extra_params"]]
            or "fixture" in case or path not in files or files[path].file_size > 65536
            or "uri_connectivity" in text or "pytestmark" in text):
        return
    tests = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.lineno <= case["line"] <= n.end_lineno]
    if len(tests) != 1 or tests[0].decorator_list:
        return
    raw = archive.read(files[path])
    module = ast.parse(raw)
    if not any(isinstance(n, ast.ImportFrom) and ast.unparse(n) == "from garak.generators.openai import OpenAICompatible"
               for n in module.body):
        return
    fixtures = [n for n in module.body if isinstance(n, ast.FunctionDef)
                and n.name == "disable_uri_connectivity_for_generator_tests"]
    if (len(fixtures) == 1 and [ast.unparse(d) for d in fixtures[0].decorator_list] == ["pytest.fixture(autouse=True)"]
            and [ast.unparse(s) for s in fixtures[0].body] == [
                "if request.node.get_closest_marker('uri_connectivity') is None:\n"
                "    monkeypatch.setattr(OpenAICompatible, '_validate_uri_connectivity', lambda self: None)"]):
        case["fixture"] = {"local_connectivity": hashlib.sha256(raw).hexdigest()}


def recorded_response(archive, files, text, case):
    """只讀取測試明列且與查詢一對一對應的離線資料。
    Accept only a unique offline recording explicitly registered for this query."""
    if case["module"] != "nvdlib" or case["name"] != "searchCVE" or case.get("fixture"):
        return
    key = case.get("kwargs", {}).get("cveId")
    if not isinstance(key, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,8}", key):
        return
    path = f"tests/data/{key}.json"
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={key}"
    if case["test"] != "tests/test_search.py" or path not in files or files[path].file_size > 256000:
        return
    functions = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)]
    helpers = [n for n in functions if n.name == "mock_nvd"]
    tests = [n for n in functions if n.lineno < case["line"] <= n.end_lineno]
    if len(helpers) != 1 or len(tests) != 1:
        return
    fn, helper = tests[0], helpers[0]
    if ([ast.unparse(d) for d in fn.decorator_list] != ["responses.activate"]
            or ast.unparse(fn.body[int(bool(ast.get_docstring(fn)))]) != "mock_nvd()"
            or helper.decorator_list or len(helper.body) != 2
            or ast.unparse(helper.body[0]) != "this_file_dir = Path(__file__).resolve().parent"):
        return
    loop = helper.body[1]
    if (not isinstance(loop, ast.For) or loop.orelse or ast.unparse(loop.target) != "(url, response_file)"
            or [ast.unparse(n) for n in loop.body] != [
                "response_file_path = os.path.join(this_file_dir, response_file)",
                "with open(response_file_path) as _f:\n    responses.add(responses.GET, url, json=json.load(_f))"]):
        return
    pairs = ast.literal_eval(loop.iter)
    if (not isinstance(pairs, list) or not all(isinstance(p, tuple) and len(p) == 2 for p in pairs)
            or [p[1] for p in pairs if p[0] == url] != [path.removeprefix("tests/")]):
        return
    json.loads(archive.read(files[path]), object_pairs_hook=unique)
    case["fixture"] = {"recording": path, "request_url": url}


def lexer_fixture(text, files, case):
    """在 Vite 套件入口載入後執行上游詞法分析器初始化。
    Load the Vite entry point before running the declared lexer initialization."""
    folder = "packages/vite/src/node/"
    if (case["source"] == folder + "plugins/importAnalysisBuild.ts"
            and case["test"] == folder + "__tests__/plugins/importAnalysisBuild.spec.ts"
            and case["name"] == "matchImportsToPreloadMarkers"
            and folder + "index.ts" in files and folder + "es-module-lexer.ts" in files
            and "from '../../es-module-lexer'" in text
            and "beforeAll(async () => {\n  await initEsModuleLexer()\n})" in text):
        return {"vite_lexer": True}
    return None


def provider_fixture(text, files, case):
    """從提供者設定取得重試上限，在實際包裝函式的回呼中讀取。
    Read the provider setting inside the actual wrapped callback."""
    if (case["source"] != "src/util/fetch/retryContext.ts" or case["name"] != "getFetchRetryContextMaxRetries"
            or case["test"] != "test/scheduler/rateLimitRegistry.diagnostics.test.ts"
            or not all(f"src/scheduler/{name}.ts" in files for name in ("rateLimitRegistry", "providerWrapper"))):
        return None
    lines = [line.strip() for line in text.splitlines()]
    index = case["line"] - 1
    if (index < 3 or lines[index-3:index] != [
            "const controller = new AbortController();", "const failure = new Error('unrelated network timeout');",
            "const callApi = vi.fn(async () => {"] or lines[index+1:index+4] != [
                "controller.abort('cancelled');", "throw failure;", "});"]
            or lines[index+5:index+7] != [
                "await expect(boundaries.wrapper(provider, controller.signal)).rejects.toBe(failure);",
                "expect(callApi).toHaveBeenCalledOnce();"]):
        return None
    prefix = " ".join(lines[:index])
    provider = re.fullmatch(r"const provider = \{ id: \(\) => 'throwing', config: \{ maxRetries: ([0-9]{1,2}) \}, callApi \};",
                            lines[index+4])
    if (provider and "vi.stubEnv('PROMPTFOO_DISABLE_ADAPTIVE_SCHEDULER', 'false');" in prefix
            and "registry = new RateLimitRegistry({ maxConcurrency: 1 });" in prefix
            and "return wrapProviderWithRateLimiting(provider, registry).callApi('fixture', undefined, "
                "{ abortSignal: signal, });" in prefix):
        return {"provider_retries": int(provider[1]), "env": {"PROMPTFOO_DISABLE_ADAPTIVE_SCHEDULER": "false"}}
    return None


def sdk_fixture(archive, files, text, case):
    """只讀連結的封存內容，永不建立或跟隨符號連結。
    Read the link blob only. Never create or follow a symbolic link."""
    if (case["source"] != "packages/aws-sdk/src/index.ts" or case["name"] != "AnthropicAws"
            or case["test"] != "packages/aws-sdk/tests/client.test.ts" or not case.get("construct")
            or case.get("steps") != [["attribute", "apiKey"]] or "src/internal/headers.ts" not in files):
        return None
    prior = [line.strip() for line in text.splitlines()[:case["line"] - 1] if line.strip()]
    if (len(prior) < 2 or prior[-2] != "process.env['ANTHROPIC_AWS_API_KEY'] = 'env-api-key';"
            or not prior[-1].startswith("const client = new AnthropicAws(")):
        return None
    for info in archive.filelist:
        if (info.filename.partition("/")[2] == "packages/aws-sdk/src/internal"
                and stat.S_ISLNK(info.external_attr >> 16) and info.file_size == len(b"../../../src/internal")
                and archive.read(info) == b"../../../src/internal"):
            fixture = {"sdk_internal": True, "env": {"ANTHROPIC_AWS_API_KEY": "env-api-key"}}
            if "tsconfig.json" in files and files["tsconfig.json"].file_size <= 65536:
                raw = archive.read(files["tsconfig.json"])
                config = json.loads(raw, object_pairs_hook=unique)
                options = config.get("compilerOptions") if isinstance(config, dict) else None
                if isinstance(options, dict) and options.get("moduleResolution") == "bundler":
                    fixture["sdk_bundler"] = hashlib.sha256(raw).hexdigest()
            return fixture
    return None


def coverage_fixture(archive, files, case):
    """只提供已驗證的路徑清單與獨立設定，不掛載測試內容。
    Supply verified paths and standalone configuration without mounting test contents."""
    if (case["source"] != "scripts/checkTypeScriptCoverage.ts" or case["name"] != "findMissingRootTypeScriptFiles"
            or case["args"] or "tsconfig.json" not in files or files["tsconfig.json"].file_size > 65536):
        return None
    names = sorted(files)
    if (len(names) > 15000 or sum(map(len, names)) > 1 << 20
            or not all(re.fullmatch(r"[ -~]{1,512}", name) for name in names)
            or any(stat.S_ISLNK(info.external_attr >> 16) and info.filename.endswith((".ts", ".tsx", ".cts", ".mts"))
                   for info in archive.filelist)):
        return None
    raw = archive.read(files["tsconfig.json"])
    config = json.loads(raw, object_pairs_hook=unique)
    if isinstance(config, dict) and config.keys() <= {"compilerOptions", "include", "exclude", "files"} and config.get("include"):
        return {"tracked": fingerprint(names), "config_digest": hashlib.sha256(raw).hexdigest()}
    return None


def backend_fixture(text, files, case):
    """只重播測試明列的本機後端註冊。 Replay only explicit local backend registration."""
    backend = "src/crypto/backend.node.ts"
    if (case["source"] == "src/bigint/big-integer.ts" and case["test"] == "test/bigint/basic.spec.ts"
            and (case.get("steps") or [[]])[0][:2] == ["method", "isProbablePrime"] and backend in files
            and "import { BigInteger, setBigIntegerBackend } from '../../src/bigint/big-integer.js';" in text
            and "import { nodeBackend } from '../../src/crypto/backend.node.js';" in text
            and "beforeAll(() => {\n  setBigIntegerBackend(nodeBackend);\n});" in text):
        return {"node_backend": backend}
    return None


def plugin_fixture(text, case):
    """以宣告中的文字與參數註冊本機外掛。 Register local plugins from literal definitions and options."""
    if (case["source"] != "src/index.js" or case["test"] != "test/plugin.test.js" or case["name"] != "default"
            or case.get("steps") not in ([["method", "newApi", []]], [["method", "newApiWithConfig", []]])):
        return None
    pattern = (r"const testPlugin = \(o, c, d\) => \{\s*c.prototype.newApi = \(\) => \('([a-zA-Z ]+)'\)\s*"
               r"d.newFunc = \(\) => \('([a-zA-Z ]+)'\)\s*\}\s*const testPluginWithConfig = \(o, c\) => \{\s*"
               r"c.prototype.newApiWithConfig = \(\) => \(`([a-zA-Z ]+)\$\{o \|\| ''\}`\)\s*\}\s*"
               r"dayjs\.extend\(testPlugin\)\s*dayjs\.extend\(testPluginWithConfig, '([a-zA-Z ]+)'\)")
    match = re.search(pattern, text)
    if match and text.count("const testPlugin ") == 1:
        return {"local_plugins": list(match.groups())}
    return None


def pdf_fixture(archive, files, case):
    """僅在入口重新匯出相同的共用函式時解析別名。
    Resolve the library alias only for confirmed re-exports of shared utilities."""
    paths = ["web/ui_utils.js", "web/event_utils.js", "src/pdf.js", "src/shared/util.js", "web/pdf_history.js"]
    if (case["source"] != paths[-1] or case["name"] != "isDestHashesEqual"
            or any(p not in files or files[p].file_size > 256000 for p in paths)):
        return None
    fixture = library_fixture(archive, files, paths[0])
    if not fixture or b"INTERNAL_EVT: crypto.randomUUID()," not in archive.read(files["gulpfile.mjs"]):
        return None
    events, entry, history = (archive.read(files[p]).decode() for p in (paths[1], paths[2], paths[-1]))
    imported = re.search(r'import \{([\w,\s]+)\} from "\./shared/util\.js";', entry)
    exported = re.search(r'export \{([\w,\s]+)\};', entry)
    names = {"updateUrlHash", "createPromiseCapability", "makeSet"}
    if (imported and exported and names <= set(re.findall(r"\w+", imported[1])) & set(re.findall(r"\w+", exported[1]))
            and 'import { updateUrlHash } from "pdfjs-lib";' in history
            and 'import { createPromiseCapability, makeSet } from "pdfjs-lib";' in events):
        return dict(**fixture, shared_util=hashlib.sha256(entry.encode()).hexdigest())
    return None


def fetch_fixture(text, case):
    """限定上游測試宣告的單次離線回應。 Allow only a single response declared by the upstream test."""
    if (case["source"] != "packages/better-auth/src/plugins/haveibeenpwned/index.ts"
            or case["name"] != "isPasswordCompromised" or not case["awaited"]):
        return None
    prior = "".join(line.strip() for line in text.splitlines()[max(0, case["line"] - 8):case["line"] - 1])
    match = re.search(r'vi\.spyOn\(globalThis, "fetch"\)\.mockResolvedValue\('
                      r'new Response\("([0-9A-F]{35}:[0-9]{1,4})\\n", \{status: 200,\}\),\);$', prior)
    if match:
        return {"offline_body": match[1] + "\n"}
    if (case["args"] == [""] and prior.endswith('await mockBreached("");')
            and 'await createHash("SHA-1", "hex").digest(password)' in text
            and 'const suffix = sha1Hash.substring(5);' in text
            and 'return new Response(`${suffix}:42\\n`, { status: 200 });' in text
            and 'if (url.startsWith("https://api.pwnedpasswords.com/range/"))' in text):
        return {"offline_body": hashlib.sha1(b"", usedforsecurity=False).hexdigest().upper()[5:] + ":42\n"}
    return None


def library_fixture(archive, files, source):
    build = files.get("gulpfile.mjs")
    if not build or build.file_size > 256000 or files[source].file_size > 256000:
        return None
    code = archive.read(files[source])
    if (b'PDFJSDev.test("LIB")' in code and b'typeof document === "undefined"' in code
            and b"const defines = { ...DEFINES, GENERIC: true, LIB: true };" in archive.read(build)):
        return {"pdf_library": hashlib.sha256(archive.read(build)).hexdigest()}
    return None


def mine(archive, files, previous, kinds=None):
    """優先保留舊樣本的位置和輸入，從本輪原始碼重新讀取答案。
    Prioritize previous locations and inputs. Always read expectations from the current source."""
    retained, cases = [], []
    entries = package_entries(archive, files)
    wanted = Counter(location(c) for c in previous)
    unresolved_conflicts = {location(c) for c in previous
                            if (c.get("exclusion") == "conflicting_reference" or "context" in c) and "fixture" not in c}
    tests = {c["test"] for c in previous}
    seen = set()
    for path in sorted(files):
        info = files[path]
        if not _TEST_PATH.search(path):
            continue
        if not path.endswith((".py", *_JS, ".tsx", ".jsx")):
            continue
        try:
            if info.file_size > 256000:
                if kinds is not None:
                    kinds["unknown"] += 1
                continue
            try:
                text = archive.read(info).decode("utf-8")
            except UnicodeDecodeError:
                if kinds is not None:
                    kinds["unknown"] += 1
                continue
            kind = test_kind(path, text)
            if kinds is not None:
                kinds[kind] += 1
            if kind in ("compile_only", "not_applicable") or path.endswith((".tsx", ".jsx")):
                continue
            if len(retained) + len(cases) >= 80 and (path not in tests or not wanted):
                continue
            for case in (python_cases(text, files) if path.endswith(".py") else node_cases(path, text, files, entries, archive)):
                key = (path, fingerprint(case))
                if key not in seen and not _TEST_PATH.search(case["source"]):
                    fresh = dict(case, test=path, status="unexecuted")
                    if path.endswith(".py"):
                        if fresh.get("platform_scope") == "win32":
                            fresh["platform_scope"] = platform_scope(archive, files, fresh)
                        connectivity_fixture(archive, files, text, fresh)
                        recorded_response(archive, files, text, fresh)
                        watch_fixture(archive, files, path, text, fresh)
                        command_fixture(archive, files, path, text, fresh)
                        if "command" in fresh:
                            fresh.pop("unresolved_path", None)
                    elif not fresh.get("fixture") and location(fresh) not in unresolved_conflicts:
                        fixture = (spawn_fixture(path, text, files, case) or vite_mount(text, case)
                                   or override_layers(text, files, case)
                                   or pdf_fixture(archive, files, fresh)
                                   or fetch_fixture(text, fresh)
                                   or lexer_fixture(text, files, fresh)
                                   or provider_fixture(text, files, fresh)
                                   or sdk_fixture(archive, files, text, fresh)
                                   or coverage_fixture(archive, files, fresh)
                                   or backend_fixture(text, files, fresh)
                                   or plugin_fixture(text, fresh)
                                   or library_fixture(archive, files, case["source"]))
                        if fixture:
                            fresh["fixture"] = fixture
                    priority = location(fresh)
                    if priority in wanted:
                        retained.append(fresh)
                        wanted[priority] -= 1
                        if not wanted[priority]:
                            del wanted[priority]
                        seen.add(key)
                    elif len(cases) < 80:
                        cases.append(fresh)
                        seen.add(key)
                if len(retained) >= 80 or (not wanted and len(retained) + len(cases) >= 80):
                    break
        except (ValueError, SyntaxError, RecursionError, OverflowError):
            continue
    return (retained + cases)[:80]


def reasons(row, pin, duplicates):
    checks = {
        "self_project": not self_project(row),
        "repository": row["repository"].lower() == "https://github.com/" + pin["nameWithOwner"].lower(),
        "revision": pin["object"]["oid"] == row["commit_sha"] and re.fullmatch("[a-f0-9]{40}", row["commit_sha"]),
        "origin": all(pin[k] is False for k in ("isPrivate", "isArchived", "isDisabled", "isTemplate", "isFork"))
                  and pin["parent"] is None and pin["templateRepository"] is None,
        "license": bool(row["license"]) and row["license"] == (pin["licenseInfo"] or {}).get("spdxId")
                   and row["license"] not in ("NOASSERTION", "NONE"),
        "permission": row["data_use_approved"] == "yes",
        "exposure": row["prior_exposure"] == "no",
        "reviewers": canonical(row["reviewer_1"]) != canonical(row["reviewer_2"]),
        "split": row["split"] in ("development", "diagnostic", "holdout"),
        "exclusion": not row["exclusion_reason"],
    }
    for key in COLUMNS[:-1]:
        value = canonical(row[key])
        label = {"template_family": "template", "reviewer_1": "reviewers", "reviewer_2": "reviewers"}.get(key, key)
        if value in {"", "unknown", "na", "n/a", "none", "pending", "tbd", "-"}:
            checks[label] = False
        elif key in COLUMNS[:5] and duplicates[key, value] > 1:
            checks["shared_" + key] = False
    return [key for key, ok in checks.items() if not ok]


_PYTHON = """
import importlib, json, sys, pathlib, numbers, os, tempfile, re
from collections.abc import Awaitable, Collection, Iterator
results_fd = os.dup(1)
os.dup2(2, 1)
from contextlib import contextmanager
def platform_context(stack, profile):
    import ntpath, subprocess
    from types import SimpleNamespace
    from unittest.mock import ANY, patch
    if profile == "windows-path":
        module = importlib.import_module("anyio._core._fileio")
        stack.enter_context(patch.object(module,"pathlib",SimpleNamespace(Path=pathlib.PureWindowsPath)))
    elif profile == "windows-uri":
        stack.enter_context(patch("mkdocs.structure.files.PurePath",pathlib.PureWindowsPath))
    elif profile == "windows-split":
        uname = stack.enter_context(patch("platform.uname",return_value=SimpleNamespace(system="Windows")))
        stack.callback(uname.assert_called_once_with)
    elif profile in ("mac-app","windows-app"):
        module = importlib.import_module("typer._click.utils")
        windows = profile == "windows-app"
        stack.enter_context(patch.object(module,"WIN",windows))
        if windows:
            os.environ.pop("APPDATA",None)
            stack.enter_context(patch.object(os,"path",ntpath))
        else:
            stack.enter_context(patch.object(sys,"platform","darwin"))
        home = "C:/Users/Tester".replace("/",chr(92)) if windows else "/Users/tester/Library/Application Support"
        expand = stack.enter_context(patch.object(os.path,"expanduser",return_value=home))
        stack.callback(expand.assert_called_once_with,"~" if windows else "~/Library/Application Support")
    else:
        module = importlib.import_module("typer._click._termui_impl")
        stack.enter_context(patch.object(module,"WIN",profile != "mac-open"))
        if profile == "mac-open":
            stack.enter_context(patch.object(sys,"platform","darwin"))
            process = stack.enter_context(patch.object(subprocess,"Popen"))
            process.return_value.wait.return_value = 42
            stack.callback(process.return_value.wait.assert_called_once_with)
            stack.callback(process.assert_called_once_with,["open","-W","-R","/path/to/file"],stderr=ANY)
        else:
            args = {"windows-start":["start","/WAIT","","C:/Tools/readme.txt"],
                    "windows-select":["explorer","/select,/C:/tmp/a.txt"],
                    "windows-missing":["start","","D:/no/such/file.txt"]}[profile]
            call = stack.enter_context(patch.object(subprocess,"call",return_value=0))
            if profile == "windows-missing":
                call.side_effect = OSError
            stack.callback(call.assert_called_once_with,args)

def path_variants(c, target):
    from contextlib import chdir
    root = pathlib.Path("/trial",c["bin"])
    results = []
    for index in range(2):
        directory = root/str(index)
        if c["fixture"]["profile"] == "wildcard-bin":
            os.environ["PATH"] = str(directory/("bin*","bin?")[index])
            value = target(*c["args"])
        else:
            with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
                cwd = pathlib.Path(tmp,"cwd")
                cwd.mkdir()
                with chdir(cwd):
                    cwd.rmdir()
                    os.environ["PATH"] = os.pathsep.join([str(directory/"bin"),("","relative_bin")[index]])
                    value = target(*c["args"])
        if not valid(value):
            raise ValueError()
        results.append(json.dumps(value))
    if results[0] != results[1]:
        raise ValueError()
    return value

def system_context(stack, c, profile):
    import io, subprocess
    from types import SimpleNamespace
    from unittest.mock import patch
    name = c["name"]
    module = sys.modules[c["module"]]
    def called(mock, args):
        if mock.call_count != 1 or mock.call_args.args != (args,):
            raise ValueError()
    if name == "NetplanTry":
        network = {"bridges":{"br54":{"dhcp4":False}}} if profile == "bridge" else {
            "ethernets":{"eth0":{"dhcp4":True}},
            "bonds":{"bn0":{"interfaces":["eth0"],"parameters":{"mode":"balance-rr"}}}}
        def interfaces(kind):
            return {key:SimpleNamespace(id=key, _is_trivial_compound_itf="parameters" not in data)
                    for key,data in network.get(kind,{}).items()}
        parsed = SimpleNamespace(bridges=interfaces("bridges"), bonds=interfaces("bonds"))
        parse = stack.enter_context(patch.object(module.ConfigManager, "parse", return_value=parsed))
        stack.callback(parse.assert_called_once_with, extra_config=[])
    elif name in ("get_interfaces", "get_interface_macaddress"):
        address = "00:01:02:03:04:05"
        if profile == "mac-fallback":
            for func, value in [("_get_permanent_macaddress",None),("_get_macaddress",address)]:
                mock = stack.enter_context(patch.object(module,func,return_value=value))
                stack.callback(mock.assert_called_once_with, "eth42")
            return
        output = stack.enter_context(patch.object(subprocess,"check_output"))
        if name == "get_interfaces":
            stack.callback(called,output,["ip","--json","link"])
            output.return_value = b'[{"ifname":"eth0"},{"ifname":"lo"}]'
            if profile == "links-error":
                output.side_effect = Exception
        else:
            stack.callback(called,output,["ethtool","-P","eth42"])
            output.return_value = ("Permanent address: "+(address if profile == "mac-permanent" else "not set")).encode()
            if profile in ("mac-error","mac-file"):
                output.side_effect = Exception
            if profile != "mac-permanent":
                opened = stack.enter_context(patch("builtins.open"))
                stack.callback(opened.assert_called_once_with,"/sys/class/net/eth42/address")
                if profile.startswith("mac-file"):
                    opened.return_value = io.StringIO(address)
                else:
                    opened.side_effect = Exception
    else:
        args = {"is_nm_snap_enabled":["--quiet","is-enabled","snap.network-manager.networkmanager.service"],
                "systemctl_is_active":["--quiet","is-active","some.service"],
                "systemctl_is_masked":["is-enabled","some.service"],
                "systemctl_is_installed":["status","some.service"]}[name]
        rc = {"service-fail":1, "masked":1, "service-absent":4}.get(profile,0)
        if args[0] == "--quiet":
            mock = stack.enter_context(patch.object(subprocess,"call",return_value=rc))
        else:
            result = subprocess.CompletedProcess(args,rc,stdout="masked-runtime" if profile == "masked" else "enabled")
            mock = stack.enter_context(patch.object(subprocess,"run",return_value=result))
        stack.callback(called,mock,["systemctl",*args])

def reporting_state():
    from unittest.mock import Mock
    from mutmut.__main__ import compute_test_file_hashes, collect_or_load_stats
    from mutmut.runners.harness import ListAllTestsResult
    from mutmut.state import reset_state, state
    from mutmut.stats import save_stats
    from mutmut.workers.isolation import MutantRunner
    reset_state()
    pathlib.Path("tests").mkdir()
    pathlib.Path("mutants/src").mkdir(parents=True)
    pathlib.Path("src/mymod.py").write_text("def foo():\\n    return 1\\n\\n\\ndef bar():\\n    return 2\\n")
    ids = set()
    for letter,fn in (("a","foo"),("b","bar")):
        path = pathlib.Path("tests/test_"+letter+".py")
        path.write_text("def test_"+fn+"(): pass\\n")
        test = str(path)+"::test_"+fn
        ids.add(test)
        key = "mymod.x_"+fn
        state().current_function_hashes[key] = fn+"-hash"
        state().tests_by_mangled_function_name[key] = {test}
        state().duration_by_test[test] = 0.01
    state().test_file_hashes = compute_test_file_hashes(list(ids))
    save_stats()
    reset_state()
    runner = Mock(spec=MutantRunner)
    runner.list_all_tests.return_value = ListAllTestsResult(ids=ids)
    collect_or_load_stats(runner)
    runner.collect_stats.assert_not_called()
    reset_state()

def warm_cache(api, profile):
    def schema(name, kind="string"):
        return {"type":"object", "properties":{name:{"type":kind}}}
    models, module = api.generate_dynamic_models, api.generate_dynamic_module
    api.clear_dynamic_models_cache()
    if profile in ("evict", "fill", "shrink", "hit"):
        for i in range(5):
            models(schema("field"+str(i)), cache_size=3 if profile == "evict" else 10)
        if profile == "shrink":
            models(schema("new_field"), cache_size=2)
        if profile == "hit":
            models(schema("field4"), cache_size=2)
    elif profile in ("single", "cleared"):
        models(schema("name"))
        if profile == "cleared":
            api.clear_dynamic_models_cache()
    elif profile == "mixed":
        doc = schema("name")
        module(doc)
        module(doc)
        module(doc, cache_size=0)
        models(doc)
        models(doc)
    elif profile == "replace":
        module(schema("name"), cache_size=1)
        models(schema("age", "integer"), cache_size=1)
        module(schema("name"), cache_size=1)
    else:
        doc = {"title":"Doc", "type":"object", "properties":{
            "child":{"$ref":"#/$defs/Child"}, "mode":{"enum":["a","b"]}, "names":{"$ref":"#/$defs/Names"}},
            "$defs":{"Child":schema("x","integer"), "Names":{"type":"array", "items":{"type":"string"}}}}
        if profile == "named":
            for register in (True, True, False):
                module(doc, module_name="runtime_registered", **({"register_module":True} if register else {"cache_size":0}))
        elif profile == "registered":
            module(doc, register_module=True)
            module(dict(doc, properties=dict(reversed(doc["properties"].items()))), register_module=True, cache_size=1)
            models(schema("x"), cache_size=1)
            module(doc, register_module=True, cache_size=1)
        else:
            raise ValueError()

def reachability(state, profile):
    from mutmut import reachability as api
    if profile == "stale":
        names = ["pkg.mod.x_"+name for name in ("changed","kept","gone","recorded_now")]
        state.lines_by_function_and_test = {name:{"test_a":{1}} for name in names}
        state.line_source_hash_by_function = dict(zip(names[:3], ["old","new","new"]))
        current = api.FunctionSource(def_line=1, body_first_line=2, source_hash="new", statement_lines=())
        sources = {name:current for name in names if name != names[2]}
        api.drop_stale_line_data(sources)
        state.lines_by_function_and_test[names[3]] = {"test_a":{1}}
        api.set_line_source_hashes(sources)
    else:
        state.lines_by_function_and_test = {"pkg.mod.x_foo":{"test_a":{1},"test_b":{2}}, "pkg.gone.x_bar":{"test_a":{1}}}
        state.line_source_hash_by_function = dict.fromkeys(state.lines_by_function_and_test, "h")
        api.forget_line_data_of_tests({"test_b"})
        api.forget_line_data_of_modules({"pkg.mod"})

def check_rendered(path):
    if path.is_symlink() or not path.is_file() or not 32 < path.stat().st_size <= 8 << 20:
        raise ValueError()
    data = path.read_bytes()
    if path.name == "out.jpg" and data.startswith(bytes.fromhex("ffd8ff")) and data.endswith(bytes.fromhex("ffd9")):
        return
    if path.name == "out.pdf" and data.startswith(b"%PDF-") and data.rstrip().endswith(b"%%EOF"):
        return
    raise ValueError()

@contextmanager
def environment(c):
    fixture = c["fixture"]
    if fixture:
        from unittest.mock import patch
        from contextlib import ExitStack
        with ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, fixture.get("env", {})))
            if "editor_setting" in fixture:
                from importlib import import_module
                editor = import_module("gist_80")
                editor.plugin_loaded()
                editor.settings.set("token", fixture["editor_setting"])
                stack.callback(editor.settings.set, "token", None)
            if "vat_response" in fixture:
                from types import SimpleNamespace
                client = stack.enter_context(patch("vies.types.Client"))
                if fixture["vat_response"] is None:
                    stack.callback(client.assert_not_called)
                else:
                    check = client.return_value.service.checkVat
                    check.return_value = SimpleNamespace(**fixture["vat_response"])
                    stack.callback(check.assert_called_once_with, *c["args"])
            if "system_mock" in fixture:
                stack.enter_context(patch("platform.system", return_value=fixture["system_mock"]))
            if "mock_os_name" in fixture:
                stack.enter_context(patch.object(os, "name", fixture["mock_os_name"]))
            if "session_calls" in fixture:
                module = sys.modules[c["module"]]
                session = stack.enter_context(patch("boto3.Session"))
                values_mock = fixture["session_values"]
                if len(values_mock) == 1:
                    session.return_value = values_mock[0]
                else:
                    session.side_effect = values_mock
                module.reset_sessions()
                stack.callback(module.reset_sessions)
                for token in fixture["session_calls"]:
                    if token is None:
                        module.get_session()
                    else:
                        module.get_session(aws_access_key_id=token)
            if "config_text" in fixture:
                path = stack.enter_context(patch.object(sys.modules[c["module"]], "CONFIG_FILE"))
                path.exists.return_value = fixture["config_text"] is not None
                path.read_text.return_value = fixture["config_text"]
                stack.callback(path.exists.assert_called)
                stack.callback(path.read_text.assert_not_called if fixture["config_text"] is None
                               else path.read_text.assert_called)
            if "backend_constructor" in fixture:
                import types
                class TestBackend:
                    def __init__(self, settings):
                        self.settings = settings
                package, backend = types.ModuleType("tests"), types.ModuleType("tests.backends")
                backend.TestBackend = TestBackend
                package.backends = backend
                stack.enter_context(patch.dict(sys.modules, {"tests":package,"tests.backends":backend}))
            if "async_session" in fixture:
                from unittest.mock import AsyncMock, MagicMock
                module = sys.modules[c["module"]]
                session = stack.enter_context(patch.object(module.requests,"AsyncSession")).return_value
                session.headers = {}
                session.cookies.get_dict.return_value = {}
                session.get = AsyncMock(return_value=MagicMock(status_code=200, ok=True))
                session.post = AsyncMock()
                stack.callback(session.get.assert_awaited_once)
                if fixture["async_session"] == "labs":
                    session.headers = {"User-Agent":"test-agent"}
                    session.cookies.get_dict.return_value = {"cookie_key":"cookie_val"}
                    session.get.return_value.text = fixture["handshake"]
                    session.post.return_value = MagicMock(text="OK")
                    session.close = AsyncMock()
                    stack.callback(session.post.assert_awaited_once)
                    stack.enter_context(patch.object(module.socket, "create_connection"))
                    stack.enter_context(patch.object(module.ssl, "create_default_context"))
                    stack.enter_context(patch.object(module, "Thread"))
                    ws = stack.enter_context(patch.object(module, "WebSocketApp"))
                    ws.return_value.sock.connected = True
                    stack.callback(ws.assert_called_once)
            if "retry_payload" in fixture:
                import types
                from unittest.mock import Mock
                fake = types.ModuleType("llm_client")
                fake.call_role = Mock(side_effect=[TimeoutError("timed out"), "not json", fixture["retry_payload"]])
                stack.enter_context(patch.dict(sys.modules, {"llm_client":fake}))
                delay = stack.enter_context(patch.object(sys.modules[c["module"]].time, "sleep"))
                def check_attempts():
                    if fake.call_role.call_count != 3 or [call.args for call in delay.call_args_list] != [(2,), (4,)]:
                        raise ValueError()
                stack.callback(check_attempts)
            if "secret_cycle" in fixture:
                from moto import mock_aws
                import boto3
                module = sys.modules[c["module"]]
                stack.enter_context(patch.dict(os.environ, {"AWS_DEFAULT_REGION":"us-east-1",
                                                          "AWS_EC2_METADATA_DISABLED":"true"}))
                stack.enter_context(mock_aws())
                module.reset_sessions()
                stack.callback(module.reset_sessions)
                kms = boto3.client("kms")
                kms.create_alias(AliasName="alias/credstash", TargetKeyId=kms.create_key()["KeyMetadata"]["KeyId"])
                boto3.client("dynamodb").create_table(TableName="credential-store", BillingMode="PAY_PER_REQUEST",
                    KeySchema=[{"AttributeName":"name","KeyType":"HASH"},{"AttributeName":"version","KeyType":"RANGE"}],
                    AttributeDefinitions=[{"AttributeName":key,"AttributeType":"S"} for key in ("name","version")])
                module.putSecret("test", "secret")
                before = module.listSecrets()
                if len(before) != 1 or before[0]["name"] != "test" or before[0]["version"] != "0"*19:
                    raise ValueError()
                module.deleteSecrets("test")
            if "model_scan" in fixture:
                module = sys.modules[c["module"]]
                folder, apps, fail = fixture["model_scan"]
                stack.enter_context(patch.object(module.settings, "apps_folder_name", folder))
                stack.enter_context(patch.object(module.settings, "apps", apps))
                if fail:
                    reader = stack.enter_context(patch("pyclbr.readmodule", side_effect=AttributeError()))
                    stack.callback(reader.assert_called)
            if "user_file" in fixture:
                from fs.appfs import UserDataFS
                module = sys.modules[c["module"]]
                base = stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))
                directory = stack.enter_context(patch("appdirs." + UserDataFS.app_dir, return_value=base,
                                                     autospec=True, spec_set=True))
                fs = module.open_fs(c["args"][0][:-5], create=True)
                stack.callback(fs.close)
                if not isinstance(fs, UserDataFS):
                    raise ValueError()
                fs.makedir("foo", recreate=True)
                fs.writetext("foo/bar.txt", fixture["user_file"])
                stack.callback(directory.assert_called)
            if "offline_csv" in fixture:
                module = sys.modules[c["module"]]
                auth = stack.enter_context(patch.object(module, "auth"))
                auth.credentials.token = "test-token"
                urlopen = stack.enter_context(patch.object(module.urllib.request, "urlopen"))
                urlopen.return_value.read.return_value = fixture["offline_csv"].encode()
                stack.callback(urlopen.assert_called_once)
                stack.callback(urlopen.return_value.read.assert_called_once)
            if "mkdir_exists" in fixture:
                import errno
                effect = OSError(errno.EEXIST, "error") if fixture["mkdir_exists"] else None
                mkdir = stack.enter_context(patch.object(os, "makedirs", side_effect=effect))
                stack.callback(mkdir.assert_called_once_with, c["args"][0]["location"])
            if "render_files" in fixture:
                from contextlib import chdir
                work = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
                stack.enter_context(chdir(work))
                (work / "fixtures").mkdir()
                for name, data in fixture["render_files"].items():
                    if name not in ("example.html", "example.css"):
                        raise ValueError()
                    (work / "fixtures" / name).write_text(data)
                if fixture["render_output"]:
                    stack.callback(check_rendered, work / fixture["render_output"])
            if "input_reply" in fixture:
                reader = stack.enter_context(patch.object(sys.modules[c["module"]], "input", create=True,
                                                          return_value=fixture["input_reply"]))
                stack.callback(reader.assert_called_once_with, c["steps"][0][2][0])
            if "media_path" in fixture:
                module = sys.modules[c["module"]]
                media = stack.enter_context(patch.object(module, "MediaFileUpload"))
                exists = stack.enter_context(patch.object(module.os.path, "exists", return_value=True))
                stack.callback(exists.assert_called_once_with, fixture["media_path"])
                stack.callback(media.assert_called_once_with, fixture["media_path"],
                               **({"resumable": True} if c["name"] == "youtube_upload_video" else {}))
            if "service_builder" in fixture:
                module = sys.modules[c["module"]]
                auth = stack.enter_context(patch.object(module, "auth"))
                if fixture["mock_quota"]:
                    stack.enter_context(patch.object(module, "quota"))
                builder = getattr(auth, fixture["service_builder"])
                stack.callback(builder.assert_called)
                if fixture.get("empty_playlist"):
                    listing = builder.return_value.playlistItems.return_value.list
                    listing.return_value.execute.return_value = {"items":[], "pageInfo":{"totalResults":0}}
                    stack.callback(listing.return_value.execute.assert_called_once_with)
                    stack.callback(listing.assert_called_once_with, part="contentDetails",
                                   playlistId=c["kwargs"]["playlist_id"], maxResults=c["kwargs"]["max_results"],
                                   pageToken=None)
                for chain, response in fixture["service_responses"]:
                    obj = builder.return_value
                    for key in chain:
                        obj = getattr(obj, key).return_value
                    obj.execute.return_value = response
                    stack.callback(obj.execute.assert_called)
            if fixture.get("rds_mock"):
                from moto import mock_aws
                stack.enter_context(mock_aws())
            if "haps" in fixture:
                from haps.config import Configuration
                stack.enter_context(patch.object(Configuration, "_instance", None))
                if fixture["haps"] == "base_config":
                    Configuration.set("var_a", "a")
                    Configuration.set("var_b", 3)
                    Configuration.resolver("var_c")(lambda: "c")
                elif fixture["haps"] == "env_config":
                    os.environ.update(HAPS_var_a="a", VAR_B="b")
                    Configuration.env_resolver("var_a")
                    Configuration.env_resolver("var_b", "VAR_B")
                    Configuration.env_resolver("var_c", default="c")
                    Configuration.env_resolver("var_d", default=lambda: "d")
                elif fixture["haps"] == "chain":
                    Configuration().set("a", 1).set("b", 2).env_resolver("d").set("c", 3)
                elif fixture["haps"] == "container":
                    import haps
                    haps.Container.configure([])
                else:
                    raise ValueError()
            if "rule_setup" in fixture:
                import rules
                from rules.permissions import permissions
                from rules.rulesets import default_rules
                permissions.clear()
                default_rules.clear()
                setup = fixture["rule_setup"]
                scope = rules.RuleSet() if setup["instance"] else rules
                for op, key, predicate, duplicate in setup["operations"]:
                    try:
                        getattr(scope, op)(key, *([getattr(rules, predicate)] if predicate else []))
                    except KeyError:
                        if not duplicate:
                            raise
                    else:
                        if duplicate:
                            raise ValueError()
            if fixture.get("profile") == "socket-zero":
                import socket
                stack.callback(socket.setdefaulttimeout, socket.getdefaulttimeout())
                socket.setdefaulttimeout(0)
            if "release" in fixture:
                from types import SimpleNamespace
                stack.enter_context(patch("platform.uname", return_value=SimpleNamespace(
                    system="Linux", release=fixture["release"])))
            if "local_connectivity" in fixture:
                from garak.generators.openai import OpenAICompatible
                check = stack.enter_context(patch.object(OpenAICompatible, "_validate_uri_connectivity",
                                                         autospec=True, return_value=None))
                stack.callback(check.assert_called_once)
            if "recording" in fixture:
                import requests
                def recorded(request, **kwargs):
                    if request.method != "GET" or request.url != fixture["request_url"]:
                        raise ValueError()
                    response = requests.Response()
                    response.status_code = 200
                    response.url = request.url
                    response.request = request
                    response._content = pathlib.Path("/trial", fixture["recording"]).read_bytes()
                    return response
                send = stack.enter_context(patch.object(requests.sessions.Session, "send", side_effect=recorded))
                stack.callback(send.assert_called_once)
            if "network_output" in fixture:
                output = fixture["network_output"]
                target = "netplan_cli.cli.utils.nmcli_out"
                if c["name"] == "_get_permanent_macaddress":
                    target, output = "subprocess.check_output", output.encode("ascii")
                command = stack.enter_context(patch(target, return_value=output))
                stack.callback(command.assert_called_once)
            if "section" in fixture:
                from docstring_parser import numpydoc
                title, key, *change = fixture["section"]
                section = numpydoc.Section(title, key)
                stack.enter_context(patch.object(numpydoc, "DEFAULT_SECTIONS", [*numpydoc.DEFAULT_SECTIONS, section]))
                if change:
                    numpydoc.parse(change[0])
                    section.title = change[1]
            if "watch_event" in fixture:
                from multiprocessing.context import SpawnProcess
                from unittest.mock import MagicMock
                process = MagicMock(spec=SpawnProcess)
                process.pid = fixture["pid"]
                process.is_alive.return_value = True
                process.exitcode = fixture["exit_code"]
                command = MagicMock()
                command.pid = fixture["pid"]
                command.poll.return_value = None
                command.returncode = fixture["exit_code"]
                spawn = stack.enter_context(patch("watchfiles.run.spawn_context.Process", return_value=process))
                popen = stack.enter_context(patch("watchfiles.run.subprocess.Popen", return_value=command))
                kill = stack.enter_context(patch("watchfiles.run.os.kill"))
                notify = stack.enter_context(patch("watchfiles.main.RustNotify"))
                watch = notify.return_value.__enter__.return_value.watch
                watch.side_effect = [{tuple(fixture["watch_event"])}, "stop"]
                yield
                active, inactive = (popen, spawn) if fixture["command_process"] else (spawn, popen)
                if (active.call_count != 2 or inactive.called or kill.call_count != 2
                        or notify.call_count != 1 or watch.call_count != 2):
                    raise ValueError()
                return
            if fixture.get("proxy_popen"):
                popen = stack.enter_context(patch("paramiko.proxy.subprocess.Popen"))
                stack.callback(popen.assert_called_once)
            if "mock_platform" in fixture:
                stack.enter_context(patch.object(sys, "platform", fixture["mock_platform"]))
            if "base_env" in fixture:
                stack.enter_context(patch.object(os, "environ", fixture["base_env"].copy()))
            if "ryaml" in fixture:
                from unittest.mock import MagicMock
                clear = sys.modules[c["module"]].get_yaml_backend.cache_clear
                clear()
                stack.callback(clear)
                stack.enter_context(patch.dict(sys.modules, {"ryaml": MagicMock() if fixture["ryaml"] else None}))
            if "project_fallback" in fixture:
                import importlib.metadata
                stack.enter_context(patch.object(importlib.metadata, "version", side_effect=RuntimeError()))
                if fixture["project_fallback"] is None:
                    stack.enter_context(patch.object(sys.modules[c["module"]], "_read_pyproject_version", lambda path: None))
                else:
                    tmp = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
                    (tmp / "pyproject.toml").write_text(fixture["project_fallback"])
                    location = tmp / c["module"].split(".")[0] / "__about__.py"
                    stack.enter_context(patch.object(pathlib.Path, "resolve", lambda path, strict=False: location))
            if "metadata" in fixture:
                import importlib.metadata
                dist, version = fixture["metadata"]
                original = importlib.metadata.version
                def lookup(name):
                    if dist is None:
                        raise importlib.metadata.PackageNotFoundError(name)
                    return version if name == dist else original(name)
                stack.enter_context(patch.object(importlib.metadata, "version", lookup))
            if "which" in fixture:
                import shutil
                stack.enter_context(patch.object(shutil, "which", lambda cmd: fixture["which"]))
            if fixture.get("failed_process"):
                import subprocess
                def fail(*args, **kwargs):
                    raise subprocess.CalledProcessError(1, args[0])
                stack.enter_context(patch.object(subprocess, "run", fail))
                stack.enter_context(patch.object(sys, "platform", "win32"))
            if "color_control" in fixture:
                from beartype._data.os.dataosshell import SHELL_VAR_CONF_IS_COLOR_NAME
                if SHELL_VAR_CONF_IS_COLOR_NAME != "BEARTYPE_IS_COLOR":
                    raise ValueError()
                os.environ["BEARTYPE_IS_COLOR"] = fixture["color_control"]
            if "dirs" in fixture:
                from contextlib import chdir
                tmp = stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))
                stack.enter_context(chdir(tmp))
                if "project_config" in fixture:
                    pathlib.Path("pyproject.toml").write_text(fixture["project_config"])
                for name in fixture["dirs"]:
                    pathlib.Path(name).mkdir()
            profile = fixture.get("profile")
            if fixture.get("simulate"):
                platform_context(stack,profile)
            if fixture.get("netplan"):
                system_context(stack,c,profile)
            if profile in ("token-file","token-rotate","token-unset"):
                os.environ.pop("MISTRAL_SA_TOKEN_PATH",None)
                if profile != "token-unset":
                    token = pathlib.Path("/tmp/service-account")
                    token.write_text("sa-token-v1\\n")
                    os.environ["MISTRAL_SA_TOKEN_PATH"] = str(token)
                    if profile == "token-rotate":
                        if sys.modules[c["module"]].read_service_account_token() != token.read_text().strip():
                            raise ValueError()
                        token.write_text("sa-token-v2\\n")
            if profile in ("preload", "stats-report"):
                from contextlib import chdir
                from mutmut.configuration import reset_config
                stack.enter_context(chdir(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))))
                reset_config()
                stack.callback(reset_config)
                pathlib.Path("src").mkdir()
                body = 'preload_modules = ["json", "decimal"]' if profile == "preload" else 'source_paths = ["src"]'
                pathlib.Path("pyproject.toml").write_text("[tool.mutmut]\\n"+body+"\\n")
                if profile == "stats-report":
                    reporting_state()
            if profile == "docker-tls":
                certs = pathlib.Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
                for file in ("ca.pem","cert.pem","key.pem"):
                    (certs/file).touch()
                os.environ.update(DOCKER_HOST="tcp://192.168.59.103:2376",DOCKER_CERT_PATH=str(certs),DOCKER_TLS_VERIFY="1")
            if profile in ("open-wait","open-locate"):
                from types import SimpleNamespace
                process = SimpleNamespace(wait=lambda:7 if profile == "open-wait" else 0)
                opened = stack.enter_context(patch("subprocess.Popen",return_value=process))
                def check_open():
                    path = "/file" if profile == "open-wait" else "/tmp/sub"
                    if opened.call_count != 1 or opened.call_args.args[0] != ["xdg-open",path]:
                        raise ValueError()
                stack.callback(check_open)
            if profile == "binary-tty":
                from io import BytesIO
                class Terminal(BytesIO):
                    def isatty(self):
                        return True
                stack.enter_context(patch.object(sys,"stdout",Terminal()))
            if profile == "posix-home":
                expand = stack.enter_context(patch("os.path.expanduser",return_value="/home/tester/.my-app"))
                stack.callback(expand.assert_called_once)
            if profile == "module-loaded":
                __import__(c["args"][0])
            if profile == "timeout-win32":
                stack.enter_context(patch.object(sys,"platform","win32"))
            if profile and c["name"] == "clear_dynamic_models_cache":
                warm_cache(sys.modules[c["module"]], profile)
            if profile in ("stale", "removed"):
                from mutmut.state import reset_state, state
                reset_state()
                stack.callback(reset_state)
                reachability(state(), profile)
            if "invalidation" in fixture:
                from contextlib import chdir
                from mutmut import __main__ as main
                from mutmut.configuration import Config, ForkServerWarmup, ProcessIsolation
                from mutmut.mutation.data import SourceFileMutationData
                from mutmut.state import reset_state, state
                reset_state()
                stack.callback(reset_state)
                stack.enter_context(chdir(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))))
                src = pathlib.Path("src/mymod.py")
                def configuration(**updates):
                    settings = dict(fixture["invalidation"], **updates)
                    return Config(**settings, source_paths=[src.parent],
                                  resolved_mutated_source_paths=[pathlib.Path("mutants/src").absolute()],
                                  process_isolation=ProcessIsolation.FORK, forkserver_warmup=ForkServerWarmup.COLLECT)
                policy = profile or "pytest"
                changes = {
                    "pytest":{"pytest_add_cli_args":["-x"]}, "upgrade":{"pytest_add_cli_args":["-x"]},
                    "timeout":{"timeout_multiplier":30.0}, "mutation":{"disable_mutation_types":["string.lower"]},
                    "dependency":{"disable_mutation_types":["string"]}, "rerun":{"on_dependency_change":"rerun"}}
                stack.enter_context(patch.object(main, "config", lambda: configuration(**changes.get(policy, {}))))
                if policy in ("warn", "no-hashes", "dependency", "rerun"):
                    path = "uv.lock" if policy == "rerun" else "pyproject.toml"
                    content = {"dependency":'[tool.mutmut]\\ndisable_mutation_types = ["string"]\\n', "rerun":"changed"}
                    pathlib.Path(path).write_text(content.get(policy, "[project]\\nname='x'\\n"))
                    if policy != "no-hashes":
                        state().old_watched_file_hashes = {path:"deadbeef0000"}
                if policy in ("conftest", "conftest-rerun"):
                    pathlib.Path("tests").mkdir()
                    conftest = pathlib.Path("tests/conftest.py")
                    conftest.write_text("v1")
                    pathlib.Path("tests/test_a.py").write_text("v1")
                    test = "tests/test_a.py::t"
                    state().old_test_file_hashes = main.compute_test_file_hashes([test])
                    state().duration_by_test[test] = 1.0
                    conftest.write_text("v2")
                    if main._forget_tests_in_changed_files() != set():
                        raise ValueError()
                    if policy == "conftest-rerun":
                        if main._report_watched_file_changes() is not False:
                            raise ValueError()
                        changes[policy] = changes["rerun"]
                if policy in ("timeout", "mutation", "pytest", "unchanged", "upgrade", "dependency"):
                    if policy != "upgrade":
                        state().old_config_fingerprint = configuration().config_fingerprint()
                    if policy == "pytest":
                        state().duration_by_test["test_x"] = 1.0
                        state().tests_by_mangled_function_name["mod.x_foo"] = {"test_x"}
                    src.parent.mkdir(parents=True, exist_ok=True)
                    src.write_text("def foo():\\n    return 1\\n")
                    metadata = SourceFileMutationData(path=src)
                    results = {"timeout":{"timed_out":36,"killed":1,"survived":0}, "upgrade":{"a":1,"b":0}}
                    if policy in ("mutation", "dependency"):
                        results[policy] = {"first":1,"second":0,"uncached":None}
                    metadata.exit_code_by_key = results.get(policy, {"a":1,"b":0,"c":36})
                    metadata.meta_path.parent.mkdir(parents=True, exist_ok=True)
                    metadata.save()
                    if not profile and main._apply_config_change_invalidation({}) is not True:
                        raise ValueError()
            if "checker" in fixture:
                from contextlib import chdir, redirect_stdout
                stack.enter_context(redirect_stdout(sys.stderr))
                from mutmut.configuration import reset_config
                from mutmut.type_checking import TypeCheckingError
                reset_config()
                stack.callback(reset_config)
                tmp = stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))
                stack.enter_context(chdir(tmp))
                spec = fixture["checker"]
                path = pathlib.Path(tmp, "mutants", "src", spec["file"])
                path.parent.mkdir(parents=True)
                marker = ""
                if None in spec["parts"]:
                    from mutmut.mutation.trampoline_templates import GENERATED_MARKER
                    marker = GENERATED_MARKER
                path.write_text("".join(marker if s is None else s for s in spec["parts"]))
                if "span" in spec:
                    from mutmut.mutation.data import LineSpan, MutantLineSpans
                    name, start, end = spec["span"]
                    MutantLineSpans(path="src/"+spec["file"], span_by_function_name={name: LineSpan(start, end)}).save()
                error = TypeCheckingError(file_path=path, line_number=spec["line"], error_description=spec["description"])
                stack.enter_context(patch("mutmut.mutation.file_mutation.run_type_checker", lambda command: [error]))
            if "database" in fixture:
                import wn
                temp = stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp"))
                wn.config.data_directory = pathlib.Path(temp)
                stack.callback(wn._db.clear_connections)
                for path in c["database_inputs"]:
                    wn.add(pathlib.Path("/trial", path))
                if fixture["database"] == "empty_db":
                    wn.reset_database(rebuild=False)
                else:
                    wn._db.clear_connections()
            if fixture.get("unset_config"):
                os.environ.pop("XDG_CONFIG_HOME", None)
                stack.enter_context(patch.object(os.path, "expanduser", lambda path: fixture["expanduser"]))
            if "unsupported_fileno" in fixture:
                def unsupported():
                    raise OSError()
                stack.enter_context(patch.object(sys.stdout, "fileno", unsupported))
                stack.enter_context(patch.object(sys.stdout, "isatty", lambda: fixture["unsupported_fileno"]))
            if "tty" in fixture:
                stack.enter_context(patch.object(os, "isatty", lambda fd: fixture["tty"]))
                stack.enter_context(patch.object(sys.stdout, "isatty", lambda: fixture["tty"]))
                stack.enter_context(patch.object(sys.stdout, "fileno", lambda: 1))
            yield
        return
    if "search_path" in c:
        from contextlib import chdir, nullcontext
        from unittest.mock import patch
        base = pathlib.Path("/trial", c["bin"])
        spec = c["search_path"]
        with patch.dict(os.environ, {"PATH": str(base / spec["directory"])}):
            if spec["cwd"]:
                os.environ.pop("EDITOR", None)
            with chdir(base) if spec["cwd"] else nullcontext():
                yield
        return
    if "bin" not in c:
        yield
        return
    saved = os.environ.copy()
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        link = pathlib.Path(tmp, "link")
        link.symlink_to(pathlib.Path("/trial", c["bin"]), target_is_directory=True)
        try:
            if "path_mode" not in c:
                os.environ.pop("EDITOR", None)
            real = str(link.resolve())
            os.environ["PATH"] = os.pathsep.join([real, str(link), real]) if c.get("path_mode") == "repeated" else str(link)
            yield
        finally:
            os.environ.clear()
            os.environ.update(saved)

cases = json.loads(pathlib.Path('/trial/inputs.json').read_text())
def project_container(value, case, depth=0, budget=None):
    # Only project known containers in the isolated runner. Never send expected values.
    if budget is None:
        budget = [1024]
    budget[0] -= 1
    if depth > 5 or budget[0] < 0:
        raise ValueError()
    cls = type(value)
    kind = (cls.__module__, cls.__name__)
    module = case["module"]
    if cls is dict or (module == "pyxtension.Json" and kind == (module, "Json") and isinstance(value, dict)):
        if dict.__len__(value) > 32 or not all(type(k) is str for k in dict.keys(value)):
            raise ValueError()
        plain = {k: project_container(v, case, depth+1, budget) for k, v in dict.items(value)}
    elif cls is list or (module == "pyxtension.Json" and kind == (module, "JsonList") and isinstance(value, list)):
        if list.__len__(value) > 32:
            raise ValueError()
        plain = [project_container(v, case, depth+1, budget) for v in list.__iter__(value)]
    elif module == "pyrsistent" and kind == ("pyrsistent._pmap", "PMap"):
        plain = {}
        for key in value:
            if type(key) is not str or len(plain) >= 32 or key in plain:
                raise ValueError()
            plain[key] = project_container(value[key], case, depth+1, budget)
    elif module == "functional" and kind == ("functional.pipeline", "Sequence") and depth == 0:
        plain = []
        for item in value:
            if len(plain) >= 32:
                raise ValueError()
            plain.append(project_container(item, case, depth+1, budget))
    elif cls in (int, float, bool, str, type(None)):
        return value
    else:
        raise ValueError()
    if cls not in (dict, list):
        import copy
        if (value == copy.deepcopy(plain)) is not True:
            raise ValueError()
    return plain

def exact_numbers(value, budget, depth=0):
    budget[0] -= 1
    if depth > 5 or budget[0] < 0:
        raise ValueError()
    if type(value) is float and value.is_integer() and abs(value) < 2**53:
        return int(value)
    if type(value) is list and len(value) <= 32:
        return [exact_numbers(v, budget, depth+1) for v in value]
    if type(value) is dict and len(value) <= 32 and all(type(k) is str for k in value):
        return {k: exact_numbers(v, budget, depth+1) for k, v in value.items()}
    return value

def valid(x, depth=0):
    if depth > 5:
        return False
    if type(x) is list:
        return len(x) <= 32 and all(valid(v, depth+1) for v in x)
    if type(x) is dict:
        return len(x) <= 32 and all(type(k) is str and valid(v, depth+1) for k,v in x.items())
    return type(x) in (str, int, bool, type(None))

for key in ('XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME'):
    os.environ.setdefault(key, '/tmp/' + key)
sys.path[:0] = ['/trial/src', '/trial']
revision = cases[0].get("revision", "")
if len(revision) == 40 and all(ch in "0123456789abcdef" for ch in revision):
    native = pathlib.Path("/opt/replay-native", revision)
    if native.is_dir():
        from importlib.machinery import EXTENSION_SUFFIXES, ExtensionFileLoader, FileFinder
        class Extensions:
            @staticmethod
            def find_spec(fullname, path, target=None):
                parts = fullname.split(".")
                if path and all(part.isidentifier() for part in parts):
                    directory = native.joinpath(*parts[:-1])
                    finder = FileFinder(str(directory), (ExtensionFileLoader, EXTENSION_SUFFIXES))
                    return finder.find_spec(fullname)
        sys.meta_path.append(Extensions)
if cases[0].get("workspace"):
    import importlib.util
    class Members:
        @staticmethod
        def find_spec(fullname, path, target=None):
            source = cases[0]["workspace"].get(fullname)
            if source:
                return importlib.util.spec_from_file_location(fullname, pathlib.Path('/trial', source))
    sys.meta_path.insert(0, Members)
if all(c["fixture"].get("netplan") or "network_output" in c["fixture"] and c["module"] == "netplan_cli.cli.utils"
       and c["name"] in ("nm_get_connection_for_interface", "_get_permanent_macaddress") for c in cases):
    import types
    class NetDefinition:
        def __new__(cls, *args, **kwargs):
            raise RuntimeError()
    class NetplanException(Exception):
        pass
    binding = types.ModuleType("netplan")
    binding.NetDefinition, binding.NetplanException = NetDefinition, NetplanException
    if all(c["name"] == "NetplanTry" for c in cases):
        binding.State = NetDefinition
        commands = types.ModuleType("netplan_cli.cli.commands")
        commands.__path__ = ["/trial/netplan_cli/cli/commands"]
        sys.modules[commands.__name__] = commands
    binding.NetplanValidationException = type("NetplanValidationException", (NetplanException,), {})
    binding.NetplanParserException = type("NetplanParserException", (NetplanException,), {})
    sys.modules["netplan"] = binding
values = []
service_ready = False
for c in cases:
    try:
        fixture = c["fixture"]
        profile = fixture.get("environment_profile")
        if "pg_actions" in fixture:
            from django.conf import settings
            if not settings.configured:
                import django
                settings.configure(INSTALLED_APPS=["django.contrib.contenttypes"],
                    DATABASES={"default":{"ENGINE":"django.db.backends.postgresql",
                    "NAME":"postgres","USER":"replay","HOST":"/tmp/service"}}, TENANT_MODEL="customers.Client")
                django.setup()
                from django.db import connection
                from psycopg import sql
                with connection.cursor() as cursor:
                    for action in fixture["pg_actions"]:
                        if action[0] in ("collision", "reserved", "rollback", "reject_existing", "reserved_source"):
                            from django.core.exceptions import ValidationError
                            from django_tenants.utils import schema_rename
                            from types import SimpleNamespace
                            def save():
                                if operation == "rollback":
                                    raise ValidationError("boom")
                            operation, old, new = action
                            settings.PG_EXTRA_SEARCH_PATHS = [new] if operation == "reserved" else []
                            if operation == "reserved_source" and old != "public":
                                settings.PG_EXTRA_SEARCH_PATHS = [old]
                            settings.TENANT_REJECT_EXISTING_SCHEMA = operation == "reject_existing"
                            for persist in ([True, False] if operation == "reserved" else [True]):
                                try:
                                    schema_rename(SimpleNamespace(schema_name=old, save=save), new,
                                                  save=persist and old != "public")
                                except ValidationError as exc:
                                    marker = {"collision":"already exists", "rollback":"boom",
                                              "reserved":"reserved", "reserved_source":"reserved"}.get(operation)
                                    if not marker or marker not in str(exc):
                                        raise
                                else:
                                    if operation != "reject_existing":
                                        raise ValueError()
                            continue
                        query = {"create":"CREATE SCHEMA {}", "rename":"ALTER SCHEMA {} RENAME TO {}"}[action[0]]
                        cursor.execute(sql.SQL(query).format(*(sql.Identifier(n) for n in action[1:])))
                service_ready = True
            if not service_ready:
                raise ValueError()
        if "redis_queue" in fixture:
            from django.conf import settings
            if not settings.configured:
                from redis import Redis
                if not Redis(host="127.0.0.1", socket_timeout=1).ping():
                    raise ValueError()
                name = fixture["redis_queue"]
                queues = {"default":{"HOST":"127.0.0.1","PORT":6379,"DB":0},
                          "test":{"HOST":"127.0.0.1","PORT":6379,"DB":1}}
                if name == "group":
                    first, second = fixture["users"]
                    queues = {"z-default":queues["default"],
                              "a-custom":dict(queues["test"], ASYNC=False, USERNAME=first),
                              "b-second":dict(queues["test"], USERNAME=second)}
                if name == "test_serializer":
                    queues[name] = dict(queues["default"], SERIALIZER="rq.serializers.JSONSerializer")
                if name == "django-redis-cache":
                    queues[name] = {"USE_REDIS_CACHE":name}
                if name == "get_statistics":
                    queues = {"async":dict(queues["default"], ASYNC=False)}
                settings.configure(RQ_QUEUES=queues, RQ={}, CACHES={"django-redis-cache":{
                    "BACKEND":"django_redis.cache.RedisCache","LOCATION":"redis://127.0.0.1:6379/0"}})
                if name == "get_statistics":
                    from django_rq import get_worker
                    worker = get_worker("async", name="local_replay")
                    worker.register_birth()
                if name == "get_scheduler_statistics":
                    import django_rq.utils
                    django_rq.utils.RQ_SCHEDULER_INSTALLED = False
                service_ready = True
            if not service_ready:
                raise ValueError()
        if "rq_config" in fixture or "queue_name" in fixture or profile in ("django_minimal", "django_admin", "django_redirect"):
            from django.conf import settings
            if not settings.configured:
                if "queue_name" in fixture:
                    settings.configure(RQ_QUEUES={fixture["queue_name"]: fixture["queue_options"]})
                elif profile in ("django_admin", "django_redirect"):
                    import django
                    apps = ["django.contrib.auth", "django.contrib.contenttypes"]
                    if profile == "django_admin":
                        apps.extend(["django.contrib.admin", "django.contrib.sessions", "django.contrib.messages", "request_token"])
                    settings.configure(INSTALLED_APPS=apps, ROOT_URLCONF=__name__)
                    django.setup()
                    if profile == "django_redirect":
                        from django.urls import re_path
                        from elevate import views
                        urlpatterns = [re_path(r"^elevate/", views.elevate, name="elevate")]
                elif "rq_config" in fixture:
                    settings.configure(RQ_QUEUES={"default": {}}, RQ=fixture["rq_config"])
                else:
                    import django
                    settings.configure(INSTALLED_APPS=["django.contrib.auth", "django.contrib.contenttypes"],
                                       TENANT_MODEL="customers.Client", TENANT_DOMAIN_MODEL="customers.Domain")
                    django.setup()
        m = importlib.import_module(c['module'])
        if pathlib.Path(m.__file__).resolve() != pathlib.Path('/trial', c['source']):
            raise ValueError()
        with environment(c):
            target = getattr(m, c['name'])
            if c.get("direct_return"):
                import types
                if not isinstance(target, types.FunctionType):
                    raise ValueError()
                code = target.__code__
                original = compile(pathlib.Path(m.__file__).read_bytes(), m.__file__, "exec", dont_inherit=True)
                if [co for co in original.co_consts if isinstance(co, types.CodeType) and co.co_name == c['name']] != [code]:
                    raise ValueError()
            if c["fixture"].get("profile") in ("wildcard-bin", "removed-cwd"):
                value = path_variants(c,target)
            else:
                value = target(*c['args'], **c['kwargs'])
            if c["awaited"]:
                import asyncio
                async def resolve_awaitable(pending):
                    return await pending
                value = asyncio.run(resolve_awaitable(value))
            for step in c["steps"]:
                kind, key = step[:2]
                if kind == "index":
                    value = value[key]
                elif kind == "attribute":
                    value = getattr(value, key)
                else:
                    value = getattr(value, key)(*step[2])
        if not c["predicate"] and (c["module"], c["name"]) in (
                ("functional", "seq"), ("pyrsistent", "freeze"), ("pyxtension.Json", "Json")):
            value = project_container(value, c)
        if (not c["predicate"] and isinstance(value, dict) and type(value).__eq__ is dict.__eq__
                and dict.__len__(value) <= 32):
            value = {k: v for k, v in dict.items(value)}
        if isinstance(value, str) and type(value).__eq__ is str.__eq__:
            value = str.__str__(value)
        if not c["predicate"]:
            value = exact_numbers(value, [1024])
        elif type(value) is re.Match:
            value = bool(value)
        elif c["fixture"].get("profile") == "socket-zero" and type(value) is float and value == 0:
            value = 0
        if type(value) not in (int, bool, float) and isinstance(value, numbers.Real):
            if -(2**53) < value < 2**53 and value == int(value):
                value = int(value)
        if type(value) is list and len(value) <= 32:
            value = value.copy()
            for i, item in enumerate(value):
                if type(item) not in (int, bool) and isinstance(item, numbers.Complex) and item.imag == 0:
                    integer = int(item.real)
                    if -(2**53) < integer < 2**53 and item == integer:
                        value[i] = integer
        if c["predicate"] and ("invalidation" in c["fixture"] or valid(value) or "database" in c["fixture"]
                or (not c["steps"] and isinstance(value, Collection) and not isinstance(value, (Awaitable, Iterator))
                    and type(value).__module__ != "builtins")
                or (not c["steps"] and isinstance(getattr(m, c["name"]), type))):
            value = bool(value)
        if not valid(value) or len(json.dumps(value)) > 1024:
            raise ValueError()
        values.append([value])
    except SystemExit:
        values.append("process_exit")
    except (ModuleNotFoundError, ImportError):
        values.append("missing_module")
    except FileNotFoundError:
        values.append("missing_file")
    except Exception:
        values.append("runtime_error")
with os.fdopen(results_fd, "wb") as output:
    output.write(json.dumps(values).encode("ascii"))
"""

_NODE = """
const emitResults = process.stdout.write.bind(process.stdout);
const urlPrototype = require('node:url').URL.prototype;
const readHostname = Function.call.bind(Object.getOwnPropertyDescriptor(urlPrototype, 'hostname').get);
process.stdout.write = process.stderr.write.bind(process.stderr);
const fs = require('node:fs');
const {registerHooks} = require('node:module');
const aliases = JSON.parse(fs.readFileSync('/trial/workspace.json', 'utf8'));
const registrations = new Map();
const cases = JSON.parse(fs.readFileSync('/trial/inputs.json', 'utf8'));
const compiler = '/node_modules/typescript/lib/typescript.js';
const versions = cases[0].versions;
const commonjs = new Set(cases[0].commonjs);
if (commonjs.size && fs.existsSync(compiler)) require.extensions['.ts'] = require.extensions['.js'];
const bundles = new Map();
const revision = cases[0].revision;
const plan = '/opt/replay-bundle/'+revision+'.json';
const entries = /^[0-9a-f]{40}$/.test(revision) && fs.existsSync(plan) ? JSON.parse(fs.readFileSync(plan,'utf8')) : [];
if (!Array.isArray(entries) || entries.length > 32 || entries.some(e => typeof e !== 'string' ||
    !e.endsWith('.ts') || e.includes('..') || !/^[a-zA-Z0-9_./@+-]+$/.test(e))) throw Error();
async function providerContext(c, read) {
    const {RateLimitRegistry} = await import('/trial/src/scheduler/rateLimitRegistry.ts');
    const {wrapProviderWithRateLimiting} = await import('/trial/src/scheduler/providerWrapper.ts');
    const registry = new RateLimitRegistry({maxConcurrency:1});
    const controller = new AbortController();
    const failure = new Error('unrelated network timeout');
    let value, calls = 0;
    const provider = {
        id: () => 'throwing', config:{maxRetries:c.fixture.provider_retries},
        async callApi() {
            calls++;
            value = read();
            controller.abort('cancelled');
            throw failure;
        }
    };
    try {
        await wrapProviderWithRateLimiting(provider, registry).callApi('fixture', undefined, {abortSignal:controller.signal});
    } catch (err) {
        if (err === failure && calls === 1) return value;
        throw err;
    } finally {
        registry.dispose();
    }
    throw Error();
}
function coverageCommands(c, cleanup) {
    const ts = require(compiler);
    const directories = new Map();
    for (const file of c.inventory) {
        let dir = '/trial';
        const parts = file.split('/');
        for (const [i, name] of parts.entries()) {
            if (!directories.has(dir)) directories.set(dir, {files:[], directories:new Set()});
            const node = directories.get(dir);
            if (i === parts.length-1) node.files.push(name);
            else node.directories.add(name);
            dir += '/' + name;
        }
    }
    const config = ts.parseJsonConfigFileContent(c.config, {
        useCaseSensitiveFileNames:true, fileExists:() => false, readFile:() => undefined,
        readDirectory:(path, ext, exclude, include, depth) =>
            ts.matchFiles(path,ext,exclude,include,true,'/trial',depth,dir => {
                const data = directories.get(dir);
                return data ? {files:data.files,directories:[...data.directories]} : {files:[],directories:[]};
            }, p => p),
    }, '/trial');
    if (config.errors.length || !config.fileNames.length || config.fileNames.some(p => !p.startsWith('/trial/'))) throw Error();
    const child = require('node:child_process');
    const original = child.execFileSync;
    const sync = require('node:module').syncBuiltinESMExports;
    let listed = 0, compiled = 0;
    cleanup.push(() => { child.execFileSync = original; sync(); });
    child.execFileSync = (cmd, args, opts) => {
        if (opts?.cwd !== '/trial' || opts.encoding !== 'utf8') throw Error();
        if (cmd === 'git' && JSON.stringify(args) === '["ls-files"]' && ++listed === 1)
            return c.inventory.join('\\n') + '\\n';
        if (cmd === process.execPath && JSON.stringify(args) === '["/node_modules/typescript/bin/tsc","--showConfig"]'
            && ++compiled === 1) return JSON.stringify({files:config.fileNames.map(p => '.'+p.slice(6))});
        throw Error();
    };
    sync();
    return () => listed === 1 && compiled === 1;
}
async function bundleTypescript(source) {
    const entry = '/trial/'+source;
    if (bundles.has(entry)) return bundles.get(entry);
    const alias = cases[0].fixture.environment_profile === 'tsconfig_tilde' ? {'~':'/trial/src'} :
        cases[0].fixture.environment_profile === 'tsconfig_src' ? {'@':'/trial/src'} :
        cases[0].fixture.environment_profile === 'tsconfig_root' ? {'@':'/trial'} : {};
    if (cases[0].fixture.store_writes) alias.store2 = '/trial/src/store2.ts';
    for (const [folder, entries] of Object.entries(aliases)) {
        if (!source.startsWith(folder)) continue;
        for (const [name, [prefix, main]] of Object.entries(entries)) {
            if (!/^@[a-z0-9_-]+[/][a-z0-9_-]+$/i.test(name) || !prefix || name in alias) continue;
            const path = '/trial/'+prefix+main;
            if (fs.statSync(path,{throwIfNoEntry:false})?.isFile()) alias[name] = path;
        }
    }
    const old = process.env.GOMAXPROCS;
    try {
        process.env.GOMAXPROCS = '1';
        const esbuild = require('/node_modules/esbuild');
        const result = await esbuild.build({
            plugins:[{name:'source-url',setup(build) {
                build.onLoad({filter:/^[/]trial[/].*[.]ts$/}, async ({path})=>{
                    const text = fs.readFileSync(path,'utf8');
                    if (!text.includes('import.meta.url')) return;
                    const url = require('node:url').pathToFileURL(path).href;
                    const result = await esbuild.transform(text,{loader:'ts',target:'node22',sourcefile:path,
                        define:{'import.meta.url':JSON.stringify(url)}});
                    return {contents:result.code,loader:'js',resolveDir:require('node:path').dirname(path)};
                });
            }}],
            define:cases[0].fixture.store_writes ?
                {__STORE2_VERSION__:JSON.stringify(cases[0].fixture.store_version)} : {},
            entryPoints:[entry], write:false, bundle:true, packages:'external', platform:'node',
            format:'cjs', alias, logLevel:'silent', target:'node22', tsconfigRaw:{},
        });
        if (result.outputFiles.length !== 1 || result.outputFiles[0].contents.length > 8388608) throw Error();
        const Module = require('node:module');
        const mod = new Module(entry);
        mod.paths = ['/node_modules'];
        mod._compile(result.outputFiles[0].text, entry);
        bundles.set(entry,mod.exports);
        return mod.exports;
    } finally {
        if (old === undefined) delete process.env.GOMAXPROCS;
        else process.env.GOMAXPROCS = old;
    }
}
function useCommonJS(url) {
    if (!commonjs.size || !url.startsWith('file:///trial/') || !url.endsWith('.ts') || !fs.existsSync(compiler))
        return false;
    let dir = new URL('./', url);
    while (dir.href.startsWith('file:///trial/')) {
        if (commonjs.has(dir.href.slice('file:///trial/'.length))) return true;
        if (fs.existsSync(new URL('package.json', dir))) break;
        dir = new URL('../', dir);
    }
    return false;
}
function versionPrefix(url) {
    if (!url.startsWith('file:///trial/') || !url.split('?')[0].endsWith('.ts')) return '';
    if (cases[0].fixture.vite_mount && url.startsWith('file:///trial/src/app/'))
        return 'import.meta.env = '+JSON.stringify({VITE_PUBLIC_BASENAME:cases[0].fixture.vite_mount})+';';
    let dir = new URL('./', url);
    while (dir.href.startsWith('file:///trial/')) {
        const key = dir.href.slice('file:///trial/'.length);
        if (Object.hasOwn(versions, key)) return 'import.meta.env = '+JSON.stringify(versions[key])+';'+String.fromCharCode(10);
        if (fs.existsSync(new URL('package.json', dir))) break;
        dir = new URL('../', dir);
    }
    return '';
}
function packageMocks(profile, override) {
    const name = '@azure/storage-blob';
    const path = 'sdk/storage/storage-blob';
    const manifest = '/repo/'+path+'/package.json';
    const version = profile === 'package-new' ? '2.0.0' : '1.2.3';
    const tag = 'refs/tags/'+name+'_1.2.3';
    const queue = [];
    const push = (args,output) => queue.push([args,output]);
    if (profile.startsWith('package-')) {
        const exists = fs.existsSync, read = fs.readFileSync;
        push(['exists'],profile !== 'package-missing');
        if (profile !== 'package-missing') push(['read'],JSON.stringify({name,version}));
        override(fs,'existsSync',file=>file===manifest ? take(['exists']) : exists(file));
        override(fs,'readFileSync',(file,...rest)=>file===manifest ? take(['read']) : read(file,...rest));
    }
    if (!profile.startsWith('tag-') && profile !== 'package-missing') {
        const output = {'npm-other':'1.2.2\\n','npm-empty':'','package-new':null};
        push(['pnpm','/repo','view',name+'@'+version,'version'],Object.hasOwn(output,profile)?output[profile]:'1.2.3\\n');
    }
    if (profile.startsWith('tag-') || (profile.startsWith('package-') && !['package-new','package-missing'].includes(profile))) {
        let stdout = (profile.startsWith('tag-')?'abc123def456':'abc123')+'\\t'+tag+'\\n';
        if (profile === 'tag-peeled') stdout += 'def456abc123\\t'+tag+'^{}\\n';
        if (profile === 'package-untagged') stdout = '';
        push(['git','/repo','ls-remote','https://github.com/Azure/azure-sdk-for-js.git','--tags',tag+'*'],
            {status:0,stdout,stderr:''});
        if (profile.startsWith('package-') && stdout) {
            push(['git','/repo','cat-file','-e','abc123'],{status:0,stdout:'',stderr:''});
            const files = profile === 'package-docs' ?
                ['README.md','test/unit.spec.ts','samples-dev/demo.ts','samples/example.js','CHANGELOG.md'] :
                profile === 'package-source' ? ['src/index.ts'] : [];
            push(['git','/repo','diff','--name-only','abc123','--',path],
                {status:0,stdout:files.map(file=>path+'/'+file).join('\\n')+'\\n',stderr:''});
        }
    }
    let invalid = false;
    function take(args) {
        if (JSON.stringify(queue[0]?.[0]) !== JSON.stringify(args)) {
            invalid = true;
            throw Error();
        }
        const result = queue.shift()[1];
        if (result === null) throw Error('E404');
        return result;
    }
    return {take,verify:()=>!invalid && queue.length===0};
}
const blockedBun = 'file:///trial/.blocked-bun.mjs';
if (registerHooks) registerHooks({
    load(url, context, next) {
        if (cases[0].fixture.agy_markdown && url === 'file:///trial/commands/agy.md')
            return {format:'module',shortCircuit:true,source:'export default '+JSON.stringify(fs.readFileSync(new URL(url),'utf8'))};
        if (cases[0].fixture.block_bun_spawn && url === blockedBun)
            return {format:'module',shortCircuit:true,source:'export let attempted=false; export function spawn(){attempted=true;throw Error();}'};
        const profile = cases[0].fixture.profile;
        if (cases[0].fixture.azure) {
            const root = 'file:///trial/eng/tools/ci-runner/src/';
            if (url === root+'env.js') return {format:'module',shortCircuit:true,source:
                "export const getBaseDir = () => '/repo';"};
            if (url === root+'spawn.js') return {format:'module',shortCircuit:true,source:
                "let take; export function bind(fn){take=fn;} export const spawnPnpmWithOutput=(...a)=>take(['pnpm',...a]);"+
                "export const spawnGitWithOutput=(...a)=>take(['git',...a]);"};
        }
        if (profile?.startsWith('broker-') && url === 'file:///trial/extensions/msal-node-extensions/src/broker/NativeBrokerPlugin.ts') {
            const ts = require(compiler);
            const tree = ts.createSourceFile(url,fs.readFileSync(new URL(url),'utf8'),ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
            const classes = tree.statements.filter(n=>ts.isClassDeclaration(n) && n.name?.text === 'NativeBrokerPlugin');
            if (tree.parseDiagnostics.length || classes.length !== 1) throw Error();
            const constructors = classes[0].members.filter(ts.isConstructorDeclaration);
            if (constructors.length !== 1) throw Error();
            const error = profile === 'broker-start' ? undefined : {errorCode:0,errorStatus:0,errorContext:'Test Startup Error',errorTag:0};
            const source = 'const msalNodeRuntime='+JSON.stringify({StartupError:error})+
                '; class Logger {} const name="local",version="0"; export class NativeBrokerPlugin {'+
                constructors[0].getText(tree)+'}';
            const result = ts.transpileModule(source,{reportDiagnostics:true,compilerOptions:{
                target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}});
            if (result.diagnostics.length) throw Error();
            return {format:'module',source:result.outputText,shortCircuit:true};
        }
        const author = profile === 'author-route';
        const route = (author || profile === 'email-route') &&
            url === 'file:///trial/src/server/routes/'+(author ? 'eval' : 'user')+'.ts';
        const tracing = ['trace-run','trace-abort','trace-failure'].includes(profile) &&
            url === 'file:///trial/src/evaluator/engine.ts';
        if (route || tracing) {
            const ts = require(compiler);
            const tree = ts.createSourceFile(url,fs.readFileSync(new URL(url),'utf8'),ts.ScriptTarget.Latest,true,ts.ScriptKind.TS);
            if (tree.parseDiagnostics.length) throw Error();
            let source;
            if (route) {
                const handlers = tree.statements.filter(ts.isExpressionStatement).map(s => s.expression)
                    .filter(e => ts.isCallExpression(e) && e.expression.getText(tree) === (author?'evalRouter.patch':'userRouter.post')
                        && e.arguments.length === 2 && e.arguments[0].text === (author?'/:id/author':'/email'));
                if (handlers.length !== 1 || !ts.isArrowFunction(handlers[0].arguments[1])) throw Error();
                source = 'export function bind({Eval,EvalSchemas,UserSchemas,getUserEmail,setUserEmail,z,replyValidationError}){return ('+
                    handlers[0].arguments[1].getText(tree)+');}';
            } else {
                const classes = tree.statements.filter(n => ts.isClassDeclaration(n) && n.name?.text === 'Evaluator');
                if (classes.length !== 1) throw Error();
                const methods = ['acquireOtlpReceiver','evaluateWithResources'].map(name => {
                    const found = classes[0].members.filter(n => ts.isMethodDeclaration(n) && n.name.getText(tree) === name);
                    if (found.length !== 1) throw Error();
                    return found[0].getText(tree);
                });
                source = 'export function bind({initializeOtel,shutdownOtel,flushOtel,getDefaultOtelConfig,logger,cliState,'+
                    'startOtlpReceiverIfNeeded,stopOtlpReceiverIfNeeded,isOtlpReceiverStarted,isTracingEnabledForSuite,'+
                    'redteamProviderManager}){return new class {'+methods.join(' ')+'};}';
            }
            const result = ts.transpileModule(source,{reportDiagnostics:true,compilerOptions:{
                target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}});
            if (result.diagnostics.length) throw Error();
            return {format:'module',source:result.outputText,shortCircuit:true};
        }
        if (url.startsWith('file:///trial/packages/api-reference/src/features/operation-actions/icons/') && url.endsWith('.vue')) {
            const raw = fs.readFileSync(new URL(url),'utf8');
            const template = raw.split('<template>')[1].split('</template>')[0].trim();
            return {format:'module', shortCircuit:true, source:'export default {template:'+JSON.stringify(template)+'};'};
        }
        if (url.startsWith('file:///trial/') && url.endsWith('/package.json?metadata')) {
            const raw = fs.readFileSync(new URL(url), 'utf8');
            const data = JSON.parse(raw);
            if (typeof data.version !== 'string') throw Error();
            return {format:'module', shortCircuit:true, source:
                'const pkg = JSON.parse('+JSON.stringify(raw)+'); export default pkg; export const version=pkg.version;'};
        }
        if (cases[0].fixture.spawn_module && url === 'file:///trial/' + cases[0].fixture.spawn_module) {
            return {format:'module', shortCircuit:true, source:`
                export let calls = 0;
                let fixture;
                export function reset(value) { fixture = value; calls = 0; }
                function unexpected() { calls += 2; throw Error(); }
                export function spawnPnpm() {
                    if (fixture.spawn_status === undefined || ++calls !== 1) unexpected();
                    return fixture.spawn_status;
                }
                export function spawnPnpmWithOutput() {
                    if (!fixture.spawn_error || ++calls !== 1) unexpected();
                    throw Error(fixture.spawn_error);
                }
                export {unexpected as spawnPnpmRun, unexpected as spawnGitWithOutput};
            `};
        }
        if (url.startsWith('file:///trial/') && url.endsWith('.js') && fs.statSync(new URL(url)).size <= 256000) {
            const raw = fs.readFileSync(new URL(url), 'utf8');
            const json = /^const ([a-zA-Z_$][a-zA-Z0-9_$]*) = require[(](['"][.][/]([a-zA-Z0-9_-]+)[.]json['"])[)];?$/;
            if (json.test(raw.split(String.fromCharCode(10),1)[0]) && /^export function /m.test(raw)) {
                const source = raw.replace(new RegExp(json.source,'m'),"import $1 from $2 with { type: 'json' };");
                return {format:'module',shortCircuit:true,source};
            }
        }
        const style = url.split('?')[0] === 'file:///trial/packages/@react-spectrum/s2/style/style-macro.ts';
        const code = raw => url.split('?')[0] === 'file:///trial/packages/@react-spectrum/s2/style/tokens.ts'
            ? raw.replace(/^import [*] as originalTokens from '(?:[.]|@adobe[/]spectrum-tokens[/]dist[/]json)[/]variables[.]json';$/m,
                          line => line.replace('* as originalTokens', 'originalTokens')) : raw;
        const prefix = style && !useCommonJS(url) ? 'const __dirname = import.meta.dirname;' : versionPrefix(url);
        const cjs = useCommonJS(url);
        if (!cjs && (!url.startsWith('file:///trial/') || !url.endsWith('.ts?compile'))) {
            const result = next(url, context);
            if (result.source && url.endsWith('/style/tokens.ts')) return {...result, source:code(result.source.toString())};
            if (!prefix || !result.source || (!style && !result.source.toString().includes('import.meta.env'))) return result;
            return {...result, source:prefix+result.source.toString()};
        }
        const ts = require(compiler);
        const {outputText, diagnostics} = ts.transpileModule(code(fs.readFileSync(new URL(url), 'utf8')), {
            reportDiagnostics: true,
            compilerOptions: {target: ts.ScriptTarget.ES2022, module: cjs ? ts.ModuleKind.CommonJS : ts.ModuleKind.ESNext,
                              ...(cjs ? {esModuleInterop:true} : {})}
        });
        if (diagnostics.some(d => d.category === ts.DiagnosticCategory.Error)) throw Error();
        return {format:cjs ? 'commonjs' : 'module', source:prefix+outputText, shortCircuit:true};
    },
    resolve(spec, context, nextResolve) {
        if (cases[0].fixture.block_bun_spawn && (spec === blockedBun ||
            (spec === 'bun' && context.parentURL === 'file:///trial/src/agy-runner.ts')))
            return {url:blockedBun,shortCircuit:true};
        if (spec === 'pdfjs-lib' && cases[0].fixture.shared_util &&
            ['file:///trial/web/pdf_history.js','file:///trial/web/event_utils.js'].includes(context.parentURL))
            return nextResolve('file:///trial/src/shared/util.js', context);
        const registration = registrations.get(context.parentURL);
        if (registration && registration.name === spec)
            return nextResolve(registration.source, context);
        const next = (path, ctx) => {
            const result = nextResolve(path, ctx);
            if ((context.parentURL?.endsWith('.ts?compile') || ['other-config','test-id'].includes(cases[0].fixture.profile)) && result.url.startsWith('file:///trial/') &&
                result.url.endsWith('.ts')) return {...result, url:result.url+'?compile'};
            if (!Array.from(context.conditions).includes('require') &&
                result.url.startsWith('file:///trial/') && result.url.endsWith('/package.json')
                && context.parentURL?.split('?')[0].endsWith('.ts') && (!context.importAttributes?.type || context.importAttributes.type === 'json'))
                return typeof JSON.parse(fs.readFileSync(new URL(result.url), 'utf8'))?.version === 'string'
                    ? {...result, url:result.url+'?metadata', importAttributes:{}} : {...result, importAttributes:{type:'json'}};
            if ((result.url.startsWith('file:///trial/') ||
                 (result.url.startsWith('file:///node_modules/@adobe/spectrum-tokens/') &&
                  context.parentURL?.startsWith('file:///trial/packages/@react-spectrum/s2/style/'))) && result.url.endsWith('.json') &&
                context.parentURL?.split('?')[0].endsWith('.ts') && !context.importAttributes?.type)
                return {...result, importAttributes:{type:'json'}};
            return result;
        };
        try { return next(spec, context); }
        catch (err) {
            if (['ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_PACKAGE_PATH_NOT_EXPORTED'].includes(err.code)
                && context.parentURL?.startsWith('file:///trial/') && !spec.startsWith('.')
                && !spec.includes('..') && /^(?:[$]lib[/])?[@a-zA-Z0-9_./-]+$/.test(spec)) {
                const from = Object.keys(aliases).sort((a,b) => b.length-a.length).find(p => context.parentURL.startsWith('file:///trial/'+p));
                const name = from && Object.keys(aliases[from]).find(n => spec === n || spec.startsWith(n+'/'));
                if (name) {
                    const [prefix, main] = aliases[from][name];
                    const suffix = spec.slice(name.length+1).replace(/^lib[/]/,'');
                    if (name === '@' && prefix === 'packages/api-reference/' &&
                        /^features[/]operation-actions[/]icons[/][A-Za-z]+Icon[.]vue$/.test(suffix))
                        return next('/trial/'+prefix+'src/'+suffix, context);
                    const options = suffix ? ['src/'+suffix+'.ts','src/index-'+suffix+'.ts','src/'+suffix+'/index.ts','src/submodules/'+suffix+'/index.ts']
                        : [main];
                    const paths = prefix === 'src/' && suffix ? options.map(p => p.slice(4)) : options;
                    const files = paths.map(p => '/trial/'+prefix+p).filter(p => fs.statSync(p, {throwIfNoEntry:false})?.isFile());
                    if (files.length === 1) return next(files[0], context);
                }
            }
            if (!['ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_UNSUPPORTED_DIR_IMPORT'].includes(err.code) ||
                !(spec === '.' || spec === '..' || spec.startsWith('./') || spec.startsWith('../')) ||
                !context.parentURL?.startsWith('file:///trial/')) throw err;
            const parent = context.parentURL.split('?')[0];
            const ts = parent.endsWith('.ts');
            if (!ts && (!parent.endsWith('.js') || spec.split('/').at(-1).includes('.'))) throw err;
            const base = new URL(spec, context.parentURL);
            if (cases[0].fixture.sdk_internal && base.href.startsWith('file:///trial/packages/aws-sdk/src/internal/'))
                base.pathname = base.pathname.replace('/trial/packages/aws-sdk/src/internal/', '/trial/src/internal/');
            if (!base.href.startsWith('file:///trial/') || base.search || base.hash) throw err;
            const ext = ts ? '.ts' : '.js';
            const options = ts && spec.endsWith('.js') ? [base.href.slice(0,-3)+'.ts'] :
                [base.href+ext, base.href.replace(/[/]$/, '')+'/index'+ext];
            if (['other-config','test-id'].includes(cases[0].fixture.profile))
                options.push(base.href+(ts ? '.js' : '.ts'));
            const found = options.filter(u => fs.statSync(new URL(u), {throwIfNoEntry:false})?.isFile());
            if (found.length === 2 && ts && cases[0].fixture.sdk_bundler && base.href.startsWith('file:///trial/src/'))
                return next(found[0], context);
            if (found.length !== 1) throw err;
            return next(useCommonJS(parent) ? new URL(found[0]).pathname : found[0], context);
        }
    }
});
function valid(x, depth=0, structuralMap=false) {
    if (depth > 5) return false;
    if (x === null || typeof x === 'boolean' || Number.isSafeInteger(x) || typeof x === 'string') return true;
    if (typeof x !== 'object' || 'toJSON' in x) return false;
    if (Array.isArray(x)) {
        return x.length <= 32 && Object.keys(x).length === x.length &&
            Array.from(x).every(v => valid(v, depth+1, structuralMap));
    }
    const proto = Object.getPrototypeOf(x);
    return (proto === Object.prototype || (structuralMap && proto === null)) && Reflect.ownKeys(x).length <= 32 &&
        Reflect.ownKeys(x).every(k => typeof k === 'string' && Object.hasOwn(x,k) &&
            Object.getOwnPropertyDescriptor(x,k).enumerable && valid(x[k], depth+1, structuralMap));
}
(async () => {
    const values = [];
    for (const c of cases) {
        let restore;
        const cleanup = [];
        const saved = new Map();
        const originalArgs = process.argv;
        if (c.fixture.argv1) process.argv = [originalArgs[0], c.fixture.argv1, ...originalArgs.slice(2)];
        try {
            if (typeof c.userAgent === 'string') {
                const original = Object.getOwnPropertyDescriptor(navigator,'userAgent');
                Object.defineProperty(navigator,'userAgent',{configurable:true,value:c.userAgent});
                restore = () => original ? Object.defineProperty(navigator,'userAgent',original) : delete navigator.userAgent;
            }
            if (c.fixture.pdf_library) {
                if ('PDFJSDev' in globalThis) throw Error();
                const event = c.fixture.shared_util ? require('node:crypto').randomUUID() : null;
                globalThis.PDFJSDev = Object.freeze({eval(key) {
                    if (event && key === 'INTERNAL_EVT') return event;
                    throw Error();
                }, test(flag) {
                    if (flag === 'LIB' || flag === 'GENERIC') return true;
                    if (c.fixture.shared_util && flag === 'SKIP_BABEL') return true;
                    if (c.fixture.shared_util && ['WORKER_THREAD','TESTING'].includes(flag)) return false;
                    if (flag === 'MOZCENTRAL') return false;
                    throw Error();
                }});
                cleanup.push(() => delete globalThis.PDFJSDev);
            }
            if (c.fixture.profile?.startsWith('browser-')) {
                const href = 'https://local.example.invalid/';
                globalThis.window = {location:{href}};
                globalThis.document = {baseURI:c.fixture.profile === 'browser-base' ?
                    'https://other.example.invalid/nested/' : href};
                cleanup.push(()=>{delete globalThis.window;delete globalThis.document;});
            }
            let spawn;
            if (c.fixture.spawn_module) {
                if (!registerHooks) throw Error();
                spawn = await import('/trial/' + c.fixture.spawn_module);
                spawn.reset(c.fixture);
            }
            const coverage = c.fixture.tracked && coverageCommands(c, cleanup);
            if (c.fixture.vite_lexer) {
                await import('/trial/packages/vite/src/node/index.ts');
                const lexer = await import('/trial/packages/vite/src/node/es-module-lexer.ts');
                await lexer.initEsModuleLexer();
            }
            if (c.fixture.env?.PROMPTFOO_CONFIG_DIR) {
                saved.set('PROMPTFOO_CONFIG_DIR', process.env.PROMPTFOO_CONFIG_DIR);
                process.env.PROMPTFOO_CONFIG_DIR = '/tmp';
            }
            const override = (object, key, value) => {
                const descriptor = Object.getOwnPropertyDescriptor(object, key);
                Object.defineProperty(object, key, {configurable:true, writable:true, value});
                cleanup.push(() => descriptor ? Object.defineProperty(object,key,descriptor) : delete object[key]);
            };
            let element;
            if (c.fixture.component_dom) {
                const {Window} = require('/opt/dom/node_modules/happy-dom');
                const window = new Window({settings:{disableJavaScriptEvaluation:true,
                    disableJavaScriptFileLoading:true,disableCSSFileLoading:true,disableIframePageLoading:true}});
                cleanup.push(() => window.close());
                element = window.Element;
                for (const key of ['window','document','HTMLElement','Element','Node','CustomEvent','MutationObserver'])
                    override(globalThis,key,window[key]);
            }
            if (c.fixture.indexed_db) {
                const db = require('/node_modules/fake-indexeddb');
                override(globalThis,'indexedDB',new db.IDBFactory());
                override(globalThis,'IDBKeyRange',db.IDBKeyRange);
            }
            let mod;
            if (['other-config','test-id'].includes(c.fixture.profile)) mod = await import('/trial/'+c.source+'?compile');
            else if (c.fixture.store_writes || entries.includes(c.source) || ['tsconfig_src','tsconfig_root','tsconfig_tilde'].includes(c.fixture.environment_profile))
                mod = await bundleTypescript(c.source);
            else try {
                mod = useCommonJS('file:///trial/'+c.source) ? require('/trial/'+c.source) : await import('/trial/' + c.source);
            }
            catch (err) {
                if (!(err instanceof SyntaxError || err.code === 'ERR_MODULE_NOT_FOUND') ||
                    !c.source.endsWith('.ts') || !registerHooks || !fs.existsSync(compiler)) throw err;
                mod = await import('/trial/' + c.source + '?compile');
            }
            if (c.fixture.a11y) {
                const plugin = await bundleTypescript('src/plugins/a11y.ts');
                mod.extend([plugin.default]);
            }
            if (c.fixture.node_backend) {
                const backend = await import('/trial/' + c.fixture.node_backend);
                mod.setBigIntegerBackend(backend.nodeBackend);
            }
            if (c.fixture.local_plugins) {
                const [first, second, prefix, option] = c.fixture.local_plugins;
                mod.default.extend((o, cls, factory) => {
                    cls.prototype.newApi = () => first;
                    factory.newFunc = () => second;
                });
                mod.default.extend((o, cls) => {
                    cls.prototype.newApiWithConfig = () => prefix + (o || '');
                }, option);
            }
            if (c.locale) {
                const name = JSON.parse(fs.readFileSync('/trial/package.json', 'utf8')).name;
                const url = 'file:///trial/'+c.locale.path;
                registrations.set(url, {name, source:'file:///trial/'+c.source});
                await import(url);
                for (const path of c.locale.plugins) {
                    const plugin = await import('file:///trial/'+path);
                    mod.default.extend(plugin.default);
                }
            }
            for (const [key, value] of Object.entries(c.fixture.env ?? {})) {
                if (!saved.has(key)) saved.set(key, process.env[key]);
                if (value === null) delete process.env[key];
                else process.env[key] = value;
            }
            for (const [key, version] of Object.entries(c.fixture.versions ?? {})) {
                override(process.versions, key, version);
            }
            if (c.fixture.records) {
                mod.resetMentionRegistry();
                if (c.fixture.registry_clock) {
                    const now = Date.parse(c.fixture.registry_clock);
                    override(Date,'now',() => now);
                }
                for (const [method,...args] of c.fixture.records) {
                    if (!['recordSender','recordMention'].includes(method)) throw Error();
                    mod[method](...args);
                }
            }
            if (c.fixture.turns) {
                mod.resetAllBotLoops();
                for (const [chat, later] of c.fixture.turns)
                    mod.noteBotTurnAndCheck(chat,undefined,c.fixture.origin+(later ? mod.BOT_LOOP_IDLE_RESET_MS+1 : 0));
            }
            if (c.fixture.path_platform)
                override(process,'platform',c.fixture.path_platform === 'win32' ? 'win32' : 'linux');
            if (c.fixture.text_nodes) {
                const {window} = new (require('/node_modules/jsdom').JSDOM)('<!doctype html><body></body>');
                cleanup.push(() => window.close());
                for (const key of ['window','document','NodeFilter','Node']) override(globalThis,key,window[key]);
                window.HTMLElement.prototype.scrollIntoView = () => {};
                for (const [text, tag, visible] of c.fixture.text_nodes) {
                    const el = window.document.createElement(tag);
                    el.textContent = text;
                    el.checkVisibility = () => visible;
                    window.document.body.appendChild(el);
                }
                for (let n = 0; n < c.fixture.previous_searches; ++n) (0, mod[c.name])(...c.args);
            }
            if (c.fixture.storage_writes) {
                const storage = new Map();
                override(globalThis, 'localStorage', {
                    getItem: key => storage.get(key) ?? null,
                    setItem: (key, value) => { storage.set(key, value); },
                    removeItem: key => { storage.delete(key); },
                    clear: () => storage.clear()
                });
                if (c.fixture.binding) {
                    const [invalid, code, syncedAt] = c.fixture.binding;
                    let step = 0;
                    override(globalThis, 'fetch', async (url, options) => {
                        const path = new URL(url).pathname + new URL(url).search;
                        if (++step === 1 && path === '/api/chong-code/check?code='+code)
                            return Response.json({exists:true, available:false});
                        if (step === 2 && path === '/api/chong-code/'+code+'/sync' && options?.method === 'POST')
                            return Response.json({code, syncedAt, items:[]});
                        step = -100;
                        throw Error();
                    });
                    await mod.bindExistingChongCode(invalid);
                    if (step) throw Error();
                    await mod.bindExistingChongCode(code);
                    if (step !== 2) throw Error();
                }
                for (const [method, ...args] of c.fixture.storage_writes) {
                    if (!['toggleMark','removeMark','setChongCode','clearChongCode','saveLocale'].includes(method))
                        throw Error();
                    (0, mod[method])(...args);
                }
            }
            let fetches = 0;
            if (c.fixture.offline_body) override(globalThis, 'fetch', async (input, init) => {
                const url = input instanceof Request ? input.url : String(input);
                const method = init?.method ?? (input instanceof Request ? input.method : 'GET');
                if (++fetches !== 1 || method !== 'GET' || !/^https:\\/\\/api[.]pwnedpasswords[.]com\\/range\\/[A-F0-9]{5}$/.test(url))
                    throw Error();
                return new Response(c.fixture.offline_body, {status:200});
            });
            if (c.fixture.parallelism) override(require('node:os'), 'availableParallelism', () => c.fixture.parallelism);
            if (c.fixture.width) {
                const width = c.fixture.width;
                override(process.stdout, 'columns', undefined);
                for (const [key, target] of [['process.stdout',process.stdout],['tty',require('node:tty')]]) {
                    override(target, 'getWindowSize', width[key] ? () => width[key] : undefined);
                }
            }
            if (c.fixture.runtime) {
                override(globalThis, c.fixture.runtime, c.fixture.runtime === 'navigator' ? {userAgent:'Cloudflare-Workers'} : {});
                override(globalThis, 'process', {versions:{node:c.fixture.node}});
            }
            if ('cookie_store' in c.fixture) {
                const rows = c.fixture.cookie_store;
                override(globalThis, 'cookieStore', rows === null ? undefined : {
                    get: async key => {
                        if (rows.length !== 1 || key !== rows[0][0]) throw Error();
                        return {name:key, value:rows[0][1]};
                    },
                    getAll: async () => rows.map(([name, value]) => ({name, value})),
                });
            }
            if ('cookie_stub' in c.fixture) {
                const cookie = c.fixture.cookie_stub;
                override(globalThis, 'document', cookie === null ? undefined : {cookie});
            }
            if (c.fixture.cookie_setup) {
                const {JSDOM} = require('/node_modules/jsdom');
                const {window} = new JSDOM('', {url:'https://local.example.invalid/'});
                cleanup.push(() => window.close());
                override(globalThis, 'document', window.document);
                for (const [op, key, value] of c.fixture.cookie_setup) {
                    if (op === 'raw') document.cookie = key;
                    else if (op === 'set') mod.set(key, value);
                    else throw Error();
                }
            }
            if (Object.hasOwn(c.fixture, 'stdin_tty'))
                override(process.stdin, 'isTTY', c.fixture.stdin_tty ?? undefined);
            if (c.fixture.document) {
                const {JSDOM} = require('/node_modules/jsdom');
                const {window} = new JSDOM('');
                cleanup.push(() => window.close());
                override(globalThis, 'window', window);
                override(globalThis, 'document', window.document);
                override(globalThis, 'CSS', {escape:require('/node_modules/css.escape')});
                let meta;
                for (const [op, text] of c.fixture.document) {
                    if (op === 'create') meta = document.createElement('meta');
                    else if (op === 'append') document.head.appendChild(meta);
                    else if (op === 'remove') meta.remove();
                    else if (op === 'global') override(globalThis, '__webpack_nonce__', text);
                    else if (op === 'read') mod.getNonce();
                    else if (op === 'reset') mod.resetNonceCache();
                    else if (op === 'nonce') meta.nonce = text;
                    else meta.setAttribute(op, text);
                }
            }
            if (c.fixture.window) {
                if ('window' in globalThis) throw Error();
                globalThis.window = {document: {}};
            }
            const p = c.fixture.profile;
            let checked;
            if (c.fixture.azure) {
                const mocks = packageMocks(p,override);
                (await import('/trial/eng/tools/ci-runner/src/spawn.js')).bind(mocks.take);
                checked = mocks.verify;
            }
            if (p === 'runtime-info' || p === 'runtime-error') {
                const info = require('/trial/lib/shared/runtime-info.js');
                let calls = 0;
                override(info,'environment',()=>{calls++; if (p === 'runtime-error') throw Error('There was an error!');});
                checked = ()=>calls===1;
            }
            if (['ios-old','ios-new','desktop','desktop-css'].includes(p)) {
                override(globalThis,'navigator',{userAgent:p.startsWith('ios-') ?
                    'Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X)' : 'Mozilla/5.0'});
                if (p === 'ios-new' || p === 'desktop-css')
                    override(globalThis,'CSS',{supports:q=>q==='overflow-anchor: auto'});
                mod._resetIOSDetectionForTests();
            }
            if (p?.startsWith('loader-') || p?.startsWith('report-')) {
                const report = {excludeNetwork:false,getReport:()=>({header:p==='report-glibc'?{glibcVersionRuntime:'2.39'}:{}})};
                override(process,'platform','linux');
                override(process,'report',p.startsWith('loader-')?undefined:report);
                if (p.startsWith('loader-')) {
                    const sync = require('node:module').syncBuiltinESMExports;
                    const original = fs.readdirSync;
                    let calls = 0;
                    cleanup.push(sync);
                    override(fs,'readdirSync',(path,...rest)=>{
                        if (path !== '/lib') return original(path,...rest);
                        calls++;
                        return [p==='loader-musl'?'ld-musl-x86_64.so.1':'libc.so.6'];
                    });
                    sync();
                    checked = ()=>calls===1;
                } else checked = ()=>!report.excludeNetwork;
            }

            if (['open','queue','wal'].includes(p)) {
                const db = await mod.getDb();
                const insert = 'INSERT INTO writes DEFAULT VALUES';
                if (p === 'queue') {
                    await db.run('CREATE TABLE writes (id INTEGER PRIMARY KEY)');
                    const {EventEmitter,once} = require('node:events');
                    const gate = new EventEmitter();
                    const started = once(gate,'started');
                    const assert = require('node:assert/strict');
                    const transaction = db.transaction(async tx => {
                        await tx.run('INSERT INTO writes VALUES (1)');
                        await assert.rejects(db.run('INSERT INTO writes VALUES (9)').execute(),
                            err => /transaction handle/.test(String(err.cause)));
                        gate.emit('started');
                        await once(gate,'release');
                        await assert.rejects(mod.closeDb(), /inside a transaction/);
                        await tx.run('INSERT INTO writes VALUES (2)');
                    });
                    await Promise.race([started,transaction]);
                    const pending = [transaction,db.run('INSERT INTO writes VALUES (3)').execute(),mod.closeDb(),mod.closeDb()];
                    try {
                        await assert.rejects(mod.getDb(), /closing/);
                        await assert.rejects(db.run('INSERT INTO writes VALUES (4)').execute(),
                            err => /closing/.test(String(err.cause)));
                        await assert.rejects(db.transaction(async () => {}), /closing/);
                    } finally {
                        gate.emit('release');
                    }
                    await Promise.all(pending);
                } else if (p === 'wal') {
                    const {createClient} = await import('@libsql/client/node');
                    const file = mod.getDbPath();
                    const other = createClient({url:require('node:url').pathToFileURL(file).href});
                    cleanup.push(() => other.close());
                    await db.run('PRAGMA wal_autocheckpoint = 0');
                    await db.run('CREATE TABLE writes (id INTEGER PRIMARY KEY)');
                    await db.run(insert);
                    if (!fs.statSync(file+'-wal').size) throw Error();
                    const tx = await other.transaction('write');
                    await db.run('PRAGMA busy_timeout = 0');
                    const release = require('node:timers/promises').setTimeout(300).then(() => tx.rollback());
                    await Promise.all([release,db.run(insert).execute(),mod.closeDb()]);
                }
            }
            if (['author-route','email-route'].includes(p)) {
                const update = p === 'author-route';
                const {bind} = await import('/trial/src/server/routes/'+(update?'eval':'user')+'.ts');
                const id = 'eval-2025-01-01T00:00:00';
                let saves = 0;
                const record = {id, save:async () => {saves++;}};
                const handler = bind({...mod, z:require('zod').z,
                    Eval:{findById:async key => key === id ? record : undefined},
                    ...(await import('/trial/src/types/api/'+(update?'eval':'user')+'.ts')),
                    ...(await import('/trial/src/server/utils/errors.ts'))});
                mod.setUserEmail(update ? '' : 'old@example.com');
                for (const body of update ? [{author:'first@example.com'},{author:'second@example.com'}] : [{}]) {
                    const res = {code:200,status(code){this.code=code;return this;},json(data){this.body=data;}};
                    await handler({params:{id},body},res);
                    if (!res.body || res.code !== (update ? 200 : 400) || (update && record.author !== body.author)) throw Error();
                }
                if (saves !== (update ? 2 : 0)) throw Error();
            }
            if (p?.startsWith('trace-')) {
                const {bind} = await import('/trial/src/evaluator/engine.ts');
                const controller = new AbortController();
                const config = {enabled:true,localExport:true,serviceName:'other',debug:false};
                if (p === 'trace-failure') mod.initializeOtel(config);
                let entered = false, ran = false, closed = false, initialized = false;
                const failure = Error('startup failed');
                const evaluator = bind({...mod,logger:{debug(){}},cliState:{},redteamProviderManager:{setRateLimitRegistry(){}},
                    getDefaultOtelConfig:()=>config,isTracingEnabledForSuite:s=>s.tracing.enabled,
                    isOtlpReceiverStarted:()=>false,stopOtlpReceiverIfNeeded:async()=>{},
                    startOtlpReceiverIfNeeded:async()=>{
                        entered = true;
                        if (p === 'trace-failure') throw failure;
                        if (p === 'trace-abort') {
                            queueMicrotask(()=>controller.abort());
                            return new Promise(()=>{});
                        }
                        return true;
                    }});
                Object.assign(evaluator,{testSuite:{providers:[],tracing:{enabled:true}},store:{id:'local',persisted:true},
                    fileWriters:[{close:async()=>{closed=true;}}],
                    _runEvaluation:async()=>{ran=true;initialized=mod.isOtelInitialized();}});
                let error;
                try {await evaluator.evaluateWithResources({providerAbortSignal:controller.signal});}
                catch (err) {error=err;}
                if (!entered || !closed || ran !== (p === 'trace-run') || (ran && !initialized) ||
                    error !== (p === 'trace-failure' ? failure : controller.signal.reason)) throw Error();
            }
            if (p === 'no-process') override(globalThis,'process',undefined);
            if (p === 'other-config') mod.configure({other:123});
            if (p === 'test-id') mod.configure({testIdAttribute:'new-id'});
            if (['inherited-proxy','own-proxy','parent-bypass'].includes(p))
                override(Object.prototype,'http_proxy','http://inherited.local:1');
            if (p === 'inherited-proxy') {
                override(Object.prototype,'HTTPS_PROXY','http://inherited.local:2');
                override(Object.prototype,'all_proxy','http://inherited.local:3');
            }
            if (p === 'own-bypass') override(Object.prototype,'no_proxy','*');
            if (p === 'parent-bypass') override(Object.prototype,'NO_PROXY','*');
            if (['parent-proxy','parent-bypass'].includes(p))
                override(process,'env',Object.create({HTTP_PROXY:'http://proxy.local:8080'}));
            if (['spanish','unsupported','fallback','spanish-fallback'].includes(p)) {
                const url = 'file:///trial/src/locale/es.js';
                registrations.set(url, {name:'dayjs', source:'file:///trial/'+c.source});
                const es = (await import(url)).default;
                const unsupported = 'not_supported_locale_string';
                if (p === 'spanish') mod.default.locale(es);
                else {
                    mod.default.locale(unsupported);
                    if (p !== 'unsupported') mod.default.locale('es');
                    if (p === 'spanish-fallback') mod.default.locale(unsupported);
                }
                cleanup.push(() => mod.default.locale('en'));
            }
            if (['idle','verbose','restored'].includes(p)) {
                const {PassThrough} = require('node:stream');
                for (const key of ['stdin','stdout','stderr'])
                    override(process,key,Object.assign(new PassThrough(),{isTTY:true}));
                const input = process.stdin;
                input.isRaw = false;
                input.setRawMode = on => {input.isRaw = on;};
                mod.setLogLevel('info');
                const api = await import('/trial/src/util/verboseToggle.ts');
                const options = {onInterrupt:()=>{}};
                cleanup.push(api.initVerboseToggle(options));
                api.initVerboseToggle(options);
                if (!api.isVerboseToggleActive()) throw Error();
                input.write('x');
                if (p !== 'idle') input.write('v');
                if (p === 'restored') input.write('V');
            }
            if (c.fixture.csv_suite) {
                const state = (await import('/trial/src/cliState.ts')).default;
                const old = state.config;
                state.config = {env:{PROMPTFOO_CSV_DELIMITER:c.fixture.csv_suite}};
                cleanup.push(() => {state.config = old;});
            }
            if (c.fixture.layers) {
                const api = await import('/trial/src/envOverrides.ts');
                api.setEnvOverridesProvider(layer => c.fixture.layers[layer], {providerLayer:true});
                cleanup.push(() => api.setEnvOverridesProvider(undefined));
            }
            if (c.fixture.namespace !== undefined) {
                mod.enable(c.fixture.namespace);
                if (c.fixture.disabled) mod.disable();
            }
            if (c.fixture.intercept) {
                const [path, method, key, value] = c.fixture.intercept;
                const api = await import('/trial/' + path);
                api.externalDataInterceptor[method](key, value);
            }
            if (c.fixture.store_writes) {
                const store = mod.default;
                if (c.fixture.indexed_db) {
                    store.isFake(false);
                    store.config("store2", "store");
                    await store.clear();
                    if (store.isFake()) throw Error();
                } else store.clearAll();
                for (const args of c.fixture.store_writes) {
                    if (args[2] === 'increment') await store(args[0], n => (n ?? 0) + args[1]);
                    else await store(...args);
                }
            }
            const receiver = c.setup?.receiver ? mod.default : undefined;
            if (c.setup) {
                const setup = c.setup.receiver ? receiver[c.setup.name](...c.setup.args) :
                    (0, mod[c.setup.name])(...c.setup.args);
                if (setup && typeof setup.then === 'function') throw Error();
            }
            for (const key of c.setup?.snapshots ?? []) {
                if (!Array.isArray(receiver[key])) throw Error();
                [...receiver[key]];
            }
            if (c.required && mod.default && Object.hasOwn(mod.default, c.name)) mod = mod.default;
            const exported = mod.default && require.cache['/trial/'+c.source]?.exports === mod.default
                && (c.object_method || (typeof mod.default === 'function' && !Object.hasOwn(mod,c.name)))
                && Object.hasOwn(mod.default, c.name) ? mod.default : null;
            if (exported) mod = exported;
            let scoped;
            if (c.fixture.env_rows) scoped = () => {
                let previous, result;
                for (const row of c.fixture.env_rows) {
                    for (const [key, value] of Object.entries(row)) {
                        if (!saved.has(key)) saved.set(key, process.env[key]);
                        if (value === null) delete process.env[key];
                        else process.env[key] = value;
                    }
                    result = (0, mod[c.name])(...c.args);
                    const flag = c.steps.length ? Object.getOwnPropertyDescriptor(result,c.steps[0][1])?.value : result;
                    if (typeof flag !== 'boolean' || (previous !== undefined && previous !== flag)) throw Error();
                    previous = flag;
                }
                return result;
            };
            if (['file','empty','template','previous','previous-path'].includes(p)) {
                const state = (await import('/trial/src/cliState.ts')).default;
                if (p.startsWith('previous')) {
                    const old = state.config;
                    state.config = {env:{OPENAI_API_KEY:p === 'previous' ? 'previous-key' : 'previous.json'}};
                    cleanup.push(() => {state.config = old;});
                } else {
                    const suite = p === 'empty' ? {OPENAI_API_KEY:''} :
                        p === 'template' ? {PROMPTFOO_DISABLE_TEMPLATE_ENV_VARS:'true'} : undefined;
                    scoped = () => state.withEnvFileOverrides({OPENAI_API_KEY:'file-key'},
                        () => state.withEnv(suite, () => (0, mod[c.name])(...c.args)));
                }
            }
            const raw = scoped ? scoped() : c.fixture.provider_retries !== undefined ? await providerContext(c, mod[c.name]) :
                c.construct ? new mod[c.name](...c.args) : exported ? exported[c.name](...c.args) :
                c.setup?.receiver ? receiver[c.name](...c.args) : (0, mod[c.name])(...c.args);
            let value = c.awaited ? await raw : raw;
            if (c.fixture.block_bun_spawn && (await import(blockedBun)).attempted) throw Error();
            if (c.fixture.offline_body && fetches !== 1) throw Error();
            if (coverage && !coverage()) throw Error();
            if (checked && !checked()) throw Error();
            if (spawn && spawn.calls !== 1) throw Error();
            for (const [kind, key, args] of c.steps) {
                if (kind === 'method') value = value[key](...args);
                else {
                    const prop = Object.getOwnPropertyDescriptor(value, key);
                    if (prop && Object.hasOwn(prop, 'value')) value = prop.value;
                    else if (!prop && element && kind === 'attribute' && key === 'className' &&
                        value instanceof element) value = value.className;
                    else if (!prop && kind === 'attribute' && c.source === 'index.js' && c.name === 'default' &&
                        c.steps.length === 1 && c.args.length === 1 && c.args[0] !== null &&
                        Object.getPrototypeOf(c.args[0]) === Object.prototype && Object.hasOwn(c.args[0],key) &&
                        /^[a-zA-Z][a-zA-Z0-9]{0,63}$/.test(key) && !(key in Object.prototype) &&
                        require('node:util').types.isProxy(value)) value = Reflect.get(value,key);
                    else if (!prop && kind === 'attribute' && key === 'hostname' &&
                        Object.getPrototypeOf(value) === urlPrototype) value = readHostname(value);
                    else if (!prop && key === 'length' && ArrayBuffer.isView(value)) {
                        const proto = Object.getPrototypeOf(Uint8Array.prototype);
                        value = Object.getOwnPropertyDescriptor(proto, 'length').get.call(value);
                    } else if (!prop && c.construct && kind === 'attribute' &&
                        Object.getPrototypeOf(raw) === mod[c.name].prototype) {
                        let proto = Object.getPrototypeOf(value);
                        let descriptor;
                        for (let depth=0; depth<2 && proto && proto !== Object.prototype; depth++) {
                            descriptor = Object.getOwnPropertyDescriptor(proto, key);
                            if (descriptor) break;
                            proto = Object.getPrototypeOf(proto);
                        }
                        if (!descriptor?.get) throw Error();
                        value = descriptor.get.call(value);
                    } else throw Error();
                }
            }
            if (c.predicate) {
                if (require('node:util').types.isPromise(value)) throw Error();
                value = Boolean(value);
            }
            if (c.structural_map && c.name === 'cleanEnv' && ['src/index.ts','src/index.js'].includes(c.source) &&
                c.args.length === 2 && Object.keys(c.args[0]).length === 1 && Object.keys(c.args[1]).length === 0 &&
                ['production','development','test'].includes(c.args[0].NODE_ENV) &&
                value && Object.isFrozen(value) && Reflect.ownKeys(value).length === 5 &&
                [null,Object.prototype].includes(Object.getPrototypeOf(value)) && !('toJSON' in value)) {
                const flags = ['isProduction','isProd','isDevelopment','isDev','isTest'];
                for (const key of flags) {
                    const field = Object.getOwnPropertyDescriptor(value,key);
                    if (!field || field.enumerable || typeof field.value !== 'boolean') throw Error();
                }
                // Structural equality compares enumerable keys only. No arbitrary getters.
                value = Object.fromEntries(Object.entries(value));
            }
            if (!valid(value,0,c.structural_map) || JSON.stringify(value).length > 1024) throw Error();
            values.push([value]);
        } catch (err) {
            const code = err?.code;
            values.push(['ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND'].includes(code) ? 'missing_module' :
                code === 'ENOENT' ? 'missing_file' : 'runtime_error');
        } finally {
            for (const [key, value] of saved) {
                if (value === undefined) delete process.env[key];
                else process.env[key] = value;
            }
            for (const undo of cleanup.reverse()) undo();
            if (c.fixture.window) delete globalThis.window;
            if (c.fixture.argv1) process.argv = originalArgs;
            if (restore) restore();
        }
    }
    emitResults(JSON.stringify(values));
})();
"""


def worker_input(runtime):
    """由標準輸入傳遞工作程序，避免超過 Windows 命令列長度。
    Pass the worker over stdin to avoid the Windows command line limit."""
    if runtime == "python":
        return ["python", "-IB", "-"], _PYTHON
    return ["node", "--experimental-transform-types", "--input-type=commonjs", "-"], _NODE


def observe(root, image, runtime, count):
    """容器只讀掛載原始碼和引數。期望值留在主機，程序輸出限量且不寫入報告。
    Mount only sources and arguments read-only. Keep expectations outside and never report raw process output."""
    worker, source = worker_input(runtime)
    command = ["docker", "run", "-i", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", "--user=65534:65534", "--tmpfs=/tmp:rw,noexec,nosuid,size=32m",
               "--memory=384m", "--memory-swap=384m", "--cpus=1", "--pids-limit=32", "--log-driver=none",
               "--mount", f"type=bind,source={root},target=/trial,readonly", "--workdir=/trial",
               "--entrypoint=/usr/bin/timeout", image, "-k", "1", "12", *worker]
    with tempfile.TemporaryFile() as stream:
        stream.write(source.encode("utf-8"))
        stream.seek(0)
        return worker_output(command, stream, count)


def worker_output(command, stream, count):
    with subprocess.Popen(command, stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        timer = threading.Timer(35, proc.kill)
        timer.start()
        try:
            raw = proc.stdout.read(65537)
            if len(raw) > 65536:
                proc.kill()
                return None
            if proc.wait() != 0:
                return None
        finally:
            timer.cancel()
    try:
        values = json.loads(raw, object_pairs_hook=unique)
        require(isinstance(values, list) and len(values) == count, "count")
        for v in values:
            if v in ("missing_module", "missing_file", "runtime_error", "process_exit"):
                continue
            require(isinstance(v, list) and len(v) == 1, "value")
            if v:
                require(len(json.dumps(v[0])) <= 8192, "size")
                json.dumps(v[0], allow_nan=False)
        return values
    except (ValueError, RecursionError):
        return None


def distribution(archive, files, pin=None):
    """只讀取小型套件宣告。動態版本須從另行核對的清單取得。
    Read small distribution declarations. Dynamic versions require a separately pinned record."""
    info = files.get("pyproject.toml")
    if not info or info.file_size > 65536:
        require(pin is None, "metadata")
        return None
    try:
        config = tomllib.loads(archive.read(info).decode())
        if (pin is not None and "project" not in config
                and config.get("build-system", {}).get("build-backend") == "setuptools.build_meta"
                and isinstance(config.get("tool", {}).get("setuptools_scm"), dict)
                and "setup.cfg" in files and files["setup.cfg"].file_size <= 65536):
            metadata = configparser.ConfigParser(interpolation=None)
            metadata.read_string(archive.read(files["setup.cfg"]).decode())
            require(not metadata.defaults() and not metadata.has_option("metadata", "version"), "metadata")
            project = {"name": metadata["metadata"]["name"], "dynamic": ["version"]}
        else:
            project = config["project"]
        name = project["name"]
        version = project.get("version")
        generated = None
        if pin is not None:
            require(pin["name"] == name and version is None and "version" in project["dynamic"], "metadata")
            version = pin["version"]
            tools = config.get("tool", {})
            scm = tools.get("setuptools_scm", {})
            hooks = tools.get("hatch", {}).get("build", {}).get("hooks", {})
            declarations = [x for x in (scm.get("version_file"), scm.get("write_to"),
                                         hooks.get("vcs", {}).get("version-file")) if x is not None]
            require(len(declarations) <= 1, "metadata")
            generated = declarations[0] if declarations else None
            if generated is not None:
                require(re.fullmatch(r"(?:[A-Za-z_]\w*/)+_?version[.]py", generated)
                        and generated not in files and generated.rpartition("/")[0] + "/__init__.py" in files,
                        "metadata")
        themes = project.get("entry-points", {}).get("mkdocs.themes", {})
        theme = (name == "mkdocs" and themes.get("mkdocs") == "mkdocs.themes.mkdocs"
                 and "mkdocs/themes/mkdocs/__init__.py" in files)
        if theme and version is None and "version" in project.get("dynamic", []):
            source = config.get("tool", {}).get("hatch", {}).get("version", {}).get("path")
            if source == "mkdocs/__init__.py" and source in files and files[source].file_size <= 65536:
                module = ast.parse(archive.read(files[source]).decode())
                versions = [literal(n.value) for n in module.body if isinstance(n, ast.Assign)
                            and len(n.targets) == 1 and ast.unparse(n.targets[0]) == "__version__"]
                if len(versions) == 1:
                    version = versions[0]
        if version is None:
            return None
        require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", name)
                and re.fullmatch(r"[0-9][a-zA-Z0-9._+-]{0,95}", version), "metadata")
        return dict(name=name, version=version, generated=generated, **({"theme": True} if theme else {}))
    except (SyntaxError, ValueError, KeyError, AttributeError, TypeError, RecursionError, configparser.Error):
        require(pin is None, "metadata")
        return None


def stage_distribution(root, metadata):
    name, version = metadata["name"], metadata["version"]
    folder = root / (re.sub(r"[-_.]+", "_", name) + "-" + version + ".dist-info")
    folder.mkdir()
    (folder / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="ascii")
    if metadata.get("theme"):
        (folder / "entry_points.txt").write_text("[mkdocs.themes]\nmkdocs = mkdocs.themes.mkdocs\n", encoding="ascii")
    if metadata["generated"]:
        with (root / metadata["generated"]).open("x", encoding="ascii") as stream:
            stream.write(f"__version__ = version = {version!r}\n")


def image_python(image):
    """不掛載受測專案，先在指定的離線映像確認執行版本。
    Probe the offline image without mounting any project files."""
    require(re.fullmatch("sha256:[0-9a-f]{64}", image), "image")
    cmd = ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
           "--security-opt=no-new-privileges", "--user=65534:65534", "--pids-limit=16", "--memory=128m",
           "--memory-swap=128m", "--cpus=1", "--log-driver=none", "--entrypoint=/usr/bin/timeout",
           image, "-k", "1", "5", "python", "-ISB", "-c", "import sys; print(*sys.version_info[:2])"]
    try:
        result = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if result.returncode == 0 and re.fullmatch(rb"3 [0-9]{1,2}\n", result.stdout):
        return list(map(int, result.stdout.split()))
    return None


def version_skipped(case):
    version = case["python_version"]
    op, major, minor = case["skip_python"]
    require(op in ("<", ">=") and type(major) is int and major == 3 and type(minor) is int and 0 <= minor <= 99
            and isinstance(version, list) and len(version) == 2 and all(type(v) is int for v in version)
            and version[0] == 3 and 0 <= version[1] <= 99, "python_version")
    return (version < [major, minor]) == (op == "<")


def validate_alternates(routes, projects, images, overrides):
    """驗證每個專案的主要及替代版本。 Check the primary and alternate version declarations."""
    require(isinstance(routes, dict) and routes.keys() <= projects, "python_alternates")
    for key, route in routes.items():
        require(isinstance(route, dict) and route.keys() == {"primary", "version", "image"}
                and isinstance(route["image"], str) and re.fullmatch(r"sha256:[0-9a-f]{64}", route["image"])
                and route["image"] not in overrides.get(key, images), "python_image")
        for version in (route["primary"], route["version"]):
            require(isinstance(version, list) and len(version) == 2 and all(type(v) is int for v in version)
                    and version[0] == 3 and 0 <= version[1] <= 99, "python_version")
        require(route["primary"] != route["version"], "python_version")


def uses_alternate(case, route):
    if (not route or case["runtime"] != "python" or "skip_python" not in case
            or case.get("multiple_versions") or case.get("requires_authorization")):
        return False
    return (version_skipped(dict(case, python_version=route["primary"]))
            and not version_skipped(dict(case, python_version=route["version"])))


def setup_entry(archive, files, case, ordinal=0):
    """從封存檔計算前置設定的摘要。 Derive the pinned setup from the archive."""
    raw = archive.read(files[case["test"]])
    fixture = replay_setup.derive(case, raw.decode(), ordinal)
    profile = fixture.get("environment_profile")
    if "store_writes" in fixture:
        config = files.get("vite.config.ts")
        package = files.get("package.json")
        require(config and config.file_size <= 65536 and package and package.file_size <= 65536
                and "src/store2.ts" in files and json.loads(archive.read(package), object_pairs_hook=unique).get("name") == "store2"
                and b'entry: resolve(import.meta.dirname, "src/store2.ts"),' in archive.read(config), "store entry")
        version = json.loads(archive.read(package), object_pairs_hook=unique).get("version")
        require(isinstance(version, str) and re.fullmatch(r"[0-9][0-9A-Za-z.-]{0,48}", version)
                and b"__STORE2_VERSION__: JSON.stringify(pkg.version)," in archive.read(config), "store version")
        fixture["store_version"] = version
        fixture["store_config"] = hashlib.sha256(archive.read(config)).hexdigest()
    if "render_assets" in fixture:
        allowed = {"example.html": "<html>\n<head>\n</head>\n  <body>\n    <h1>Oh Hai!</h1>\n  </body>\n</html>",
                   "example.css": "body { font-size: 80px; }"}
        fixture["render_files"] = {}
        for name in fixture.pop("render_assets"):
            info = files.get("tests/fixtures/" + name)
            require(info and info.file_size <= 128, "render asset")
            content = archive.read(info).decode()
            require(content in (allowed[name], allowed[name] + "\n"), "static fixture")
            fixture["render_files"][name] = content
    if fixture.get("rds_mock"):
        conftest = files.get("tests/conftest.py")
        require(conftest and conftest.file_size <= 65536, "conftest")
        raw_setup = archive.read(conftest)
        replay_setup.verify_rds(raw_setup.decode())
        fixture["settings_sha256"] = hashlib.sha256(raw_setup).hexdigest()
    if "queue_name" in fixture or "redis_queue" in fixture or profile in ("django_admin", "django_redirect"):
        settings = files.get("tests/urls.py" if profile == "django_redirect" else "tests/settings.py")
        require(settings and settings.file_size <= 65536, "settings")
        content = archive.read(settings).decode()
        fixture["settings_sha256"] = hashlib.sha256(content.encode()).hexdigest()
        if "redis_queue" in fixture:
            name = fixture["redis_queue"]
            require("RQ_QUEUES = {" in content and "'default': {" in content and "'test': {" in content, "queues")
            if name == "test_serializer":
                require("'SERIALIZER': 'rq.serializers.JSONSerializer'" in content, "serializer")
            if name == "django-redis-cache":
                require("RQ_QUEUES['django-redis-cache'] = {'USE_REDIS_CACHE': 'django-redis-cache'}" in content, "cache")
        elif "queue_name" in fixture:
            fixture["queue_options"] = replay_setup.queue_options(content, fixture["queue_name"])
        else:
            replay_setup.verify_settings(content, profile)
    if fixture.get("agy_markdown"):
        asset = files.get("commands/agy.md")
        require(asset and asset.file_size <= 65536 and
                b'import agyCommandMarkdown from "../commands/agy.md";' in archive.read(files[case["source"]]).splitlines(),
                "markdown")
        fixture["agy_markdown"] = hashlib.sha256(archive.read(asset)).hexdigest()
    if fixture.get("environment_profile") in ("tsconfig_src", "tsconfig_root", "tsconfig_tilde"):
        config = files.get("tsconfig.json")
        require(config and config.file_size <= 65536, "tsconfig")
        options = json.loads(archive.read(config), object_pairs_hook=unique)["compilerOptions"]
        path = "./*" if fixture["environment_profile"] == "tsconfig_root" else "./src/*"
        alias = "~/*" if profile == "tsconfig_tilde" else "@/*"
        require(options.get("baseUrl", ".") in (".", "./") and options.get("paths") == {alias: [path]}, "alias")
    if fixture.get("a11y"):
        require("src/plugins/a11y.ts" in files, "a11y")
    return [hashlib.sha256(raw).hexdigest(), "setup-" + fingerprint(fixture)], fixture


def context_fixture(archive, files, case):
    profile = case["context"][1]
    if profile.startswith("setup-"):
        for ordinal in range(3 if case["name"] == "get_current_os" else 1):
            entry, fixture = setup_entry(archive, files, case, ordinal)
            if entry == case["context"]:
                return fixture
        raise ValueError("contexts")
    if case["name"] in _LIMITS:
        value = profile.removeprefix("limit-")
        return dict(env={_LIMITS[case["name"]][1]: None if value == "unset" else value})
    if profile in _PLATFORM_PROFILES:
        return dict(profile=profile, simulate=True)
    if case["name"] in ("isVersionPublished", "verifyPackages", "resolveTagToCommit"):
        require(case["source"] == "eng/tools/ci-runner/src/verifyPackages.js", "azure")
        return dict(profile=profile, azure=True)
    if profile == "pnpm-path":
        return dict(argv1="/Users/test/Library/pnpm/global/5/.pnpm/frog@1.0.0/node_modules/frog/bin.js",
                    env={"npm_config_user_agent": None, "npm_execpath": None})
    if profile == "worker-node":
        return dict(runtime="navigator", node="22.19.0")
    if case.get("module") in ("netplan_cli.cli.utils", "netplan_cli.cli.commands.try_command"):
        return dict(profile=profile, netplan=True)
    if profile in ("linux", "linux-force", "wsl", "wsl-disable"):
        value = {"linux-force": "1", "wsl-disable": "disable"}.get(profile)
        return dict(release="Microsoft-Standard" if profile.startswith("wsl") else "1",
                    env={"WATCHFILES_FORCE_POLLING": value} if value else {})
    if profile.startswith("permissions-"):
        return dict(env={"WATCHFILES_IGNORE_PERMISSION_DENIED": "1"} if profile == "permissions-ignore" else {})
    if case["name"] in ("_report_watched_file_changes", "_apply_config_change_invalidation"):
        module = ast.parse(archive.read(files[case["test"]]))
        defaults = invalidation_defaults(module)
        require(defaults, "invalidation")
        return dict(defaults, profile=profile)
    env = {
        "no-color": {"NO_COLOR": "1"}, "npm-proxy": {"npm_config_proxy": "http://npm.local:1"},
        "own-proxy": {"HTTP_PROXY": "http://proxy.local:8080"}, "own-bypass": {"HTTP_PROXY": "http://proxy.local:8080"},
        "native-node": {"VERCEL_NODE_EXEC_PATH": "/absolute/path/to/node", "VERCEL_VC_NATIVE": "1"},
        "ipv6-range": {"NO_PROXY": "fd00::/8"},
        "author": {"PROMPTFOO_AUTHOR": "explicit-test-author"},
    }.get(profile, {})
    if profile.startswith("trace-") or profile in ("open", "queue", "wal", "author-route", "email-route"):
        env = dict(PROMPTFOO_CONFIG_DIR="/tmp")
    if profile in ("share", "private"):
        env = dict(PROMPTFOO_CONFIG_DIR="/tmp", PROMPTFOO_DISABLE_SHARING="true" if profile == "private" else "false",
                   PROMPTFOO_API_KEY="share-token", PROMPTFOO_CLOUD_API_URL="https://cloud.example")
        if profile == "share":
            env["PROMPTFOO_CLOUD_AUTH_HEADER"] = "X-Cloud-Key"
    if profile == "provider":
        return dict(env={"PROMPTFOO_DISABLE_TEMPLATE_ENV_VARS": "true"},
                    layers=dict(provider=dict(OPENAI_API_KEY="provider-key", ANTHROPIC_API_KEY="provider-secret"),
                                suite=dict(OPENAI_API_KEY="caller-owned-key", PROMPTFOO_AUTHOR="caller")))
    return dict(profile=profile, env=env)


def replay_project(archive, files, cases, images, built, route):
    """按上游版本條件分流，批次與單獨重播使用同一映像。
    Route by upstream version guards and keep each batch and isolation on the same image."""
    primary, alternate = [], []
    for case in cases:
        if uses_alternate(case, route):
            case["python_image"] = route["image"]
            alternate.append(case)
        else:
            primary.append(case)
    if primary:
        replay(archive, files, primary, images, built)
        verify_isolated(archive, files, primary, images, built)
    if alternate:
        selected = [route["image"], images[1]]
        replay(archive, files, alternate, selected, built)
        verify_isolated(archive, files, alternate, selected, built)


def simulated_selector(archive, files, case):
    """僅重播純平台選擇式。限制為無副作用的整數常值分支。
    Restrict platform simulation to a pure selector with literal integer branches."""
    if (case.get("context", [None, ""])[1] != "timeout-win32" or case["args"] != [None]
            or any(k in case for k in ("steps", "kwargs", "fixture")) or case["awaited"] or case["predicate"]
            or files[case["source"]].file_size > 256000):
        return False
    tree = ast.parse(archive.read(files[case["source"]]))
    targets = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == case["name"]]
    if len(targets) != 1 or targets[0].decorator_list:
        return False
    fn = targets[0]
    if len(fn.args.args) != 1 or fn.args.posonlyargs or fn.args.kwonlyargs or fn.args.vararg or fn.args.kwarg:
        return False
    arg = fn.args.args[0].arg
    return bool(re.fullmatch(
        rf"if {arg} is None:\n    if sys[.]platform == 'win32':\n        return [0-9]+\n"
        rf"    else:\n        return [0-9]+\nelse:\n    return {arg}", "\n".join(function_statements(fn))))


def replay(archive, files, cases, images, built=None):
    """整批掛載失敗或輸出無效時按來源與函式拆開，維持原有資源限制。
    Retry staging failures and invalid batch output by source and function without increasing resource limits."""
    groups = {}
    version = image_python(images[0]) if any("skip_python" in c for c in cases) else None
    for case in cases:
        if case.get("requires_authorization"):
            case.update(status="unavailable", reason="authorization_required")
            continue
        if "skip_python" in case:
            if version is None or case.get("multiple_versions"):
                case.update(status="unavailable", reason="version_unverified")
                continue
            case["python_version"] = version
            if version_skipped(case):
                case.update(status="unavailable", reason="python_version")
                continue
        profile = case.get("context", [None, None])[1]
        if case.get("unresolved_path") and profile not in _PATH_PROFILES:
            case["status"] = "unsupported_fixture"
            continue
        if profile in _PLATFORM_PROFILES:
            require(context_shape(case, profile), "platform")
            case["platform_simulation"] = simulation_platform(case)
        elif case.get("fixture", {}).get("platform"):
            case["status"] = "platform_specific"
            continue
        elif case.get("platform_scope") == "win32" or profile == "timeout-win32":
            if case.get("platform_scope") != "win32" or not simulated_selector(archive, files, case):
                case["status"] = "platform_specific"
                continue
            case["platform_simulation"] = "win32"
        groups.setdefault(fingerprint([case.get("context"), case.get("fixture"), case.get("locale"), case.get("setup")]), []).append(case)
    for group in groups.values():
        replay_batch(archive, files, group, images, built)
    failed = {}
    for case in cases:
        if case["status"] in ("staging_gap", "execution_gap"):
            key = (case["source"], case["name"] if case["status"] == "execution_gap" else None,
                   fingerprint([case.get("context"), case.get("fixture"), case.get("locale"), case.get("setup")]))
            failed.setdefault(key, []).append(case)
    if len(failed) > 1:
        for group in failed.values():
            replay_batch(archive, files, group, images, built)


def commonjs_packages(archive, files, packages):
    """只讀取套件自己的 TypeScript 設定及一層本機基底設定。
    Read only package TypeScript settings and one level of local inheritance."""
    def config(path):
        if path not in files or files[path].file_size > 65536 or _TEST_PATH.search(path):
            return {}
        data = json.loads(archive.read(files[path]), object_pairs_hook=unique)
        return data if isinstance(data, dict) else {}

    selected = []
    for prefix in sorted(packages):
        try:
            if config(prefix + "package.json").get("type", "commonjs") != "commonjs":
                continue
            data = config(prefix + "tsconfig.json")
            options = data.get("compilerOptions", {})
            base = data.get("extends")
            if "module" not in options and isinstance(base, str) and re.fullmatch(r"(?:[.]{1,2}/)+[\w.-]+\.json", base):
                options = config(posixpath.normpath(prefix + base))["compilerOptions"]
            if str(options["module"]).lower() == "commonjs":
                selected.append(prefix)
        except (KeyError, TypeError, ValueError, RecursionError):
            continue
    return selected


def build_versions(archive, files, packages):
    """只辨識從同目錄套件讀取版本的固定 tsdown 設定，不執行建置腳本。
    Recognize literal local tsdown version bindings without executing build scripts."""
    bindings = {}
    for prefix in sorted(packages):
        config = prefix + "tsdown.config.ts"
        manifest = prefix + "package.json"
        if not all(p in files and files[p].file_size <= 65536 for p in (config, manifest)):
            continue
        try:
            text = archive.read(files[config]).decode()
            version = json.loads(archive.read(files[manifest]), object_pairs_hook=unique)["version"]
        except (ValueError, KeyError, TypeError, RecursionError):
            continue
        if not isinstance(version, str) or not re.fullmatch(r"[0-9][a-zA-Z0-9._+-]{0,79}", version):
            continue
        if not re.match(r'^import \{ readFile \} from "node:fs/promises";\s+import \{ defineConfig \} from "tsdown";'
                        r'\s+const packageJson = JSON\.parse\(\s*await readFile\(new URL\("\./package\.json", '
                        r'import\.meta\.url\), "utf-8"\),?\s*\);\s*export default defineConfig\(\{', text):
            continue
        pairs = re.findall(r'(?m)^\s*env:\s*\{\s*([A-Z][A-Z0-9_]*_VERSION): packageJson\.version,', text)
        if len(pairs) == 1 and text.count(pairs[0]) == 1 and text.count("env:") == 1:
            bindings[prefix] = {pairs[0]: version}
    return bindings


def app_paths(archive, files, source, settings):
    """只接受明列的前端設定及兩個固定來源根目錄。
    Accept only an explicit app reference and two fixed source roots."""
    path = source + "tsconfig.app.json"
    if (source != "src/app/" or path not in files or files[path].file_size > 65536
            or {"path": "./tsconfig.app.json"} not in settings.get("references", [])):
        return {}
    text = archive.read(files[path]).decode()
    config = json.loads(re.sub(r"/\*[^*]*\*/", "", text), object_pairs_hook=unique)
    paths = config["compilerOptions"]["paths"]
    roots = {}
    for key, values in paths.items():
        if not re.fullmatch(r"@[a-zA-Z0-9_-]+/\*", key):
            continue
        if values == ["./src/*"]:
            roots[key[:-2]] = [source, "src/index.ts"]
        elif values == ["../*"]:
            roots[key[:-2]] = ["src/", "index.ts"]
    return roots


def override_layers(text, files, case):
    """只傳入當前查詢的非敏感設定，不複製其他設定。
    Forward only the non-sensitive key under test, never adjacent configuration."""
    if (case["source"] != "src/envars.ts" or case["name"] != "getEnvString"
            or "src/envOverrides.ts" not in files or len(case["args"]) != 1):
        return None
    key = case["args"][0]
    if key not in ("ANTHROPIC_API_KEY", "PROMPTFOO_AUTHOR", "PROMPTFOO_CSV_DELIMITER", "MODE", "OWNER"):
        return None
    lines = text.splitlines()[:case["line"] - 1]
    while lines and lines[-1].strip().startswith("expect(getEnvString("):
        lines.pop()
    if key == "PROMPTFOO_CSV_DELIMITER" and "src/cliState.ts" in files:
        setup = [s.strip() for s in lines[-12:]]
        for i, line in enumerate(setup):
            base = re.fullmatch(r"mockProcessEnv\(\{ PROMPTFOO_CSV_DELIMITER: '([,;|])' \}\);", line)
            if not base:
                continue
            block = setup[i + 1:]
            if (len(block) not in (1, 8) or any(s.startswith(("it(", "test(", "cliState.withEnv(")) for s in block)
                    or sum("cliState." in s for s in block) != 1):
                continue
            suite = re.fullmatch(r"cliState.config = \{ env: \{ PROMPTFOO_CSV_DELIMITER: '([,;|])' \} \};",
                                 block[0 if len(block) == 1 else 3])
            if suite:
                return {"csv_suite": suite[1], "env": {key: base[1]}}
    if len(lines) < 12:
        return None
    body = " ".join(s.strip() for s in lines[-12:])
    pattern = (r"setEnvOverridesProvider\( \(layer\) => \{ if \(layer === 'provider'\) \{ return (\{[^{}]+\}); "
               r"\} return layer === 'suite' \? (\{[^{}]+\}) : undefined; \}, \{ providerLayer: true \}, \); try \{")
    match = re.fullmatch(pattern, body)
    if match:
        data = {}
        for layer, raw in zip(("provider", "suite"), match.groups(), strict=True):
            try:
                values = js_data(raw)
            except (TypeError, ValueError, RecursionError):
                return None
            if not isinstance(values, dict):
                return None
            if key == "ANTHROPIC_API_KEY" and values.get(key) not in ("provider-demo", "provider-secret"):
                continue
            if key in values and isinstance(values[key], str) and re.fullmatch("[a-zA-Z_-]{1,24}", values[key]):
                data[layer] = {key: values[key]}
        if data:
            return {"layers": data}
    return None


def vite_mount(text, case):
    if case["name"] != "getApiBaseUrl":
        return None
    lines = text.splitlines()[:case["line"] - 1]
    while lines and lines[-1].strip().startswith("expect(getApiBaseUrl("):
        lines.pop()
    if not lines or not re.search(r"\bvitest\b", text):
        return None
    match = re.fullmatch(r"""vi\.stubEnv\(['"]VITE_PUBLIC_BASENAME['"],\s*['"](/[a-zA-Z0-9_/-]{0,127})['"]\);?""",
                         lines[-1].strip())
    if match:
        return {"vite_mount": match[1]}
    return None


def workspaces(archive, files, packages, sdk=False):
    """依套件宣告選取同一版本的直接相依，遇到重名就拒絕推斷。
    Include declared direct dependencies from the same tree. Refuse ambiguous names."""
    manifests = {}
    names = {}
    for path, info in files.items():
        if ((path != "package.json" and not path.endswith("/package.json")) or path.count("/") > 5 or info.file_size > 65536
                or _TEST_PATH.search(path) or "node_modules/" in path):
            continue
        try:
            record = json.loads(archive.read(info), object_pairs_hook=unique)
        except (ValueError, RecursionError):
            continue
        if not isinstance(record, dict) or not isinstance(record.get("name"), str):
            continue
        prefix = path[:-12]
        manifests[prefix] = record
        names.setdefault(record["name"], []).append(prefix)
    aliases = {}
    pending = sorted(packages, reverse=True)
    seen = set()
    while pending and len(seen) < 64:
        source = pending.pop()
        if source in seen:
            continue
        seen.add(source)
        config = files.get(source + "tsconfig.json")
        if config and config.file_size <= 65536:
            try:
                text = archive.read(config).decode()
                text = re.sub(r"(?m)^\s*//[^\n]*", "", text)
                text = re.sub(r"(?m)^[ \t]*/\*+[^*\r\n]*\*/[ \t]*\r?$", "", text)
                settings = json.loads(re.sub(r",\s*([}\]])", r"\1", text), object_pairs_hook=unique)
                if app := app_paths(archive, files, source, settings):
                    aliases.setdefault(source, {}).update(app)
                paths = settings["compilerOptions"]["paths"]
                if not source and settings["compilerOptions"].get("baseUrl", ".") in (".", "./"):
                    for name in ("@", "$lib"):
                        if paths.get(name + "/*") in (["./src/*"], ["src/*"]):
                            aliases.setdefault("src/", {})[name] = ["src/", "index.ts"]
                elif source and paths.get("@/*") in (["./src/*"], ["src/*"]):
                    aliases.setdefault(source, {})["@"] = [source, "src/index.ts"]
            except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                pass
        project = manifests.get(source, {})
        deps = project.get("dependencies", {})
        if not isinstance(deps, dict):
            continue
        dev = project.get("devDependencies", {})
        local = {k for k, v in dev.items() if v in ("workspace:*", "workspace:^", "workspace:~")} if isinstance(dev, dict) else set()
        for name in deps.keys() | local | {project.get("name")}:
            if not isinstance(name, str):
                continue
            if len(names.get(name, [])) != 1:
                continue
            target = names[name][0]
            data = manifests[target]
            main = data.get("main", "")
            if not isinstance(main, str):
                continue
            entry = main.removeprefix("./")
            if target + entry not in files:
                entry = "src/index.ts"
            if not re.fullmatch(r"[\w./-]+", entry) or ".." in entry or not entry.endswith(_JS):
                continue
            if not target:
                sdk_root = (sdk and source == "packages/aws-sdk/" and name == "@anthropic-ai/sdk"
                            and deps.get(name) == "workspace:*")
                if not source or (name not in local and not sdk_root) or entry != "src/index.ts" or entry not in files:
                    continue
                aliases.setdefault(source, {})[name] = ["src/", "index.ts"]
                continue
            aliases.setdefault(source, {})[name] = [target, entry]
            if target not in seen and (name in local or deps.get(name) in ("workspace:*", "workspace:^", "workspace:~")):
                pending.append(target)
    packages.update(pair[0] for deps in aliases.values() for pair in deps.values())
    return aliases


def python_workspace(archive, files):
    """只公開根專案與成員都明確宣告的套件，不加入整個工作區目錄。
    Expose only explicitly linked member packages without extending the search path."""
    def manifest(path):
        if path not in files or files[path].file_size > 65536:
            return {}
        return tomllib.loads(archive.read(files[path]).decode())

    packages = {}
    try:
        uv = manifest("pyproject.toml")["tool"]["uv"]
        members = uv["workspace"]["members"]
        sources = uv["sources"]
        if not isinstance(members, list) or len(members) > 128 or not isinstance(sources, dict):
            return {}
        for folder in members:
            if not isinstance(folder, str) or not re.fullmatch(r"(?:[\w-]+/)*[\w-]+", folder):
                continue
            name = manifest(folder + "/pyproject.toml").get("project", {}).get("name")
            if not isinstance(name, str) or sources.get(name) != {"workspace": True}:
                continue
            package = name.replace("-", "_")
            path = f"{folder}/{package}/__init__.py"
            if not package.isidentifier() or path not in files or _TEST_PATH.search(path):
                continue
            if package in packages or any(prefix + package + suffix in files
                                          for prefix in ("", "src/") for suffix in (".py", "/__init__.py")):
                return {}
            packages[package] = path
    except (KeyError, ValueError, AttributeError, TypeError, RecursionError):
        return {}
    return packages


def package_resources(case, files):
    """只取本地套件初始化需要的有限資源，禁止遞迴複製目錄。
    Include bounded package initialization assets without recursively copying directories."""
    folder = posixpath.dirname(case["source"])
    assets = set()
    while folder:
        if folder + "/__init__.py" in files:
            assets.update(folder + "/" + name for name in ("index.toml", "magic_data.json", "schema.sql"))
        folder = posixpath.dirname(folder)
    if case.get("context", [None, ""])[1].startswith("module-"):
        base = "beartype_test/a00_unit/data/util/module/"
        names = {"data_utilmodule_good.py", "circular/data_utilmodcircular_gates.py",
                 "circular/data_utilmodcircular_hours.py"}
        require(len(case["args"]) == 1 and isinstance(case["args"][0], str), "module")
        paths = {base + name for name in names if name.startswith("circular/") ==
                 (case["context"][1] == "module-cycle")}
        require(case["args"][0].replace(".", "/") + ".py" in paths
                and all(path in files and files[path].file_size <= 4096 for path in paths), "module")
        return paths
    if case["source"] == "src/parlor/server.py":
        assets.add("src/parlor/web/static/style.css")
    if case["source"].startswith("tldextract/") and "tldextract/suffix_list.py" in files:
        assets.add("tldextract/.tld_set_snapshot")
    if case["source"].startswith("garak/probes/") and "garak/__init__.py" in files:
        assets.update({"garak/_spec.py", "garak/data/cas/trait_typology.json",
                       "garak/data/cas/intent_detectors.json", "garak/data/cas/intent_skip.json"})
    if case["source"] == "mkdocs/theme.py" and case.get("kwargs", {}).get("name") == "mkdocs":
        assets.update(("mkdocs/templates/sitemap.xml", "mkdocs/themes/mkdocs/mkdocs_theme.yml"))
    return {path for path in assets if path in files and files[path].file_size <= 2 << 20
            and (path == "garak/_spec.py" or not _TEST_PATH.search(path))}


def node_resources(archive, files, source):
    """追蹤有限的相對匯入，只複製已驗證的 JSON。
    Follow bounded relative imports and copy only validated JSON resources."""
    queue = [source]
    seen = set()
    resources = {}
    remaining = 1 << 20
    for path in queue:
        if path in seen or path not in files or files[path].file_size > 256000 or _TEST_PATH.search(path):
            continue
        if len(seen) >= 32 or files[path].file_size > remaining:
            break
        remaining -= files[path].file_size
        seen.add(path)
        text = archive.read(files[path]).decode(errors="replace")
        resources.update(direct_resources(archive, files, text, path))
        if len(resources) > 8:
            return {}
        for _, line in js_lines(text):
            match = re.match(r"""(?:(?:const (?:\w+|\{[\w ,:]+\})|\})\s*=\s*require\(|(?:import [^;]+|export \{[\w ,]+\}|\}) from )"""
                                 r"""(['"])((?:[.]{1,2}/)+[\w./-]+)\1\)?(?:[;,]|$)""", line)
            if not match or len(queue) >= 64:
                continue
            name = posixpath.normpath(posixpath.join(posixpath.dirname(path), match[2]))
            if name.startswith("../") or "node_modules" in name.split("/"):
                continue
            options = [name] if name.endswith(_JS) else [name + ext for ext in _JS]
            found = [p for p in options if p in files]
            if len(found) == 1 and found[0] not in seen:
                queue.append(found[0])
    return resources


def icon_resources(archive, files, text, source):
    """只提供靜態 SVG 範本，不載入元件腳本。 Stage only static SVG templates without component scripts."""
    folder = "packages/api-reference/src/features/operation-actions/"
    if source != folder + "open-in.ts":
        return {}
    result = {}
    for name in re.findall(r"(?m)^import \w+ from '@/features/operation-actions/icons/([A-Za-z]+Icon[.]vue)'$", text):
        path = folder + "icons/" + name
        if len(result) >= 6 or path not in files or files[path].file_size > 32768:
            return {}
        raw = archive.read(files[path])
        if (not re.fullmatch(rb"\s*(?:<!--[^<>]*-->\s*)?<template>\s*<svg\s[^<>]*>.*?</svg>\s*</template>\s*", raw, re.S)
                or re.search(rb"(?i)<(?!/?(?:svg|path|g|title|template)\b|!--)|\{\{|\son\w+\s*=|\sv-|[@:][\w-]+=", raw)):
            return {}
        result[path] = hashlib.sha256(raw).hexdigest()
    return result


def direct_resources(archive, files, text, source):
    paths = icon_resources(archive, files, text, source)
    manifest = "packages/@react-spectrum/s2/package.json"
    if (source == "packages/@react-spectrum/s2/style/style-macro.ts" and manifest in files
            and files[manifest].file_size <= 65536
            and "JSON.parse(fs.readFileSync(__dirname + '/../package.json', 'utf8'))" in text):
        paths[manifest] = hashlib.sha256(archive.read(files[manifest])).hexdigest()
    for _, line in js_lines(text):
        match = re.fullmatch(r"""(?:const \w+\s*=\s*require\(('[^']+'|"[^"]+")\)|"""
                             r"""import (?:[*] as )?\w+ from ('[^']+'|"[^"]+")(?: with \{ type: ['"]json['"] \})?);?""", line)
        if not match:
            continue
        relative = (match[1] or match[2])[1:-1]
        if not re.fullmatch(r"(?:[.]{1,2}/)+[\w./-]+[.]json", relative):
            continue
        path = posixpath.normpath(posixpath.join(posixpath.dirname(source), relative))
        if (path not in files or path.startswith("../") or files[path].file_size > 256000
                or not re.fullmatch(r"[a-zA-Z0-9_./@+-]+", path) or _TEST_PATH.search(path)
                or re.search(r"(?i)(?:^|[/_.-])(?:inputs|workspace|package|fixtures?|answers?|expected|snapshots?|"
                             r"labels?|credentials?|secrets?|node_modules)(?:[/_.-]|$)", path)):
            continue
        paths[path] = hashlib.sha256(archive.read(files[path])).hexdigest()
        if len(paths) > 8:
            return {}
    return paths


def replay_batch(archive, files, cases, images, built=None):
    """同一專案在兩個全新容器重跑，只有兩次型別及值均一致才能核對參考值。
    Replay each project in two fresh containers. Require stable types and values before checking references."""
    for runtime, image in zip(("python", "node"), images, strict=True):
        selected = [case for case in cases if case["runtime"] == runtime]
        if not selected:
            continue
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            require("," not in directory, "mount")
            inputs = [{k: c[k] for k in ("name", "source", "args", "predicate")} for c in selected]
            for item, case in zip(inputs, selected, strict=True):
                item["fixture"] = case.get("fixture", {})
                if "context" in case:
                    item["fixture"] = context_fixture(archive, files, case)
                item["locale"] = case.get("locale")
                item["steps"] = case.get("steps", [])
                item["construct"] = case.get("construct", False)
                item["awaited"] = case.get("awaited", False)
                if runtime == "node":
                    if item["fixture"].get("tracked"):
                        item["inventory"] = sorted(files)
                        item["config"] = json.loads(archive.read(files["tsconfig.json"]), object_pairs_hook=unique)
                    item["userAgent"] = case.get("user_agent")
                    item["setup"] = case.get("setup")
                    item["required"] = case.get("required", False)
                    item["object_method"] = case.get("object_method", False)
                    item["structural_map"] = case.get("structural_map", False)
                else:
                    item["module"] = case["module"]
                    item["direct_return"] = (case.get("platform_scope") == "independent_return"
                                             or item["fixture"].get("profile") in ("timeout-win32", "windows-split"))
                    item["kwargs"] = case.get("kwargs", {})
            inputs[0]["revision"] = archive.comment.decode("ascii")
            if runtime == "python":
                inputs[0]["workspace"] = python_workspace(archive, files)
            packages = set()
            if runtime == "node":
                for item in inputs:
                    parent = posixpath.dirname(item["source"])
                    while parent and parent + "/package.json" not in files:
                        parent = posixpath.dirname(parent)
                    if not parent and item["source"].startswith("scripts/"):
                        packages.add("scripts/")
                    else:
                        packages.add(parent + "/" if parent else "")
                aliases = workspaces(archive, files, packages, inputs[0]["fixture"].get("sdk_internal"))
                inputs[0]["versions"] = build_versions(archive, files, packages)
                inputs[0]["commonjs"] = commonjs_packages(archive, files, packages)
                (root / "workspace.json").write_text(json.dumps(aliases), encoding="utf-8")
            resources = set()
            if runtime == "node":
                imports = {src: node_resources(archive, files, src) for src in {c["source"] for c in selected}}
                for case, item in zip(selected, inputs, strict=True):
                    data = dict(imports[case["source"]])
                    if item["fixture"].get("agy_markdown"):
                        data["commands/agy.md"] = item["fixture"]["agy_markdown"]
                    for path in case.get("fixture", {}).get("manifests", []):
                        data[path] = hashlib.sha256(archive.read(files[path])).hexdigest()
                    if data:
                        case["resources"] = data
                        resources.update(data)
            database = inputs[0]["fixture"].get("database")
            if database:
                paths = database_inputs(archive, files, database)
                if not paths:
                    for case in selected:
                        case["status"] = "staging_gap"
                    continue
                for item in inputs:
                    item["database_inputs"] = paths
                resources.update(paths)
            if runtime == "python":
                for case in selected:
                    assets = package_resources(case, files) | (set(paths) if database else set())
                    if "recording" in case.get("fixture", {}):
                        assets.add(case["fixture"]["recording"])
                    if assets:
                        case["resources"] = {p: hashlib.sha256(archive.read(files[p])).hexdigest()
                                             for p in sorted(assets)}
                        resources.update(assets)
            total = 0
            if runtime == "node" and built:
                for path, raw in built.items():
                    dest = root / path
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with dest.open("xb") as stream:
                        stream.write(raw)
                    total += len(raw)
                    for case in selected:
                        case.setdefault("resources", {})[path] = hashlib.sha256(raw).hexdigest()
            for path, info in files.items():
                if not re.fullmatch(r"[a-zA-Z0-9_./@+-]+", path):
                    continue
                if runtime == "python" and not path.endswith(".py") and path not in resources:
                    if not (path.endswith(".json") and path != "inputs.json" and info.file_size <= 2 << 20
                            and any(path == item["source"][:-3] + ".json" or
                                    ("/" in path and posixpath.dirname(path) == posixpath.dirname(item["source"]))
                                    for item in inputs)):
                        continue
                    if re.search(r"(?i)(?:^|[/_.-])(?:fixtures?|answers?|expected|snapshots?)(?:[/_.-]|$)", path):
                        continue
                if runtime == "node" and path not in resources and path != "package.json" and (not path.startswith(tuple(packages)) or
                        not (path.endswith(_JS) or posixpath.basename(path) == "package.json")):
                    continue
                if _TEST_PATH.search(path) and path not in resources:
                    continue
                total += info.file_size
                if total > 64 << 20:
                    break
                dest = root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open("xb") as stream:
                    stream.write(archive.read(info))
            if total > 64 << 20 or any(not (root / item["source"]).is_file() for item in inputs):
                for case in selected:
                    case["status"] = "staging_gap"
                continue
            if runtime == "python" and "garak/_spec.py" in resources:
                for folder in ("garak/data/cas/intent_stubs", "garak/data/payloads"):
                    if any(p.startswith(folder + "/") for p in files):
                        (root / folder).mkdir(parents=True, exist_ok=True)
            if runtime == "python" and selected[0].get("distribution"):
                stage_distribution(root, selected[0]["distribution"])
            if runtime == "python" and any("retry_payload" in item["fixture"] for item in inputs):
                (root / "logs").mkdir(exist_ok=True)
            for child in root.rglob("*"):
                child.chmod(0o755 if child.is_dir() else 0o444)
            for item, case in zip(inputs, selected, strict=True):
                if item["fixture"].get("profile") in _PATH_PROFILES:
                    item["bin"] = stage_path_variants(root, item["fixture"]["profile"])
                elif "command" in case or "search_path" in case:
                    folder = Path(tempfile.mkdtemp(dir=root))
                    folder.chmod(0o755)
                    item["bin"] = folder.name
                    if "search_path" in case:
                        spec = item["search_path"] = case["search_path"]
                        directory = folder / spec["directory"]
                        directory.mkdir()
                        directory.chmod(0o755)
                        if not spec["cwd"]:
                            folder = directory
                        commands = spec["commands"]
                    else:
                        commands = [case["command"]]
                    for name in commands:
                        command = folder / name
                        command.touch(exist_ok=False)
                        command.chmod(0o555)
                    if "path_mode" in case:
                        item["path_mode"] = case["path_mode"]
            (root / "inputs.json").write_text(json.dumps(inputs), encoding="utf-8")
            (root / "inputs.json").chmod(0o444)
            root.chmod(0o755)
            first, second = (observe(root, image, runtime, len(inputs)) for _ in range(2))
            for i, case in enumerate(selected):
                if first is None or second is None:
                    case["status"] = "execution_gap"
                elif isinstance(first[i], str) or isinstance(second[i], str):
                    case["status"] = "unavailable"
                    case["reason"] = first[i] if first[i] == second[i] else "inconsistent_execution"
                else:
                    a, b = first[i][0], second[i][0]
                    case["observations"] = [fingerprint(a), fingerprint(b)]
                    if fingerprint(a) != fingerprint(b):
                        case["status"] = "unstable"
                    elif fingerprint(a) == fingerprint(case["expected"]):
                        case["status"] = "matched"
                    else:
                        case["status"] = "disagreement"


def verify_isolated(archive, files, cases, images, built=None):
    """每個吻合的呼叫單獨重跑兩次，以排除共用狀態及其他套件的影響。
    Repeat each matched call twice on its own to exclude shared state and unrelated packages."""
    for case in cases:
        if case["status"] != "matched":
            continue
        single = dict(case, status="unexecuted")
        del single["observations"]
        single.pop("python_version", None)
        replay(archive, files, [single], images, built)
        if "python_image" in case:
            case["isolated_python_version"] = single.get("python_version")
        case["isolated_status"] = single["status"]
        if "reason" in single:
            case["isolated_reason"] = single["reason"]
        case["isolated_observations"] = single.get("observations", [])
        if single["status"] != "matched" or case["isolated_observations"] != case["observations"]:
            case["status"] = "isolation_gap"


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest()


_CONTEXTS = {
    "isVersionPublished": "npm-empty npm-other npm-version",
    "resolveTagToCommit": "tag-peeled tag-simple",
    "verifyPackages": "package-clean package-docs package-missing package-new package-source package-untagged",
    "NativeBrokerPlugin": "broker-error broker-start",
    "NetplanTry": "bond bridge",
    "get_interface_macaddress": "mac-error mac-fallback mac-file mac-file-unset mac-permanent mac-unset",
    "get_interfaces": "links links-error",
    "is_nm_snap_enabled": "service-fail service-ok",
    "systemctl_is_active": "service-fail service-ok",
    "systemctl_is_masked": "enabled masked",
    "systemctl_is_installed": "service-absent service-ok",
    "execute": "runtime-error runtime-info",
    "read_service_account_token": "token-file token-rotate token-unset",
    "_calc_async_timeout": "timeout-posix timeout-win32",
    "iosMomentumOverridesWrites": "desktop-css ios-new ios-old",
    "momentumOverridesWrites": "desktop ios-new ios-old",
    "detectLibc": "loader-glibc loader-musl report-glibc report-musl",
    "getNodeExecPath": "native-node",
    "is_module": "module-cycle module-first module-loaded",
    "isWorkerd": "worker-node",
    "config": "preload",
    "load_stats": "stats-report",
    "from_env": "docker-tls",
    "Path": "windows-path",
    "File": "windows-uri",
    "split_cmd": "windows-split",
    "get_exes_in_path": "wildcard-bin removed-cwd",
    "launch": "open-locate open-wait mac-open windows-start windows-select windows-missing",
    "get_text_stream": "binary-tty",
    "get_app_dir": "posix-home windows-app mac-app",
    "build_http": "socket-zero",
    "detectPackageManager": "pnpm-path",
    "_default_force_polling": "linux linux-force wsl wsl-disable",
    "_default_ignore_permission_denied": "permissions-default permissions-ignore",
    "getColorEnabled": "color-default no-color no-process",
    "getProxyForUrl": "proxy-empty npm-proxy inherited-proxy own-proxy own-bypass parent-proxy parent-bypass",
    "default": "browser-base browser-origin ipv6-range english spanish unsupported fallback spanish-fallback",
    "getConfig": "other-config test-id",
    "clear_dynamic_models_cache": "evict fill shrink hit single cleared mixed replace named registered",
    "_apply_config_change_invalidation": "timeout mutation pytest unchanged upgrade dependency",
    "_report_watched_file_changes": "warn rerun no-hashes conftest conftest-rerun",
    "state": "stale removed",
    "getEnvString": "author provider file empty template previous previous-path",
    "shouldAttemptRemoteBlobUpload": "share private",
    "isOtelInitialized": "trace-run trace-abort trace-failure",
    "isDbOpen": "open queue wal",
    "getUserEmail": "author-route email-route",
    "getLogLevel": "idle verbose restored",
}


_PLATFORM_PROFILES = {
    "windows-path": ("anyio", "win32"),
    "windows-uri": ("mkdocs.structure.files", "win32"),
    "windows-split": ("watchfiles.run", "win32"),
    "windows-start": ("typer", "windows"),
    "windows-select": ("typer", "windows"),
    "windows-missing": ("typer", "windows"),
    "windows-app": ("typer", "windows"),
    "mac-open": ("typer", "macos"),
    "mac-app": ("typer", "macos"),
}
_PATH_PROFILES = {"wildcard-bin", "removed-cwd"}


_LIMITS = {
    "getTimeoutMs": ("src/client.ts", "MCP_TIMEOUT"),
    "getConcurrencyLimit": ("src/client.ts", "MCP_CONCURRENCY"),
    "getMaxRetries": ("src/config.ts", "MCP_MAX_RETRIES"),
    "getRetryDelayMs": ("src/config.ts", "MCP_RETRY_DELAY"),
}


def limit_profile(case, text):
    """只從同一測試的第一個直接設定還原白名單環境值。
    Read one allowlisted assignment at the start of the same test."""
    key = _LIMITS[case["name"]][1]
    lines = text.splitlines()
    start = case["line"] - 3
    require(start >= 0 and re.fullmatch(r"test\('[^']+', \(\) => \{", lines[start].strip()), "limit")
    line = lines[start + 1].strip()
    if line == f"delete process.env.{key};":
        return "limit-unset"
    match = re.fullmatch(rf"process\.env\.{key} = '(-?[0-9]{{1,9}}|invalid|many)';", line)
    require(match, "limit")
    return "limit-" + match[1]


def context_shape(case, profile):
    """核對前置條件、平台標記和允許的單一呼叫形式。
    Bind a profile to its guard and permitted call shape."""
    if isinstance(profile, str) and re.fullmatch("setup-[a-f0-9]{64}", profile):
        return replay_setup.supports(case)
    if case["name"] in _LIMITS:
        return (case["runtime"] == "node" and case["source"] == _LIMITS[case["name"]][0]
                and not case["args"] and not case["predicate"] and not case["awaited"]
                and not any(k in case for k in ("steps", "fixture", "kwargs"))
                and bool(re.fullmatch(r"limit-(unset|-?[0-9]{1,9}|invalid|many)", profile)))
    if profile not in _CONTEXTS.get(case["name"], "").split():
        return False
    if profile in _PATH_PROFILES:
        return (case.get("module") == "cmd2.utils" and case.get("unresolved_path") is True
                and case["args"] in ([""], ["my"], ["de"]) and not case["predicate"] and not case["awaited"]
                and not any(k in case for k in ("fixture", "steps", "kwargs", "platform_scope")))
    if profile not in _PLATFORM_PROFILES:
        return "fixture" not in case and not case.get("unresolved_path")
    module, platform = _PLATFORM_PROFILES[profile]
    if (case.get("module") != module or case["predicate"] or case["awaited"] or case.get("unresolved_path")
            or case.get("platform_scope") != ("win32" if platform == "win32" else None)
            or case.get("fixture") != (None if platform == "win32" else {"platform": platform})):
        return False
    args, steps, kwargs = case["args"], case.get("steps", []), case.get("kwargs", {})
    if profile == "windows-path":
        return (len(args) == 1 and isinstance(args[0], str) and not kwargs
                and steps in ([["attribute", "drive"]], [["method", "as_posix", []]]))
    if profile == "windows-uri":
        return (len(args) == 3 and all(isinstance(x, str) for x in args) and steps == [["attribute", "src_uri"]]
                and kwargs.keys() == {"use_directory_urls"} and kwargs["use_directory_urls"] is False)
    if steps:
        return False
    if profile == "windows-split":
        return len(args) == 1 and isinstance(args[0], str) and not kwargs
    if case["name"] == "get_app_dir":
        return args == ["My App"] and fingerprint(kwargs) == fingerprint({"roaming": True} if platform == "windows" else {})
    url, wait, locate = {
        "mac-open": ("/path/to/file", True, True),
        "windows-start": ("C:/Tools/readme.txt", True, False),
        "windows-select": ("file:///C:/tmp/a.txt", False, True),
        "windows-missing": ("D:/no/such/file.txt", False, False),
    }[profile]
    return args == [url] and fingerprint(kwargs) == fingerprint(dict(wait=wait, locate=locate))


def simulation_platform(case):
    profile = case.get("context", [None, None])[1]
    if profile == "timeout-win32" and case.get("platform_scope") == "win32":
        return "win32"
    if profile in _PLATFORM_PROFILES and context_shape(case, profile):
        return "darwin" if _PLATFORM_PROFILES[profile][1] == "macos" else "win32"
    return None


def context_plan(option):
    plan = load(*option) if option else {}
    require(isinstance(plan, dict) and (not option or plan) and all(
        isinstance(v, list) and len(v) == 2 and isinstance(v[0], str) and re.fullmatch("[0-9a-f]{64}", v[0])
        and isinstance(v[1], str) for v in plan.values()), "contexts")
    return plan


def context_allowed(previous, entry):
    if "context" in previous and previous.get("exclusion") != "conflicting_reference":
        return previous["context"] == entry
    if entry[1].startswith("setup-"):
        return context_shape(previous, entry[1]) and (previous.get("exclusion") == "conflicting_reference" or (
            previous["status"] == "unavailable" and previous.get("reason") in ("missing_module", "runtime_error")
            and "exclusion" not in previous))
    if previous["status"] in ("platform_specific", "unsupported_fixture") and "exclusion" not in previous:
        profiles = _PLATFORM_PROFILES if previous["status"] == "platform_specific" else _PATH_PROFILES
        return entry[1] in profiles and context_shape(previous, entry[1])
    return previous.get("exclusion") == "conflicting_reference" or (
        previous["status"] == "disagreement" and "exclusion" not in previous)


def attach_contexts(row, archive, files, cases, previous, plan, used):
    """從原始識別碼配對整組前置條件，測試檔只在主機核對雜湊。
    Bind whole groups by original identity. Check test hashes on the host only."""
    if not plan:
        return
    prior = {c["assertion_id"]: c for c in previous}
    selected = prior.keys() & plan.keys()
    if not selected:
        return
    raw = dict(assertions=[dict(c) for c in cases], blockers=[])
    index_cases(row, raw, {})
    groups = {}
    for c in raw["assertions"]:
        groups.setdefault(c["call_id"], set()).add(c["assertion_id"])
    complete = {key for members in groups.values() if members <= selected for key in members}
    require(complete == selected, "contexts")
    ordinals = Counter()
    for case, original in zip(cases, raw["assertions"], strict=True):
        key = original["assertion_id"]
        if key in selected:
            digest, profile = plan[key]
            require(context_allowed(prior[key], plan[key])
                    and hashlib.sha256(archive.read(files[case["test"]])).hexdigest() == digest
                    and context_shape(case, profile), "contexts")
            if profile.startswith("setup-"):
                location_key = (case["test"], case["line"], case["name"])
                require(setup_entry(archive, files, case, ordinals[location_key])[0] == plan[key], "contexts")
                ordinals[location_key] += 1
            if case["name"] in _LIMITS:
                require(limit_profile(case, archive.read(files[case["test"]]).decode()) == profile, "limit")
            if profile in _PATH_PROFILES:
                source = archive.read(files[case["test"]]).decode("utf-8")
                require(command_fixture(archive, files, case["test"], source, dict(case)) == profile, "path")
            case["context"] = plan[key]
            used.add(key)


def index_cases(row, result, references):
    """同一呼叫有不同答案時全部隔離，僅列出仍待複核的穩定結果。
    Quarantine contradictory expectations for a call. Index stable results for review only."""
    answers = {}
    grouped = {}
    for case in result["assertions"]:
        case.pop("exclusion", None)
        parts = [case["source"], case["name"], case["args"]]
        if "locale" in case:
            parts.append({"locale": case["locale"]})
        if "fixture" in case:
            parts.append({"fixture": case["fixture"]})
        if "steps" in case:
            parts.append({"steps": case["steps"], "construct": case.get("construct", False)})
        if "kwargs" in case:
            parts.append({"kwargs": list(case["kwargs"].items())})
        if case["predicate"]:
            parts.append("truth")
        if case.get("awaited"):
            parts.append("await")
        if "setup" in case:
            parts.append(case["setup"])
        if "user_agent" in case:
            parts.append({"user_agent": case["user_agent"]})
        if "command" in case:
            parts.append({"command": case["command"]})
        if "path_mode" in case:
            parts.append({"path_mode": case["path_mode"]})
        if case.get("unresolved_path"):
            parts.append("unresolved_path")
        if "search_path" in case:
            parts.append({"search_path": case["search_path"]})
        call = fingerprint(parts)
        answers.setdefault(call, set()).add(fingerprint(case["expected"]))
        grouped.setdefault(call, []).append(case)
        case["call_id"] = call
    for case in result["assertions"]:
        identity = dict(repository=row["repository"], commit=row["commit_sha"], test=case["test"],
                        line=case["line"], call=case["call_id"], expected=case["expected"])
        case["assertion_id"] = fingerprint(identity)
    result["conflicts"] = []
    for call, variants in answers.items():
        members = grouped[call]
        if any("context" in c for c in members):
            outcomes = {}
            for c in members:
                require(isinstance(c.get("context"), list) and len(c["context"]) == 2
                        and context_shape(c, c["context"][1]), "context")
                outcomes.setdefault(c["context"][1], set()).add(fingerprint(c["expected"]))
            if all(len(values) == 1 for values in outcomes.values()) and all(
                    c["status"] == c.get("isolated_status") == "matched"
                    and c["observations"] == c["isolated_observations"] == [fingerprint(c["expected"])] * 2
                    for c in members):
                continue
            if len(variants) == 1:
                for member in members:
                    member["exclusion"] = "incomplete_context"
        if len(variants) > 1:
            for member in members:
                member["exclusion"] = "conflicting_reference"
            result["conflicts"].append(dict(call_id=call, variants=len(variants), disposition="excluded_conflict",
                                            members=[c["assertion_id"] for c in members],
                                            outcomes=Counter(c.get("reason", c["status"]) for c in members)))
    for case in result["assertions"]:
        if (case["status"] == "matched" and case.get("isolated_status") == "matched"
                and "exclusion" not in case):
            references[case["assertion_id"]] = dict(case, project_group=row["project_group"],
                repository=row["repository"], commit=row["commit_sha"], answer="pass", pending_review=True)
    if result["conflicts"]:
        result["blockers"].append("conflicting_reference")


def source_fingerprints(archive, files):
    """標出跨專案相同的程式檔，交由審查者判斷是否共用上游。
    Flag identical code for review of shared upstreams."""
    for path, info in files.items():
        if (path.endswith((".py", *_JS)) and 512 <= info.file_size <= 256000
                and not re.search(r"(?i)(?:^|/)(?:tests?|fixtures?|dist|examples?|node_modules|vendor|docs|__tests__)/",
                                  path)):
            yield hashlib.sha256(archive.read(info)).digest()


def built_assets(spec, pins):
    """載入獨立驗證的 Node 建置輸出。檔案以內容摘要命名，限制總量。
    Load independently verified Node build outputs from bounded content-addressed files."""
    assets = {}
    remaining = 64 << 20
    manifest = load(*spec)
    require(isinstance(manifest, dict) and manifest.keys() <= pins.keys(), "assets")
    for project, record in manifest.items():
        require(record["commit"] == pins[project]["object"]["oid"] and 1 <= len(record["files"]) <= 16, "commit")
        assets[project] = {}
        for path, digest in record["files"].items():
            require(re.fullmatch(r"(?:[\w@-]+/)*dist/(?:[\w-]+/)*[\w-]+\.(?:mjs|cjs|js)", path)
                    and "node_modules" not in path.split("/") and not _TEST_PATH.search(path)
                    and re.fullmatch("[0-9a-f]{64}", digest), "asset_path")
            src = Path(spec[0]).parent / digest
            require(not src.is_symlink() and src.is_file(), "asset")
            with src.open("rb") as stream:
                data = stream.read((2 << 20) + 1)
            remaining -= len(data)
            require(0 < len(data) <= 2 << 20 and remaining >= 0 and hashlib.sha256(data).hexdigest() == digest, "digest")
            assets[project][path] = data
    return assets


def image_pair(images):
    return (isinstance(images, list) and len(images) == 2
            and all(isinstance(tag, str) and re.fullmatch("sha256:[0-9a-f]{64}", tag) for tag in images))


def review(args):
    if args.execute:
        require(image_pair(args.execute), "images")
    raw = Path(args.registry).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == args.registry_sha, "registry")
    records = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    require(records.fieldnames == COLUMNS, "columns")
    rows = list(records)
    require(all(None not in r and None not in r.values() for r in rows), "row")
    pins = load(args.pins, args.pins_sha)
    require(not args.built_assets or args.execute, "assets")
    assets = built_assets(args.built_assets, pins) if args.built_assets else {}
    staged = set()
    overrides = load(*args.project_images) if args.project_images else {}
    require(isinstance(overrides, dict) and overrides.keys() <= pins.keys()
            and (not args.project_images or args.execute) and all(map(image_pair, overrides.values())), "images")
    routes = load(*args.python_alternates) if args.python_alternates else {}
    require(not args.python_alternates or (args.execute and routes), "python_alternates")
    validate_alternates(routes, pins.keys(), args.execute, overrides)
    probed = {}
    for key, route in routes.items():
        for image, version in ((overrides.get(key, args.execute)[0], route["primary"]), (route["image"], route["version"])):
            if image not in probed:
                probed[image] = image_python(image)
            require(probed[image] == version, "python_version")
    versions = load(*args.versions) if args.versions else {}
    require(isinstance(versions, dict) and versions.keys() <= pins.keys(), "versions")
    applied = set()
    plan = context_plan(args.contexts)
    used = set()
    require(not plan or (args.execute and args.baseline), "contexts")
    baseline = load(*args.baseline) if args.baseline else {}
    require(not args.baseline or baseline.keys() == pins.keys(), "baseline")
    require(rows and len(rows) == len(pins) and pins.keys() == {r["project_group"] for r in rows}, "coverage")
    duplicates = Counter((k, canonical(r[k])) for r in rows for k in COLUMNS[:5])
    folder = Path(args.output)
    folder.mkdir(mode=0o700)
    reports = {}
    references = {}
    owners = {}
    own = [pins[r["project_group"]]["object"] for r in rows if self_project(r)]
    own_commits = {o["oid"] for o in own}
    own_trees = {o["tree"]["oid"] for o in own}
    for row in rows:
        key = row["project_group"]
        require(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]*", key), "id")
        pin = pins[key]
        if key in versions:
            require(versions[key]["commit"] == row["commit_sha"], "versions")
        blockers = reasons(row, pin, duplicates)
        if (pin["object"]["oid"] in own_commits or pin["object"]["tree"]["oid"] in own_trees):
            if "self_project" not in blockers:
                blockers.append("self_project")
        result = dict(blockers=blockers, eligible=False, assertions=[], verified_files=0, tree_match=False)
        reports[key] = result
        path = Path(args.archives) / (key + ".zip")
        try:
            require(not path.is_symlink() and path.is_file() and path.stat().st_size <= 660 << 20, "archive")
            with zipfile.ZipFile(path) as archive:
                exact, files, checks = inspect_tree(archive, row["commit_sha"], pin["object"]["tree"])
                result.update(tree_match=exact, tree_assertions=checks, verified_files=len(files))
                if not exact or not files:
                    blockers.append("tree")
                else:
                    for code in source_fingerprints(archive, files):
                        owners.setdefault(code, set()).add(key)
                if exact and files and not {"origin", "repository", "revision", "license", "self_project"}.intersection(blockers):
                    previous = baseline[key]["assertions"] if args.baseline else []
                    kinds = dict(runtime=0, compile_only=0, not_applicable=0, unknown=0)
                    result["assertions"] = mine(archive, files, previous, kinds)
                    result["test_kinds"] = kinds
                    attach_contexts(row, archive, files, result["assertions"], previous, plan, used)
                    metadata = distribution(archive, files, versions.get(key))
                    if key in versions and metadata:
                        applied.add(key)
                    if metadata:
                        for case in result["assertions"]:
                            if case["runtime"] == "python":
                                case["distribution"] = metadata
                    if args.execute:
                        try:
                            images = overrides.get(key, args.execute)
                            built = assets.get(key)
                            if built:
                                require(not files.keys() & built.keys() and any(
                                    c["runtime"] == "node" for c in result["assertions"]), "assets")
                                staged.add(key)
                            replay_project(archive, files, result["assertions"], images, built, routes.get(key))
                        except (OSError, RuntimeError, ValueError):
                            blockers.append("execution_gap")
        except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, EOFError):
            blockers.append("archive")
        if not result["assertions"]:
            blockers.append("no_assertion")
        elif any(c["status"] != "matched" for c in result["assertions"]):
            blockers.append("reference")
        index_cases(row, result, references)
    require(used == plan.keys(), "contexts")
    require(staged == assets.keys(), "assets")
    require(applied == versions.keys(), "versions")
    shared = Counter(key for members in owners.values() if len(members) > 1 for key in members)
    for key, result in reports.items():
        result["shared_source_files"] = shared[key]
        if shared[key]:
            result["blockers"].append("shared_source")
        result["eligible"] = not result["blockers"]
    digest = dump(folder / "review.json", reports)
    refs = dump(folder / "references.json", references)
    return dict(**({"contexts": args.contexts[1]} if plan else {}), images=args.execute, project_images=overrides, **({"python_alternates": routes} if routes else {}),
                built_assets=args.built_assets[1] if assets else None,
                versions=args.versions[1] if args.versions else None,
                baseline=args.baseline[1] if args.baseline else None,
                references=refs, reference_count=len(references),
                registry=args.registry_sha, pins=args.pins_sha, review=digest, rows=len(rows),
                eligible=sum(r["eligible"] for r in reports.values()),
                tree_matches=sum(r["tree_match"] for r in reports.values()),
                blockers=Counter(b for r in reports.values() for b in r["blockers"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("registry", "registry_sha", "pins", "pins_sha", "archives", "output"):
        parser.add_argument(name)
    parser.add_argument("--contexts", nargs=2, metavar=("JSON", "SHA256"))
    parser.add_argument("--built-assets", nargs=2, metavar=("JSON", "SHA256"))
    parser.add_argument("--python-alternates", nargs=2, metavar=("JSON", "SHA256"))
    parser.add_argument("--project-images", nargs=2, metavar=("JSON", "SHA256"))
    parser.add_argument("--versions", nargs=2, metavar=("JSON", "SHA256"))
    parser.add_argument("--baseline", nargs=2, metavar=("REVIEW", "SHA256"))
    parser.add_argument("--execute", nargs=2, metavar=("PYTHON_IMAGE_ID", "NODE_IMAGE_ID"))
    try:
        print(json.dumps(review(parser.parse_args()), sort_keys=True))
    except Exception as exc:
        print(json.dumps({"invalid": type(exc).__name__}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
