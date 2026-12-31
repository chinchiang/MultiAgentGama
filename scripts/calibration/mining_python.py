"""Python 測試檔的 AST 探勘與受限前置條件提取。
Python test AST mining and bounded fixture extraction."""
import ast
from itertools import islice, product
import json
import re

from check_calibration import require
from calibration.common import literal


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
