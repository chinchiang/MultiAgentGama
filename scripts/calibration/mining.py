"""跨語言測試案例探勘整合、特化前置條件與候選排除原因。
Cross-language test case mining orchestration, specialized fixtures, and candidate rejection reasons."""
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import posixpath
import re
import stat
import tempfile

from calibration_trial import COLUMNS, canonical, self_project
from check_calibration import unique
from calibration.common import fingerprint
from calibration.mining_node import _ID, _JS, _VALUE, js_data, js_lines, node_cases, package_entries
from calibration.mining_python import python_cases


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
