"""受限重播前置條件的主分派器（derive）與設定／佇列驗證函式。
Main dispatcher (derive) and settings/queue verification helpers for bounded replay setup."""
import ast
import re

from check_calibration import require
from calibration.setup_helpers import (
    _KEYS,
    _SYSTEMS,
    _async_setup,
    _cloud_runtime,
    _config_file,
    _config_loop,
    _demo_flags,
    _directory_setup,
    _dom_setup,
    _download_setup,
    _environment,
    _extension_store,
    _file_setup,
    _local_environment,
    _local_render,
    _model_scan,
    _path_platform,
    _region_environment,
    _registry_setup,
    _rules,
    _service_cycle,
    _service_setup,
    _session_setup,
    _storage_writes,
    _test_backend,
    _vat,
    supports,
)


def derive(case, text, ordinal=0):
    """只接受來源中可追溯的輸入，從不讀取預期答案。
    Derive inputs only, independently of expected answers."""
    require(supports(case), "setup")
    lines = [line.strip() for line in text.splitlines()]
    index = case["line"] - 1
    require(0 < index < len(lines), "line")
    source, name = case["source"], case["name"]
    if source == "vies/types.py":
        return _vat(case, text, index)
    if source == "gist_40_request.py":
        prefix = [s for s in lines[:index] if s]
        require(not case["args"] and not case.get("steps") and len(prefix) >= 2
                and prefix[-2:] == ["gist.plugin_loaded()",
                                    "sublime.settings_storage['Gist.sublime-settings'].set('token', 'some token')"]
                and "gist_request.token_auth_string()" in lines[index], "editor setting")
        return dict(editor_setting="some token")
    if source in ("src/extensions/indexeddb.ts", "src/extensions/proxy.ts"):
        return _extension_store(case, lines, index)
    if source.startswith("openplanter-desktop/"):
        require(lines[0] == "// @vitest-environment happy-dom" and not case["args"]
                and case.get("steps") == [["attribute", "className"]], "dom")
        match = re.fullmatch(r"const (\w+) = " + name + r"\(\);", lines[index - 1])
        require(match and lines[index].startswith(f"expect({match[1]}.className).toBe("), "component")
        return dict(component_dom=True)
    if source in ("src/imgkit/__init__.py", "pdfkit/__init__.py"):
        return _local_render(case)
    if source in ("perplexity_async/client.py", "perplexity_async/labs.py"):
        return _async_setup(case, text)
    if name == "import_backend":
        return _test_backend(case, text)
    if name == "get_models":
        return _model_scan(case, text)
    if name == "open_fs":
        return _file_setup(case, text)
    if name == "youtube_reporting_download":
        return _download_setup(case, text)
    if source == "celery_once/backends/file.py":
        return _directory_setup(case, text)
    if source == "dependency_check.py":
        prefix = [line for line in lines[:index] if line]
        require(not case["args"] and not case.get("kwargs")
                and [line for line in prefix if line.startswith("ENV_NVD_URL")] ==
                ["ENV_NVD_URL = 'DEPENDENCY_CHECK_NVD_URL'"] and prefix[-3:] ==
                ["def test_options_with_custom_url():", "os.environ[ENV_NVD_URL] = 'http://example.com'",
                 "options = dependency_check.dc_opts()"], "nvd")
        return dict(env={"DEPENDENCY_CHECK_NVD_URL": "http://example.com"})
    if source == "src/config/TransportConfig.ts":
        require(index >= 2 and case["args"] == [[]] and lines[index - 1] == "const config = parseArgs([]);"
                and lines[index].startswith("expect(config.enabledTools)."), "args")
        match = re.fullmatch(r"process[.]env[.]ENABLED_TOOLS = '([a-z,-]{1,256})';", lines[index - 2])
        require(match, "tools")
        return dict(env={"ENABLED_TOOLS": match[1]})
    if source == "src/sultan/api.py":
        prefix = [line for line in lines[max(0, index - 6):index] if line][-4:]
        require(len(prefix) == 4 and not case["args"] and not case.get("kwargs")
                and prefix[:2] == ["@mock.patch('sultan.api.input')",
                                                 "def test_stdin(self, mock_input):"]
                and prefix[-1] == "sultan = Sultan()", "input patch")
        reply = re.fullmatch(r"mock_input.return_value = '([a-zA-Z0-9 ]{1,64})'", prefix[-2])
        prompt = re.match(r"self[.]assertEqual[(]sultan[.]stdin[(]'([^']{1,128})'[)],", lines[index])
        require(reply and prompt and case.get("steps") == [["method", "stdin", [prompt[1]]]], "input")
        return dict(input_reply=reply[1])
    if name in ("lookupByName", "botLoopStateSize"):
        return _registry_setup(case, lines, index)
    if source == "src/lib/locate-code.ts":
        return _dom_setup(case, lines, index)
    if source == "src/path-utils.ts":
        return _path_platform(case, lines, index)
    if source == "src/client.ts":
        require(case.get("steps") == [["attribute", "apiBase"]] and not case["args"] and index >= 3 and
                lines[index - 2] == "process.env.RISEUP_PAT = VALID_TOKEN;" and
                "const VALID_TOKEN = 'riseup_pat_abcdef1234567890';" in lines[:index], "local config")
        url = re.fullmatch(r"process\.env\.RISEUP_API_BASE = '(http://(?:localhost|127\.0\.0\.1|\[::1\]):"
                           r"(?:3000|6040)/?)';", lines[index - 1])
        require(url, "local URL")
        return dict(env={"RISEUP_PAT": "riseup_pat_abcdef1234567890", "RISEUP_API_BASE": url[1]})
    if name in ("listSecrets", "score_titles"):
        return _service_cycle(case, text)
    if source == "credstash.py":
        return _session_setup(case, text)
    if name in ("_lib_candidates", "resolve_profile", "Settings", "libraryDir", "mdDir", "getProxyUrl"):
        return _local_environment(case, lines, index)
    if name == "get_llamacloud_base_url":
        return _region_environment(case, text)
    if name == "loadConfig":
        return _config_loop(case, lines, index)
    if name in ("envBoolean", "isDemoAdminProtectionEnabled"):
        return _demo_flags(case, lines, index)
    if source == "verticals/config.py":
        return _config_file(case, text)
    if source.startswith("src/youtube_mcp/tools/"):
        return _service_setup(case, text)
    if source in ("src/lib/chong-store.ts", "src/lib/settings.ts"):
        return _storage_writes(case, lines, index)
    if source == "source/helper.ts":
        return _cloud_runtime(case, lines, index)
    if name in ("isBuiltInAdminAccount", "buildDataSourceOptions", "buildOssConfig", "containing"):
        require(name + "(" in "".join(lines[max(0, index - 2):index + 1]), "alias call")
        return dict(environment_profile="tsconfig_tilde", entry=source)
    if source.startswith("haps/"):
        return _haps(case, text)
    if source in ("src/agy-runner.ts", "src/agy-command.ts", "app/api/fetch-url/route.ts"):
        require(not case.get("steps") and not case.get("construct") and
                name + "(" in "".join(lines[index:index + 2]), "module")
        if name == "stripTagPair":
            return dict(environment_profile="tsconfig_root", entry=source)
        if name == "isCommandDef":
            return dict(agy_markdown=True)
        return dict(block_bun_spawn=True)
    if name == "shouldReadStdin":
        call = re.compile(r"shouldReadStdin\((\['[\w.* /-]+'(?:, '[\w.* /-]+')*\])\)\.should\.equal\((?:true|false)\);")
        current = call.fullmatch(lines[index])
        require(current and [ast.literal_eval(current[1])] == case["args"], "stdin arguments")
        for line in reversed(lines[max(0, index - 4):index]):
            state = re.fullmatch(r"process\.stdin\.isTTY = (true|undefined);", line)
            if state:
                return dict(stdin_tty=True if state[1] == "true" else None)
            require(call.fullmatch(line), "stdin setup")
        raise ValueError("stdin setup")
    if source == "src/async/cookieStoreAdapter.ts":
        return dict(cookie_store=_store(lines, index, name))
    if source in ("src/es-cookie.ts", "src/core/get.ts"):
        return _cookies(source, lines, index)
    if name in _KEYS or name == "getConfiguredTweakccSpec":
        require(not case["args"] and not case.get("steps"), "arguments")
        return dict(env=_environment(case, lines, index))
    if name == "colord":
        require('import a11yPlugin from "../src/plugins/a11y";' in lines[:index]
                and [s for s in lines[:index] if s.startswith("extend(")] == ["extend([a11yPlugin]);"]
                and case.get("steps") and case["steps"][0][1] in ("luminance", "contrast", "isReadable"), "plugin")
        return dict(a11y=True)
    if source.startswith("src/lib/"):
        return dict(environment_profile="tsconfig_src", entry=source)
    if name == "get_queue_by_connection":
        require(case["args"] == [0, "b-second"] and not case.get("kwargs") and case.get("steps") == [
            ["attribute", "connection"], ["attribute", "connection_pool"], ["attribute", "connection_kwargs"],
            ["index", "username"]], "group")
        return dict(redis_queue="group", users=queue_users(text, case["line"]))
    if name == "DatabaseWrapper":
        require("def test_get_connection_params(rds_client):" in lines[:index]
                and len(case["args"]) == 1 and isinstance(case["args"][0], dict)
                and case["args"][0].get("HOST") == "example-cname.labd.nl"
                and case["args"][0].get("OPTIONS", {}).get("resolve_cname_enabled") is False
                and case.get("steps") == [["method", "get_connection_params", []], ["index", "password"],
                                          ["method", "startswith", ["example-cname.labd.nl"]]], "rds")
        return dict(rds_mock=True, environment_profile="django_minimal")
    if name == "schema_exists":
        return _namespace_actions(case, text)
    if name == "RequestToken":
        require(not case["args"] and case.get("steps") == [["attribute", "user"]], "model")
        return dict(environment_profile="django_admin")
    if source.startswith("rolepermissions/"):
        require(not case.get("steps") and not case.get("kwargs") and
                (name == "retrieve_role" or case["args"][:1] == [None]), "role")
        return dict(environment_profile="django_minimal")
    if name in ("get_worker", "get_statistics", "get_scheduler_statistics"):
        require(not case["args"] and not case.get("kwargs"), "redis")
        if name == "get_statistics":
            require(lines[index-3:index] == ["worker.register_birth()", "statistics = get_statistics()",
                                            "data = statistics['queues'][0]"]
                    and "worker = get_worker('async', name=uuid4().hex)" in lines[max(0,index-5):index], "worker")
        if name == "get_scheduler_statistics":
            require("@patch('django_rq.utils.RQ_SCHEDULER_INSTALLED', False)" in lines[max(0,index-4):index], "scheduler")
        return dict(redis_queue=name)
    if name == "get_queue" and case["args"] in (["default"], ["test"], ["test_serializer"], ["django-redis-cache"]):
        require(not case.get("kwargs") and case.get("steps") == [["attribute", "name"]], "queue")
        return dict(redis_queue=case["args"][0])
    if name == "get_queue" and case["args"] == ["url"] and not case.get("kwargs") and case.get("steps") == [
            ["attribute", "connection"], ["attribute", "connection_pool"], ["attribute", "connection_kwargs"],
            ["method", "get", ["password"]]]:
        return dict(queue_name="url")
    if name == "get_queue":
        require(case["args"] in (["url"], ["url_with_db"], ["url_default_db"])
                and case.get("steps") == [["attribute", "name"]] and not case.get("kwargs"), "queue")
        return dict(queue_name=case["args"][0])
    if name == "pretty_print":
        require(not case.get("steps") and len(case["args"]) == 1, "admin")
        return dict(environment_profile="django_admin")
    if name == "redirect_to_elevate":
        require(case.get("steps") == [["attribute", "status_code"]], "redirect")
        return dict(environment_profile="django_redirect")
    if name == "get_commit_mode":
        match = re.fullmatch(r"@override_settings\(RQ=(\{.*\})\)", lines[index - 2]) if index >= 2 else None
        require(match and lines[index - 1].startswith("def test_"), "override")
        options = ast.literal_eval(match[1])
        require(isinstance(options, dict) and set(options) <= {"COMMIT_MODE"}
                and options.get("COMMIT_MODE", "") in ("", "auto", "request_finished", "on_db_commit"), "rq")
        return dict(rq_config=options)
    if name == "get_current_os":
        functions = [fn for fn in ast.parse(text).body if isinstance(fn, ast.FunctionDef)
                     and fn.name == "test_get_current_os" and fn.lineno < case["line"] <= fn.end_lineno]
        require(len(functions) == 1 and len(functions[0].decorator_list) == 1 and 0 <= ordinal < 3
                and lines[index - 1] == "mocker.patch('platform.system', return_value=platform_system)", "system")
        decorator = functions[0].decorator_list[0]
        require(isinstance(decorator, ast.Call) and ast.unparse(decorator.func) == "pytest.mark.parametrize"
                and len(decorator.args) == 2 and not decorator.keywords
                and ast.literal_eval(decorator.args[0]) == "platform_system, expected_os", "params")
        rows = ast.literal_eval(decorator.args[1])
        require(isinstance(rows, list) and all(isinstance(r, tuple) and len(r) == 2 for r in rows)
                and tuple(r[0] for r in rows) == _SYSTEMS, "systems")
        return dict(system_mock=_SYSTEMS[ordinal])
    if source.startswith("rules/"):
        return dict(rule_setup=_rules(case, text, lines))
    return dict(environment_profile="django_minimal")


def _cookies(source, lines, index):
    """只重播目前測試內明列的 Cookie 設定。 Replay literal cookie setup within one test only."""
    start = next((i for i in range(index - 1, max(-1, index - 12), -1) if lines[i].startswith("it(")), None)
    require(start is not None and lines[start].endswith("{"), "cookie block")
    prefix = lines[start + 1:index]
    if source == "src/core/get.ts":
        require(prefix and all(re.fullmatch(r'const out = get\(\);|expect\((?:out|get\("[^"]+"\)|get\(\))\)'
                                             r'\.to(?:Equal|Be)\([^();]*\);', s) for s in prefix[1:]), "stub")
        if prefix[0] == 'vi.stubGlobal("document", undefined);':
            return dict(cookie_stub=None)
        match = re.fullmatch(r'vi\.stubGlobal\("document", \{ cookie: "([^"\\]{0,256})" \}\);', prefix[0])
        require(match, "cookie")
        return dict(cookie_stub=match[1])
    operations = []
    for line in prefix:
        raw = re.fullmatch(r"document\.cookie = '([^'\\]{1,256})';", line)
        setter = re.fullmatch(r"Cookies\.set\('([a-z]+)', '([^'\\]{0,256})'\);", line)
        if raw:
            operations.append(["raw", raw[1]])
        elif setter:
            operations.append(["set", *setter.groups()])
        else:
            require(re.fullmatch(r"assert\.strictEqual\(Cookies\.get\('[a-z]+'\), '[^']*'\);", line), "cookie")
    return dict(cookie_setup=operations)


def _store(lines, index, name):
    """保留上游模擬的輸入順序及重複鍵。 Keep mock input order and duplicate keys."""
    if lines[index - 1] == 'vi.stubGlobal("cookieStore", undefined);':
        return None
    start = next((i for i in range(index - 1, max(-1, index - 16), -1) if lines[i].startswith("it(")), None)
    require(start is not None, "store")
    prefix = " ".join(lines[start + 1:index])
    require(prefix.startswith("const mockStore = { ") and prefix.endswith('}; vi.stubGlobal("cookieStore", mockStore);'),
            "store")
    item = r'\{ name: "([a-z]{1,32})", value: "([a-z0-9]{1,32})" \}'
    if name == "getCookie":
        match = re.search(r'get: vi\.fn\(\)\.mockResolvedValue\(' + item + r'\),', prefix)
        require(match and prefix.count("get:") == 1, "get")
        return [list(match.groups())]
    match = re.search(r'getAll: vi\.fn\(\)\.mockResolvedValue\(\[(.*?)\]\),', prefix)
    require(match and prefix.count("getAll:") == 1 and re.fullmatch("(?:" + item + ", ){1,8}", match[1].strip() + " "),
            "getAll")
    return [list(pair) for pair in re.findall(item, match[1])]


def _haps(case, text):
    """僅重播已識別的設定步驟。 Replay only recognized configuration steps."""
    functions = [f for f in ast.parse(text).body if isinstance(f, ast.FunctionDef)]
    matches = [f for f in functions if f.lineno < case["line"] <= f.end_lineno]
    require(len(matches) == 1 and not case["args"], "function")
    fn = matches[0]
    prefix = [stmt for stmt in fn.body if stmt.lineno < case["line"]]
    require(not fn.decorator_list and any(isinstance(s, ast.Assert) and s.lineno == case["line"]
                                          for s in fn.body), "assertion")
    if case["name"] == "Container":
        require([ast.unparse(s) for s in prefix] == ["haps.Container.configure([])"]
                and case["predicate"] and not case.get("steps"), "container")
        return dict(haps="container")
    steps = case.get("steps", [])
    require(len(steps) == 1 and steps[0][:2] == ["method", "get_var"], "getter")
    if fn.name == "test_configuration_chaining":
        require(prefix and ast.unparse(prefix.pop(0)) ==
                "Configuration().set('a', 1).set('b', 2).env_resolver('d').set('c', 3)", "chain")
        profile = "chain"
    else:
        profile = ast.unparse(fn.args)
        require(profile in ("base_config", "env_config"), "fixture")
        candidates = [f for f in functions if f.name == profile]
        require(len(candidates) == 1 and [ast.unparse(d) for d in candidates[0].decorator_list] == ["pytest.fixture"],
                "fixture")
        operations = [ast.unparse(s) for s in candidates[0].body]
        if profile == "base_config":
            require(operations == ["Configuration.set('var_a', 'a')", "Configuration.set('var_b', 3)",
                                   "@Configuration.resolver('var_c')\ndef _() -> str:\n    return 'c'"], "base")
        else:
            require(operations == ["monkeypatch.setenv('HAPS_var_a', 'a')", "monkeypatch.setenv('VAR_B', 'b')",
                                   "Configuration.env_resolver('var_a')", "Configuration.env_resolver('var_b', 'VAR_B')",
                                   "Configuration.env_resolver('var_c', default='c')",
                                   "Configuration.env_resolver('var_d', default=lambda: 'd')"], "env")
    require(all(isinstance(s, ast.Assert) and re.fullmatch(
        r"assert Configuration\(\)\.get_var\('[a-z_]+'\) == (?:'[a-z]+'|[0-9]+)", ast.unparse(s))
        for s in prefix), "state")
    return dict(haps=profile)


def queue_options(text, queue):
    """只讀取測試佇列的常值。 Extract one literal test queue without evaluating settings."""
    tree = ast.parse(text)
    require(queue in {"url", "url_with_db", "url_default_db"}, "queue")
    declarations = [s for s in tree.body if isinstance(s, ast.Assign) and len(s.targets) == 1
                    and ast.unparse(s.targets[0]) == "RQ_QUEUES"]
    require(len(declarations) == 1 and isinstance(declarations[0].value, ast.Dict), "settings")
    permitted = {declarations[0].targets[0]}
    permitted.update(s.value for s in ast.walk(tree) if isinstance(s, ast.Subscript)
                     and isinstance(s.ctx, ast.Store) and isinstance(s.slice, ast.Constant)
                     and s.slice.value == "django-redis-cache")
    require(all(node in permitted for node in ast.walk(tree)
                if isinstance(node, ast.Name) and node.id == "RQ_QUEUES"), "mutation")
    mapping = declarations[0].value
    keys = [ast.literal_eval(key) for key in mapping.keys]
    require(all(isinstance(key, str) for key in keys) and keys.count(queue) == 1, "keys")
    entry = mapping.values[keys.index(queue)]
    require(isinstance(entry, ast.Dict), "entry")
    options = ast.literal_eval(entry)
    require(len(options) == len(entry.keys) and set(options) <= {"URL", "DB"}
            and isinstance(options.get("URL"), str)
            and re.fullmatch(r"redis://(?:username:password@)?host:1234(?:/[0-9]?)?", options["URL"])
            and type(options.get("DB", 0)) is int and 0 <= options.get("DB", 0) <= 15, "options")
    return options


def verify_settings(text, profile):
    """核對頂層設定宣告。 Verify top-level declarations, ignoring comments and docstrings."""
    name = "urlpatterns" if profile == "django_redirect" else "INSTALLED_APPS"
    declarations = [s.value for s in ast.parse(text).body if isinstance(s, ast.Assign) and len(s.targets) == 1
                    and isinstance(s.targets[0], ast.Name) and s.targets[0].id == name]
    require(len(declarations) == 1 and isinstance(declarations[0], (ast.List, ast.Tuple)), "settings")
    if profile == "django_redirect":
        require(any(ast.unparse(s) == "re_path('^elevate/', views.elevate, name='elevate')"
                    for s in declarations[0].elts), "redirect")
    else:
        require(profile == "django_admin" and "request_token" in ast.literal_eval(declarations[0]), "app")


def _namespace_actions(case, text):
    """從測試前置動作建立結構描述清單。 Derive namespace actions from setup, never from outcomes."""
    functions = [fn for fn in ast.walk(ast.parse(text)) if isinstance(fn, ast.FunctionDef)
                 and fn.lineno < case["line"] <= fn.end_lineno]
    require(len(functions) == 1 and len(case["args"]) == 1 and not case.get("steps"), "namespace")
    fn = functions[0]
    require(not fn.decorator_list and any(stmt.lineno == case["line"] for stmt in fn.body), "scope")
    prefix = [stmt for stmt in fn.body if stmt.lineno < case["line"]]
    if any(ast.unparse(stmt) == "tenant.auto_create_schema = False" for stmt in prefix):
        return _reserved_source(prefix)
    actions = []
    tenant = None
    saved = False
    ident = r"([A-Za-z0-9_]{1,63})"
    for stmt in fn.body:
        if stmt.lineno >= case["line"]:
            break
        line = ast.unparse(stmt)
        if line in ("Client = get_tenant_model()", "domain.save()") or re.fullmatch(
                r"domain = get_tenant_domain_model\(\)\(tenant=tenant, domain='[a-z.]{1,64}'\)", line):
            continue
        if re.fullmatch(r"self\.assert(?:True|False)\(schema_exists\((?:tenant\.schema_name|'[\w]+')\)\)", line):
            continue
        create = re.fullmatch(r"tenant = (?:Client|get_tenant_model\(\))\(schema_name='" + ident + "'\\)", line)
        direct = re.fullmatch(r"Client\(schema_name='" + ident + r"'\)\.save\(\)", line)
        rename = re.fullmatch(r"schema_rename\((?:tenant, '|tenant=Client\.objects\.filter\(pk=tenant\.pk\)"
                              r"\.first\(\), new_schema_name=')" + ident + r"'\)", line)
        if line == "self.addCleanup(lambda: get_tenant_model().objects.get(pk=tenant.pk).delete(force_drop=True))":
            continue
        if re.fullmatch(r"self\.assertEqual\((?:get_tenant_model\(\)\.objects\.get\(pk=tenant\.pk\)|tenant)"
                        r"\.schema_name, '[A-Za-z0-9_]{1,63}'\)", line):
            continue
        if line == "self.assertFalse(hasattr(tenant, '_renamed_to_schema_name'))":
            continue
        if isinstance(stmt, ast.With) and saved:
            actions.append(_rename_context(stmt, tenant))
        elif direct:
            actions.append(["create", direct[1]])
        elif create and tenant is None:
            tenant = create[1]
        elif line == "tenant.save()" and tenant and not saved:
            actions.append(["create", tenant])
            saved = True
        elif rename and saved:
            actions.append(["rename", tenant, rename[1]])
            tenant = rename[1]
        else:
            raise ValueError("namespace setup")
    require(0 < len(actions) <= 4, "actions")
    return dict(pg_actions=actions)


def verify_rds(text):
    """只接受沒有額外操作的 RDS 模擬。 Require the exact offline RDS fixture."""
    fixtures = [fn for fn in ast.parse(text).body if isinstance(fn, ast.FunctionDef) and fn.name == "rds_client"]
    require(len(fixtures) == 1 and ast.unparse(fixtures[0]) == (
        "@pytest.fixture\ndef rds_client():\n    with mock_aws():\n        session = boto3.session.Session()\n"
        "        client = session.client(service_name='rds', region_name='us-west-2')\n        yield client"), "mock")


def _rename_context(stmt, tenant):
    """只辨識已知的巢狀前置操作。 Match known nested setup actions."""
    lines = ast.unparse(stmt).splitlines()
    match = re.fullmatch(r"schema_rename\(tenant, '([A-Za-z0-9_]{1,63})'(?:, save=save)?\)", lines[-1].strip())
    if match:
        target = match[1]
        if lines[:-1] == ["with override_settings(TENANT_REJECT_EXISTING_SCHEMA=True):"]:
            return ["reject_existing", tenant, target]
        if lines[:-1] == ["with mock.patch.object(tenant, 'save', side_effect=ValidationError('boom')):",
                          "    with self.assertRaises(ValidationError):"]:
            return ["rollback", tenant, target]
        if lines[:-1] == [f"with override_settings(PG_EXTRA_SEARCH_PATHS=['{target}']):",
                          "    for save in (True, False):", "        with self.subTest(save=save):",
                          "            with self.assertRaisesRegex(ValidationError, 'reserved'):"]:
            return ["reserved", tenant, target]
    if lines[:-1] == ["with self.assertRaisesRegex(ValidationError, 'New schema name already exists'):"]:
        case = re.fullmatch(r"    schema_rename\(tenant=Client\.objects\.filter\(pk=tenant\.pk\)\.first\(\), "
                            r"new_schema_name='([A-Za-z0-9_]{1,63})'\)", lines[-1])
        if case and case[1].lower() == tenant.lower():
            return ["collision", tenant, case[1]]
    raise ValueError("unsupported rename")


def queue_users(text, line):
    """只接受本機雙佇列設定。 Accept only the local two-queue group."""
    functions = [fn for fn in ast.walk(ast.parse(text)) if isinstance(fn, ast.FunctionDef)
                 and fn.lineno < line <= fn.end_lineno and len(fn.decorator_list) == 1]
    require(len(functions) == 1, "queue group")
    override = ast.unparse(functions[0].decorator_list[0])
    match = re.fullmatch(
        r"override_settings\(RQ_QUEUES=\{'z-default': QUEUES\['default'\], "
        r"'a-custom': \{\*\*QUEUES\['test1'\], 'ASYNC': False, 'USERNAME': '([a-z]{1,20})'\}, "
        r"'b-second': \{\*\*QUEUES\['test1'\], 'USERNAME': '([a-z]{1,20})'\}\}\)", override)
    require(match, "queues")
    return list(match.groups())


def _reserved_source(prefix):
    """核對保留結構描述的完整前置順序。 Verify reserved namespace setup in order."""
    name = r"([A-Za-z0-9_]{1,63})"
    steps = [ast.unparse(stmt) for stmt in prefix]
    source = "public"
    extra = re.fullmatch(r"self\._create_plain_schema\('" + name + r"'\)", steps[0])
    if extra:
        source = extra[1]
        steps.pop(0)
    require(len(steps) >= 7 and re.fullmatch(r"tenant = get_tenant_model\(\)\(schema_name='" + name + r"'\)", steps[0]),
            "tenant")
    update = repr(source) if extra else "get_public_schema_name()"
    require(steps[1:6] == ["tenant.auto_create_schema = False", "tenant.save()", "self.addCleanup(self._drop, tenant)",
                           f"get_tenant_model().objects.filter(pk=tenant.pk).update(schema_name={update})",
                           "tenant.refresh_from_db()"], "tenant state")
    lines = [s.strip() for s in steps[6].splitlines()]
    if extra:
        require(lines.pop(0) == f"with override_settings(PG_EXTRA_SEARCH_PATHS=['{source}']):", "search path")
    require(len(lines) == 2 and lines[0] == "with self.assertRaisesRegex(ValidationError, 'reserved'):", "reserved")
    target = re.fullmatch(r"schema_rename\(tenant, '" + name + r"'" + ("" if extra else ", save=False") + r"\)", lines[1])
    require(target and steps[7:] in ([], [f"self.assertTrue(schema_exists('{source}'))"]), "rename")
    actions = [["create", source]] if extra else []
    return dict(pg_actions=actions + [["reserved_source", source, target[1]]])
