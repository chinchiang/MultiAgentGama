"""從已釘選的測試重建有限前置條件，不執行測試程式。
Derive bounded setup from pinned test text without executing tests."""
import ast
import re

from check_calibration import require


_TARGETS = {
    "src/django_iam_dbauth/aws/mysql/base.py": {"DatabaseWrapper"},
    "src/django_iam_dbauth/aws/postgresql/base.py": {"DatabaseWrapper"},
    "haps/config.py": {"Configuration"},
    "haps/__init__.py": {"Container"},
    "app/api/fetch-url/route.ts": {"stripTagPair"},
    "src/agy-command.ts": {"isCommandDef"},
    "src/agy-runner.ts": {"redactError", "parseConversationIdFromLog"},
    "src/config.js": {"shouldReadStdin"},
    "src/async/cookieStoreAdapter.ts": {"getCookie", "getAllCookies"},
    "src/es-cookie.ts": {"get", "getAll"},
    "src/core/get.ts": {"get"},
    "src/core/tweakcc.ts": {"getConfiguredTweakccSpec"},
    "src/config.ts": {"reauthWarnDays"},
    "src/tiktok/humanizer.ts": {"isEnabled"},
    "src/auth/utils.ts": {"getAccountMode"},
    "src/auth/paths.js": {"getAccountMode"},
    "src/index.ts": {"colord"},
    "src/lib/share-redaction.ts": {"isSensitivePropertyKey"},
    "src/lib/charts.ts": {"renderNumberLabels"},
    "src/lib/stripe-provider.ts": {"formatStripeAmount", "isStripeRestrictedKey"},
    "src/lib/date.ts": {"parseUtcTimestamp"},
    "src/lib/provider-secrets.ts": {"decryptProviderSecret"},
    "django_rq/queues.py": {"get_commit_mode", "get_queue", "get_queue_by_connection"},
    "request_token/admin.py": {"pretty_print"},
    "elevate/views.py": {"redirect_to_elevate"},
    "promptshell/format_utils.py": {"get_current_os"},
    "rules/permissions.py": {"perm_exists", "has_perm"},
    "rules/rulesets.py": {"rule_exists", "test_rule"},
    "django_tenants/utils.py": {"quote_schema_name", "schema_exists"},
    "rolepermissions/roles.py": {"retrieve_role"},
    "rolepermissions/checkers.py": {"has_role", "has_permission"},
    "request_token/models.py": {"RequestToken"},
    "django_rq/workers.py": {"get_worker"},
    "django_rq/utils.py": {"get_statistics", "get_scheduler_statistics"},
    "drf_spectacular/plumbing.py": {"analyze_named_regex_pattern", "get_relative_url", "force_instance"},
    "model_utils/fields.py": {"UrlsafeTokenField", "get_excerpt"},
}
_KEYS = {"reauthWarnDays": "REAUTH_WARN_DAYS", "isEnabled": "HUMANIZER", "getAccountMode": "GOOGLE_ACCOUNT_MODE"}
_SYSTEMS = ("Linux", "Windows", "Darwin")


def supports(case):
    source = case["source"]
    return (case["name"] in _TARGETS.get(source, ())
            and case["runtime"] == ("python" if source.endswith(".py") else "node")
            and bool(case.get("awaited")) == (source == "src/async/cookieStoreAdapter.ts")
            and not case.get("requires_authorization")
            and not any(k in case for k in ("fixture", "platform_scope", "unresolved_path", "setup", "locale")))


def _environment(case, lines, index):
    name = case["name"]
    if name == "getConfiguredTweakccSpec":
        match = re.fullmatch(r"withEnv\('CC_MIRROR_TWEAKCC_VERSION', (undefined|'latest'|'[0-9.]{1,32}'), \(\) => \{",
                             lines[index - 1])
        require(match and "process.env[key] = value;" in lines and "delete process.env[key];" in lines, "helper")
        return {"CC_MIRROR_TWEAKCC_VERSION": None if match[1] == "undefined" else match[1][1:-1]}
    key = _KEYS[name]
    if name == "isEnabled":
        require(index >= 2 and lines[index - 2] == "resetConfig();", "reset")
    if case["source"] == "src/auth/paths.js":
        require(index >= 2 and lines[index - 1].startswith("expect(getAccountMode())."), "account")
        index -= 1
    previous = lines[index - 1]
    unset = f"delete process.env.{key};"
    if previous == unset:
        return {key: None}
    mode = re.fullmatch(r"process\.env\.NODE_ENV = '(test|production)';", previous)
    if mode:
        require(name == "getAccountMode" and index >= 2 and lines[index - 2] == unset, "mode")
        return {key: None, "NODE_ENV": mode[1]}
    match = re.fullmatch(r"process\.env\." + key + r" = '([a-zA-Z0-9_.-]{1,64})';", previous)
    require(match, "assignment")
    return {key: match[1]}


def _rules(case, text, lines):
    functions = [fn for fn in ast.walk(ast.parse(text)) if isinstance(fn, ast.FunctionDef)
                 and fn.lineno < case["line"] <= fn.end_lineno]
    require(len(functions) == 1, "function")
    prefix = lines[functions[0].lineno:case["line"] - 1]
    instance = "ruleset = RuleSet()" in prefix
    kind, key = ("rule", "somerule") if case["source"] == "rules/rulesets.py" else ("perm", "can_edit_book")
    require(case["args"] == [key], "key")
    operations = []
    for i, line in enumerate(prefix):
        if not re.search(r"(?:add|set|remove)_(?:rule|perm)\(", line):
            continue
        match = re.fullmatch(r'(ruleset\.)?((?:add|set|remove)_' + kind + r')\("' + key
                             + r'"(?:, (always_true|always_false))?\)', line)
        require(match and bool(match[1]) == instance and (match[3] is None) == match[2].startswith("remove"), "rule")
        operations.append([match[2], key, match[3], i > 0 and prefix[i - 1] == "with self.assertRaises(KeyError):"])
    require(0 < len(operations) <= 4 and operations[0][0] == "add_" + kind, "operations")
    return dict(instance=instance, operations=operations)


def derive(case, text, ordinal=0):
    """只接受來源中可追溯的輸入，從不讀取預期答案。
    Derive inputs only, independently of expected answers."""
    require(supports(case), "setup")
    lines = [line.strip() for line in text.splitlines()]
    index = case["line"] - 1
    require(0 < index < len(lines), "line")
    source, name = case["source"], case["name"]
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
