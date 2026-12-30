"""從已釘選的測試重建有限前置條件，不執行測試程式。
Derive bounded setup from pinned test text without executing tests."""
import ast
import json
import re

from check_calibration import require


_TARGETS = {
    "vies/types.py": {"VATIN"},
    "gist_40_request.py": {"token_auth_string"},
    "src/extensions/indexeddb.ts": {"default"},
    "src/extensions/proxy.ts": {"default"},
    "openplanter-desktop/frontend/src/components/InputBar.ts": {"createInputBar"},
    "openplanter-desktop/frontend/src/components/ChatPane.ts": {"createChatPane"},
    "openplanter-desktop/frontend/src/components/StatusBar.ts": {"createStatusBar"},
    "celery_once/helpers.py": {"import_backend"},
    "perplexity_async/client.py": {"Client"},
    "perplexity_async/labs.py": {"LabsClient"},
    "fastapi_contrib/db/utils.py": {"get_models"},
    "fs/__init__.py": {"open_fs"},
    "dependency_check.py": {"dc_opts"},
    "src/config/TransportConfig.ts": {"parseArgs"},
    "celery_once/backends/file.py": {"File"},
    "src/imgkit/__init__.py": {"IMGKit", "from_string", "from_file"},
    "pdfkit/__init__.py": {"PDFKit"},
    "src/messaging/inbound/mention-registry.ts": {"lookupByName"},
    "src/messaging/inbound/bot-loop-guard.ts": {"botLoopStateSize"},
    "src/lib/locate-code.ts": {"locateCodeInTab"},
    "src/path-utils.ts": {"normalizePath"},
    "src/client.ts": {"loadConfigFromEnv"},
    "app/llama_ctypes.py": {"_lib_candidates"},
    "app/profiles.py": {"resolve_profile"},
    "src/config.py": {"Settings"},
    "src/server.ts": {"getProxyUrl"},
    "src/paths.ts": {"libraryDir", "mdDir"},
    "src/sultan/api.py": {"Sultan"},
    "credstash.py": {"get_session", "listSecrets"},
    "idea_generation.py": {"score_titles"},
    "src/notebookllama/utils.py": {"get_llamacloud_base_url"},
    "src/global/env.ts": {"envBoolean"},
    "verticals/config.py": {"load_config"},
    "src/youtube_mcp/tools/channel.py": {"youtube_get_video", "youtube_get_channel", "youtube_list_videos"},
    "src/youtube_mcp/tools/comments.py": {"youtube_list_comments", "youtube_post_comment",
                                          "youtube_reply_to_comment", "youtube_delete_comment"},
    "src/youtube_mcp/tools/playlists.py": {"youtube_create_playlist", "youtube_update_playlist",
                                           "youtube_delete_playlist", "youtube_add_to_playlist",
                                           "youtube_remove_from_playlist"},
    "src/youtube_mcp/tools/publishing.py": {"youtube_update_video", "youtube_delete_video",
                                           "youtube_set_thumbnail", "youtube_upload_video"},
    "src/youtube_mcp/tools/reporting.py": {"youtube_reporting_download", "youtube_reporting_list_types", "youtube_reporting_create_job",
                                           "youtube_reporting_list_jobs", "youtube_reporting_list_reports"},
    "src/youtube_mcp/tools/search.py": {"youtube_trending"},
    "src/youtube_mcp/tools/analytics.py": {"youtube_analytics_overview"},
    "src/lib/chong-store.ts": {"getChongCode", "getCounts", "getMark", "toggleMark"},
    "src/lib/settings.ts": {"getSavedLocale"},
    "source/helper.ts": {"isRunningInAmazonLinux2023"},
    "src/modules/user/demo-admin.util.ts": {"isBuiltInAdminAccount", "isDemoAdminProtectionEnabled"},
    "src/config/database.config.ts": {"buildDataSourceOptions"},
    "src/config/oss.config.ts": {"buildOssConfig"},
    "src/shared/database/query.util.ts": {"containing"},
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
    "src/config.ts": {"reauthWarnDays", "loadConfig"},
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
            and bool(case.get("awaited")) == (source in ("src/extensions/indexeddb.ts", "src/async/cookieStoreAdapter.ts",
                                                   "perplexity_async/client.py", "perplexity_async/labs.py"))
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


_STORAGE_MOCK = """beforeEach(() => {
storageMock = {};
vi.stubGlobal("localStorage", {
getItem: vi.fn((key: string) => storageMock[key] ?? null),
setItem: vi.fn((key: string, val: string) => {
storageMock[key] = val;
}),
removeItem: vi.fn((key: string) => {
delete storageMock[key];
}),
clear: vi.fn(() => {
storageMock = {};
}),
});
});"""


def _test_prefix(lines, index):
    """只取直接測試區塊。 Read a single direct test block."""
    for start in range(index - 1, max(-1, index - 48), -1):
        if re.fullmatch(r'it\("[^"]{1,128}", (?:async )?\(\) => \{', lines[start]):
            return [s for s in lines[start + 1:index] if s and not s.startswith("//")]
    raise ValueError("scope")


def _offline_binding(prefix):
    """核對查詢及同步兩個離線回應。 Require both offline lookup and sync responses."""
    match = re.fullmatch(
        r'const fetchMock = vi\.fn\(\)\.mockImplementation\(\(url: string\) => \{ '
        r'if \(url\.includes\("/api/chong-code/check\?code=([a-z0-9]{6,16})"\)\) \{ '
        r'return Promise\.resolve\(\{ ok: true, json: async \(\) => \(\{ exists: true, available: false \}\), \}\); \} '
        r'if \(url\.includes\("/sync"\)\) \{ return Promise\.resolve\(\{ ok: true, '
        r'json: async \(\) => \(\{ code: "\1", syncedAt: (\d{1,12}), items: \[\] \}\), \}\); \} '
        r'return Promise\.resolve\(\{ ok: true, json: async \(\) => \(\{ exists: false \}\), \}\); \}\); '
        r'vi\.stubGlobal\("fetch", fetchMock\); '
        r'const resInvalid = await \(await import\("\.\./src/lib/chong-store"\)\)\.bindExistingChongCode\("(\d{1,4})"\); '
        r'expect\(resInvalid\.success\)\.toBe\((?:true|false)\); '
        r'const resValid = await \(await import\("\.\./src/lib/chong-store"\)\)\.bindExistingChongCode\("\1"\); '
        r'expect\(resValid\.success\)\.toBe\((?:true|false)\);', " ".join(prefix))
    require(match, "binding")
    return dict(storage_writes=[], binding=[match[3], match[1], int(match[2])])


def _storage_writes(case, lines, index):
    """只取儲存操作的常值引數。 Collect only literal storage mutations."""
    prefix = _test_prefix(lines, index)
    require("\n".join(lines[:index]).count(_STORAGE_MOCK) == 1 and not case.get("steps"), "storage")
    name = case["name"]
    require(name + "(" in lines[index] or (name == "toggleMark" and
            re.fullmatch(r'expect\(res[23]\)\..+', lines[index]) and prefix and
            prefix[-1].startswith("const " + lines[index][7:11] + " = toggleMark(")), "call")
    if name == "getChongCode" and prefix and prefix[0].startswith("const fetchMock ="):
        return _offline_binding(prefix)
    if name == "toggleMark":
        require(prefix and re.fullmatch(r'const res[23] = toggleMark\("([A-Z0-9-]{1,24})", "(done|wish)"\);',
                                        prefix[-1]), "toggle")
        prefix.pop()
    actions = []
    for stmt in prefix:
        if re.fullmatch(r'expect\((?:getCounts\(\)|getChongCode\(\)|getSavedLocale\(\)|'
                        r'getMark\("[A-Z0-9-]+"\)|res[1-3])\)\.to(?:Be|Equal)\([\w":, {}-]+\);', stmt):
            continue
        locale = re.fullmatch(r'saveLocale\("(en|auto|zh-hant)"\);', stmt)
        mark = re.fullmatch(r'(?:const res[1-3] = )?toggleMark\("([A-Z0-9-]{1,24})", "(done|wish)"'
                            r'(?:, \{ title: "([A-Za-z ]{1,64})" \})?\);', stmt)
        code = re.fullmatch(r'setChongCode\("([A-Za-z0-9]{6,16})"\);', stmt)
        remove = re.fullmatch(r'removeMark\("([A-Z0-9-]{1,24})"\);', stmt)
        if name == "getSavedLocale":
            require(locale, "locale")
            actions.append(["saveLocale", locale[1]])
        elif name == "getChongCode" and code:
            actions.append(["setChongCode", code[1]])
        elif name == "getChongCode" and stmt == "clearChongCode();":
            actions.append(["clearChongCode"])
        elif name in ("getMark", "getCounts", "toggleMark") and mark:
            action = ["toggleMark", mark[1], mark[2]]
            if mark[3]:
                action.append({"title": mark[3]})
            actions.append(action)
        elif name == "getMark" and remove:
            actions.append(["removeMark", remove[1]])
        else:
            raise ValueError("storage setup")
    require(len(actions) <= 8, "writes")
    return dict(storage_writes=actions)


def _cloud_runtime(case, lines, index):
    """限制執行環境變數。 Restrict cloud runtime environment variables."""
    require(case["args"] == [20] and "isRunningInAmazonLinux2023(20)" in lines[index], "runtime")
    env = dict.fromkeys(("AWS_EXECUTION_ENV", "AWS_LAMBDA_JS_RUNTIME", "CODEBUILD_BUILD_IMAGE", "VERCEL"))
    prefix = _test_prefix(lines, index)
    require(prefix, "runtime")
    for stmt in "\n".join(prefix).replace("=\n", "= ").splitlines():
        change = re.fullmatch(r'process\.env\["(\w+)"\] = "([\w./:-]{1,80})";', stmt)
        delete = re.fullmatch(r'delete process\.env\["(\w+)"\];', stmt)
        require((change or delete) and (change or delete)[1] in env, "environment")
        if change:
            env[change[1]] = change[2]
        else:
            env[delete[1]] = None
    return dict(env=env)


def _video_reply(text, value):
    """只替換單一回傳式的純量參數。 Substitute scalar parameters in one return expression."""
    helpers = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)
               and n.name == "_make_video_resource"]
    require(len(helpers) == 1 and not helpers[0].decorator_list, "video helper")
    fn = helpers[0]
    body = fn.body[int(ast.get_docstring(fn) is not None):]
    require(len(body) == 1 and isinstance(body[0], ast.Return) and isinstance(body[0].value, ast.Dict)
            and not (fn.args.vararg or fn.args.kwarg or fn.args.posonlyargs or fn.args.kwonlyargs)
            and len(fn.args.args) == len(fn.args.defaults) <= 12, "factory")
    params = {}
    for arg, default in zip(fn.args.args, fn.args.defaults, strict=True):
        require(isinstance(default, ast.Constant) and type(default.value) in (str, int)
                and len(str(default.value)) <= 128 and arg.arg not in params, "scalar")
        params[arg.arg] = default.value
    call = re.fullmatch(r"\{'items': \[_make_video_resource\(video_id='([A-Za-z0-9_-]{1,64})'\)\]\}",
                        ast.unparse(value))
    require(call and "video_id" in params and len(ast.unparse(body[0])) <= 4096, "resource")
    params["video_id"] = call[1]

    class Substitute(ast.NodeTransformer):
        def visit_Name(self, node):
            require(node.id in params, "parameter")
            return ast.Constant(params[node.id])

        def visit_Call(self, node):
            require(isinstance(node.func, ast.Name) and node.func.id == "str" and "str" not in params
                    and not node.keywords and len(node.args) == 1 and isinstance(node.args[0], ast.Name), "conversion")
            return ast.Constant(str(self.visit_Name(node.args[0]).value))

        def visit_JoinedStr(self, node):
            parts = []
            for item in node.values:
                if isinstance(item, ast.Constant):
                    parts.append(item.value)
                else:
                    require(isinstance(item, ast.FormattedValue) and isinstance(item.value, ast.Name)
                            and not item.format_spec and item.conversion == -1, "format")
                    parts.append(str(self.visit_Name(item.value).value))
            return ast.Constant("".join(parts))

    return ast.Dict(keys=[ast.Constant("items")], values=[ast.List(elts=[
        Substitute().visit(body[0].value)], ctx=ast.Load())])


def _service_setup(case, text):
    """只取模擬服務的常值回應。 Read literal responses from a bounded mock chain."""
    module = case["source"][4:-3].replace("/", ".")
    area = module.split(".")[-1]
    alias = {"analytics": "analytics", "reporting": "reporting"}.get(area)
    builder = "build_youtube" + ("_" + alias if alias else "") + "_service"
    service = "mock_" + (alias or "yt")
    functions = [node for node in ast.walk(ast.parse(text)) if isinstance(node, ast.FunctionDef)
                 and node.lineno < case["line"] <= node.end_lineno]
    require(len(functions) == 1, "scope")
    fn = functions[0]
    patches = [f"patch('{module}.auth')"]
    if not alias:
        patches.append(f"patch('{module}.quota')")
    arguments = ["self", "mock_auth"] if alias else ["self", "mock_quota", "mock_auth"]
    media = case["name"] in ("youtube_set_thumbnail", "youtube_upload_video")
    if media:
        patches = [f"patch('{module}.MediaFileUpload')", *patches, "patch('os.path.exists', return_value=True)"]
        arguments = ["self", "mock_exists", "mock_quota", "mock_auth", "mock_media"]
    require([ast.unparse(d) for d in fn.decorator_list] == patches, "patches")
    require([arg.arg for arg in fn.args.args] == arguments, "mock arguments")
    prefix = [n for n in fn.body if n.lineno < case["line"]]
    if ast.get_docstring(fn) is not None:
        prefix = prefix[1:]
    factory = "MagicMock()"
    if len(prefix) >= 2 and ast.unparse(prefix[1]) == "mock_yt = _make_mock_youtube()":
        helpers = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)
                   and n.name == "_make_mock_youtube"]
        require(len(helpers) == 1 and not helpers[0].decorator_list and not ast.unparse(helpers[0].args),
                "factory")
        body = helpers[0].body[int(ast.get_docstring(helpers[0]) is not None):]
        require(len(body) == 1 and ast.unparse(body[0]) == "return MagicMock()", "factory")
        factory = "_make_mock_youtube()"
    require(4 <= len(prefix) <= 7 and [ast.unparse(n) for n in prefix[:3]] == [
        f"from {module} import {case['name']}", f"{service} = {factory}",
        f"mock_auth.{builder}.return_value = {service}"], "builder")
    call = prefix[-1]
    require(isinstance(call, ast.Assign) and len(call.targets) == 1 and ast.unparse(call.targets[0]) == "result"
            and isinstance(call.value, ast.Call) and ast.unparse(call.value.func) == case["name"], "call")
    if case["name"] == "youtube_list_videos":
        require(not case["args"] and case.get("kwargs") == {"playlist_id": "PL1", "max_results": 20}
                and [ast.unparse(n) for n in prefix[3:]] == [
                    "mock_yt.playlistItems().list.side_effect = _make_playlist_server(total=0)",
                    "result = youtube_list_videos(playlist_id='PL1', max_results=20)"], "empty playlist")
        helpers = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)
                   and n.name == "_make_playlist_server"]
        require(len(helpers) == 1 and not helpers[0].decorator_list, "server")
        helper = helpers[0]
        if ast.get_docstring(helper) is not None:
            helper.body.pop(0)
        expected = ast.parse("""def _make_playlist_server(total, page_size_cap=50):
    state = {'cursor': 0}

    def side_effect(**kwargs):
        page_size = min(kwargs['maxResults'], page_size_cap)
        token = kwargs.get('pageToken')
        assert token is None or token == f"tok{state['cursor']}"
        start = state['cursor']
        end = min(start + page_size, total)
        items = [{'id': f'pli_{i}', 'contentDetails': {'videoId': f'vid_{i}'}} for i in range(start, end)]
        state['cursor'] = end
        resp = {'items': items, 'pageInfo': {'totalResults': total}}
        if end < total:
            resp['nextPageToken'] = f'tok{end}'
        return MagicMock(execute=MagicMock(return_value=resp))
    return side_effect""").body[0]
        require(ast.dump(helper) == ast.dump(expected), "pagination")
        return dict(service_builder=builder, service_responses=[], mock_quota=True, empty_playlist=True)
    responses = []
    for node in prefix[3:-1]:
        require(isinstance(node, ast.Assign) and len(node.targets) == 1, "assignment")
        path = ast.unparse(node.targets[0])
        require(path.startswith(service + ".") and path.endswith("().execute.return_value"), "response")
        chain = path[len(service) + 1:-len("().execute.return_value")].split("().")
        require(2 <= len(chain) <= 3 and all(key in {"jobs", "reports", "reportTypes", "videos", "channels",
                "comments", "commentThreads", "playlists", "playlistItems", "thumbnails", "set", "list", "create",
                "query", "insert", "update"} for key in chain), "chain")
        if case["name"] == "youtube_get_video" and "_make_video_resource(" in ast.unparse(node.value):
            node.value = _video_reply(text, node.value)
        require(len(ast.unparse(node.value)) <= 4096 and all(isinstance(term, (ast.Dict, ast.List, ast.Load,
                ast.Constant)) for term in ast.walk(node.value)), "literal")
        reply = ast.literal_eval(node.value)
        require(isinstance(reply, dict) and all(isinstance(key, str) for key in reply), "payload")
        try:
            json.dumps(reply, allow_nan=False)
        except TypeError as exc:
            raise ValueError("payload") from exc
        responses.append([chain, reply])
    fixture = dict(service_builder=builder, service_responses=responses, mock_quota=not alias)
    if media:
        args = [ast.literal_eval(arg) for arg in call.value.args]
        kwargs = {kw.arg: ast.literal_eval(kw.value) for kw in call.value.keywords}
        require(args == case["args"] and kwargs == case.get("kwargs", {}) and None not in kwargs, "arguments")
        path = args[1] if len(args) == 2 else kwargs.get("file_path")
        require(isinstance(path, str) and re.fullmatch(r"/tmp/[a-zA-Z0-9_-]{1,64}[.](?:jpg|mp4)", path), "media")
        fixture["media_path"] = path
    return fixture


def _config_file(case, text):
    """核對檔案模擬。 Verify file mock declarations and content."""
    functions = [node for node in ast.walk(ast.parse(text)) if isinstance(node, ast.FunctionDef)
                 and node.lineno < case["line"] <= node.end_lineno]
    require(len(functions) == 1 and not case["args"], "configuration")
    fn = functions[0]
    require([ast.unparse(d) for d in fn.decorator_list] == ["patch('verticals.config.CONFIG_FILE')"]
            and [a.arg for a in fn.args.args] == ["self", "mock_path"], "configuration patch")
    prefix = [n for n in fn.body if n.lineno < case["line"]]
    if len(prefix) == 1 and ast.unparse(prefix[0]) == "mock_path.exists.return_value = False":
        return dict(config_text=None)
    require(len(prefix) == 2 and ast.unparse(prefix[0]) == "mock_path.exists.return_value = True", "exists")
    item = prefix[1]
    require(isinstance(item, ast.Assign) and len(item.targets) == 1
            and ast.unparse(item.targets[0]) == "mock_path.read_text.return_value", "read")
    value = item.value
    if isinstance(value, ast.Call):
        require(ast.unparse(value.func) == "json.dumps" and not value.keywords and len(value.args) == 1
                and isinstance(value.args[0], ast.Dict) and len(value.args[0].keys) <= 16
                and all(isinstance(n, ast.Constant) and type(n.value) is str
                        for n in value.args[0].keys + value.args[0].values), "configuration data")
        content = json.dumps(ast.literal_eval(value.args[0]))
    else:
        require(isinstance(value, ast.Constant) and type(value.value) is str, "text")
        content = value.value
    require(len(content) <= 2048, "text")
    return dict(config_text=content)


def _region_environment(case, text):
    """限制端點設定的來源。 Only read literal endpoint settings from patch.dict."""
    functions = [node for node in ast.walk(ast.parse(text)) if isinstance(node, ast.FunctionDef)
                 and node.lineno < case["line"] <= node.end_lineno]
    require(len(functions) == 1 and not case["args"], "region")
    fn = functions[0]
    prefix = [ast.unparse(n) for n in fn.body if n.lineno < case["line"]]
    require(len(fn.decorator_list) == 1 and prefix[int(ast.get_docstring(fn) is not None):] ==
            ["result = get_llamacloud_base_url()"], "scope")
    patch = fn.decorator_list[0]
    require(isinstance(patch, ast.Call) and ast.unparse(patch.func) == "patch.dict" and len(patch.args) == 2
            and ast.unparse(patch.args[0]) == "os.environ" and isinstance(patch.args[1], ast.Dict)
            and [ast.unparse(k) for k in patch.keywords] in ([], ["clear=True"]), "region")
    data = patch.args[1]
    require(len(data.keys) <= 2 and all(isinstance(n, ast.Constant) and type(n.value) is str
            for n in data.keys + data.values), "region")
    env = ast.literal_eval(data)
    require(len(env) == len(data.keys) and set(env) <= {"LLAMACLOUD_REGION", "LLAMACLOUD_BASE_URL"}
            and all(re.fullmatch(r"[A-Za-z ./:-]{1,80}", v) for v in env.values()), "region")
    return dict(base_env=env)


def _config_loop(case, lines, index):
    """從列舉值重播每次設定。 Replay every literal flag value in a loop."""
    fields = {"enableTelegramLogin": "ENABLE_TELEGRAM_LOGIN", "enableTelegramReactions": "ENABLE_TELEGRAM_REACTIONS",
              "showTurnTokenUsage": "SHOW_TURN_TOKEN_USAGE"}
    field = next((k for k in fields if case.get("steps") == [["attribute", k]]), None)
    require(field and not case["args"] and lines[index].startswith(f"expect(config.{field})."), "field")
    key = fields[field]
    prefix = _test_prefix(lines, index)
    require(prefix[:2] == ['process.env.TELEGRAM_BOT_TOKEN = "bot-token";',
                          'process.env.TELEGRAM_ALLOWED_USER_IDS = "123";'] and len(prefix) >= 6, "environment")
    tables = {}
    for name, line in zip(("truthyValues", "falsyValues"), prefix[2:4], strict=True):
        match = re.fullmatch(r"const " + name + r" = (\[.*\]);", line)
        require(match, "table")
        values = json.loads(match[1])
        require(1 <= len(values) <= 12 and all(type(v) is str and re.fullmatch("[a-z0-9]{1,8}", v)
                                              for v in values), "flags")
        tables[name] = values
    require(prefix[-1] == "const config = loadConfig();", "load")
    if prefix[-2] == f"delete process.env.{key};":
        values = [None]
    else:
        loop = re.fullmatch(r"for \(const value of (truthyValues|falsyValues)\) \{", prefix[-3])
        require(loop and prefix[-2] == f"process.env.{key} = value;", "loop")
        values = tables[loop[1]]
    return dict(env_rows=[{"TELEGRAM_BOT_TOKEN": "bot-token", "TELEGRAM_ALLOWED_USER_IDS": "123", key: value}
                          for value in values])


def _demo_flags(case, lines, index):
    """逐列檢查布林設定表。 Validate every row of a boolean settings table."""
    admin = case["name"] == "isDemoAdminProtectionEnabled"
    key = "DEMO_MODE" if admin else "IS_DEMO"
    require(case["args"] == ([] if admin else ["IS_DEMO"]) and not case.get("steps")
            and "delete process.env[key]" in lines[:index] and case["name"] + "(" in lines[index], "flag")
    body = [s for s in lines[:index] if s]
    start = next((i for i in range(len(body) - 1, max(-1, len(body) - 36), -1)
                  if body[i].startswith(("it.each([", "it('"))), None)
    require(start is not None, "scope")
    base = {"IS_DEMO": None}
    if admin:
        base["DEMO_MODE"] = None
    if body[start] == "it.each([":
        end = next((i for i in range(start + 1, len(body)) if body[i].startswith("])(")), None)
        require(end and body[end].endswith("(value) => {") and body[end + 1:] ==
                (["if (typeof value !== 'undefined')"] if admin else []) + [f"process.env.{key} = value"], "table")
        raw = " ".join(body[start + 1:end])
        require(re.fullmatch(r"""[a-zA-Z0-9,' "\\]{1,512}""", raw), "flags")
        raw = re.sub(r"^undefined,", "None,", raw)
        try:
            values = ast.literal_eval("[" + raw + "]")
        except SyntaxError as exc:
            raise ValueError("flags") from exc
        require(1 <= len(values) <= 24 and all(v is None or type(v) is str and len(v) <= 32 for v in values), "flags")
        rows = [{**base, key: v} for v in values]
    else:
        for stmt in body[start + 1:]:
            if stmt.startswith("expect(" + case["name"] + "(") and re.fullmatch(r"[^;]+\.toBe\((true|false)\)", stmt):
                continue
            change = re.fullmatch(r"process\.env\.(\w+) = '([a-z0-9.]+)'", stmt)
            if change and change[1] in base:
                base[change[1]] = change[2]
            elif admin and stmt == "delete process.env.DEMO_MODE":
                base["DEMO_MODE"] = None
            else:
                raise ValueError("flag state")
        rows = [base]
    return dict(env_rows=rows, **({"environment_profile": "tsconfig_tilde", "entry": case["source"]} if admin else {}))


def _session_setup(case, text):
    """只重播測試替身與快取操作。 Recreate mock session calls in order."""
    classes = [n for n in ast.parse(text).body if isinstance(n, ast.ClassDef)
               and n.lineno < case["line"] <= n.end_lineno]
    require(len(classes) == 1 and not case["args"] and case.get("kwargs", {}) in
            ({}, {"aws_access_key_id": "session1"}, {"aws_access_key_id": "session2"}), "scope")
    methods = [n for n in classes[0].body if isinstance(n, ast.FunctionDef)]
    require([ast.unparse(n) for n in methods if n.name == "setUp"] == ["def setUp(self):\n    reset_sessions()"],
            "session reset")
    tests = [n for n in methods if n.lineno < case["line"] <= n.end_lineno]
    require(len(tests) == 1 and [ast.unparse(d) for d in tests[0].decorator_list] == ["patch('boto3.Session')"],
            "mock")
    prefix = [ast.unparse(n) for n in tests[0].body if n.lineno < case["line"]]
    require(1 <= len(prefix) <= 12, "sessions")
    mode = prefix.pop(0)
    values = {"mock_session.return_value = 'session1'": ["session1"],
              "mock_session.return_value = 'defaultsession'": ["defaultsession"],
              "mock_session.side_effect = ['session1', 'session2']": ["session1", "session2"]}
    require(mode in values, "mock")
    calls = []
    for line in prefix:
        if re.fullmatch(r"mock_session\.assert_called(?:_once)?_with\(aws_access_key_id='session[12]', "
                        r"aws_secret_access_key=None, aws_session_token=None, profile_name=None\)", line):
            continue
        check = re.fullmatch(r"self\.assertEqual\((get_session\(.*\)), '\w+'\)", line)
        call = re.fullmatch(r"get_session\((?:aws_access_key_id='(session[12])')?\)", check[1] if check else line)
        require(call, "cache")
        calls.append(call[1])
    return dict(session_calls=calls, session_values=values[mode])


def _local_environment(case, lines, index):
    """只辨識測試中的已知區域變數。 Allow only known local environment settings."""
    name = case["name"]
    if name == "_lib_candidates":
        for platform, system in (("win32", "nt"), ("linux", "posix"), ("darwin", "posix")):
            if case["args"] == ["llama"] and lines[index - 3:index] == [
                    f'monkeypatch.setattr(os, "name", "{system}")',
                    f'monkeypatch.setattr(sys, "platform", "{platform}")',
                    'candidates = _lib_candidates("llama")']:
                return dict(mock_platform=platform, mock_os_name=system)
    if name == "resolve_profile":
        match = re.fullmatch(r'monkeypatch.setenv\("JEV_PROFILE", "(fast|accuracy)"\)', lines[index - 2])
        require(match and not case["args"] and lines[index - 1].endswith(" = resolve_profile()"), "profile")
        return dict(env={"JEV_PROFILE": match[1]})
    if name == "Settings":
        require(lines[index - 6] == "settings = Settings(" and case.get("steps") == [["attribute", "browser_login"]],
                "settings")
        op = lines[index - 7]
        if op == 'monkeypatch.delenv("BROWSER_LOGIN", raising=False)':
            return dict(base_env={})
        if op == 'monkeypatch.setenv("BROWSER_LOGIN", "false")':
            return dict(env={"BROWSER_LOGIN": "false"})
    if name in ("libraryDir", "mdDir"):
        start = index - (6 if name == "libraryDir" else 7)
        require(start >= 0 and not case["args"] and lines[start] == "withEnv({" and
                lines[start + 4] == "}, () => {" and f"assert.equal({name}()," in lines[index], "paths")
        env = {}
        for offset, kind in enumerate(("DATA", "LIBRARY", "COMMANDS"), 1):
            key = "FT_" + kind + "_DIR"
            path = "/tmp/ft-" + kind.lower()
            line = lines[start + offset]
            require(line in (f"{key}: '{path}',", f"{key}: undefined,"), "path")
            env[key] = None if "undefined" in line else path
        return dict(env=env)
    if name == "getProxyUrl":
        prefix = _test_prefix(lines, index)
        require(not case["args"] and len(prefix) >= 2 and prefix.pop() == "const result = getProxyUrl();", "proxy")
        env = dict.fromkeys(("PERPLEXITY_PROXY", "HTTP_PROXY", "HTTPS_PROXY"))
        for stmt in prefix:
            change = re.fullmatch(r'process\.env\.(\w+) = "(http://(?:http|https|perplexity|specific|general)-proxy:8080)";',
                                  stmt)
            delete = re.fullmatch(r'delete process\.env\.(\w+);', stmt)
            require((change or delete) and (change or delete)[1] in env, "proxy")
            env[(change or delete)[1]] = change[2] if change else None
        return dict(env=env)
    raise ValueError("environment")


def _dom_setup(case, lines, index):
    """解析可見文字節點及先前的查找。 Parse literal text nodes and preceding searches."""
    require(case.get("steps") == [["attribute", "found"]] and len(case["args"]) == 1, "search")
    prefix = _test_prefix(lines, index)
    require(prefix and prefix[0] in ("createMockDom([", "const { markElements } = createMockDom([")
            and "]);" in prefix, "DOM")
    end = prefix.index("]);")
    raw = " ".join(prefix[1:end])
    nodes = []
    while raw and len(nodes) < 12:
        node = re.match(r'\{ text: "([\w .,:!?-]{1,200})"(?:, tag: "(TD|SPAN)")?'
                        r'(?:, isVisible: (true|false))?,? \}, ?', raw)
        require(node, "node")
        nodes.append([node[1], node[2] or "SPAN", node[3] != "false"])
        raw = raw[node.end():]
    require(nodes and not raw, "nodes")
    calls = []
    for stmt in prefix[end + 1:]:
        if re.fullmatch(r"expect\(res[1-3]\.(found|matchIndex|totalMatches)\)\.toBe\((true|false|\d)\);", stmt):
            continue
        call = re.fullmatch(r'const (result|res[1-3]) = locateCodeInTab\("([A-Z0-9-]{1,24})"\);', stmt)
        require(call and [call[2]] == case["args"], "search")
        calls.append(call[1])
    require(1 <= len(calls) <= 3 and lines[index].startswith(f"expect({calls[-1]}.found)."), "result")
    return dict(text_nodes=nodes, previous_searches=len(calls) - 1)


def _path_platform(case, lines, index):
    """只採用已宣告的平台分支。 Use only declared platform branches."""
    require(len(case["args"]) == 1 and not case.get("steps") and
            lines[index].startswith(f"assert.strictEqual(normalizePath({case['args'][0]!r}),"), "call")
    guards = {"if (isWSL()) {": "wsl", "} else if (process.platform === 'win32') {": "win32", "} else {": "linux"}
    recent = lines[max(0, index - 24):index]
    require("if (isWSL()) {" in recent, "scope")
    branches = [s for s in recent[recent.index("if (isWSL()) {"):] if s in guards]
    require(branches == list(guards)[:len(branches)], "branch")
    platform = guards[branches[-1]]
    return dict(path_platform=platform, env={"WSL_DISTRO_NAME": "test" if platform == "wsl" else None})


def _registry_setup(case, lines, index):
    """重建已重設的登錄表及時間輸入。 Reconstruct reset registries and clock inputs."""
    start = next((i for i in range(index - 1, max(-1, index - 18), -1)
                  if re.fullmatch(r"it\('[^']+', \(\) => \{", lines[i])), None)
    require(start is not None and f"expect({case['name']}(" in lines[index], "lookup")
    prefix = [s for s in lines[start + 1:index] if s and not s.startswith("//")]
    if case["name"] == "botLoopStateSize":
        require("beforeEach(() => resetAllBotLoops());" in lines[:start] and not case["args"], "reset")
        origin = re.fullmatch(r"const t0 = ([\d_]{1,14});", prefix[0] if prefix else "")
        require(origin, "time")
        calls = []
        later = False
        for stmt in prefix[1:]:
            if stmt == "const later = t0 + BOT_LOOP_IDLE_RESET_MS + 1;":
                later = True
                continue
            if re.fullmatch(r"expect\(botLoopStateSize\(\)\).toBe\(\d+\);", stmt):
                continue
            call = re.fullmatch(r"noteBotTurnAndCheck\('(\w{1,24})', undefined, (t0|later)\);", stmt)
            require(call and (call[2] == "t0" or later), "turn")
            calls.append([call[1], call[2] == "later"])
        require(calls, "turns")
        return dict(turns=calls, origin=int(origin[1]))
    require("beforeEach(() => {\nresetMentionRegistry();\n});" in "\n".join(lines[:start]), "reset")
    fixture = {"records": []}
    if prefix[:1] == ["vi.useFakeTimers();"]:
        require(prefix[1:2] == ["vi.setSystemTime(new Date('2026-01-01T00:00:00Z'));"], "time")
        fixture["registry_clock"] = "2026-01-01T00:00:00Z"
        prefix = prefix[2:]
    for stmt in prefix:
        if re.fullmatch(r"expect\(lookupByName\('\w+', '[\w ]+'\)\).toBe\('\w+'\);", stmt):
            continue
        call = re.fullmatch(r"(recordSender|recordMention)\('(\w{1,32})', '(\w{1,32})', '(\w{1,32})'\);", stmt)
        require(call, "record")
        fixture["records"].append(list(call.groups()))
    require(fixture["records"], "records")
    return fixture


def _local_render(case):
    """只重播固定路徑及靜態文字。 Restrict renderers to static input and fixed names."""
    image = case["source"] == "src/imgkit/__init__.py"
    output = "out.jpg" if image else "out.pdf"
    html = "fixtures/example.html"
    name, args, kwargs = case["name"], case["args"], case.get("kwargs", {})
    steps = case.get("steps", [])
    assets = []
    if name in ("from_string", "from_file"):
        require(not steps and not kwargs and args == ["hello imgkit!" if name == "from_string" else html, output],
                "render call")
        if name == "from_file":
            assets.append("example.html")
    elif args == [html, "file"]:
        assets.append("example.html")
        if kwargs:
            require(kwargs == {"css": "fixtures/example.css"} and steps == [["attribute", "css"]], "css")
            assets.append("example.css")
        else:
            require(steps == [["attribute", "source"], ["method", "isFile", []]], "file")
        output = None
    else:
        options = [{"format": "jpg"}, {"format": "jpg", "xvfb": ""}] if image else [{"page-size": "Letter"}]
        require(args == ["html", "string"] and kwargs in [{"options": o} for o in options]
                and steps == [["method", "to_img" if image else "to_pdf", [output]]], "render")
    return dict(render_assets=assets, render_output=output)


def _mock_prefix(case, text):
    functions = [n for n in ast.walk(ast.parse(text)) if isinstance(n, ast.FunctionDef)
                 and n.lineno < case["line"] <= n.end_lineno]
    require(len(functions) == 1, "scope")
    fn = functions[0]
    decorators = [ast.unparse(n) for n in fn.decorator_list]
    prefix = [ast.unparse(n) for n in fn.body if n.lineno < case["line"]]
    return decorators, prefix


def _model_scan(case, text):
    decorators, prefix = _mock_prefix(case, text)
    require(not case["args"] and not case.get("kwargs") and len(decorators) in (2, 3), "scan")
    folder = re.fullmatch(r"override_settings\(apps_folder_name='(fastapi_contrib|apps)'\)", decorators[0])
    apps = re.fullmatch(r"override_settings\(apps=\[(?:'(auth|common)')?\]\)", decorators[1])
    require(folder and apps, "model settings")
    failed = len(decorators) == 3
    require((failed and decorators[2] == "patch('pyclbr.readmodule')"
             and prefix == ["mock_pyclbr.side_effect = AttributeError()"]) or
            (not failed and not prefix), "discovery")
    return dict(model_scan=[folder[1], [apps[1]] if apps[1] else [], failed])


def _file_setup(case, text):
    decorators, prefix = _mock_prefix(case, text)
    path = "userdata://fstest:willmcgugan:1.0"
    require(decorators == ["mock.patch('appdirs.{}'.format(UserDataFS.app_dir), autospec=True, spec_set=True)"]
            and case["args"] == [path + "/foo/"] and not case.get("kwargs")
            and case.get("steps") == [["method", "readtext", ["bar.txt"]]] and len(prefix) == 6
            and prefix[:4] == ["app_dir.return_value = self.tmpdir",
                               f"user_data_fs = open_fs('{path}', create=True)",
                               "self.assertIsInstance(user_data_fs, UserDataFS)",
                               "user_data_fs.makedir('foo', recreate=True)"]
            and prefix[5] == f"user_data_fs_foo_dir = open_fs('{path}/foo/')", "user data")
    write = re.fullmatch(r"user_data_fs[.]writetext\('foo/bar[.]txt', '([a-zA-Z0-9 ]{1,64})'\)", prefix[4])
    require(write, "file")
    return dict(user_file=write[1])


def _download_setup(case, text):
    decorators, prefix = _mock_prefix(case, text)
    require(decorators == ["patch('youtube_mcp.tools.reporting.auth')",
                           "patch('youtube_mcp.tools.reporting.urllib.request.urlopen')"]
            and case["args"] == ["https://example.com/report.csv"] and not case.get("kwargs")
            and len(prefix) == 9 and prefix[:5] == [
                "from youtube_mcp.tools.reporting import youtube_reporting_download",
                "mock_creds = MagicMock()", "mock_creds.token = 'test-token'",
                "mock_auth.credentials = mock_creds", "mock_resp = MagicMock()"]
            and prefix[6:] == ["mock_resp.read.return_value = csv_content.encode('utf-8')",
                               "mock_urlopen.return_value = mock_resp",
                               "result = youtube_reporting_download('https://example.com/report.csv')"], "download")
    assignment = ast.parse(prefix[5]).body[0]
    require(prefix[5].startswith("csv_content = ") and isinstance(assignment, ast.Assign)
            and isinstance(assignment.value, ast.Constant) and isinstance(assignment.value.value, str)
            and re.fullmatch(r"[a-zA-Z0-9_,\n-]{1,1024}", assignment.value.value), "csv")
    return dict(offline_csv=assignment.value.value)


def _async_setup(case, text):
    """只從明示的工作階段替身重播。 Reconstruct only explicit session mocks."""
    body = ast.parse(text).body
    labs = case["name"] == "LabsClient"
    fixture = "mock_labs_env" if labs else "mock_session"
    tests = [n for n in body if isinstance(n, ast.AsyncFunctionDef) and n.lineno < case["line"] <= n.end_lineno]
    require(len(tests) == 1 and [a.arg for a in tests[0].args.args] == [fixture]
            and not case["args"] and not case.get("kwargs") and case.get("steps") ==
            [["attribute", "sid" if labs else "own"]], "client")
    setup = [n for n in body if isinstance(n, ast.FunctionDef) and n.name == fixture]
    require(len(setup) == 1 and [ast.unparse(d) for d in setup[0].decorator_list] == ["pytest.fixture"]
            and len(setup[0].body) == 1 + int(ast.get_docstring(setup[0]) is not None), "fixture")
    block = setup[0].body[-1]
    require(isinstance(block, ast.With), "patch")
    patches = [ast.unparse(item.context_expr) for item in block.items]
    lines = [ast.unparse(n) for n in block.body]
    if not labs:
        require(patches == ["patch('perplexity_async.client.requests.AsyncSession')"] and lines == [
            "session = MagicMock()", "session.headers = {}", "session.cookies = MagicMock()",
            "session.cookies.get_dict.return_value = {}",
            "session.get = AsyncMock(return_value=MagicMock(status_code=200, ok=True))",
            "session.post = AsyncMock()", "session_cls.return_value = session", "yield session"], "session")
        return dict(async_session="client")
    require(patches == [f"patch('perplexity_async.labs.{name}')" for name in
            ("requests.AsyncSession", "socket.create_connection", "ssl.create_default_context", "Thread")] +
            ["patch('perplexity_async.labs.WebSocketApp', return_value=mock_ws)"], "transport")
    ws = [n for n in body if isinstance(n, ast.FunctionDef) and n.name == "mock_ws"]
    require(len(ws) == 1 and [ast.unparse(n) for n in ws[0].body[int(ast.get_docstring(ws[0]) is not None):]] ==
            ["ws = MagicMock()", "ws.sock = MagicMock()", "ws.sock.connected = True", "return ws"], "socket")
    require(len(lines) == 12 and lines[0] == "mock_session = MagicMock()" and lines[2:] == [
        "mock_get_resp.raise_for_status = MagicMock()", "mock_session.get = AsyncMock(return_value=mock_get_resp)",
        "mock_post_resp = MagicMock(text='OK')", "mock_post_resp.raise_for_status = MagicMock()",
        "mock_session.post = AsyncMock(return_value=mock_post_resp)", "mock_session.close = AsyncMock()",
        "mock_session.headers = {'User-Agent': 'test-agent'}",
        "mock_session.cookies.get_dict.return_value = {'cookie_key': 'cookie_val'}",
        "mock_session_cls.return_value = mock_session",
        "yield {'session': mock_session, 'session_cls': mock_session_cls, 'ws': mock_ws}"], "handshake")
    match = re.fullmatch(r"""mock_get_resp = MagicMock\(text='(0\{"sid":"[a-zA-Z0-9_-]{1,64}"\})'\)""", lines[1])
    require(match, "session id")
    return dict(async_session="labs", handshake=match[1])


def _test_backend(case, text):
    classes = [n for n in ast.parse(text).body if isinstance(n, ast.ClassDef) and n.name == "TestBackend"]
    decorators, prefix = _mock_prefix(case, text)
    require(len(classes) == 1 and ast.unparse(classes[0]).splitlines() == [
        "class TestBackend(object):", "", "    def __init__(self, settings):", "        self.settings = settings"],
        "backend class")
    require(not decorators and len(prefix) == 2 and prefix[1] == "backend = import_backend(config)"
            and prefix[0].startswith("config = ") and case.get("steps") == [["attribute", "settings"]], "backend")
    config = ast.literal_eval(prefix[0][9:])
    require(isinstance(config, dict) and set(config) == {"settings", "backend"}
            and config["backend"] == "tests.backends.TestBackend" and type(config["settings"]) is int
            and case["args"] == [config] and not case.get("kwargs"), "config")
    return dict(backend_constructor=True)


def _service_cycle(case, text):
    decorators, prefix = _mock_prefix(case, text)
    require(not decorators, "cycle")
    functions = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef)]
    if case["name"] == "listSecrets":
        require(not case["args"] and not case.get("kwargs") and prefix == [
            "secrets = credstash.listSecrets()", "del secret['value']", "assert secrets == [secret]",
            "credstash.deleteSecrets(secret['name'])", "secrets = credstash.listSecrets()"], "deletion")
        require([ast.unparse(n) for n in functions if n.name == "secret"] == ["""@pytest.yield_fixture
def secret():
    secret = {'name': 'test', 'version': '0000000000000000000', 'value': 'secret'}
    credstash.putSecret(secret['name'], secret['value'])
    try:
        yield secret
    finally:
        credstash.deleteSecrets('test')"""], "secret fixture")
        return dict(secret_cycle=True)
    require([ast.unparse(n) for n in functions if n.name == "install_replies"] == [
        """def install_replies(monkeypatch, replies):
    pending = iter(replies)
    module = types.ModuleType('llm_client')

    def call_role(*_args, **_kwargs):
        reply = next(pending)
        if isinstance(reply, Exception):
            raise reply
        return reply
    module.call_role = call_role
    monkeypatch.setitem(sys.modules, 'llm_client', module)"""], "reply fixture")
    require(case["args"] == [[{"title": "first"}, {"title": "second"}]] and
            case.get("kwargs") == {"attempts": 3, "retry_delay": 2} and prefix[1:] == [
                "sleeps = []", "monkeypatch.setattr(idea_generation.time, 'sleep', sleeps.append)",
                "scores = idea_generation.score_titles([{'title': 'first'}, {'title': 'second'}], attempts=3, retry_delay=2)"],
            "retry")
    match = re.fullmatch(r"install_replies\(monkeypatch, \[TimeoutError\('timed out'\), 'not json', "
                         r"'(\[[0-9]{1,2}, [0-9]{1,2}\])'\]\)", prefix[0])
    require(match, "replies")
    return dict(retry_payload=match[1])


def _directory_setup(case, text):
    functions = [n for n in ast.walk(ast.parse(text)) if isinstance(n, ast.FunctionDef)
                 and n.lineno < case["line"] <= n.end_lineno]
    require(len(functions) == 1 and not functions[0].decorator_list and ast.unparse(functions[0].args) == "mocker",
            "scope")
    prefix = [ast.unparse(n) for n in functions[0].body if n.lineno < case["line"]]
    require(case["args"] == [{"location": "/home/test"}] and not case.get("kwargs")
            and case.get("steps") == [["attribute", "location"]]
            and prefix[1:] == ["location = '/home/test'", "backend = File({'location': location})"], "directory")
    patch = "makedirs_mock = mocker.patch('celery_once.backends.file.os.makedirs'"
    require(prefix[0] in (patch + ")", patch + ", side_effect=OSError(errno.EEXIST, 'error'))"), "mkdir")
    return dict(mkdir_exists=prefix[0] != patch + ")")


def _vat(case, text, index):
    require(case.get("predicate") and case.get("steps") == [["method", "is_valid", []]]
            and not case.get("kwargs"), "vat call")
    tree = ast.parse(text)
    funcs = [f for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
             and f.lineno <= index + 1 <= f.end_lineno]
    require(len(funcs) == 1, "vat test")
    func = funcs[0]
    body = func.body[1:] if ast.get_docstring(func) is not None else func.body
    statements = [s for s in body if s.lineno <= index + 1]
    require(len(statements) in (2, 4), "vat setup")
    init, check = statements[-2:]
    require(isinstance(init, ast.Assign) and len(init.targets) == 1 and isinstance(init.targets[0], ast.Name)
            and isinstance(init.value, ast.Call) and ast.unparse(init.value.func) == "VATIN"
            and not init.value.keywords and [ast.literal_eval(a) for a in init.value.args] == case["args"]
            and isinstance(check, ast.Assert), "vat input")
    call = init.targets[0].id + ".is_valid()"
    if len(statements) == 2:
        require(not func.decorator_list and ast.unparse(check.test) == "not " + call, "local check")
        return dict(environment_profile="django_minimal", vat_response=None)
    binding, result = statements[:2]
    require([ast.unparse(d) for d in func.decorator_list] == ["patch('vies.types.Client')"]
            and ast.unparse(binding) == "mock_check_vat = mock_client.return_value.service.checkVat"
            and isinstance(result, ast.Assign) and len(result.targets) == 1
            and ast.unparse(result.targets[0]) == "mock_check_vat.return_value"
            and isinstance(result.value, ast.Call) and ast.unparse(result.value.func) == "SimpleNamespace"
            and not result.value.args and ast.unparse(check.test) == call, "vat mock")
    fields = {arg.arg: ast.literal_eval(arg.value) for arg in result.value.keywords}
    require(len(fields) == len(result.value.keywords) and fields.keys() <= {"name", "valid", "countryCode", "vatNumber"}
            and type(fields.get("valid")) is bool and [fields.get("countryCode"), fields.get("vatNumber")] == case["args"]
            and type(fields.get("name", "")) is str, "vat data")
    return dict(environment_profile="django_minimal", vat_response=fields)


def _extension_store(case, lines, index):
    require(not case.get("steps") and not case.get("construct"), "store")
    prefix = [s for s in lines[:index] if s]
    if case["source"].endswith("/proxy.ts"):
        require('import store from "../../src/extensions/proxy";' in prefix and
                "beforeEach(() => { store.clearAll(); });" in " ".join(prefix) and
                len(prefix) >= 3 and prefix[-3].startswith('it("'), "proxy setup")
        write = re.fullmatch(r'store\("([a-z]+)", "([a-z]+)"\);', prefix[-2])
        require(write and case["args"] == [write[1]] and prefix[-1].startswith(f"expect(store.{write[1]}).toBe(")
                and lines[index].startswith(f'expect(store("{write[1]}")).toBe('), "proxy input")
        return dict(store_writes=[list(write.groups())])
    require('import "fake-indexeddb/auto";' in prefix and
            'import idb from "../../src/extensions/indexeddb";' in prefix and
            'beforeEach(async () => { idb.isFake(false); idb.config("store2", "store"); await idb.clear(); });'
            in " ".join(prefix), "indexeddb")
    start = max((i for i, s in enumerate(prefix) if s.startswith('it("')), default=-1)
    body = prefix[start + 1:]
    require(start >= 0 and len(body) in (1, 3, 5), "store body")
    writes = []
    for i in range(0, len(body), 2):
        line = body[i]
        if i == 0:
            match = re.fullmatch(r'await idb\("([a-z]+)", "([a-z]+)"\);', line)
            require(match, "initial write")
            writes.append(list(match.groups()))
            args = [match[1]]
        elif i == 2:
            match = re.fullmatch(r'await idb\(\{ ([a-z]+): (\d{1,6}), ([a-z]+): (\d{1,6}) \}\);', line)
            require(match and match[1] != match[3], "object write")
            writes.append([{match[1]: int(match[2]), match[3]: int(match[4])}])
            args = []
        else:
            match = re.fullmatch(r'await idb\("([a-z]+)", \(n: number \| null\) => \(n \?\? 0\) \+ (\d{1,6})\);', line)
            require(match, "increment")
            writes.append([match[1], int(match[2]), "increment"])
            args = [match[1]]
        read = body[i + 1] if i + 1 < len(body) else lines[index]
        require(read.startswith("expect(await idb(" + (json.dumps(args[0]) if args else "") + ")).to"), "read")
    require(case["args"] == args, "store read")
    return dict(store_writes=writes, indexed_db=True)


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
