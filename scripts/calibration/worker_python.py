"""注入隔離 Python 容器內執行的重播工作程序原始碼。
Embedded Python worker script executed inside isolated replay containers."""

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
