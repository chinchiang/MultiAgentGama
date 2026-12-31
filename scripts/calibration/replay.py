"""隔離容器批次重播、工作區與資源佈置、情境綁定與審核報告產出。
Isolated container batch replay, workspace/resource staging, context attachment, and review reporting."""
import argparse
import ast
from collections import Counter
import configparser
import csv
import hashlib
import io
import json
from pathlib import Path
import posixpath
import re
import subprocess
import tempfile
import threading
import tomllib
import zipfile

from calibration_trial import COLUMNS, canonical, dump, self_project
from check_calibration import load, require, unique
import replay_setup
from calibration.common import fingerprint, inspect_tree, literal
from calibration.mining import _TEST_PATH, command_fixture, mine, reasons, stage_path_variants
from calibration.mining_node import _JS, js_lines
from calibration.mining_python import database_inputs, function_statements, invalidation_defaults
from calibration.worker_node import _NODE
from calibration.worker_python import _PYTHON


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
