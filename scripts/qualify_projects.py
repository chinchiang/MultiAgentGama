"""依封存的登錄表與 GitHub Git tree 核實候選專案。詳見 docs/checks.md。
Verify candidate archives against a frozen registry and GitHub trees. See docs/checks.en.md."""
import argparse
import ast
from collections import Counter
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import posixpath
import stat
import subprocess
import tempfile
import threading
import zipfile

from calibration_trial import COLUMNS, canonical, dump
from check_calibration import load, require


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


def scalar(node):
    value = ast.literal_eval(node)
    require(type(value) in (int, str, bool, type(None)) and len(str(value)) <= 256, "literal")
    if type(value) is int:
        require(abs(value) < 2**53, "integer")
    if isinstance(value, str):
        value.encode("utf-8")
    return value


def python_cases(text, paths):
    """只採用明確匯入、位置引數與單一等值比較。
    Accept explicit imports, positional arguments and one equality comparison."""
    module = ast.parse(text)
    imports, modules = {}, {}
    for stmt in module.body:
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
    for fn in ast.walk(module):
        if not isinstance(fn, ast.FunctionDef) or not fn.name.startswith("test"):
            continue
        for stmt in fn.body:
            if (isinstance(stmt, ast.Assert) and isinstance(stmt.test, ast.Compare)
                    and len(stmt.test.ops) == 1 and isinstance(stmt.test.ops[0], ast.Eq)):
                target, expected = stmt.test.left, stmt.test.comparators[0]
            elif (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call)
                  and isinstance(stmt.value.func, ast.Attribute) and stmt.value.func.attr == "assertEqual"
                  and len(stmt.value.args) == 2):
                target, expected = stmt.value.args
            else:
                continue
            if not isinstance(target, ast.Call) or target.keywords:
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
            try:
                args = [scalar(a) for a in target.args]
                value = scalar(expected)
            except (ValueError, TypeError, SyntaxError):
                continue
            yield dict(source=source, root=parent, module=package, name=name, args=args,
                       expected=value, line=stmt.lineno, runtime="python")


_JS = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts")
_ID = r"[a-zA-Z_$][a-zA-Z0-9_$]*"
_VALUE = r"""(?:true|false|null|-?(?:0|[1-9][0-9]{0,14})|'[^'\\\r\n]{0,256}'|"[^"\\\r\n]{0,256}")"""
_CALL = rf"({_ID}(?:\.{_ID})?)\(\s*((?:{_VALUE}(?:\s*,\s*{_VALUE})*)?)\s*\)"
_CHECK = re.compile(rf"(?:expect\({_CALL}\)\.(?:toBe|toEqual|toStrictEqual)\(\s*({_VALUE})\s*\)|"
                    rf"(?:assert|t)\.(?:strictEqual|deepStrictEqual|is)\(\s*{_CALL}\s*,\s*({_VALUE})\s*\))\s*;?")


def js_literal(token):
    return ast.literal_eval(token) if token.startswith("'") else json.loads(token)


def node_cases(path, text, files):
    """尋找本地匯入與單行純量測試。只輸出供實跑確認的候選。
    Locate relative imports and single-line scalar checks. Emit candidates for execution only."""
    imports, modules = {}, {}
    for line in text.splitlines():
        match = re.fullmatch(r"""\s*import\s+(.{1,200}?)\s+from\s*['"](\.[^'"]*)['"];?\s*""", line)
        if not match:
            match = re.fullmatch(r"""\s*(?:const|let|var)\s+(.{1,200}?)\s*=\s*require\(['"](\.[^'"]*)['"]\);?\s*""",
                                 line)
        if not match:
            continue
        names, relative = match.groups()
        base = posixpath.normpath(posixpath.join(posixpath.dirname(path), relative))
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
                if re.fullmatch(_ID, name.strip()):
                    imports[name.strip()] = (found[0], name.strip())
    for number, line in enumerate(text.splitlines(), 1):
        check = _CHECK.fullmatch(line.strip())
        if not check:
            continue
        alias, params, expected = [v for v in check.groups() if v is not None]
        obj, _, method = alias.partition(".")
        if alias in imports:
            source, name = imports[alias]
        elif method and obj in modules:
            source, name = modules[obj], method
        else:
            continue
        yield dict(source=source, name=name, args=[js_literal(v) for v in re.findall(_VALUE, params)],
                   expected=js_literal(expected), line=number, runtime="node")


_TEST_PATH = re.compile(r"(?i)(?:^|[/_.-])(?:tests?|spec|__tests__)(?:[/_.-]|$)")


def mine(archive, files):
    cases = []
    for path in sorted(files):
        info = files[path]
        if info.file_size > 256000 or not _TEST_PATH.search(path):
            continue
        if not path.endswith((".py", *_JS)):
            continue
        try:
            text = archive.read(info).decode("utf-8")
            for case in (python_cases(text, files) if path.endswith(".py") else node_cases(path, text, files)):
                if not _TEST_PATH.search(case["source"]):
                    cases.append(dict(case, test=path, status="unexecuted"))
                if len(cases) >= 40:
                    return cases
        except (ValueError, SyntaxError, RecursionError, OverflowError):
            continue
    return cases


def reasons(row, pin, duplicates):
    checks = {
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
import importlib, json, sys, pathlib
cases = json.loads(pathlib.Path('/trial/inputs.json').read_text())
sys.path[:0] = ['/trial/src', '/trial']
values = []
for c in cases:
    try:
        m = importlib.import_module(c['module'])
        if pathlib.Path(m.__file__).resolve() != pathlib.Path('/trial', c['source']):
            raise ValueError()
        value = getattr(m, c['name'])(*c['args'])
        if type(value) not in (str, int, bool, type(None)) or len(str(value)) > 1024:
            raise ValueError()
        values.append([value])
    except Exception:
        values.append([])
print(json.dumps(values))
"""

_NODE = """
const fs = require('node:fs');
const cases = JSON.parse(fs.readFileSync('/trial/inputs.json', 'utf8'));
(async () => {
    const values = [];
    for (const c of cases) {
        try {
            const mod = await import('/trial/' + c.source);
            const value = (0, mod[c.name])(...c.args);
            if (!(value === null || typeof value === 'boolean' || Number.isSafeInteger(value)
                  || (typeof value === 'string' && value.length <= 1024))) throw Error();
            values.push([value]);
        } catch {
            values.push([]);
        }
    }
    process.stdout.write(JSON.stringify(values));
})();
"""


def observe(root, image, runtime, count):
    """容器只讀掛載原始碼和引數。期望值留在主機，程序輸出限量且不寫入報告。
    Mount only sources and arguments read-only. Keep expectations outside and never report raw process output."""
    worker = ["python", "-IB", "-c", _PYTHON] if runtime == "python" else [
        "node", "--experimental-strip-types", "-e", _NODE]
    command = ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
               "--security-opt=no-new-privileges", "--user=65534:65534", "--tmpfs=/tmp:rw,noexec,nosuid,size=32m",
               "--memory=384m", "--memory-swap=384m", "--cpus=1", "--pids-limit=32", "--log-driver=none",
               "--mount", f"type=bind,source={root},target=/trial,readonly", "--workdir=/trial",
               "--entrypoint=/usr/bin/timeout", image, "-k", "1", "12", *worker]
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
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
        values = json.loads(raw)
        require(isinstance(values, list) and len(values) == count, "count")
        for v in values:
            require(isinstance(v, list) and len(v) <= 1 and
                    (not v or type(v[0]) in (int, str, bool, type(None))), "value")
        return values
    except (ValueError, RecursionError):
        return None


def replay(archive, files, cases, images):
    """同一專案在兩個全新容器重跑，只有兩次型別及值均一致才能核對參考值。
    Replay each project in two fresh containers. Require stable types and values before checking references."""
    for runtime, image in zip(("python", "node"), images, strict=True):
        selected = [case for case in cases if case["runtime"] == runtime]
        if not selected:
            continue
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            require("," not in directory, "mount")
            inputs = [{k: c[k] for k in ("name", "source", "args")} for c in selected]
            if runtime == "python":
                for item, case in zip(inputs, selected, strict=True):
                    item["module"] = case["module"]
            (root / "inputs.json").write_text(json.dumps(inputs), encoding="utf-8")
            packages = set()
            if runtime == "node":
                for item in inputs:
                    parent = posixpath.dirname(item["source"])
                    while parent and parent + "/package.json" not in files:
                        parent = posixpath.dirname(parent)
                    packages.add(parent + "/" if parent else "")
            total = 0
            for path, info in files.items():
                if not re.fullmatch(r"[a-zA-Z0-9_./@+-]+", path):
                    continue
                if runtime == "python" and not path.endswith(".py"):
                    continue
                if runtime == "node" and (not path.startswith(tuple(packages)) or
                        not (path.endswith(_JS) or posixpath.basename(path) == "package.json")):
                    continue
                if _TEST_PATH.search(path):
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
            for child in root.rglob("*"):
                child.chmod(0o755 if child.is_dir() else 0o444)
            root.chmod(0o755)
            first, second = (observe(root, image, runtime, len(inputs)) for _ in range(2))
            for i, case in enumerate(selected):
                if first is None or second is None:
                    case["status"] = "execution_gap"
                elif not first[i] or not second[i]:
                    case["status"] = "unavailable"
                else:
                    a, b = first[i][0], second[i][0]
                    case["observations"] = [fingerprint(a), fingerprint(b)]
                    if type(a) is not type(b) or a != b:
                        case["status"] = "unstable"
                    elif type(a) is type(case["expected"]) and a == case["expected"]:
                        case["status"] = "matched"
                    else:
                        case["status"] = "disagreement"


def verify_isolated(archive, files, cases, images):
    """每個吻合的呼叫單獨重跑兩次，以排除共用狀態及其他套件的影響。
    Repeat each matched call twice on its own to exclude shared state and unrelated packages."""
    for case in cases:
        if case["status"] != "matched":
            continue
        single = dict(case, status="unexecuted")
        del single["observations"]
        replay(archive, files, [single], images)
        case["isolated_status"] = single["status"]
        case["isolated_observations"] = single.get("observations", [])
        if single["status"] != "matched" or case["isolated_observations"] != case["observations"]:
            case["status"] = "isolation_gap"


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest()


def index_cases(row, result, references):
    """同一呼叫有不同答案時全部隔離，僅列出仍待複核的穩定結果。
    Quarantine contradictory expectations for a call. Index stable results for review only."""
    answers = {}
    for case in result["assertions"]:
        call = fingerprint([case["source"], case["name"], case["args"]])
        answers.setdefault(call, set()).add(fingerprint(case["expected"]))
        case["call_id"] = call
    if any(len(values) > 1 for values in answers.values()):
        result["blockers"].append("conflicting_reference")
    for case in result["assertions"]:
        identity = dict(repository=row["repository"], commit=row["commit_sha"], test=case["test"],
                        line=case["line"], call=case["call_id"], expected=case["expected"])
        case["assertion_id"] = fingerprint(identity)
        if (case["status"] == "matched" and case.get("isolated_status") == "matched"
                and len(answers[case["call_id"]]) == 1):
            references[case["assertion_id"]] = dict(case, project_group=row["project_group"],
                repository=row["repository"], commit=row["commit_sha"], answer="pass", pending_review=True)


def review(args):
    if args.execute:
        require(all(re.fullmatch("sha256:[0-9a-f]{64}", tag) for tag in args.execute), "images")
    raw = Path(args.registry).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == args.registry_sha, "registry")
    records = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    require(records.fieldnames == COLUMNS, "columns")
    rows = list(records)
    require(all(None not in r and None not in r.values() for r in rows), "row")
    pins = load(args.pins, args.pins_sha)
    require(rows and len(rows) == len(pins) and pins.keys() == {r["project_group"] for r in rows}, "coverage")
    duplicates = Counter((k, canonical(r[k])) for r in rows for k in COLUMNS[:5])
    folder = Path(args.output)
    folder.mkdir(mode=0o700)
    reports = {}
    references = {}
    for row in rows:
        key = row["project_group"]
        require(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]*", key), "id")
        pin = pins[key]
        blockers = reasons(row, pin, duplicates)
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
                elif not {"origin", "repository", "revision", "license"}.intersection(blockers):
                    result["assertions"] = mine(archive, files)
                    if args.execute:
                        try:
                            replay(archive, files, result["assertions"], args.execute)
                            verify_isolated(archive, files, result["assertions"], args.execute)
                        except (OSError, RuntimeError, ValueError):
                            blockers.append("execution_gap")
        except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, EOFError):
            blockers.append("archive")
        if not result["assertions"]:
            blockers.append("no_assertion")
        elif any(c["status"] != "matched" for c in result["assertions"]):
            blockers.append("reference")
        index_cases(row, result, references)
        result["eligible"] = not blockers
    digest = dump(folder / "review.json", reports)
    refs = dump(folder / "references.json", references)
    return dict(images=args.execute, references=refs, reference_count=len(references),
                registry=args.registry_sha, pins=args.pins_sha, review=digest, rows=len(rows),
                eligible=sum(r["eligible"] for r in reports.values()),
                tree_matches=sum(r["tree_match"] for r in reports.values()),
                blockers=Counter(b for r in reports.values() for b in r["blockers"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("registry", "registry_sha", "pins", "pins_sha", "archives", "output"):
        parser.add_argument(name)
    parser.add_argument("--execute", nargs=2, metavar=("PYTHON_IMAGE_ID", "NODE_IMAGE_ID"))
    try:
        print(json.dumps(review(parser.parse_args()), sort_keys=True))
    except Exception as exc:
        print(json.dumps({"invalid": type(exc).__name__}))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
