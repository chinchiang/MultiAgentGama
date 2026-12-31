"""校準腳本共用的 Git 目錄樹檢查、AST 字面值解析與指紋計算。
Shared Git tree inspection, AST literal parsing, and deterministic fingerprinting for calibration scripts."""
import ast
import hashlib
import json
import stat

from check_calibration import require, unique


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


def fingerprint(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, allow_nan=False).encode()).hexdigest()
