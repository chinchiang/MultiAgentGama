"""JavaScript／TypeScript 測試檔的斷言探勘與受限前置條件提取。
JavaScript/TypeScript test assertion mining and bounded fixture extraction."""
import ast
from itertools import chain
import json
import posixpath
import re

from check_calibration import require, unique
from calibration.common import literal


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
