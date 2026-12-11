"""JS/TS 檔案的確定性 AI 安全靜態掃描（VH-AI-005 與 VH-AI-006；供 `ai_static_scanner` 呼叫）。
Deterministic AI-security static scanning for JS/TS files (VH-AI-005 and VH-AI-006; called by `ai_static_scanner`).
"""

import bisect
import re
import time
from typing import Callable, Dict, List, Optional, Pattern, Set, Tuple

from vibeharness.core.js_lex import JSX_EXTENSIONS, mask_js_source
from vibeharness.core.models import StaticFinding

_JS_CALL_RE = re.compile(
    r"\b(?:completions\.create|messages\.create|generateContent|generateText|streamText|responses\.create)\s*\("
)
# 在遮罩後原始碼（字串已清空）上檢查輸出上限，拒絕 null/undefined/false/true/0/負數/空字串（#315）
# Check output caps on masked source (strings blanked), refusing null/undefined/false/true/0/negative/empty (#315)
_JS_CAP_RE = re.compile(
    r"\b(?:max_tokens|maxTokens|max_output_tokens|maxOutputTokens|max_completion_tokens|maxCompletionTokens)"
    r"\s*:\s*(?=\S)(?!(?:null|undefined|false|true)\b|-\s*\d|0+(?:\.0+)?\b|['\"`]\s*['\"`])"
)
_JS_TAINT_ASSIGN_RE = re.compile(
    r"(?:\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]{1,200})\})|(?<![.\w$])([A-Za-z_$][\w$]*))"
    r"\s*=(?!=)\s*(?:await\s+)?[^;]{0,400}"
    r"\b(?:completions\.create|messages\.create|generateContent|generateText|streamText|responses\.create)\b"
)
# 衍生賦值（供有限不動點污染傳遞，最多 4 輪）：支援 const/let/var 宣告、物件解構、一般重新指派與跨行賦值（#338、#389）
# Derived assignments (for bounded fixpoint taint propagation, up to 4 rounds): const/let/var, destructuring, reassignment, multi-line (#338, #389)
_JS_DERIVED_ASSIGN_RE = re.compile(
    r"(?:\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]{1,200})\})|(?<![.\w$])([A-Za-z_$][\w$]*))\s*=(?!=)\s*([^;{}]{1,400})"
)
_JS_DECL_RE = re.compile(r"\b(?:let|var)\s+([A-Za-z_$][\w$]*)")
# 獨立執行匯點、成員執行匯點（child_process/cp/vm，仍不誤配 RegExp.exec）與 SQL .query/.execute 第一引數（#315、#338）
# Standalone exec sinks, member exec/vm sinks (still avoiding RegExp.exec), and SQL .query/.execute first arg (#315, #338)
_JS_SINK_HEAD_RE = re.compile(
    r"(?:"
    r"(?<![.\w$])(?:eval|Function|exec|execSync|spawn|spawnSync|execFile|execFileSync)"
    r"|\b(?:child_process|childProcess|cp|proc)\s*\.\s*(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)"
    r"|\bvm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|compileFunction)"
    r"|\.(?:query|execute)"
    r")\s*\("
)
_MAX_TAINT_ROUNDS = 4


def _build_scope_index(masked: str) -> Tuple[List[int], List[int], List[int]]:
    """一次線性掃描以大括號建立詞法作用域樹，讓汙點追蹤限於所屬函式／區塊而不會跨函式汙染（#389）。
    Single linear pass building a brace-delimited lexical scope tree so taint stays within its enclosing
    function/block instead of leaking file-globally (#389)."""
    parents: List[int] = [-1]
    event_pos: List[int] = [0]
    event_scope: List[int] = [0]
    stack: List[int] = []
    cur = 0
    for i, ch in enumerate(masked):
        if ch == "{":
            new_id = len(parents)
            parents.append(cur)
            stack.append(cur)
            cur = new_id
            event_pos.append(i)
            event_scope.append(cur)
        elif ch == "}" and stack:
            cur = stack.pop()
            event_pos.append(i + 1)
            event_scope.append(cur)
    return parents, event_pos, event_scope


def _paren_pairs(masked: str) -> Dict[int, int]:
    """一次線性掃描建立 `(` -> `)` 的索引配對表，避免未閉合括號造成 O(N²) 掃描（#338）。
    Single linear pass building a `(` -> `)` index map to avoid O(N^2) scanning on unclosed parentheses (#338)."""
    pairs: Dict[int, int] = {}
    stack: List[int] = []
    for i, ch in enumerate(masked):
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            pairs[stack.pop()] = i
    return pairs


def _mask_js_keeping_interpolations(text: str, masked: str) -> str:
    """保留模板字串 `${...}` 插值內的程式碼（仍遮罩註解與一般字串，維持相同長度與行號），讓 VH-AI-006 能偵測樣板注入（#338）。
    Preserves code inside template-literal `${...}` interpolations (keeping comments and static strings blanked,
    same length and line numbers) so VH-AI-006 catches template-literal sinks (#338)."""
    if "`" not in masked:
        return masked
    out = list(masked)
    n = len(text)
    i = 0
    while i < n:
        if masked[i] != "`":
            i += 1
            continue
        # 遇到未被遮罩的起始反引號：用顯式堆疊還原所有 `${...}` 內的程式碼
        # Authentic opening backtick: use an explicit stack to restore code inside every `${...}` interpolation
        stack: List[Optional[int]] = [None]
        i += 1
        while stack and i < n:
            top = stack[-1]
            c = text[i]
            if top is None:
                if c == "`":
                    stack.pop()
                    i += 1
                    continue
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == "$" and i + 1 < n and text[i + 1] == "{":
                    stack.append(1)
                    i += 2
                    continue
                i += 1
                continue
            # 在 `${...}` 插值內部 ／ Inside a `${...}` interpolation
            nxt = text[i + 1] if i + 1 < n else ""
            if c == "/" and nxt == "/":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if c == "/" and nxt == "*":
                end = text.find("*/", i + 2)
                i = n if end < 0 else end + 2
                continue
            if c in ("'", '"'):
                quote = c
                i += 1
                while i < n and text[i] != "\n":
                    if text[i] == "\\" and i + 1 < n:
                        i += 2
                        continue
                    if text[i] == quote:
                        i += 1
                        break
                    i += 1
                continue
            if c == "`":
                stack.append(None)
                i += 1
                continue
            if c == "{":
                stack[-1] = top + 1
                out[i] = c
                i += 1
                continue
            if c == "}":
                if top == 1:
                    stack.pop()
                else:
                    stack[-1] = top - 1
                    out[i] = c
                i += 1
                continue
            out[i] = c
            i += 1
    return "".join(out)


def _first_top_level_arg(inner: str) -> str:
    """取出呼叫括號內第一個頂層引數（忽略巢狀括號內的逗號），供 SQL `.query`/`.execute` 檢查使用（#338）。
    Returns the first top-level argument inside call parens (ignoring commas in nested delimiters) for SQL checks (#338)."""
    depth = 0
    for i, ch in enumerate(inner):
        if ch in "([{":
            depth += 1
        elif ch in ")]}" and depth > 0:
            depth -= 1
        elif ch == "," and depth == 0:
            return inner[:i]
    return inner


def _extract_binding_names(single: Optional[str], destructured: Optional[str], bare: Optional[str] = None) -> List[str]:
    """從宣告／解構／指派比對結果取出變數名稱清單。
    Extracts bound variable names from a declaration, destructuring pattern, or bare assignment match."""
    names: List[str] = []
    if single:
        names.append(single)
    elif bare:
        names.append(bare)
    elif destructured:
        for part in destructured.split(","):
            part = part.strip().lstrip(".")
            if not part:
                continue
            # 支援解構別名 `{ text: out }` 與預設值 `{ text = "" }` ／ Support `{ text: out }` and `{ text = "" }`
            target = part.split(":", 1)[1] if ":" in part else part
            target = target.split("=", 1)[0].strip()
            if re.fullmatch(r"[A-Za-z_$][\w$]*", target):
                names.append(target)
    return names


def js_without_comments(text: str, masked: str) -> str:
    """移除 JS/TS 單行與多行註解（保留單／雙引號字串內容供套件匯入比對，行號不變；#300、#315）。
    Strips JS/TS line and block comments while keeping single/double-quoted string contents for package import
    matching and preserving line numbers (#300, #315)."""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = masked[i]
        if ch in ("'", '"'):
            quote = ch
            out.append(text[i])
            i += 1
            while i < n and text[i] != "\n":
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n and text[i + 1] != "\n":
                    i += 1
                    out.append(text[i])
                elif c == quote:
                    i += 1
                    break
                i += 1
            continue
        out.append("\n" if text[i] == "\n" else (" " if masked[i] == " " and text[i] != " " else text[i]))
        i += 1
    return "".join(out)


def scan_js_file(
    path: str,
    text: str,
    package_re: Pattern[str],
    make_finding: Callable[[str, str, int, str], StaticFinding],
    deadline: Optional[float] = None,
    on_timeout: Optional[Callable[[], None]] = None,
) -> Tuple[List[StaticFinding], Set[str]]:
    """對 JS/TS 檔案偵測 AI 套件（忽略註解）並執行 VH-AI-005（未設輸出上限）與 VH-AI-006（輸出流入執行／SQL 匯點）（#300、#315、#338）。
    Detects AI SDK imports in JS/TS files (ignoring comments) and runs VH-AI-005 (uncapped LLM calls) and
    VH-AI-006 (model output reaching eval / exec / SQL sinks) (#300, #315, #338)."""
    def _timed_out() -> bool:
        if deadline is not None and time.monotonic() > deadline:
            if on_timeout is not None:
                on_timeout()
            return True
        return False

    masked = mask_js_source(text, jsx=path.lower().endswith(JSX_EXTENSIONS))
    clean = js_without_comments(text, masked)
    components = set(package_re.findall(clean))
    if not components:
        return [], set()

    pairs = _paren_pairs(masked)
    findings: List[StaticFinding] = []
    for idx, m in enumerate(_JS_CALL_RE.finditer(masked)):
        if (idx & 255) == 0 and _timed_out():
            return findings, components
        open_idx = m.end() - 1
        close_idx = pairs.get(open_idx)
        if close_idx is None:
            continue
        args_masked = masked[open_idx + 1:close_idx]
        if "..." in args_masked or _JS_CAP_RE.search(args_masked):
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        evidence = clean[m.start():min(close_idx + 1, m.start() + 120)].replace("\n", " ")
        findings.append(make_finding("VH-AI-005", path, line_no, evidence))

    code_with_interp = _mask_js_keeping_interpolations(text, masked)
    parents, event_pos, event_scope = _build_scope_index(masked)

    def _scope_of(pos: int) -> int:
        idx = bisect.bisect_right(event_pos, pos) - 1
        return event_scope[idx] if idx >= 0 else 0

    declared_in: Dict[int, Set[str]] = {}
    for m in _JS_DECL_RE.finditer(masked):
        declared_in.setdefault(_scope_of(m.start()), set()).add(m.group(1))

    def _target_scope(scope_id: int, var: str, is_bare: bool) -> int:
        if not is_bare:
            return scope_id
        cur = scope_id
        while cur >= 0:
            if var in declared_in.get(cur, ()):
                return cur
            cur = parents[cur]
        return scope_id

    tainted_by_scope: Dict[int, Set[str]] = {}
    for m in _JS_TAINT_ASSIGN_RE.finditer(code_with_interp):
        sc = _scope_of(m.start())
        is_bare = m.group(3) is not None
        for var in _extract_binding_names(m.group(1), m.group(2), m.group(3)):
            tainted_by_scope.setdefault(_target_scope(sc, var, is_bare), set()).add(var)

    def _visible_tainted(scope_id: int) -> Set[str]:
        visible: Set[str] = set()
        cur = scope_id
        while cur >= 0:
            if cur in tainted_by_scope:
                visible.update(tainted_by_scope[cur])
            cur = parents[cur]
        return visible

    # 衍生變數有限不動點傳遞（例如 `const code = completion.choices[0].message.content`；#338、#389）
    # Bounded fixpoint propagation for derived variables (e.g. `const code = completion.choices[0].message.content`; #338, #389)
    if tainted_by_scope:
        derived_matches = [
            (_extract_binding_names(m.group(1), m.group(2), m.group(3)), m.group(3) is not None, _scope_of(m.start()), m.group(4))
            for m in _JS_DERIVED_ASSIGN_RE.finditer(code_with_interp)
        ]
        for _ in range(_MAX_TAINT_ROUNDS):
            if _timed_out():
                return findings, components
            scope_res: Dict[int, Optional[Pattern[str]]] = {}
            added = False
            for lhs_names, is_bare, sc, rhs in derived_matches:
                if not lhs_names:
                    continue
                if sc not in scope_res:
                    vis = _visible_tainted(sc)
                    scope_res[sc] = re.compile(r"\b(?:" + "|".join(re.escape(t) for t in sorted(vis)) + r")\b") if vis else None
                pat = scope_res[sc]
                if pat is not None and pat.search(rhs):
                    for var in lhs_names:
                        dst = _target_scope(sc, var, is_bare)
                        bucket = tainted_by_scope.setdefault(dst, set())
                        if var not in bucket:
                            bucket.add(var)
                            added = True
            if not added:
                break

    sink_scope_res: Dict[int, Optional[Pattern[str]]] = {}
    for idx, m in enumerate(_JS_SINK_HEAD_RE.finditer(masked)):
        if (idx & 255) == 0 and _timed_out():
            return findings, components
        open_idx = m.end() - 1
        close_idx = pairs.get(open_idx)
        if close_idx is None:
            continue
        inner = code_with_interp[open_idx + 1:close_idx]
        is_sql = m.group(0).lstrip().startswith(".")
        check_region = _first_top_level_arg(inner) if is_sql else inner
        hit = bool(_JS_CALL_RE.search(check_region))
        if not hit and tainted_by_scope:
            sc = _scope_of(m.start())
            if sc not in sink_scope_res:
                vis = _visible_tainted(sc)
                sink_scope_res[sc] = re.compile(r"\b(?:" + "|".join(re.escape(t) for t in sorted(vis)) + r")\b") if vis else None
            pat = sink_scope_res[sc]
            hit = pat is not None and bool(pat.search(check_region))
        if hit:
            line_no = text.count("\n", 0, m.start()) + 1
            evidence = clean[m.start():min(close_idx + 1, m.start() + 120)].replace("\n", " ")
            findings.append(make_finding("VH-AI-006", path, line_no, evidence))
    return findings, components
