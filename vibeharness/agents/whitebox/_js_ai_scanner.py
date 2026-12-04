"""JS/TS 檔案的確定性 AI 安全靜態掃描（VH-AI-005 與 VH-AI-006；供 `ai_static_scanner` 呼叫）。
Deterministic AI-security static scanning for JS/TS files (VH-AI-005 and VH-AI-006; called by `ai_static_scanner`).
"""

import re
from typing import Callable, List, Pattern, Set, Tuple

from vibeharness.core.js_lex import JSX_EXTENSIONS, mask_js_source, match_delim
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
    r"\b(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]{1,200})\})\s*=\s*(?:await\s+)?[^;]{0,400}"
    r"\b(?:completions\.create|messages\.create|generateContent|generateText|streamText|responses\.create)\b"
)
# 獨立 eval/Function/exec/execSync/spawnSync（不誤配 RegExp.exec）或 .query(...) 第一引數（不誤配參數化 SQL）（#315）
# Standalone eval/Function/exec/execSync/spawnSync (not RegExp.exec) or .query() first arg (not parameterized SQL) (#315)
_JS_SINK_HEAD_RE = re.compile(
    r"(?:(?<![.\w$])(?:eval|Function|exec|execSync|spawnSync)|\.query)\s*\("
)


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
) -> Tuple[List[StaticFinding], Set[str]]:
    """對 JS/TS 檔案偵測 AI 套件（忽略註解）並執行 VH-AI-005（未設輸出上限）與 VH-AI-006（輸出流入執行／SQL 匯點）（#300、#315）。
    Detects AI SDK imports in JS/TS files (ignoring comments) and runs VH-AI-005 (uncapped LLM calls) and
    VH-AI-006 (model output reaching eval / exec / SQL sinks) (#300, #315)."""
    masked = mask_js_source(text, jsx=path.lower().endswith(JSX_EXTENSIONS))
    clean = js_without_comments(text, masked)
    components = set(package_re.findall(clean))
    if not components:
        return [], set()

    findings: List[StaticFinding] = []
    for m in _JS_CALL_RE.finditer(masked):
        open_idx = m.end() - 1
        close_idx = match_delim(masked, open_idx, "(", ")")
        if close_idx is None:
            continue
        args_masked = masked[open_idx + 1:close_idx]
        if "..." in args_masked or _JS_CAP_RE.search(args_masked):
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        evidence = clean[m.start():min(close_idx + 1, m.start() + 120)].replace("\n", " ")
        findings.append(make_finding("VH-AI-005", path, line_no, evidence))

    tainted: Set[str] = set()
    for m in _JS_TAINT_ASSIGN_RE.finditer(masked):
        if m.group(1):
            tainted.add(m.group(1))
        elif m.group(2):
            for part in m.group(2).split(","):
                part = part.strip().lstrip(".")
                if not part:
                    continue
                # 支援解構別名 `{ text: out }` 與預設值 `{ text = "" }` ／ Support `{ text: out }` and `{ text = "" }`
                target = part.split(":", 1)[1] if ":" in part else part
                target = target.split("=", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", target):
                    tainted.add(target)
    if tainted:
        name_re = re.compile(r"\b(?:" + "|".join(re.escape(t) for t in sorted(tainted)) + r")\b")
        for m in _JS_SINK_HEAD_RE.finditer(masked):
            open_idx = m.end() - 1
            close_idx = match_delim(masked, open_idx, "(", ")")
            if close_idx is None:
                continue
            inner = masked[open_idx + 1:close_idx]
            is_query = m.group(0).lstrip().startswith(".")
            check_region = inner.split(",", 1)[0] if is_query else inner
            if name_re.search(check_region):
                line_no = text.count("\n", 0, m.start()) + 1
                evidence = clean[m.start():min(close_idx + 1, m.start() + 120)].replace("\n", " ")
                findings.append(make_finding("VH-AI-006", path, line_no, evidence))
    return findings, components
