import ast
import textwrap
import logging
import re
from typing import List, Optional, Sequence, Set, Tuple

from vibeharness.core.models import CodeSymbol, ReviewFinding
from vibeharness.core.i18n import bi
from vibeharness.core.identity import is_unknown_location, severity_rank

logger = logging.getLogger("VibeHarness.Deduplicator")

_STOPWORDS = {
    "the", "and", "for", "with", "without", "from", "that", "this", "when", "into", "can", "may", "are",
    "not", "missing", "lack", "lacks", "potential", "possible", "issue", "bug", "defect", "function",
    "method", "handler", "code", "value", "values", "has", "via", "does",
}
# 較小那個發現的關鍵詞中，必須也出現在另一個發現裡的比例。
# 刻意嚴格：合併兩個不同的缺陷會失去其中一個，而殘留的重複只多花一個測試。
# Share of the smaller finding's key terms that must also appear in the other one.
# Deliberately strict: merging two distinct defects loses one of them, a leftover duplicate only costs a test.
SIMILARITY_THRESHOLD = 0.6
# 關鍵詞少於這個數量時，「較小集合比例」沒有意義：像 "Missing input validation"
# （{input, validation}）這種泛用發現幾乎會被任何其他發現「包含」。
# 這類短發現改用 Jaccard（共有詞 / 合併詞）比較。
# Below this many key terms the smaller-set ratio is meaningless: a generic finding such as
# "Missing input validation" ({input, validation}) would be fully "contained" in almost any other
# finding. Such short findings are compared by Jaccard (shared / combined terms) instead.
MIN_TERMS_FOR_CONTAINMENT = 3
# 不指名任何特定缺陷的泛用詞：只由這些詞構成的短發現（"Missing input validation"）不能靠子集規則併入具體發現
# Generic words that name no specific defect: a short finding made only of these ("Missing input validation")
# cannot be absorbed into a specific finding by the subset rule
_GENERIC_TERMS = {
    "input", "validation", "validate", "validated", "unvalidated", "sanitization", "sanitize", "sanitized",
    "unsanitized", "check", "checking", "error", "handling", "exception", "improper", "insecure", "unsafe",
    "weak", "security", "vulnerability", "vulnerable", "risk", "data", "user", "incorrect", "invalid", "bad",
    "logic", "edge", "case", "unchecked", "untrusted", "parameter", "argument", "output", "control",
}
# 指名缺陷類別的詞：兩個標題各有一個對方沒有的這種詞（或識別碼），就是不同的缺陷，即使其餘的詞重疊
# （"Missing authentication" 與 "Missing authorization"、"Race condition" 與 "Missing rollback"）
# Words naming a defect class: when each of two titles has one the other lacks (or an identifier), they are distinct
# defects even if the other words overlap ("Missing authentication" vs "Missing authorization", "Race condition" vs
# "Missing rollback")
_DEFECT_CLASS_TERMS = {
    "authentication", "authenticate", "authorization", "authorize", "permission", "privilege", "role", "admin",
    "csrf", "xss", "ssrf", "xxe", "injection", "sql", "sqli", "command", "shell", "template", "ssti", "traversal",
    "path", "redirect", "deserialization", "pickle", "eval", "exec", "idor", "bola", "mass", "assignment",
    "overflow", "underflow", "truncation", "precision", "rounding", "division", "zero", "negative", "race",
    "deadlock", "lock", "rollback", "transaction", "atomic", "concurrency", "leak", "disclosure", "exposure",
    "secret", "password", "token", "session", "cookie", "cors", "timeout", "dos", "redos", "recursion", "limit",
    "replay", "nonce", "random", "hash", "encryption", "crypto", "upload", "download", "file", "log", "logging",
    "null", "none", "keyerror", "typeerror", "valueerror", "indexerror", "attributeerror", "unicode", "encoding",
    "prompt", "jailbreak", "cache", "rate", "email", "phone", "date", "time", "timezone", "currency", "price",
}
# 同義的缺陷類別詞對應到同一規範鍵，避免不同模型用同義詞描述同一缺陷時被誤拆成兩筆（#295）
# Synonym defect-class terms map to one canonical key so models phrasing the same defect with synonyms still merge (#295)
_DEFECT_CLASS_CANONICAL = {
    "sqli": "sql",
    "authenticate": "authentication",
    "authorize": "authorization",
    "permission": "authorization",
    "privilege": "authorization",
    "shell": "command",
    "ssti": "template",
    "bola": "idor",
    "disclosure": "leak",
    "exposure": "leak",
    "none": "null",
    "crypto": "encryption",
    "logging": "log",
    "concurrency": "race",
}
# 程式識別碼：含底線或數字，或是駝峰式（`order_by`、`user_id`、`userId`）
# Code identifiers: with an underscore or a digit, or camelCase (`order_by`, `user_id`, `userId`)
_IDENTIFIER_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
# 規範 OWASP 代碼（如 API1:2023、A03:2021、LLM01:2025、API1）；用於正規化比對（#390）
# Canonical OWASP ID (e.g. API1:2023, A03:2021, LLM01:2025, API1); used for normalized comparison (#390)
_OWASP_ID_RE = re.compile(r"\b((?:API|LLM|A)\d{1,2})(?::(\d{4}))?\b", re.IGNORECASE)


def _owasp_key(mapping: str) -> Tuple[str, str]:
    """抽取 OWASP 編號前綴（代碼與選填年份），沒有編號時回傳正規化小寫文字（#390）。
    Extracts the canonical OWASP ID (code and optional year), or lowercased text when no ID is present (#390)."""
    m = _OWASP_ID_RE.search(mapping)
    if m:
        return m.group(1).upper(), m.group(2) or ""
    return mapping.strip().lower(), ""


def _owasp_compatible(a: Optional[str], b: Optional[str]) -> bool:
    """兩筆發現的 OWASP 分類是否相容：任一未填、規範編號相同（年份相同或至少一邊未填年份），或小寫文字相同（#390）。
    Whether two findings' OWASP mappings are compatible: either absent, same canonical ID (matching year or year omitted
    on at least one side), or identical lowercased text (#390)."""
    if not a or not b:
        return True
    ka, ya = _owasp_key(a)
    kb, yb = _owasp_key(b)
    if ka != kb:
        return False
    return not (ya and yb and ya != yb)


def _anchors(title: str, symbol_name: Optional[str] = None) -> Set[str]:
    """標題中指名具體缺陷的詞：缺陷類別詞（還原詞幹並正規化同義詞後）與程式識別碼（小寫，排除被審符號名稱本身，#390）。
    The words of a title that name a specific defect: defect-class words (stemmed and synonym-normalized) and code
    identifiers (lowercased, excluding the audited symbol's own name, #390)."""
    own_names: Set[str] = set()
    if symbol_name:
        clean_sym = symbol_name.strip().rstrip("()").lower()
        if clean_sym:
            own_names.add(clean_sym)
            own_names.add(clean_sym.split(".")[-1])
    found: Set[str] = set()
    for token in _IDENTIFIER_RE.findall(title):
        low = token.lower()
        stem = low if low in _DEFECT_CLASS_TERMS else _stem(low)
        if stem in _DEFECT_CLASS_TERMS:
            found.add(_DEFECT_CLASS_CANONICAL.get(stem, stem))
            continue
        if low in own_names:
            continue
        if "_" in token or any(c.isdigit() for c in token) or any(c.isupper() for c in token[1:]):
            if not token.isupper():
                found.add(low)
    return found


def _distinct_anchors(a: ReviewFinding, b: ReviewFinding) -> bool:
    """兩個標題各有一個對方沒有的錨點詞（見 _anchors）：它們指名不同的缺陷，不可合併。
    Each title has an anchor (see _anchors) the other lacks: they name different defects and must not merge."""
    anchors_a, anchors_b = _anchors(a.title, a.symbol_name), _anchors(b.title, b.symbol_name)
    return bool(anchors_a - anchors_b) and bool(anchors_b - anchors_a)


# 中日韓文字的連續段（漢字、假名、諺文）：這些文字不以空格分詞
# Runs of CJK script (Han, kana, Hangul): these scripts do not separate words with spaces
_CJK_RUN = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]+")


def _stem(word: str) -> str:
    """輕量的複數詞幹還原，不會弄壞 'classes' 或 'address' 這類字。
    Light plural stemming that does not mangle words like 'classes' or 'address'."""
    if len(word) <= 4:
        return word
    if word.endswith("ies"):
        return word[:-3] + "y"      # 例：vulnerabilities -> vulnerability ／ vulnerabilities -> vulnerability
    if word.endswith("sses"):
        return word[:-2]            # 例：classes -> class ／ classes -> class
    if word.endswith("s") and not word.endswith(("ss", "us", "is")):
        return word[:-1]            # keys -> key、cases -> case；'address'/'virus' 保持原樣 ／ keys -> key, cases -> case; 'address'/'virus' stay whole
    return word


def _words(text: str) -> Set[str]:
    """ASCII 詞（至少 3 個字元、去掉停用詞並還原詞幹），加上每個 CJK 字元連續段的相鄰二字詞
    （中文沒有空格，單字太泛，整段又太難重疊）；只有一個字的段落整段算一個詞。
    ASCII words (3+ characters, stop words dropped, stemmed), plus the adjacent character pairs of every CJK run
    (Chinese has no spaces; single characters are too generic and whole runs rarely overlap); a one-character
    run counts whole."""
    lowered = text.lower()
    words = re.findall(r"[a-z0-9_]+", lowered)
    terms = {_DEFECT_CLASS_CANONICAL.get(w, w) for w in (_stem(w) for w in words if len(w) >= 3 and w not in _STOPWORDS)}
    for run in _CJK_RUN.findall(lowered):
        terms.update({run} if len(run) == 1 else {run[i:i + 2] for i in range(len(run) - 1)})
    return terms


def _terms(finding: ReviewFinding) -> Set[str]:
    return _words(f"{finding.title} {finding.root_cause}")


def _similar(a: ReviewFinding, b: ReviewFinding) -> bool:
    if _distinct_anchors(a, b):
        return False
    if not _owasp_compatible(a.owasp_mapping, b.owasp_mapping):
        return False
    ta, tb = _terms(a), _terms(b)
    if not ta or not tb:
        return a.title.strip().lower() == b.title.strip().lower()
    shared = len(ta & tb)
    if min(len(ta), len(tb)) < MIN_TERMS_FOR_CONTAINMENT:
        return shared / len(ta | tb) >= SIMILARITY_THRESHOLD or _terse_subset(a, b, ta, tb)
    return shared / min(len(ta), len(tb)) >= SIMILARITY_THRESHOLD


def _terse_subset(a: ReviewFinding, b: ReviewFinding, ta: Set[str], tb: Set[str]) -> bool:
    """簡短發現（"SQL injection"，沒有根因）的關鍵詞全部出現在詳細發現的「標題」中，且至少含一個
    具體（非泛用）詞時，視為同一缺陷；兩者若都填了 OWASP 分類則必須相同。泛用的 "Missing input validation"
    只有泛用詞，因此無法藉此併入 "SQL injection via search term"。
    A terse finding ("SQL injection", no root cause) is the same defect as a detailed one when all of its
    key terms appear in the detailed finding's *title* and at least one of them is specific (not generic);
    when both carry an OWASP mapping it must be the same. The generic "Missing input validation" has only
    generic terms, so it cannot be absorbed into "SQL injection via search term" this way."""
    terse, detailed, terse_terms = (a, b, ta) if len(ta) <= len(tb) else (b, a, tb)
    if not terse_terms - _GENERIC_TERMS or not terse_terms <= _words(detailed.title):
        return False
    return _owasp_compatible(terse.owasp_mapping, detailed.owasp_mapping)


def _same_symbol(sym_a: str, sym_b: str) -> bool:
    """兩個符號名稱相同，或其中一方帶類別前綴而另一方為未限定名稱（例如 `UserService.update` 與 `update`）時為 True；
    兩方都帶前綴且類別不同（`UserService.update` 與 `OrderService.update`）時為 False。
    True when both symbol names match, or when exactly one is dot-qualified and its tail matches the other
    (e.g. `UserService.update` vs `update`); False when both are qualified under different parents."""
    if sym_a == sym_b:
        return True
    if ("." in sym_a) != ("." in sym_b):
        return sym_a.rsplit(".", 1)[-1] == sym_b.rsplit(".", 1)[-1]
    return False


def _same_location(a: ReviewFinding, b: ReviewFinding) -> bool:
    # 無法對應到檔案或符號的發現只在標題完全相同時合併；兩個未知位置（不論佔位字怎麼寫）算同一位置
    # Findings that could not be tied to a file or a symbol only merge on an identical title; two unknown locations
    # (however the placeholder is spelled) count as the same location
    unknown_a, unknown_b = is_unknown_location(a.file_path), is_unknown_location(b.file_path)
    if unknown_a or unknown_b or not a.symbol_name or not b.symbol_name:
        same_file = (unknown_a and unknown_b) or a.file_path == b.file_path
        return same_file and a.title.strip().lower() == b.title.strip().lower()
    return a.file_path == b.file_path and _same_symbol(a.symbol_name, b.symbol_name)


def _rounding_expression(symbol: CodeSymbol) -> Optional[str]:
    """只辨認單一回傳算式中的無條件整除加一。 ／ Identify an unconditional quotient increment in a sole return."""
    if symbol.symbol_type != "function" or not symbol.file_path.endswith(".py"):
        return None
    try:
        tree = ast.parse(textwrap.dedent(symbol.source_code))
    except (SyntaxError, ValueError, RecursionError):
        return None
    if len(tree.body) != 1 or not isinstance(tree.body[0], ast.FunctionDef):
        return None
    fn = tree.body[0]
    body = fn.body[1:] if ast.get_docstring(fn) is not None else fn.body
    if len(body) != 1 or not isinstance(body[0], ast.Return):
        return None
    expr = body[0].value
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Mult) and isinstance(expr.right, ast.Constant):
        expr = expr.left
    if (isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add) and isinstance(expr.right, ast.Constant)
            and expr.right.value == 1 and isinstance(expr.left, ast.BinOp) and isinstance(expr.left.op, ast.FloorDiv)
            and isinstance(expr.left.left, ast.Name) and isinstance(expr.left.right, ast.Constant)
            and type(expr.left.right.value) is int and expr.left.right.value > 1):
        return ast.unparse(expr).replace(" ", "")
    return None


def _rounding_root(f: ReviewFinding, expression: Optional[str]) -> bool:
    """同時要求原始碼與根因文字互相印證。 ／ Require both source and cause evidence."""
    if not expression or f.is_simulated:
        return False
    cause = f.root_cause.lower()
    # 分組數加一須有整除邊界或無條件加一的佐證，避免把單價錯誤併進來。
    # Require a group-count increment at a division boundary or an unconditional increment, not a price change.
    group_increment = (re.search(r"\+\s*1\b|adds? one\b", cause)
                       and re.search(r"\+\s*1 group\b|adds? (?:a |one |a full )?group\b|bills a group\b|"
                                     r"number of complete groups\b", cause)
                       and re.search(r"unconditional|always|divisible by|no units remain", cause))
    return (expression.lower() in re.sub(r"\s+", "", cause)
            or bool(group_increment)
            or bool(re.search(r"\+\s*1|adds? one", cause)
                    and re.search(r"round|floor|ceil|quotient|remainder", cause)))


def deduplicate_findings(findings: List[ReviewFinding], *, symbols: Sequence[CodeSymbol] = ()) -> List[ReviewFinding]:
    """
    把同一缺陷的多份回報（相同檔案與符號、標題／根因詞彙重疊）合併成一個發現。
    保留最嚴重的那份；其餘記錄在 corroborated_by / merged_finding_ids 中，
    讓跨模型的一致性對仲裁者與報告仍然可見。維持首次出現的順序。

    叢集採完全連結（complete-linkage）：發現只有在與叢集每個成員都相符時才加入，
    因此泛用發現無法把兩個不同缺陷串在一起（A~C 且 B~C 不再合併 A 與 B）。
    發現依嚴重度由高到低處理、finding_id 打破平手，因此結果不取決於哪個模型先回報。
    Merges reports of the same defect (same file and symbol, overlapping title/root-cause terms) into one
    finding. The most severe report is kept; the others are recorded in corroborated_by / merged_finding_ids,
    so cross-model agreement stays visible to the arbiter and the report. Order of first appearance is kept.

    Clustering is complete-linkage: a finding joins a cluster only if it matches every member, so a
    generic finding cannot chain two distinct defects together (A~C and B~C no longer merge A and B).
    Findings are considered most severe first, finding_id breaking ties, so the result does not depend
    on which model reported first.
    """
    locations = {(f.file_path, f.symbol_name, f.line_number) for f in findings}
    expressions = {(s.file_path, s.name, s.line_start): _rounding_expression(s) for s in symbols
                   if (s.file_path, s.name, s.line_start) in locations}
    roots = {i: (f.file_path, f.symbol_name, f.line_number) for i, f in enumerate(findings)
             if f.symbol_name and f.line_number is not None and _rounding_root(f, expressions.get((f.file_path, f.symbol_name, f.line_number)))}
    order = sorted(
        range(len(findings)),
        key=lambda i: (severity_rank(findings[i].severity), findings[i].finding_id),
    )
    groups: List[List[int]] = []
    for i in order:
        f = findings[i]
        home = next((
            g for g in groups
            if all(_same_location(findings[j], f)
                   and ((roots.get(i) == roots.get(j) and f.owasp_mapping == findings[j].owasp_mapping)
                        if i in roots or j in roots else _similar(findings[j], f)) for j in g)
        ), None)
        if home is None:
            groups.append([i])
        else:
            home.append(i)

    # 叢集依首次出現的順序回報，成員維持輸入順序
    # Report clusters in order of first appearance, members in input order
    clusters: List[List[ReviewFinding]] = [
        [findings[j] for j in sorted(g)] for g in sorted(groups, key=min)
    ]

    merged: List[ReviewFinding] = []
    for indices, cluster in zip(sorted(groups, key=min), clusters, strict=True):
        # 最嚴重者勝出；finding_id 用來確定地打破平手，而不是依輸入順序
        # Most severe wins; finding_id breaks ties deterministically instead of input order
        primary = min(cluster, key=lambda f: (severity_rank(f.severity), f.finding_id))
        others = [f for f in cluster if f is not primary]
        if not others:
            merged.append(primary)
            continue
        corroborators: Set[str] = set()
        corroborating_models: Set[str] = set()
        names_by_alias: dict[str, set[str]] = {}
        for f in others:
            if not f.is_simulated and f.model_name:
                names_by_alias.setdefault(f.model_alias, set()).add(f.model_name)
            if f.reviewer_name != primary.reviewer_name:
                corroborators.add(f.reviewer_name)
            if not f.is_simulated and f.model_alias != primary.model_alias:
                corroborating_models.add(f.model_alias)
        scenarios = primary.suggested_test_scenario
        if all(j in roots for j in indices):
            scenarios = "\n".join(dict.fromkeys(f.suggested_test_scenario for f in cluster if f.suggested_test_scenario))[:4000]
        merged.append(primary.model_copy(update={
            "suggested_test_scenario": scenarios,
            # 已排序：合併後的紀錄是確定的，與回報順序無關
            # Sorted: the merged record is deterministic and independent of reporting order
            "corroborated_by": sorted(corroborators),
            "corroborating_models": sorted(corroborating_models),
            "corroborating_model_names": {a: sorted(names) for a, names in sorted(names_by_alias.items())},
            "merged_finding_ids": sorted(f.finding_id for f in others),
        }))

    # 僅連結已由算式與根因交叉核對的群組。保留個別的分類、模型來源與驗證流程。
    # Link only source-checked groups. Keep each classification, model provenance and verification separate.
    groups_by_root: dict[tuple[str, Optional[str], Optional[int]], list[str]] = {}
    ordered = sorted(groups, key=min)
    for group, report in zip(ordered, merged, strict=True):
        if group[0] in roots:
            groups_by_root.setdefault(roots[group[0]], []).append(report.finding_id)
    for pos, group in enumerate(ordered):
        if group[0] in roots:
            report = merged[pos]
            related = sorted(fid for fid in groups_by_root[roots[group[0]]] if fid != report.finding_id)
            merged[pos] = report.model_copy(update={"related_finding_ids": related})

    if len(merged) < len(findings):
        logger.info(bi(f"已將 {len(findings)} 個審查者發現合併為 {len(merged)} 個不重複的發現。",
                       f"Merged {len(findings)} reviewer findings into {len(merged)} distinct findings."))
    return merged
