"""宣告的信任邊界（GLOSSARY：Declared trust boundary；#431，docs/adr/0003）：讀進操作者以 global.trust_boundary_docs
指定的宣告文件。內容是目標寫的，所以送進提示時一律包成不可信內容；每份每次呼叫最多 DECLARATION_TOKENS 個 token，引文檢查
則比對完整的檔案。放得下的文件整份放入；放不下的依每次呼叫的威脅或程式碼挑出宣告段落（GLOSSARY：Declaration passage；
#437，docs/adr/0004）。不存在或讀不了的文件略過，寫進報告；報告也寫出每份文件放入過哪些段落，以及每次呼叫放了哪些。
Declared trust boundaries (GLOSSARY: Declared trust boundary; #431, docs/adr/0003): reads the declaration documents
the operator names in global.trust_boundary_docs. The target wrote them, so they always reach prompts as untrusted
content, at most DECLARATION_TOKENS tokens each per call, while the quote check compares the whole file. A document
that fits goes in whole; one that does not reaches each call as the declaration passages its threats or code need
(GLOSSARY: Declaration passage; #437, docs/adr/0004). A document that is missing or unreadable is skipped, which the
report states; the report also states which passages of each document went in, and which each call carried."""
import math
import os
import re
import threading
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Callable, Collection, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple, Union

from vibeharness.core.agent_call import Content, Part, Untrusted
from vibeharness.core.codecontext import estimate_tokens, target_root, truncate_to_tokens
from vibeharness.core.i18n import bi
from vibeharness.core.models import (
    CodeSymbol,
    DeclarationCall,
    DeclarationDocument,
    DeclarationPassage,
    DeclarationReport,
    DeclarationSkip,
    ThreatItem,
)
from vibeharness.core.threat_symbols import named_symbols
from vibeharness.core.untrusted_io import read_untrusted_under

# 每份宣告文件每次呼叫送進提示的 token 上限 ／ The token cap on each declaration document per call
DECLARATION_TOKENS = 4000
# 單一段落最多佔這份文件預算的 1/4；更長的在段內依空行再切
# A single passage takes at most 1/4 of the document's budget; a longer one is split further at blank lines
PASSAGE_TOKENS = DECLARATION_TOKENS // 4
# 信任模型段落最多用掉這份文件一半的預算 ／ Trust-model passages use at most half of the document's budget
TRUST_MODEL_TOKENS = DECLARATION_TOKENS // 2
# 查詢點名條文編號的段落最多用掉這份文件 1/4 的預算（#441） ／ Passages whose clause id a query names use at most
# 1/4 of the document's budget (#441)
NAMED_CLAUSE_TOKENS = DECLARATION_TOKENS // 4
# 自己的標題含這些詞之一（英文不分大小寫，反引號片段不算；見 `_names_the_trust_model`）的段落不論分數先放入
# （docs/adr/0004，#440）
# Passages whose own heading holds one of these terms (English in any case, backtick spans left out; see
# `_names_the_trust_model`) go in first whatever their score (docs/adr/0004, #440)
TRUST_MODEL_TERMS = ("信任邊界", "trust boundar", "威脅模型", "threat model", "攻擊者", "attacker", "security", "安全")
# 英文資安詞 -> 繁體中文（#441，docs/adr/0004）：查詢裡出現英文詞（完整單字、不分大小寫，可以是詞組）時補上中文詞，
# 讓英文的威脅比對得到中文的宣告文件；取自通用的資安詞彙（STRIDE、OWASP、攻擊者模型），不是設定鍵，也不做詞幹還原
# English security terms -> Traditional Chinese (#441, docs/adr/0004): when an English term (whole words, any case,
# phrases allowed) is in a query, its Chinese term is appended, so English threats can match a Chinese declaration
# document; taken from general security vocabulary (STRIDE, OWASP, attacker model), not a setting, with no stemming
SECURITY_TERM_MAP = {
    "authentication": "身分驗證", "authorization": "授權", "access control": "存取控制", "permission": "權限",
    "permissions": "權限", "privilege": "權限", "privileges": "權限", "elevation of privilege": "權限提升",
    "credential": "憑證", "credentials": "憑證", "secret": "機密", "secrets": "機密", "password": "密碼",
    "token": "權杖", "api key": "金鑰", "encryption": "加密", "signature": "簽章", "integrity": "完整性",
    "tamper": "竄改", "tampering": "竄改", "spoofing": "冒用", "repudiation": "否認", "audit": "稽核",
    "audit log": "稽核紀錄", "audit trail": "稽核紀錄", "log": "日誌", "logs": "日誌", "logging": "日誌",
    "record": "紀錄", "evidence": "證據", "denial of service": "阻斷服務", "information disclosure": "資訊洩漏",
    "leak": "洩漏", "disclosure": "洩漏", "injection": "注入", "path traversal": "路徑穿越", "sandbox": "沙盒",
    "isolation": "隔離", "environment variable": "環境變數", "environment variables": "環境變數",
    "subprocess": "子程序", "child process": "子程序", "supply chain": "供應鏈", "dependency": "相依套件",
    "dependencies": "相依套件", "container": "容器", "image": "映像", "digest": "摘要", "checksum": "摘要",
    "hash": "雜湊", "provenance": "來源", "rollback": "回復", "untrusted": "不可信", "trust boundary": "信任邊界",
    "attacker": "攻擊者", "threat model": "威脅模型", "input validation": "輸入驗證", "error message": "錯誤訊息",
    "traceback": "堆疊追蹤", "symlink": "符號連結", "race condition": "競態",
}
_TERM_PATTERNS = tuple((re.compile(rf"(?<![a-z0-9_]){re.escape(en)}(?![a-z0-9_])"), zh)
                       for en, zh in SECURITY_TERM_MAP.items())

# 送進提示時段落之間的分隔 ／ The separator between passages in a prompt
_SEPARATOR = "\n"
# BM25 的參數（常見的預設值） ／ BM25's parameters (the usual defaults)
_K1, _B = 1.2, 0.75
_HEADING = re.compile(r"^ {0,3}(#{1,6})[ \t]+")
_FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_TICKS = re.compile(r"`+")
# 標題第一個詞開頭的那段識別字字元（ASCII 英數字、`_`、`-`、`.`、`/`）；之後的任何字元都算結束（#441）
# The run of identifier characters (ASCII letters, digits, `_`, `-`, `.`, `/`) opening a heading's first word; any
# character after it ends it (#441)
_RUN = re.compile(r"[A-Za-z0-9_./-]+")
_WORD = re.compile(r"[A-Za-z]+")
_CJK = re.compile(r"[぀-ヿ㐀-䶿一-鿿가-힯豈-﫿]+")
# 常見的英文虛詞，不拿來比對 ／ Common English stop words, never matched
_STOP_WORDS = frozenset("""
a an and any are as at be been but by can could did do does each for from had has have if in into is it its may
might must no not of on or our shall should so such than that the their them then there these they this those to
was we were what when where which while who will with would you your
""".split())


@dataclass(frozen=True)
class Passage:
    """宣告文件的一個段落。`heading` 是標題路徑（"A > B"，第一個標題之前或沒有標題的文件是空字串），`line_start`／
    `line_end` 是從 1 起算、包含兩端的行號，`text` 是原文，`tokens` 是它連同標頭與後面的分隔送進提示時估計的 token 數
    （預算用它；報告的 DeclarationPassage.tokens 只算原文）；`trust_model` 表示它自己的標題（不含上層標題，反引號片段
    不算）含 TRUST_MODEL_TERMS 之一（#440）。
    One passage of a declaration document. `heading` is the heading path ("A > B"; empty before the first heading or
    in a document without headings), `line_start` / `line_end` are 1-based inclusive line numbers, `text` the
    original text, `tokens` the estimated tokens it takes in a prompt with its header line and the separator after it
    (what the budget counts; the report's DeclarationPassage.tokens counts the text alone); `trust_model` says its
    own heading (not its parents', backtick spans left out) holds one of TRUST_MODEL_TERMS (#440)."""
    heading: str
    line_start: int
    line_end: int
    text: str
    tokens: int
    trust_model: bool = False
    title: str = ""

    def rendered(self) -> str:
        """送進提示的樣子：標頭（標題路徑與行號範圍）加原文。
        How it reads in a prompt: a header (heading path and line range) and the original text."""
        return f"[{self.heading or '(no heading)'}, lines {self.line_start}-{self.line_end}]\n{self.text}\n"

    def record(self) -> DeclarationPassage:
        """寫進報告的樣子。 ／ How the report records it."""
        return DeclarationPassage(heading=self.heading, line_start=self.line_start, line_end=self.line_end,
                                  tokens=estimate_tokens(self.text))


def _passage(heading: str, numbered: Sequence[Tuple[int, str]], trust_model: bool) -> Passage:
    text = "\n".join(line for _, line in numbered)
    probe = Passage(heading, numbered[0][0], numbered[-1][0], text, 0, trust_model)
    # 加上段落之間的分隔（`_SEPARATOR`），整段的 token 數才不會超過各段的總和
    # The separator between passages (`_SEPARATOR`) is counted too, so the block never exceeds the passages' sum
    return Passage(heading, probe.line_start, probe.line_end, text, estimate_tokens(probe.rendered() + _SEPARATOR),
                   trust_model)


def _trimmed(numbered: List[Tuple[int, str]]) -> List[Tuple[int, str]]:
    """去掉前後的空行。 ／ Drops leading and trailing blank lines."""
    start, end = 0, len(numbered)
    while start < end and not numbered[start][1].strip():
        start += 1
    while end > start and not numbered[end - 1][1].strip():
        end -= 1
    return numbered[start:end]


def _paragraphs(numbered: List[Tuple[int, str]]) -> List[List[Tuple[int, str]]]:
    """依空行切開的段落（每段至少一行非空白）。 ／ The paragraphs between blank lines (each with a non-blank line)."""
    out: List[List[Tuple[int, str]]] = [[]]
    for item in numbered:
        if item[1].strip():
            out[-1].append(item)
        elif out[-1]:
            out.append([])
    return [p for p in out if p]


def _capped(heading: str, numbered: List[Tuple[int, str]], trust_model: bool, cap: int) -> List[Passage]:
    """一段超過 `cap` 時先依空行、再依行切成幾段，相鄰的盡量併在一起；單獨一行仍超過時截短它。
    Splits a passage over `cap` at blank lines, then at lines, packing neighbours together; a single line still over
    the cap is cut."""
    whole = _passage(heading, numbered, trust_model)
    if whole.tokens <= cap:
        return [whole]
    pieces: List[List[Tuple[int, str]]] = []
    for para in _paragraphs(numbered):
        if _passage(heading, para, trust_model).tokens <= cap:
            pieces.append(para)
            continue
        for number, line in para:
            single = _passage(heading, [(number, line)], trust_model)
            if single.tokens > cap:
                line = truncate_to_tokens(line, cap - (single.tokens - estimate_tokens(line)), marker=" ... (cut)")
            pieces.append([(number, line)])
    out: List[List[Tuple[int, str]]] = []
    for piece in pieces:
        # 併進前一段；原文中間隔著空行時保留一個空行 ／ Joined to the one before, keeping one blank line where the
        # original had blank lines between
        joined = (out[-1] + ([] if piece[0][0] == out[-1][-1][0] + 1 else [(piece[0][0] - 1, "")]) + piece
                  if out else [])
        if joined and _passage(heading, joined, trust_model).tokens <= cap:
            out[-1] = joined
        else:
            out.append(piece)
    return [_passage(heading, chunk, trust_model) for chunk in out]


def split_passages(text: str, cap: int = PASSAGE_TOKENS) -> List[Passage]:
    """依 Markdown 的 `#` 標題把文件切成段落（一個標題到下一個標題；程式碼區塊裡的 `#` 不算），標題路徑就是段落的名稱，
    第一個標題之前的文字自成一段；沒有標題的文件依空行切。超過 `cap` 的段落再切（`_capped`）。
    Splits a document into passages at Markdown `#` headings (a heading up to the next heading; a `#` inside a code
    fence does not count), the heading path naming the passage and any text before the first heading forming one of
    its own; a document without headings is split at blank lines. A passage over `cap` is split further (`_capped`)."""
    lines = [line.rstrip("\r") for line in text.split("\n")]
    sections: List[Tuple[str, str, List[Tuple[int, str]]]] = [("", "", [])]
    stack: List[Tuple[int, str]] = []
    fence = ""
    for number, line in enumerate(lines, start=1):
        opened = _FENCE.match(line)
        if fence:
            if opened and opened.group(1)[0] == fence[0] and len(opened.group(1)) >= len(fence):
                fence = ""
        elif opened:
            fence = opened.group(1)
        else:
            matched = _HEADING.match(line)
            if matched:
                level = len(matched.group(1))
                title = line[matched.end():].rstrip(" \t")
                prefix = title.rstrip("#")
                if prefix.endswith((" ", "\t")):
                    title = prefix
                title = title.strip()
                while stack and stack[-1][0] >= level:
                    stack.pop()
                stack.append((level, title))
                path = " > ".join(t for _, t in stack)
                sections.append((path, title, []))
        sections[-1][2].append((number, line))
    if len(sections) == 1:
        sections = [("", "", para) for para in _paragraphs(sections[0][2])]
    out: List[Passage] = []
    for heading, title, numbered in sections:
        body = _trimmed(numbered)
        if body:
            out.extend(replace(p, title=title) for p in _capped(heading, body, _names_the_trust_model(title), cap))
    return out


def _names_the_trust_model(title: str) -> bool:
    """一個標題本身（不含上層標題）是否含 TRUST_MODEL_TERMS 之一；反引號片段（程式碼識別字）先去掉（#440）。
    Whether a heading itself (not its parents) holds one of TRUST_MODEL_TERMS, with backtick spans (code identifiers)
    removed first (#440)."""
    # 由右到左記下下一段等長反引號，避免為找不到結尾的片段重掃標題。
    # Index the next equal-length run from the right so unmatched openers never rescan the heading.
    runs = list(_TICKS.finditer(title))
    following: Dict[int, int] = {}
    next_run: Dict[int, int] = {}
    for i in reversed(range(len(runs))):
        width = runs[i].end() - runs[i].start()
        if width in following:
            next_run[i] = following[width]
        following[width] = i
    parts = []
    start = 0
    for i, run in enumerate(runs):
        if run.start() >= start and i in next_run:
            parts.append(title[start:run.start()])
            start = runs[next_run[i]].end()
    parts.append(title[start:])
    words = " ".join(parts).lower()
    return any(term in words for term in TRUST_MODEL_TERMS)


def _identifier_runs(text: str) -> List[str]:
    """`text` 裡識別字型的字串（含數字、`_`、`-`、`.` 或 `/`，至少 3 個字元，保留大小寫），依出現的順序、保留重複。
    The identifier-like strings of `text` (holding a digit, `_`, `-`, `.` or `/`, at least 3 characters, case kept),
    in order, repeats kept."""
    found = (run.strip("./-") for run in _RUN.findall(text))
    return [run for run in found if len(run) >= 3 and not run.isalpha()]


def _identifiers(text: str) -> List[str]:
    """`_identifier_runs`，依第一次出現的順序、不重複。 ／ `_identifier_runs` in order of first appearance, without
    repeats."""
    return list(dict.fromkeys(_identifier_runs(text)))


def clause_id(passage: Passage) -> str:
    """段落的條文編號（#441）：自己標題第一個詞開頭、最長的一段識別字字元，去掉兩端的 `.`、`/`、`-`，後面接任何其他
    字元都算結束（例如「TK-IDN-005：標題」「TK-IDN-005（說明）」）；這一段本身要含數字與 `-`、至少 3 個字元，否則是空字串。
    The passage's clause id (#441): the longest run of identifier characters opening its own heading's first word,
    with leading and trailing `.`, `/`, `-` dropped, ended by any other character ("TK-IDN-005：title", "TK-IDN-005（note）"); the
    run itself must hold a digit and a `-` and be at least 3 characters, else an empty string."""
    match = _RUN.match(passage.title)
    run = match.group(0).strip("./-") if match else ""
    return run if len(run) >= 3 and "-" in run and any(ch.isdigit() for ch in run) else ""


def _terms(text: str, cjk: bool) -> List[str]:
    """比對用的詞：`_identifier_runs` 的識別字（保留重複）、轉小寫並去掉虛詞的英文單字，以及 `cjk` 為真時的中日韓文字
    二字組。
    The matching terms: the identifiers of `_identifier_runs` (repeats kept), English words lower-cased with stop
    words removed, and CJK character bigrams when `cjk` is true."""
    out = _identifier_runs(text)
    out += [w for w in (m.lower() for m in _WORD.findall(text)) if len(w) >= 2 and w not in _STOP_WORDS]
    if cjk:
        for run in _CJK.findall(text):
            out += [run[i:i + 2] for i in range(len(run) - 1)]
    return out


class _Index:
    """一份文件段落的 BM25 索引；IDF 以這份文件的段落計算。中日韓二字組另外記，查詢含中日韓文字時才計入。
    A BM25 index over one document's passages, with IDF computed over them. CJK bigrams are kept apart and count only
    when the query holds CJK text."""

    def __init__(self, passages: Sequence[Passage]):
        self.passages = list(passages)
        self.plain = [Counter(_terms(f"{p.heading}\n{p.text}", cjk=False)) for p in passages]
        self.bigrams = [Counter(_terms(_cjk_only(f"{p.heading}\n{p.text}"), cjk=True)) for p in passages]
        self.clause_ids = [clause_id(p) for p in passages]
        self._cjk_counts = [p + b for p, b in zip(self.plain, self.bigrams, strict=True)]
        self._plain_stats = self._precompute(self.plain)
        self._cjk_stats = self._precompute(self._cjk_counts)

    @staticmethod
    def _precompute(counts: List[Counter[str]]) -> Tuple[List[int], float, Dict[str, float]]:
        """預先計算各段落長度、平均長度與每個詞的 IDF，避免每次查詢重算。
        Precompute passage lengths, average length and per-term IDF once so queries do not recompute them."""
        lengths = [sum(c.values()) for c in counts]
        n = len(counts)
        average = (sum(lengths) / n) if n and sum(lengths) else 1.0
        df_map: Counter[str] = Counter()
        for c in counts:
            df_map.update(c.keys())
        idf = {term: math.log(1 + (n - df + 0.5) / (df + 0.5)) for term, df in df_map.items()}
        return lengths, average, idf

    def ranked(self, query: str) -> List[int]:
        """分數大於 0 的段落編號，依分數高到低，同分時文件裡較前面的優先。
        The indices of the passages scoring above 0, by descending score, ties going to the earlier passage."""
        cjk = bool(_CJK.search(query))
        counts = self._cjk_counts if cjk else self.plain
        lengths, average, idf_map = self._cjk_stats if cjk else self._plain_stats
        n = len(counts)
        scores = [0.0] * n
        for term in set(_terms(query, cjk)):
            idf = idf_map.get(term)
            if idf is None:
                continue
            for i, c in enumerate(counts):
                tf = c.get(term, 0)
                if tf:
                    scores[i] += idf * tf * (_K1 + 1) / (tf + _K1 * (1 - _B + _B * lengths[i] / average))
        return sorted((i for i in range(n) if scores[i] > 0), key=lambda i: (-scores[i], i))


def _cjk_only(text: str) -> str:
    return " ".join(_CJK.findall(text))


def select_passages(passages: Sequence[Passage], queries: Sequence[str],
                    budget: int = DECLARATION_TOKENS) -> List[Passage]:
    """一次呼叫從一份文件挑出的段落，依原文順序（docs/adr/0004）：信任模型段落先依原文順序放入，最多用到預算的一半，
    放不下的跳過、繼續看下一段（#440）；接著查詢點名條文編號（`clause_id`）的段落，依查詢列出的順序與編號第一次出現的
    順序放入，最多預算的 1/4（DECLARATION_TOKENS 中的 NAMED_CLAUSE_TOKENS），放不下的跳過（#441）；其餘預算由 `queries`（每個威脅或批次一個查詢，先以
    SECURITY_TERM_MAP 補上中文詞，#441）依列出的順序輪流拿自己 BM25 分數最高、還沒放入的段落，直到下一段放不下或沒有
    段落可拿。
    The passages one call takes from one document, in document order (docs/adr/0004): trust-model passages go in
    first, in document order, using at most half the budget (TRUST_MODEL_TOKENS of DECLARATION_TOKENS), one that does
    not fit being skipped for the next (#440); then the passages a query names by clause id (`clause_id`), queries in
    listed order and ids in order of first appearance, up to 1/4 of the budget (NAMED_CLAUSE_TOKENS of
    DECLARATION_TOKENS), one that does not fit being skipped
    (#441); then `queries` (one per threat or batch, each first given the Chinese terms SECURITY_TERM_MAP matches,
    #441) take turns, in listed order, each taking its best BM25-scoring passage not yet in, until the next one does
    not fit or none is left."""
    return _select(_Index(passages), queries, budget)


def _expanded(query: str) -> str:
    """查詢加上 SECURITY_TERM_MAP 對到的中文詞，每個中文詞最多一次（#441）。
    The query with the Chinese terms SECURITY_TERM_MAP matches appended, each Chinese term at most once (#441)."""
    lowered = " ".join(query.lower().split())
    added = dict.fromkeys(zh for pattern, zh in _TERM_PATTERNS if pattern.search(lowered))
    return query + ("\n" + " ".join(added) if added else "")


def _select(index: _Index, queries: Sequence[str], budget: int) -> List[Passage]:
    passages = index.passages
    chosen: Dict[int, None] = {}
    used = 0
    for i, p in enumerate(passages):
        if not p.trust_model:
            continue
        if used + p.tokens > budget * TRUST_MODEL_TOKENS // DECLARATION_TOKENS:
            # 放不下就跳過，後面較小的仍可放入（#440） ／ Skipped when it does not fit; a smaller later one may (#440)
            continue
        chosen[i] = None
        used += p.tokens
    # 查詢點名的條文段落：依查詢列出的順序、查詢內編號第一次出現的順序，最多 NAMED_CLAUSE_TOKENS，放不下的跳過（#441）
    # Passages a query names by clause id: queries in listed order, ids in order of first appearance, up to
    # NAMED_CLAUSE_TOKENS, one that does not fit being skipped (#441)
    by_id: Dict[str, List[int]] = {}
    for i, ident in enumerate(index.clause_ids):
        if ident:
            by_id.setdefault(ident, []).append(i)
    named_cap, named = budget * NAMED_CLAUSE_TOKENS // DECLARATION_TOKENS, 0
    for query in queries:
        for ident in _identifiers(query):
            for i in by_id.get(ident, ()):
                if i in chosen or named + passages[i].tokens > named_cap or used + passages[i].tokens > budget:
                    continue
                chosen[i] = None
                named += passages[i].tokens
                used += passages[i].tokens
    rankings = [index.ranked(_expanded(q)) for q in queries]
    cursors = [0] * len(rankings)
    while True:
        took = False
        for q, ranking in enumerate(rankings):
            while cursors[q] < len(ranking) and ranking[cursors[q]] in chosen:
                cursors[q] += 1
            if cursors[q] == len(ranking):
                continue
            i = ranking[cursors[q]]
            if used + passages[i].tokens > budget:
                return [passages[i] for i in sorted(chosen)]
            chosen[i] = None
            used += passages[i].tokens
            took = True
        if not took:
            return [passages[i] for i in sorted(chosen)]


def _relative(path: str, root_dir: Optional[str]) -> str:
    root = target_root(root_dir, path)
    return os.path.relpath(os.path.abspath(path), os.path.abspath(root)).replace(os.sep, "/")


def threat_query(threat: ThreatItem, symbols: Sequence[CodeSymbol], root_dir: Optional[str]) -> str:
    """一個分類呼叫裡一個威脅的查詢文字：它的 title、description、attack_vector、trust_boundary_crossed、assumed_attacker、
    owasp_mapping，以及它點名的符號名稱與相對路徑。測試程式碼不當查詢來源。
    The query text of one threat in a classification call: its title, description, attack_vector,
    trust_boundary_crossed, assumed_attacker and owasp_mapping, plus the names and relative paths of the symbols it
    names. Test code is never a query source."""
    named = named_symbols(list(symbols), threat)
    return "\n".join([threat.title, threat.description, threat.attack_vector, threat.trust_boundary_crossed,
                      threat.assumed_attacker, threat.owasp_mapping or "",
                      *(s.name for s in named), *(_relative(s.file_path, root_dir) for s in named)])


def batch_query(batch: Sequence[CodeSymbol], root_dir: Optional[str], clause_ids: Collection[str] = ()) -> str:
    """一個威脅建模批次的查詢文字：這批符號（含路由）的名稱、相對路徑與 docstring，加上它們原始碼裡屬於 `clause_ids`
    （一份宣告文件段落標題開頭的條文編號，由 `Declarations.prompt_parts` 依文件給出）的識別字；原始碼的其他文字不進查詢（#441）。
    The query text of one threat-modeling batch: its symbols' (routes included) names, relative paths and docstrings,
    plus the identifiers in their source that are in `clause_ids` (the clause ids opening one declaration document's
    passage headings, which `Declarations.prompt_parts` gives per document); nothing else from the source enters the
    query (#441)."""
    cited = dict.fromkeys(ident for s in batch for ident in _identifiers(s.source_code) if ident in clause_ids)
    return "\n".join([*(s.name for s in batch), *(_relative(s.file_path, root_dir) for s in batch),
                      *(s.docstring or "" for s in batch), *cited])


def _header(path: str) -> str:
    """每份宣告文件在提示裡的標題開頭。 ／ How each declaration document's heading in a prompt begins."""
    return f"Declaration document {path} (the operator named it; the target wrote it"


def _natural(text: str) -> Tuple[object, ...]:
    """把數字當數字排序（"batch 2" 在 "batch 10" 前面）。 ／ Sorts digits as numbers ("batch 2" before "batch 10")."""
    return tuple(int(part) if part.isdigit() else part for part in re.split(r"(\d+)", text))


@dataclass(frozen=True)
class Declarations:
    """這次執行讀到的宣告文件。`texts` 是相對路徑 -> 完整內容；`skipped` 是 (相對路徑, 雙語原因)。每次 `prompt_parts`
    放了哪些段落記在裡面（執行緒安全），`report()` 寫出來。
    The declaration documents this run read. `texts` maps relative path to the whole text; `skipped` holds
    (relative path, bilingual reason). Each `prompt_parts` call's passages are recorded inside (thread-safe), and
    `report()` writes them out."""
    texts: Mapping[str, str] = field(default_factory=dict)
    skipped: Tuple[Tuple[str, str], ...] = ()
    _indexes: Dict[str, _Index] = field(default_factory=dict, compare=False, repr=False)
    _calls: List[Tuple[str, str, Optional[Tuple[Passage, ...]]]] = field(default_factory=list, compare=False,
                                                                         repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, compare=False, repr=False)

    def _fits(self, path: str) -> bool:
        return estimate_tokens(self.texts[path]) <= DECLARATION_TOKENS

    def _index(self, path: str) -> _Index:
        with self._lock:
            if path not in self._indexes:
                self._indexes[path] = _Index(split_passages(self.texts[path]))
            return self._indexes[path]

    def prompt_parts(self, call: str,
                     queries: Union[Sequence[str], Callable[[FrozenSet[str]], Sequence[str]]]) -> List[Part]:
        """給一次呼叫的提示段落：每份文件一個標題與一段不可信內容；放得下的整份放入，放不下的放 `select_passages`
        依查詢挑出的段落。`queries` 是查詢，或是收到這份文件段落標題開頭的條文編號（`clause_id`）後回傳查詢的函式
        （威脅建模用它讓 `batch_query` 只取這份文件的條文編號；#441）。`call` 是這次呼叫在報告裡的名稱。沒有文件時是空的。
        The prompt parts for one call: a heading and one untrusted block per document, the whole document when it
        fits, else the passages `select_passages` picks for the queries. `queries` is the queries, or a function that
        takes the clause ids opening this document's passage headings (`clause_id`) and returns the queries (threat modeling
        uses it so `batch_query` takes this document's clause ids only; #441). `call` names the call in the report.
        Empty when there is no document."""
        parts: List[Part] = []
        for path, text in self.texts.items():
            if self._fits(path):
                carried: Optional[Tuple[Passage, ...]] = None
                parts += [f"{_header(path)}):\n",
                          Untrusted(Content.DECLARATION, text), "\n\n"]
            else:
                index = self._index(path)
                asked = queries(frozenset(c for c in index.clause_ids if c)) if callable(queries) else queries
                carried = tuple(_select(index, asked, DECLARATION_TOKENS))
                parts += [f"{_header(path)}; about {estimate_tokens(text)} tokens, so only the passages matching "
                          "this call's threats or code are shown, in document order, each headed by its heading path and line range):\n",
                          Untrusted(Content.DECLARATION, _SEPARATOR.join(p.rendered() for p in carried)), "\n\n"]
            with self._lock:
                self._calls.append((call, path, carried))
        return parts

    def report(self) -> DeclarationReport:
        """寫進報告的讀取與放入情形。 ／ How the documents were read and carried, for the report."""
        with self._lock:
            calls = sorted(self._calls, key=lambda c: (_natural(c[0]), c[1]))
        documents = []
        for path, text in self.texts.items():
            tokens = estimate_tokens(text)
            if self._fits(path):
                documents.append(DeclarationDocument(path=path, tokens=tokens, whole=True))
                continue
            seen: Dict[Tuple[int, int], Passage] = {}
            for _, p_path, carried in calls:
                if p_path == path:
                    seen.update(((p.line_start, p.line_end), p) for p in carried or ())
            included = [seen[k] for k in sorted(seen)]
            sent = sum(estimate_tokens(p.text) for p in included)
            documents.append(DeclarationDocument(path=path, tokens=tokens, whole=False,
                                                 included=[p.record() for p in included],
                                                 unsent_tokens=max(tokens - sent, 0)))
        return DeclarationReport(
            read=list(self.texts), skipped=[DeclarationSkip(path=p, reason=r) for p, r in self.skipped],
            documents=documents,
            calls=[DeclarationCall(call=call, path=path, whole=carried is None,
                                   passages=[p.record() for p in carried or ()]) for call, path, carried in calls],
        )

    def prompt_tokens(self) -> int:
        """每次呼叫這些文件最多佔的 token：每份 `min(文件的 token 數, DECLARATION_TOKENS)`（`--estimate` 用；#437）。
        The tokens these documents take per call at most: `min(the document's tokens, DECLARATION_TOKENS)` each (for
        `--estimate`; #437)."""
        return sum(min(estimate_tokens(text), DECLARATION_TOKENS) for text in self.texts.values())


def load_declarations(root_dir: Optional[str], paths: Sequence[str], max_bytes: int) -> Declarations:
    """以 `read_untrusted_under`（#434）讀 `root_dir` 底下的 `paths`（已經正規化、在目標內的相對路徑）。路徑上任何一段
    是 symlink 或 Windows junction（目錄也算：目標可以用它指到目標外）、跑出目標、不是一般檔案、超過 `max_bytes` 或
    不存在的略過並記下原因；內容以 UTF-8 解碼，無法解碼的位元組換成替代字元。
    Reads `paths` (normalized relative paths inside the target) under `root_dir` through `read_untrusted_under`
    (#434). One with a symlink or a Windows junction anywhere on its path (a directory too: the target could point it
    outside the target), leaving the target, that is not a regular file, above `max_bytes` or missing is skipped with
    its reason; text decodes as UTF-8, with undecodable bytes replaced."""
    if not root_dir:
        return Declarations()
    texts: Dict[str, str] = {}
    skipped: List[Tuple[str, str]] = []
    for path in paths:
        data, refused, _ = read_untrusted_under(root_dir, path, max_bytes)
        if data is None:
            skipped.append((path, bi(*refused) if refused else bi("檔案不存在", "the file does not exist")))
            continue
        texts[path] = data.decode("utf-8", errors="replace")
    return Declarations(texts=texts, skipped=tuple(skipped))
