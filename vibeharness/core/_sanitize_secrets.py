"""憑證與 URL 帳密的掃描與遮蔽實作（由 `vibeharness/core/sanitize.py` 公開再匯出）。
Secret and URL-credential scanning and redaction implementation (re-exported publicly from
`vibeharness/core/sanitize.py`).
"""
import bisect
import ipaddress
import re
from typing import Iterator, List, NamedTuple, Tuple

from vibeharness.core.sanitize import strip_invisible


# 具有獨特、低誤判形狀的憑證格式。目標程式碼會送到外部的
# 模型供應商，所以寫死的機密會先被遮蔽（LLM02:2026／AML.T0055 Unsecured Credentials）。
# 每一條樣式在 200 KB 的惡意輸入上都必須是線性時間：權杖前綴改用「不接在同類字元之後」的
# 反向預查而非 \b，讓一長串 "eyJ-eyJ-…" 只有一個起點；私鑰區塊不會越過下一個 BEGIN 行
# Credential formats with a distinctive, low-false-positive shape. Target code is sent to external
# model providers, so hard-coded secrets are redacted first (LLM02:2026 / AML.T0055 Unsecured Credentials).
# Every pattern must stay linear on a 200 KB adversarial input: token prefixes use a "not after a token
# character" look-behind instead of \b, so a long "eyJ-eyJ-..." run has a single starting point, and a
# private-key block never runs past the next BEGIN line
_REDACTION_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----(?:(?!-----BEGIN )[\s\S])*?"
                               r"-----END (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----")),
    ("anthropic-key", re.compile(r"(?<![A-Za-z0-9_\-])sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", re.compile(r"(?<![A-Za-z0-9_\-])sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("google-api-key", re.compile(r"(?<![A-Za-z0-9_\-])AIza[0-9A-Za-z_\-]{35}\b")),
    ("slack-token", re.compile(r"(?<![A-Za-z0-9_\-])xox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("huggingface-token", re.compile(r"\bhf_[A-Za-z0-9]{34,}\b")),
    ("nvidia-key", re.compile(r"(?<![A-Za-z0-9_\-])nvapi-[A-Za-z0-9_\-]{30,}")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("jwt", re.compile(r"(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    # 帶有具名群組 "v" 的樣式只遮蔽（並定位）該群組，讓變數名稱保持可讀
    # Patterns with a named group "v" redact (and locate) only that group, so the variable name stays readable
    ("aws-secret-key", re.compile(r"(?i)(?:secret_access_key|secretaccesskey)[\"']?\s*[:=]\s*[\"']?"
                                  r"(?P<v>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])")),
    ("azure-storage-key", re.compile(r"(?i)(?<=AccountKey=)[A-Za-z0-9+/]{86}==")),
    ("gitlab-token", re.compile(r"(?<![A-Za-z0-9_\-])glpat-[A-Za-z0-9_\-]{20,}")),
    ("npm-token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("sendgrid-key", re.compile(r"(?<![A-Za-z0-9_\-])SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])")),
    ("slack-webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{16,}")),
]

# 只遮蔽、不回報（不成為 VH-AI-007 命中）的寬鬆形狀：誤判的代價只是模型少看一個值，而漏遮的代價是憑證送到外部供應商。
# 回報維持上面低誤判的形狀。每條樣式從固定的關鍵字或前綴開始、數量都有上限，在惡意輸入上仍是線性時間
# Broad shapes that are redacted but not reported (they never become VH-AI-007 hits): a false match only costs the
# model one value, while a miss sends a credential to an external provider. Reporting keeps the low-false-positive
# shapes above. Every pattern starts at a fixed keyword or prefix with bounded repeats, so it stays linear on
# adversarial input
# 名稱像憑證的變數、鍵或查詢參數裡會出現的字（不分大小寫）
# The words a credential-like variable, key or query parameter name holds (case-insensitive)
_CREDENTIAL_NAME = r"(?:password|passwd|passphrase|pwd|secret|token|api_?key|access_?key|private_?key|credential|auth)"
# 名稱像憑證的變數或鍵，接著是指定（`=` 或 `:`，可帶型別註記），停在值的開頭引號之前
# A credential-like variable or key followed by an assignment (`=` or `:`, with an optional type annotation),
# stopping before the value's opening quote
_CREDENTIAL_ASSIGNMENT_PREFIX = (
    r"(?i)" + _CREDENTIAL_NAME
    + r"[\w.\-]{0,40}[\"']?\s{0,5}(?::\s{0,5}[A-Za-z_][\w\[\]., ]{0,40}?\s{0,5})?[:=]\s{0,5}")
_REDACT_ONLY_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    # 名稱像憑證的變數或鍵，被指定為字串字面值（`DB_PASSWORD = "..."`、`"api_key": "..."`、`b"..."`、`r"..."`）：只遮蔽值
    # A credential-like variable or key assigned a string literal (`DB_PASSWORD = "..."`, `"api_key": "..."`,
    # `b"..."`, `r"..."`): only the value is redacted
    ("credential-assignment", re.compile(
        _CREDENTIAL_ASSIGNMENT_PREFIX + r"[bru]{0,2}[\"'](?P<v>[^\"'\s]{8,500})[\"']")),
    # f-string 與 JS／TS 模板字面值也一樣；但以插值開頭（`f"{x}"`、`` `${x}` ``）的是參照，不是寫死的值
    # f-strings and JS/TS template literals too; one that starts with an interpolation (`f"{x}"`, `` `${x}` ``) is a
    # reference, not a hard-coded value
    ("credential-assignment", re.compile(
        _CREDENTIAL_ASSIGNMENT_PREFIX + r"(?:f[br]?|[br]f)[\"'](?!\{)(?P<v>[^\"'\s]{8,500})[\"']")),
    ("credential-assignment", re.compile(_CREDENTIAL_ASSIGNMENT_PREFIX + r"`(?!\$\{)(?P<v>[^`\s]{8,500})`")),
    ("authorization-header", re.compile(r"(?i)(?<![A-Za-z0-9])(?:Bearer|Basic)\s{1,5}(?P<v>[A-Za-z0-9._~+/\-]{16,2000}=*)")),
    ("api-key", re.compile(r"(?<![A-Za-z0-9_\-])sk-[A-Za-z0-9_\-]{16,31}(?![A-Za-z0-9_\-])")),
    # URL 密碼含有未編碼的 "/"（`postgres://admin:ab/cd@host`）：上面逐段掃描的規則在 "/" 停下
    # A URL password holding an unencoded "/" (`postgres://admin:ab/cd@host`): the per-segment scan above stops at "/"
    ("url-credentials", re.compile(r"://[^\s/:@\"'`?#<>]{1,200}:(?P<v>[^\s@\"'`?#<>]{1,200})@")),
    # URL 查詢字串裡名稱像憑證的參數（`?api_key=...`、`&access_token=...`）；以插值開頭（`{x}`、`${x}`）的是參照。
    # 名稱裡任何位置有那些字都算（`author=` 也會遮），誤判只多遮一個值
    # A credential-named query parameter in a URL (`?api_key=...`, `&access_token=...`); one that starts with an
    # interpolation (`{x}`, `${x}`) is a reference. The words count anywhere in the name (`author=` is redacted
    # too); a false match only redacts one more value
    ("query-credential", re.compile(
        r"(?i)[?&][\w.\-]{0,40}?" + _CREDENTIAL_NAME + r"[\w.\-]{0,40}=(?!\$?\{)(?P<v>[^&#\s\"'`<>]{8,500})")),
]
# `key=value;` 連線字串（ADO.NET、ODBC、JDBC 的分號參數）裡的 Password／Pwd 值：鍵的前面是 ";"，或鍵在字串開頭、
# 值的後面接 ";"。沒有 ";" 的裸指定（`DB_PASSWORD=value`）不在此列
# The Password / Pwd value of a `key=value;` connection string (ADO.NET, ODBC, JDBC's semicolon parameters): the key
# follows a ";", or it opens a string and its value is followed by ";". A bare assignment with no ";"
# (`DB_PASSWORD=value`) is not covered
_CONNECTION_STRING_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("connection-string-password", re.compile(
        r"(?i);\s{0,5}(?:password|pwd)\s{0,5}=\s{0,5}(?P<v>[^;\"'`\s]{1,500})")),
    ("connection-string-password", re.compile(
        r"(?i)(?<=[\"'`])(?:password|pwd)\s{0,5}=\s{0,5}(?P<v>[^;\"'`\s]{1,500})(?=;)")),
]

# URL 中的 [user]:password@（資料庫 DSN、訊息佇列 URL，含 redis://:pass@ 這種空使用者名稱）不用單一樣式比對，
# 而是逐一掃描每個 "://"：密碼可以含 $ ' " { } < > 與 @，只停在空白、"/"、與字串開頭相同的引號
# （開頭沒有引號時兩種引號都算）；userinfo 到該段落中最後一個 "@" 為止，後面接主機。
# 依 RFC 3986，authority 在第一個 "?" 或 "#" 結束：若冒號只出現在查詢字串或片段中
# （"?redirect=mailto:ops@corp.com"、"#sec:ion@x"），那就不是憑證；冒號在 "?"／"#" 之前時，
# 仍把它當成含有未編碼 "?"／"#" 的密碼來遮蔽，寧可多遮也不外洩
# [user]:password@ in a URL (database DSNs, broker URLs, incl. an empty user name as in redis://:pass@) is
# not matched by one pattern but scanned per "://": the password may hold $ ' " { } < > and @ and only stops
# at whitespace, "/" or the quote that opened the string (both quotes when none did); the userinfo runs to
# the last "@" of that segment, followed by the host. Per RFC 3986 the authority ends at the first "?" or
# "#": when the colon only appears inside the query or fragment ("?redirect=mailto:ops@corp.com",
# "#sec:ion@x") it is not a credential; a colon before the "?"/"#" is still redacted as a password holding
# an unencoded "?"/"#", erring on the side of redacting rather than leaking
_URL_SCHEME_END_RE = re.compile(r"[a-z0-9+.\-]://", re.I)
_URL_SCHEME_CHAR_RE = re.compile(r"[A-Za-z0-9+.\-]")
_URL_STOP_RE = {
    "": re.compile(r"[\s/\"'`]"),
    '"': re.compile(r"[\s/\"]"),
    "'": re.compile(r"[\s/']"),
    "`": re.compile(r"[\s/`]"),
}
_URL_HOST_RE = re.compile(r"\[[^\]\s/]*\]|[^\s/:?#@'\"`<>]*")
# "host:8080?next=a@b" 的 "8080?…" 是連接埠加查詢字串，不是密碼
# "8080?..." in "host:8080?next=a@b" is a port plus a query string, not a password
_URL_PORT_QUERY_RE = re.compile(r"\d{1,5}[?#]")
_URL_QUERY_START_RE = re.compile(r"[?#]")
# 空主機（Unix socket）時，查詢字串的 host= 參數才是真正的主機（"postgres://u:p@/db?host=prod.corp.com"）；
# 只往後看固定長度，所以一長串空主機的 URL 仍是線性時間
# With an empty host (Unix socket) the query's host= parameter is the real host
# ("postgres://u:p@/db?host=prod.corp.com"); only a bounded window is searched, so a long run of empty-host
# URLs stays linear
_URL_HOST_PARAM_RE = re.compile(r"[?&]host=([^&#\s\"'`]*)", re.I)
_URL_HOST_PARAM_WINDOW = 256
_URL_END_RE = re.compile(r"[\s\"'`]")


class _UrlCredential(NamedTuple):
    """URL 中的一組 userinfo："://" 之後到最後一個 "@" 之前的範圍，加上拆開的使用者、密碼與主機。
    One URL userinfo: the span from after "://" to before the last "@", plus the split user, password and host."""
    start: int
    end: int
    user: str
    password: str
    host: str


def _opening_quote(text: str, scheme_end: int) -> str:
    """URL 所在字串的開頭引號（緊接在協定名稱之前的 " ' `），沒有則回傳 ''。
    The quote that opened the string holding the URL (a " ' ` right before the scheme), or '' if none."""
    i, floor = scheme_end, max(0, scheme_end - 40)
    while i > floor and _URL_SCHEME_CHAR_RE.match(text, i - 1):
        i -= 1
    return text[i - 1] if i > 0 and text[i - 1] in "\"'`" else ""


def _query_host(text: str, after_at: int) -> str:
    """空主機的 URL 在查詢字串中以 host= 指定的主機；指向 Unix socket 路徑（/…、%2F…）或沒有時回傳 ''。
    The host given by a host= query parameter of an empty-host URL; '' for a Unix socket path (/..., %2F...)
    or when there is none."""
    limit = min(len(text), after_at + _URL_HOST_PARAM_WINDOW)
    end = _URL_END_RE.search(text, after_at, limit)
    param = _URL_HOST_PARAM_RE.search(text, after_at, end.start() if end else limit)
    if not param or param.group(1).startswith("/") or param.group(1).lower().startswith("%2f"):
        return ""
    host = _URL_HOST_RE.match(param.group(1))
    return host.group(0) if host else ""


def _url_credentials(text: str) -> Iterator[_UrlCredential]:
    """每一組 URL 憑證；每個 "://" 段落只掃描一次，所以整體是線性時間。
    Every URL credential; each "://" segment is scanned once, so the whole scan is linear."""
    for m in _URL_SCHEME_END_RE.finditer(text):
        start = m.end()
        stop = _URL_STOP_RE[_opening_quote(text, m.start())].search(text, start)
        seg_end = stop.start() if stop else len(text)
        query = _URL_QUERY_START_RE.search(text, start, seg_end)
        query_start = query.start() if query else seg_end
        at = text.rfind("@", start, query_start)
        if at < 0:
            # "?"／"#" 之前沒有 "@"：只有冒號也在它之前時，才是含有未編碼 "?"／"#" 的密碼
            # No "@" before the "?"/"#": only a password holding an unencoded "?"/"#" when the colon precedes it
            if text.find(":", start, query_start) < 0:
                continue
            at = text.rfind("@", start, seg_end)
        colon = text.find(":", start, at) if at > start else -1
        if colon < 0 or colon + 1 == at:
            continue
        password = text[colon + 1:at]
        if _URL_PORT_QUERY_RE.match(password):
            continue
        host_m = _URL_HOST_RE.match(text, at + 1)
        host = host_m.group(0) if host_m else ""
        if not host:
            host = _query_host(text, at + 1)
        yield _UrlCredential(start, at, text[start:colon], password, host)


# 開發與文件常用的預設密碼：只在迴環或明顯是範例／開發用的主機上才不回報；在看起來真實的主機上，
# 它們正是預設憑證（CWE-1392），仍會回報為 VH-AI-007。任何情況下都會在送給模型前遮蔽
# Stock passwords common in development setups and docs: only exempt on a loopback or an obvious
# example/development host; on a real-looking host they are default credentials (CWE-1392) and are still
# reported as VH-AI-007. They are always redacted before reaching a model
_PLACEHOLDER_PASSWORDS = {
    "password", "passwd", "pass", "pwd", "pw", "secret", "changeme", "change_me", "changeit", "example",
    "postgres", "mysql", "test", "dummy", "placeholder",
}
# 遮罩（xxxx、****、...、your_password）在任何主機上都不是憑證
# Masks (xxxx, ****, ..., your_password) are not a credential on any host
_MASKED_PASSWORD_RE = re.compile(r"(?i)^(?:x+|\*+|\.{3,}|(?:your|my)[_\-]?(?:password|pass|pwd|secret))$")
# 整個密碼都是範本時才算佔位符：%s、%(name)s、${VAR}、環境變數形狀的 $VAR（大寫）、內容是佔位名稱的
# {var}、{{var}}、<password>。"$uperSecret1"、"{Tr0ub4dor&3}"、"<S3cr3t!>" 這類形狀相似的值是真正的密碼
# Only a password that is a template as a whole is a placeholder: %s, %(name)s, ${VAR}, an environment-style
# (upper-case) $VAR, and {var}, {{var}} or <password> holding a placeholder name. Look-alikes such as
# "$uperSecret1", "{Tr0ub4dor&3}" or "<S3cr3t!>" are real passwords
_PLACEHOLDER_NAME = r"[A-Za-z_][\w.\-]*(?: [\w.\-]+)*"
_TEMPLATE_PASSWORD_RE = re.compile(
    r"^(?:%s|%\([^()]*\)s|\$\{[^{}]*\}|\$[A-Z_][A-Z0-9_]*|\{\{\s*" + _PLACEHOLDER_NAME + r"\s*\}\}|"
    r"\{\s*(?:" + _PLACEHOLDER_NAME + r"|\d*)\s*\}|<\s*" + _PLACEHOLDER_NAME + r"\s*>)$")
# 範例與測試用的保留網域（RFC 2606／6761），以及常見的開發用主機名稱
# Reserved example and test domains (RFC 2606/6761) and common development host names
_EXAMPLE_HOSTS = {"example.com", "example.org", "example.net", "host", "hostname", "db", "localhost"}
_EXAMPLE_SUFFIXES = (".example.com", ".example.org", ".example.net", ".example", ".test", ".invalid", ".localhost")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_\-]*[a-z0-9_])?$")
# 看起來是正式環境的單一標籤主機名稱（mysql-primary、pg-prod-0、rds-prod）不算開發用的服務名稱
# Single-label host names that look like production (mysql-primary, pg-prod-0, rds-prod) are not dev service names
_PRODUCTION_LABEL_RE = re.compile(r"(?:^|[-_\d])(?:prod|production|primary|master|replica|rds|live|prd)(?=$|[-_\d])")


def _bare_host(host: str) -> str:
    return host.strip().strip("[]").lower().rstrip(".")


def _is_loopback_host(host: str) -> bool:
    """只有 localhost、*.localhost、合法的 127.0.0.0/8 IPv4 字面值、::1 與 0.0.0.0 才算迴環位址
    （"127.evil.com"、"127.0.0.1.nip.io" 都不算）。
    Only localhost, *.localhost, a valid 127.0.0.0/8 IPv4 literal, ::1 and 0.0.0.0 are loopback
    ("127.evil.com" and "127.0.0.1.nip.io" are not)."""
    h = _bare_host(host)
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified


def _is_example_host(host: str) -> bool:
    """迴環位址、保留的範例網域、空主機（Unix socket），或是沒有點、也不含 prod／primary／rds 等正式環境字樣的
    單一標籤主機名稱（docker compose 的服務名稱，例如 db、cache、rabbit）。
    A loopback address, a reserved example domain, an empty host (Unix socket), or a single-label host name
    without a dot and without a production token such as prod, primary or rds (a docker compose service name
    such as db, cache or rabbit)."""
    h = _bare_host(host)
    if not h or _is_loopback_host(h) or h in _EXAMPLE_HOSTS or h.endswith(_EXAMPLE_SUFFIXES):
        return True
    return bool(_HOST_LABEL_RE.match(h)) and not h.isdigit() and not _PRODUCTION_LABEL_RE.search(h)


def is_placeholder_credential(user: str, password: str, host: str = "") -> bool:
    """URL 憑證是否為開發用佔位值：整個密碼是範本（`${VAR}`、`%s`、`%(name)s`、`{var}`、`<password>`）或遮罩
    （xxxx、****）；主機是迴環位址（localhost、127.0.0.0/8、::1、0.0.0.0）；或是在範例／開發用主機
    （example.com、*.test、db、單一標籤的服務名稱…）上使用常見預設密碼（postgres、password、changeme…）
    或與使用者名稱相同的密碼。這類值仍會被遮蔽，只是不回報為寫死的憑證。
    Whether URL credentials are a development placeholder: a password that is a template as a whole
    (`${VAR}`, `%s`, `%(name)s`, `{var}`, `<password>`) or a mask (xxxx, ****); a loopback host (localhost,
    127.0.0.0/8, ::1, 0.0.0.0); or a stock password (postgres, password, changeme, ...) or one equal to the user
    name on an example/development host (example.com, *.test, db, a single-label service name, ...). Such values
    are still redacted; they are just not reported as a hard-coded credential."""
    pw = password.strip()
    if _TEMPLATE_PASSWORD_RE.match(pw) or _MASKED_PASSWORD_RE.match(pw) or _is_loopback_host(host):
        return True
    if not _is_example_host(host):
        return False
    return pw.lower() in _PLACEHOLDER_PASSWORDS or (bool(user) and user == pw)


def _secret_spans(text: str) -> Iterator[Tuple[str, int, int, bool]]:
    """(類型, 起點, 終點, 是否回報)，依類型順序列出每一段要遮蔽的文字；同一類型內依位置排序且不重疊。
    (kind, start, end, reportable) for every span to redact, in kind order; within a kind, sorted and disjoint."""
    for kind, pattern in _REDACTION_PATTERNS:
        group = "v" if "v" in pattern.groupindex else 0
        for m in pattern.finditer(text):
            yield kind, m.start(group), m.end(group), True
    for cred in _url_credentials(text):
        yield "url-credentials", cred.start, cred.end, not is_placeholder_credential(cred.user, cred.password, cred.host)


_NEWLINE_RE = re.compile(r"\n")


def find_secrets(text: str) -> List[Tuple[int, str]]:
    """(1 起算的行號, 類型)，每一個找到的寫死憑證各一筆（開發用佔位的 URL 憑證不算，見 is_placeholder_credential）。
    (1-based line, kind) for every hard-coded credential found (placeholder URL credentials excluded, see
    is_placeholder_credential)."""
    # 行號用換行位置的二分搜尋求得，命中數很多時也不會變成平方時間
    # Line numbers come from a binary search over the newline offsets, so many hits never turn quadratic
    newlines = [m.start() for m in _NEWLINE_RE.finditer(text)]
    hits = {(bisect.bisect_left(newlines, start) + 1, kind) for kind, start, _end, report in _secret_spans(text) if report}
    return sorted(hits)


def _replace_spans(text: str, spans: List[Tuple[int, int]], marker: str) -> str:
    out, last = [], 0
    for start, end in spans:
        out.append(text[last:start])
        out.append(marker)
        last = end
    out.append(text[last:])
    return "".join(out)


def redact_secrets(text: str) -> str:
    """把每個找到的憑證換成 <REDACTED:類型>；有變數名稱在前的格式只換掉值本身。比對前先剔除不可見字元
    （strip_invisible），所以輸出裡沒有不可見字元：插在金鑰中間的不可見字元會讓樣式只比對到前半段（#457）。
    Replaces every credential found with <REDACTED:kind>; formats preceded by a variable name keep it. Invisible
    characters are stripped before matching (strip_invisible), so the output holds none: one inside a key would let a
    pattern match only its first half (#457)."""
    if not text:
        return text
    text = strip_invisible(text)
    for kind, pattern in _REDACTION_PATTERNS:
        group = "v" if "v" in pattern.groupindex else 0
        spans = [(m.start(group), m.end(group)) for m in pattern.finditer(text)]
        if spans:
            text = _replace_spans(text, spans, f"<REDACTED:{kind}>")
    # 連線字串要在 URL 掃描之前：含 "@" 的密碼會讓 URL 掃描把 `Password=` 鍵一起當成 userinfo 吃掉、留下後半段
    # Connection strings go before the URL scan: a password holding "@" makes the URL scan take the `Password=`
    # key as userinfo and leave the rest of the password behind
    text = _redact_only(text, _CONNECTION_STRING_PATTERNS)
    spans = [(cred.start, cred.end) for cred in _url_credentials(text)]
    text = _replace_spans(text, spans, "<REDACTED:url-credentials>") if spans else text
    return _redact_only(text, _REDACT_ONLY_PATTERNS)


def _redact_only(text: str, patterns: List[Tuple[str, "re.Pattern[str]"]]) -> str:
    """以只遮蔽的樣式換掉值（有 `v` 群組時只換值），已經遮蔽過的不再遮一次。
    Replaces the values the redact-only patterns match (only the `v` group when there is one), skipping values
    already redacted."""
    for kind, pattern in patterns:
        spans = [(m.start("v"), m.end("v")) if "v" in pattern.groupindex else (m.start(), m.end())
                 for m in pattern.finditer(text)]
        # 已經遮蔽過的值（<REDACTED:…>）不再遮一次 ／ a value already redacted (<REDACTED:...>) is not redacted again
        spans = [(a, b) for a, b in spans if not text.startswith("<REDACTED:", a)]
        if spans:
            text = _replace_spans(text, spans, f"<REDACTED:{kind}>")
    return text
