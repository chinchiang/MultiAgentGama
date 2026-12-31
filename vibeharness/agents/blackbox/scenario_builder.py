import ast
import functools
import http.client
import logging
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Mapping, Optional, Tuple
from vibeharness.core.models import ThreatItem, GeneratedTest, CodeSymbol, text_or
from vibeharness.core.model_output import STRING, OutputSchema
from vibeharness.core.llm_gateway import LLMGateway
from vibeharness.core.codecheck import has_syntax_error, prepare_test_code
from vibeharness.core.i18n import bi, prompt_text
from vibeharness.core.codecontext import render_symbols, import_instructions, language_for_file, target_root
from vibeharness.core.threat_symbols import named_symbols
from vibeharness.core.agent_call import (
    AgentCall, Call, CallContext, CallKind, Channel, Content, HealSpec, Part, PlannedCalls, Untrusted, ask,
    fan_out, heal_invalid_test, scenario_count,
)

logger = logging.getLogger("VibeHarness.ScenarioBuilder")

# 攻擊合成回答的形狀（core/model_output.py）：`code` 是字串；空字串合格（提示詞允許「無法表達攻擊時回傳空字串」）
# The shape of an attack-synthesis answer (core/model_output.py): `code` is a string; an empty one fits (the prompt
# allows "return an empty code string" when the attack cannot be expressed)
CODE_SCHEMA = OutputSchema(required={"code": STRING})

# 每個威脅所顯示目標程式碼的估計 token 預算
# Estimated-token budget for the target code shown per threat
CODE_CONTEXT_TOKENS = 4000
# 這個代理在 agents_config.yaml 裡的 id：模型別名、呼叫計畫與呼叫紀錄都以它為鍵
# This agent's id in agents_config.yaml: its model alias, call plans and call records are keyed by it
AGENT_ID = "blackbox_test_synthesizer"
# 無法通過靜態閘門的黑箱攻擊測試最多請模型修復幾次（之後原樣保留，由執行器回報為 ERROR）
# How many times an invalid black-box attack test is sent back to the model for repair (after that it is kept as is
# and reported as ERROR by the executor)
HEAL_ATTEMPTS = 1
HEAL_SPEC = HealSpec(
    agent_id=AGENT_ID,
    max_attempts=HEAL_ATTEMPTS,
    python_rule=(
        "every test_ function asserts that defensive boundaries hold "
        "(so an assertion failure means the attack succeeded), without contacting non-target hosts."
    ),
    js_rule=(
        "every test() asserts with node:assert that defensive boundaries hold "
        "(so an assertion failure means the attack succeeded), without using the network."
    ),
    logger=logger,
)


def validate_base_url(base_url: str) -> str:
    """即時目標的基底 URL，或是一個指出它哪裡有問題的 ValueError。

    urllib 也會開啟 ``file:``、``ftp:`` 與 ``data:`` URL，所以未經檢查的 ``--base-url
    file:///etc/hostname`` 曾經被當成即時伺服器，把每個攻擊腳本切換成 Live HTTP 模式。
    只接受具有可供攻擊瞄準之主機名稱的 http(s) URL。
    The base URL of a live target, or a ValueError naming what is wrong with it.

    urllib opens ``file:``, ``ftp:`` and ``data:`` URLs too, so an unchecked ``--base-url
    file:///etc/hostname`` once counted as a live server and switched every attack script into
    Live HTTP mode. Only http(s) URLs with a host name an attack can be aimed at are accepted.
    """
    try:
        parts = urllib.parse.urlsplit(base_url.strip())
        host = parts.hostname
    except ValueError as e:
        raise ValueError(f"base URL {base_url!r} is not a valid URL: {e}") from e
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError(f"base URL {base_url!r} must be an http:// or https:// URL with a host name")
    from vibeharness.core.settings import is_disallowed_metadata_host
    if is_disallowed_metadata_host(host):
        raise ValueError(bi(
            f"base URL {base_url!r} 不得指向雲端中繼資料或 link-local 位址",
            f"base URL {base_url!r} must not target a cloud metadata or link-local address",
        ))
    # 連接埠超出 1–65535 或不是數字時 `parts.port` 會拋 ValueError；0 雖然解析得出來，但無法連線
    # `parts.port` raises ValueError for a port outside 1-65535 or not a number; 0 parses but cannot be connected to
    try:
        port = parts.port
    except ValueError as e:
        raise ValueError(bi(f"base URL {base_url!r} 的連接埠無效：{e}",
                            f"base URL {base_url!r} has an invalid port: {e}")) from e
    if port == 0:
        raise ValueError(bi(f"base URL {base_url!r} 的連接埠無效：0", f"base URL {base_url!r} has an invalid port: 0"))
    return base_url.strip()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """探測目標伺服器是否存活時不跟隨 30x 重新導向，避免主機端被導向探測內網主機（#391）。
    Do not follow 30x redirects while probing whether the target server is live so the host never probes redirect targets (#391)."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _connect_pinned_ip(ip: str, port: int, timeout: Any) -> socket.socket:
    """直接連線至已驗證的 IP（不重新呼叫 DNS 解析），避免探測時發生 DNS rebinding（#578）。
    Connect directly to a pre-validated IP (without a second DNS lookup) to prevent DNS rebinding during probing (#578)."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:  # type: ignore[attr-defined]
            sock.settimeout(timeout)
        sock.connect((ip, port))
        return sock
    except Exception:
        sock.close()
        raise


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    """將 HTTP 探測連線釘選至已驗證的 IP，保留請求原本的 Host 標頭（#578）。
    Pin HTTP probe connections to a pre-validated IP while preserving the request's Host header (#578)."""

    def __init__(self, pinned_ip: str, port: int):
        super().__init__()
        self._pinned_ip = pinned_ip
        self._port = port

    def http_open(self, req: urllib.request.Request) -> Any:
        pinned_ip, port = self._pinned_ip, self._port

        class _PinnedHTTPConnection(http.client.HTTPConnection):
            def connect(self) -> None:
                self.sock = _connect_pinned_ip(pinned_ip, port, self.timeout)

        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """將 HTTPS 探測連線釘選至已驗證的 IP，同時以原始主機名稱進行 TLS SNI 與憑證驗證（#578）。
    Pin HTTPS probe connections to a pre-validated IP while preserving TLS SNI and certificate verification for the
    original hostname (#578)."""

    def __init__(self, pinned_ip: str, port: int, server_hostname: str):
        context = ssl.create_default_context()
        super().__init__(context=context)
        self._pinned_ip = pinned_ip
        self._port = port
        self._server_hostname = server_hostname
        self._ssl_context = context

    def https_open(self, req: urllib.request.Request) -> Any:
        pinned_ip, port, server_hostname = self._pinned_ip, self._port, self._server_hostname
        context = self._ssl_context

        class _PinnedHTTPSConnection(http.client.HTTPSConnection):
            def connect(self) -> None:
                raw = _connect_pinned_ip(pinned_ip, port, self.timeout)
                try:
                    self.sock = context.wrap_socket(raw, server_hostname=server_hostname)
                except Exception:
                    raw.close()
                    raise

        return self.do_open(_PinnedHTTPSConnection, req)


class ThreatScenarioBuilder:
    """
    直接從威脅建模矩陣（STRIDE 與 OWASP 的發現）合成可執行的黑箱安全測試套件。
    支援雙模式：即時伺服器 HTTP 滲透或行程內契約驗證。
    Synthesizes executable black-box security test suites directly derived from
    the Threat Modeling matrix (STRIDE & OWASP findings).
    Supports Dual-Mode: Live Server HTTP penetration or In-Process Contract verification.
    """

    def __init__(self, gateway: LLMGateway):
        self.gateway = gateway

    # 仍在啟動中的伺服器不能被誤認為已死的伺服器：先探測幾次，
    # 再退回行程內模式，因為那會改變每個測試的策略。
    # A server that is still booting must not be mistaken for a dead one: probe a few times
    # before falling back to in-process mode, which would change every test's strategy.
    PROBE_ATTEMPTS = 3
    PROBE_RETRY_DELAY_SEC = 0.5

    def check_server_live(self, base_url: str, timeout_sec: float = 1.0) -> bool:
        """探測目標 HTTP 伺服器是否可連線（對啟動緩慢的情況做短暫重試，且不跟隨 30x 重新導向；#391）。
        每次嘗試只解析一次 DNS、核對所有回傳 IP 都不指向雲端中繼資料或 link-local 位址，並直接將 TCP／TLS 連線釘選至
        已驗證的 IP，徹底消除檢查與連線之間的 DNS rebinding TOCTOU 視窗（#568、#578）。
        Probes whether the target HTTP server is reachable (with short retries for slow starts, never following 30x
        redirects; #391). Resolves DNS once per attempt, verifies no returned IP targets cloud metadata or link-local
        addresses, and pins the TCP/TLS connection directly to the validated IP to eliminate the DNS-rebinding TOCTOU
        window between check and connect (#568, #578)."""
        from vibeharness.core.settings import is_disallowed_metadata_host, resolve_allowed_probe_ip

        try:
            parts = urllib.parse.urlsplit(base_url.strip())
            host = parts.hostname
            port = parts.port
        except ValueError:
            return False
        if not host or is_disallowed_metadata_host(host):
            return False
        effective_port = port or (443 if parts.scheme == "https" else 80)
        for attempt in range(self.PROBE_ATTEMPTS):
            pinned_ip, blocked = resolve_allowed_probe_ip(host, effective_port)
            if blocked:
                logger.warning(bi(
                    f"拒絕探測 {base_url!r}：主機解析至雲端中繼資料或 link-local 位址",
                    f"Refused to probe {base_url!r}: host resolved to a cloud metadata or link-local address",
                ))
                return False
            handlers: List[Any] = [_NoRedirectHandler()]
            if pinned_ip is not None:
                handlers.append(_PinnedHTTPHandler(pinned_ip, effective_port))
                handlers.append(_PinnedHTTPSHandler(pinned_ip, effective_port, host))
            opener = urllib.request.build_opener(*handlers)
            try:
                req = urllib.request.Request(base_url, headers={"User-Agent": "VibeHarness-HealthCheck"})
                with opener.open(req, timeout=timeout_sec):
                    return True
            except urllib.error.HTTPError:
                return True  # 任何 HTTP 狀態（含 30x、'/' 的 404、500 等）都代表伺服器有回應 ／ Any HTTP status (30x, 404 on '/', 500, ...) means the server answered
            except Exception:
                if attempt < self.PROBE_ATTEMPTS - 1:
                    time.sleep(self.PROBE_RETRY_DELAY_SEC)
        return False

    @staticmethod
    def _code_context(threat: ThreatItem, symbols: Optional[List[CodeSymbol]],
                      root_dir: Optional[str]) -> Tuple[List[Part], str]:
        """（威脅攻擊向量所指名符號的匯入路徑與原始碼，否則為所有進入點；
        第一個相關符號所在檔案的語言：混合語言的目標以該檔案為準）。
        (import paths and source for the symbols the threat's attack vector names, else all entry points;
        the language of the first relevant symbol's file: a mixed target follows that file)."""
        if not symbols:
            return [], "python"
        root = target_root(root_dir, symbols[0].file_path)
        relevant = named_symbols(symbols, threat)
        if not relevant:
            relevant = sorted(symbols, key=lambda s: s.symbol_type != "route")
        language = language_for_file(relevant[0].file_path)
        files = sorted({s.file_path for s in relevant if language_for_file(s.file_path) == language})
        imports = "\n".join(import_instructions(f, root) for f in files)
        listing = render_symbols(relevant, root, max_tokens=CODE_CONTEXT_TOKENS)
        return [f"How to import the target:\n{imports}\n\nRelevant target code:\n",
                Untrusted(Content.TARGET_CODE, listing), "\n\n"], language

    # 迴環名稱都是同一台機器；目標本身在本機時允許瞄準它們
    # Loopback names are the same machine; targeting them is allowed when the target itself is local
    _LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
    _PAYLOAD_KWARGS = frozenset({"json", "data", "params", "body", "headers", "cookies", "files"})
    _PAYLOAD_CALLS = frozenset({"dumps", "urlencode", "quote", "quote_plus"})
    _URL_LITERAL_RE = re.compile(r"https?://[^/'\"\s<>()\\]+", re.IGNORECASE)

    @classmethod
    def _non_payload_texts(cls, code: str) -> List[str]:
        """從 Python AST 取出非 payload 位置的字串常數（請求本體／查詢參數／斷言內的 SSRF payload 不算請求目的地，#287）；
        無法解析時退回原始程式碼字串，維持 fail-closed。
        Extracts string constants outside payload positions from Python AST (SSRF payloads inside request bodies /
        query params / assertions are not request destinations, #287); unparseable code falls back to the raw string,
        staying fail-closed."""
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return [code]
        texts: List[str] = []

        def _visit(node: ast.AST, in_payload: bool) -> None:
            if isinstance(node, ast.Assert):
                # 斷言訊息與純比對字面值不算請求目的地，但斷言內的函式呼叫仍須檢查（#313）
                # Assertion messages and plain comparison literals are not request targets,
                # but calls nested inside assertions must still be inspected (#313)
                _visit(node.test, True)
                return
            if isinstance(node, ast.keyword) and node.arg in cls._PAYLOAD_KWARGS:
                _visit(node.value, True)
                return
            if isinstance(node, ast.Call):
                fn_name = node.func.attr if isinstance(node.func, ast.Attribute) else (
                    node.func.id if isinstance(node.func, ast.Name) else ""
                )
                if fn_name in cls._PAYLOAD_CALLS:
                    for arg in node.args:
                        _visit(arg, True)
                    for kw in node.keywords:
                        _visit(kw.value, True)
                    return
                # 任何非序列化函式呼叫（例如斷言或 payload kwarg 內的 requests.get(...)）都回到嚴格檢查（#313）
                # Any non-serializer call (e.g. requests.get(...) inside an assert or payload kwarg) resets to strict checking (#313)
                _visit(node.func, False)
                for arg in node.args:
                    _visit(arg, False)
                for kw in node.keywords:
                    _visit(kw, False)
                return
            if not in_payload and isinstance(node, ast.Constant) and isinstance(node.value, str):
                texts.append(node.value)
                return
            for child in ast.iter_child_nodes(node):
                _visit(child, in_payload)

        _visit(tree, False)
        return texts

    @staticmethod
    def _hosts_outside_base_url(code: str, base_url: str) -> List[str]:
        """產生的攻擊程式碼中，主機不是宣告目標的 URL 字面值。

        提示詞要求模型只攻擊基底 URL；這個靜態檢查是那條指示背後盡力而為的
        安全網（動態組出的 URL 抓不到）。主機以 urlsplit 擷取，所以 IPv6 字面值
        （'http://[::1]:8080'）會解析成 '::1'，而不是天真去括號的產物 '['；
        完全無法解析的字面值（例如被截斷的 IPv6 位址）無法被排除，所以會被
        標記 —— 安全網是失效關閉的。請求 payload（`json=`、`data=`、`params=` 等）
        與斷言內的 URL 視為 SSRF 測試資料，不當成請求目的地（#287）。
        URL literals in generated attack code whose host is not the declared target.

        The prompt tells the model to attack only the base URL; this static check is the
        best-effort net behind that instruction (dynamically built URLs are not caught).
        Hosts are extracted with urlsplit so IPv6 literals ('http://[::1]:8080') resolve
        to '::1' instead of the naive bracket-stripping artifact '['; a literal that
        cannot be parsed at all (e.g. a cut-off IPv6 address) cannot be cleared, so it is
        flagged — the net fails closed. URLs inside request payloads (`json=`, `data=`,
        `params=`, etc.) and assertions are treated as SSRF test data rather than request
        destinations (#287).
        """
        base = urllib.parse.urlsplit(base_url)
        base_host = (base.hostname or "").lower()
        try:
            base_port: Optional[int] = ThreatScenarioBuilder._effective_port(base)
        except ValueError:
            base_port = None
        offenders: List[str] = []
        for text in ThreatScenarioBuilder._non_payload_texts(code):
            for match in ThreatScenarioBuilder._URL_LITERAL_RE.finditer(text):
                try:
                    parts = urllib.parse.urlsplit(match.group(0))
                    host = (parts.hostname or "").lower()
                    port = ThreatScenarioBuilder._effective_port(parts) if host else None
                except ValueError:
                    if match.group(0) not in offenders:
                        offenders.append(match.group(0))
                    continue
                if not host:
                    continue
                same_machine = host == base_host or (
                    base_host in ThreatScenarioBuilder._LOOPBACK_HOSTS and host in ThreatScenarioBuilder._LOOPBACK_HOSTS)
                # 同一台機器上的其他連接埠是其他服務（redis 的 6379、ssh 的 22）：連接埠也必須相同
                # Another port on the same machine is another service (redis on 6379, ssh on 22): the port must match too
                if same_machine and port == base_port:
                    continue
                if match.group(0) not in offenders:
                    offenders.append(match.group(0))
        return offenders

    @staticmethod
    def _effective_port(parts: "urllib.parse.SplitResult") -> int:
        """URL 的連接埠，沒寫時用協定預設值（http 80、https 443）；無效的連接埠拋出 ValueError。
        The URL's port, or the scheme default when omitted (http 80, https 443); an invalid port raises ValueError."""
        port = parts.port
        if port is not None:
            return port
        return 443 if parts.scheme.lower() == "https" else 80

    def plan(self, threat_count: int) -> List[PlannedCalls]:
        """build_test_cases_from_threats 會發出的呼叫：每個威脅一次 JSON 呼叫，以及在產生的測試無法通過靜態閘門時最多
        HEAL_ATTEMPTS 次修復（純文字呼叫，不會被重新詢問）。威脅數 `threat_count` 是情境值（由威脅建模的回答決定）；
        不是正數（0 或負數；函式庫呼叫端不照型別傳入的 NaN 也一樣）時算成沒有呼叫（#256）。
        The calls build_test_cases_from_threats would make: one JSON call per threat, plus up to HEAL_ATTEMPTS
        plain-text repairs when a synthesized test fails the static gate (never re-asked). The number of threats,
        `threat_count`, is a scenario figure (it comes from the threat model's answer); a count that is not positive (0
        or negative, and a NaN a library caller passes against the type) counts as no calls (#256)."""
        alias = self.gateway.settings.alias_for(AGENT_ID)
        threats = scenario_count(threat_count)
        return [
            PlannedCalls(agent_id=AGENT_ID, model_alias=alias, kind=CallKind.SYNTHESIZER, calls=threats,
                         json_output=True, code_tokens=CODE_CONTEXT_TOKENS, exact=False),
            HEAL_SPEC.plan(alias, threats),
        ]

    def build_test_cases_from_threats(
        self,
        threats: List[ThreatItem],
        base_url: Optional[str] = None,
        symbols: Optional[List[CodeSymbol]] = None,
        root_dir: Optional[str] = None
    ) -> List[GeneratedTest]:
        if not threats:
            return []

        # 即時 HTTP 攻擊只對使用者明確指名的 URL 執行：探測預設值
        # （例如 localhost:8000）會把攻擊腳本瞄準那裡剛好在聽的任何不相干服務。
        # CLI 已經驗證過 URL；這個守衛讓函式庫呼叫者無法探測 file:// 等。
        # Live HTTP attacks only run against a URL the user named explicitly: probing a default
        # (e.g. localhost:8000) would aim attack scripts at whatever unrelated service listens there.
        # The CLI validates the URL already; this guard keeps library callers from probing file:// etc.
        if base_url:
            base_url = validate_base_url(base_url)
        server_is_live = self.check_server_live(base_url) if base_url else False
        mode_label = "Live HTTP" if server_is_live else "In-Process Contract"
        logger.info(bi(f"以 [{mode_label}] 模式合成威脅測試案例，目標：{base_url or '匯入的目標'}",
                       f"Synthesizing threat test cases in [{mode_label}] mode against: {base_url or 'the imported target'}"))
        if server_is_live:
            mode_rules = (
                f"Send real HTTP requests to {base_url} using only the standard library (urllib.request) "
                "or `requests`. Never target any other host.\n"
            )
        else:
            mode_rules = (
                "No server is running: import the target module in-process exactly as instructed below and call "
                "its functions/handlers directly with attacker-controlled arguments. Do not start servers or use the network.\n"
            )

        # 威脅彼此獨立：並行合成它們的攻擊測試，維持威脅順序；嚴格的 live 模式（LLMGatewayError）
        # 與 KeyboardInterrupt 會在取消尚未開始的合成之後大聲地失敗
        # Threats are independent: synthesize their attack tests concurrently, keeping threat order; strict
        # live mode (LLMGatewayError) and KeyboardInterrupt fail loudly after the syntheses not yet started are cancelled
        # 當掉的合成讓該威脅回報為未測試（fan_out 記成證據缺口），而不是中止其他的合成
        # A crashed synthesis reports that threat as untested (fan_out books it as an evidence gap) rather than
        # aborting the other syntheses
        calls: List[Call[Optional[GeneratedTest]]] = [
            Call(AGENT_ID,
                 (f"[{threat.threat_id}] 的攻擊合成", f"Attack synthesis for [{threat.threat_id}]"),
                 functools.partial(self._test_for_threat, threat, base_url, server_is_live, mode_label, mode_rules,
                                   symbols, root_dir),
                 CallKind.SYNTHESIZER)
            for threat in threats
        ]
        return [test for test in fan_out(self.gateway, calls, fallback=None, logger=logger) if test is not None]

    def _test_for_threat(
        self,
        threat: ThreatItem,
        base_url: Optional[str],
        server_is_live: bool,
        mode_label: str,
        mode_rules: str,
        symbols: Optional[List[CodeSymbol]],
        root_dir: Optional[str]
    ) -> Optional[GeneratedTest]:
        """為一個威脅合成的攻擊測試，若該威脅仍未測試則為 None。
        The attack test synthesized for one threat, or None when the threat stays untested."""
        logger.info(bi(f"正在合成黑箱利用測試：[{threat.threat_id}] {threat.title}",
                       f"Synthesizing black-box exploit test for: [{threat.threat_id}] {threat.title}"))

        context, language = self._code_context(threat, symbols, root_dir)
        if server_is_live:
            language = "python"  # 不論目標語言為何，HTTP 攻擊都以 Python（urllib）撰寫 ／ HTTP attacks are written in Python (urllib) whatever the target language
        if language == "python":
            module_kind = "executable Python pytest module"
            example = ('"from module import handler\\n\\ndef test_security_case():\\n    result = handler(...)\\n'
                       '    assert result[\\"status\\"] == \\"error\\""')
            closing = "Generate the executable Python test function."
        else:
            module_kind = ("executable ES-module test file for Node's built-in `node:test` runner with `node:assert` "
                           "(no jest/mocha/vitest)")
            example = ('"import { test } from \\"node:test\\";\\nimport assert from \\"node:assert/strict\\";\\n'
                       'import { handler } from \\"file:///abs/module.js\\";\\n\\ntest(\\"rejects a foreign id\\", () => {\\n'
                       '  const result = handler({ id: 2 }, { userId: 1 });\\n  assert.equal(result.status, \\"error\\");\\n});"')
            closing = "Generate the executable node:test module."
            if not server_is_live:
                mode_rules = (
                    "No server is running: import the target module in-process through the file:// URL given below "
                    "(ESM `import`, or the default-import form for CommonJS) and call its "
                    "functions/handlers directly with attacker-controlled arguments. Do not start servers or use the network.\n"
                )

        system_prompt = (
            "You are an Elite Offensive Security & AppSec Test Automation Engineer.\n"
            f"Execution Mode: {mode_label}.\n"
            f"{mode_rules}"
            "Your task is to translate a specific STRIDE/OWASP threat model item into a concrete, "
            f"{module_kind}.\n\n"
            "The test must assert that defensive boundaries hold (e.g. status code is 401/403/422, "
            "or sensitive fields are uncompromised), so that an assertion failure means the attack succeeded. "
            "If the attack cannot be expressed against the given code, return an empty code string instead of guessing. "
            "Never install packages or contact hosts other than the target.\n\n"
            "Output JSON:\n"
            "{\n"
            f'  "test_id": "BB-TEST-{threat.threat_id}",\n'
            '  "title": "Clear test name",\n'
            '  "rationale": "Why this test proves or disproves the threat",\n'
            '  "expected_outcome": "Defensive condition that must be met",\n'
            f'  "code": {example}\n'
            "}"
        )

        # 威脅模型的欄位是模型寫的（可能轉述目標程式碼中的注入文字），所以放進 untrusted_model_output 通道；
        # 模擬引擎寫的雙語欄位只送英文半（提示詞維持英文）；真實模型寫的文字原樣保留，即使它長得像「中文 ／ English」
        # （見 prompt_text）
        # The threat-model fields are model-written (and may relay injected text from the target code), so they go
        # in the untrusted_model_output channel; bilingual fields the simulation engine wrote send their English half
        # only (prompts stay English), while text a real model wrote is kept whole even when it looks like
        # "中文 ／ English" (see prompt_text)
        def field(value: Optional[str]) -> str:
            return prompt_text(value or "", threat.is_simulated)

        threat_text = (
            f"Title: {field(threat.title)}\n"
            f"OWASP Mapping: {field(threat.owasp_mapping)}\n"
            + (f"MITRE ATLAS Mapping: {field(threat.atlas_mapping)}\n" if threat.atlas_mapping else "")
            + f"Attack Vector: {field(threat.attack_vector)}\n"
            f"Attack Scenario: {field(threat.attack_scenario)}\n"
            f"Defense Verification Goal: {field(threat.test_verification_goal)}"
        )
        prompt: List[Part] = [
            f"Target Base URL: {base_url or 'none (in-process only)'}\n"
            f"Server Live Status: {server_is_live}\n"
            f"Threat ID: {threat.threat_id}\n"
            f"STRIDE Category: {threat.stride_category.value}\n"
            f"Threat model item:\n",
            Untrusted(Content.THREAT_ITEM, threat_text),
            "\n\n",
            *context,
            closing,
        ]

        reply = ask(self.gateway, ATTACK_CALL, AGENT_ID, system=(system_prompt, ""), prompt=prompt,
                    context=(threat, language))
        if not reply.items:
            # 不捏造後備：沒有合成出測試的威脅回報為 NOT TESTED
            # No fabricated fallback: a threat without a synthesized test is reported as NOT TESTED
            logger.warning(bi(f"[{threat.threat_id}] 沒有合成出可執行的測試；此威脅仍未測試。",
                              f"No executable test synthesized for [{threat.threat_id}]; threat remains untested."))
            return None
        test: GeneratedTest = reply.items[0]
        cleaned_code, problem, _, _ = prepare_test_code(test.code, language)
        if not cleaned_code:
            logger.warning(bi(f"[{threat.threat_id}] 沒有合成出可執行的測試；此威脅仍未測試。",
                              f"No executable test synthesized for [{threat.threat_id}]; threat remains untested."))
            return None
        # 僅在語法錯誤（AST 無法解析，主機檢查會退回掃整份原始碼）時延後至自癒後再檢查，避免 SSRF payload 被誤退；
        # 語法合法但指向非目標主機的初稿仍在修復前拒絕，不浪費修復呼叫（#340）
        # Defer host check until post-heal only on syntax errors (where AST parse fails and falls back to raw code);
        # syntactically valid drafts hitting offending hosts are still rejected pre-heal with 0 heal calls (#340)
        syntax_broken = problem is not None and has_syntax_error(cleaned_code, language)
        if not syntax_broken and server_is_live and self._reject_offending_hosts(threat.threat_id, cleaned_code, base_url or ""):
            return None
        if problem is not None:
            heal_ctx = (
                f"Threat {threat.threat_id}: {field(threat.title)}\n"
                f"Target: {base_url if server_is_live else 'in-process'}"
            )
            cleaned_code, problem = heal_invalid_test(
                self.gateway, HEAL_SPEC, cleaned_code, problem,
                subject=(f"威脅 [{threat.threat_id}]", f"threat [{threat.threat_id}]"),
                language=language,
                context=heal_ctx,
            )
            if server_is_live and self._reject_offending_hosts(threat.threat_id, cleaned_code, base_url or ""):
                return None
        test = test.model_copy(update={"code": cleaned_code})
        if problem is not None:
            # 保留下來，讓執行器回報為 ERROR，而不是默默丟掉
            # Kept so the executor reports it as ERROR rather than silently dropping it
            logger.warning(bi(f"[{threat.threat_id}] 合成的測試無法執行：{problem}",
                              f"Synthesized test for [{threat.threat_id}] is not executable: {problem}"))
        return test

    def _reject_offending_hosts(self, threat_id: str, code: str, base_url: str) -> bool:
        """若程式碼含有指向非目標主機的 URL 字面值則記錄警告並回傳 True。
        Logs a warning and returns True when the code contains URL literals targeting non-target hosts."""
        offenders = self._hosts_outside_base_url(code, base_url)
        if not offenders:
            return False
        logger.warning(bi(
            f"[{threat_id}] 合成的測試指向非目標主機 {', '.join(offenders)}；已拒絕，此威脅仍未測試。",
            f"Synthesized test for [{threat_id}] targets non-target host(s) "
            f"{', '.join(offenders)}; rejected and the threat remains untested.",
        ))
        return True


def _attack_test(items: List[Mapping[str, Any]], ctx: CallContext) -> List[GeneratedTest]:
    """把一次攻擊合成的回答（整個回答就是那一個 item）對應成攻擊測試；`code` 為空（模型表達不出攻擊，或模擬輸出）時沒有測試。
    Maps one attack synthesis's answer (the whole answer is the one item) to an attack test; no test when `code` is
    empty (the model could not express the attack, or Simulated output)."""
    threat, language = ctx.context
    tests: List[GeneratedTest] = []
    for item in items:
        raw_code = item.get("code")
        if not isinstance(raw_code, str) or not raw_code.strip():
            continue
        tests.append(GeneratedTest(
            test_id=f"BB-TEST-{threat.threat_id}",
            test_type="blackbox_security",
            target_component=threat.attack_vector,
            title=text_or(item.get("title"), bi(f"{threat.title} 的安全測試", f"Security test for {threat.title}")),
            code=raw_code,
            rationale=text_or(item.get("rationale"), threat.attack_scenario),
            expected_outcome=text_or(item.get("expected_outcome"), threat.test_verification_goal),
            source_ref=threat.threat_id,
            language=language,
        ))
    return tests


def _simulated_attack_test(model_alias: str) -> Dict[str, Any]:
    """攻擊合成的模擬輸出：空的 `code`（符合 CODE_SCHEMA）。模擬引擎無法撰寫針對目標的攻擊測試，所以這個威脅記為未測試。
    The attack synthesizer's Simulated output: an empty `code` (it fits CODE_SCHEMA). The simulation engine cannot
    write a target-specific attack test, so the threat is recorded as untested."""
    return {"code": ""}


# 攻擊合成的呼叫：每個威脅一次；整個回答就是那一個 item；威脅模型的欄位是模型寫的，走模型輸出的通道；
# context 是 (威脅, 測試的語言)
# The attack synthesizer's call: one per threat; the whole answer is the one item; the threat model's fields are
# model-written and travel in the model-output channel; the context is (threat, test language)
ATTACK_CALL = AgentCall(
    schema=CODE_SCHEMA, mapper=_attack_test,
    channels=(Channel.TARGET_CODE, Channel.MODEL_OUTPUT), kind=CallKind.SYNTHESIZER,
    simulated=lambda agent_id, alias: _simulated_attack_test(alias),
)
