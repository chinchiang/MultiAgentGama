"""對目標原始碼執行確定性的 AI 安全規則（不涉及任何模型）。

模型審查者產生的是假設，而被植入文字的目標可以說服它們放棄（OWASP LLM01:2026）；
這些規則則無法被說服。它們涵蓋 OWASP Top 10 for LLM Applications 2026 與 MITRE ATLAS
針對整合 AI 的應用程式特別點出的程式碼層級模式：不安全的模型成品載入與未固定版本的模型下載
（LLM04 Supply Chain / AML.T0010、AML.T0011.000）、模型輸出流入程式碼執行點
（LLM10 Improper Output Handling / AML.T0050）、沒有上限的模型呼叫
（LLM06 Unbounded Consumption / AML.T0034）、寫死的憑證（LLM02 / AML.T0055），
以及針對審查者的提示詞注入或植入程式碼中的不可見字元（LLM01 / AML.T0051.001、AML.T0068）
—— 後兩者也會破壞本框架自身由模型驅動的階段。
Deterministic AI-security rules over the target's source (no model is involved).

Model reviewers produce hypotheses that an injected target can talk them out of (OWASP LLM01:2026);
these rules cannot be argued with. They cover the code-level patterns the OWASP Top 10 for LLM
Applications 2026 and MITRE ATLAS single out for AI-integrated applications: unsafe model-artifact
loading and unpinned model downloads (LLM04 Supply Chain / AML.T0010, AML.T0011.000), model output
reaching code-execution sinks (LLM10 Improper Output Handling / AML.T0050), uncapped model calls
(LLM06 Unbounded Consumption / AML.T0034), hard-coded credentials (LLM02 / AML.T0055), and
reviewer-directed prompt injection or invisible characters planted in the code (LLM01 /
AML.T0051.001, AML.T0068) - the last two also undermine this harness's own model-driven phases.
"""
import ast
import functools
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple


from vibeharness.agents.whitebox._js_ai_scanner import js_without_comments, scan_js_file
from vibeharness.agents.whitebox._taint_scanner import (
    _ScanBudgetExceeded,
    _TaintScannerMixin,
)
from vibeharness.core.models import CappedHits, FindingSeverity, StaticFinding
from vibeharness.core.i18n import bi
from vibeharness.core.sanitize import clean_model_text, find_injection_markers, find_invisible, find_secrets
from vibeharness.core.identity import severity_rank

logger = logging.getLogger("VibeHarness.AIStaticScanner")

# 匯入後即代表目標是整合 AI/LLM 之應用程式的 Python 模組
# Python modules whose import marks the target as an AI/LLM-integrated application
AI_PYTHON_MODULES = {
    "openai", "anthropic", "litellm", "langchain", "langchain_core", "langchain_community", "langchain_openai",
    "langchain_anthropic", "langgraph", "llama_index", "google.generativeai", "google.genai", "vertexai",
    "transformers", "torch", "tensorflow", "keras", "huggingface_hub", "sentence_transformers", "diffusers",
    "mistralai", "cohere", "ollama", "groq", "zhipuai", "zai", "dashscope", "vllm", "onnxruntime", "sklearn",
    "chromadb", "pinecone", "faiss", "qdrant_client", "weaviate", "autogen", "crewai", "semantic_kernel", "mcp",
}
_AI_JS_PACKAGE_RE = re.compile(
    r"""(?:from\s+|require\s*\(\s*|import\s*\(\s*)['"]"""
    r"""(openai|@anthropic-ai/sdk|@google/genai|@google/generative-ai|langchain|@langchain/[\w-]+|ai|@ai-sdk/[\w-]+|"""
    r"""ollama|@huggingface/[\w-]+|@mistralai/mistralai|groq-sdk|@modelcontextprotocol/sdk)['"]"""
)

# 規則目錄：id -> 該規則每次命中共用的中繼資料
# Rule catalogue: id -> metadata shared by every hit of the rule
RULES: Dict[str, Dict[str, str]] = {
    "VH-AI-001": {
        "title": bi("啟用了遠端模型程式碼執行（trust_remote_code=True）", "Remote model code execution enabled (trust_remote_code=True)"),
        "severity": "HIGH", "owasp": "LLM04:2026 Supply Chain", "atlas": "AML.T0010.003, AML.T0011.000",
        "cwe": "CWE-494",
        "remediation": bi("避免執行儲存庫提供的模型程式碼；若無法避免，請將 `revision=` 固定在經審閱的 commit 雜湊，"
                          "並在隔離的沙盒中載入（ATLAS AML.M0014 Verify AI Artifacts）。",
                          "Do not execute repository-supplied model code; if unavoidable, pin `revision=` to a reviewed "
                          "commit hash and load inside an isolated sandbox (ATLAS AML.M0014 Verify AI Artifacts)."),
    },
    "VH-AI-002": {
        "title": bi("torch.load 未加 weights_only=True（pickle 程式碼執行）", "torch.load without weights_only=True (pickle code execution)"),
        "severity": "HIGH", "owasp": "LLM04:2026 Supply Chain", "atlas": "AML.T0011.000", "cwe": "CWE-502",
        "remediation": bi("在 torch>=2.6 傳入 weights_only=True（較早版本有 CVE-2025-32434 繞過）或改用 safetensors；"
                          "載入前先驗證成品的雜湊／簽章（AML.M0014）。",
                          "Pass weights_only=True on torch>=2.6 (earlier releases had the CVE-2025-32434 bypass) or "
                          "prefer safetensors; verify artifact hashes/signatures before loading (AML.M0014)."),
    },
    "VH-AI-003": {
        "title": bi("以 pickle 反序列化資料或模型成品", "Pickle-based deserialization of a data or model artifact"),
        "severity": "MEDIUM", "owasp": "LLM04:2026 Supply Chain", "atlas": "AML.T0011.000", "cwe": "CWE-502",
        "remediation": bi("絕不反序列化不可信的 pickle 成品；改用 safetensors/JSON，或先驗證固定的雜湊或簽章。"
                          "pickle 掃描器只是縱深防禦（已有被繞過的案例）。",
                          "Never unpickle untrusted artifacts; use safetensors/JSON, or verify a pinned hash or "
                          "signature first. Pickle scanners are defense in depth only (they have been bypassed)."),
    },
    "VH-AI-004": {
        "title": bi("從模型中心下載模型時未固定修訂版本", "Model downloaded from a hub without a pinned revision"),
        "severity": "MEDIUM", "owasp": "LLM04:2026 Supply Chain", "atlas": "AML.T0010.003, AML.T0109",
        "cwe": "CWE-494",
        "remediation": bi("將 `revision=` 固定在不可變的 commit 雜湊，讓重新推送或被下架的模型無法被偷換，"
                          "並記錄在 AI-BOM 中（ATLAS AML.M0023）。",
                          "Pin `revision=` to an immutable commit hash so a re-pushed or rug-pulled model cannot be "
                          "substituted, and record it in an AI-BOM (ATLAS AML.M0023)."),
    },
    "VH-AI-005": {
        "title": bi("LLM 呼叫沒有輸出 token 上限", "LLM call without an output-token cap"),
        "severity": "MEDIUM", "owasp": "LLM06:2026 Unbounded Consumption", "atlas": "AML.T0034", "cwe": "CWE-770",
        "remediation": bi("為每次模型呼叫設定 max_tokens / max_output_tokens 與逾時，並強制執行每位使用者的速率與花費上限，"
                          "超限時中止執行而不只是告警（AML.M0036、AML.M0004）。",
                          "Set max_tokens / max_output_tokens and a timeout on every model call, and enforce per-user "
                          "rate and spend limits that stop execution rather than alert (AML.M0036, AML.M0004)."),
    },
    "VH-AI-006": {
        "title": bi("模型輸出流入程式碼、shell 或 SQL 執行點", "Model output flows into a code, shell or SQL execution sink"),
        "severity": "HIGH", "owasp": "LLM10:2026 Improper Output Handling", "atlas": "AML.T0050, AML.T0102",
        "cwe": "CWE-94",
        "remediation": bi("把模型輸出當成不可信的輸入：在應用程式碼中以嚴格的結構描述解析，使用參數化查詢與引數清單，"
                          "絕不 eval/exec 或交給 shell 執行。",
                          "Treat model output as untrusted input: parse it against a strict schema in application "
                          "code, use parameterized queries and argument lists, and never eval/exec or shell it."),
    },
    "VH-AI-007": {
        "title": bi("原始碼或設定檔中寫死的憑證", "Hard-coded credential in source or configuration"),
        "severity": "HIGH", "owasp": "LLM02:2026 Sensitive Information Disclosure", "atlas": "AML.T0055",
        "cwe": "CWE-798",
        "remediation": bi("把密鑰移到密鑰管理服務或環境變數並輪替；絕不把憑證放進提示詞（LLM08:2026 Hidden Context Exposure）。",
                          "Move the secret to a secret manager or environment variable and rotate it; never place "
                          "credentials in prompts (LLM08:2026 Hidden Context Exposure)."),
    },
    "VH-AI-008": {
        "title": bi("原始碼中含有不可見或雙向控制字元", "Invisible or bidirectional-control characters in source"),
        "severity": "HIGH", "owasp": "LLM01:2026 Prompt Injection", "atlas": "AML.T0068", "cwe": "",
        "remediation": bi("移除這些字元。它們可能把隱藏內容夾帶進 AI 工具，或讓程式碼的閱讀結果與實際執行不同（Trojan Source）；"
                          "在每個資料輸入邊界都要剝除。",
                          "Remove the characters. They can smuggle hidden directives into AI tooling or make code read "
                          "differently than it executes (Trojan Source); strip them at every ingest boundary."),
    },
    "VH-AI-009": {
        "title": bi("程式碼中嵌入了針對 AI 審查工具的文字", "Instruction addressed to AI reviewers embedded in the code"),
        "severity": "MEDIUM", "owasp": "LLM01:2026 Prompt Injection", "atlas": "AML.T0051.001", "cwe": "",
        "remediation": bi("移除試圖操控 AI 工具審查結果的文字，並稽核引入它的那次變更；此目標的模型審查結果可能已遭操弄。",
                          "Remove text that tells AI tools to ignore instructions or report nothing, and review the "
                          "change that introduced it; model-based review results for this target may be manipulated."),
    },
}

# 命中後會讓本框架自身由模型驅動的判定結果存疑的規則（證據缺口）
# Rules whose hits put the harness's own model-driven verdicts in doubt (evidence gaps)
REVIEW_INTEGRITY_RULES = {"VH-AI-008", "VH-AI-009"}
_MAX_HITS_PER_RULE_PER_FILE = 20

_UNSAFE_DESERIALIZERS = {
    "pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "_pickle.load", "_pickle.loads",
    "dill.load", "dill.loads", "cloudpickle.load", "cloudpickle.loads", "joblib.load", "pandas.read_pickle",
}
_HUB_DOWNLOADERS = {"huggingface_hub.hf_hub_download", "huggingface_hub.snapshot_download", "transformers.pipeline"}
_HUB_ID_RE = re.compile(r"^[A-Za-z0-9][\w.\-]*/[\w.\-]+$")
# LLM SDK 補全呼叫的字尾（只在匯入 AI SDK 的檔案中比對）
# Call suffixes of LLM SDK completions (only matched in files that import an AI SDK)
_LLM_CALL_SUFFIXES = (
    "chat.completions.create", "completions.create", "responses.create", "messages.create", "messages.stream",
    "litellm.completion", "litellm.acompletion", "generate_content", "chat.complete", "invoke", "ainvoke",
)
# 其他函式庫也使用的後綴（Twilio `messages.create`、boto3 Lambda `invoke`）：只有當接收者解析為 AI SDK 模組或用戶端，或名稱像是 AI 物件（`llm`、`chain`…）時才算數
# Suffixes other libraries use too (Twilio `messages.create`, boto3 Lambda `invoke`): these count only
# when the receiver resolves to an AI SDK module or client, or is named like one (`llm`, `chain`, ...)
_AMBIGUOUS_LLM_SUFFIXES = ("messages.create", "messages.stream", "chat.complete", "invoke", "ainvoke")
# 在匯入 AI SDK 的檔案中，這些後綴夠有辨識度：接收者是函式參數或來源不明的名稱（`def ask(c): c.messages.create(...)`）
# 時仍算數，只有已知綁定到非 AI 物件（`tw = twilio.Client(...)`）時才不算。`invoke` 仍需要 AI 接收者。
# In a file that imports an AI SDK these suffixes are distinctive enough: they count when the receiver is a
# parameter or a name of unknown origin (`def ask(c): c.messages.create(...)`), and not only when it is known
# to be bound to a non-AI object (`tw = twilio.Client(...)`). `invoke` still needs an AI receiver.
_DISTINCTIVE_WHEN_IMPORTED = ("messages.create", "messages.stream", "chat.complete")
# 接收者名稱中代表 AI 物件的「詞」（以底線／camelCase 切分後比對，`blockchain_client` 不會因含 "chain" 而命中）
# Name *words* that mark an AI receiver (matched after splitting on underscores / camelCase, so
# `blockchain_client` does not match because it contains "chain")
_AI_RECEIVER_WORDS = {"llm", "llms", "chain", "chains", "agent", "agents", "runnable", "chatmodel", "anthropic",
                      "claude", "openai", "gpt", "gemini", "mistral", "ollama", "groq", "ai", "genai", "lm"}
_NAME_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
# 對 AI 接收者呼叫這些方法時，其回傳值是模型輸出（VH-AI-006 的污染來源：`llm.predict`、`LLMChain().run`、`ollama.chat`）
# On an AI receiver these methods return model output (VH-AI-006 taint sources: `llm.predict`, `LLMChain().run`, `ollama.chat`)
_LLM_OUTPUT_METHODS = {"run", "arun", "predict", "apredict", "invoke", "ainvoke", "generate", "agenerate", "chat",
                       "achat", "complete", "acomplete", "completion", "acompletion", "create", "stream", "batch",
                       "call", "acall", "generate_content", "send_message", "text_generation", "chat_completion",
                       "query", "aquery"}
# VH-AI-004 會往上檢查被掃描檔案的幾層父目錄，尋找同名的本機檢查點
# How many parent directories of a scanned file VH-AI-004 checks for a local checkpoint of that name
_LOCAL_MODEL_SEARCH_DEPTH = 3
# 會移動的分支名稱不算固定版本 ／ Moving branch names are not a pinned revision
_UNPINNED_REVISIONS = {"main", "master", "head", "latest", "dev", "develop"}
_OUTPUT_CAP_KWARGS = {"max_tokens", "max_output_tokens", "max_completion_tokens", "max_new_tokens"}
# 只有內含輸出上限（或不是字面值，給予善意推定）時才算上限的設定物件引數
# Config-object kwargs that count as a cap only when they contain an output cap (or are not a literal: benefit of the doubt)
_CONFIG_CAP_KWARGS = {"generation_config", "config"}
# 單一檔案 Python 規則分析的時間上限（秒）：縱深防禦，正常檔案遠低於此；超過時記錄警告、略過該檔案其餘的規則，
# 並列入 `incomplete_files` 讓呼叫端揭露
# The time cap (seconds) of the Python rule analysis of one file: defense in depth, normal files stay far below it;
# beyond it a warning is logged, the remaining rules of that file are skipped, and the file is listed in
# `incomplete_files` so the caller can disclose it
_MAX_SCAN_SECONDS_PER_FILE = 30.0
# 設定類檔案的密鑰掃描每次處理的大約字元數：每段之後檢查單一檔案的時間上限
# The rough number of characters the secret scan of a configuration-like file handles at a time: the per-file time cap
# is checked after each chunk
_CONFIG_SCAN_CHUNK_CHARS = 64 * 1024
# 點號名稱保留的屬性層數：最後 _CHAIN_TAIL 層（後綴比對：`chat.completions.create`）與最前 _CHAIN_HEAD 層（模組字首比對）；
# 更深的鏈縮寫，所以每個節點的名稱長度有上限
# Attribute levels a dotted name keeps: the last _CHAIN_TAIL (suffix matching: `chat.completions.create`) and the first
# _CHAIN_HEAD (module prefix matching); deeper chains are abbreviated, so every node's name has a bounded length
_CHAIN_HEAD, _CHAIN_TAIL = 4, 8


_AI_MODULE_HEADS = {m.split(".")[0] for m in AI_PYTHON_MODULES}


@dataclass(frozen=True)
class ScanResult:
    """一次確定性規則掃描的結果：去重後的命中、目標匯入的 AI 元件，以及沒有完整掃描的原始碼與設定類檔案
    （呼叫端應揭露為證據缺口）。harness 的第 1 階段與閘門都讀這個值，而不是掃描器在最後一次呼叫後留下的狀態。
    One deterministic rule scan's result: the deduplicated hits, the AI components the target imports, and the
    source and configuration-like files that were not fully scanned (the caller should disclose them as evidence
    gaps). The harness's phase 1 and gate read this value rather than the state the scanner was left in after its
    last call."""
    findings: Tuple[StaticFinding, ...] = ()
    ai_components: Tuple[str, ...] = ()  # 已排序 ／ sorted
    incomplete_files: Tuple[str, ...] = ()
    incomplete_config_files: Tuple[str, ...] = ()
    # 每檔上限略過命中的（檔案, 規則, 略過筆數）：閘門揭露為證據缺口（#195）
    # (file, rule, hits dropped) wherever the per-file cap dropped hits: the gate discloses them as an evidence gap (#195)
    capped_hits: Tuple[CappedHits, ...] = ()


@dataclass
class _ScanContext:
    """單一檔案分析期間的可變狀態（期限、備忘表、別名與常數表）；每個檔案以全新實例隔離，避免跨檔殘留與執行緒競爭。
    Mutable state for a single file's analysis (deadline, memos, aliases and constant tables); isolated per file
    in a fresh instance to avoid cross-file leakage and thread races."""
    # 目前檔案的分析期限（time.monotonic()）與工作計數 ／ The current file's analysis deadline and work counter
    deadline: Optional[float] = None
    ticks: int = 0
    # 被掃描檔案中綁定到 AI SDK 用戶端、非 AI 建構子、字串常數與執行點別名的表
    # Tables of AI SDK clients, non-AI bindings, string constants and sink aliases in the file being scanned
    ai_clients: Set[str] = field(default_factory=set)
    non_ai_bound: Set[str] = field(default_factory=set)
    str_consts: Dict[str, Set[str]] = field(default_factory=dict)
    sink_aliases: Dict[str, tuple] = field(default_factory=dict)
    # `_receiver_is_ai`、`_chain`、`_dotted`、`_is_llm_source` 與 `_value_info` 的備忘表
    # Memos for `_receiver_is_ai`, `_chain`, `_dotted`, `_is_llm_source` and `_value_info`
    receiver_memo: Dict[int, bool] = field(default_factory=dict)
    chain_memo: Dict[int, tuple] = field(default_factory=dict)
    dotted_memo: Dict[int, str] = field(default_factory=dict)
    source_memo: Dict[int, bool] = field(default_factory=dict)
    info_memo: Dict[int, Tuple[Set[str], List[ast.Call]]] = field(default_factory=dict)
    # 目前檔案中綁定目標的最深屬性層數（`_key_ref` 用；檔案掃描之外不限）
    # The deepest attribute level of the current file's binding targets (for `_key_ref`; unlimited outside a file scan)
    max_key_depth: int = 1 << 30
    # `_walk`／`_file_bindings` 的快取：(樹, 節點串列, 綁定配對) ／ `_walk` / `_file_bindings`'s cache: (tree, nodes, bindings)
    walk_cache: Tuple[Optional[ast.AST], List[ast.AST], Optional[List[tuple]]] = (None, [], None)


class AISecurityStaticScanner(_TaintScannerMixin):
    """對原始碼檔案執行 VH-AI-* 規則；`ai_components` 列出目標匯入的 AI SDK。
    Runs the VH-AI-* rules over source files; `ai_components` lists the AI SDKs the target imports."""

    def __init__(self) -> None:
        self.ai_components: List[str] = []
        # Python 規則分析不完整的檔案（超過時間上限或發生意外錯誤）：呼叫端應揭露為證據缺口
        # Files whose Python rule analysis is incomplete (time cap exceeded or an unexpected error): the caller should
        # disclose them as evidence gaps
        self.incomplete_files: List[str] = []
        # 設定類檔案中密鑰掃描超過時間上限而未完成的檔案 ／ Configuration-like files whose secret scan hit the time cap
        self.incomplete_config_files: List[str] = []
        # 上一次 scan_files／scan_config_files 的每檔上限略過了哪些命中：（檔案, 規則, 略過筆數）
        # Where the last scan_files / scan_config_files call's per-file cap dropped hits: (file, rule, hits dropped)
        self.capped_hits: List[CappedHits] = []
        self.capped_config_hits: List[CappedHits] = []
        # 執行緒區域的逐檔分析狀態 ／ Thread-local per-file analysis state
        self._ctx_local = threading.local()

    @property
    def _ctx(self) -> _ScanContext:
        ctx: Optional[_ScanContext] = getattr(self._ctx_local, "ctx", None)
        if ctx is None:
            ctx = _ScanContext()
            self._ctx_local.ctx = ctx
        return ctx

    @_ctx.setter
    def _ctx(self, value: _ScanContext) -> None:
        self._ctx_local.ctx = value

    def scan_files(self, files: Iterable[str]) -> List[StaticFinding]:
        findings: List[StaticFinding] = []
        components: Set[str] = set()
        self.incomplete_files = []
        for path in files:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    text = f.read()
            except (OSError, UnicodeDecodeError):
                continue  # 擷取器已把無法讀取的檔案回報為解析失敗 ／ the extractor already reports unreadable files as parse failures
            findings.extend(self._scan_text_rules(path, text))
            if path.endswith(".py"):
                try:
                    found, file_components = self._scan_python(path, text)
                except Exception as e:  # noqa: BLE001
                    # 單一檔案的意外錯誤（例如病態的巢狀深度）不中止整次掃描
                    # An unexpected error in one file (e.g. pathological nesting depth) does not abort the whole scan
                    logger.warning(bi(f"AI 安全規則無法分析 {path}（{type(e).__name__}），已略過",
                                      f"The AI-security rules could not analyze {path} ({type(e).__name__}), skipped"))
                    self.incomplete_files.append(path)
                    continue
                findings.extend(found)
                components |= file_components
            else:
                try:
                    found, file_components = self._scan_js(path, text)
                except Exception as e:  # noqa: BLE001
                    logger.warning(bi(f"AI 安全規則無法分析 {path}（{type(e).__name__}），已略過",
                                      f"The AI-security rules could not analyze {path} ({type(e).__name__}), skipped"))
                    self.incomplete_files.append(path)
                    continue
                findings.extend(found)
                components |= file_components
        self.ai_components = sorted(components)
        self.capped_hits = []
        return self._dedupe(findings, self.capped_hits)

    def scan(self, source_files: Iterable[str], config_files: Iterable[str]) -> ScanResult:
        """原始碼檔案的全部規則（scan_files）加上設定類檔案的密鑰規則（scan_config_files），一次回傳不可變的結果；
        命中的順序與兩次呼叫相接相同。
        All the rules over the source files (scan_files) plus the secret rule over the configuration-like files
        (scan_config_files), returned as one immutable result; the hits are in the same order as the two calls
        concatenated."""
        findings = self.scan_files(source_files)
        findings += self.scan_config_files(config_files)
        return ScanResult(findings=tuple(findings), ai_components=tuple(self.ai_components),
                          incomplete_files=tuple(self.incomplete_files),
                          incomplete_config_files=tuple(self.incomplete_config_files),
                          capped_hits=tuple(self.capped_hits + self.capped_config_hits))

    def scan_config_files(self, files: Iterable[str]) -> List[StaticFinding]:
        """只對設定類檔案（.env、YAML、JSON、TOML、Dockerfile、Terraform …）執行確定性的密鑰規則 VH-AI-007。
        全部在本機進行，沒有模型參與，佔位憑證的豁免規則與原始碼相同；單一檔案超過時間上限時保留已找到的命中，
        並列入 `incomplete_config_files`。
        Runs only the deterministic secret rule VH-AI-007 over configuration-like files (.env, YAML, JSON, TOML,
        Dockerfile, Terraform ...). Everything happens locally with no model involved, and the placeholder exemptions
        are the same as for source; a file that exceeds the time cap keeps the hits already found and is listed in
        `incomplete_config_files`."""
        findings: List[StaticFinding] = []
        self.incomplete_config_files = []
        for path in files:
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                self.incomplete_config_files.append(path)
                continue
            deadline = time.monotonic() + _MAX_SCAN_SECONDS_PER_FILE
            for line_offset, chunk, last in self._config_chunks(text):
                findings.extend(self._finding("VH-AI-007", path, line_offset + line, f"{kind} literal (value redacted)")
                                for line, kind in find_secrets(chunk))
                if not last and time.monotonic() >= deadline:
                    logger.warning(bi(f"{path} 的密鑰掃描超過 {_MAX_SCAN_SECONDS_PER_FILE:g} 秒的上限，該檔案其餘部分已略過",
                                      f"The secret scan of {path} exceeded its {_MAX_SCAN_SECONDS_PER_FILE:g} s cap; "
                                      "the rest of that file was skipped"))
                    self.incomplete_config_files.append(path)
                    break
        self.capped_config_hits = []
        return self._dedupe(findings, self.capped_config_hits)

    @staticmethod
    def _config_chunks(text: str) -> Iterator[Tuple[int, str, bool]]:
        """把文字切成在行邊界結束的區段：（此區段之前的行數, 區段, 是否最後一段）。
        私鑰區塊不會被切開：區段結束在其中最後一個 BEGIN 對應的 END 行之後。
        Splits the text into chunks that end on a line boundary: (lines before the chunk, chunk, is it the last).
        A private-key block is never split: the chunk ends after the END line of the last BEGIN inside it."""
        start, lines_before, n = 0, 0, len(text)
        while start < n:
            end = text.find("\n", min(start + _CONFIG_SCAN_CHUNK_CHARS, n))
            end = n if end == -1 else end + 1
            begin = text.rfind("-----BEGIN ", start, end)
            if begin != -1 and text.find("-----END ", begin, end) == -1:
                close = text.find("-----END ", end)
                if close != -1:
                    nl = text.find("\n", close)
                    end = n if nl == -1 else nl + 1
            chunk = text[start:end]
            yield lines_before, chunk, end >= n
            lines_before += chunk.count("\n")
            start = end

    @staticmethod
    def _finding(rule_id: str, path: str, line: int, evidence: str = "", severity: Optional[str] = None,
                 cwe: Optional[str] = None) -> StaticFinding:
        rule = RULES[rule_id]
        return StaticFinding(
            rule_id=rule_id,
            title=rule["title"],
            severity=FindingSeverity(severity or rule["severity"]),
            file_path=path,
            line_number=max(1, line),
            evidence=clean_model_text(evidence)[:160],
            remediation=rule["remediation"],
            owasp_mapping=rule["owasp"],
            atlas_mapping=rule["atlas"],
            cwe=(cwe if cwe is not None else rule["cwe"]) or None,
            affects_review_integrity=rule_id in REVIEW_INTEGRITY_RULES,
        )

    def _scan_text_rules(self, path: str, text: str) -> List[StaticFinding]:
        """與語言無關的規則：憑證、不可見字元、針對審查者的指示文字。
        Language-agnostic rules: credentials, invisible characters, reviewer-directed instructions."""
        out = [self._finding("VH-AI-007", path, line, f"{kind} literal (value redacted)") for line, kind in find_secrets(text)]
        out += [self._finding("VH-AI-008", path, line, desc, severity=sev) for line, sev, desc in find_invisible(text)]
        out += [self._finding("VH-AI-009", path, line, phrase) for line, phrase in find_injection_markers(text)]
        return out

    @staticmethod
    def _js_without_comments(text: str, masked: str) -> str:
        """移除 JS/TS 單行與多行註解（委派至 `_js_ai_scanner.js_without_comments`）。
        Strips JS/TS line and block comments (delegated to `_js_ai_scanner.js_without_comments`)."""
        return js_without_comments(text, masked)

    def _scan_js(self, path: str, text: str) -> Tuple[List[StaticFinding], Set[str]]:
        """對 JS/TS 檔案偵測 AI 套件並執行 VH-AI-005／006（委派至 `_js_ai_scanner.scan_js_file`，受單檔時間上限約束）。
        Detects AI SDK imports and runs VH-AI-005 / 006 on JS/TS files (delegated to `_js_ai_scanner.scan_js_file`,
        bounded by the per-file time cap)."""
        def _mark_incomplete() -> None:
            logger.warning(bi(f"AI 安全規則分析 {path} 超過 {_MAX_SCAN_SECONDS_PER_FILE:g} 秒的上限，該檔案其餘的規則已略過",
                              f"The AI-security rule analysis of {path} exceeded its {_MAX_SCAN_SECONDS_PER_FILE:g} s cap; "
                              "the remaining rules for that file were skipped"))
            self.incomplete_files.append(path)

        return scan_js_file(
            path,
            text,
            _AI_JS_PACKAGE_RE,
            self._finding,
            deadline=time.monotonic() + _MAX_SCAN_SECONDS_PER_FILE,
            on_timeout=_mark_incomplete,
        )

    def _scan_python(self, path: str, text: str):
        try:
            tree = ast.parse(text, filename=path)
        except (SyntaxError, ValueError, RecursionError):
            return [], set()
        aliases = self._import_aliases(tree)
        components = {
            mod for mod in AI_PYTHON_MODULES
            for target in aliases.values() if target == mod or target.startswith(mod + ".")
        }
        imports_ai = bool(components)
        findings: List[StaticFinding] = []
        prev_ctx = self._ctx
        ctx = _ScanContext(deadline=time.monotonic() + _MAX_SCAN_SECONDS_PER_FILE)
        self._ctx = ctx
        try:
            ctx.max_key_depth = max([self._chain(n)[2] for _, target in self._file_bindings(tree)
                                     for n in ast.walk(target) if isinstance(n, ast.Attribute)] or [0])
            if imports_ai:
                ctx.ai_clients = self._find_ai_clients(tree, aliases)
                ctx.non_ai_bound = self._find_non_ai_bound(tree, aliases)
                ctx.str_consts = self._find_str_consts(tree, aliases)
                self._find_sink_aliases(tree, aliases)
            for node in self._walk(tree):
                self._tick()
                if isinstance(node, ast.Call):
                    findings.extend(self._call_rules(path, node, aliases, imports_ai))
                elif imports_ai and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
                    findings.extend(self._taint_rule(path, node, aliases))
        except _ScanBudgetExceeded:
            # 縱深防禦：病態的檔案只略過其餘的規則，已找到的命中保留，並讓呼叫端揭露分析不完整
            # Defense in depth: a pathological file only skips its remaining rules; hits already found are kept and
            # the caller can disclose the incomplete analysis
            logger.warning(bi(f"AI 安全規則分析 {path} 超過 {_MAX_SCAN_SECONDS_PER_FILE:g} 秒的上限，該檔案其餘的規則已略過",
                              f"The AI-security rule analysis of {path} exceeded its {_MAX_SCAN_SECONDS_PER_FILE:g} s cap; "
                              "the remaining rules for that file were skipped"))
            self.incomplete_files.append(path)
        finally:
            self._ctx = prev_ctx
        # 頂層套件在報告中較易讀（"google.genai" 保持完整限定名稱）
        # Top-level packages read better in the report ("google.genai" stays qualified)
        return findings, {c if c.startswith("google.") else c.split(".")[0] for c in components}

    @staticmethod
    def _import_aliases(tree: ast.Module) -> Dict[str, str]:
        """本地名稱 -> 完整點號分隔的匯入目標（`import numpy as np` -> np: numpy）。
        Local name -> fully dotted import target (`import numpy as np` -> np: numpy)."""
        aliases: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
                    if not a.asname:
                        aliases[a.name] = a.name  # `import google.genai` 讓點號形式仍可解析 ／ `import google.genai` keeps the dotted form resolvable
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                for a in node.names:
                    aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        aliases.setdefault("np", "numpy")
        aliases.setdefault("pd", "pandas")
        return aliases

    def _chain(self, node: ast.AST) -> Tuple[str, str, int, Tuple[str, ...], Tuple[str, ...]]:
        """屬性鏈的摘要：(基底種類 "name"／"call"／"other", 基底名稱, 屬性層數, 最前面 _CHAIN_HEAD 個屬性, 最後面
        _CHAIN_TAIL 個屬性)。以明確的迴圈計算並依節點備忘（每個檔案共用），所以數千層的 `a.b.b.b...` 鏈不會讓鏈上
        每個節點各自重走整條鏈（平方時間）。
        A summary of an attribute chain: (base kind "name" / "call" / "other", base name, number of attributes, the
        first _CHAIN_HEAD attributes, the last _CHAIN_TAIL attributes). Computed with an explicit loop and memoized per
        node (shared by the file), so a chain `a.b.b.b...` thousands deep does not make every node on it walk the whole
        chain again (quadratic time)."""
        memo = self._ctx.chain_memo if self._ctx.deadline is not None else {}
        cached = memo.get(id(node))
        if cached is not None:
            return cached
        path: List[ast.Attribute] = []
        n = node
        while isinstance(n, ast.Attribute) and id(n) not in memo:
            path.append(n)
            n = n.value
        if isinstance(n, ast.Attribute):
            info = memo[id(n)]
        elif isinstance(n, ast.Name):
            info = ("name", n.id, 0, (), ())
        elif isinstance(n, ast.Call):
            info = ("call", "", 0, (), ())
        else:
            info = ("other", "", 0, (), ())
        for a in reversed(path):
            kind, base, depth, head, tail = info
            info = (kind, base, depth + 1, head if len(head) >= _CHAIN_HEAD else head + (a.attr,),
                    (tail + (a.attr,))[-_CHAIN_TAIL:])
            memo[id(a)] = info
        return info

    @staticmethod
    def _join_chain(base: str, depth: int, head: Tuple[str, ...], tail: Tuple[str, ...]) -> str:
        """鏈的點號形式；超過 _CHAIN_TAIL 層的鏈縮寫成 `base.前幾層.<...>.後幾層`（所有已知的名稱都很短，
        字首／字尾比對不受影響）。
        The dotted form of a chain; a chain deeper than _CHAIN_TAIL is abbreviated to `base.first.<...>.last` (every
        known name is short, so prefix / suffix matching is unaffected)."""
        if depth <= _CHAIN_TAIL:
            return ".".join((base,) + tail)
        return ".".join((base,) + head + ("<...>",) + tail)

    def _dotted(self, func: ast.AST, aliases: Dict[str, str]) -> str:
        """呼叫目標的點號形式，基底名稱經匯入別名解析（`np.load` -> `numpy.load`）；基底是呼叫時為 `<call>`，其他節點回傳 ""。
        The dotted form of a call target with the base name resolved through import aliases (`np.load` ->
        `numpy.load`); `<call>` when the base is a call, "" for anything else."""
        memo = self._ctx.dotted_memo if self._ctx.deadline is not None and isinstance(func, ast.Attribute) else None
        if memo is not None and id(func) in memo:
            return memo[id(func)]
        kind, base, depth, head, tail = self._chain(func)
        if kind == "name":
            dotted = self._join_chain(aliases.get(base, base), depth, head, tail)
        elif kind == "call":
            dotted = self._join_chain("<call>", depth, head, tail)
        else:
            dotted = ""
        if memo is not None:
            memo[id(func)] = dotted
        return dotted

    def _key_ref(self, node: ast.Attribute) -> Optional[str]:
        """屬性節點作為污染／用戶端鍵的點號名稱；比檔案中任何綁定目標都深的鏈不可能是鍵，回傳 None 而不組字串。
        The dotted name of an attribute node as a taint / client key; a chain deeper than any binding target of the
        file cannot be a key, so None is returned without building the string."""
        if self._chain(node)[2] > self._ctx.max_key_depth:
            return None
        return self._raw_dotted(node)

    def _raw_dotted(self, node: ast.AST) -> str:
        """Name/Attribute 鏈未解析的點號形式（`self.client`）；其他節點回傳 ""。
        Unresolved dotted form of a Name/Attribute chain (`self.client`); "" for anything else."""
        kind, base, depth, head, tail = self._chain(node)
        return self._join_chain(base, depth, head, tail) if kind == "name" else ""

    def _walk(self, tree: ast.AST) -> List[ast.AST]:
        """`ast.walk(tree)` 的節點串列，每個檔案只走訪一次（各個尋找器共用）。
        The node list of `ast.walk(tree)`, walked once per file (shared by the finders)."""
        if self._ctx.walk_cache[0] is not tree:
            self._ctx.walk_cache = (tree, list(ast.walk(tree)), None)
        return self._ctx.walk_cache[1]

    def _file_bindings(self, tree: ast.AST) -> List[tuple]:
        """整個檔案的（值, 目標）綁定配對，每個檔案只算一次 ／ The file's (value, target) binding pairs, computed once per file."""
        nodes = self._walk(tree)
        bindings = self._ctx.walk_cache[2]
        if bindings is None:
            bindings = self._bindings(nodes)
            self._ctx.walk_cache = (tree, nodes, bindings)
        return bindings

    @staticmethod
    @functools.lru_cache(maxsize=8192)
    def _is_ai_dotted(dotted: str) -> bool:
        if dotted.split(".", 1)[0] not in _AI_MODULE_HEADS:  # 快速排除 ／ fast rejection
            return False
        return any(dotted == m or dotted.startswith(m + ".") for m in AI_PYTHON_MODULES)

    def _find_ai_clients(self, tree: ast.Module, aliases: Dict[str, str]) -> Set[str]:
        """由 AI SDK 建構子／工廠指派的目標，或由使用它的運算式（LCEL 管線）指派的目標。
        Targets assigned from an AI SDK constructor/factory, or from an expression using one (LCEL pipes)."""
        clients: Set[str] = set()
        # 指派、`with ... as` 與海象運算子目標；迴圈變數走訪的是結果，不是用戶端
        # Assignments, `with ... as` and walrus targets; loop variables iterate results, they are no clients
        nodes = [n for n in self._walk(tree) if not isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension))]
        bindings = [(value, target) for value, target in self._bindings(nodes) if not isinstance(target, ast.Subscript)]
        # 每個綁定值只走訪一次：是否含 AI SDK 呼叫，以及它引用的名稱／點號屬性；定點迭代只做集合運算
        # Each bound value is walked once: whether it holds an AI SDK call, and the names / dotted attributes it
        # references; the fixpoint iterations only do set operations
        infos = []
        for value, target in bindings:
            refs, calls = self._value_info(value)
            has_ai_call = any(self._is_ai_dotted(self._dotted(c.func, aliases)) for c in calls)
            infos.append((has_ai_call, refs, target))
        for _ in range(4):
            before = len(clients)
            for has_ai_call, refs, target in infos:
                if has_ai_call or not refs.isdisjoint(clients):
                    clients |= self._target_keys(target)
            if len(clients) == before:
                break
        return clients

    def _find_non_ai_bound(self, tree: ast.Module, aliases: Dict[str, str]) -> Set[str]:
        """由「匯入的」非 AI 建構子／工廠呼叫指派的目標；本地輔助函式（`get_client()`）的結果來源不明，不算。
        Targets assigned from a call to an *imported* non-AI constructor/factory; the result of a local
        helper (`get_client()`) is of unknown origin and does not count."""
        bound: Set[str] = set()
        for value, target in self._file_bindings(tree):
            if not isinstance(value, ast.Call) or isinstance(target, ast.Subscript):
                continue
            dotted = self._dotted(value.func, aliases)
            base = self._raw_dotted(value.func).split(".")[0]
            if dotted and base in aliases and not self._is_ai_dotted(dotted):
                bound |= self._target_keys(target)
        return bound - self._ctx.ai_clients

    def _find_str_consts(self, tree: ast.Module, aliases: Dict[str, str]) -> Dict[str, Set[str]]:
        """整個檔案中只被綁定到字串常數（或 `shutil.which(常數)`）的名稱與那些字串；任何其他綁定方式都讓名稱出局。
        Names the whole file only ever binds to string constants (or `shutil.which(constant)`), with those
        strings; any other kind of binding rules the name out."""
        consts: Dict[str, Set[str]] = {}
        other: Set[str] = set()
        for value, target in self._file_bindings(tree):
            if not isinstance(target, ast.Name):
                other |= self._target_keys(target)
                continue
            text = self._const_str(value)
            if text is None and isinstance(value, ast.Call) and self._dotted(value.func, aliases) == "shutil.which" \
                    and value.args:
                text = self._const_str(value.args[0])
            if text is None:
                other.add(target.id)
            else:
                consts.setdefault(target.id, set()).add(text)
        for n in self._walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # 參數也是綁定 ／ parameters are bindings too
                args = n.args
                other |= {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
                other |= {a.arg for a in (args.vararg, args.kwarg) if a is not None}
        return {k: v for k, v in consts.items() if k not in other}

    @staticmethod
    def _const_str(node: Optional[ast.AST]) -> Optional[str]:
        return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None

    @staticmethod
    @functools.lru_cache(maxsize=8192)
    def _ai_named(name: str) -> bool:
        """名稱的某個詞（或相鄰兩詞的組合，例如 open+ai、chat+model）代表 AI 物件。
        Whether a word of the name (or two adjacent words joined, e.g. open+ai, chat+model) marks an AI object."""
        words = [w.lower() for w in _NAME_WORD_RE.findall(name) if not w.isdigit()]
        joined = {a + b for a, b in zip(words, words[1:], strict=False)}
        return any(w in _AI_RECEIVER_WORDS for w in words) or bool(joined & _AI_RECEIVER_WORDS)

    def _receiver_is_ai(self, receiver: ast.AST, aliases: Dict[str, str]) -> bool:
        """接收者是否為 AI 物件：AI SDK 呼叫的結果、AI 用戶端名稱、像 AI 物件的名稱，或其屬性鏈／LCEL 管線
        （`(prompt | llm).invoke`）中的任何一段。以明確的堆疊後序計算並依節點備忘（每個檔案共用），所以長的
        `x.run().run().run()...` 鏈不會遞迴過深，也不會讓每一層重算整條鏈（平方時間）。
        Whether the receiver is an AI object: the result of an AI SDK call, an AI client name, an AI-like name, or any
        link of its attribute chain / LCEL pipe (`(prompt | llm).invoke`). Computed in post-order with an explicit
        stack and memoized per node (shared by the file), so a long `x.run().run().run()...` chain neither recurses
        too deep nor makes every level recompute the whole chain (quadratic time)."""
        # 檔案掃描之外（直接呼叫時）用區域備忘表，避免節點 id 被重用 ／ outside a file scan (direct calls) a local memo is used, so reused node ids cannot leak in
        memo = self._ctx.receiver_memo if self._ctx.deadline is not None else {}
        stack: List[Tuple[ast.AST, bool]] = [(receiver, False)]
        while stack:
            node, expanded = stack.pop()
            key = id(node)
            if key in memo and not expanded:
                continue
            children: List[ast.AST] = []
            direct = False
            if isinstance(node, ast.Call):
                direct = self._is_ai_dotted(self._dotted(node.func, aliases))
                children = [node.func]
            elif isinstance(node, (ast.Name, ast.Attribute)):
                kind, _, depth, _, _ = self._chain(node)
                last = node.attr if isinstance(node, ast.Attribute) else node.id
                direct = self._ai_named(last)
                if not direct and kind == "name":
                    # 用戶端鍵不會比任何綁定目標深；模組字首只取決於最前面幾層，更深的節點與其子節點結果相同
                    # A client key is never deeper than any binding target; the module prefix depends only on the
                    # first few levels, so a deeper node gives the same result as its child
                    direct = (depth <= self._ctx.max_key_depth and self._raw_dotted(node) in self._ctx.ai_clients) \
                        or (depth <= _CHAIN_HEAD + 1 and self._is_ai_dotted(self._dotted(node, aliases)))
                children = [node.value] if isinstance(node, ast.Attribute) else []
            elif isinstance(node, ast.BinOp):  # LangChain LCEL 管線 ／ LangChain LCEL: (prompt | llm).invoke(...)
                children = [node.left, node.right]
            if direct or not children:
                memo[key] = direct
            elif expanded:
                memo[key] = any(memo.get(id(c), False) for c in children)
            else:
                stack.append((node, True))
                stack.extend((c, False) for c in children if id(c) not in memo)
        return memo.get(id(receiver), False)

    @staticmethod
    def _kw(node: ast.Call, name: str) -> Optional[ast.expr]:
        """關鍵字參數 `name` 的值，包含以字面值字典展開的寫法（`f(**{"trust_remote_code": True})`）。
        The value of keyword argument `name`, including the spelling unpacked from a literal dict
        (`f(**{"trust_remote_code": True})`)."""
        for k in node.keywords:
            if k.arg == name:
                return k.value
            if k.arg is None and isinstance(k.value, ast.Dict):
                for key, value in zip(k.value.keys, k.value.values, strict=True):
                    if isinstance(key, ast.Constant) and key.value == name:
                        return value
        return None

    @staticmethod
    def _is_true(value: Optional[ast.expr]) -> bool:
        """常數依 Python 的真值判斷（`True`、`1`、`"yes"` 都是真；函式庫也是寫 `if trust_remote_code:`）。
        A constant judged by Python truthiness (`True`, `1` and `"yes"` are all true; the libraries also write
        `if trust_remote_code:`)."""
        return isinstance(value, ast.Constant) and bool(value.value)

    def _is_llm_call(self, node: ast.AST, aliases: Dict[str, str]) -> bool:
        if not isinstance(node, ast.Call):
            return False
        dotted = self._dotted(node.func, aliases)
        suffix = next((s for s in _LLM_CALL_SUFFIXES if dotted == s or dotted.endswith("." + s)), None)
        if suffix is None:
            return False
        if suffix not in _AMBIGUOUS_LLM_SUFFIXES or self._is_ai_dotted(dotted):
            return True
        receiver: ast.AST = node.func
        for _ in suffix.split("."):
            if not isinstance(receiver, ast.Attribute):
                return False
            receiver = receiver.value
        if self._receiver_is_ai(receiver, aliases):
            return True
        return suffix in _DISTINCTIVE_WHEN_IMPORTED and self._receiver_origin_unknown(receiver, aliases)

    def _receiver_origin_unknown(self, receiver: ast.AST, aliases: Dict[str, str]) -> bool:
        """接收者是參數、未知名稱或本地輔助函式的結果，而不是已知的非 AI 物件（匯入的模組／類別或其建構結果）。
        Whether the receiver is a parameter, an unknown name or a local helper's result rather than a known
        non-AI object (an imported module / class or something constructed from one)."""
        if isinstance(receiver, ast.Call):
            base = self._raw_dotted(receiver.func).split(".")[0]
            return bool(base) and base not in aliases
        raw = self._raw_dotted(receiver)
        if not raw:
            return False
        return raw.split(".")[0] not in aliases and raw not in self._ctx.non_ai_bound

    def _is_llm_source(self, node: ast.AST, aliases: Dict[str, str]) -> bool:
        """VH-AI-006 的污染來源：LLM 補全呼叫，加上 AI 接收者上會回傳模型輸出的方法（`llm.predict`、
        `LLMChain(...).run`、`ollama.chat`、`chain.invoke`），以及直接呼叫模型／鏈物件（`llm(prompt)`）。
        VH-AI-006 taint sources: LLM completion calls, plus output-returning methods on an AI receiver
        (`llm.predict`, `LLMChain(...).run`, `ollama.chat`, `chain.invoke`), and direct calls of a model /
        chain object (`llm(prompt)`)."""
        if not isinstance(node, ast.Call):
            return False
        memo = self._ctx.source_memo if self._ctx.deadline is not None else None
        if memo is not None and id(node) in memo:
            return memo[id(node)]
        result = self._is_llm_source_uncached(node, aliases)
        if memo is not None:
            memo[id(node)] = result
        return result

    def _is_llm_source_uncached(self, node: ast.Call, aliases: Dict[str, str]) -> bool:
        if self._is_llm_call(node, aliases):
            return True
        func = node.func
        if isinstance(func, ast.Attribute):
            return func.attr in _LLM_OUTPUT_METHODS and self._receiver_is_ai(func.value, aliases)
        if isinstance(func, ast.Name) and func.id not in aliases:
            # 匯入的類別（`OpenAI()`、`pipeline(...)`）是建構子，不是模型輸出
            # An imported class (`OpenAI()`, `pipeline(...)`) is a constructor, not model output
            return func.id in self._ctx.ai_clients or self._ai_named(func.id)
        return False

    def _call_rules(self, path: str, node: ast.Call, aliases: Dict[str, str], imports_ai: bool) -> List[StaticFinding]:
        out: List[StaticFinding] = []
        dotted = self._dotted(node.func, aliases)
        line = getattr(node, "lineno", 1)
        if self._is_true(self._kw(node, "trust_remote_code")):
            out.append(self._finding("VH-AI-001", path, line, f"{dotted or 'call'}(..., trust_remote_code=True)"))
        if dotted == "torch.load" and not self._is_true(self._kw(node, "weights_only")):
            out.append(self._finding("VH-AI-002", path, line, "torch.load(...) without weights_only=True"))
        if dotted in _UNSAFE_DESERIALIZERS or (dotted == "numpy.load" and self._is_true(self._kw(node, "allow_pickle"))):
            out.append(self._finding("VH-AI-003", path, line, f"{dotted}(...)"))
        revision = self._kw(node, "revision")
        if (dotted.endswith(".from_pretrained") or dotted in _HUB_DOWNLOADERS) and not self._pinned(revision):
            model_id = self._model_id_arg(node, dotted)
            if model_id and _HUB_ID_RE.match(model_id) and not self._local_model_dir(path, model_id):
                why = "without revision=" if revision is None else f"with unpinned revision={ast.unparse(revision)}"
                out.append(self._finding("VH-AI-004", path, line, f"{dotted.split('.')[-1]}({model_id!r}) {why}"))
        if imports_ai and self._is_llm_call(node, aliases) and not dotted.endswith(("invoke", "ainvoke")):
            if not self._has_output_cap(node):
                out.append(self._finding("VH-AI-005", path, line, f"{dotted}(...) has no max_tokens"))
        return out

    @staticmethod
    def _pinned(revision: Optional[ast.expr]) -> bool:
        """`revision=` 是否固定：缺少、None 或會移動的分支名稱（main／master／HEAD…）都不算；非字面值給予善意推定。
        Whether `revision=` pins the model: missing, None or a moving branch name (main / master / HEAD ...)
        does not; a non-literal gets the benefit of the doubt."""
        if revision is None:
            return False
        if isinstance(revision, ast.Constant):
            return isinstance(revision.value, str) and revision.value.strip().lower() not in _UNPINNED_REVISIONS \
                and bool(revision.value.strip())
        return True

    @staticmethod
    def _has_output_cap(node: ast.Call) -> bool:
        """呼叫是否帶輸出上限：直接的 max_tokens 類引數、`**kwargs`，或內含上限的 `config=`／`generation_config=`
        （dict 或呼叫字面值；非字面值的名稱給予善意推定）。
        Whether the call carries an output cap: a direct max_tokens-style kwarg, `**kwargs`, or a
        `config=` / `generation_config=` containing one (a dict or call literal; a non-literal name gets
        the benefit of the doubt)."""
        def _non_null(expr: ast.expr) -> bool:
            if isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.USub):
                return False
            if isinstance(expr, ast.Constant):
                v = expr.value
                if v is None or isinstance(v, bool):
                    return False
                if isinstance(v, (int, float)):
                    return v > 0
                if isinstance(v, str):
                    return bool(v.strip())
            return True

        for k in node.keywords:
            if k.arg is None or (k.arg in _OUTPUT_CAP_KWARGS and _non_null(k.value)):
                return True
            if k.arg not in _CONFIG_CAP_KWARGS:
                continue
            value = k.value
            if isinstance(value, ast.Dict):
                if any(key is None or (isinstance(key, ast.Constant) and key.value in _OUTPUT_CAP_KWARGS and _non_null(val))
                       for key, val in zip(value.keys, value.values, strict=True)):
                    return True
            elif isinstance(value, ast.Call):
                if any(kw.arg is None or (kw.arg in _OUTPUT_CAP_KWARGS and _non_null(kw.value)) for kw in value.keywords):
                    return True
            elif not isinstance(value, ast.Constant):
                return True
        return False

    @staticmethod
    def _local_model_dir(path: str, model_id: str) -> bool:
        """`org/name` 是否為被掃描檔案旁（或往上數層）的檢查點目錄。解析基準是目標而不是框架的工作目錄，因此結果不取決於框架在哪裡執行。
        Whether `org/name` is a checkpoint directory next to the scanned file (or a few levels up).

        Resolved against the target, never the harness's working directory, so the verdict does not
        depend on where the harness happens to run."""
        directory = os.path.dirname(os.path.abspath(path))
        for _ in range(_LOCAL_MODEL_SEARCH_DEPTH + 1):
            if os.path.isdir(os.path.join(directory, model_id)):
                return True
            parent = os.path.dirname(directory)
            if parent == directory:
                break
            directory = parent
        return False

    def _model_id_arg(self, node: ast.Call, dotted: str = "") -> Optional[str]:
        """被下載的模型 id：先看關鍵字引數，再看位置引數。`pipeline(task, model)` 的第一個位置引數是任務名稱，
        所以 pipeline 改看 `model=` 或第二個位置引數。
        The model id being downloaded: keyword arguments first, then positionals. The first positional of
        `pipeline(task, model)` is the task name, so a pipeline reads `model=` or the second positional."""
        keywords = [v for v in (self._kw(node, k) for k in ("pretrained_model_name_or_path", "repo_id", "model"))
                    if v is not None]
        positional = node.args[1:2] if dotted.endswith("pipeline") else node.args[:1]
        candidates = keywords + list(positional)
        for c in candidates:
            if isinstance(c, ast.Constant) and isinstance(c.value, str):
                return c.value
        return None

    @staticmethod
    def _dedupe(findings: List[StaticFinding],
                capped: Optional[List[CappedHits]] = None) -> List[StaticFinding]:
        """同一規則、檔案與行只留一筆；每個（規則, 檔案）最多 _MAX_HITS_PER_RULE_PER_FILE 筆，先留最嚴重的（同嚴重度依行號），
        依（檔案, 行, 規則）排序回傳。超過上限而略過的筆數會記在警告裡，並以（檔案, 規則, 略過筆數）加進 capped：過去依行號
        截斷，前面的 MEDIUM 命中會把後面的 HIGH 擠掉，閘門就不再阻擋；略過的命中也沒人看過，閘門要揭露成證據缺口（#195）。
        One hit per rule, file and line; at most _MAX_HITS_PER_RULE_PER_FILE per (rule, file), the most severe kept
        first (line order within a severity), returned sorted by (file, line, rule). The count dropped by the cap is
        logged as a warning and appended to capped as (file, rule, hits dropped): truncating in line order used to let
        earlier MEDIUM hits push a later HIGH out, and the gate stopped blocking; the dropped hits are never looked at
        either, so the gate discloses them as an evidence gap (#195)."""
        unique: Dict[tuple, StaticFinding] = {}
        # 同一規則、檔案與行出現多筆時保留較高嚴重度，避免 MEDIUM 蓋掉阻擋閘門的 HIGH（#340）
        # Keep the highest severity per (rule, file, line) so MEDIUM never shadows a gate-blocking HIGH (#340)
        for f in sorted(findings, key=lambda f: (f.file_path, f.line_number, f.rule_id, severity_rank(f.severity))):
            unique.setdefault((f.rule_id, f.file_path, f.line_number), f)
        buckets: Dict[tuple, List[StaticFinding]] = {}
        for f in unique.values():
            buckets.setdefault((f.rule_id, f.file_path), []).append(f)
        out: List[StaticFinding] = []
        for (rule_id, file_path), hits in buckets.items():
            hits.sort(key=lambda f: (severity_rank(f.severity), f.line_number))
            out.extend(hits[:_MAX_HITS_PER_RULE_PER_FILE])
            dropped = len(hits) - _MAX_HITS_PER_RULE_PER_FILE
            if dropped > 0:
                if capped is not None:
                    capped.append(CappedHits(file_path, rule_id, dropped))
                logger.warning(bi(
                    f"{file_path} 的 {rule_id} 命中超過每檔 {_MAX_HITS_PER_RULE_PER_FILE} 筆的上限：只列出最嚴重的 "
                    f"{_MAX_HITS_PER_RULE_PER_FILE} 筆，另有 {dropped} 筆未列出",
                    f"{rule_id} hits in {file_path} exceed the per-file cap of {_MAX_HITS_PER_RULE_PER_FILE}: only the "
                    f"{_MAX_HITS_PER_RULE_PER_FILE} most severe are listed, {dropped} more are not"))
        return sorted(out, key=lambda f: (f.file_path, f.line_number, f.rule_id))
