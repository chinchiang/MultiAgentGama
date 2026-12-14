import datetime as _dt
import json
import logging
import os
import subprocess
import tempfile
from dataclasses import replace
from typing import Any, Dict, Optional, List, Tuple
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel

from vibeharness import __version__
from vibeharness.core.models import (
    CodeSymbol,
    MutationReport,
    RunMetadata,
    VibeHarnessSummary,
    FindingSeverity,
    TestStatus,
    MultiModelDebateResult,
    ThreatModelReport,
    AgentCallRecord,
)
from vibeharness.core.llm_gateway import LLMGateway, DEFAULT_CONFIG_PATH
from vibeharness.core.sandbox import (
    LocalSubprocessSandbox, DockerSandbox, DEFAULT_DOCKER_IMAGE as DEFAULT_DOCKER_IMAGE, build_node_sandbox,
    check_python_paths, check_target_copy_size, shadowed_runner_modules,
)
from vibeharness.core.baseline import Baseline
from vibeharness.core.gate import (
    ExecutionEvidence, GateEvidence, GateLimits, ReviewEvidence, ScopeDisclosure, evaluate,
)
from vibeharness.core.settings import (
    FrozenDict, Overrides, SandboxSettings, Settings, check_cache_dir_location, check_output_paths, load_settings,
)
from vibeharness.core.transport import ModelTransport
from vibeharness.core.tally import tally_evidence
from vibeharness.core.declarations import Declarations, load_declarations
from vibeharness.core.verdict import Verdict
from vibeharness.core.mutation import run_mutation_testing
from vibeharness.core.i18n import bi
from vibeharness.core.stdio import force_utf8_stdio
from vibeharness.agents.whitebox.ast_extractor import ASTExtractor, ScopeResult
from vibeharness.agents.whitebox.ai_static_scanner import AISecurityStaticScanner
from vibeharness.agents.whitebox.multi_reviewer import HeterogeneousReviewerEnsemble
from vibeharness.agents.whitebox.debater import MultiModelDebater
from vibeharness.agents.whitebox.deduplicator import deduplicate_findings
from vibeharness.agents.whitebox.test_generator import WhiteboxTestGenerator
from vibeharness.agents.blackbox.threat_modeler import AutomatedThreatModeler
from vibeharness.agents.blackbox.scenario_builder import ThreatScenarioBuilder
from vibeharness.agents.blackbox.hardening import HardeningClassifier
from vibeharness.runners.test_executor import TestSuiteExecutor, target_module_names
from vibeharness.reports.report_generator import JSON_SCHEMA_VERSION, ReportGenerator, agreement_display

logger = logging.getLogger("VibeHarness.Commander")

# 預設值定義在 core/settings.py，這裡以同名重新匯出 ／ the defaults are defined in core/settings.py and re-exported here
from vibeharness.core.settings import (  # noqa: E402
    DEFAULT_DOCKER_PIDS_LIMIT as DEFAULT_DOCKER_PIDS_LIMIT,
    DEFAULT_MUTATION_MAX_MUTANTS as DEFAULT_MUTATION_MAX_MUTANTS,
    DEFAULT_MUTATION_MIN_SCORE as DEFAULT_MUTATION_MIN_SCORE,
    DEFAULT_PER_TEST_TIMEOUT_SECONDS as DEFAULT_PER_TEST_TIMEOUT_SECONDS,
    DEFAULT_SANDBOX_MEMORY_MB as DEFAULT_SANDBOX_MEMORY_MB,
    DEFAULT_SANDBOX_PROVIDER as DEFAULT_SANDBOX_PROVIDER,
    DEFAULT_SANDBOX_TIMEOUT_SECONDS as DEFAULT_SANDBOX_TIMEOUT_SECONDS,
)


def sorted_call_log(call_log: List[AgentCallRecord]) -> List[AgentCallRecord]:
    """呼叫紀錄依穩定的鍵排序：代理在執行緒池上並行呼叫，完成順序每次都不同，排序後 JSON 輸出才會逐次一致。
    鍵是（代理、原始提示的 SHA、attempt），所以同一次邏輯呼叫的紀錄維持時間順序：先是各次 "retried"，
    最後才是 "live"／"invalid"／"simulated"；其餘欄位只用來打破完全相同的提示之間的平手。
    The call log in a stable order: agents call in parallel on a thread pool, so the completion order differs
    from run to run; sorting keeps the JSON output identical across runs. The key is (agent, original prompt
    SHA, attempt), so the entries of one logical call stay chronological: its "retried" entries first, then the
    final "live" / "invalid" / "simulated" one; the other fields only break ties between identical prompts."""
    return sorted(call_log, key=lambda r: (
        r.agent_id, r.prompt_sha256 or "", r.attempt, r.model_alias, r.model_name, r.mode, r.reason or "", r.cached
    ))


class VibeHarnessCommander:
    """
    Commander Harness：主要的 AI 協調器，負責指揮、排程並同步
    白箱與黑箱測試階段中的各子代理。
    Commander Harness: Primary AI Orchestrator that directs, schedules,
    and synchronizes sub-agents across White-Box and Black-Box testing phases.
    """

    def __init__(self, config_path: str = DEFAULT_CONFIG_PATH, execution_mode: Optional[str] = None, *,
                 settings: Optional[Settings] = None, transport: Optional[ModelTransport] = None,
                 require_sandbox: bool = True):
        """`settings` 是 load_settings 驗證過的設定；省略時以 `config_path`（視為指定的設定檔）與 `execution_mode` 載入。
        `transport` 原樣交給閘道（模型呼叫的接縫，省略時是 LiteLLMTransport）。`require_sandbox=False` 給 `--estimate`
        使用，不檢查 Docker／沙盒可用性（#296）。
        `settings` are the settings load_settings validated; when omitted they are loaded from `config_path` (as an
        Explicit config) and `execution_mode`. `transport` is handed to the gateway as is (the model-call seam;
        LiteLLMTransport when omitted). `require_sandbox=False` is for `--estimate`, skipping Docker / sandbox probes
        (#296)."""
        # 即使 harness 作為函式庫使用，也要保護主控台輸出（vibeharness/cli.py 也會這麼做）
        # Protect console output even when the harness is used as a library (vibeharness/cli.py does this too)
        force_utf8_stdio()
        self.console = Console(force_terminal=False)
        if settings is None:
            settings = load_settings(config_path, origin="explicit", overrides=Overrides(execution_mode=execution_mode))
        self.settings = settings
        self.gateway = LLMGateway(settings=settings, transport=transport)
        self.sandbox = self._build_sandbox(settings.sandbox) if require_sandbox else LocalSubprocessSandbox(
            timeout_seconds=settings.sandbox.timeout, memory_mb=settings.sandbox.memory_mb
        )
        self.ast_extractor = ASTExtractor()
        self.static_scanner = AISecurityStaticScanner()
        self.multi_reviewer = HeterogeneousReviewerEnsemble(self.gateway)
        self.debater = MultiModelDebater(self.gateway)
        self.whitebox_test_gen = WhiteboxTestGenerator(self.gateway)
        self.threat_modeler = AutomatedThreatModeler(self.gateway)
        self.scenario_builder = ThreatScenarioBuilder(self.gateway)
        self.executor = TestSuiteExecutor(
            self.sandbox, per_test_timeout_seconds=settings.sandbox.per_test_timeout,
            python_paths=settings.sandbox.python_paths,
            js_sandbox_factory=lambda: build_node_sandbox(
                self.sandbox_node_provider, self.node_bin, self.settings.node.image, self.settings.sandbox,
                has_typescript=any(f.lower().endswith((".ts", ".tsx", ".mts", ".cts"))
                                   for f in (self.scope.analyzed_files if self.scope else ())),
            ),
        )
        # JS/TS 測試以 Node 內建的執行器執行；沙盒採延遲建立，在第一次需要時才建立（它的設定在載入時就驗證過）。
        # JS/TS tests run with Node's built-in runner; the sandbox is built lazily, the first time one is needed
        # (its settings were validated at load time).
        # 過去在 __init__ 拆出的 11 個純量屬性（node_bin、sandbox_node_provider、mutation_testing、mutation_source、
        # max_files、max_file_bytes、config_path、sandbox_provider、include_patterns、exclude_patterns、changed_since）
        # 現在都直接以 self.settings 為唯一真實來源（透過下方唯讀 property 讀取，突變開關經 set_mutation 更新），避免在建構子重複拆解設定樹。
        # The 11 scalar attributes formerly unpacked in __init__ (node_bin, sandbox_node_provider, mutation_testing,
        # mutation_source, max_files, max_file_bytes, config_path, sandbox_provider, include_patterns, exclude_patterns,
        # changed_since) now read from self.settings directly via read-only properties below (set_mutation updates the
        # mutation switch), keeping self.settings as the single source of truth.
        self.reporter = ReportGenerator()
        # 突變測試開關優先順序為 CLI（--mutation，經 Overrides）> global.mutation_testing > 預設關閉，來源記進 RunMetadata。
        # Mutation testing switch precedence is CLI (--mutation, through Overrides) > global.mutation_testing > off by default,
        # and the source is recorded in RunMetadata.
        # 檔案選取（CLI 的 --include/--exclude 會覆寫設定檔中的清單；--changed-since 會加入 only_files）
        # 同樣直接讀取 self.settings.scope。
        # File selection (CLI --include/--exclude override the config lists; --changed-since adds only_files)
        # likewise reads self.settings.scope directly.
        # 其餘執行期狀態（baseline 與第 1 階段選定的 scope）在下方初始化。
        # Remaining runtime state (baseline and the scope selected in phase 1) is initialized below.
        # 預設為 None，待執行期間或由 CLI 指派 ／ Defaults to None until assigned by the CLI or during the run
        # --baseline：先前的 JSON 報告；其中已包含的問題仍會列出，但不計入
        # --baseline: a previous JSON report; problems it already contains are reported but not counted
        self.baseline: Optional[Baseline] = None
        # 本次執行第 1 階段選定的範圍；只給延遲建立的 Node 沙盒判斷有沒有 TypeScript（其他地方讀 select_symbols 的回傳值）
        # The scope phase 1 of this run selected; only the lazily built Node sandbox reads it, to tell whether there is
        # TypeScript (everything else reads select_symbols' return value)
        self.scope: Optional[ScopeResult] = None

    def hardening_classifier(self) -> HardeningClassifier:
        """強化建議的分類者：白箱驗證者中排除攻擊合成模型的那些。第 5 階段用它分類，`--estimate` 用它的呼叫計畫（#234）。
        The Hardening classifier: the white-box verifiers minus the attack synthesizer's model. Phase 5 classifies with
        it and `--estimate` reads its call plan (#234)."""
        return HardeningClassifier(self.gateway, self.debater.verifiers, self.settings.scope.max_file_bytes)

    @staticmethod
    def work_dir_for(target_dir: str) -> str:
        """測試執行所在、也是匯入解析所依據的目錄：目標本身，或單一檔案的父目錄。
        The directory tests run from and imports resolve against: the target, or a single file's parent."""
        return target_dir if os.path.isdir(target_dir) else os.path.dirname(os.path.abspath(target_dir))

    def select_symbols(self, target_dir: str) -> Tuple[List[CodeSymbol], ScopeResult]:
        """第 1 階段的檔案選取與符號擷取（不涉及模型）：要審查的符號，以及這次的範圍（`ScopeResult`，含所套用
        篩選條件的描述）。由執行流程與 --estimate 共用。
        Phase 1 file selection and symbol extraction (no model involved): the symbols to review and this run's
        scope (`ScopeResult`, including a description of the filters that applied). Shared by the run and by
        --estimate."""
        only_files: Optional[List[str]] = None
        filters: List[str] = []
        if self.changed_since:
            only_files = self.changed_files(target_dir, self.changed_since)
            filters.append(f"changed-since={self.changed_since} ({len(only_files)} file(s))")
        if self.include_patterns:
            filters.append("include=" + ",".join(self.include_patterns))
        if self.exclude_patterns:
            filters.append("exclude=" + ",".join(self.exclude_patterns))
        symbols, scope = self.ast_extractor.scan_directory(
            target_dir, max_files=self.max_files, include=self.include_patterns or None,
            exclude=self.exclude_patterns or None, only_files=only_files, max_file_bytes=self.max_file_bytes,
            trusted_baseline=self.settings.scope.trusted_baseline(),
        )
        return symbols, replace(scope, filters=tuple(filters))

    @staticmethod
    def _git(args: List[str], cwd: str) -> Optional[str]:
        """在 cwd 執行 git 指令的 stdout；當 git 或版本庫不可用時為 None。
        stdout of a git command run in cwd, or None when git/the repository is unavailable."""
        try:
            # 停用不可信目標版本庫的 fsmonitor 與 hooksPath，避免惡意 .git/config 執行任意指令（#340）
            # Disable fsmonitor and hooksPath in untrusted target repos so a crafted .git/config cannot execute commands (#340)
            result = subprocess.run(
                ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", *args],
                cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
        return result.stdout if result.returncode == 0 else None

    def _target_revision(self, target_dir: str) -> tuple:
        """包含目標的版本庫的 (commit, dirty)；不在版本庫內時為 (None, None)。
        (commit, dirty) of the repository containing the target; (None, None) outside a repository."""
        cwd = self.work_dir_for(target_dir)
        head = self._git(["rev-parse", "HEAD"], cwd)
        if head is None:
            return None, None
        status = self._git(["status", "--porcelain", "--", os.path.abspath(target_dir)], cwd)
        return head.strip(), (bool(status.strip()) if status is not None else None)

    def changed_files(self, target_dir: str, since_ref: str) -> List[str]:
        """目標之下與 `since_ref` 有差異的檔案絕對路徑（已提交、已暫存、
        未暫存與未追蹤），供 --changed-since 使用。ref 無法解析時拋出 ValueError。
        Absolute paths of files under the target that differ from `since_ref` (committed, staged,
        unstaged and untracked), for --changed-since. Raises ValueError when the ref cannot be resolved."""
        # 以 "-" 開頭的 ref 會被 git 當成選項（`--output=<路徑>` 讓 git diff 寫檔）；目前是 rev-parse 的
        # `^{commit}` 碰巧擋下它，這裡明確拒絕，不依賴那個巧合
        # A ref starting with "-" is taken by git as an option (`--output=<path>` makes git diff write a file); today
        # rev-parse's `^{commit}` happens to stop it, and this refuses it explicitly instead of relying on that
        if not since_ref.strip() or since_ref.lstrip().startswith("-"):
            raise ValueError(bi(f"--changed-since：git ref {since_ref!r} 不可為空或以 '-' 開頭",
                                f"--changed-since: git ref {since_ref!r} must not be empty or start with '-'"))
        cwd = self.work_dir_for(target_dir)
        top = self._git(["rev-parse", "--show-toplevel"], cwd)
        if top is None:
            raise ValueError(bi("--changed-since 需要目標位於 git 版本庫內", "--changed-since needs the target to be inside a git repository")
                             + f": {target_dir}")
        root = top.strip()
        if self._git(["rev-parse", "--verify", "--quiet", f"{since_ref}^{{commit}}"], cwd) is None:
            raise ValueError(bi(f"--changed-since：git ref {since_ref!r} 無法在 {root} 解析",
                                f"--changed-since: git ref {since_ref!r} cannot be resolved in {root}"))
        spec = os.path.realpath(target_dir)
        shown = os.path.abspath(target_dir)
        # 兩個指令都在版本庫根目錄執行，因此其輸出路徑相對於根目錄；-z 讓非 ASCII 檔名原樣輸出，不被 C 風格加引號
        # Both commands run from the repository root so their output paths are root-relative; -z keeps non-ASCII
        # names verbatim instead of C-quoting them
        # git 失敗（None）不能當成「沒有檔案改變」：--changed-since 會安靜地什麼都不審
        # A git failure (None) must not read as "no file changed": --changed-since would quietly review nothing
        diff = self._git(["diff", "--name-only", "-z", "--diff-filter=ACMR", since_ref, "--", spec], root)
        untracked = self._git(["ls-files", "-z", "--others", "--exclude-standard", "--", spec], root)
        for command, output in (("git diff", diff), ("git ls-files", untracked)):
            if output is None:
                raise ValueError(bi(f"--changed-since：{command} 在 {root} 失敗，無法得知哪些檔案改變",
                                    f"--changed-since: {command} failed in {root}, so the changed files are unknown"))
        assert diff is not None and untracked is not None
        paths = set()
        for name in (diff + untracked).split("\0"):
            if not name:
                continue
            real = os.path.normpath(os.path.join(root, name))
            # git 回報解析過 symlink 的真實路徑，走訪卻用目標原本的寫法：換回目標的寫法才對得上
            # git reports symlink-resolved real paths but the walk uses the target as given: map back so they match
            rel = os.path.relpath(real, spec)
            paths.add(real if rel.startswith("..") else os.path.normpath(os.path.join(shown, rel)))
        return sorted(p for p in paths if os.path.isfile(p))

    def set_mutation(self, enabled: bool, source: str = "cli") -> None:
        """依 CLI 旗標開啟或關閉突變測試（優先於設定檔）。
        Turns mutation testing on or off from a CLI flag (it wins over the config file)."""
        self.settings = replace(
            self.settings,
            mutation=replace(self.settings.mutation, enabled=bool(enabled)),
            sources=FrozenDict({**self.settings.sources, "mutation_testing": source}),
        )

    @staticmethod
    def _build_sandbox(sandbox: SandboxSettings) -> LocalSubprocessSandbox:
        """執行 Python 測試的沙盒；provider 與 docker_* 已在載入時驗證，docker 是否可用則在這裡檢查（SandboxUnavailableError）。
        The sandbox for the Python tests; the provider and docker_* were validated at load time, whether docker is
        available is checked here (SandboxUnavailableError)."""
        if sandbox.provider == "docker":
            docker = sandbox.docker
            return DockerSandbox(
                timeout_seconds=sandbox.timeout,
                image=docker.image,
                network=docker.network,
                memory=docker.memory,
                cpus=docker.cpus,
                pids_limit=docker.pids_limit,
                docker_bin=docker.bin,
            )
        return LocalSubprocessSandbox(timeout_seconds=sandbox.timeout, memory_mb=sandbox.memory_mb)

    def run_full_pipeline(
        self,
        target_dir: str,
        system_description: Optional[str] = None,
        base_url: Optional[str] = None,
        output_report_path: str = "vibe_harness_report.md",
        output_format: str = "md",
        output_sarif_path: Optional[str] = None
    ) -> VibeHarnessSummary:
        """
        執行完整的雙引擎測試工作流程：
        第 1 階段：程式碼匯入、AST 擷取與確定性 AI 資安規則
        第 2 階段：異質多模型白箱審查與辯論
        第 3 階段：白箱單元測試產生與沙盒執行
        第 4 階段：強制 STRIDE/OWASP 威脅建模
        第 5 階段：威脅衍生的黑箱動態測試執行
        第 6 階段：品質閘門綜合判定與報告產生
        Executes the complete dual-engine testing workflow:
        Phase 1: Code Ingestion, AST Extraction & deterministic AI-security rules
        Phase 2: Heterogeneous Multi-Model White-Box Review & Debate
        Phase 3: White-Box Unit Test Generation & Sandbox Execution
        Phase 4: Mandatory STRIDE/OWASP Threat Modeling
        Phase 5: Threat-Derived Black-Box Dynamic Test Execution
        Phase 6: Quality Gate Synthesis & Report Generation
        """
        check_output_paths(output_report_path, output_sarif_path)
        if output_format not in ("md", "json"):
            raise ValueError(bi(f"未知的 output_format '{output_format}'（應為 'md' 或 'json'）",
                                f"Unknown output_format '{output_format}' (expected 'md' or 'json')"))
        # 每次執行前重設單次執行狀態，確保同一個 Commander 實例可重複呼叫（#299、#317）
        # Reset per-run state before each invocation so one Commander instance is cleanly reentrant (#299, #317)
        self.scope = None
        self.gateway.reset_run_state()
        self.executor.reset_run_state()
        # 函式庫呼叫端（set_cache_dir、global.cache_dir）不經過 CLI 的檢查：在這裡對真正要稽核的目標再查一次
        # Library callers (set_cache_dir, global.cache_dir) skip the CLI's check: check again here against the target
        # actually audited
        check_cache_dir_location(self.gateway.cache_dir, target_dir)
        # 本機沙盒在目標的暫存副本裡執行測試：太大的目標在任何模型呼叫之前就以用法錯誤結束（#351）
        # The local sandboxes run tests in a throwaway copy of the target: a target too large for it ends as a usage
        # error before any model call (#351)
        # global.python_paths 的每一項要是工作目錄內的目錄（#374） ／ each global.python_paths entry must be a directory
        # inside the work directory (#374)
        check_python_paths(self.work_dir_for(target_dir), self.settings.sandbox.python_paths)
        check_target_copy_size(self.work_dir_for(target_dir), self.settings.sandbox.max_copy_mb,
                               providers=(self.sandbox_provider, self.sandbox_node_provider))
        reviewer_models = self.multi_reviewer.distinct_models
        # 多樣性依實際的模型計算：指向同一模型的別名只算一個（見 GatewaySettings.distinct_model_labels）
        # Diversity counts actual models: aliases pointing at one model count once (see
        # GatewaySettings.distinct_model_labels)
        distinct_reviewer_models = self.settings.gateway.distinct_model_labels(reviewer_models)
        ensemble_label = " | ".join(r["model_alias"] for r in self.multi_reviewer.reviewer_agents) or "none configured"
        self.console.print(Panel.fit(
            f"[bold cyan][VibeHarness-MAS] {bi('Commander Harness 已啟動', 'Commander Harness Active')}[/bold cyan]\n"
            f"[yellow]{bi('目標程式庫', 'Target Codebase')}:[/yellow] {escape(os.path.abspath(target_dir))}\n"
            f"[green]{bi('多模型集成', 'Multi-Model Ensemble')}:[/green] {escape(ensemble_label)}\n"
            f"[magenta]{bi('執行模式', 'Execution Mode')}:[/magenta] {self.gateway.execution_mode}",
            title=bi("AI 測試協調引擎", "AI Test Orchestration Engine"),
            border_style="cyan"
        ))

        # 凡是當機時原本會被丟掉的內容（已付費的模型回答、已執行的測試），都會在錯誤往外傳遞之前
        # 寫成部分 JSON 報告，放在要求的輸出檔旁邊
        # Everything a crash would otherwise throw away (paid-for model answers, executed tests) is
        # written as a partial JSON report next to the requested output before the error propagates
        progress: Dict[str, Any] = {"phase": 0}
        try:
            work_dir, symbols, scope, routes, detected_langs, lang_str, scan, static_findings, ai_components = (
                self._phase1_extract(target_dir, progress)
            )
            raw_findings, findings, debate_result, confirmed_majority = self._phase2_review(
                symbols, work_dir, ensemble_label, distinct_reviewer_models, progress
            )
            wb_generated, wb_tests, wb_suite, wb_results, cov_pct, js_cov_pct, wb_passed, mutation_report = (
                self._phase3_whitebox(debate_result, symbols, work_dir, progress)
            )
            # 操作者指定的宣告文件讀一次，威脅建模、分類與報告共用（#431，docs/adr/0003）
            # The declaration documents the operator names are read once, for threat modeling, classification and the
            # report (#431, docs/adr/0003)
            declarations = load_declarations(work_dir, self.settings.scope.trust_boundary_docs,
                                             self.settings.scope.max_file_bytes)
            threat_report = self._phase4_threat_model(
                target_dir, system_description, routes, symbols, work_dir, ai_components, declarations, progress
            )
            bb_tests, bb_suite, bb_results, bb_passed = self._phase5_blackbox(
                threat_report, base_url, symbols, work_dir, declarations, progress
            )
            return self._phase6_report(
                target_dir=target_dir,
                work_dir=work_dir,
                output_report_path=output_report_path,
                output_format=output_format,
                output_sarif_path=output_sarif_path,
                symbols=symbols,
                scope=scope,
                detected_langs=detected_langs,
                lang_str=lang_str,
                scan=scan,
                static_findings=static_findings,
                ai_components=ai_components,
                reviewer_models=reviewer_models,
                raw_findings=raw_findings,
                findings=findings,
                debate_result=debate_result,
                confirmed_majority=confirmed_majority,
                wb_generated=wb_generated,
                wb_tests=wb_tests,
                wb_suite=wb_suite,
                wb_results=wb_results,
                cov_pct=cov_pct,
                js_cov_pct=js_cov_pct,
                wb_passed=wb_passed,
                mutation_report=mutation_report,
                threat_report=threat_report,
                bb_tests=bb_tests,
                bb_suite=bb_suite,
                bb_results=bb_results,
                bb_passed=bb_passed,
                declarations=declarations,
            )
        except (Exception, KeyboardInterrupt) as exc:
            self._write_partial_report(output_report_path, target_dir, progress, exc)
            raise

    def _phase1_extract(
        self, target_dir: str, progress: Dict[str, Any]
    ) -> Tuple[str, List[Any], Any, List[str], List[str], str, Any, List[Any], List[str]]:
        """第 1 階段：AST 符號擷取、範圍收集與確定性 AI 資安規則掃描。
        Phase 1: AST symbol extraction, scope collection, and deterministic AI-security rule scan."""
        self.console.print(f"\n[bold blue]=== {bi('第 1 階段：AST 擷取與語意抽取', 'Phase 1: AST Ingestion & Semantic Extraction')} ===[/bold blue]")
        # 單一檔案的目標會從其所在目錄執行測試
        # A single-file target runs its tests from the containing directory
        work_dir = self.work_dir_for(target_dir)
        symbols, scope = self.select_symbols(target_dir)
        self.scope = scope
        if scope.filters:
            n_out = scope.filtered_out
            self.console.print(f"[+] {bi('檔案篩選', 'File selection')}: {escape('; '.join(scope.filters))} "
                               f"({bi(f'{n_out} 個原始碼檔案依要求排除', f'{n_out} source file(s) left out by request')})")
        routes = [s.name for s in symbols if s.symbol_type == "route"]
        # 已排序，使列出的技術堆疊不受集合迭代順序影響而保持確定性
        # Sorted so the reported stack is deterministic regardless of set iteration order
        detected_langs = list(scope.detected_languages) or ["Python"]
        lang_str = ", ".join(detected_langs)
        self.console.print(f"[+] {bi('偵測到的目標技術堆疊', 'Detected Target Stack')}: [bold green]{lang_str}[/bold green]")
        self.console.print(f"[+] {bi(f'已從目標檔案擷取 [bold]{len(symbols)}[/bold] 個程式碼符號。', f'Extracted [bold]{len(symbols)}[/bold] code symbols across target files.')}")
        if routes:
            self.console.print(f"[+] {bi(f'偵測到 [bold]{len(routes)}[/bold] 個 API 路由處理器', f'Detected [bold]{len(routes)}[/bold] API route handlers')}: {escape(', '.join(routes[:5]))}")

        # 確定性規則在任何模型看到程式碼之前先執行：它們不會受到提示注入
        # Deterministic rules run before any model sees the code: they cannot be prompt-injected
        # 設定類檔案（.env、YAML、Dockerfile …）只在本機做密鑰掃描，絕不送給模型
        # Configuration-like files (.env, YAML, Dockerfile ...) only get the local secret scan, never a model
        scan = self.static_scanner.scan(scope.analyzed_files, scope.config_files)
        static_findings = list(scan.findings)
        progress.update(phase=1, static_findings=static_findings, symbols=len(symbols))
        ai_components = list(scan.ai_components)
        if ai_components:
            self.console.print(
                f"[+] {bi('偵測到的 AI/LLM 元件', 'AI/LLM components detected')}: [bold]{escape(', '.join(ai_components))}[/bold] "
                f"({bi('已啟用 OWASP LLM Top 10 2026 威脅建模', 'OWASP LLM Top 10 2026 threat modeling enabled')})"
            )
        self.console.print(f"[+] {bi('確定性 AI 資安規則', 'Deterministic AI-security rules')}: [bold]{len(static_findings)}[/bold] {bi('次命中', 'hit(s)')}")
        for sf in static_findings:
            self.console.print(
                f"   - [{sf.severity.value}] {sf.rule_id} {escape(sf.title)} "
                f"({escape(os.path.basename(sf.file_path))}:{sf.line_number})"
            )
        return work_dir, symbols, scope, routes, detected_langs, lang_str, scan, static_findings, ai_components

    def _phase2_review(
        self,
        symbols: List[Any],
        work_dir: str,
        ensemble_label: str,
        distinct_reviewer_models: List[str],
        progress: Dict[str, Any],
    ) -> Tuple[List[Any], List[Any], MultiModelDebateResult, Optional[int]]:
        """第 2 階段：異質多模型白箱審查、去重與跨模型辯論。
        Phase 2: Heterogeneous multi-model white-box review, deduplication, and cross-model debate."""
        self.console.print(f"\n[bold blue]=== {bi('第 2 階段：異質多模型白箱審查', 'Phase 2: Heterogeneous Multi-Model White-Box Review')} ===[/bold blue]")
        raw_findings = self.multi_reviewer.review_symbols(symbols, root_dir=work_dir)
        self.console.print(f"[+] {bi(f'已從 {escape(ensemble_label)} 收到 [bold]{len(raw_findings)}[/bold] 筆原始審查發現。', f'Received [bold]{len(raw_findings)}[/bold] raw review findings from {escape(ensemble_label)}.')}")
        if len(distinct_reviewer_models) < 2:
            # 同一模型的多個副本意見一致只是一致性，而非交叉佐證（OWASP LLM07:2026）
            # Agreement among copies of one model is consistency, not corroboration (OWASP LLM07:2026)
            self.console.print(f"[yellow][!] {bi('不同的審查模型少於兩個：跨模型驗證無法執行。', 'Fewer than two distinct reviewer models: cross-model verification cannot run.')}[/yellow]")
        findings = deduplicate_findings(raw_findings)
        progress.update(phase=2, findings=findings)
        corroborated = sum(1 for f in findings if f.corroborated_by)
        if len(findings) < len(raw_findings):
            self.console.print(f"[+] {bi(f'重複項已合併為 [bold]{len(findings)}[/bold] 筆不同的發現（{corroborated} 筆由多個模型回報）。', f'Merged duplicates into [bold]{len(findings)}[/bold] distinct findings ({corroborated} reported by more than one model).')}")

        self.console.print(f"[yellow]{bi('正在交叉驗證發現：每筆由未回報它的模型裁決……', 'Cross-verifying findings: each is ruled on by the models that did not report it...')}[/yellow]")
        debate_result: MultiModelDebateResult = self.debater.arbitrate(findings, symbols=symbols, root_dir=work_dir)
        progress.update(debate=debate_result)
        if debate_result.arbitration_applied:
            ratio_display = agreement_display(debate_result)
            n_disputed = len(debate_result.disputed_findings)
            self.console.print(f"[+] {bi('跨模型一致度', 'Cross-Model Agreement')}: [bold green]{ratio_display}[/bold green] | {bi(f'{n_disputed} 筆有爭議', f'{n_disputed} disputed')}")
        else:
            self.console.print(f"[yellow][!] {bi('未套用跨模型驗證；發現是未經過濾的審查者假設。', 'Cross-model verification not applied; findings are unfiltered reviewer hypotheses.')}[/yellow]")
        # 沒有套用驗證就沒有任何發現被確認：它們仍是未經過濾的假設，已確認數為 None（JSON 為 null、報告顯示 N/A），
        # 不是 0 —— 0 會被讀成「審查過、沒有缺陷」
        # Without verification nothing was confirmed: the findings stay unfiltered hypotheses, so the
        # confirmed count is None (null in JSON, N/A in the report), not 0, which would read as "reviewed, no flaws"
        confirmed_majority: Optional[int] = (
            len(debate_result.confirmed_findings) - debate_result.undecided_count
            if debate_result.arbitration_applied else None
        )
        if debate_result.arbitration_applied:
            n_tie = debate_result.undecided_count
            tie_note = f" (+{bi(f'{n_tie} 個未決的平手已保留供測試', f'{n_tie} undecided tie(s) kept for testing')})" if n_tie else ""
            self.console.print(f"[+] {bi('已確認的缺陷假設', 'Confirmed Defect Hypotheses')}: [bold red]{confirmed_majority}[/bold red]{tie_note}")
        else:
            n_unverified = len(debate_result.confirmed_findings)
            self.console.print(
                f"[+] {bi('已確認的缺陷假設', 'Confirmed Defect Hypotheses')}: [bold]N/A[/bold] "
                f"({bi(f'{n_unverified} 個未經驗證的假設交付測試', f'{n_unverified} unverified hypotheses passed to testing')})"
            )
        return raw_findings, findings, debate_result, confirmed_majority

    def _phase3_whitebox(
        self,
        debate_result: MultiModelDebateResult,
        symbols: List[Any],
        work_dir: str,
        progress: Dict[str, Any],
    ) -> Tuple[Any, List[Any], Any, List[Any], Optional[float], Optional[float], int, Optional[MutationReport]]:
        """第 3 階段與第 3.5 階段：白箱測試產生、沙盒執行與選用的突變測試。
        Phase 3 and Phase 3.5: white-box test generation, sandbox execution, and optional mutation testing."""
        self.console.print(f"\n[bold blue]=== {bi('第 3 階段：白箱測試產生與沙盒執行', 'Phase 3: White-Box Test Generation & Sandbox Execution')} ===[/bold blue]")
        wb_generated = self.whitebox_test_gen.generate_tests_for_findings(
            debate_result.confirmed_findings, symbols, root_dir=work_dir
        )
        wb_tests = wb_generated.tests
        progress.update(phase=3, whitebox_tests=wb_tests)
        self.console.print(f"[+] {bi(f'已產生 [bold]{len(wb_tests)}[/bold] 個針對性的 Pytest 單元／邊界測試（含自我修復驗證）。', f'Generated [bold]{len(wb_tests)}[/bold] targeted Pytest unit/boundary tests (with self-healing validation).')}")

        wb_suite = self.executor.execute_test_suite(
            wb_tests,
            working_dir=work_dir,
            collect_coverage=True
        )
        wb_results, cov_pct = wb_suite.results, wb_suite.python_coverage_pct
        # JS/TS 的行涵蓋率另外存放（cov_pct 維持只代表 Python）；收集不到時執行器已記錄原因，不算證據缺口（與 Python 一致）
        # JS/TS line coverage is kept separately (cov_pct keeps meaning Python); when it could not be collected the
        # executor has logged why, and it is not an evidence gap (same as Python)
        js_cov_pct = wb_suite.js_coverage_pct
        wb_passed = sum(1 for r in wb_results if r.status == TestStatus.PASSED)
        progress.update(whitebox_results=wb_results)
        # 到這一步為止的證據計數：console 只讀「全部」 ／ The Evidence tally so far: the console reads only "all"
        wb_tally = tally_evidence(wb_results=wb_results)
        wb_failed, wb_not_run = len(wb_tally.whitebox_failures.all), len(wb_tally.whitebox_not_run.all)
        cov_display = f"{cov_pct:.1f}%" if cov_pct is not None else "N/A"
        js_cov_display = ""
        if any(t.language != "python" for t in wb_tests):
            js_cov_display = (f" | {bi('行涵蓋率（JS/TS）', 'Line Coverage (JS/TS)')}: [bold cyan]"
                              f"{f'{js_cov_pct:.1f}%' if js_cov_pct is not None else 'N/A'}[/bold cyan]")
        self.console.print(
            f"[+] {bi('白箱執行結果', 'White-Box Execution Outcome')}: [green]{wb_passed} {bi('通過', 'Passed')}[/green] | "
            f"[red]{wb_failed} {bi('失敗／已暴露', 'Failed/Exposed')}[/red] | [yellow]{wb_not_run} {bi('錯誤／未執行', 'Error/Not Run')}[/yellow] | "
            f"{bi('行涵蓋率（Python）', 'Line Coverage (Python)')}: [bold cyan]{cov_display}[/bold cyan]{js_cov_display}"
        )

        # 第 3.5 階段：突變測試（選用，--mutation） ／ Phase 3.5: Mutation Testing (optional, --mutation)
        mutation_report: Optional[MutationReport] = None
        if self.mutation_testing:
            self.console.print(f"\n[bold blue]=== {bi('第 3.5 階段：突變測試', 'Phase 3.5: Mutation Testing')} ===[/bold blue]")
            try:
                mutation_report = run_mutation_testing(
                    self.executor.run_mutant_batch, wb_tests, wb_results, debate_result.confirmed_findings, symbols,
                    work_dir, self.settings.mutation.max_mutants, self.settings.mutation.timeout,
                    self.settings.mutation.max_copy_mb,
                )
            except Exception as e:  # 突變測試出錯不能拖垮整個稽核：揭露為證據缺口 ／ a mutation failure must not sink the audit: disclosed as an evidence gap
                logger.error(bi(f"突變測試失敗：{type(e).__name__}", f"Mutation testing failed: {type(e).__name__}") + f": {self.gateway.safe_reason(str(e))}")
                mutation_report = MutationReport(enabled=True, skipped_reason=bi(
                    f"突變測試執行失敗（{type(e).__name__}）", f"mutation testing failed ({type(e).__name__})"))
            progress.update(mutation=mutation_report)
            if mutation_report.skipped_reason and mutation_report.score is None:
                self.console.print(f"[!] {bi('突變測試沒有結論', 'Mutation testing has no conclusion')}: {escape(mutation_report.skipped_reason)}")
            else:
                score_text = f"{mutation_report.score:.1f}%" if mutation_report.score is not None else "N/A"
                self.console.print(
                    f"[+] {bi('突變測試結果', 'Mutation Testing Outcome')}: [green]{mutation_report.killed} {bi('殺死', 'Killed')}[/green] | "
                    f"[red]{mutation_report.survived} {bi('存活', 'Survived')}[/red] | [yellow]{mutation_report.invalid} {bi('無效', 'Invalid')}[/yellow] | "
                    f"{bi('分數', 'Score')}: [bold cyan]{score_text}[/bold cyan]"
                )
        return wb_generated, wb_tests, wb_suite, wb_results, cov_pct, js_cov_pct, wb_passed, mutation_report

    def _phase4_threat_model(
        self,
        target_dir: str,
        system_description: Optional[str],
        routes: List[str],
        symbols: List[Any],
        work_dir: str,
        ai_components: List[str],
        declarations: Declarations,
        progress: Dict[str, Any],
    ) -> ThreatModelReport:
        """第 4 階段：強制黑箱威脅建模（STRIDE 與 OWASP）。
        Phase 4: Mandatory black-box threat modeling (STRIDE & OWASP)."""
        self.console.print(f"\n[bold blue]=== {bi('第 4 階段：強制黑箱威脅建模', 'Phase 4: Mandatory Black-Box Threat Modeling')} ===[/bold blue]")
        sys_desc = system_description or f"Vibe-coded application in {os.path.basename(target_dir)}"
        threat_report: ThreatModelReport = self.threat_modeler.model_system(
            system_description=sys_desc,
            # 目標擷取出的路由走 detected_routes 進入不可信通道，不在 Entrypoints 重複印出原始路由名
            # Target-extracted routes enter the untrusted channel via detected_routes, never raw in Entrypoints
            entrypoints=["Detected API route handlers"] if routes else ["HTTP/REST Endpoints"],
            detected_routes=routes,
            symbols=symbols,
            root_dir=work_dir,
            ai_components=ai_components,
            declarations=declarations,
        )
        n_threats = len(threat_report.threats)
        self.console.print(f"[+] {bi('STRIDE 矩陣已建構', 'STRIDE Matrix Constructed')}: [bold yellow]{n_threats}[/bold yellow] {bi('個攻擊情境已識別。', 'attack scenarios identified.')}")
        progress.update(phase=4, threat_model=threat_report)
        for t in threat_report.threats:
            self.console.print(f"   - [[bold magenta]{t.stride_category.value}[/bold magenta]] ({t.severity.value}) {escape(t.title)}")
        return threat_report

    def _phase5_blackbox(
        self,
        threat_report: ThreatModelReport,
        base_url: Optional[str],
        symbols: List[Any],
        work_dir: str,
        declarations: Declarations,
        progress: Dict[str, Any],
    ) -> Tuple[List[Any], Any, List[Any], int]:
        """第 5 階段：威脅衍生的黑箱動態測試執行與強化建議分類。
        Phase 5: Threat-derived black-box dynamic test execution and hardening classification."""
        self.console.print(f"\n[bold blue]=== {bi('第 5 階段：威脅衍生的黑箱測試執行', 'Phase 5: Threat-Derived Black-Box Test Execution')} ===[/bold blue]")
        bb_tests = self.scenario_builder.build_test_cases_from_threats(
            threat_report.threats, base_url=base_url, symbols=symbols, root_dir=work_dir
        )
        progress.update(phase=5, blackbox_tests=bb_tests)
        self.console.print(f"[+] {bi(f'已合成 [bold]{len(bb_tests)}[/bold] 個針對已識別威脅的黑箱攻擊腳本。', f'Synthesized [bold]{len(bb_tests)}[/bold] black-box attack scripts targeting identified threats.')}")

        bb_suite = self.executor.execute_test_suite(
            bb_tests,
            working_dir=work_dir,
            collect_coverage=False
        )
        progress.update(blackbox_results=bb_suite.results)
        # 本來會算資安突破的失敗交給驗證者分類；過半數投 hardening 的改記為強化建議（docs/adr/0001）
        # The failures that would be Breaches go to the verifiers; those a strict majority votes hardening become
        # Hardening recommendations (docs/adr/0001)
        bb_results = self.hardening_classifier().classify(
            bb_suite.results, bb_tests, threat_report.threats, symbols, work_dir, declarations
        )
        bb_passed = sum(1 for r in bb_results if r.status == TestStatus.PASSED)
        progress.update(blackbox_results=bb_results)
        bb_tally = tally_evidence(bb_tests=bb_tests, bb_results=bb_results, threats=threat_report.threats)
        bb_breaches = len(bb_tally.breaches.all)
        # 強化建議另外計數，降級的失敗不會悄悄從資安突破數裡消失（#233）
        # Hardening recommendations get their own count, so a demoted failure does not silently drop out of the
        # Breach count (#233)
        bb_hardening = len(bb_tally.hardening_recommendations.all)
        # 未分類失敗不可悄悄地從閘門中消失（過去曾如此，導致攻擊腳本實際上
        # 正對目標失敗時，整次執行的判定結果仍為 READY_TO_SHIP）
        # An Unclassified failure must not silently disappear from the gate (it used to, letting the run
        # pass as READY_TO_SHIP while an attack script was actually failing against the target)
        bb_failed_unclassified = bb_tally.unclassified_failures.all
        bb_not_run = len(bb_tally.blackbox_not_run.all)
        untested_threats = list(bb_tally.untested_threats.all)
        self.console.print(
            f"[+] {bi('動態黑箱結果', 'Dynamic Black-Box Outcome')}: [green]{bb_passed} {bi('已防禦', 'Defended')}[/green] | "
            f"[red]{bb_breaches} {bi('已確認突破', 'Confirmed Breaches')}[/red] | "
            f"[yellow]{bb_hardening} {bi('強化建議', 'Hardening recommendations')}[/yellow] | "
            f"[yellow]{len(bb_failed_unclassified)} {bi('失敗（未分類）', 'Failed (unclassified)')}[/yellow] | "
            f"[yellow]{bb_not_run} {bi('錯誤／未執行', 'Error/Not Run')}[/yellow] | {len(untested_threats)} {bi('個威脅未測試', 'Threats Not Tested')}"
        )
        return bb_tests, bb_suite, bb_results, bb_passed

    def _phase6_report(
        self,
        *,
        target_dir: str,
        work_dir: str,
        output_report_path: str,
        output_format: str,
        output_sarif_path: Optional[str],
        symbols: List[Any],
        scope: Any,
        detected_langs: List[str],
        lang_str: str,
        scan: Any,
        static_findings: List[Any],
        ai_components: List[str],
        reviewer_models: List[str],
        raw_findings: List[Any],
        findings: List[Any],
        debate_result: MultiModelDebateResult,
        confirmed_majority: Optional[int],
        wb_generated: Any,
        wb_tests: List[Any],
        wb_suite: Any,
        wb_results: List[Any],
        cov_pct: Optional[float],
        js_cov_pct: Optional[float],
        wb_passed: int,
        mutation_report: Optional[MutationReport],
        threat_report: ThreatModelReport,
        bb_tests: List[Any],
        bb_suite: Any,
        bb_results: List[Any],
        bb_passed: int,
        declarations: Declarations,
    ) -> VibeHarnessSummary:
        """第 6 階段：品質閘門綜合判定、摘要組裝與報告／SARIF 輸出。
        Phase 6: Quality Gate synthesis, summary assembly, and report / SARIF output."""
        self.console.print(f"\n[bold blue]=== {bi('第 6 階段：Commander 品質閘門綜合判定', 'Phase 6: Commander Quality Gate Synthesis')} ===[/bold blue]")
        critical_threats = sum(1 for t in threat_report.threats if t.severity == FindingSeverity.CRITICAL)

        js_reason = wb_suite.js_runner_problem or bb_suite.js_runner_problem
        node_runtime = wb_suite.node_runtime or bb_suite.node_runtime
        # 這次執行的完整證據計數：基準比對只在這裡做 ／ This run's full Evidence tally: the only baseline comparison
        tally = tally_evidence(
            wb_results=wb_results, bb_tests=bb_tests, bb_results=bb_results, static_findings=static_findings,
            threats=threat_report.threats, confirmed_findings=debate_result.confirmed_findings,
            target_dir=target_dir, baseline=self.baseline,
        )
        calls = self.gateway.snapshot_call_log()

        def routed_models(aliases: List[str], kind: str) -> Dict[str, set[str]]:
            groups: Dict[str, set[str]] = {}
            for alias in aliases:
                names = {c.model_name for c in calls if c.kind == kind and c.mode == "live" and c.model_alias == alias}
                for name in names or {self.settings.gateway.model_for(alias)}:
                    groups.setdefault(name, set()).add(alias)
            return groups

        reviewer_groups = routed_models(reviewer_models, "reviewer")
        verifier_groups = routed_models(sorted(set(self.debater.verifiers.values())), "verifier")

        gate = evaluate(GateEvidence(
            threat_report=threat_report,
            tally=tally,
            limits=GateLimits(
                max_model_calls=self.gateway.max_model_calls, max_files=self.max_files,
                max_file_bytes=self.max_file_bytes, mutation_min_score=self.settings.mutation.min_score,
            ),
            call_log=calls,
            review=ReviewEvidence(
                reviewers_configured=bool(self.multi_reviewer.reviewer_agents),
                # 單一審查者別名在批次間切換備援模型時，同一別名只計一次，不因兩筆 model_name 而誤判成兩個審查者（#384）
                # A single reviewer alias switching to its fallback between batches counts once, never as two reviewers (#384)
                reviewer_models=sorted({"/".join(sorted(group)) for group in reviewer_groups.values()}),
                verifier_models=sorted(verifier_groups),
                arbitration_applied=debate_result.arbitration_applied,
                confirmed_findings=debate_result.confirmed_findings,
                findings_without_model_tests=wb_generated.findings_without_model_tests,
                unresolved_findings=wb_generated.unresolved_findings,
                truncated_symbols=self.multi_reviewer.truncated_symbols(symbols, root_dir=work_dir),
            ),
            scope=ScopeDisclosure(
                symbols_found=bool(symbols),
                detected_langs=detected_langs,
                parse_failures=scope.parse_failures,
                oversized_files=scope.oversized_files,
                unsafe_files=scope.unsafe_files,
                skipped_files=scope.skipped_files,
                unsupported_count=scope.unsupported_count,
                unsupported_languages=dict(scope.unsupported_languages),
                unsupported_files=scope.unsupported_files,
                incomplete_files=scan.incomplete_files,
                capped_hits=scan.capped_hits,
                config_files_not_fully_scanned=[
                    *scope.skipped_config_files, *scope.oversized_config_files,
                    *scan.incomplete_config_files],
                discovered_filtered_count=scope.discovered_filtered,
            ),
            static_findings=static_findings,
            execution=ExecutionEvidence(
                wb_tests=wb_tests, bb_tests=bb_tests, wb_results=wb_results, bb_results=bb_results,
                js_runner_problem=js_reason,
                ts_problem=node_runtime.ts_problem if node_runtime else None,
                mutation_report=mutation_report,
                # 兩個階段各是獨立的批次：分別記錄、一起交給閘門（#375）
                # The two phases are separate batches: each records its own, the gate gets both (#375)
                import_order=wb_suite.import_order.plus(bb_suite.import_order),
                # docker 沙盒的 PYTHONPATH 只有目標；本機沙盒還有目標的父目錄
                # The docker sandbox's PYTHONPATH holds the target only; the local one also its parent
                runner_shadows=shadowed_runner_modules(
                    work_dir, include_parent=not isinstance(self.sandbox, DockerSandbox),
                    python_paths=self.settings.sandbox.python_paths),
                # 目標自己的模組名稱：匯入不到它們不是映像檔缺套件（#372）
                # The target's own module names: failing to import one is not a package missing from the image (#372)
                target_modules=target_module_names(work_dir),
            ),
        ))
        overall_status, inconclusive_reasons, recommendations = gate.verdict, gate.reasons, gate.recommendations
        known_problems = list(tally.known_problems)
        if known_problems and self.baseline is not None:
            self.console.print(
                f"[yellow][!] {bi('基準', 'Baseline')}: "
                + bi(f"來自 {escape(self.baseline.path)} 的 {len(known_problems)} 個已知問題已列出但不計入",
                     f"{len(known_problems)} known problem(s) from {escape(self.baseline.path)} are reported but not counted")
                + f" ({escape(', '.join(s.id for s in known_problems))})[/yellow]"
            )
        for reason in inconclusive_reasons:
            # 原因裡有檔名與模型提到的名稱：escape 掉 rich 標記，`[red]` 才會原樣印出
            # Reasons carry file names and names a model wrote: escape rich markup so `[red]` prints as is
            self.console.print(f"[yellow][!] {bi('證據缺口', 'Evidence gap')}: {escape(reason)}[/yellow]")

        commit, dirty = self._target_revision(target_dir)
        run_meta = RunMetadata(
            generated_at=_dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            harness_version=__version__,
            execution_mode=self.gateway.execution_mode,
            config_path=self.config_path,
            sandbox_provider=self.sandbox_provider,
            target_path=os.path.abspath(target_dir),
            target_git_commit=commit,
            target_git_dirty=dirty,
            file_filters=list(scope.filters),
            node_runtime=node_runtime.label if node_runtime else None,
            mutation_enabled=self.mutation_testing,
            mutation_source=self.mutation_source,
            declarations=declarations.report(),
        )
        calls_snapshot = self.gateway.snapshot_call_log()
        live_usage_calls = [c for c in calls_snapshot if not c.cached]
        actual_prompt_tokens = sum(c.prompt_tokens or 0 for c in live_usage_calls)
        actual_completion_tokens = sum(c.completion_tokens or 0 for c in live_usage_calls)
        actual_reasoning_tokens = sum(c.reasoning_tokens or 0 for c in live_usage_calls)
        priced_costs = [c.cost_usd for c in live_usage_calls if c.cost_usd is not None]
        actual_cost_usd = round(sum(priced_costs), 6) if priced_costs else None
        summary = VibeHarnessSummary(
            overall_status=overall_status,
            run=run_meta,
            total_whitebox_findings=len(raw_findings),
            distinct_whitebox_findings=len(findings),
            confirmed_whitebox_bugs=confirmed_majority,
            whitebox_tests_passed=wb_passed,
            whitebox_tests_failed=len(tally.whitebox_failures.all),
            new_whitebox_tests_failed=len(tally.whitebox_failures.new),
            whitebox_tests_not_run=len(tally.whitebox_not_run.all),
            total_threats_modeled=len(threat_report.threats),
            critical_threats_count=critical_threats,
            blackbox_tests_passed=bb_passed,
            blackbox_security_breaches=len(tally.breaches.all),
            new_blackbox_security_breaches=len(tally.breaches.new),
            blackbox_hardening_recommendations=len(tally.hardening_recommendations.all),
            new_blackbox_hardening_recommendations=len(tally.hardening_recommendations.new),
            blackbox_tests_failed=len(tally.unclassified_failures.all),
            blackbox_tests_not_run=len(tally.blackbox_not_run.all),
            untested_threat_ids=list(tally.untested_threats.all),
            missing_target_packages=gate.missing_target_packages,
            agent_calls=sorted_call_log(self.gateway.snapshot_call_log()),
            inconclusive_reasons=inconclusive_reasons,
            line_coverage_pct=cov_pct,
            js_line_coverage_pct=js_cov_pct,
            mutation=mutation_report,
            detected_language=lang_str,
            key_recommendations=recommendations,
            static_findings=static_findings,
            ai_components=ai_components,
            reviewer_models=reviewer_models,
            blocking_rule_hits=len(tally.blocking_rule_hits.all),
            new_blocking_rule_hits=len(tally.blocking_rule_hits.new),
            baseline_path=self.baseline.path if self.baseline else None,
            baseline_suppressed=known_problems,
            actual_prompt_tokens=actual_prompt_tokens,
            actual_completion_tokens=actual_completion_tokens,
            actual_reasoning_tokens=actual_reasoning_tokens,
            actual_cost_usd=actual_cost_usd,
        )

        # 輸出報告
        # Output report
        report_args: Dict[str, Any] = dict(
            summary=summary,
            debate_result=debate_result,
            threat_model=threat_report,
            whitebox_results=wb_results,
            blackbox_results=bb_results,
            target_path=target_dir
        )
        # 測試程式碼是稽核軌跡的一部分（md / json）；SARIF 只承載發現
        # The tests' code is part of the audit trail (md / json); SARIF carries findings only
        test_args: Dict[str, Any] = dict(whitebox_tests=wb_tests, blackbox_tests=bb_tests)
        if output_format == "json":
            # generate_json_report 會在序列化前直接為靜態命中、確認發現、白箱失敗與黑箱突破印上 fingerprint，
            # 不再需要先 json.loads 讀回再重新 json.dumps。
            # generate_json_report stamps fingerprints directly onto static hits, confirmed findings, white-box failures,
            # and black-box breaches before serializing, without a json.loads / json.dumps round-trip.
            md_content = self.reporter.generate_json_report(**report_args, **test_args)
        else:
            md_content = self.reporter.generate_markdown_report(**report_args, **test_args)

        self._write_text_atomic(output_report_path, md_content, prefix=".report-")

        self.console.print(f"[+] {bi('最終稽核報告已寫入', 'Final audit report written to')}: [bold green]{escape(output_report_path)}[/bold green]")

        if output_sarif_path:
            sarif_content = self.reporter.generate_sarif_report(symbols=symbols, **report_args)
            self._write_text_atomic(output_sarif_path, sarif_content, prefix=".sarif-")
            self.console.print(f"[+] {bi('SARIF 報告已寫入', 'SARIF report written to')}: [bold green]{escape(output_sarif_path)}[/bold green] ({bi('供 GitHub Code Scanning 使用', 'for GitHub Code Scanning')})")
        verdict_color = {Verdict.READY_TO_SHIP: "green", Verdict.INCONCLUSIVE: "yellow"}.get(overall_status, "red")
        self.console.print(Panel.fit(
            f"[bold]{bi('品質閘門判定結果', 'Quality Gate Verdict')}:[/bold] [{verdict_color} bold]{overall_status}[/{verdict_color} bold]\n"
            f"{bi('白箱通過', 'White-Box Passed')}: {wb_passed} | {bi('黑箱突破', 'Black-Box Breaches')}: {summary.blackbox_security_breaches}\n"
            f"{bi('報告', 'Report')}: {escape(output_report_path)}",
            title=bi("驗證摘要", "Verification Summary"),
            border_style=verdict_color
        ))

        return summary


    @staticmethod
    def _write_text_atomic(path: str, content: str, prefix: str = ".report-") -> None:
        """透過同目錄暫存檔加 os.replace 原子寫入文字檔，避免中斷留下殘缺報告（#392）。
        Atomically writes a text file via a same-directory temp file and os.replace so an interruption never leaves truncated output (#392)."""
        parent = os.path.dirname(os.path.abspath(path)) or "."
        os.makedirs(parent, exist_ok=True)
        tmp_path: Optional[str] = None
        try:
            fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=prefix, suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(content)
            os.replace(tmp_path, path)
            tmp_path = None
        finally:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass

    def _write_partial_report(self, output_report_path: str, target_dir: str, progress: Dict[str, Any], exc: BaseException) -> None:
        """將 `exc` 中止執行前已產出的所有內容寫入 `<output>.partial.json`。
        Writes `<output>.partial.json` with whatever the run produced before `exc` stopped it."""
        path = f"{output_report_path}.partial.json"

        def dump(value: Any) -> Any:
            if isinstance(value, list):
                return [dump(v) for v in value]
            return value.model_dump() if hasattr(value, "model_dump") else value

        payload = {
            "tool": "vibeharness-mas",
            "partial": True,
            "schema_version": JSON_SCHEMA_VERSION,
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds"),
            "harness_version": __version__,
            "execution_mode": self.gateway.execution_mode,
            "target_path": os.path.abspath(target_dir),
            "phase_reached": progress.get("phase", 0),
            "error": {"type": type(exc).__name__, "message": self.gateway.safe_reason(str(exc))},
            "agent_calls": [rec.model_dump() for rec in sorted_call_log(self.gateway.snapshot_call_log())],
            **{key: dump(value) for key, value in progress.items() if key != "phase"},
        }
        tmp_path: Optional[str] = None
        try:
            parent = os.path.dirname(os.path.abspath(path)) or "."
            os.makedirs(parent, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".partial-", suffix=".tmp")
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False, default=str)
            os.replace(tmp_path, path)
            tmp_path = None
        except OSError as e:
            if tmp_path:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            logger.warning(bi(f"無法把部分報告寫入 {path}", f"Could not write the partial report to {path}") + f": {e}")
            return
        self.console.print(
            "[yellow][!] "
            + bi(f"執行在第 {payload['phase_reached']} 階段停止（{type(exc).__name__}）；部分結果已寫入 {escape(path)}",
                 f"Run stopped in phase {payload['phase_reached']} ({type(exc).__name__}); partial results written to {escape(path)}")
            + "[/yellow]"
        )

    @property
    def node_bin(self) -> str:
        return self.settings.node.node_bin

    @property
    def sandbox_node_provider(self) -> str:
        return self.settings.node.provider

    @property
    def mutation_testing(self) -> bool:
        return self.settings.mutation.enabled

    @property
    def mutation_source(self) -> str:
        return self.settings.sources["mutation_testing"]

    @property
    def max_files(self) -> int:
        return self.settings.scope.max_files

    @property
    def max_file_bytes(self) -> int:
        return self.settings.scope.max_file_bytes

    @property
    def config_path(self) -> str:
        return os.path.abspath(self.settings.path)

    @property
    def sandbox_provider(self) -> str:
        return self.settings.sandbox.provider

    @property
    def include_patterns(self) -> List[str]:
        return list(self.settings.scope.include)

    @property
    def exclude_patterns(self) -> List[str]:
        return list(self.settings.scope.exclude)

    @property
    def changed_since(self) -> Optional[str]:
        return self.settings.scope.changed_since
