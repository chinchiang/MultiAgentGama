"""品質閘門：由一次執行的證據決定判定結果、證據缺口與建議。

只有已執行的證據（實際執行的測試、確定性規則命中）能讓判定結果成為 NEEDS_FIXES 或
BLOCKED_CRITICAL_RISK；模型發現與建模出的威脅在測試確認之前都只是假設。證據缺口使
READY_TO_SHIP 不成立。`evaluate` 是純函式：不做 I/O、不印出任何東西、不拋出例外。
The quality gate: decides a run's verdict, evidence gaps and recommendations from that run's evidence.

Only executed evidence (tests that actually ran, deterministic rule hits) can make the verdict NEEDS_FIXES or
BLOCKED_CRITICAL_RISK; model findings and modeled threats are hypotheses until a test confirms them. Evidence
gaps forbid READY_TO_SHIP. `evaluate` is pure: no I/O, no printing, no exceptions."""
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Sequence

from vibeharness.core.i18n import bi
from vibeharness.core.llm_gateway import (
    BUDGET_EXHAUSTED_REASON, budget_exhausted_calls, cache_miss_calls, invalid_calls, simulated_calls,
)
from vibeharness.core.settings import UNCONFIGURED_ALIAS
from vibeharness.core.models import (
    AgentCallRecord, CallKind, CappedHits, ImportOrderEvidence, MutationReport, OrderDependentImport, ReviewFinding,
    StaticFinding,
    GeneratedTest, TestExecutionResult, TestStatus, ThreatModelReport,
)
from vibeharness.core.tally import EvidenceTally
from vibeharness.core.verdict import Verdict


class GapCode(str, Enum):
    """證據缺口的穩定代碼。宣告順序就是缺口在報告與 --summary-json 中的順序。
    Stable evidence-gap codes. The declaration order is the order of the gaps in the reports and --summary-json."""
    BUDGET_EXHAUSTED = "budget_exhausted"
    CACHE_MISS = "cache_miss"
    SIMULATED = "simulated"
    INVALID_OUTPUT = "invalid_output"
    DROPPED_ITEMS = "dropped_items"
    FINDINGS_WITHOUT_MODEL_TESTS = "findings_without_model_tests"
    UNRESOLVED_FINDINGS = "unresolved_findings"
    REVIEW_INTEGRITY = "review_integrity"
    NO_REVIEWERS = "no_reviewers"
    SINGLE_REVIEWER_MODEL = "single_reviewer_model"
    NO_CROSS_VERIFICATION = "no_cross_verification"
    TRUNCATED_SYMBOLS = "truncated_symbols"
    NO_SYMBOLS = "no_symbols"
    PARSE_FAILURES = "parse_failures"
    INCOMPLETE_SCAN = "incomplete_scan"
    STATIC_HITS_CAPPED = "static_hits_capped"
    OVERSIZED_FILES = "oversized_files"
    UNSAFE_FILES_SKIPPED = "unsafe_files_skipped"
    MAX_FILES_SKIPPED = "max_files_skipped"
    DISCOVERED_SCOPE_FILTERED = "discovered_scope_filtered"
    TESTS_NOT_RUN = "tests_not_run"
    MISSING_TARGET_PACKAGES = "missing_target_packages"
    RUNNER_SHADOWED = "runner_shadowed"
    ORDER_DEPENDENT_IMPORTS = "order_dependent_imports"
    IMPORT_ORDER_UNCHECKED = "import_order_unchecked"
    MUTATION_NO_CONCLUSION = "mutation_no_conclusion"
    MUTATION_BELOW_THRESHOLD = "mutation_below_threshold"
    MUTATION_TRUNCATED = "mutation_truncated"
    MUTATION_MOSTLY_INVALID = "mutation_mostly_invalid"
    PYTHON_NO_TESTS = "python_no_tests"
    JS_NO_TESTS = "js_no_tests"
    JS_TESTS_NOT_RUN = "js_tests_not_run"
    TS_TESTS_NOT_RUN = "ts_tests_not_run"
    UNSUPPORTED_LANGUAGES = "unsupported_languages"
    CONFIG_FILES_NOT_SCANNED = "config_files_not_scanned"
    UNCLASSIFIED_BLACKBOX_FAILURES = "unclassified_blackbox_failures"
    NO_WHITEBOX_TESTS = "no_whitebox_tests"
    NO_THREATS = "no_threats"
    UNTESTED_THREATS = "untested_threats"


_GAP_ORDER = {code: i for i, code in enumerate(GapCode)}
# 測試失敗原因裡匯入不到的模組名稱（本機與 docker 沙盒的寫法相同，#372） ／ The module name a test's failure reason says
# could not be imported (the local and the docker sandbox spell it the same, #372)
_MISSING_MODULE_RE = re.compile(r"No module named '([^']+)'")
# 缺口最多列出幾個缺的模組 ／ The most missing modules the gap lists
_MISSING_PACKAGES_SHOWN = 10


@dataclass(frozen=True)
class EvidenceGap:
    """使 READY_TO_SHIP 不成立、但本身不證明有缺陷的理由。
    A reason that forbids READY_TO_SHIP without itself proving a defect."""
    code: GapCode
    message: str  # 雙語 ／ bilingual


@dataclass(frozen=True)
class GateLimits:
    """閘門訊息引用的設定值；mutation_min_score 也決定突變分數是否構成缺口。
    Settings the gate's messages quote; mutation_min_score also decides whether a mutation score is a gap."""
    max_model_calls: Optional[int] = None
    max_files: int = 0
    max_file_bytes: int = 0
    mutation_min_score: float = 0.0


@dataclass(frozen=True)
class ReviewEvidence:
    """白箱模型審查留下的事實。
    What the white-box model review left behind."""
    reviewers_configured: bool = True
    reviewer_models: Sequence[str] = ()
    verifier_models: Sequence[str] = ()
    arbitration_applied: bool = False
    confirmed_findings: Sequence[ReviewFinding] = ()
    findings_without_model_tests: Sequence[str] = ()
    # 未知位置、所以沒有模型測試的發現（已確認或未經驗證，#349） ／ findings with an Unknown location, so no model test
    # (confirmed or unverified, #349)
    unresolved_findings: Sequence[str] = ()
    # 審查提示詞裡被截斷的符號（見 HeterogeneousReviewerEnsemble.truncated_symbols） ／ symbols truncated in the review prompt
    truncated_symbols: Sequence[str] = ()


@dataclass(frozen=True)
class ScopeDisclosure:
    """哪些檔案沒有被完整分析，以及為什麼。
    Which files were not fully analyzed, and why."""
    symbols_found: bool = True
    detected_langs: Sequence[str] = ()
    parse_failures: Sequence[str] = ()
    oversized_files: Sequence[str] = ()
    unsafe_files: Sequence[str] = ()
    skipped_files: Sequence[str] = ()
    unsupported_count: int = 0
    unsupported_languages: Dict[str, int] = field(default_factory=dict)
    unsupported_files: Sequence[str] = ()  # 樣本 ／ a sample
    incomplete_files: Sequence[str] = ()
    # 每檔上限略過命中的（檔案, 規則, 略過筆數） ／ (file, rule, hits dropped) wherever the per-file cap dropped hits
    capped_hits: Sequence[CappedHits] = ()
    config_files_not_fully_scanned: Sequence[str] = ()
    discovered_filtered_count: int = 0


@dataclass(frozen=True)
class ExecutionEvidence:
    """產生並執行的測試，以及使它們無法執行的執行環境問題。
    The generated and executed tests, and the runtime problems that kept them from running."""
    wb_tests: Sequence[GeneratedTest] = ()
    bb_tests: Sequence[GeneratedTest] = ()
    wb_results: Sequence[TestExecutionResult] = ()
    bb_results: Sequence[TestExecutionResult] = ()
    js_runner_problem: Optional[str] = None
    ts_problem: Optional[str] = None
    mutation_report: Optional[MutationReport] = None
    # 目標中與測試執行器或標準函式庫同名的模組（見 sandbox.shadowed_runner_modules）
    # Target modules named like the test runner's or the standard library's (see sandbox.shadowed_runner_modules)
    runner_shadows: Sequence[str] = ()
    # 沙盒量不到執行測試的 Python 啟動時載入的模組，runner_shadows 可能漏掉頂替它們的目標模組（GHSA-7w9x-2hhm-qqwp）
    # The sandbox could not measure the modules the Python running the tests loads at start-up, so runner_shadows
    # may miss a target module replacing one of them (GHSA-7w9x-2hhm-qqwp)
    startup_modules_unknown: bool = False
    # 只靠同批次另一個測試加上的 sys.path 路徑才 import 得到的測試，以及沒有 import 記錄的 Python 測試模組數（#375）
    # Tests that imported only through a sys.path entry another test of the batch added, and the number of Python
    # test modules without an import record (#375)
    import_order: ImportOrderEvidence = field(default_factory=ImportOrderEvidence)
    # 目標自己的模組名稱：匯入不到它們不是映像檔缺套件（#372） ／ The target's own module names: failing to import one is
    # not a package missing from the image (#372)
    target_modules: Sequence[str] = ()

@dataclass(frozen=True)
class GateEvidence:
    threat_report: ThreatModelReport
    # 決定判定結果的計數（新的與已知問題已分好）／ The counts that decide the Verdict (new and Known problems already split)
    tally: EvidenceTally
    limits: GateLimits = GateLimits()
    call_log: Sequence[AgentCallRecord] = ()
    review: ReviewEvidence = ReviewEvidence()
    scope: ScopeDisclosure = ScopeDisclosure()
    static_findings: Sequence[StaticFinding] = ()
    execution: ExecutionEvidence = ExecutionEvidence()


@dataclass(frozen=True)
class GateResult:
    verdict: Verdict
    gaps: List[EvidenceGap]
    recommendations: List[str]
    # 每個缺的套件擋下幾個測試，多的在前（missing_target_packages 缺口的完整計數，#372） ／ How many tests each missing
    # package stopped, most first (the missing_target_packages gap's full counts, #372)
    missing_target_packages: Dict[str, int] = field(default_factory=dict)

    @property
    def reasons(self) -> List[str]:
        return [gap.message for gap in self.gaps]


def evaluate(evidence: GateEvidence) -> GateResult:
    # 缺口與 GateResult 共用同一份計數（#372） ／ The gap and GateResult share one count (#372)
    missing = _missing_packages(evidence.execution)
    gaps = sorted(_evidence_gaps(evidence, missing), key=lambda gap: _GAP_ORDER[gap.code])
    ex, tally = evidence.execution, evidence.tally
    # 判定結果只看新的：已知問題（--baseline）仍列在報告中，並列於「Known from baseline」之下
    # Only new evidence decides the verdict: Known problems (--baseline) stay in the reports, listed under
    # "Known from baseline"
    if tally.breaches.new:
        verdict = Verdict.BLOCKED_CRITICAL_RISK
    elif tally.functional_failures.new or tally.whitebox_failures.new or tally.blocking_rule_hits.new or tally.hardening_recommendations.new:
        verdict = Verdict.NEEDS_FIXES
    elif gaps:
        verdict = Verdict.INCONCLUSIVE
    else:
        verdict = Verdict.READY_TO_SHIP

    recommendations = _recommendations(tally, evidence.threat_report, bool(gaps))
    survivors = [m for m in (ex.mutation_report.mutants if ex.mutation_report else []) if m.status == "survived"]
    if survivors:
        where = ", ".join(f"{m.file}:{m.line}" for m in survivors[:3])
        recommendations.append(bi(
            f"在 {where} 等位置補強斷言，讓測試抓得到這 {len(survivors)} 個存活的變異（把運算子或常數改掉測試仍通過）",
            f"Strengthen the assertions around {where} so the tests catch these {len(survivors)} surviving mutant(s) "
            "(the tests still pass when an operator or constant is changed)"
        ))
    if tally.known_problems:
        recommendations.append(
            bi(f"基準中已有的 {len(tally.known_problems)} 個問題不計入；它們仍然存在",
               f"{len(tally.known_problems)} problem(s) already in the baseline were not counted; they are still present")
            + ": " + ", ".join(f"`{s.id}`" for s in tally.known_problems)
        )
    return GateResult(verdict=verdict, gaps=gaps, recommendations=recommendations, missing_target_packages=missing)


# 丟掉項目會揭露成缺口的呼叫種類：只有審查者與威脅模型，它們丟掉的項目沒有下游缺口看得到（#406）
# The call kinds whose dropped items are disclosed as a gap: only reviewers and the threat model, whose dropped items
# no downstream gap can see (#406)
_DROP_DISCLOSED_KINDS = frozenset({CallKind.REVIEWER, CallKind.THREAT_MODELER})


def _evidence_gaps(evidence: GateEvidence, missing: Dict[str, int]) -> List[EvidenceGap]:
    """使 READY_TO_SHIP 判定結果不成立的證據缺口。
    Evidence gaps that forbid a READY_TO_SHIP verdict."""
    gaps: List[EvidenceGap] = []

    def gap(code: GapCode, message: str) -> None:
        gaps.append(EvidenceGap(code, message))

    call_log = list(evidence.call_log)
    limits, review, scope, ex = evidence.limits, evidence.review, evidence.scope, evidence.execution

    budget_hits = budget_exhausted_calls(call_log)
    if budget_hits:
        sim_budget_hits = [rec for rec in budget_hits if rec.mode == "simulated"]
        invalid_budget_hits = [rec for rec in budget_hits if rec.mode != "simulated"]
        if sim_budget_hits and not invalid_budget_hits:
            gap(GapCode.BUDGET_EXHAUSTED, bi(
                f"max_model_calls 預算（{limits.max_model_calls}）已用盡；之後的 {len(sim_budget_hits)} 次代理呼叫改用模擬引擎而非真實模型",
                f"The max_model_calls budget ({limits.max_model_calls}) was exhausted; "
                f"{len(sim_budget_hits)} later agent call(s) used the simulation engine instead of a real model"
            ))
        elif invalid_budget_hits and not sim_budget_hits:
            # 重問前預算用盡並未改用模擬引擎，而是記為無效；文案如實說明（#388）
            # Exhausting budget before a re-ask records the call as invalid rather than using simulation; state that accurately (#388)
            gap(GapCode.BUDGET_EXHAUSTED, bi(
                f"max_model_calls 預算（{limits.max_model_calls}）已用盡；{len(invalid_budget_hits)} 次代理呼叫無法重新詢問而記為無效",
                f"The max_model_calls budget ({limits.max_model_calls}) was exhausted; "
                f"{len(invalid_budget_hits)} agent call(s) could not be re-asked and were recorded as invalid"
            ))
        else:
            gap(GapCode.BUDGET_EXHAUSTED, bi(
                f"max_model_calls 預算（{limits.max_model_calls}）已用盡；{len(sim_budget_hits)} 次代理呼叫改用模擬引擎，"
                f"另有 {len(invalid_budget_hits)} 次無法重新詢問而記為無效",
                f"The max_model_calls budget ({limits.max_model_calls}) was exhausted; "
                f"{len(sim_budget_hits)} later agent call(s) used the simulation engine and "
                f"{len(invalid_budget_hits)} could not be re-asked and were recorded as invalid"
            ))
    cache_misses = cache_miss_calls(call_log)
    if cache_misses:
        gap(GapCode.CACHE_MISS, bi(
            f"--cache-only：{len(cache_misses)} 次代理呼叫在回應快取中沒有答案，未呼叫任何模型，改用模擬引擎",
            f"--cache-only: {len(cache_misses)} agent call(s) had no answer in the response cache; no model "
            "was called and the simulation engine was used instead"
        ))
    simulated = simulated_calls(call_log)
    if simulated:
        simulated_agents = sorted({rec.agent_id for rec in simulated})
        gap(GapCode.SIMULATED,
            bi("以下代理使用了模擬引擎（非真實模型）", "Simulation engine (not real models) was used for")
            + f": {', '.join(simulated_agents)}")
    # 因預算用盡而中止重問的紀錄已計入 BUDGET_EXHAUSTED，不重複計入 INVALID_OUTPUT（#388）
    # Calls stopped before re-ask by budget exhaustion are already counted under BUDGET_EXHAUSTED, not duplicated in INVALID_OUTPUT (#388)
    invalid = [rec for rec in invalid_calls(call_log) if rec.reason != BUDGET_EXHAUSTED_REASON]
    if invalid:
        # 每個代理與原因各一筆：當機的批次與格式錯誤的回答讀起來不同
        # One entry per agent and reason: a crashed batch reads differently from a malformed answer
        invalid_details = sorted({f"{rec.agent_id} ({rec.reason})" if rec.reason else rec.agent_id for rec in invalid})
        gap(GapCode.INVALID_OUTPUT, bi(
            f"{len(invalid)} 次模型呼叫回傳了無法使用的輸出，或在回答前就崩潰（無效的 JSON／欄位缺漏，或批次中發生例外）",
            f"{len(invalid)} model call(s) returned unusable output or crashed before answering "
            f"(invalid JSON / missing fields, or an exception in the batch)"
        ) + f": {'; '.join(invalid_details)}")
    # 審查者與威脅模型回答裡丟掉的項目：那些發現或威脅沒人測過，未測的威脅與沒有測試的發現兩種缺口都看不到它們；
    # 測試產生器與投票的丟棄由下游缺口涵蓋（#406）
    # Items dropped from a reviewer's or the threat model's answer: those findings or threats were never tested, and
    # neither the untested-threats nor the untested-findings gap can see them; drops from test generators and votes
    # are covered by downstream gaps (#406)
    dropped: Counter = Counter()
    for rec in evidence.call_log:
        if rec.dropped_items and rec.kind in _DROP_DISCLOSED_KINDS:
            dropped[rec.agent_id] += rec.dropped_items
    if dropped:
        gap(GapCode.DROPPED_ITEMS, bi(
            "模型回答裡有項目因為不可用（不是物件，或缺少必要欄位）而被丟掉，它們回報的發現或威脅從未被測試",
            "Items were dropped from model answers as unusable (not an object, or missing required fields), so the "
            "findings or threats they reported were never tested"
        ) + ": " + "; ".join(f"{agent}: {n} item(s)" for agent, n in sorted(dropped.items())))
    # 沒有套用跨模型驗證時，下面兩種缺口的發現只是未經驗證的假設，不能稱為「已確認」
    # Without cross-model verification the findings of the next two gaps are unverified hypotheses and must not be
    # called "confirmed"
    kind_zh, kind_en = ("已確認", "confirmed") if review.arbitration_applied else ("未經驗證", "unverified")
    unmodeled_findings = list(review.findings_without_model_tests)
    if unmodeled_findings:
        gap(GapCode.FINDINGS_WITHOUT_MODEL_TESTS, bi(
            f"{len(unmodeled_findings)} 筆{kind_zh}的發現沒有可用的模型產生測試，只由確定性探針涵蓋，而非針對該缺陷的測試",
            f"{len(unmodeled_findings)} {kind_en} finding(s) had no usable model-generated test and were only "
            f"covered by deterministic probes, not by a test targeting the defect"
        ) + f": {', '.join(unmodeled_findings)}")
    unresolved_findings = list(review.unresolved_findings)
    if unresolved_findings:
        gap(GapCode.UNRESOLVED_FINDINGS, bi(
            f"{len(unresolved_findings)} 筆{kind_zh}的發現對不上目標裡的任何符號，所以沒有為它們產生模型測試",
            f"{len(unresolved_findings)} {kind_en} finding(s) did not resolve to any target symbol, so no "
            f"model-generated test was written for them"
        ) + f": {', '.join(unresolved_findings)}")
    integrity_hits = [f for f in evidence.static_findings if f.affects_review_integrity]
    if integrity_hits:
        integrity_rules = ', '.join(sorted({f.rule_id for f in integrity_hits}))
        gap(GapCode.REVIEW_INTEGRITY, bi(
            f"目標中發現 {len(integrity_hits)} 處針對審查者的指示或不可見字元序列（{integrity_rules}）；"
            "以模型為基礎的審查、驗證與威脅建模可能遭到操弄（OWASP LLM01:2026），請人工檢視那些位置",
            f"{len(integrity_hits)} reviewer-directed instruction(s) or invisible-character sequence(s) were found in "
            f"the target ({integrity_rules}); model-based review, verification "
            "and threat modeling may have been manipulated (OWASP LLM01:2026), so review those locations manually"
        ))
    if review.truncated_symbols:
        shown = ", ".join(list(review.truncated_symbols)[:5]) + (" …" if len(review.truncated_symbols) > 5 else "")
        gap(GapCode.TRUNCATED_SYMBOLS, bi(
            f"{len(review.truncated_symbols)} 個符號超過一個審查批次的預算，原始碼在審查提示詞中被截斷，後半段沒有模型審查過：{shown}",
            f"{len(review.truncated_symbols)} symbol(s) exceed one review batch's budget, so their source was truncated "
            f"in the review prompt and no model reviewed the rest: {shown}"
        ))
    if not review.reviewers_configured:
        gap(GapCode.NO_REVIEWERS, bi("沒有設定任何 whitebox_reviewer_* 代理，因此沒有執行白箱模型審查",
                                     "No whitebox_reviewer_* agents are configured, so no white-box model review ran"))
    elif len(review.reviewer_models) < 2:
        # 同一模型的副本意見一致只是一致性，而非交叉佐證（OWASP LLM07:2026）；空序列時不拋 IndexError（#340）
        # Copies of one model agreeing is consistency, not corroboration (OWASP LLM07:2026); empty list never raises IndexError (#340)
        only = review.reviewer_models[0] if review.reviewer_models else "none"
        gap(GapCode.SINGLE_REVIEWER_MODEL, bi(
            f"只設定了一個不同的審查模型（{only}），因此跨模型驗證無法執行；這些發現是未經過濾的單一模型假設",
            f"Only one distinct reviewer model ({only}) is configured, so cross-model verification "
            "could not run; the findings are unfiltered single-model hypotheses"
        ))
    else:
        verifier_aliases = sorted({m for m in review.verifier_models if m and m != UNCONFIGURED_ALIAS})
        if len(verifier_aliases) < 2:
            configured = verifier_aliases[0] if verifier_aliases else "none"
            gap(GapCode.NO_CROSS_VERIFICATION, bi(
                f"設定的獨立驗證模型少於兩個（{configured}），無法對每位審查者執行跨模型驗證；審查發現缺乏獨立佐證",
                f"Fewer than two distinct verifier models are configured ({configured}), so cross-model verification "
                "cannot cover every reviewer; findings lack independent verification",
            ))
        elif not review.arbitration_applied and any(not f.is_simulated for f in review.confirmed_findings):
            gap(GapCode.NO_CROSS_VERIFICATION, bi(
                "跨模型驗證未能產生有效的確認或駁回裁決（全數為 unsure 或無法使用），審查發現仍為未經驗證的假設",
                "Cross-model verification produced no decisive rulings (all unsure or unusable), leaving the review "
                "findings as unverified hypotheses",
            ))
    if not scope.symbols_found:
        gap(GapCode.NO_SYMBOLS, bi("目標中找不到可分析的原始碼符號", "No analyzable source symbols were found in the target"))
    if scope.parse_failures:
        n_fail = len(scope.parse_failures)
        gap(GapCode.PARSE_FAILURES, bi(
            f"{n_fail} 個原始碼檔案無法解析，未納入分析",
            f"{n_fail} source file(s) could not be parsed and were not analyzed"
        ))
    if scope.incomplete_files:
        # 確定性規則在這些檔案上超時或出錯而提前停止：缺的命中不能當成「乾淨」
        # The deterministic rules stopped early on these files (time cap or error): missing hits are not "clean"
        n_inc = len(scope.incomplete_files)
        gap(GapCode.INCOMPLETE_SCAN, bi(
            f"{n_inc} 個原始碼檔案的確定性 AI 安全規則未能完整掃描（逾時或出錯）",
            f"The deterministic AI security rules could not fully scan {n_inc} source file(s) (time cap or error)"
        ))
    if scope.capped_hits:
        # 每檔上限略過的命中沒人看過：在 --baseline 底下，已知命中佔滿上限時，新的命中會被略過而不是被算成新的（#195）
        # Hits dropped by the per-file cap were never looked at: under --baseline, known hits filling the cap leave a
        # new hit dropped instead of counted as new (#195)
        n_dropped = sum(capped.dropped for capped in scope.capped_hits)
        where = ", ".join(f"{os.path.basename(capped.file)} ({capped.rule})" for capped in list(scope.capped_hits)[:5])
        gap(GapCode.STATIC_HITS_CAPPED, bi(
            f"{len(scope.capped_hits)} 組（規則, 檔案）超過每檔命中上限，{n_dropped} 筆確定性規則命中未列出也未評估",
            f"{n_dropped} deterministic rule hit(s) over the per-file cap in {len(scope.capped_hits)} rule/file "
            f"pair(s) were neither listed nor evaluated"
        ) + f": {where}")
    if scope.oversized_files:
        n_big = len(scope.oversized_files)
        gap(GapCode.OVERSIZED_FILES, bi(
            f"{n_big} 個原始碼檔案超過 max_file_bytes（{limits.max_file_bytes}），未納入分析",
            f"{n_big} source file(s) exceed max_file_bytes ({limits.max_file_bytes}) and were not analyzed"
        ) + f": {', '.join(os.path.basename(p) for p in list(scope.oversized_files)[:5])}")
    if scope.unsafe_files:
        gap(GapCode.UNSAFE_FILES_SKIPPED, bi(
            f"{len(scope.unsafe_files)} 個檔案是解析到目標之外的連結或不是一般檔案，沒有讀取也沒有分析",
            f"{len(scope.unsafe_files)} file(s) are links resolving outside the target or are not regular files, "
            "and were neither read nor analyzed"
        ) + f": {', '.join(os.path.basename(p) for p in list(scope.unsafe_files)[:5])}")
    if scope.skipped_files:
        n_skip = len(scope.skipped_files)
        gap(GapCode.MAX_FILES_SKIPPED, bi(
            f"{n_skip} 個原始碼檔案因 max_files 上限（{limits.max_files}）而被略過",
            f"{n_skip} source file(s) were skipped by the max_files limit ({limits.max_files})"
        ))
    if scope.discovered_filtered_count > 0:
        n_disc = scope.discovered_filtered_count
        gap(GapCode.DISCOVERED_SCOPE_FILTERED, bi(
            f"自動發現的設定檔排除了 {n_disc} 個檔案，未納入稽核範圍；若信任該設定檔的範圍，請以 --config 明確指定",
            f"The discovered config excluded {n_disc} file(s) from the audit scope; "
            "pass --config explicitly if that scope is trusted"
        ))
    not_run = len(evidence.tally.whitebox_not_run.all) + len(evidence.tally.blackbox_not_run.all)
    if not_run:
        gap(GapCode.TESTS_NOT_RUN, bi(
            f"{not_run} 個產生的測試發生錯誤、被略過或從未執行；它們涵蓋的邊界在這次執行中仍未驗證",
            f"{not_run} generated test(s) errored, were skipped, or never ran; "
            "the boundaries they cover remain unverified by this run"
        ))
    if missing:
        ranked = list(missing.items())
        shown = ", ".join(f"{name} ({n})" for name, n in ranked[:_MISSING_PACKAGES_SHOWN]) + (
            " …" if len(ranked) > _MISSING_PACKAGES_SHOWN else "")
        n_tests = sum(missing.values())
        gap(GapCode.MISSING_TARGET_PACKAGES, bi(
            f"{n_tests} 個產生的測試因為匯入不到模組而無法執行：{shown}；沙盒裡沒有目標的相依套件。請把它們裝進專案的映像檔"
            "並設定 docker_image（Docker 沙盒），或裝進本機沙盒使用的環境",
            f"{n_tests} generated test(s) could not run because a module could not be imported: {shown}; the sandbox "
            "lacks the target's dependencies. Bake them into a project image and set docker_image (Docker sandbox), "
            "or install them in the environment the local sandbox uses"
        ))
    ran_python = any(t.language == "python" for t in [*ex.wb_tests, *ex.bb_tests])
    if ex.runner_shadows and ran_python:
        shown = ", ".join(ex.runner_shadows[:5]) + (" …" if len(ex.runner_shadows) > 5 else "")
        gap(GapCode.RUNNER_SHADOWED, bi(
            f"目標中有與測試執行器或標準函式庫同名的模組（{shown}），它們可能取代 pytest、它的外掛或它們匯入的標準函式庫模組，"
            "Python 測試結果因此不可信",
            f"The target has modules named like the test runner's or the standard library's ({shown}); they can replace "
            "pytest, its plugins or the standard-library modules they import, so the Python test results cannot be "
            "trusted"
        ))
    if ex.startup_modules_unknown and ran_python:
        gap(GapCode.RUNNER_SHADOWED, bi(
            "執行 Python 測試的直譯器啟動時載入的模組無法列出，頂替它們的目標模組可能沒被回報，Python 測試結果因此不可信",
            "The modules the Python running the tests loads at start-up could not be listed, so a target module "
            "replacing one of them may go unreported and the Python test results cannot be trusted"
        ))
    if ex.import_order.leaks:
        first_by_test: Dict[str, OrderDependentImport] = {}
        for leak in ex.import_order.leaks:
            first_by_test.setdefault(leak.test_id, leak)
        first = list(first_by_test.values())[:5]
        more = " …" if len(first_by_test) > 5 else ""
        shown_zh = "、".join(f"{x.test_id}（經由 {x.entry}，由 {x.added_by} 在"
                            f"{'測試中' if x.added_during == 'test' else '匯入時'}加上）" for x in first) + more
        shown = ", ".join(f"{x.test_id} (via {x.entry}, added by {x.added_by} "
                          f"{'in a test' if x.added_during == 'test' else 'at import'})" for x in first) + more
        gap(GapCode.ORDER_DEPENDENT_IMPORTS, bi(
            f"{len(first_by_test)} 個產生的測試只靠同批次另一個測試加上的 sys.path 路徑才匯入得到模組，"
            f"結果取決於批次的順序：{shown_zh}",
            f"{len(first_by_test)} generated test(s) imported a module only through a sys.path entry another test of "
            f"the batch added, so their results depend on the batch order: {shown}"
        ))
    if ex.import_order.unchecked_modules:
        gap(GapCode.IMPORT_ORDER_UNCHECKED, bi(
            f"{ex.import_order.unchecked_modules} 個 Python 測試模組的 import 記錄不存在或讀不了，無法確認它們的匯入是否依賴"
            "另一個測試加上的 sys.path 路徑",
            f"The import record of {ex.import_order.unchecked_modules} Python test module(s) is missing or could not be read, "
            "so whether their imports depended on another test's sys.path entry is unchecked"
        ))
    mutation_report = ex.mutation_report
    if mutation_report is not None:
        min_score = limits.mutation_min_score
        if mutation_report.skipped_reason and mutation_report.score is None:
            gap(GapCode.MUTATION_NO_CONCLUSION, bi(
                "已要求突變測試但沒有結論，通過的測試是否抓得到行為改變仍未驗證",
                "Mutation testing was requested but has no conclusion, so whether the passing tests catch behaviour changes is unverified"
            ) + f": {mutation_report.skipped_reason}")
        elif mutation_report.score is not None and mutation_report.score < min_score:
            gap(GapCode.MUTATION_BELOW_THRESHOLD, bi(
                f"突變測試分數 {mutation_report.score:.1f}% 低於門檻 {min_score:g}%：{mutation_report.survived} 個存活的變異體表示通過的測試可能抓不到行為改變",
                f"Mutation score {mutation_report.score:.1f}% is below the {min_score:g}% threshold: {mutation_report.survived} surviving mutant(s) "
                "mean the passing tests may not catch behaviour changes"
            ))
        decided = mutation_report.killed + mutation_report.survived
        if mutation_report.score is not None and mutation_report.invalid > decided:
            gap(GapCode.MUTATION_MOSTLY_INVALID, bi(
                f"{mutation_report.total} 個變異體中有 {mutation_report.invalid} 個無效（把程式壞到無法判斷），"
                f"分數 {mutation_report.score:.1f}% 只根據 {decided} 個有結論的變異體",
                f"{mutation_report.invalid} of {mutation_report.total} mutant(s) were invalid (broke the code beyond "
                f"judging), so the {mutation_report.score:.1f}% score rests on only {decided} decided mutant(s)"
            ))
        if mutation_report.truncated:
            gap(GapCode.MUTATION_TRUNCATED, bi(
                f"突變測試只涵蓋 {mutation_report.total} 個變異體（候選 {mutation_report.candidate_sites} 個，受 mutation_max_mutants 限制），分數只是樣本",
                f"Mutation testing covered {mutation_report.total} mutant(s) of {mutation_report.candidate_sites} candidates "
                "(limited by mutation_max_mutants), so the score is a sample"
            ))
    js_tests = [t for t in list(ex.wb_tests) + list(ex.bb_tests) if t.language != "python"]
    # 混合語言的專案裡，白箱測試全都是 JS/TS 時 Python 程式碼沒有任何白箱測試。只看白箱：黑箱的 HTTP 攻擊測試一律用
    # Python 寫，算進來就會把這個缺口遮掉
    # In a mixed-language project whose white-box tests are all JS/TS, the Python code got no white-box test. White-box
    # only: black-box HTTP attack tests are always written in Python, and counting them would mask this gap
    if "Python" in scope.detected_langs and ex.wb_tests and not any(t.language == "python" for t in ex.wb_tests):
        gap(GapCode.PYTHON_NO_TESTS, bi(
            "Python 程式碼沒有任何白箱測試：產生的白箱測試全都是 JS/TS",
            "Python code got no white-box test: every generated white-box test is JS/TS"
        ))
    if "TypeScript/JavaScript" in scope.detected_langs:
        if not js_tests:
            gap(GapCode.JS_NO_TESTS, bi(
                "TypeScript/JavaScript 程式碼只做了靜態審查：沒有為它產生任何 JS/TS 測試",
                "TypeScript/JavaScript code was reviewed statically only: no JS/TS test was generated for it"
            ))
        elif ex.js_runner_problem:
            gap(GapCode.JS_TESTS_NOT_RUN, bi(
                f"已產生 {len(js_tests)} 個 JS/TS 測試但無法執行：{ex.js_runner_problem}；TypeScript/JavaScript 程式碼只做了靜態審查",
                f"{len(js_tests)} JS/TS test(s) were generated but could not run: {ex.js_runner_problem}; "
                "TypeScript/JavaScript code was reviewed statically only"
            ))
        elif ex.ts_problem and any(t.language == "typescript" for t in js_tests):
            gap(GapCode.TS_TESTS_NOT_RUN,
                bi("已產生 TypeScript 測試但未執行", "TypeScript tests were generated but not run")
                + f": {ex.ts_problem}")
    if scope.unsupported_count:
        # 擷取器只支援 Python 與 JS/TS：其他語言的原始碼完全沒有被審查或測試，不能當成「乾淨」
        # The extractor only supports Python and JS/TS: source in other languages was neither reviewed nor
        # tested, so it cannot count as "clean"
        n_uns = scope.unsupported_count
        langs = ", ".join(f"{lang}: {n}" for lang, n in sorted(scope.unsupported_languages.items()))
        gap(GapCode.UNSUPPORTED_LANGUAGES, bi(
            f"{n_uns} 個不支援語言的原始碼檔案（{langs}）未納入分析",
            f"{n_uns} source file(s) in unsupported languages ({langs}) were not analyzed"
        ) + f": {', '.join(os.path.basename(p) for p in list(scope.unsupported_files)[:5])}")
    n_cfg = len(scope.config_files_not_fully_scanned)
    if n_cfg:
        gap(GapCode.CONFIG_FILES_NOT_SCANNED, bi(
            f"{n_cfg} 個設定類檔案未完整做密鑰掃描（超過數量上限、max_file_bytes 或時間上限）",
            f"{n_cfg} configuration-like file(s) were not fully secret-scanned "
            "(file-count cap, max_file_bytes or time cap)"
        ))
    # 不符合嚴格利用判定條件的 FAILED 攻擊測試屬於模糊證據，不可悄悄地從閘門中消失
    # A FAILED attack test that does not match the strict exploit predicate is ambiguous evidence and must not
    # silently disappear from the gate
    unclassified = evidence.tally.unclassified_failures.all
    if unclassified:
        gap(GapCode.UNCLASSIFIED_BLACKBOX_FAILURES, bi(
            f"{len(unclassified)} 個黑箱攻擊測試失敗，但沒有確認的利用分類；證據不明確，需要人工調查",
            f"{len(unclassified)} black-box attack test(s) failed without a confirmed exploit "
            f"classification; the evidence is ambiguous and needs manual investigation"
        ) + f": {', '.join(r.test_id for r in unclassified)}")
    if not ex.wb_results:
        gap(GapCode.NO_WHITEBOX_TESTS, bi("沒有執行任何白箱測試", "No white-box tests were executed"))
    if not evidence.threat_report.threats:
        gap(GapCode.NO_THREATS, bi("威脅建模沒有產生任何威脅，因此黑箱涵蓋範圍未知",
                                   "Threat modeling produced no threats, so black-box coverage is unknown"))
    untested = evidence.tally.untested_threats.all
    if untested:
        gap(GapCode.UNTESTED_THREATS, bi(
            f"{len(untested)} 個已建模的威脅沒有可執行的測試",
            f"{len(untested)} modeled threat(s) have no executable test"
        ) + f": {', '.join(untested)}")
    return gaps


def _missing_packages(ex: ExecutionEvidence) -> Dict[str, int]:
    """每個匯入不到的模組擋下幾個 ERROR 的測試（#372）。Python 報的是第一個找不到的那一段，名稱有點表示上層已經匯入
    成功、只缺子模組（例如映像檔裡的版本太舊），不算缺套件，只留在 tests_not_run 的計數裡。產生的測試模組（`test_vh_*`）
    也不算：那是一個產生的測試 import 另一個，映像檔裝什麼都補不了；目標自己的模組（`target_modules`）也一樣。白箱與黑箱
    的結果都算；多的在前，同數時照結果出現的順序。
    How many ERROR tests each module that could not be imported stopped (#372). Python names the first part it cannot
    find, so a dotted name means the parent imported and only a submodule is missing (an old version in the image, say):
    not a missing package, it stays in tests_not_run's count only. Nor is a generated test module (`test_vh_*`): one
    generated test importing another, which no image can supply; nor is one of the target's own modules
    (`target_modules`). White-box and black-box results both count; most first, ties in the order the results show
    them."""
    counts: "Counter[str]" = Counter()
    own = set(ex.target_modules)
    for r in [*ex.wb_results, *ex.bb_results]:
        found = _MISSING_MODULE_RE.search(r.failure_reason or "") if r.status == TestStatus.ERROR else None
        name = found.group(1) if found else ""
        if name and "." not in name and not name.startswith("test_vh_") and name not in own:
            counts[name] += 1
    return dict(counts.most_common())


def _recommendations(tally: EvidenceTally, threat_report: ThreatModelReport, has_gaps: bool) -> List[str]:
    """由本次執行的證據計數推導出的建議，最緊急者優先；只列新的問題（已知問題另外列一條）。
    Recommendations derived from this run's Evidence tally, most urgent first; only new problems (the Known ones get
    one line of their own)."""
    recs: List[str] = []
    threats_by_id = {t.threat_id: t for t in threat_report.threats}
    for r in tally.breaches.new:
        threat = threats_by_id.get(r.source_ref or "")
        label = f"{threat.threat_id} {threat.title}" if threat else r.test_id
        recs.append(bi(f"修正已確認的資安突破 `{r.test_id}`（{label}）",
                       f"Fix confirmed security breach `{r.test_id}` ({label})") + f": {r.failure_reason}")
    for f in tally.blocking_rule_hits.new:
        location = f"`{os.path.basename(f.file_path)}:{f.line_number}`"
        recs.append(bi(f"修正 `{f.rule_id}` {f.title}，位於 {location}（{f.owasp_mapping}）",
                       f"Fix `{f.rule_id}` {f.title} at {location} ({f.owasp_mapping})") + f": {f.remediation}")
    for r in tally.functional_failures.all:
        recs.append(bi(f"修正黑箱測試 `{r.test_id}` 揭露的功能契約失敗",
                       f"Fix the functional contract failure exposed by black-box test `{r.test_id}`"))
    for r in tally.whitebox_failures.new:
        recs.append(bi(f"修正 `{r.test_id}` 暴露的缺陷（來自 `{r.source_ref or '-'}`）",
                       f"Fix defect exposed by `{r.test_id}` (from `{r.source_ref or '-'}`)") + f": {r.failure_reason}")
    # 強化建議（docs/adr/0001）：說出 NEEDS_FIXES 的原因，也說清楚它不是缺陷 ／ Hardening recommendations
    # (docs/adr/0001): say why the run is NEEDS_FIXES, and that it is not a defect
    for r in tally.hardening_recommendations.new:
        threat = threats_by_id.get(r.source_ref or "")
        label = f"{threat.threat_id} {threat.title}" if threat else r.test_id
        recs.append(bi(f"考慮補強 `{r.test_id}`（{label}）要求的防禦：跨模型驗證認為目標沒有承諾這項防禦，所以它不是資安突破",
                       f"Consider the hardening `{r.test_id}` ({label}) asks for: cross-model verification found it "
                       "demands a defence the target never promised, so it is not a Breach") + f": {r.failure_reason}")
    for r in tally.unclassified_failures.all:
        recs.append(bi(f"調查 `{r.test_id}` 中的黑箱崩潰", f"Investigate black-box crash in `{r.test_id}`") + f": {r.failure_reason}")
    if tally.untested_threats.all:
        recs.append(bi("為未測試的威脅撰寫或合成測試", "Write or synthesize tests for untested threats")
                    + f": {', '.join(tally.untested_threats.all)}")
    if has_gaps:
        recs.append(bi("在信任通過判定之前，先補上上方列出的證據缺口（例如以 `--mode live` 與有效的 API 金鑰執行）。",
                       "Close the evidence gaps listed above (e.g. run with `--mode live` and valid API keys) before trusting a pass verdict."))
    if not recs:
        recs.append(bi("已執行的測試未暴露任何缺陷；請把這些測試留在 CI 中作為回歸防護。",
                       "No defects were exposed by the executed tests; keep these tests in CI as regression guards."))
    return recs
