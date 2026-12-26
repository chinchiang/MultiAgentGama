"""證據計數（GLOSSARY：Evidence tally）：一次執行裡決定判定結果的項目，依種類只算一次，每一種都分成全部、新的與已知問題。
品質閘門與 summary 讀一次執行的完整計數；console 在第 3、5 階段讀只含當時結果的部分計數。
The Evidence tally (GLOSSARY): what decides one run's Verdict, counted once by kind, each kind split into all, new and
Known problems. The Quality Gate and the summary read the run's full tally; the console reads partial tallies of the
results available in phases 3 and 5."""
import os
from dataclasses import dataclass
from typing import Callable, Dict, Generic, List, Optional, Sequence, Tuple, TypedDict, TypeVar

from vibeharness.core.baseline import Baseline
from vibeharness.core.identity import breach_key, static_key, whitebox_failure_key
from vibeharness.core.models import (
    BaselineSuppressedItem, FindingSeverity, GeneratedTest, KnownProblemKind, ReviewFinding, StaticFinding,
    TestExecutionResult, ThreatItem, unique_test_ids,
)

T = TypeVar("T")
# 這些嚴重度的確定性規則命中會阻擋 ／ Deterministic rule hits of these severities block
_BLOCKING_SEVERITIES = (FindingSeverity.CRITICAL, FindingSeverity.HIGH)


@dataclass(frozen=True)
class Split(Generic[T]):
    """一種計數的三份清單，都保持輸入時的順序：全部、新的（決定判定結果）、已知問題（沒有基準時是空的）。
    One kind's three lists, each in input order: all, new (these decide the Verdict) and Known problems (empty without
    a Baseline)."""
    all: Tuple[T, ...]
    new: Tuple[T, ...]
    known: Tuple[T, ...]


class _SummaryFields(TypedDict):
    """證據計數在報告摘要中的欄位。 ／ Report summary fields supplied by the Evidence tally."""
    whitebox_tests_failed: int
    new_whitebox_tests_failed: int
    whitebox_tests_not_run: int
    blackbox_security_breaches: int
    new_blackbox_security_breaches: int
    blackbox_hardening_recommendations: int
    new_blackbox_hardening_recommendations: int
    blackbox_functional_failures: int
    blackbox_tests_failed: int
    blackbox_tests_not_run: int
    untested_threat_ids: List[str]
    blocking_rule_hits: int
    new_blocking_rule_hits: int
    baseline_suppressed: List[BaselineSuppressedItem]


@dataclass(frozen=True)
class EvidenceTally:
    """一次執行的證據計數。
    One run's Evidence tally."""
    breaches: Split[TestExecutionResult]
    hardening_recommendations: Split[TestExecutionResult]
    whitebox_failures: Split[TestExecutionResult]
    functional_failures: Split[TestExecutionResult]
    unclassified_failures: Split[TestExecutionResult]
    whitebox_not_run: Split[TestExecutionResult]
    blackbox_not_run: Split[TestExecutionResult]
    blocking_rule_hits: Split[StaticFinding]
    untested_threats: Split[str]  # 威脅 id ／ threat ids
    # 報告列出的已知問題（規則命中、白箱失敗、資安突破、強化建議）
    # The Known problems as the reports list them (rule hits, white-box failures, Breaches, Hardening recommendations)
    known_problems: Tuple[BaselineSuppressedItem, ...] = ()

    def summary_fields(self) -> _SummaryFields:
        """報告保留全部項目，只有 new_ 欄位排除基準中已有的問題。
        Keep totals intact and exclude known problems only from new_ counts."""
        return _SummaryFields(
            whitebox_tests_failed=len(self.whitebox_failures.all),
            new_whitebox_tests_failed=len(self.whitebox_failures.new),
            whitebox_tests_not_run=len(self.whitebox_not_run.all),
            blackbox_security_breaches=len(self.breaches.all),
            new_blackbox_security_breaches=len(self.breaches.new),
            blackbox_hardening_recommendations=len(self.hardening_recommendations.all),
            new_blackbox_hardening_recommendations=len(self.hardening_recommendations.new),
            blackbox_functional_failures=len(self.functional_failures.all),
            blackbox_tests_failed=len(self.unclassified_failures.all),
            blackbox_tests_not_run=len(self.blackbox_not_run.all),
            untested_threat_ids=list(self.untested_threats.all),
            blocking_rule_hits=len(self.blocking_rule_hits.all),
            new_blocking_rule_hits=len(self.blocking_rule_hits.new),
            baseline_suppressed=list(self.known_problems),
        )


@dataclass(frozen=True)
class _BaselineSplit:
    """依基準線分開的四種 blocking 證據，加上報告列出的已知問題；欄位與 `EvidenceTally` 的同名欄位相同。
    The four kinds of blocking evidence split against the Baseline, plus the Known problems as the reports list them;
    the fields are the `EvidenceTally` fields of the same name."""
    blocking_rule_hits: Split[StaticFinding]
    whitebox_failures: Split[TestExecutionResult]
    breaches: Split[TestExecutionResult]
    hardening_recommendations: Split[TestExecutionResult]
    known_problems: Tuple[BaselineSuppressedItem, ...]


def _unsplit(items: Sequence[T]) -> Split[T]:
    # 基準不記錄這一種（或沒有基準）：全部都是新的 ／ The Baseline does not record this kind (or no Baseline): all of it is new
    return Split(all=tuple(items), new=tuple(items), known=())


def _partition(
    items: Sequence[T],
    remaining: Dict[str, int],
    kind: KnownProblemKind,
    describe: Callable[[T], Tuple[Optional[str], str, str]],
    suppressed: List[BaselineSuppressedItem],
) -> Split[T]:
    """依基準鍵還剩下的次數將一組證據拆成 `Split(all, new, known)`，並將命中的已知項目加入 `suppressed`。每抵掉一筆，
    `remaining` 裡那個鍵就減一（就地修改），用完之後同指紋的項目算新的；共用同一份 `remaining` 的幾種證據一起用這些次數。
    Partitions `items` into `Split(all, new, known)` against the counts left in `remaining`, appending matched items
    to `suppressed`. Each match uses up one occurrence of its key in `remaining` (changed in place); once used up,
    later items with that fingerprint are new. Kinds sharing one `remaining` draw on the same counts."""
    new_items: List[T] = []
    known_items: List[T] = []
    for item in items:
        key, item_id, title = describe(item)
        if key is not None and remaining.get(key, 0) > 0:
            remaining[key] -= 1
            known_items.append(item)
            suppressed.append(BaselineSuppressedItem(kind=kind, id=item_id, title=title, fingerprint=key))
        else:
            new_items.append(item)
    return Split(all=tuple(items), new=tuple(new_items), known=tuple(known_items))


def _split_blocking(
    baseline: Baseline,
    target_dir: str,
    blocking: Sequence[StaticFinding],
    wb_failures: Sequence[TestExecutionResult],
    confirmed_findings: Sequence[ReviewFinding],
    breaches: Sequence[TestExecutionResult],
    hardening: Sequence[TestExecutionResult],
    threats: Sequence[ThreatItem],
) -> _BaselineSplit:
    """依基準線一次分開規則命中、白箱失敗、資安突破與強化建議的新舊項目，並建出已知問題清單。資安突破與強化建議共用
    同一個發現身分（`breach_key`）與基準裡的次數（#232），規則寫在抵扣它們的地方。
    Splits blocking rule hits, white-box failures, Breaches and Hardening recommendations into new and known against
    the Baseline in one pass, and builds the Known problems list. Breaches and Hardening recommendations share one
    Finding identity (`breach_key`) and the Baseline's counts (#232); the rule is stated where they are offset."""
    suppressed: List[BaselineSuppressedItem] = []
    findings_by_id: Dict[str, ReviewFinding] = {f.finding_id: f for f in confirmed_findings}
    threats_by_id: Dict[str, ThreatItem] = {t.threat_id: t for t in threats}

    def _wb_desc(r: TestExecutionResult) -> Tuple[Optional[str], str, str]:
        finding = findings_by_id.get(r.source_ref or "")
        title = finding.title if finding else (r.failure_reason or r.test_id)
        return whitebox_failure_key(r, finding, target_dir), r.test_id, title

    def _bb_desc(r: TestExecutionResult) -> Tuple[Optional[str], str, str]:
        threat = threats_by_id.get(r.source_ref or "")
        return breach_key(r, threat), r.test_id, (threat.title if threat else r.test_id)

    blocking_rule_hits_split = _partition(
        blocking, dict(baseline.static), KnownProblemKind.STATIC,
        lambda sf: (static_key(sf, target_dir), f"{sf.rule_id}@{os.path.basename(sf.file_path)}:{sf.line_number}",
                    sf.title),
        suppressed)
    whitebox_failures_split = _partition(wb_failures, dict(baseline.findings), KnownProblemKind.WHITEBOX_FAILURE,
                                         _wb_desc, suppressed)
    # 資安突破只能由基準裡的資安突破抵扣，絕不能被強化建議壓下（#285）；強化建議可由基準裡剩下的資安突破次數
    # 加上基準裡的強化建議次數抵扣，因此基準裡的一筆資安突破仍最多抵掉兩種合起來的一筆（#232）
    # Breaches draw only on Baseline Breaches and are never suppressed by Hardening entries (#285); Hardening
    # recommendations draw on any remaining Baseline Breach counts plus Baseline Hardening counts, so one Baseline
    # Breach still offsets at most one of the two together (#232)
    breach_keys = dict(baseline.breaches)
    breaches_split = _partition(breaches, breach_keys, KnownProblemKind.BREACH, _bb_desc, suppressed)
    hardening_keys = dict(breach_keys)
    for k, count in baseline.hardening.items():
        hardening_keys[k] = hardening_keys.get(k, 0) + count
    hardening_split = _partition(hardening, hardening_keys, KnownProblemKind.HARDENING_RECOMMENDATION, _bb_desc,
                                 suppressed)
    return _BaselineSplit(blocking_rule_hits=blocking_rule_hits_split, whitebox_failures=whitebox_failures_split,
                          breaches=breaches_split, hardening_recommendations=hardening_split,
                          known_problems=tuple(suppressed))


def tally_evidence(*, wb_results: Sequence[TestExecutionResult] = (),
                   bb_results: Sequence[TestExecutionResult] = (),
                   static_findings: Sequence[StaticFinding] = (),
                   bb_tests: Sequence[GeneratedTest] = (),
                   threats: Sequence[ThreatItem] = (),
                   confirmed_findings: Sequence[ReviewFinding] = (),
                   target_dir: str = "",
                   baseline: Optional[Baseline] = None) -> EvidenceTally:
    """由目前已有的結果建出證據計數；沒傳入的結果當作還沒有。
    Build the Evidence tally from the results available so far; results not passed in count as not there yet."""
    breaches = [r for r in bb_results if r.blackbox_failure_kind is KnownProblemKind.BREACH]
    hardening = [r for r in bb_results if r.blackbox_failure_kind is KnownProblemKind.HARDENING_RECOMMENDATION]
    wb_failures = [r for r in wb_results if r.is_failure]
    blocking = [f for f in static_findings if f.severity in _BLOCKING_SEVERITIES]
    draft_refs = dict(zip(unique_test_ids(bb_tests), (t.source_ref for t in bb_tests), strict=True))
    tested_threat_ids = {r.source_ref or draft_refs.get(r.test_id) for r in bb_results if not r.is_not_run}
    if baseline is None:
        split = _BaselineSplit(blocking_rule_hits=_unsplit(blocking), whitebox_failures=_unsplit(wb_failures),
                               breaches=_unsplit(breaches), hardening_recommendations=_unsplit(hardening),
                               known_problems=())
    else:
        split = _split_blocking(baseline, target_dir, blocking, wb_failures, confirmed_findings, breaches, hardening,
                                threats)
    return EvidenceTally(
        breaches=split.breaches,
        hardening_recommendations=split.hardening_recommendations,
        whitebox_failures=split.whitebox_failures,
        functional_failures=_unsplit([r for r in bb_results if r.is_blackbox_functional_failure]),
        unclassified_failures=_unsplit([r for r in bb_results if r.is_unclassified_failure]),
        whitebox_not_run=_unsplit([r for r in wb_results if r.is_not_run]),
        blackbox_not_run=_unsplit([r for r in bb_results if r.is_not_run]),
        blocking_rule_hits=split.blocking_rule_hits,
        untested_threats=_unsplit([t.threat_id for t in threats if t.threat_id not in tested_threat_ids]),
        known_problems=split.known_problems,
    )
