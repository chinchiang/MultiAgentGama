"""跨執行的發現、突破與靜態命中身分識別，以及 `--baseline` 比較。

逐次執行的 id（``WB-CLA-01``、``THREAT-03``、``BB-TEST-THREAT-03``）會在模型以不同方式為
回答編號時改變，因此只對*新*問題反應的 CI 閘門需要能在重新編號、
表面措辭改寫與無關的行數位移之後仍存活的鍵。這裡的鍵由
相對於受稽核目標的檔案路徑（純字串運算，因此在另一台機器產生的報告
仍可比較）、規則／符號／威脅身分識別，以及模型標題的不分大小寫與標點的
形式組成。它們儲存在 JSON 報告中（``fingerprint`` 欄位），並從缺少這些欄位的
較舊報告重新計算。
Cross-run identity of findings, breaches and static hits, and the `--baseline` comparison.

Per-run ids (``WB-CLA-01``, ``THREAT-03``, ``BB-TEST-THREAT-03``) change whenever a model numbers its
answers differently, so a CI gate that must react only to *new* problems needs keys that survive
re-numbering, cosmetic rewording and unrelated line shifts. The keys here are built from the
file path relative to the audited target (a string operation, so a report produced on another
machine still compares), the rule / symbol / threat identity and a case- and punctuation-insensitive
form of the model's title. They are stored in the JSON report (``fingerprint`` fields) and recomputed
from older reports that lack them.
"""
import json
import os
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional

from pydantic import BaseModel, Field, field_validator

from vibeharness.core.i18n import bi
# 鍵與其組成（正規化、位置、雜湊）在 core/identity.py；以舊名稱重新匯出
# The keys and their parts (normalization, location, hash) live in core/identity.py; re-exported under the old names
from vibeharness.core.identity import (  # noqa: F401
    breach_key, finding_key, fingerprint, key_text, normalize, probe_key, static_key, target_relative,
    whitebox_failure_key,
)
from vibeharness.core.models import (
    ReviewFinding, StaticFinding, TestExecutionResult, TestStatus, ThreatItem,
)

TOOL_NAME = "vibeharness-mas"


class Baseline(BaseModel):
    """從先前 JSON 報告載入的鍵，每個鍵記著它在那份報告裡出現幾次：K 筆已知問題最多抵掉 K 筆同指紋的項目，
    第 K+1 筆算新問題（有些指紋不含行號，例如 VH-AI-007，一筆舊命中過去能壓下同檔任意多筆新命中）。
    給集合或 list 時每次出現算一筆。
    The keys loaded from a previous JSON report, each with how often it appeared there: K known problems offset at
    most K items of that fingerprint, and a (K+1)-th counts as new (some fingerprints carry no line number, e.g.
    VH-AI-007, so one old hit used to suppress any number of new hits in the same file). A set or list counts each
    occurrence once."""
    path: str
    generated_at: Optional[str] = None
    static: Dict[str, int] = Field(default_factory=dict)
    findings: Dict[str, int] = Field(default_factory=dict)
    breaches: Dict[str, int] = Field(default_factory=dict)
    hardening: Dict[str, int] = Field(default_factory=dict)

    @field_validator("static", "findings", "breaches", "hardening", mode="before")
    @classmethod
    def _counts(cls, value: Any) -> Any:
        if isinstance(value, (set, frozenset, list, tuple)):
            return dict(Counter(value))
        return value

    @property
    def size(self) -> int:
        return (sum(self.static.values()) + sum(self.findings.values())
                + sum(self.breaches.values()) + sum(self.hardening.values()))

    @staticmethod
    def add(counts: Dict[str, int], key: str) -> None:
        """在 `counts` 記下 `key` 又出現一次 ／ Records one more occurrence of `key` in `counts`."""
        counts[key] = counts.get(key, 0) + 1


def _dicts(value: Any) -> List[Dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _keys_from_report(payload: Dict[str, Any]) -> Baseline:
    """報告的鍵：儲存的 ``fingerprint`` 欄位，或對於這些欄位出現之前（0.3.0）寫出的報告，
    由各欄位重新計算出的相同鍵。
    Keys of a report: the stored ``fingerprint`` fields, or the same keys recomputed from the
    fields for reports written before they existed (0.3.0)."""
    target = str(payload.get("target_path") or "")
    raw_summary = payload.get("summary")
    summary: Dict[str, Any] = raw_summary if isinstance(raw_summary, dict) else {}
    run = summary.get("run")
    baseline = Baseline(path="", generated_at=run.get("generated_at") if isinstance(run, dict) else None)
    for item in _dicts(summary.get("static_findings")):
        key = item.get("fingerprint")
        if not isinstance(key, str):
            try:
                key = static_key(StaticFinding(**item), target)
            except Exception:
                continue
        Baseline.add(baseline.static, key)
    # 已確認的發現本身不會決定判定，只有「其測試失敗」才會：所以只有 FAILED 的白箱結果（經其發現識別）
    # 進基準線；上次通過（防線守住）的發現這次失敗就是新問題，不能被壓下
    # A confirmed finding never decides the verdict on its own, only a FAILED test for it does: so only FAILED
    # white-box results (keyed by their finding) seed the baseline; a finding whose test passed last time and
    # fails now is a new problem and must not be suppressed
    debate = (payload.get("whitebox") or {}).get("debate") if isinstance(payload.get("whitebox"), dict) else {}
    # 較舊的報告只在 debate／threat_model 層級標 is_simulated：項目本身沒有該欄位時才補上（有的話以項目為準，
    # 混合執行裡 live 的項目不會被誤標），重算的 key 才與這一輪一致
    # Older reports flag is_simulated only at the debate / threat_model level: it is propagated only to items that
    # lack the field (an item's own flag wins, so live items of a mixed run are never mis-flagged), so the recomputed
    # keys match this run's
    debate_simulated = bool(isinstance(debate, dict) and debate.get("is_simulated"))
    findings_by_id: Dict[str, ReviewFinding] = {}
    for item in _dicts((debate or {}).get("confirmed_findings")):
        try:
            finding = ReviewFinding(**item)
        except Exception:
            continue
        if debate_simulated and "is_simulated" not in item:
            finding.is_simulated = True
        findings_by_id[finding.finding_id] = finding
    whitebox = payload.get("whitebox") if isinstance(payload.get("whitebox"), dict) else {}
    for item in _dicts((whitebox or {}).get("test_results")):
        # 先問狀態：舊報告的項目可能解析不成 model，但帶著指紋時仍算已知，所以只用狀態建一個不驗證的探測物件
        # Ask the status first: an item of an older report may not parse into the model yet still counts as known
        # through its fingerprint, so an unvalidated probe built from the status alone answers the predicate
        if not TestExecutionResult.model_construct(status=item.get("status")).is_failure:
            continue
        key = item.get("fingerprint")
        if not isinstance(key, str):
            # 這裡建的結果不遮蔽機密（attribution._result 會遮蔽）：它只用來算指紋，用完就丟，不會進報告、SARIF 或提示；
            # 指紋（breach_key、finding_key、probe_key）也不讀任何輸出欄位，遮不遮蔽結果都一樣（GHSA-9h3c-796f-7xmr）。
            # The results built here are not redacted (attribution._result redacts): they only compute a fingerprint
            # and are dropped, never reaching a report, the SARIF or a prompt; no fingerprint (breach_key,
            # finding_key, probe_key) reads an output field, so redacting would change nothing (GHSA-9h3c-796f-7xmr).
            try:
                result = TestExecutionResult(**item)
            except Exception:
                continue
            key = whitebox_failure_key(result, findings_by_id.get(result.source_ref or ""), target)
        if key:
            Baseline.add(baseline.findings, key)
    threats: Dict[str, ThreatItem] = {}
    threat_model = payload.get("threat_model") if isinstance(payload.get("threat_model"), dict) else {}
    model_simulated = bool((threat_model or {}).get("is_simulated"))
    for item in _dicts((threat_model or {}).get("threats")):
        try:
            threat = ThreatItem(**item)
        except Exception:
            continue
        if model_simulated and "is_simulated" not in item:
            threat.is_simulated = True
        threats[threat.threat_id] = threat
    # 資安突破與強化建議分開計數（#285）：基準裡的資安突破可抵扣未來的資安突破或降級後的強化建議，
    # 但基準裡的強化建議只能抵扣強化建議，絕不能壓下惡化成資安突破的新問題
    # Breaches and Hardening recommendations are counted separately (#285): a Baseline Breach may offset a future
    # Breach or downgraded Hardening recommendation, but a Baseline Hardening entry only offsets Hardening and never
    # suppresses an escalated Breach
    for item in _dicts(payload.get("blackbox_test_results")):
        # 只有明確的失敗分類可以抵扣新問題。 ／ Only unambiguous failed outcomes can offset new problems.
        if item.get("status") != TestStatus.FAILED:
            continue
        is_breach = item.get("is_security_exploit_confirmed", False)
        is_hardening = item.get("is_hardening_recommendation", False)
        if type(is_breach) is not bool or type(is_hardening) is not bool or is_breach == is_hardening:
            continue
        key = item.get("fingerprint")
        if not isinstance(key, str):
            # 不遮蔽的原因同上方白箱結果 ／ Not redacted, for the reason given at the white-box results above
            try:
                result = TestExecutionResult(**item)
            except Exception:
                continue
            key = breach_key(result, threats.get(result.source_ref or ""))
        Baseline.add(baseline.breaches if is_breach else baseline.hardening, key)
    return baseline


def load_baseline(path: str) -> Baseline:
    """讀取先前的 JSON 報告。部分報告（由當掉的執行寫出）或來自
    其他工具的檔案會被拒絕：與不完整的發現集合比較會隱藏新的發現。
    Reads a previous JSON report. A partial report (written by a crashed run) or a file from
    another tool is refused: comparing against an incomplete set of findings would hide new ones."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            payload = json.load(f)
    except OSError as e:
        raise ValueError(bi(f"基準 {path!r} 無法讀取", f"baseline {path!r} cannot be read") + f": {e}") from e
    except ValueError as e:
        raise ValueError(bi(f"基準 {path!r} 不是有效的 JSON", f"baseline {path!r} is not valid JSON") + f": {e}") from e
    if not isinstance(payload, dict) or payload.get("tool") != TOOL_NAME:
        raise ValueError(bi(f"基準 {path!r} 不是 VibeHarness 的 JSON 報告（需要 --format json 的輸出）",
                            f"baseline {path!r} is not a VibeHarness JSON report (expected --format json output)"))
    if payload.get("partial"):
        raise ValueError(bi(f"基準 {path!r} 是崩潰執行留下的部分報告；請使用完整的 JSON 報告",
                            f"baseline {path!r} is a partial report from a crashed run; use a complete JSON report"))
    baseline = _keys_from_report(payload)
    baseline.path = os.path.abspath(path)
    return baseline


def annotate_report_payload(
    payload: Dict[str, Any],
    target_path: str,
    static_findings: Iterable[StaticFinding],
    confirmed_findings: Iterable[ReviewFinding],
    whitebox_results: Iterable[TestExecutionResult],
    blackbox_results: Iterable[TestExecutionResult],
    threats: Iterable[ThreatItem],
) -> Dict[str, Any]:
    """為 JSON 報告的靜態命中、確認發現、失敗的白箱結果、確認突破與強化建議就地加上跨執行 ``fingerprint`` 欄位，
    並回傳 payload。結構描述版本（schema_version）保持不變。
    Adds cross-run ``fingerprint`` fields in place to the JSON report's static hits, confirmed findings, failed
    white-box results, confirmed breaches and Hardening recommendations, and returns the payload. The schema version
    is unchanged."""
    for item, sf in zip(_dicts(payload["summary"].get("static_findings")), list(static_findings), strict=True):
        item["fingerprint"] = static_key(sf, target_path)
    confirmed = list(confirmed_findings)
    for item, f in zip(_dicts(payload["whitebox"]["debate"].get("confirmed_findings")), confirmed, strict=True):
        item["fingerprint"] = finding_key(f, target_path)
    findings_by_id = {f.finding_id: f for f in confirmed}
    for item, r in zip(_dicts(payload["whitebox"].get("test_results")), list(whitebox_results), strict=True):
        if r.is_failure:
            key = whitebox_failure_key(r, findings_by_id.get(r.source_ref or ""), target_path)
            if key:
                item["fingerprint"] = key
    threats_by_id = {t.threat_id: t for t in threats}
    for item, r in zip(_dicts(payload.get("blackbox_test_results")), list(blackbox_results), strict=True):
        if r.blackbox_failure_kind is not None:
            item["fingerprint"] = breach_key(r, threats_by_id.get(r.source_ref or ""))
    return payload

