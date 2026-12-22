---
status: accepted
---

# 強化建議最多只降到 NEEDS_FIXES ／ A Hardening recommendation goes no lower than NEEDS_FIXES

黑箱測試以測試自己的斷言失敗時，原本一律算資安突破（Breach），判定成為 `BLOCKED_CRITICAL_RISK`；但攻擊合成也會寫出要求「目標沒有承諾的防禦」的測試（稽核紀錄、分頁上限、上游已負責的身分驗證），2026-11-28 對 `scratch/live/target2` 的真實模型執行裡，9 個 Breach 中有 3 個是這種。我們決定：這種失敗在跨模型確認後改記為強化建議（Hardening recommendation），不算 Breach，但判定結果仍至少是 `NEEDS_FIXES`，絕不會因此成為 `READY_TO_SHIP`。

When a black-box test failed on its own assertion it always counted as a Breach and made the Verdict `BLOCKED_CRITICAL_RISK`; but attack synthesis also writes tests that demand a defence the target never promised (an audit trail, a page-size cap, identity checks the caller is documented to do), and in the live run on `scratch/live/target2` on 2026-11-28, 3 of the 9 Breaches were of that kind. We decided that such a failure, once cross-model verification agrees, is recorded as a Hardening recommendation: not a Breach, but it still keeps the Verdict at `NEEDS_FIXES` or worse, never `READY_TO_SHIP`.

## 為什麼這樣不違反「只有已執行的證據決定判定」 ／ Why this keeps "only Executed evidence decides the Verdict"

CODING_STANDARDS 第 2 條不許模型的回答直接改變判定。這裡模型的投票只決定一個已執行、已失敗的測試落在哪一個不能放行的類別：最好的情況是 `NEEDS_FIXES`，和白箱測試 FAILED 同一級；它永遠不能讓判定變寬鬆到 `READY_TO_SHIP`。目標程式碼裡的提示注入能做到的最壞情況，是把一個真的攻擊從 `BLOCKED_CRITICAL_RISK` 降到 `NEEDS_FIXES`，執行仍然失敗、CI 仍然非 0。

CODING_STANDARDS rule 2 forbids a model answer from changing the Verdict directly. Here the models' votes only decide which non-passing category an executed, failed test falls into: at best `NEEDS_FIXES`, the level of a FAILED white-box test; they can never loosen the Verdict to `READY_TO_SHIP`. The worst a prompt injection in the target can achieve is to move a real exploit from `BLOCKED_CRITICAL_RISK` to `NEEDS_FIXES`; the run still fails and CI still exits non-zero.

## 降級的條件 ／ What a demotion takes

分類、投票與過半數規則在 #230 實作；確定性的底線在 #231 實作，fail closed 的各種情況（無效的回答、預算用盡、模擬票、只剩寫測試的模型）也在 #231 補上測試。 ／ Classification, the votes and the strict-majority rule are built in #230; the deterministic floor is built in #231, which also tests the fail-closed cases (unusable answers, an exhausted budget, simulated votes, only the test's own model left).

- 只在測試失敗之後分類，只看本來會算 Breach 的那些。 ／ Classification happens only after a test failed, and only for the ones that would be a Breach.
- 驗證者沿用 `whitebox_verifier_*`，排除 `blackbox_test_synthesizer` 與 `blackbox_threat_modeler` 設定的模型（寫出那些測試與建出威脅模型的模型，#284）；被問到的驗證者過半數回答「目標沒有承諾這個防禦」才降級。平手、`unsure`、拒絕都維持 Breach。 ／ The verifiers are the `whitebox_verifier_*` agents minus the models configured for `blackbox_test_synthesizer` and `blackbox_threat_modeler` (the models that wrote the tests and threat model, #284); a strict majority of those asked must answer "the target never promised this defence". A tie, `unsure` or a refusal keeps the Breach.
- 「承諾」只看目標自己的程式碼、docstring 與型別註記，不看 README 或外部文件。 ／ "Promised" is judged from the target's own code, docstrings and type hints only, not its README or outside documents.
  - ADR 0003 加上操作者以 `global.trust_boundary_docs` 指定的宣告文件，引文須經確定性檢查。 ／ ADR 0003 adds the declaration documents the operator names in `global.trust_boundary_docs`, with quotes checked deterministically.
- 確定性的底線：威脅的 STRIDE 分類是權限提升、資訊外洩或仿冒（Spoofing），或 `owasp_mapping`／`atlas_mapping`／`title` 含 `injection`、`sqli`、`access control`、`authorization`、`authentication`、`BOLA`、`BFLA`、`BOPLA`、`IDOR`、`SSRF`、`XSS`、`path traversal`、`deserialization`、`RCE`、`CSRF`、`XXE`、`SSTI`、`mass assignment` 或高危 OWASP 代碼前綴（`api1:`、`api3:`、`api5:`、`api7:`、`a01:`、`a03:`、`a07:`、`a08:`、`a10:`、`llm01:`、`llm02:`、`llm04:`、`llm05:`、`llm06:`、`llm10:`，不分大小寫）時，不送去分類、不投票，維持 Breach（#231、#284、#322、#340）。 ／ A deterministic floor: a threat whose STRIDE category is Elevation of Privilege, Information Disclosure or Spoofing, or whose `owasp_mapping`, `atlas_mapping` or `title` holds `injection`, `sqli`, `access control`, `authorization`, `authentication`, `BOLA`, `BFLA`, `BOPLA`, `IDOR`, `SSRF`, `XSS`, `path traversal`, `deserialization`, `RCE`, `CSRF`, `XXE`, `SSTI`, `mass assignment` or critical OWASP ID prefixes (`api1:`, `api3:`, `api5:`, `api7:`, `a01:`, `a03:`, `a07:`, `a08:`, `a10:`, `llm01:`, `llm02:`, `llm04:`, `llm05:`, `llm06:`, `llm10:`, any case), is never sent to classification and stays a Breach (#231, #284, #322, #340).
  - ADR 0003：底線威脅可以「攻擊者模型不成立」為由降級，但須被問到的驗證者至少 2 位、全數以這個依據投 `hardening`，且引文都驗證通過。 ／ ADR 0003: a floor threat may be demoted on the ground that its attacker model does not hold, but only when at least 2 verifiers are asked and every one votes `hardening` on that ground with a quote that passes the check.
- 無法完成驗證（呼叫當掉或無效、預算用盡、mock 或模擬、沒有驗證者、驗證者只剩寫測試的模型、找不到對應的威脅）就維持 Breach（fail closed）。live 模式下預算用盡或供應商錯誤照原本的設計中止整次執行。 ／ When verification cannot complete (a crashed or invalid call, an exhausted budget, mock or simulated mode, no verifier configured, only the test's own model left as verifier, a threat that cannot be found) the Breach stays (fail closed). In live mode an exhausted budget or a provider error aborts the run, as before.

## 已知限制 ／ Known limits

- 底線的規則是確定性的，但它讀的 `stride_category` 與 `owasp_mapping` 是威脅建模的模型寫的；目標裡的提示注入若讓模型把注入類的威脅標成別的類別，底線就擋不住，只剩過半數與 `NEEDS_FIXES` 的上限把關。 ／ The floor's rule is deterministic, but the `stride_category` and `owasp_mapping` it reads are written by the threat-modeling model; a prompt injection in the target that gets an injection threat labelled as something else gets past the floor, leaving only the strict majority and the `NEEDS_FIXES` limit.
- `owasp_mapping` 是選填的：只歸在 Tampering、又沒寫 mapping 的 SQL 注入不在底線上；`Access-Control`、`CWE-89` 這類寫法也比對不到。 ／ `owasp_mapping` is optional: an SQL injection filed under Tampering with no mapping is not on the floor, and spellings such as `Access-Control` or `CWE-89` do not match.
- 關鍵字比對會誤中（例如 `dependency injection`），方向是保守的：只會讓結果維持 Breach。 ／ Keyword matching can over-match (`dependency injection`, say), on the safe side: it only keeps a Breach.

## 考慮過的其他做法 ／ Considered options

- 維持現狀，所有失敗都算 Breach：最保守，但規格沒要求的強化項目會讓判定被誤擋成 `BLOCKED_CRITICAL_RISK`。 ／ Keep every failure a Breach: safest, but hardening the target never promised blocks the Verdict as `BLOCKED_CRITICAL_RISK`.
- 只用確定性規則分類（例如依 STRIDE 類別）：太粗，target2 的 THREAT-07 被分在 DoS，卻是未處理例外外洩的真缺陷。 ／ Classify by deterministic rules alone (by STRIDE category, say): too coarse; target2's THREAT-07 was filed under DoS yet was a real defect, an unhandled exception leaking out.
- 強化建議完全不影響判定：模型的回答會直接讓判定放行，也替提示注入開了路。 ／ Let a Hardening recommendation not affect the Verdict at all: a model answer would then pass the Verdict outright, and it opens a path for prompt injection.

## 分類不明時的降級規則 ／ Unrecognized categories (#445)

STRIDE 類別缺漏或無法辨識時仍以 Tampering 顯示，降級時套用嚴格底線。合併重複威脅時保留此限制。EoP、Privilege Escalation 和 Info Disclosure 會對應到標準類別。分類失敗不應降低驗證要求。

Missing or unrecognized STRIDE labels still display as Tampering. They require the stricter demotion rule, including after duplicate threats merge. EoP, Privilege Escalation and Info Disclosure map to their standard categories. Failure to parse a label must preserve the higher burden of evidence.
