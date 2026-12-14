---
status: accepted
---

# 攻擊者模型不成立的失敗也是強化建議；底線威脅要全數同意 ／ A failure whose attacker model does not hold is a Hardening recommendation too; floor threats need every verifier

黑箱測試以自己的斷言失敗時算資安突破（Breach），除非驗證者過半數認為它要求的是目標沒有承諾的防禦（ADR 0001）；落在確定性底線上的威脅不送去分類。2026-12-14 對 MultiAgentZeta 的 `toolkit/tools/` 做的真實模型執行有 18 個 Breach，PoC 在隔離容器裡全部重現，但逐一對照目標的程式碼、docstring 與規格後，沒有一個是真的弱點：攻擊測試把攻擊者放在目標宣告的邊界內側（同一個本機使用者、repo 自己的檔案、操作者的控制區、CI runner），斷言失敗卻沒有越過任何邊界。其中 10 個在底線上，驗證者從沒被問到（#431）。我們決定：測試假設的攻擊者若不成立，失敗改記為強化建議；底線威脅也可以因此降級，但只有被問到的驗證者全數同意、附上驗證過的引文時才行。

A black-box test that failed on its own assertion counts as a Breach unless a strict majority of the verifiers finds it demands a defence the target never promised (ADR 0001); threats on the deterministic floor are never sent to classification. A live run on MultiAgentZeta's `toolkit/tools/` on 2026-12-14 produced 18 Breaches; every PoC reproduced in an isolated container, yet checked against the target's code, docstrings and specification none was a real vulnerability: the attack tests placed the attacker on the inner side of a boundary the target declares (the same local user, the repository's own files, the operator's control directory, the CI runner), so the assertion failed but nothing crossed a boundary. Ten of them were on the floor, so no verifier was ever asked (#431). We decided that a failure whose assumed attacker does not hold is recorded as a Hardening recommendation, and that floor threats may be demoted on that ground too, but only when every verifier asked agrees and backs its vote with a verified quote.

## 決定 ／ Decision

- **歸類**：攻擊者模型不成立的失敗沿用強化建議，判定結果仍至少是 `NEEDS_FIXES`，不新增判定類別；報告對每一筆寫出測試假設的攻擊者與降級的理由。 ／ **Classification**: a failure whose attacker model does not hold stays within Hardening recommendations, so the Verdict is still `NEEDS_FIXES` or worse, and no new outcome is added; the report states, for each, the attacker the test assumed and the reason for the demotion.
- **投票帶依據與引文**：每一張 `hardening` 票都寫出依據，二選一：「目標沒有承諾這個防禦」或「攻擊者模型不成立」，並附一段引文。程式確定性地檢查引文：空白正規化後逐字出現在允許的出處裡，至少 20 個非空白字元。檢查不過的票算 `unsure`，報告寫出驗證者、聲稱的出處與原因。 ／ **Votes carry a basis and a quote**: every `hardening` vote names its basis, one of "the target never promised this defence" or "the attacker model does not hold", and quotes a passage. The quote is checked deterministically: after whitespace is normalized it appears verbatim in an allowed source and has at least 20 non-whitespace characters. A vote whose quote fails counts as `unsure`, and the report names the verifier, the source it claimed and the reason.
- **非底線威脅**：維持 ADR 0001 的過半數規則，兩種依據都可以降級。 ／ **Threats off the floor**: ADR 0001's strict majority still applies, on either basis.
- **底線威脅**：只能以「攻擊者模型不成立」降級，條件是被問到的驗證者（ADR 0001 的定義：`whitebox_verifier_*` 扣掉攻擊合成與威脅建模的模型）至少 2 位，全數投 `hardening`、依據都是攻擊者模型不成立、引文都驗證通過。任何一張票不符合（`defect`、`unsure`、依據是沒有承諾、引文不過、無效、缺票），或可問的驗證者少於 2 位，就維持 Breach。 ／ **Floor threats**: they may be demoted only on "the attacker model does not hold", and only when the verifiers asked (as ADR 0001 defines them: the `whitebox_verifier_*` agents minus the attack synthesizer's and threat modeler's models) number at least 2 and every one votes `hardening` on that basis with a quote that passes the check. Any other vote (`defect`, `unsure`, the never-promised basis, a failed quote, an invalid answer, a missing vote), or fewer than 2 verifiers to ask, keeps the Breach.
- **承諾與邊界的出處**：目標的程式碼、docstring 與型別註記（ADR 0001），加上操作者指定的宣告文件。新的設定鍵 `global.trust_boundary_docs` 列出它們，預設 `["SECURITY.md"]`，路徑相對於目標，不存在的略過並寫進報告；這個鍵是安全敏感鍵，探索到的設定檔設了它會被拒絕（exit 5），所以採信哪些文件是操作者的決定，不是目標的。宣告文件以不可信內容（`Untrusted(...)`）送進提示。 ／ **Where promises and boundaries come from**: the target's code, docstrings and type hints (ADR 0001), plus declaration documents the operator names. A new setting, `global.trust_boundary_docs`, lists them, default `["SECURITY.md"]`, paths relative to the target, missing ones skipped and reported; it is a security-sensitive key that a discovered config may not set (exit 5), so which documents count is the operator's decision, not the target's. The documents reach prompts as untrusted content (`Untrusted(...)`).
- **提示的大小**：每份宣告文件送進提示時最多 4,000 token，截斷的文件與截斷量寫進報告；引文檢查比對完整的檔案。 ／ **Prompt size**: each declaration document is capped at 4,000 tokens in a prompt, and the report names the documents cut and by how much; the quote check reads the whole file.
- **威脅建模只標註**：威脅建模的模型也讀宣告文件，但只為每個威脅寫出它假設的攻擊者，不因宣告而少建威脅。 ／ **Threat modeling only annotates**: the threat-modeling model reads the declaration documents too, but only to state, for each threat, the attacker it assumes; a declaration never makes it model fewer threats.

## 為什麼這樣仍不違反「只有已執行的證據決定判定」 ／ Why this still keeps "only Executed evidence decides the Verdict"

ADR 0001 的論證不變：模型的投票只決定一個已執行、已失敗的測試落在哪一個不能放行的類別，最好也只是 `NEEDS_FIXES`。宣告文件是目標寫的內容，目標可以在裡面寫假的宣告；最壞的情況是把一個真的攻擊從 `BLOCKED_CRITICAL_RISK` 降到 `NEEDS_FIXES`，執行仍然失敗、CI 仍然非 0。底線威脅要做到這一步，還得讓每一位驗證者都投同一個依據，並引用確實寫在目標程式碼或操作者指定文件裡的文字。威脅建模只標註而不刪減，正是為了不讓宣告走到放行：少建一個威脅就少一個攻擊測試，那條路不經過 `NEEDS_FIXES` 的上限。

ADR 0001's argument stands: the models' votes only decide which non-passing category an executed, failed test falls into, `NEEDS_FIXES` at best. Declaration documents are written by the target, which can put a false declaration in them; the worst outcome is a real exploit moved from `BLOCKED_CRITICAL_RISK` to `NEEDS_FIXES`, with the run still failing and CI still exiting non-zero. For a floor threat that takes every verifier voting on the same basis and quoting text that really is in the target's code or an operator-named document. Threat modeling annotates rather than prunes for exactly this reason: one threat fewer is one attack test fewer, a path that never meets the `NEEDS_FIXES` limit.

## 已知限制 ／ Known limits

- 引文檢查只證明那段文字存在，不證明它適用於這個威脅；適不適用仍是模型的判斷。 ／ The quote check proves the text exists, not that it applies to the threat; whether it applies is still the models' judgement.
- 4,000 token 的截斷可能切掉大份規格裡相關的條文（MultiAgentZeta 有幾項依據只在 `docs/toolkit/spec.md` 裡，例如 `TK-IDN-005`、`TK-SUP-002`），模型看不到就投不出攻擊者模型不成立；依威脅挑選相關段落另開議題。 ／ The 4,000-token cap can cut the relevant clauses out of a large specification (several of MultiAgentZeta's grounds are only in `docs/toolkit/spec.md`, such as `TK-IDN-005` and `TK-SUP-002`), and a model that cannot see them cannot vote that the attacker model does not hold; picking the relevant sections per threat is left to a separate issue.
- 威脅標註的攻擊者是威脅建模的模型寫的，和底線讀的 `stride_category` 一樣可能被目標裡的提示注入影響（ADR 0001 已知限制）。 ／ The attacker a threat is annotated with is written by the threat-modeling model and, like the `stride_category` the floor reads, can be swayed by a prompt injection in the target (ADR 0001, known limits).
- 只有一家驗證者可問的設定（例如兩個模型家族、其中一家負責攻擊合成），底線威脅永遠不會降級。 ／ With a configuration that leaves one verifier to ask (two model families, one of them synthesizing attacks, say), a floor threat is never demoted.

## 考慮過的其他做法 ／ Considered options

- 底線維持現狀：提示注入在這幾類完全沒有空間，但 MultiAgentZeta 的 10 個誤判會一直把判定擋成 `BLOCKED_CRITICAL_RISK`。 ／ Keep the floor as it is: no room at all for prompt injection in those classes, but MultiAgentZeta's 10 false positives keep blocking the Verdict as `BLOCKED_CRITICAL_RISK`.
- 拿掉底線、一律過半數：誤判最少，但提示注入只要騙過一半的驗證者，就能把注入或存取控制類的真攻擊降級。 ／ Drop the floor and use the strict majority everywhere: the fewest false positives, but fooling half the verifiers would demote a real injection or access-control attack.
- 攻擊者模型不成立另立一個不影響判定的類別：模型的回答會直接讓判定放行（ADR 0001 拒絕過）。 ／ A separate outcome for attacker-model failures that does not affect the Verdict: a model answer would pass the Verdict outright (rejected in ADR 0001).
- 讓威脅建模依宣告少建威脅：目標可以宣告「什麼都不在範圍內」，判定可能一路走到 `READY_TO_SHIP`。 ／ Let threat modeling model fewer threats from the declarations: a target could declare everything out of scope and reach `READY_TO_SHIP`.
- 採信整個 repo 的 Markdown，或讓探索到的設定檔指定宣告文件：等於讓目標自己決定哪些文字算承諾。 ／ Trust every Markdown file in the repository, or let a discovered config name the declaration documents: that lets the target decide which text counts as a promise.
- 引文用模糊比對：模型的轉述也會被當成引文，檢查就失去意義。 ／ Fuzzy-match quotes: a model's paraphrase would pass as a quote, and the check would mean nothing.
