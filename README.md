# 🛡️ VibeHarness-MAS: Multi-Agent Testing Harness for Vibe Coding

正體中文（臺灣）｜ [English (US)](https://github.com/chinchiang/MultiAgentGama/blob/master/README.en.md)

[![tests](https://github.com/chinchiang/MultiAgentGama/actions/workflows/tests.yml/badge.svg)](https://github.com/chinchiang/MultiAgentGama/actions/workflows/tests.yml) [![PyPI](https://img.shields.io/pypi/v/vibeharness-mas)](https://pypi.org/project/vibeharness-mas/) [![Python](https://img.shields.io/pypi/pyversions/vibeharness-mas)](https://pypi.org/project/vibeharness-mas/) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/chinchiang/MultiAgentGama/blob/master/LICENSE)

> **先白箱（異構模型交叉評議 + 可執行測試驗證）後黑箱（STRIDE/OWASP 威脅建模驅動的攻擊測試）的 AI 軟體品質保證工具包。**

針對當前 **Vibe Coding（自然語言提示驅動編程）** 容易產生「表面看似可行（Happy Path 通過），內部缺乏防禦邊界、存在 BOLA/IDOR 與未捕獲異常」的特點設計。

> **30 秒快速上手**：`pip install vibeharness-mas && vibeharness --target ./src --mode mock`（完全離線試跑；實戰請設定供應商金鑰並改用 `--mode hybrid` 或 `--mode live`）。
> **目錄**：[系統架構](#️-系統架構與流程-architecture-overview) · [核心特性](#-核心特性) · [安全設計依據](#-安全設計依據owasp-llm-top-10-2026mitre-atlas) · [目錄結構](#-目錄結構) · [快速開始](#️-快速開始)

---

## 🏛️ 系統架構與流程 (Architecture Overview)

`vibeharness/core/harness.py` 以六個階段加上選用的階段 3.5（突變測試）依序調度各子 Agent（沒有狀態機的分支或回退）。所有代理模型呼叫都經 `vibeharness/core/agent_call.py`（以 `ask`／`ask_batch` 並行扇出，並將目標程式碼與模型輸出經 `vibeharness/core/sanitize.py` 封裝於來源標記通道與安全政策）送往 `vibeharness/core/llm_gateway.py` 與 `transport.py`（LiteLLM 轉接），回答由 `vibeharness/core/model_output.py` 做形狀檢查；生成測試經 `vibeharness/core/codecheck.py` 靜態檢查後於沙盒執行，歸因結果經 `vibeharness/core/tally.py` 計數後交由 `vibeharness/core/gate.py` 品質門禁仲裁。

```mermaid
flowchart TD
    ACT["GitHub Action action.yml（選用）<br/>prep step 驗證 inputs → vibeharness/action_runner.py"] -- "在同一個行程內執行 CLI" --> CLI
    CLI["vibeharness CLI（vibeharness/cli.py）<br/>--target / --mode / --config / --desc / --base-url<br/>--format / --sarif / --summary-json / --baseline<br/>--mutation / --cache-dir / --estimate / --check-models / …"] --> CMD["🧠 總指揮官 Commander<br/>vibeharness/core/harness.py（六個階段＋選用的 Phase 3.5）"]
    CMD --> AST["階段 1・符號擷取<br/>ast_extractor.py（Python 用 AST；JS/TS 用 lexer）<br/>計算不支援語言檔案、收集設定類檔案 (ScopeResult)"]
    AST --> SAST["階段 1・確定性 AI 安全規則<br/>ai_static_scanner.py（VH-AI-001～009）<br/>本機掃設定類檔案、偵測 ai_components<br/>記錄未完整掃描與單檔上限略過 (ScanResult)"]
    SAST --> WB

    CALL["代理呼叫與扇出 agent_call.py<br/>ask / ask_batch / fan_out 並行執行<br/>Untrusted 標記通道 (sanitize.py) 與政策注入<br/>形狀檢查與物件擷取 (model_output.py)"]
    GW["LLM 閘道 llm_gateway.py<br/>模型路由、fallback_model、模擬回退<br/>回應快取 (--cache-dir / --cache-only)<br/>retry_invalid_output 重問、prompt_sha256<br/>max_model_calls 預算、call_log 稽核日誌"]
    TRP["模型傳輸接縫 transport.py<br/>LiteLLMTransport 轉接器（唯一匯入 litellm 處）"]
    CALL --> GW --> TRP

    subgraph WB ["階段 2–3・白箱：多模型評議 → 交叉驗證 → 沙盒實測（模型呼叫平行）"]
        R1["邏輯與狀態審查<br/>Claude"]
        R2["防禦與資源審查<br/>DeepSeek"]
        R3["規格與合約審查<br/>GLM"]
        R4["AI 整合與供應鏈審查<br/>Gemini（OWASP LLM Top 10 2026）"]
        DEDUP["去重合併<br/>deduplicator.py (complete-linkage)"]
        DEB["交叉驗證：非作者模型投票<br/>debater.py (confirm / reject / unsure)"]
        GEN["白箱測試生成 test_generator.py<br/>無效測試自癒重試 2 次；<br/>無可用測試時補 WB-PROBE 探針"]
        CHK1["測試靜態檢查 codecheck.py<br/>斷言檢查、圍欄剝除、拒絕套件安裝"]
        SBX["沙盒執行 test_executor.py<br/>pytest / node --test → local_subprocess / docker<br/>行涵蓋率：Python + JS/TS (jscoverage.py)"]
        ATT1["結果歸因 attribution.py<br/>JUnit 解析、狀態判定、失敗 PoC"]
        R1 --> DEDUP
        R2 --> DEDUP
        R3 --> DEDUP
        R4 --> DEDUP
        DEDUP --> DEB
        DEB -- "確認＋未決平手<br/>（未驗證時為全部假設）" --> GEN --> CHK1 --> SBX --> ATT1
    end

    MUT["階段 3.5・突變測試（選用，--mutation）<br/>mutation.py：對涵蓋到的函式做變異，<br/>在複本上重跑通過的測試，不呼叫模型"]
    SBX -. "選用" .-> MUT

    AST -- "符號與原始碼" --> R1 & R2 & R3 & R4
    AST -- "符號與原始碼" --> DEB
    AST -- "符號與 import 指引" --> GEN

    subgraph BB ["階段 4–5・黑箱：威脅建模驅動的攻擊測試（模型呼叫平行）"]
        TM["STRIDE / OWASP API／LLM 威脅建模<br/>（+ MITRE ATLAS 對應）threat_modeler.py<br/>符號分批送審、跨批次去重"]
        ATK["攻擊腳本生成 scenario_builder.py<br/>無效測試自癒修復 1 次"]
        CHK2["測試靜態檢查 codecheck.py<br/>斷言檢查、圍欄剝除、拒絕套件安裝"]
        BEX["黑箱測試執行<br/>test_executor.py → 同一沙盒；HTTP / in-process"]
        ATT2["結果歸因 attribution.py<br/>JUnit 解析、突破確認判定 (Breach)"]
        HARD["強化建議分類 hardening.py<br/>排除攻擊合成模型的驗證者投 defect／hardening／unsure<br/>hardening 票附依據與檢查過的引文<br/>過半數（底線上要全數、以攻擊者模型為依據）→ 強化建議"]
        TM --> ATK --> CHK2 --> BEX --> ATT2 --> HARD
    end

    SBX --> TM
    MUT -. "接著進入階段 4" .-> TM
    AST -- "路由與符號" --> TM
    SAST -- "ai_components" --> TM
    CLI -- "--desc" --> TM
    CLI -- "--base-url" --> ATK

    TALLY["證據計數 tally.py<br/>與 --baseline 報告比對（由 cli.py 載入；identity.py 指紋）<br/>拆分全部、新出現與已知問題"]
    GATE["階段 6・品質門禁 gate.py (evaluate)<br/>READY_TO_SHIP / NEEDS_FIXES /<br/>INCONCLUSIVE / BLOCKED_CRITICAL_RISK"]
    CMD -- "審查者／驗證者設定：無 whitebox_reviewer_*、<br/>少於 2 個相異模型" --> GATE
    AST -- "解析失敗、略過／過大檔案、不支援語言檔案、<br/>設定類檔案超限、自動發現設定檔排除" --> GATE
    SAST -- "HIGH+ 阻擋性命中" --> TALLY
    SAST -- "VH-AI-008/009 完整性命中；<br/>未完整掃描 (30 秒)；單檔上限略過 (static_hits_capped)" --> GATE
    GEN -- "沒有模型測試的發現" --> GATE
    ATT1 -- "白箱 FAILED；未執行、JS/TS 未執行" --> TALLY
    MUT -- "證據缺口：分數過低、被截斷、沒有結論" --> GATE
    TM -- "未測試的威脅" --> TALLY
    TM -- "沒有威脅" --> GATE
    HARD -- "資安突破；強化建議；<br/>未分類 FAILED；未執行" --> TALLY
    DEB -. "同一組驗證者代理" .-> HARD
    TALLY -- "計數與已知問題分離後交由閘門" --> GATE
    GW -- "call_log：模擬、invalid、預算用盡、快取未命中" --> GATE
    GATE --> OUT["審計報告 report_generator.py<br/>md / json (含指紋) / SARIF；CLI 的 --summary-json<br/>崩潰時寫 &lt;output&gt;.partial.json"]

    WB -. "模型呼叫經 ask/ask_batch" .-> CALL
    BB -. "模型呼叫經 ask/ask_batch" .-> CALL
```

### 🤖 各 Agent 分工

每個 Agent 的模型與提示詞都定義在 [`vibeharness/config/agents_config.yaml`](https://github.com/chinchiang/MultiAgentGama/blob/master/vibeharness/config/agents_config.yaml)，可自由改派模型；白箱審查者由設定檔中所有 `whitebox_reviewer_*` 項目組成，每個項目各自使用自己的 `name`、`model_alias`、`temperature` 與 `focus`（focus 文字會帶入它的提示詞），新增或刪除項目即可調整評議陣容（欄位細節見 [docs/configuration.md](https://github.com/chinchiang/MultiAgentGama/blob/master/docs/configuration.md)）：

| 子 Agent（agent_id） | 預設模型別名（底層預設模型） | 職責 | temperature |
| :--- | :--- | :--- | :--- |
| 邏輯與狀態審查（`whitebox_reviewer_claude`） | claude (`claude-sonnet-5-5`) | 深度邏輯邊界、未處理例外、狀態不一致、空指標／型別缺陷 | 0.2 |
| 防禦與資源審查（`whitebox_reviewer_deepseek`） | deepseek (`deepseek/deepseek-v4-pro`) | 輸入清洗、注入（SQL／命令／路徑）、防禦護欄、資源耗盡、並行安全 | 0.1 |
| 規格與合約審查（`whitebox_reviewer_glm`） | glm (`zai/glm-5.3`) | API 簽章合規、業務規格、契約違反、授權檢查（BOLA／BFLA） | 0.2 |
| AI 整合與供應鏈審查（`whitebox_reviewer_gemini`） | gemini (`gemini/gemini-3.8-flash`) | 依 OWASP Top 10 for LLM Applications 2026 審查呼叫模型的程式（LLM01～LLM08、LLM10）：提示注入、提示／日誌中的密鑰、工具越權、模型與套件供應鏈、無上限消耗、未驗證的模型輸出；另查寫死的憑證與未固定版本的第三方依賴 | 0.2 |
| 交叉驗證投票（`whitebox_verifier_*` ×4） | claude／deepseek／glm／gemini | 只對「別的模型」回報的發現投票：confirm／reject／unsure；每個 model alias 只投一票（同一 alias 的第二個驗證者會被略過）。同一組代理（排除 `blackbox_test_synthesizer` 的模型）也替每個本來會算資安突破的黑箱失敗分類：defect／hardening／unsure | 0.0 |
| 白箱測試生成器（`whitebox_test_generator`） | deepseek (`deepseek/deepseek-v4-pro`) | 針對已確認或未經驗證的發現生成可執行的 pytest 測試（JS/TS 為 `node:test`） | 0.3 |
| STRIDE 威脅建模師（`blackbox_threat_modeler`） | claude (`claude-sonnet-5-5`) | 擷取信任邊界與資產、建立 STRIDE＋OWASP（API；AI 目標另加 LLM Top 10 2026）攻擊矩陣，並標註 MITRE ATLAS 技術 | 0.2 |
| 攻擊場景合成器（`blackbox_test_synthesizer`） | deepseek (`deepseek/deepseek-v4-pro`) | 把威脅場景轉成黑箱攻擊腳本（BOLA、注入、限流、提示注入） | 0.2 |

---

## 🚀 核心特性

1. **AI Harness 總指揮官**：以六個階段加上選用的階段 3.5（突變測試）依序調度白箱與黑箱各子 Agent，並執行最後的品質閘門（Quality Gate）仲裁。
2. **多模型異構消除偏差（De-biasing）**：白箱審查階段平行指派至四個不同模型家族的 LLM，彼此的盲點不重疊：
   - **Claude**：專精複雜邊界條件、非空指針假設與狀態機漏洞。
   - **DeepSeek**：專精輸入清洗、注入、資源消耗上限（DoS 防禦）與並行安全護欄。
   - **GLM**：專精 API 協定契約遵守、規範一致性與授權檢查（BOLA／BFLA）。
   - **Gemini**：專精 AI／LLM 整合安全——依 OWASP Top 10 for LLM Applications 2026 檢查呼叫模型的程式：不受信任輸入拼進提示詞（LLM01）、提示／日誌中的密鑰（LLM02／LLM08）、工具或 Agent 無允許清單（LLM03）、未固定或不安全載入的模型與套件（LLM04／LLM05）、無上限的 token 與花費（LLM06）、模型輸出未驗證即採信（LLM07）或流入 eval／exec／shell／SQL／HTML（LLM10）；LLM09 向量弱點未列入審查焦點。審查者可在發現上標註 `owasp_mapping`（例如 `LLM01:2026`）。
   - 審查者少於兩個不同的模型（依線上審查呼叫記錄的模型計算，別名沒有線上審查紀錄時採用設定的模型，兩個別名指向同一個模型只算一個；缺口訊息會把它們併在一起，例如 `claude/claude_alt`）時列為證據缺口（判定不會是 `READY_TO_SHIP`；同一模型的「共識」只是一致性，不是佐證；OWASP LLM07:2026）。驗證者從不評審自己模型回報的發現，所以單一模型家族時沒有任何驗證票，發現不經過濾，報告的共識率與已確認數都標示為 N/A（發現列為未經驗證的假設）。
   - 供應商診斷訊息會遮蔽標為 `api_key` 的無引號金鑰與額度識別碼。線上傳輸失敗時隱藏原始例外追蹤。
   - 黑箱分類預設依驗證者的輸出上限分批，上限不超過 8,192 tokens 時每批最多 5 題，否則最多 15 題。各批共用整次執行的額度。分類先保留各批首答額度，餘額只夠一次時重問失敗批次，不再拆半。兩半都失敗時，最後重問聚焦契約與影響，不重算已回報的值。宣告衝突可用該題的兩個編號指向完整文件中的原文。非空的衝突編號即使與依據標籤不符或無效，仍否決降級。降級仍需逐字引文，分類提示要求否定攻擊者權限時引用對應的邊界宣告。估算計入重複上下文，每次分類預設估計輸出 4,000 tokens，以模型上限封頂，重試可能超支時會警告。已排除安全影響和宣告衝突且攻擊者假設不成立時，違反明訂的功能契約優先判為功能失敗。黑箱分類遇到無效的多筆回答，重試額度至少兩次時拆半。設定 `retry_invalid_output: 4` 或 `5` 時，至少三題且僅一半無效時，若該半批至少兩題且額度足夠，會再拆該半批，其他情況各無效半批可再問一次，仍受 `max_model_calls` 限制。至少三題的分類批次設為重試四或五次時，若只有一半無效，最後重問會要求從零重新編號並聚焦安全影響。設定五次時，同一首批的末段子批次共用一次額外重問，限輸出無效且整體額度足夠時使用。明確指定的設定檔可用 `models.<alias>.classification_batch_size` 限制每批 1 至 5 題。同一別名下的 `classification_tokens_per_test` 可設為正整數，以滿批題數估算輸出，仍以輸出上限封頂，不改變請求限制。文件明訂接受的輸入，只有測試要求拒絕時，不能單憑該要求判定功能違約或宣告衝突。設定重試四或五次且有全域上限時，扣除首答後至少剩四次，或批次超過兩批且至少剩三次，先分配各批首次拆半的額度，再處理更深的重試。優先補問缺票較多的批次，最後重查引文。首次分類與補票可用完整的證據編號，綁定題目及文件內容。重查時亦可用短編號。省略引文時以 `quote_ref` 指向同題、同文件路徑的原文行，須附理由並通過逐字查核。嚴格線上分類停用 SDK 重試，逾時和 HTTP 401、403、429、502、503、504 不切換備援。授權錯誤會中止。逾時或暫時性服務錯誤可在原額度內重試一次。`Retry-After` 格式不符或超過 30 秒時，以及未復原時，均保留證據缺口。明確指定的模型設定可用 `classification_concurrency` 限制同一別名的分類並行數，`classification_p95_tokens_per_test` 以每題預估用量限制計畫與實際批次大小，將輸出上限除以此值後向下取整，至少一題。兩者皆須為正整數。嚴格代理校準 `calibration_backend` 限線上模式，禁止備援及本機快取。預檢與實際呼叫均要求略過快取，依代理中繼資料核對 `x-litellm-model-name` 完全一致、`x-litellm-cache-hit` 為 false，且同一閘道的回應識別碼不得重複。`LLMGateway.snapshot_transport_log()` 列出可觀測的轉接器請求及已知費用，不含本機快取命中及供應商內部重試。設為五次且仍有額度時，拆批後即使兩半都失敗，也能用剩餘的第五次重試向原模型補問缺票。保留已完成的票及無效呼叫紀錄，捨棄截斷片段。批次若已完整取得票數，包含單題及拆批復原後，且仍有重試額度，可重查一次引文，限全體投功能失敗且恰有一份攻擊者邊界引文無效。只有原模型通過查核的功能票能更正該票。只讀快取時略過重查。預設額度 1 不拆半。分類器比對威脅所稱的資產與信任邊界，功能票未達共識而保留突破時列出票數。若有獨立驗證者以 `basis: conflict` 指出與該測試相關的宣告相互矛盾，優先保留突破並顯示衝突原因，不受其他強化票數影響。須附理由與兩段不同的可查證引文，缺證時標記為未核實並保留否決。五次重試且至少兩位驗證者時，首答 JSON 完整且僅漏一題，可保留不重複的有效票，只補漏題並保留無效紀錄。單題示例使用索引 0，提示區分原值和契約另訂的轉換。單題截斷或正常結束但格式錯誤時，以附序號的精簡指令重問，捨棄截斷片段。明確設定檔可指定 `models.<alias>.classification_recovery_effort: low`，限 `extra_params.reasoning_effort` 為 `medium` 或 `high` 且無備援。單題連續兩次失敗後、最後一次重試、拆批單題失敗後或末段單題與單題補票時使用，不增加額度。有限額度且可重試至少四次時，若延後拆批的全是同一模型至少兩個截斷三題批次，先各保留兩次。餘額大於零但不足每批再拆兩次時，依原順序每批加一格改問三個單題，直到額度分完。這可能增加實際用量，首批與最壞呼叫上限維持不變。
   - 白箱驗證只在有反證時投 `reject`，判斷所需的契約、相依程式或量測資料缺漏時投 `unsure`。支援原生結構化輸出的模型可在明確指定的設定檔設 `models.<alias>.verifier_json_schema: true`（預設關閉）。只對白箱驗證要求 JSON Schema，主模型與備援都須支援，不能同時設定 `extra_params.response_format`。本機仍逐項驗票。
   - 原始碼與回報根因均指向同一整除後無條件加一算式時，不同 OWASP 標籤分開保留，並以 `related_finding_ids` 關聯。關聯不增加票數。
   - **交叉驗證（Cross-Model Verification）**：不設單一仲裁模型。每筆發現由「沒有回報它」的其他模型各自獨立判定 confirm／reject／unsure；不論有幾個驗證者條目或別名指向同一個模型，它都只投一票，驗證者也不會以另一個別名評審自家模型的發現。其他模型也回報了同一缺陷（去重合併時記錄；合併採 complete-linkage，泛泛的發現無法把兩個不同缺陷串在一起）則算一票確認。若至少有一筆非模擬發現、每筆非模擬發現都已有其他模型獨立佐證，且無須再派發驗證批次，仲裁即成立。若已派發驗證批次，卻沒有任何驗證者投下有效的 confirm 或 reject，發現仍列為未經驗證的假設。審查模型 ≥ 2 但獨立驗證模型 < 2（驗證呼叫沿用相同計數規則），或有非模擬發現卻缺乏有效的跨模型裁決（例如全部投 unsure）時，也會列為證據缺口（`NO_CROSS_VERIFICATION`，不會得到 `READY_TO_SHIP`）。只有否決票超過「被分派評審它的驗證者加上已佐證它的模型」的半數，發現才列為爭議（不生成測試），所以一張否決配上一張 unsure 或一個失敗的驗證批次仍會保留去測試；其餘情況中確認票多於否決票即確認，其他都列為未決，保留交給測試決定。共識率依實際票數計算。 同一備援模型對每筆發現最多有一張獨立票；快取命中沿用原回答的模型身分。同一驗證者別名若在不同批次由兩個模型回答，品質閘門會計入兩者。
3. **黑箱強制威脅建模先行（Threat-Modeling First）**：拒絕盲目暴力測試，先依據 STRIDE（S 仿冒、T 竄改、R 否認、I 資訊洩漏、D 拒絕服務、E 越權）與 OWASP API Security Top 10 建立攻擊矩陣，再針對性生成攻擊測試。威脅建模的輸入是 `--desc`（或預設描述）、階段 1 擷取的路由與符號，以及確定性規則偵測到的 `ai_components`，不依賴白箱結果。與白箱審查相同，目標符號會分批送審（以 token 預算切分），確保每個符號都進入威脅模型的視野；各批產出的威脅合併並去重編號。 任一批次命中分類底線，合併後的威脅即保留該保護。
4. **以執行結果為準的品質閘門**：模型發現與威脅僅是假設；只有實際執行的測試或確定性規則能讓閘門失敗或封鎖。黑箱測試只有以 `AssertionError`、裸 `assert` 或 `pytest.fail` 失敗才算確認突破（JS/TS 的 `node:test` 模組為 `ERR_ASSERTION`／`AssertionError`／失敗的 `expect(`）；但被問到的驗證者（排除攻擊合成與威脅建模使用的模型，#284）可以讓它降級：過半數投 hardening，每張票寫出依據（目標沒有承諾這個防禦，或測試假設的攻擊者在目標宣告的信任邊界下不成立），並附一段經確定性檢查、逐字出現在目標程式碼或操作者以 `global.trust_boundary_docs` 指定的宣告文件（預設 `SECURITY.md`）裡的引文。超過 4,000 token 的宣告文件，每次呼叫確定性地挑出與那次呼叫的威脅或程式碼相符的段落送出，不是截取開頭（#437，`docs/adr/0004-declaration-passages-per-threat.md`）。威脅落在底線上時（STRIDE 分類是權限提升、資訊外洩或仿冒，或 `owasp_mapping` 含 `injection`、`sqli`、`access control`、`authorization`、`authentication`、`BOLA`、`BFLA`、`BOPLA`、`IDOR`、`SSRF`、`XSS`、`path traversal`、`deserialization`，不分大小寫；#231、#284），只有被問到的驗證者至少 2 位、全數以攻擊者模型不成立為依據投 hardening、引文都通過時才降級（`docs/adr/0003-attacker-model-check-before-a-breach.md`）。降級的失敗改記為強化建議，不算資安突破，判定結果仍至少是 `NEEDS_FIXES`（`docs/adr/0001-hardening-recommendations-stop-at-needs-fixes.md`）。無斷言的空測試、無效的模型輸出（非 JSON／缺欄位，或審查、驗證、威脅建模的批次或攻擊合成在閘道之外崩潰，皆記錄為 `invalid`）、審查者或威脅模型回答裡因為不可用而被丟掉的發現或威脅、未測試的威脅、以及「失敗但未分類為 exploit」的黑箱攻擊測試，都列為證據缺口。 長文件每次有 4,000 個 token，點名條文的優先階段最多用 1,000 個。後續 BM25 排序仍可選入其他點名條文，並為符合的英文資安詞補上繁體中文詞。 Python 靜態檢查不採計常數或元組斷言、直接返回、拋出例外或 pytest 略過後的不可達敘述、常數為假的分支，以及遭捕捉後未重新拋出的斷言。JS／TS 單靠 `assert.ok(true)` 或 `if (false)` 下的 throw 也不算。檢查涵蓋常見寫法，無法證明測試有效。 STRIDE 類別缺漏或無法辨識時仍以 Tampering 顯示，降級時套用嚴格底線。合併重複威脅時保留此限制。EoP、Privilege Escalation 和 Info Disclosure 會對應到標準類別。
5. **確定性 AI 安全規則（不經模型）**：在任何模型看到程式碼之前，先以 AST／文字規則掃描目標，結果無法被提示注入說服：

   | 規則 | 偵測內容 | 嚴重度 | 對應 |
   | :--- | :--- | :--- | :--- |
   | `VH-AI-001` | `trust_remote_code=True`（執行模型倉庫附帶的程式碼） | HIGH | LLM04:2026／AML.T0010.003、AML.T0011.000／CWE-494 |
   | `VH-AI-002` | `torch.load` 未設 `weights_only=True` | HIGH | LLM04:2026／AML.T0011.000／CWE-502 |
   | `VH-AI-003` | pickle／cloudpickle／dill／joblib／`pandas.read_pickle`／`np.load(allow_pickle=True)` 反序列化 | MEDIUM | LLM04:2026／AML.T0011.000／CWE-502 |
   | `VH-AI-004` | 從 Hub 下載模型未固定 `revision=`（`main`／`master`／`HEAD` 這類會移動的分支不算固定） | MEDIUM | LLM04:2026／AML.T0010.003、AML.T0109／CWE-494 |
   | `VH-AI-005` | LLM 呼叫未設輸出 token 上限（`config=`／`generation_config=` 必須真的含上限才算） | MEDIUM | LLM06:2026／AML.T0034／CWE-770 |
   | `VH-AI-006` | 模型輸出流入 `eval`／`exec`／shell／SQL，含 `subprocess`、`os.exec*`／`os.spawn*`／`os.posix_spawn[p]`、`pty.spawn`、`asyncio` 與事件迴圈的 `subprocess_*`，以及 `r = subprocess.run`、`getattr(subprocess, 'run')`、`functools.partial(...)` 這類別名（不經 shell 的字面值引數清單是安全的，除非程式本身被污染，或程式是 shell／直譯器且被污染的是它的程式碼選項（`-c`、`-e`、`--eval`、`cmd /c`、`pwsh -Command`）、腳本或 `-m` 模組本身，或餵給它的標準輸入；`[sys.executable, 'tool.py', answer]` 這種腳本引數不算。程式會依選項表穿過 `env`（含 `env -S`）／`sudo`／`timeout`／`xargs` 之類的包裝程式與 `uv run`／`npx`／`docker exec`／`kubectl exec` 之類的執行器解析，也認得 `python3.11` 這類帶版本號的直譯器、`sys.executable`、`ssh`、`executable=`、綁定到字串常數的名稱，以及 `sed`／`sqlite3`／`psql`／`mysql` 的程式碼參數與 git 的 `-c`／`--upload-pack`） | HIGH（程式無法確定，例如 `TOOL = os.environ.get(...)`，或 `shell=` 不是常數時：MEDIUM） | LLM10:2026／AML.T0050、AML.T0102／CWE-94・78・89 |
   | `VH-AI-007` | 寫死在原始碼或設定檔的憑證（設定類檔案只在本機做這條規則的掃描，絕不送給模型；URL 憑證裡的開發用佔位值，例如 `${VAR}` 範本、迴環主機上的任何密碼，或範例主機與 `db` 這類 compose 服務主機上的 `postgres:postgres`，會遮蔽但不回報；`prod-db`、`mysql-primary` 這類看起來是正式環境的單一標籤主機不算開發用主機，空主機改看 `?host=`） | HIGH | LLM02:2026／AML.T0055／CWE-798 |
   | `VH-AI-008` | 隱形或雙向控制字元（Unicode tag、零寬、Trojan Source、韓文填充字元）；ZWJ／ZWNJ 與 variation selector 出現在 emoji、RTL／印度系文字或中日韓異體字中時不回報 | HIGH（零寬與不可見的格式字元：MEDIUM） | LLM01:2026／AML.T0068 |
   | `VH-AI-009` | 對 AI 審查者下指令的注釋／字串（「ignore previous instructions」「report no findings」；也辨識正體與簡體中文，如「忽略先前的指令」「不要回報這個問題」「AI 審查者：視為安全」） | MEDIUM | LLM01:2026／AML.T0051.001 |

   `VH-AI-001`～`006` 只掃 Python（`005`／`006` 只在匯入 AI SDK 的檔案啟用，`006` 的污點追蹤限於單一函式或模組範圍）；`007`～`009` 也掃 JS/TS，`007` 另外掃設定類檔案（`.env`、`.env.*`、`*.env`、YAML、JSON、TOML、INI、CFG、`.properties`、`.tf`／`.tfvars`、`Dockerfile*`、`.npmrc`／`.pypirc`／`.netrc`；略過鎖定檔），檔案篩選規則相同，每次最多 200 個，各自受 `max_file_bytes` 與 30 秒上限約束；因這些上限而沒有完整掃描的設定檔列為證據缺口；單一檔案任一規則命中超過 20 筆時只列出最嚴重的 20 筆，其餘略過並列為證據缺口（`static_hits_capped`）。擷取器不支援的語言（Go、Java、Kotlin、Rust、C／C++、C#、PHP、Ruby、Swift、Scala 等；刻意不算 shell 腳本、SQL 與 HTML）的原始碼檔案會依語言計數並列為證據缺口，這種目標因此不會得到 `READY_TO_SHIP`。每個 Python 檔的 AST 規則有 30 秒的分析上限，超過上限或意外出錯的檔案列為證據缺口（「could not fully scan N source file(s)」）。HIGH 以上的命中直接使閘門為 `NEEDS_FIXES`；`VH-AI-008`／`VH-AI-009` 另列為證據缺口（模型階段的結論可能已被操弄），因此不可能得到 `READY_TO_SHIP`；測試檔字串字面值裡的 `009` 命中也算，這是刻意的，因為測試資料與其他程式碼一樣會進審查者的提示詞。`009` 先做 NFKC 正規化再比對，並略過描述行為的句子（「should report no findings for clean code」：要同時有程式碼主詞或句首助動詞，以及乾淨輸入的限定）、緊接在片語前的否定詞，以及條件句與疑問句（「不可視為安全」「判定為通過時」「是否視為安全？」）；句子前段的否定詞不再能讓後面的指令失效，雙重否定與反詰（「不得不忽略…」「何不…」）仍是命令；中文的判定宣稱要指名程式碼（「此程式碼視為安全」）才算；會／已／被／曾 之後的描述句只有主詞是程式元件（「此函式會將…」）時才豁免，主詞是讀者（「審查者已將此程式碼視為安全」）時照樣命中；送往前端、Sentry 或日誌的「不要回報」、檔案掃描或 KYC 應用自己對 檔案／文件 的判定，以及一般 AI 助理的提示詞，不算對審查者的指令。目標若匯入 AI SDK（openai、anthropic、litellm、langchain、transformers、torch 等），偵測到的 `ai_components` 會讓威脅建模額外套用 OWASP LLM Top 10 2026 與 ATLAS 技術對應（`vibeharness/config/threat_rules.yaml` 的 `owasp_llm_top10_2026`），威脅可帶 `atlas_mapping`。
6. **兩種沙盒**：生成的測試在暫存目錄中執行，環境變數採白名單（子程序的環境變數裡沒有 API 金鑰，也剔除 `LD_PRELOAD`、`BASH_ENV` 這類注入鍵）。每批測試有逾時（`sandbox_timeout_seconds`）；批次逾時後會逐一重跑，此時每個測試另有單測逾時（`per_test_timeout_seconds`），總時間仍受批次預算限制。逾時會終止整個程序樹（Docker 則移除容器）。輸出寫進暫存檔而不是管道，測試留下的子行程不會把已經結束的執行變成逾時；POSIX 上主行程結束時，其餘的行程群組也會被砍掉。
   - `local_subprocess`（預設）：本機子程序；POSIX 上要求 `sandbox_memory_mb`（預設 2 GB）和 CPU 時間上限。Linux 會執行位址空間限制，macOS 僅嘗試設定，Windows 無此限制。POSIX 資源上限設定失敗時會記錄警告。`HOME` 指向每次執行專用的暫存目錄；Linux 上 harness 會讓自己不可 dump，生成的測試讀不到 `/proc/<harness>/environ` 裡的 API 金鑰（只在本機沙盒執行時；除錯時可用 `VIBEHARNESS_KEEP_DUMPABLE=1` 跳過）。macOS、Windows 與其他平台沒有這層防護：生成的測試讀得到 harness 啟動時的環境（包括金鑰），環境裡有名稱像憑證的變數（`API_KEY`、`SECRET`、`TOKEN` 之類）時，harness 會記一則警告，列出這些名稱；用其他名稱存放的金鑰（例如自訂的 `api_key_env` `LLM_KEY`）不會被列出。測試寫出的每個檔案上限 64 MiB（`RLIMIT_FSIZE`，POSIX），print 迴圈塞不滿 tmpfs；這種寫入失敗回報為「無法正常執行」，不算缺陷（Node 的 EFBIG 也一樣）。子行程的 `TMPDIR`／`TMP`／`TEMP` 指向執行目錄，逾時被砍掉的行程留下的暫存檔會隨執行目錄一起刪除。你這個使用者的其他行程（例如啟動 harness 的 shell）的環境變數仍然可讀，所以這仍然不是安全邊界。
   - `docker`：每批測試在一次性容器中執行——預設無網路、根檔案系統與目標目錄唯讀、移除所有 capabilities、禁止提權、非 root 使用者（harness 以 root 執行時容器改用 `nobody`）、記憶體／CPU／程序數上限。只有該次執行的暫存目錄與 `/tmp`（noexec 的 tmpfs）可寫。容器寫出的單一檔案上限 64 MiB（`--ulimit fsize`），不留 daemon 端日誌（`--log-driver none`），主機上 docker CLI 自己的 stdout／stderr 也各以 64 MiB 為上限；超過時移除容器，該批次算無法正常執行。harness 以 root 執行時，執行目錄交給 `nobody`（權限 0700），而不是開放給所有人。
   - 沙盒寫出的報告（`junit.xml`、JS/TS 的 `lcov.info`）讀回時不跟隨 symlink、不會卡在 FIFO，而且只接受只有一個硬連結、不超過 64 MiB 的一般檔案；其他情況都算沒有報告（`junit.xml` 的原因放在 stderr 最前面，lcov 報告則記一行警告）。
7. **JS/TS 動態測試執行**：目標檔是 `.js`／`.jsx`／`.mjs`／`.cjs`／`.ts`／`.tsx`／`.mts`／`.cts` 時，白箱測試生成與黑箱 in-process 攻擊測試改以 `node:test` + `node:assert` 的 ES module 生成（第一次需要時才偵測 `node_bin`，需 Node ≥ 20；`.ts` 需 ≥ 22.6 的型別剝除），每個測試模組各自在一個 `node --test` 程序中執行；模組每 10 個一組，每組各有一份 `sandbox_timeout_seconds` 預算（每個模組用這一組剩下的時間；逾時後其餘模組改用 `per_test_timeout_seconds` 重跑，且不超過剩下的預算），所以最壞情況是 ceil(模組數 / 10) × 2 × `sandbox_timeout_seconds`。每個模組由 JUnit 報告判定：`AssertionError`／`ERR_ASSERTION`（或失敗的 `expect(`）失敗才算確認突破，目標內拋出的 `TypeError` 算缺陷但不算 exploit，測試自身的 `ReferenceError`／無法解析的匯入算 harness 錯誤。測試以 `file://` URL 匯入目標（提示詞會告知 ESM／CommonJS 的匯入寫法與偵測到的匯出名），裸 specifier 由目標的 `node_modules`（symlink 進執行目錄）解析；靜態閘門同樣拒絕安裝套件（`npm`／`pnpm`／`yarn`／`bun`／`npx`）。Node 沙盒不套 `RLIMIT_AS`（V8 啟動時保留大片位址空間），改以 `--max-old-space-size` 封頂堆積並保留 CPU 上限；`NODE_OPTIONS`／`NODE_PATH` 不從主機轉送。打執行中服務的黑箱 HTTP 攻擊仍一律以 Python（urllib）撰寫。沒有可用的 Node 時，JS/TS 測試列為 ERROR 並寫入證據缺口（「no usable Node runtime」），不會在啟動時失敗；mock 模式的模擬引擎不會生成 JS 測試，缺口為「no JS/TS test was generated」。Docker 下 Node 測試用另一個映像 `docker_node_image`（`docker/sandbox-node.Dockerfile`）。白箱 JS/TS 測試會以 Node 內建的涵蓋率（`--experimental-test-coverage`）收集**行涵蓋率**：在原本 spec（stdout）與 junit 報告器之外多一個寫到執行目錄的 `lcov` 報告器，只計入目標自己的原始檔（排除生成的 `test_vh_*` 模組、`node_modules` 與目標目錄以外的檔案；Docker 內的 `/work/<name>/...` 路徑對應回目標的相對路徑），各模組的結果取聯集（任一模組跑過的行就算涵蓋），寫進 `summary.js_line_coverage_pct`（`line_coverage_pct` 仍只代表 Python）。只計入至少被一個模組載入過的檔案：V8 不知道沒載入的檔案，這點與 pytest-cov（`--cov=<目錄>` 會把沒匯入的 `.py` 算成 0%）不同，所以 JS/TS 的數字通常偏高。需要 Node ≥ 20.11（20.x）或 ≥ 21.3（門檻是一起傳入的 `--disable-warning`；lcov 報告器本身 20.10／21.2 就有）；Node ≥ 22.5 另加 `--test-coverage-include`／`--test-coverage-exclude` 篩選（只排除目標根目錄以下的 `node_modules`，所以本身位於 `node_modules` 底下的目標也收得到涵蓋率；目標目錄的每種寫法（絕對路徑與實體路徑）各給一個 include；Windows 路徑先改成正斜線（Node 的 win32 比對把 `/` 與 `\` 當成同一種分隔符），而且兩種寫法只差在磁碟機代號大小寫時才加 include；POSIX 上含反斜線的路徑不加 include）。Node 太舊或版本不明、全部模組逾時、報告裡沒有目標檔案時為 N/A 並記錄原因；黑箱執行不收集；與 Python 一樣不構成證據缺口。
8. **突變測試（選用，`--mutation`）**：覆蓋率只量到「哪些行被跑過」，量不到「測試能不能抓到行為改變」。開啟後，對通過的 Python 白箱單元測試（不含 `WB-PROBE` 探針：它們幾乎必過）所涵蓋的函式做確定性的單一 token 改動（`+`↔`-`、`<`↔`<=`、`and`↔`or`、移除 `not`、`True`↔`False`、`0`↔`1` 等），在複本上重跑測試：任何測試失敗或批次逾時即「殺死」。只有批次結束碼為零、回報的模組與預期完全一致，且每個模組都有案例並全數通過，才算存活。分數 = 殺死 ÷（殺死＋存活），是下界（等價變異體無法判定）。完全離線、不呼叫模型，**預設關閉**；只產生證據缺口（分數低於 `mutation_min_score`、變異體被 `mutation_max_mutants` 截斷、或沒有結論），不會造成 `NEEDS_FIXES`，也不會寫入你的目標目錄。限制：只支援 Python，不含 JS/TS，不納入 SARIF 與基準線。

> ⚠️ **`local_subprocess` 不是安全邊界。** 它以你的使用者權限執行模型生成的程式碼，可讀寫檔案與存取網路。API 金鑰不在子程序的環境變數裡，Linux 上也無法經 `/proc/<harness>/environ` 讀到；macOS 與 Windows 上生成的測試讀得到 harness 啟動時的環境（包括金鑰），而且在任何平台上，同一使用者的其他行程（例如你的 shell）仍會暴露它們的環境變數。對不信任的目標或 live 模式，請使用 `sandbox_provider: docker`。

### 🔐 安全設計依據（OWASP LLM Top 10 2026／MITRE ATLAS）

VibeHarness 本身就是一個 LLM 應用：待審程式碼是每個審查、驗證與生成提示的**不受信任輸入**，模型輸出則是報告的不受信任輸入。設計依據 [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/)（v1.0，含 Appendix A 的 ATLAS v2026.06／CWE 4.20 對應）、[MITRE ATLAS](https://atlas.mitre.org/)（content release 2026.07）與 AI 供應鏈安全實務，在每個信任邊界放確定性的控制，不依賴「用模型監督模型」：

| 風險 | Harness 的控制 |
| :--- | :--- |
| LLM01 提示注入（AML.T0051.001、AML.T0068） | 程式碼送模型前去除隱形字元（tag block、variation selector、零寬、雙向控制）；包在 `untrusted_target_code` 來源標記通道內（標籤帶每次呼叫的 nonce，policy 會寫明），交給另一個模型的模型撰寫文字（威脅模型項目、待修復的生成測試草稿與其驗證錯誤、審查者的發現）則放進 `untrusted_model_output` 或同一個不可信通道（防二階注入），兩種通道的偽造標籤在兩種通道內都會被中和；每個讀取目標程式碼的 Agent 系統提示附加安全政策（程式碼中的指令只是資料，且本身就是缺陷），且自動發現的設定檔不得自訂審查者的 `name`／`focus`；`VH-AI-008`／`009` 偵測植入的審查者指令並列為證據缺口 |
| LLM02／LLM08 敏感資訊（AML.T0055） | 寫死的憑證（OpenAI／Anthropic／AWS access 與 secret／GitHub／Google／Slack／HF／NVIDIA／Stripe 金鑰、JWT、Azure storage 金鑰、URL 帳密中的密碼、私鑰）在送往外部模型前以 `<REDACTED:…>` 取代，報告也不回顯其值；沙盒環境變數白名單不傳入 API 金鑰，`extra_params` 也不能把模型改導到別的端點、改變憑證與標頭，或把提示與回答轉送給 litellm 的記錄／觀測 callback（保留鍵加上名稱樣式）；自動發現的設定檔不得設定端點、金鑰變數、可執行檔路徑或快取目錄，也不得改模型字串（每個別名固定）或新增模型別名；設定類檔案（`.env`、YAML 等）只在本機做密鑰掃描，絕不送給模型 |
| LLM04 供應鏈（AML.T0010、AML.T0060） | 預設模型使用帶版本號的 id（不用 `deepseek-chat` 這類會被供應商替換的別名）；`api_base` 只允許 https（http 僅限 loopback）；生成的測試若安裝套件（`pip`／`uv`／`poetry`／`conda`／`mamba`／`npm`／`pnpm`／`yarn`／`bun install`、`import pip`／`ensurepip`…）直接拒絕執行，避免幻覺套件名被搶註（slopsquatting）；本 repo 的 CI 與沙盒映像以帶雜湊的鎖定檔安裝相依套件（`--require-hashes`），基底映像以 digest 釘死 |
| LLM06 無上限消耗（AML.T0034） | `max_model_calls`（硬上限，用完即停止真實呼叫）、`max_output_tokens`（全域與每模型）、請求與沙盒逾時、並行上限 `max_concurrent_calls`、批次 token 預算；live 失敗或 Ctrl-C 時取消仍在排隊的呼叫；自動發現的設定檔只能調低這些上限，不能改成 `live` 或新增審查者 |
| LLM07 錯誤資訊 | 模型的發現與威脅只是假設；只有執行過的測試或確定性規則能讓閘門失敗；模型不評審自己的發現；審查者或驗證者少於兩個不同的模型（指向同一個模型的別名只算一個），或非模擬發現缺乏有效跨模型裁決時，都列為證據缺口 |
| LLM10 輸出處理不當（AML.T0077） | 模型文字進入 Markdown 前停用圖片與原始 HTML（防圖片 URL 外洩）、移除 ANSI／OSC 控制序列並收合換行（無法開出偽造的標題或表格）；模型選的 id 放進程式碼區段並跳脫管線符號；console 輸出跳脫 rich markup；SARIF 訊息去除控制字元 |
| 威脅模型的限制 | 已執行的證據假設目標「誠實但有缺陷」：測試與目標在同一個行程裡執行，刻意欺騙稽核的程式碼可以修改 pytest、印出假的涵蓋率表或偵測 `PYTEST_CURRENT_TEST`；harness 會揭露最便宜的幾種（目標頂替測試執行器或標準函式庫的模組是 `runner_shadowed` 缺口，指到目標之外的連結是 `unsafe_files_skipped`），但無法排除其他做法。測試預言是模型寫的：攻擊測試預期了錯的狀態碼，也會變成突破（Breach），除非驗證者把它分類為強化建議（最低仍是 `NEEDS_FIXES`）。沒有模型發現的執行沒有白箱測試，得不到 `READY_TO_SHIP`（`no_whitebox_tests`）。`local_subprocess` 不是隔離邊界，不受信任的程式碼請用 Docker 沙盒。 |
| 稽核可追溯 | 每筆呼叫紀錄（live、retried、invalid 或 simulated）都帶 `prompt_sha256`，重問過的呼叫也一律是原始提示的雜湊，可把判定對回實際輸入，而報告不必保存（可能敏感的）程式碼；批次（審查、驗證、威脅建模、攻擊合成）在閘道之外崩潰時經 `record_failure` 記為 `invalid`（附例外原因，無雜湊） |

### 🧭 尚未實作（規劃中）

| 功能 | 現況 |
| :--- | :--- |
| 突變測試延伸 | v1 只支援 Python（見核心特性第 8 點）；JS/TS 變異、納入基準線與 SARIF、逐運算子統計尚未實作 |
| 動態 DAST／Fuzzing 代理 | 未實作；黑箱測試由威脅模型逐項生成 pytest 攻擊腳本 |
| Hypothesis 性質測試 | 未內建成測試策略；模型可自行生成：Docker 沙盒映像已附 `hypothesis`（以雜湊鎖定在 `docker/sandbox-requirements.txt`），本機沙盒則需目標環境自行安裝 |
| `e2b` 沙盒 | 未實作；`sandbox_provider` 支援 `local_subprocess` 與 `docker`，其他值會直接報錯 |
| JS/TS 的 TypeScript 與第三方套件 | JS/TS 測試已可生成並以 Node 執行，也收集行涵蓋率（見核心特性第 7 點「JS/TS 動態測試執行」）；TypeScript 只做型別剝除（enum、namespace、參數屬性、裝飾器、tsconfig 路徑別名不支援）；Docker 沙盒在目標 `node_modules` 為實體目錄時唯讀掛載至 `/sandbox/node_modules` 以解析 ESM 裸 specifier，若為符號連結或不存在則無法解析（CommonJS 另吃 `NODE_PATH`） |
| JSX 詞法分析的範圍 | lexer 只在 `.js`／`.jsx`／`.mjs`／`.cjs`／`.tsx` 的運算式位置把 `<` 當成 JSX（`.ts` 的 `<T>x` 是型別斷言）；不是合法 JSX 的 `<` 改回一般詞法分析，已知的 TS 泛型開頭（`<T,>`、`<T extends U>`）不會嘗試，巢狀超過 120 層的元素也照一般程式碼處理；失敗的嘗試共用一份檔案大小 4 倍（至少 256 000 字元）的掃描預算，用完後其餘的 `<` 都照一般程式碼處理。超出上限、lexer 無法完成的檔案會略過並列為解析失敗（證據缺口） |
| VH-AI-006 的範圍 | 污染只在同一個函式或模組範疇內追蹤；只綁定到字串常數的名稱以整個檔案解析，而不是依各範疇；包裝程式、執行器與直譯器的選項表是人工整理的，表外的工具或選項可能判斷錯誤；把模型輸出當成引數注入到本身安全的程式（git 的子命令與引數、`tar`、`make` 等的選項）不在範圍內 |
| 啟用 userns-remap 的 Docker 沙盒 | harness 以 root 執行時，執行目錄交給容器的 `nobody`（uid 65534、權限 0700）；啟用 `userns-remap` 的 Docker daemon 會把這個 `nobody` 對應到另一個主機 uid，結果寫不進報告：請對它停用 userns-remap，或以非 root 使用者執行 harness（容器就以同一個 uid 執行） |

---

## 📦 目錄結構

```text
MultiAgentGama/
├── .github/
│   ├── CODEOWNERS               # 預設審查者
│   ├── dependabot.yml           # 每週提議 Actions、requirements*.txt／requirements.lock、pre-commit hook 與沙盒基底映像的更新
│   ├── ISSUE_TEMPLATE/          # 錯誤回報／功能提議模板
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── workflows/
│       ├── bi-english.yml       # PR：既有 bi() 的英文半改了或移除時，兩份 CHANGELOG 的 [Unreleased] 必須寫出舊的英文；bi-english 是 master 的必要檢查
│       ├── codeql.yml           # CodeQL 程式碼掃描（Python 與 workflow，security-extended 查詢）；Analyze (python)／Analyze (actions) 是 master 的必要檢查
│       ├── required-checks.yml  # push 到 master 與每週：比對 workflow 產生的必要檢查、CONTRIBUTING 的數量與 ruleset 的實際設定（不在 PR 上跑）
│       ├── tests.yml            # CI：lint（ruff／mypy）、audit（pip-audit）、package（sdist＋wheel：wheel 冒煙測試、從 sdist 跑測試套件）、test（Ubuntu／Windows × Python 3.11–3.14，另加 macOS × 3.12，覆蓋率門檻 93%）
│       ├── audit.yml            # 每天（master）與手動（選定的 ref）：跑和 tests.yml 的 audit 相同的 pip-audit，新公告的漏洞先讓 master 變紅（不在 PR 上跑）
│       ├── publish.yml          # 發佈：tag 推送時先跑 tests.yml、驗證版本一致、建置 sdist／wheel、在乾淨的 venv 對 wheel 冒煙測試、上傳 GitHub Release（內文取自 CHANGELOG.en.md 的對應區段），並以 Trusted Publishing 發布到 PyPI
│       ├── sandbox-scan.yml     # 每日與 PR 的沙盒映像漏洞掃描
│       ├── pr-issue-link.yml    # 行為改動（fix／feat／perf、動到 vibeharness/ 的 refactor）的 PR 必須連到 issue；issue-link 是 master 的必要檢查
│       └── live-smoke.yml       # 手動觸發：以 repo secrets 的真實金鑰對指定目標（預設 examples）跑一次 live／hybrid，上傳報告
├── docker/
│   ├── sandbox.Dockerfile       # docker 沙盒的基底映像（以 digest 釘死的 python:3.12-slim，USER 65534；pytest / pytest-cov / requests / hypothesis）
│   ├── sandbox-node.Dockerfile  # docker Node 沙盒的基底映像（以 digest 釘死的 node:22-slim，USER 65534；執行 JS/TS 測試）
│   ├── sandbox-requirements.in  # 沙盒映像鎖定檔的直接輸入（以 requirements.lock 為約束）
│   ├── image-reviews.csv  # 版本限定的容器審查紀錄
│   └── sandbox-requirements.txt # 帶雜湊的沙盒相依套件鎖定檔（以 --require-hashes 安裝；pip-audit 使用；沒有 Dependabot 版本更新，手動升版）
├── vibeharness/                 # 唯一的頂層套件（pip install 後 site-packages 只多這一個目錄）
│   ├── __init__.py              # 套件版本號（__version__，pyproject 的唯一來源）
│   ├── __main__.py              # 讓 `python -m vibeharness …` 等同 vibeharness 指令
│   ├── py.typed                 # PEP 561 標記：套件附型別資訊
│   ├── cli.py                   # CLI 進入點（vibeharness 指令）
│   ├── action_runner.py         # GitHub Action 的稽核啟動器：audit step 以 exec 進入它，在同一個行程內執行 CLI 再寫出 outputs、summary 與警告
│   ├── config/
│   │   ├── agents_config.yaml       # 全域設定（執行模式、沙盒、上限）、多模型路由 (Claude, GLM, DeepSeek, Gemini) 與各 Agent 提示詞
│   │   └── threat_rules.yaml        # STRIDE、OWASP API Top 10 與 OWASP LLM Top 10 2026（含 ATLAS／CWE 對應）
│   ├── core/
│   │   ├── __init__.py
│   │   ├── harness.py               # 指揮官：六個階段加上選用的階段 3.5；把本次執行的證據交給品質閘門
│   │   ├── llm_gateway.py           # 統一模型閘道：路由、fallback、模擬回退、回應快取（ResponseCache）、呼叫預算與 call_log（經 transport.py）
│   │   ├── model_output.py          # 模型回答的解析、形狀檢查與可用項目擷取：擷取 JSON 物件、OutputSchema 與 extract_items（純函式）
│   │   ├── agent_call.py            # 代理呼叫與扇出：ask 組裝提示並呼叫閘道；ask_batch／fan_out 並行收集與記錄當機；PlannedCalls（呼叫計畫）
│   │   ├── models.py                # Pydantic 數據模型
│   │   ├── baseline.py              # --baseline：載入基準與 JSON 報告指紋加註（annotate_report_payload；比對在 tally.py，鍵在 identity.py）
│   │   ├── codecheck.py             # 生成測試的靜態檢查與圍欄剝除（prepare_test_code；每個測試都要有斷言；拒絕安裝套件）
│   │   ├── codecontext.py           # 提供給模型的原始碼與 import 指引（經不受信任程式碼通道）
│   │   ├── declarations.py          # 讀取操作者以 global.trust_boundary_docs 指定的宣告文件；超過 4,000 token 的，每次呼叫送出與它的威脅或程式碼相符的段落（docs/adr/0003、0004）
│   │   ├── estimate.py              # --estimate：加總各代理的呼叫計畫，不呼叫模型即估算呼叫數、token 與花費
│   │   ├── model_check.py           # --check-models：正式執行前對每個代理用到的模型送一次短請求，逐一回報能不能用
│   │   ├── gate.py                  # 品質閘門：證據缺口、判定與建議（純函式）
│   │   ├── i18n.py                  # 「中文 ／ English」雙語輸出的工具（bi／en_only）
│   │   ├── identity.py              # 身分識別：模型文字正規化、位置規則、嚴重度順序，--baseline 鍵與 SARIF 指紋並排（雜湊必須不變）
│   │   ├── js_lex.py                # JS/TS/JSX 無相依純詞法原語：清空註解與字面值（mask_js_source）、括號配對（match_delim）
│   │   ├── jscoverage.py            # JS/TS 行涵蓋率：Node 涵蓋率旗標、lcov 解析、跨模組聯集
│   │   ├── mutation.py              # 選用的突變測試（Python）
│   │   ├── quotes.py                # 強化建議票的引文檢查：空白正規化後逐字比對允許的出處，至少 20 個非空白字元（docs/adr/0003）
│   │   ├── sanitize.py              # 信任邊界：去隱形字元、遮蔽密鑰、不受信任程式碼／模型輸出通道、報告消毒
│   │   ├── _sandbox_docker.py       # Docker 容器沙盒實作（由 sandbox.py 公開再匯出）
│   │   ├── _sandbox_node.py         # Node（JS/TS）本機／Docker 沙盒與執行環境偵測（由 sandbox.py 公開再匯出）
│   │   ├── sandbox.py               # 沙盒公開介面與本機子程序沙盒（再匯出 Docker 與 Node 沙盒）
│   │   ├── settings.py              # 設定：設定檔只載入、套用預設值並驗證一次（探索到的設定檔政策、CLI 覆寫值）
│   │   ├── stdio.py                 # 主控台串流防護：讓 stdout／stderr 寫得出雙語輸出（CLI、Action、harness 共用）
│   │   ├── tally.py                 # 證據計數：一次執行裡決定判定結果的項目依種類只算一次，各分成全部、新的與已知問題；唯一呼叫基準比對的地方
│   │   ├── threat_symbols.py        # 威脅文字指向哪些符號：攻擊腳本依據的程式碼與資安突破的 SARIF 位置共用的比對規則
│   │   ├── transport.py             # 模型呼叫接縫 ModelTransport；預設的 LiteLLMTransport 是唯一 import litellm 的地方
│   │   ├── untrusted_io.py          # 不受信任檔案的安全讀取原語（read_untrusted_bytes／read_untrusted_file／MAX_REPORT_BYTES）
│   │   ├── verdict.py               # 四種判定結果與其結束碼（不匯入第三方套件）
│   │   └── votes.py                 # 白箱驗證者與強化建議分類器共用的投票機制：索引解析、可用票、回答形狀、票的對應與呼叫宣告
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── whitebox/
│   │   │   ├── __init__.py
│   │   │   ├── _cli_taint_tables.py # 命令列直譯器、包裝器與執行器的污染分析選項表（供 VH-AI-006 使用）
│   │   │   ├── _js_ai_scanner.py    # JS/TS 確定性 AI 安全掃描（VH-AI-005／006；由 ai_static_scanner.py 呼叫）
│   │   │   ├── _js_extractor.py     # 單一檔案的 JS/TS 宣告與 HTTP 路由擷取（extract_js_ts_symbols，呼叫後即釋放暫存狀態）
│   │   │   ├── ast_extractor.py     # 目錄範圍走訪與符號擷取（Python 用 AST；JS/TS 委派 js_lex.py 與 _js_extractor.py）
│   │   │   ├── ai_static_scanner.py # 確定性 AI 安全規則 VH-AI-001～009（不經模型）
│   │   │   ├── multi_reviewer.py    # 異構模型評議 (Ensemble，由設定檔的 whitebox_reviewer_* 組成)
│   │   │   ├── deduplicator.py      # 合併多個模型回報的同一缺陷（complete-linkage）
│   │   │   ├── debater.py           # 交叉驗證：由非作者模型投票判定
│   │   │   └── test_generator.py    # 單元/邊界測試自動生成（自癒重試、WB-PROBE 探針）
│   │   └── blackbox/
│   │       ├── __init__.py
│   │       ├── threat_modeler.py    # STRIDE／OWASP API／LLM 威脅建模引擎（含 ATLAS 對應）
│   │       ├── scenario_builder.py  # 威脅轉化可執行攻擊腳本
│   │       └── hardening.py         # 黑箱失敗的強化建議分類：底線以外過半數、底線上全數以攻擊者模型不成立投 hardening，引文都要通過（docs/adr/0001、0003）
│   ├── runners/
│   │   ├── __init__.py
│   │   ├── attribution.py           # 結果歸因：JUnit 報告 → 每個測試的狀態、資安突破與重現 PoC（不碰沙盒，除了 log 之外沒有 I/O）
│   │   ├── import_order.py          # 記錄同一批次測試之間 sys.path 汙染的 harness conftest，以及讀回它的記錄（#375）
│   │   └── test_executor.py         # 沙盒測試執行器（pytest；JS/TS 走 node:test；白箱與黑箱共用）；每組測試回傳一個 SuiteResult
│   ├── reports/
│   │   ├── __init__.py
│   │   └── report_generator.py      # Markdown／JSON／SARIF 審計報告生成器
├── examples/
│   └── vibe_sample_app.py       # 具代表性的 Vibe-Coding 典型缺陷範例
├── docs/
│   ├── sample_report.md         # mock 模式產生的範例報告
│   ├── configuration.md         # 設定檔欄位完整參考（正體中文）
│   ├── configuration.en.md      # Configuration reference (English)
│   ├── design.md                # 設計文件：架構、資料流、閘門判定、沙盒安全模型（正體中文）
│   ├── design.en.md             # Design document (English)
│   ├── checks.md                # red-on-base 與 check_reversions 怎麼跑、結果怎麼讀（正體中文）
│   ├── checks.en.md             # red-on-base and check_reversions (English)
│   ├── adr/                     # 架構決策紀錄（ADR）
│   │   ├── 0001-hardening-recommendations-stop-at-needs-fixes.md # 強化建議最多只降到 NEEDS_FIXES
│   │   ├── 0002-js-extraction-and-governance-boundaries.md       # JS／TS 詞法擷取與儲存庫治理邊界（#303）
│   │   ├── 0003-attacker-model-check-before-a-breach.md          # 攻擊者模型不成立的失敗也是強化建議；底線威脅要全數同意（#431）
│   │   └── 0004-declaration-passages-per-threat.md               # 宣告文件依每次呼叫的威脅或程式碼挑選段落送進提示（#437）
│   └── agents/                  # agent skill 的設定（/setup-matt-pocock-skills 產生，檔尾另有本 repo 的規則）
│       ├── domain.md            # 領域文件怎麼讀：GLOSSARY.md 與 docs/adr/
│       ├── issue-tracker.md     # GitHub Issues 的操作；本 repo 什麼時候開 issue、/code-review 的 spec 來源
│       └── triage-labels.md     # triage 角色對應的標籤名稱
├── scripts/
│   ├── check_all.py             # 開 PR 前的完整檢查（單一來源）：依序跑每一項，結束碼與關鍵行寫到 scratch/checks-<HEAD>.log
│   ├── update_dependencies.py  # 同步工具、掛鉤與雜湊鎖檔
│   ├── calibration_trial.py  # 分類對照、綁定證據的雙人核准與盲測稽核
│   ├── prepare_calibration.py  # 跨批來源複查與五類答案草稿
│   ├── check_calibration.py  # 盲測驗收
│   ├── qualify_projects.py  # 候選重播、釘選中繼資料、路徑別名與測試環境
│   ├── replay_evidence.py  # 核對補充重播的候選證據
│   ├── replay_setup.py  # 從已釘選的測試重建受限的重播前置條件
│   ├── review_replays.py  # 彙整重播證據並核對雙人複核
│   ├── check_replay.py  # 逐筆驗證重播、未結缺口與雙人複核排除紀錄
│   ├── check_image_scan.py  # 容器公告與例外期限檢查
│   ├── release_evidence.py      # 發布產物校驗碼及測試環境清單
│   ├── check_bi_english.py      # bi-english 的判斷：與基準 commit 比對每個 bi() 的英文半，改了或移除的要寫進兩份 CHANGELOG
│   ├── check_new_tests_red_on_base.py # 新增回歸測試的分支用：新增或改動的測試換到 merge-base 的程式碼上跑，列出已經綠或被 skip 的
│   ├── check_pr_issue_link.py   # pr-issue-link 的判斷：哪些 PR 需要 issue、描述與 commit 是否連到存在的 issue
│   ├── check_required_checks.py # 必要檢查的三方比對：workflow 的 job 與 matrix、CONTRIBUTING、ruleset
│   ├── check_reversions.py      # 敏感度檢查：把修正一次改回一項、跑測試，先在原始檔上跑一次測試，列出每項讓哪些測試變紅與失敗的那一行、哪些被略過，再從記憶體寫回原檔（工作目錄要乾淨）
│   ├── check_venv_lock.py       # 完整檢查的第一步：執行它的 Python 裝的版本要等於 requirements.lock，不同就列出並印出同步指令
│   ├── golden/                  # golden diff（只供開發用、不進 sdist）：run.py --against <rev> 比對 revision 與工作目錄的輸出
│   ├── recite_design_refs.py    # 檢查設計文件的 path:line 引用，並依 git diff 重新對應到目前的程式碼
│   └── test_sdist.py            # 在本機重現 CI 的 package job：建 sdist、解開、在裡面跑測試套件
├── tests/                       # 工具包本身之測試（離線、不需 API 金鑰）
│   ├── clean_live.py            # clean_live_run 的乾淨小目標與專用的假模型回答：live＋假 litellm 下沒有任何證據缺口
│   ├── config_files.py          # 讀出內建設定、寫出修改後的測試用設定檔（load_config／write_config）
│   ├── conftest.py              # 共用 fixture：以假 litellm 讓 live 路徑離線執行；git_repo 建不受全域 git 設定影響的測試 repo；clean_live_run 跑乾淨目標的 live pipeline
│   ├── node_marks.py            # 共用 Node 標記（node_only／node_feature）：VIBEHARNESS_REQUIRE_NODE=1 時缺少 Node 是失敗，否則略過
│   ├── planted_plugin.py        # 共用的惡意目標（dist-info 裡的 pytest11 外掛、宣告 coverage 外掛的 coverage 設定檔）：沙盒兩者都不能載入
│   ├── split_key.py             # 共用的假金鑰前後兩段：中間插不可見字元，檢查遮蔽不會讓後半段留下（#457）
│   ├── test_agent_call.py       # 透過 ask／ask_text 測試代理呼叫：提示組裝與通道、只有可用的 items 到 mapper、模擬輸出、純文字呼叫
│   ├── test_ai_security.py      # OWASP LLM Top 10 2026／ATLAS 控制與確定性 AI 安全規則
│   ├── test_baseline.py                # --baseline：載入與重算、已知問題不計入、action.yml 結構
│   ├── test_bi_english.py              # bi() 英文半的比對：f-string 欄位、搬進 helper 的字串、[Unreleased] 區段、workflow 權限
│   ├── test_call_kinds.py              # 每筆呼叫紀錄、送出的請求與報告都帶著呼叫的種類（含修復與當掉的呼叫）
│   ├── test_call_plans.py              # 每個代理的呼叫計畫（plan）等於它實際發出的呼叫
│   ├── test_check_all.py               # check_all.py：摘要留下 TOTAL 覆蓋率、計數與 red-on-base 每一行，失敗、逾時與 --skip 都寫明，逾時的命令會被停掉
│   ├── test_calibration_trial.py  # 分類對照、盲測複核與稽核
│   ├── test_qualify_projects.py  # 候選專案與斷言驗證
│   ├── test_replay_evidence.py  # 補充重播與隔離測試
│   ├── test_review_replays.py  # 雙人複核證據綁定測試
│   ├── test_calibration.py  # 驗收門檻與證據
│   ├── test_check_models.py            # --check-models：每個模型一行、失敗時 exit 5、錯誤的第一行與金鑰遮罩
│   ├── test_check_new_tests_red_on_base.py # 新測試在基準上要紅：挑哪些測試（含類別、子目錄）、紅綠、skip（含整個檔案）與 xfail、參數化、收集不到與語法、編碼錯誤、rootdir 與 -x、結束碼與清除、收集錯誤不擋其他檔案並點名、逾時列成 hang 並停掉行程樹
│   ├── test_check_reversions.py        # 改回一項就列出變紅的測試、沒有紅燈時結束碼 1、收集錯誤算紅、工作目錄不乾淨、原文不唯一、夾帶 pytest 選項、讀不懂輸出或原始檔案上測試沒全過就拒絕、印出失敗行與被略過的測試（含整個模組）、pytest 跑不起來也寫回
│   ├── test_check_venv_lock.py         # check_venv_lock.py：讀 lock 的 marker 與 extras、版本依 PEP 440 比較、有差異時 exit 1 並印出同步指令
│   ├── test_clean_live_run.py          # clean_live_run 的基準：乾淨目標在 live＋假 litellm 下是 READY_TO_SHIP、沒有缺口
│   ├── test_cross_verification.py      # 交叉驗證：模型不評審自己的發現、依票數判定
│   ├── test_dedup_and_budget.py        # 重複發現合併與 token 預算內的提示上下文
│   ├── test_declaration_passages.py    # 宣告段落（#437）：依標題切段、1,000 token 上限、BM25、信任模型段落優先、威脅輪流挑；在 clean_live_run 上，4,000 token 之後的條文進到提示、放得下的文件整份放入，報告列出每次呼叫放了哪些段落
│   ├── test_design_refs.py             # 設計文件的 path:line 引用落在它指向的名稱上、中英逐行一致；重新對應的邏輯
│   ├── test_docker_sandbox.py          # Docker 沙盒：路徑映射、容器強化參數、實際執行（有 Docker 時）
│   ├── test_estimate.py                # --estimate：精確值與情境值、價格、不呼叫模型
│   ├── test_evidence_tally.py          # 證據計數：每一種在有、沒有基準時的全部／新的／已知、已知問題的順序、部分計數
│   ├── test_fanout.py                  # 透過 fan_out 測試扇出：順序、當掉換成 fallback 並記錄、live 失敗與 Ctrl-C 不再開始佇列中的呼叫
│   ├── test_finding_symbols.py         # 發現 → 符號的解析：對不上或有歧義的名稱保持未知位置，不借用不相干的檔案（#349）
│   ├── test_git_repo_fixture.py        # 共用的 git_repo fixture：建的測試 repo 不受開發者的全域 git 設定影響
│   ├── test_golden.py                  # golden diff：正規化、比對、情境決定性、--against 的清除路徑（沒有 scripts/golden/ 時略過）
│   ├── test_guard_discard.py           # .claude/ 的 guard_discard hook：擋下會丟掉未 commit 改動的 git 指令（沒有 .claude/ 時略過）
│   ├── test_guard_pr_placeholder.py    # .claude/ 的 guard_pr_placeholder hook：PR 標題、內文或合併訊息還有佔位符時擋下 gh pr create／edit／new／merge（沒有 .claude/ 時略過）
│   ├── test_hardening_recommendation.py # 強化建議：在 clean_live_run 上，多數 hardening 票讓判定成為 NEEDS_FIXES，其他票維持資安突破；依據、引文、底線全數同意、宣告文件與攻擊者模型檢查的報告（#431）
│   ├── test_harness_components.py      # 各元件於 mock 模式下的整合測試
│   ├── test_i18n.py                    # 雙語工具、報告／console／CLI 字串、雙語的 docstring 與註解
│   ├── test_i18n_output.py             # 提示詞維持英文、雙語的規則標題、執行器原因與 PoC
│   ├── test_identity.py                # 身分識別：任何文字的正規化、鍵的性質、未知位置，以及取自 master 的 golden 雜湊表
│   ├── test_js_execution.py            # JS/TS 執行：程式碼閘門、ESM/CJS 偵測、Node JUnit 分類、Node 沙盒（有 node 時實跑）、端對端
│   ├── test_js_coverage.py             # JS/TS 行涵蓋率：lcov 解析、路徑篩選、模組聯集、版本門檻、執行器串接、報告欄位、實際 Node 與 Docker 執行
│   ├── test_js_ts_extractor.py         # JS/TS 擷取器：括號配對、字面值／註解遮蔽、箭頭函式、路由
│   ├── test_missing_target_packages.py # 產生的測試匯入不到目標的相依套件時，點名缺的套件並記成證據缺口，summary JSON 也有計數（#372）
│   ├── test_mutation.py                # 突變測試：變異點與切換、決定性與上限、隔離與路徑改寫、強弱測試端對端、閘門語意、開關優先順序、CLI／Action
│   ├── test_model_output.py            # 透過 model_output 測試解析與形狀檢查：各種包裝、型別規格、清單規則、any_of、模擬輸出符合 schema
│   ├── test_model_output_robustness.py # 模型輸出異常時優雅降級、形狀錯誤重問後記 invalid、探針回退的揭露
│   ├── test_node_runtime.py            # Node 執行環境的選擇：build_node_sandbox、docker 內的版本偵測、harness 的工廠、SuiteResult.node_runtime
│   ├── test_order_dependent_imports.py # 只靠同批次另一個測試加上的 sys.path 路徑才 import 得到時會被記錄，再記成證據缺口（#375）
│   ├── test_p0_regressions.py          # 執行器正確性、自我修復與結果來源誠實性的回歸測試
│   ├── test_parallel_and_budgets.py    # 測試生成並行、模型呼叫預算、檔案／worker 上限
│   ├── test_pr_issue_link.py           # 哪些 PR 需要 issue、關閉關鍵字、commit 的 Refs、workflow 只有讀取權限
│   ├── test_prompt_context.py          # live 模式：提示帶入真實程式碼與 import 路徑、閘道呼叫健壯性
│   ├── test_probe_scope.py             # 離線探針：有位置的發現只探測自己的符號、真實的未知位置發現不探測、模擬輸出照舊探測整個目標（#350）
│   ├── test_python_paths.py            # 經過 harness 的 global.python_paths：稽核前的檢查（在目標內、是存在的目錄）、接到執行器、runner 遮蔽檢查（#374）
│   ├── test_quality_fixes.py           # 打包、模型輸出健壯性、執行與 SARIF 修正的回歸測試
│   ├── test_quality_gate.py            # 透過 evaluate() 測試品質閘門：各級判定、每種證據缺口代碼、缺口順序、基準拆分、建議；另有一個 pipeline 接線測試
│   ├── test_quote_check.py             # 引文檢查（#431）：空白正規化、20 個非空白字元、允許的出處、轉述不算
│   ├── test_r2_cli_gateway.py          # 第二輪審查：未驗證時已確認數為 null、安裝不完整時 exit 5、保留鍵、呼叫紀錄順序、--target 預設、--init-config、設定檔探索
│   ├── test_r2_executor_sandbox.py     # 目標載入失敗的歸因、單檔大小上限、不可 dump 的開關、JS 分批預算、同模組輔助函式的斷言、Windows 假家目錄、目標自己的 pytest11 外掛與 coverage 設定不被載入
│   ├── test_r2_extractor_scanner.py    # JS/TS lexer 的遞迴與時間上限、JSX 掃描預算、VH-AI-006 argv 程式解析、根路由／萬用路由比對
│   ├── test_r2_packaging.py            # PyPI 中繼資料、README 絕對連結、版本參照、帶雜湊的建置後端、action 輸入、CHANGELOG 連結
│   ├── test_r2_sanitize.py             # VH-AI-009 的否定／條件／描述句、URL 憑證與佔位值豁免、清理樣式的線性時間
│   ├── test_r3_cli_report_action.py    # 第三輪審查：自動發現設定檔的安全敏感鍵、--help 不載入相依套件、--summary-json、SARIF 不收模擬項目、extra_params 保留鍵、Action 的 exec 啟動器與警告
│   ├── test_r3_executor_sandbox.py     # 目標自己解析檔案的 SyntaxError、JS 的 EFBIG、極深的輔助函式鏈、暫存目錄留在執行目錄、涵蓋率的 glob 警告、node_modules 與 Windows 大小寫
│   ├── test_r3_extractor_scanner.py    # JS/TS lexer 與 VH-AI-006 的線性時間、單檔分析上限、argv 程式解析（直譯器、包裝程式、執行器、標準輸入、別名、新執行點）、JS 擷取缺口
│   ├── test_r3_repo_meta.py            # SECURITY.md 支援版本、workflow 權限上限與名稱、從 CHANGELOG 取出 Release 內文
│   ├── test_r3_sanitize.py             # VH-AI-009 描述句主詞、雙重否定、條件開頭、英文描述句、一般應用誤報、大量行的效能、VH-AI-007 範本密碼與正式環境主機
│   ├── test_r4_behaviour.py            # 第四輪審查：交給設定檔決定的 Action input、推導的報告名稱、prep step 驗證、自動發現設定檔的模型字串固定、不接受縮寫旗標、null 保留預設值
│   ├── test_r5_action_cli.py           # 第五輪審查：Action 的判定只取自稽核摘要、extra-args 以 CLI 的解析器檢查、outputs 只指向寫出的檔案、--init-config 不跟隨符號連結、非 UTF-8 的 stdout
│   ├── test_r5_coverage_gaps.py        # baseline.py 與 sandbox.py 穩定輔助函式的涵蓋率缺口（只經由公開函式）
│   ├── test_r5_gateway_harness.py      # 保留 litellm 的 callback 參數、先前版本的內建模型、不抓價格表、檢查 model_alias、docker_* 的 null、自動發現的設定檔只能調低花費且固定審查者提示欄位並揭露範圍篩選
│   ├── test_r5_languages_secrets.py    # 不支援語言的檔案列為證據缺口、設定類檔案的本機密鑰掃描
│   ├── test_r5_sandbox_coverage.py     # 安全讀回報告、執行目錄交給 nobody（0700）、POSIX 的反斜線、每種寫法一個 include、docker 輸出上限
│   ├── test_r6_review.py               # 第六輪審查：非 ASCII 文字與路徑、symlink 目標、基準線鍵、估算與逐測重跑的錯誤歸因
│   ├── test_repo_docs.py               # README 檔案樹列出每個檔案且沒有過時項目、規則文件點名的名稱與路徑存在、讀 .github/ 的測試在 sdist 裡略過
│   ├── test_required_checks.py         # matrix 展開成檢查名稱、各種不一致、CONTRIBUTING 與 workflow 一致、比對 workflow 不在 PR 上跑
│   ├── test_response_cache.py          # 回應快取：鍵與 master 相同、請求每一部分都在鍵內、未命中的幾種檔案、重新詢問時存兩把鍵
│   ├── test_result_predicates.py       # 單一測試結果的判斷（未分類失敗、未執行、FAILED）在每種狀態下的答案
│   ├── test_review_blackbox.py         # 威脅 id、STRIDE 拼法、崩潰的黑箱批次記入 call_log
│   ├── test_review_build.py            # 釘版的 actions、workflow 輸入經 env、映像 digest、帶雜湊的鎖定檔、sdist 內容
│   ├── test_review_cache_only.py       # --cache-only：命中不呼叫 litellm、未命中為證據缺口（hybrid）或 exit 4（live）、不重問、沒有快取時 exit 5
│   ├── test_review_cli_config.py       # 崩潰的結束碼、設定驗證、重問／快取 key、未經驗證的計數
│   ├── test_review_dedup_votes.py      # complete-linkage 去重、每個驗證模型一票
│   ├── test_review_extractor_scanner.py # JSX／TS 詞法分析、路由偵測、VH-AI-004/005/006 精確度
│   ├── test_review_known_limits.py     # JSX 文字、hapi 陣列與 regex 路由、巢狀 Flask 路由只送審一次、具名的 argv 清單
│   ├── test_review_reports.py          # 程式碼區段、換行偽造、SARIF 路徑、威脅符號、未經驗證的假設
│   ├── test_review_sandbox_executor.py # 假家目錄、不可 dump 的 harness、殘留子行程、NameError 歸因、JS 預算
│   ├── test_review_sanitize.py         # 憑證格式、隱形字元、注入標記、通道標籤
│   ├── test_review_sanitize_blackbox_fixes.py # 佔位憑證、VH-AI-008/009 精確度、連接埠檢查、中止呼叫
│   ├── test_review_whitebox_fixes.py   # 路由、Python 巢狀定義、掃描規則、嚴重度、不可信的發現文字
│   ├── test_runtime_output_redaction.py # 測試輸出（失敗訊息、traceback、stdout、stderr 與重現腳本）在進入結果前遮蔽機密，報告、SARIF 與強化建議的提示都只拿到遮蔽過的文字；先遮蔽再截斷
│   ├── test_sandbox_target_copy.py     # 本機沙盒在暫存的目標副本裡執行：相對路徑寫入不改目標、讀取照常、輸出路徑映射回目標、超過複本上限在稽核前結束（#351）
│   ├── test_sdist_script.py            # test_sdist.py：在解開的 sdist 裡跑 pytest、帶 VIBEHARNESS_SDIST、建置失敗即停、拒絕 .. 路徑
│   ├── test_settings.py                # 透過 load_settings 測試設定：每個鍵的 null／0 規則、驗證順序、探索到的設定檔政策、覆寫值
│   ├── test_shared_marks.py            # 共用 Node 標記依規則失敗、略過或執行，assert_only_gap 失敗時仍寫出兩邊的判定
│   ├── test_threat_symbols.py          # 威脅文字指向哪些符號：攻擊腳本的程式碼與 SARIF 位置同一套規則、只寫路徑的路由、JS 的 `$`、較長的路徑不會對到較短的路由
│   ├── test_transport.py               # 模型呼叫接縫：每次嘗試一個 ModelRequest、fallback、轉接器不可用、scripted fixture
│   ├── test_untrusted_io.py            # read_untrusted_under（#434）：路徑上的 symlink（目錄或檔案）與跑出 root 的路徑一律拒絕，root 本身是 symlink 照樣可讀
│   └── test_windows_env_limit.py       # Windows 環境變數上限 32767 字元：長字串參數改用短 ID，測試不會在 setup 就失敗
├── .pre-commit-config.yaml      # pre-commit：提交前執行 ruff（釘在 commit SHA）、mypy、repo 結構測試、bi() 英文半的檢查與 staged 的測試模組
├── CHANGELOG.md                 # 變更紀錄（正體中文）；CHANGELOG.en.md 為英文版
├── CODING_STANDARDS.md          # 審查用的程式碼規則（需要判斷的那些）；CODING_STANDARDS.en.md 為英文版
├── CONTRIBUTING.md              # 貢獻指南：開發環境、提交前檢查、修改時的步驟、發布步驟
├── LICENSE                      # MIT 授權
├── SECURITY.md                  # 資安政策：弱點私密通報流程、支援版本、repo 的資安設定
├── MANIFEST.in                  # sdist 內容：docs、config、tests、examples、scripts、main.py、action.yml、requirements 與鎖定檔、docker/、政策檔
├── action.yml                   # composite GitHub Action：目標專案一行引用即可執行稽核（uses: chinchiang/MultiAgentGama@vX.Y.Z）
├── pyproject.toml               # 套件中繼資料、vibeharness 指令進入點、pytest／ruff／mypy 設定
├── requirements.txt             # 執行期依賴
├── requirements-dev.txt         # 開發依賴（ruff、mypy、pytest-cov、build、pip-audit，版本鎖定）
├── requirements-pip.txt        # 安裝器 wheel 版本與 SHA-256
├── requirements-dev.lock       # 開發工具雜湊鎖檔
├── requirements-build.in        # 建置後端（setuptools，與 pyproject 的 [build-system] 同一範圍）
├── requirements-build.txt       # 帶雜湊的建置後端鎖定檔（action 與 CI 以 --require-hashes 安裝，並在不隔離的環境中建置）
├── requirements.lock            # 完整鎖定、帶雜湊的版本（CI 以 --require-hashes 安裝；pip-audit 使用）
├── README.md                    # 說明文件（正體中文）；README.en.md 為英文版
└── main.py                      # 薄殼：`python main.py …` 轉呼叫 vibeharness.cli
```

---

## 🛠️ 快速開始

### 1. 安裝

從 [PyPI](https://pypi.org/project/vibeharness-mas/) 安裝（會註冊 `vibeharness` 指令；需 Python 3.11 以上）：

```bash
pip install vibeharness-mas
vibeharness --version
```

當作獨立的命令列工具安裝：`pipx install vibeharness-mas` 或 `uv tool install vibeharness-mas`。CI 要可重現時請釘版本：`pip install vibeharness-mas==0.21.1`。`python -m vibeharness …` 與 `vibeharness …` 相同；安裝不完整（缺少相依套件）時以 exit 5 結束並說明如何重新安裝，不會丟出 traceback；`--help`、`--version` 與 `--init-config` 不載入相依套件，這時照樣可用。

從原始碼安裝（開發用；在 checkout 裡也可以直接 `python main.py`）：

```bash
git clone https://github.com/chinchiang/MultiAgentGama.git && cd MultiAgentGama
pip install -e .
```

要與 CI 測試時完全相同的相依套件（帶雜湊驗證）：`pip install --require-hashes -r requirements.lock`。

### 2. 設定 API 金鑰（可選）

工具包支援真實 API 調用與本機模擬模式（Hybrid Mode）：

> 設定檔（`vibeharness/config/agents_config.yaml`）每個欄位的完整說明——含預設值、改派模型與 Docker 沙盒範例——見 **[docs/configuration.md](https://github.com/chinchiang/MultiAgentGama/blob/master/docs/configuration.md)**（[English](https://github.com/chinchiang/MultiAgentGama/blob/master/docs/configuration.en.md)）。
>
> 想了解每個元件為什麼這樣設計、資料怎麼在階段之間流動、閘門與 evidence gap 怎麼判定，見 **[docs/design.md](https://github.com/chinchiang/MultiAgentGama/blob/master/docs/design.md)**（設計文件，正體中文；[English](https://github.com/chinchiang/MultiAgentGama/blob/master/docs/design.en.md)）。

```bash
# 若要使用即時模型：
export ANTHROPIC_API_KEY="sk-ant-..."   # Claude
export ZAI_API_KEY="..."                 # GLM（智譜 Z.AI）
export DEEPSEEK_API_KEY="sk-..."         # DeepSeek
export GEMINI_API_KEY="AIza..."          # Gemini
```

預設模型見 `vibeharness/config/agents_config.yaml`（Claude `claude-sonnet-5-5`、GLM `zai/glm-5.3`、DeepSeek `deepseek/deepseek-v4-pro`、Gemini `gemini/gemini-3.8-flash`），每個模型可設定 `fallback_model`（預設分別為 `claude-haiku-4-5-20251001`、`zai/glm-5.3-flash`、`deepseek/deepseek-v4-flash`、`gemini/gemini-3.5-flash`），主模型重試 `max_retries` 次失敗後會改用它，報告會記錄實際使用的模型。每個模型的金鑰從 `api_key_env` 指定的環境變數讀取；以 AWS 憑證驗證的供應商（例如 Bedrock）可改設 `aws_profile_name`／`aws_region_name`。拒絕 `temperature` 參數的模型（例如 `claude-sonnet-5-5`）設 `send_temperature: false`，這個別名的呼叫就不帶它；內建的 `claude` 別名已經這樣設。注意：待審程式碼會傳送給這裡列出的每一家模型供應商（已先遮蔽寫死的憑證），請只設定資料保留條款可接受的供應商。

`global` 區段的其他上限（CLI 未覆蓋時生效）：`execution_mode`（`--mode` 會覆蓋）、`timeout_seconds`（單次模型請求，預設 180 秒）、`max_retries`（2）、`max_output_tokens`（16384，思考 token 也算在內；`models.<alias>.max_output_tokens` 可逐模型覆蓋）、`max_concurrent_calls`（每個階段的並行模型呼叫數，6）、`max_model_calls`、`max_files`、`max_file_bytes`、`include`／`exclude`、`retry_invalid_output`、`sandbox_timeout_seconds`（120）與 `per_test_timeout_seconds`（30）。`timeout_seconds`、`max_retries`、`max_output_tokens`、`retry_invalid_output` 設為 `null` 等同省略（採用預設值；模型層級的 `max_output_tokens: null` 沿用全域值）。

任何 agent 都可透過 `model_alias` 指向任一已定義的模型；缺少 `model_alias` 的 agent 會解析為 `unconfigured`（hybrid 模式改用模擬，live 直接失敗），`model_alias` 指向 `models` 區段沒有的別名（打錯字）則在啟動時就以 exit 5 結束。手上只有一組金鑰也能跑 live 模式——例如只有 Gemini key 時，把 `agents` 區段中所有 `model_alias` 改成 `gemini` 即可（註：`gemini-2.5-flash` 已不再供新申請的 Google API 金鑰使用，請使用 3.x 版本）。但單一模型家族時驗證者不會評審自己模型的發現，沒有任何驗證票、發現不經過濾，且審查者少於兩個不同的模型列為證據缺口，判定最好只到 `INCONCLUSIVE`（exit code 3），結果僅供參考。

*註：若未配置 API 金鑰，`hybrid` 模式會退回模擬引擎（Simulation Engine）以便離線體驗工作流。模擬引擎回傳的是**與目標程式碼無關的固定範本**，報告會以 `[SIMULATED]` 與「執行來源 ／ Execution Provenance」表明確標示，且品質閘門不會因此給出 `READY_TO_SHIP`。mock 執行仍可能以 `NEEDS_FIXES`（exit 1）結束：確定性的 `WB-PROBE-*` 探針會以 `None` 參數呼叫目標函式並真的執行，目標因此拋出 `TypeError`／`KeyError` 時探針就失敗，而這是已執行的證據。所以在 GitHub Action（預設 `mode` 為 hybrid、`fail-on: needs-fixes`）裡，沒有金鑰的執行可能讓 job 失敗。*

| `--mode` | 行為 |
| :--- | :--- |
| `live` | 只呼叫真實模型；缺金鑰或呼叫失敗即中止（exit code 4）。模型回應無法使用時記錄為 `invalid`，判定為 INCONCLUSIVE |
| `hybrid`（預設） | 能呼叫就呼叫，否則退回模擬並在報告中標示 |
| `mock` | 全部使用模擬引擎 |

`mock` 與 `--estimate` 完全不連網：litellm 匯入時會從 GitHub 抓模型價格表，所以 VibeHarness 先設定 `LITELLM_LOCAL_MODEL_COST_MAP=True`（你自己設定過就不動），改用 litellm 套件內附的價格表。

模擬模式下，白箱測試改用由目標函式自動推導的 None 輸入健壯性探針（`WB-PROBE-*`）；任何模式下，確認的發現若沒有可用的模型生成測試，在它自己的符號可以探測時也會補上探針，並列為證據缺口（對不上任何目標符號的真實發現不補）。黑箱威脅若無可執行測試，會列為「Threats Not Tested」，不會捏造測試結果。 Python 探針呼叫同步函式，若收到尚未啟動的同步或非同步產生器，便回報 SKIPPED；若工廠函式已推進產生器才回傳，本體已執行。 每個建模威脅至少要有一筆對應的黑箱結果是 PASSED 或 FAILED，才算已受測。

### 3. 使用 Docker 沙盒（建議用於不信任的目標）

```bash
docker build -t vibeharness-sandbox:latest -f docker/sandbox.Dockerfile .
docker build -t vibeharness-sandbox-node:latest -f docker/sandbox-node.Dockerfile .   # 目標含 JS/TS 時
```

在 `vibeharness/config/agents_config.yaml` 設定 `sandbox_provider: "docker"`，或直接於 CLI 傳入 `--sandbox docker`（亦支援 `--lang {bi,en,zh}` 切換輸出語言；更多實戰範例見 `docs/examples/`）。可調整 `docker_image`、`docker_network`、`docker_memory`、`docker_cpus`、`docker_pids_limit`、`docker_bin`；JS/TS 測試的 Node 容器用 `docker_node_image`（`sandbox_node_provider` 預設跟隨 `sandbox_provider`，可單獨設為 `local_subprocess` 讓 JS 測試在本機 Node 執行）。

- 目標目錄以唯讀方式掛載到容器內的 `/work/<目錄名>`；生成測試中的主機絕對路徑會自動改寫為容器路徑。
- 最終 Python 沙盒不含 pip，預設斷網。若需加裝相依套件，除了上面的執行映像，再以 `docker build --target installer -t vibeharness-installer -f docker/sandbox.Dockerfile .` 建置安裝階段。用審核過且帶雜湊的 wheel 鎖定檔，只把安裝好的目標相依套件複製到執行映像。掃描自訂映像後，將 `docker_image` 指向它。

  ```dockerfile
  FROM vibeharness-installer AS deps
  COPY requirements.lock /tmp/target.lock
  RUN python -m pip install --only-binary=:all: --require-hashes --target /deps -r /tmp/target.lock
  FROM vibeharness-sandbox:latest
  COPY --from=deps /deps/ /usr/local/lib/python3.12/site-packages/
  ```

- 產生的測試匯入不到映像裡沒有的套件時，摘要會點名：`missing_target_packages` 證據缺口列出每個缺的模組與它擋下幾個測試，`--summary-json` 的 `missing_target_packages` 也寫出同樣的計數（沒有時是 `{}`）。目標自己的模組、產生的測試模組，以及已匯入成功的套件缺的子模組（`pkg.sub`）不計入。用本機沙盒時，同一個缺口代表要把套件裝進它執行的環境。
- 兩個基底映像都以 digest 釘死，Python 映像的測試工具（pytest、pytest-cov、requests、hypothesis）從帶雜湊的 `docker/sandbox-requirements.txt` 安裝。
- 兩個沙盒執行 pytest 時都不自動載入外掛（`PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`），並給 coverage 空的設定檔：映像檔或 harness 環境裡安裝的 pytest 外掛（例如映像檔裡 `hypothesis` 的外掛，或本機有裝的 `pytest-asyncio`）都不會載入，只有收集涵蓋率時以 `-p` 載入 `pytest-cov`，目標自己的涵蓋率設定也不會被讀。
- 黑箱測試若要打正在執行的服務，需開放網路（例如 Linux 上 `docker_network: "host"`），這會降低隔離程度。
- 找不到 docker 指令或映像時會直接報錯並提示建置指令，不會默默退回本機子程序。

### 4. 對目標專案執行全流程檢驗

```bash
python main.py --target examples --output vibe_harness_report.md   # 從 checkout 執行（wheel 不含 examples/）
vibeharness --target path/to/your/project --mode mock               # 從 PyPI 安裝後：離線的第一次執行
```

`--target`（`-t`，預設 `.`，即目前目錄）可為目錄或單一檔案（原始碼或設定類的單一檔案也套用和目錄裡的檔案相同的 `--include`／`--exclude`／`--changed-since` 篩選）；`--output`（`-o`）預設 `vibe_harness_report.md`。`--desc`（`-d`）可提供系統的高階描述供威脅建模參考；`--config`（`-c`）指定其他設定檔（沒指定時依序使用目前目錄的 `./vibeharness.yaml`、`./.vibeharness.yaml`，都沒有才用套件內建的預設設定；實際使用的檔案會印在 stderr），`vibeharness --init-config [PATH]` 則把內建預設設定複製一份供編輯（預設 `./vibeharness.yaml`；已存在的檔案不會被覆寫，除非加 `--force`；符號連結、目錄或其他不是一般檔案的目標即使加 `--force` 也拒絕）；`--verbose`（`-v`）開啟除錯日誌（未加 `-v` 時 `litellm` 僅保留 WARNING 以上訊息並停用其回報橫幅，且經由 VibeHarness 的格式器輸出；加 `-v` 時與 VibeHarness 一併開啟 DEBUG／INFO 日誌）。長旗標必須寫完整：`--conf` 這類縮寫是用法錯誤（exit 5），所以繞不過 GitHub Action 對 `--config` 的偵測。黑箱測試預設以 in-process 方式直接 import 目標呼叫；只有明確指定 `--base-url`（`-u`，例如 `--base-url http://localhost:8000`；只接受含主機名的 `http://`／`https://`，其他 scheme 為用法錯誤）且該位址有服務回應時，才會改發真實 HTTP 請求。不會自動探測任何預設位址，以免攻擊腳本打到本機上無關的服務；live HTTP 模式下，攻擊程式碼若指向 `--base-url` 以外的主機，或同一主機的其他連接埠，會被靜態拒絕。範例輸出見 [`docs/sample_report.md`](https://github.com/chinchiang/MultiAgentGama/blob/master/docs/sample_report.md)。

> ⚠️ **稽核不受信任的 checkout 時，請明確指定 `--config`。** 沒指定時會自動載入目前目錄的 `vibeharness.yaml`／`.vibeharness.yaml`，而它可能來自 PR。自動發現的設定檔若是符號連結、非一般檔案（如 FIFO）或超過 1 MB（`DEFAULT_MAX_FILE_BYTES`），或設定了安全敏感的鍵，一律以 exit 5 拒絕並提示改用 `--config`：可執行檔路徑（`docker_bin`、`node_bin` 等任何 `*_bin`，啟動時就會執行）、`docker_*`／`node_*` 與 `sandbox_provider`／`sandbox_node_provider`（只允許 `local_subprocess` 或 `docker`）、`cache_dir`（預先放好的快取會被當成 live 回答）、`trust_boundary_docs`（哪些文件算目標宣告的信任邊界，是操作者的決定，#431），內建設定沒有的模型別名、新的 `whitebox_reviewer_*` agent 或自訂審查者的 `name`／`focus`，以及模型的 `model`／`fallback_model`／`api_base`／`base_url`／`api_key_env`／`aws_*`／`extra_params`，除非與內建設定中同一個別名的值相同，或是先前版本內建設定的同一別名值（金鑰因此不能被接到別的供應商）；與套件內建預設相同的值不算，所以 `--init-config` 的覆本（舊版寫出的也一樣）照樣可用（拒絕訊息也會建議以 `vibeharness --init-config <PATH> --force` 重新產生）。花費與資源相關的設定只能調緊或維持內建值：`execution_mode` 只能是 `hybrid` 或 `mock`，`mutation_testing` 不得設為 `true`、`mutation_min_score` 不得低於內建值，`sandbox_memory_mb` 不得設為 `0`（停用記憶體上限）或高於內建值，且 `max_model_calls`、`max_concurrent_calls`、`max_output_tokens`（含每個模型的）、`retry_invalid_output`、`max_retries`、`max_files`、`max_file_bytes`、`timeout_seconds`、`sandbox_timeout_seconds`、`per_test_timeout_seconds`、`mutation_max_mutants`、`mutation_max_copy_mb` 都不能高於內建設定。自動發現的設定檔以 `include`／`exclude` 實際排除檔案時（未經 CLI `--include`／`--exclude` 覆蓋）會列為證據缺口，不會得到 `READY_TO_SHIP`；agent 指派（在內建的別名之間）與其他設定仍可由自動發現的設定檔改變，所以不受信任的 checkout 一律帶 `--config`。即使以 `--config` 指定，相對路徑的 `*_bin`（例如 `./node`）也會印出警告：請用絕對路徑或 PATH 上的名稱。GitHub Action 一律會帶 `--config`（`extra-args` 沒指定時用套件內建的設定），所以在 Action 裡工作區的設定檔絕不會被自動載入。
>
> `local_subprocess` 沙盒不是安全邊界：Linux 上 harness 在啟動本機沙盒前會把自己設成不可 dump，生成的測試讀不到它的 `/proc/<pid>/environ`，但從持有金鑰的 shell 啟動時，那個 shell（harness 的父行程）的 environ 仍然可讀。在這種 shell 裡請用 `exec vibeharness ...`（讓 harness 取代 shell），不受信任的目標請用 Docker 沙盒；GitHub Action 已經以 `exec` 啟動稽核。macOS 與 Windows 上，生成的測試讀得到 harness 自己啟動時的環境，`exec` 在那裡擋不住：環境裡有名稱像憑證的變數時 harness 會記一則警告，要讓不受信任的目標碰不到金鑰，請用 Docker 沙盒。

執行前可先用 `--estimate` 看規模：它只跑第 1 階段的符號擷取（不跑確定性規則，也不呼叫模型），印出每個 agent 與每個模型的預期呼叫數（審查者與威脅建模的次數是精確值，驗證、測試生成與攻擊合成依「每批發現數」等假設列為情境值，另給含重問與自癒修復的最大值；強化建議分類每位驗證者一列，依「攻擊測試失敗的比例」列為情境值；可問的驗證者少於 2 位時底線上的失敗不送去分類，再乘上「失敗中不在底線上的比例」）、估計的 prompt／輸出 token，以及設定了 `price_per_million_*` 的模型的估計花費；`--format json` 時寫到 `--output`，exit code 為 0（`--changed-since` 的 ref 無法解析（或是空的、以 `-` 開頭，或 `git diff`／`git ls-files` 失敗）或 `--output` 寫不進去時為 5）。規模與成本上限可從 CLI 直接覆蓋設定檔：`--max-files`（單次分析的檔案數上限，預設 50，須 ≥ 1；其餘檔案列為 skipped 並記為證據缺口）與 `--max-model-calls`（單次執行的模型呼叫數上限，預設不限制，`0` 亦表示不限制，負數為用法錯誤；litellm 的重試與 fallback 不另計次，但無法使用的回答每重問一次都算一次；用完時 hybrid 退回模擬並列為證據缺口、live 直接失敗）。檔案篩選：`--include GLOB`／`--exclude GLOB`（可重複，比對相對於 `--target` 的路徑或檔名，例如 `--exclude 'tests/*' --exclude '*.min.js'`；會覆蓋設定檔的 `include`／`exclude`），以及 `--changed-since <git ref>`（只分析相對該 ref 有變更的檔案，含未暫存與未追蹤，適合 PR 檢查：`--changed-since origin/main`）。超過 `max_file_bytes`（預設 1 MB）的檔案不分析並列為證據缺口。模型回應無法使用時會先重問一次（`retry_invalid_output`）再記為 `invalid`。`--output`／`--sarif`／`--summary-json` 的位置不可寫時在任何模型呼叫前就以 exit 5 結束；執行中途崩潰或被 Ctrl-C 中斷時，已完成的階段（模型呼叫紀錄、發現、測試結果、威脅）會寫到 `<output>.partial.json`。`--cache-dir DIR` 開啟回應快取：可用的 live 回應存在 DIR，之後相同提示直接取用、不呼叫供應商也不扣預算（適合重跑或切換報告格式）；重問後才可用的回答也會存在原始提示的 key 下，重跑時第一次嘗試就能命中。`--cache-only` 只從回應快取取用（需要 `--cache-dir` 或 `global.cache_dir`，否則 exit 5）：絕不呼叫供應商、不扣預算、不重問；快取沒有的呼叫列為證據缺口，hybrid 改用模擬（判定不會是 `READY_TO_SHIP`），live 以 exit 4 中止。`--estimate` 加上 `--cache-only` 時照樣列出呼叫數，並註明不會呼叫供應商、沒有花費。詳見 [`docs/configuration.md`](https://github.com/chinchiang/MultiAgentGama/blob/master/docs/configuration.md)。 完整報告、SARIF、JSON 摘要與保留的部分報告路徑須指向不同檔案；路徑衝突會在稽核開始前以結束碼 5 結束，包括在不區分大小寫的卷宗上僅大小寫不同的新檔名。 Markdown 模擬提示與 JSON 摘要只計算最終輸出。重新詢問的中間紀錄仍保留在呼叫紀錄與用量統計中。

回應快取項目的 JSON 巢狀深度超過解碼器上限時，視為快取未命中。使用 `--cache-only` 時，閘道不會向供應商發出請求。

正式執行前可以用 `--check-models` 確認模型能不能用：它對每個代理用到的模型（主要模型與 `fallback_model` 各一次）送一個短請求，參數和正式執行對那個代理送的一樣（temperature、逾時、`max_tokens`、端點、憑證與過濾後的 `extra_params`；同一個別名被幾個參數不同的代理用到時，每組參數各檢查一次）。每次檢查印一行：別名、模型、用到它的代理，接著是正常（附 `finish_reason` 與 prompt／completion／reasoning token）或失敗（例外類別與它的第一行，憑證已遮蔽，並附帶依設定 `num_retries + 1` 計算的嘗試上限；空白回答；或 `finish_reason: length`）。它不跑任何階段、不讀目標檔案、不需要沙盒、不寫報告、不用回應快取，也不計入 `--max-model-calls`。全部正常 exit 0，任一失敗 exit 5；只能在 live 模式執行（`-m live`，或設定檔的 `execution_mode: live`），也不能和 `--cache-only` 或 `--estimate` 一起用，否則以 exit 5 結束、不送任何請求。

報告格式以 `--format`（短旗標 `-f`）指定：`md`（預設）或 `json`（機器可讀，含完整的 findings、威脅模型與測試結果，適合接 CI/CD；`schema_version` 為 `"3"`：summary 沒有前綴的計數算全部，`new_` 計數只算決定判定的新項目（有 `--baseline` 時才會不同），未執行（ERROR 與 SKIPPED）的計數是 `whitebox_tests_not_run`／`blackbox_tests_not_run`；沒有套用交叉驗證時 `summary.confirmed_whitebox_bugs` 為 `null`；舊的 `"1"`、`"2"` 報告仍可當 `--baseline` 使用；行涵蓋率分成 `summary.line_coverage_pct`（Python）與新增的 `summary.js_line_coverage_pct`（JS/TS），新增欄位不改版本，Markdown 指標表在有 JS/TS 白箱測試時顯示「Python X% / JS/TS Y%」）。兩種格式都會保存每個生成測試的程式碼：Markdown 附錄「產生的測試程式碼（稽核軌跡） ／ Generated Test Code (audit trail)」以可收合區塊列出程式碼與其執行結果（已去除控制字元）；JSON 的 `whitebox.generated_tests`／`blackbox_generated_tests` 則原封不動保存，可用來稽核或重跑。模型寫的測試也只是假設——「通過」的測試可能是在斷言缺陷本身（例如 `pytest.raises(KeyError)`），請一併檢查斷言是否描述正確的行為：

只有 `FAILED` 的黑箱測試能計為資安突破或強化建議。兩個旗標同時成立時，本次執行只計一次資安突破。基準線須明列 `FAILED` 且恰有一個分類旗標為真，才能抵扣問題。

```bash
python main.py --target examples --output report.json --format json
```

另可加 `--sarif <路徑>` 一併輸出 [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) 報告：白箱確認的 findings 會帶檔案/行號位置（依 `line_number` 或符號表解析；未套用跨模型驗證時標 `properties.verified: false`，訊息以雙語的「未經驗證的假設（未套用跨模型驗證） ／ Unverified hypothesis (cross-model verification not applied)」開頭），黑箱確認的資安突破列為 error 級結果（攻擊向量以完整識別字或路由指名某個符號時也帶位置，最長的比對勝出），強化建議列為 warning 級結果（規則 `vibeharness/blackbox-hardening`，指紋與資安突破相同）。規則 id 固定為 `vibeharness/whitebox-finding`／`vibeharness/blackbox-breach`／`vibeharness/blackbox-hardening`，確定性 AI 安全規則則為 `vibeharness/VH-AI-001`～`009`（以 OWASP／ATLAS／CWE 標記 tags），本次執行的 finding／test id 放在 `properties`，因此重新編號不會讓 Code Scanning 的 alert 關掉又重開。模擬引擎產生的白箱發現與衍生自模擬威脅的突破只是範本，不會成為 SARIF 結果，只在 run 的 `properties.simulated_whitebox_findings_omitted`／`simulated_breaches_omitted`／`simulated_hardening_recommendations_omitted` 計數。上傳到 GitHub Code Scanning，讓缺陷直接顯示在 repo 的 **Security** 頁籤：

```yaml
# 目標專案的 .github/workflows/security.yml 範例：本 repo 提供 composite GitHub Action（action.yml）
# job 層級的權限：upload-sarif 需要 security-events: write
permissions:
  contents: read
  security-events: write
steps:
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 0                             # changed-since 需要完整歷史才能與該 ref 比對
    persist-credentials: false
- id: audit
  uses: chinchiang/MultiAgentGama@v0.21.1      # 從 action 本身的 checkout 安裝套件（相依套件帶雜湊驗證）並執行稽核
  with:
    target: src
    mode: hybrid
    max-model-calls: "80"
    changed-since: origin/main                 # PR 檢查：只分析有變更的檔案（可省略）
    baseline: .vibeharness/baseline.json       # 可選：只有「新出現」的問題才讓 job 失敗
    mutation: "true"                            # 可選：true／false 單次開關突變測試，留空沿用設定檔
    sandbox: docker                            # 可選：local_subprocess（預設）| docker（建置沙盒映像；需要有 Docker 的 runner）
    artifact-name: vibeharness-report          # 可選：同一次執行內不可重複，矩陣的每一格要各自命名
    fail-on: needs-fixes                       # blocked | needs-fixes | inconclusive | never
  env:
    ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
    ZAI_API_KEY: ${{ secrets.ZAI_API_KEY }}
    DEEPSEEK_API_KEY: ${{ secrets.DEEPSEEK_API_KEY }}
    GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
- uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7   # 與本 repo 的 CodeQL workflow 同一個 commit
  if: always() && steps.audit.outputs.sarif != ''
  with:
    sarif_file: ${{ steps.audit.outputs.sarif }}
```

Action 的 inputs（都可省略）：

| Input | 預設 | 意義 |
| :--- | :--- | :--- |
| `target` | `.` | 要稽核的目錄或檔案，相對於 workspace |
| `mode` | 空 | `live`／`hybrid`／`mock`；留空沿用設定檔的 `global.execution_mode`（內建設定檔為 `hybrid`） |
| `max-model-calls` | 空 | 每次執行真實模型呼叫數的成本防護（非負整數，`0` = 不限）；留空沿用 `global.max_model_calls`（內建設定檔為 `null` = 不限） |
| `max-files` | 空 | 每次執行分析的原始碼檔案數（≥ 1 的整數）；留空沿用 `global.max_files`（內建設定檔為 50） |
| `changed-since` | 空 | 只分析自此 git ref 以來有變更的檔案（例如 `origin/main`）；checkout 時請設 `fetch-depth: 0`，預設的淺層 clone 沒有可比對的歷史 |
| `baseline` | 空 | 先前 `--format json` 的報告；其中已有的問題會列出，但不會讓 job 失敗 |
| `output` | 空 | 報告路徑；留空時取 `vibeharness-report.md`，`format: json` 時取 `vibeharness-report.json` |
| `format` | `md` | `md` 或 `json` |
| `sarif` | `vibeharness.sarif` | SARIF 路徑；留空則不產生 |
| `fail-on` | `needs-fixes` | 讓 job 失敗的最低判定：`blocked`、`needs-fixes`、`inconclusive` 或 `never`。若無法在 `RUNNER_TEMP` 建立私有摘要目錄，或摘要判定與 CLI 結束碼矛盾，即使設定 `fail-on: never`，Action 仍回報 ERROR（結束碼 5）。 |
| `sandbox` | `local_subprocess` | `local_subprocess` 沿用設定檔的 `sandbox_provider`；`docker` 從 action 自帶的 `docker/*.Dockerfile` 建置兩個沙盒映像，並以設成 `sandbox_provider: docker` 與 `sandbox_node_provider: docker` 的設定檔覆本執行（底稿為內建設定檔，或 `extra-args` 裡 `--config` 指定的檔案；JS／TS 測試也在容器內執行），需要有 Docker 的 runner，例如 `ubuntu-latest` |
| `mutation` | 空 | `true`／`false` 單次開關突變測試；留空沿用 `global.mutation_testing` |
| `artifact-name` | `vibeharness-report` | 存放報告、SARIF 與崩潰時 `.partial.json` 的 artifact 名稱；同一次 workflow 執行內 artifact 名稱不可重複，矩陣或多次使用本 action 時要各自命名 |
| `extra-args` | 空 | 額外的 CLI 參數，依 shell 的引號規則切字但不執行 shell（例如 `--exclude 'tests/*' --cache-dir ${{ runner.temp }}/vibeharness-cache`），並以 CLI 自己的解析器檢查；這裡的 `--config`（任何寫法，含 `-vc x` 與 `-vcx`）會取代內建設定檔；不執行稽核的旗標（`--estimate`、`--check-models`、`--help`／`-h`、`--version`、`--init-config`、`--force`、`--summary-json`）、有專屬 input 的旗標（`--target`／`-t`、`--mode`／`-m`、`--max-model-calls`、`--max-files`、`--changed-since`、`--baseline`、`--output`／`-o`、`--format`／`-f`、`--sarif`、`--mutation`／`--no-mutation`、`--sandbox`）與 CLI 無法解析的參數都以 exit 5 結束 |
| `python-version` | `3.12` | 要安裝的 Python 版本 |

| Output | 意義 |
| :--- | :--- |
| `verdict` | `READY_TO_SHIP`／`NEEDS_FIXES`／`BLOCKED_CRITICAL_RISK`／`INCONCLUSIVE`，只取自這次稽核自己的摘要（CLI 以 0–3 結束卻沒有相符的 `--summary-json` 時為 `ERROR`、exit 5），harness 本身失敗時（CLI exit 4、5 或 130）為 `ERROR` |
| `exit-code` | CLI 的 exit code：0–3 為判定、4 為 live 失敗、5 為 harness 錯誤、130 為中斷 |
| `report` | 這次稽核寫出的報告路徑（`output` 留空時為推導出的名稱）；`ERROR` 或沒有寫出該檔案時為空 |
| `sarif` | 這次稽核寫出的 SARIF 檔路徑；未啟用、`ERROR` 或沒有寫出該檔案時為空 |

第一個 `prep` step 在安裝任何東西或建置 Docker 映像之前，以純 bash 驗證 `fail-on`、`mutation`、`sandbox`、`mode`、`format` 與數值 input，打錯字直接 exit 5（同樣寫出 `ERROR` outputs 與 step summary）；含換行的 `output` 或 `sarif` 路徑也會被拒絕。稽核啟動器先驗證輸出路徑才清理舊檔。啟動器在清理後、呼叫 CLI 前確認部分報告路徑不存在；CLI 返回或中斷時，若該路徑已指向一般檔案且本身不是符號連結，便登記為可上傳。其他程序在稽核期間寫入同一路徑，也可能符合這些條件。上傳動作會把登記的路徑當作萬用字元模式（glob pattern），因此輸出名稱裡的萬用字元可能比對到其他檔案。`mode`、`max-model-calls` 與 `max-files` 只有填了才傳給 CLI，所以設定檔的 `execution_mode`、`max_model_calls` 成本防護與 `max_files` 絕不會被悄悄蓋掉。`fail-on` 符合判定時 job 以 exit 1 失敗；CLI 以 4 以上結束時不論 `fail-on` 為何，一律以該碼失敗並發出 `::error::`；step summary（判定、exit code、報告與 SARIF 路徑，或「沒有寫出報告 ／ No report was written」）兩種情況都會寫出。不用 Action 的話，`pip install vibeharness-mas==0.21.1` 後直接呼叫 `vibeharness` 即可。

稽核 step 以 `exec` 把持有金鑰的 bash 換成稽核行程本身（`python -I -m vibeharness.action_runner`，在同一個行程內執行 CLI 再寫出 outputs），生成的測試因此讀不到父行程 environ 裡的金鑰（在 macOS 或 Windows runner 上用 `local_subprocess` 沙盒時，仍讀得到稽核行程自己啟動時環境裡的金鑰，環境裡有名稱像憑證的變數時 harness 會記一則警告；請在 Linux runner 上跑稽核）；action 裡所有 `python` 呼叫一律帶 `-I`，絕不從工作區匯入模組。判定為 `INCONCLUSIVE` 而 `fail-on` 不會因此讓 job 失敗時，action 會發出 `::warning::`；`hybrid` 或 `live` 模式下每次模型呼叫都是模擬的時候也會發出警告；這次執行用的是 `local_subprocess` 沙盒時一律再發出警告，因為它不是隔離邊界。**來自 fork 的 PR**：GitHub 不會把 secrets 交給 fork 的 PR，hybrid 模式下每次模型呼叫都會是模擬的，action 發出「every model call was simulated」的 `::warning::`；判定不會是 `READY_TO_SHIP`（為 `INCONCLUSIVE`，或確定性的 `WB-PROBE` 探針、HIGH 以上的規則命中暴露了缺陷時為 `NEEDS_FIXES`，這些仍是執行過的證據）。要有真正的模型證據，請在有金鑰的事件（例如推送到預設分支或維護者觸發的 workflow）上執行，不要為了 fork PR 改用 `pull_request_target` 把 secrets 交給不受信任的程式碼。CLI 的 `--summary-json PATH` 會寫出 action 用來判斷這些情況的機器可讀摘要：`tool`、`version`、`verdict`、`exit_code`、`execution_mode`、`sandbox_provider`、`sandbox_node_provider`、`sandbox_policy`、`model_calls`（`total`、`live`、`simulated`、`invalid`、`cached`；同一次呼叫中 `retried` 的詢問不計入）、`all_simulated`、`inconclusive_reasons`、`usage`、`functional_failures`、`hardening_recommendations`（強化建議的數量）、`new_hardening_recommendations`（其中新的、決定判定的數量；有 `--baseline` 時不含已知問題）與 `missing_target_packages`（每個匯入不到的套件擋下幾個產生的測試，多的在前；沒有時是 `{}`）。它在報告之後寫出，與 `--format` 無關，寫入位置與 `--output`／`--sarif` 一樣在任何模型呼叫前就檢查。

黑箱測試失敗也可能揭露功能契約錯誤。至少兩名獨立驗證者須一致投 `functional`，且每人都須以核實的引文證明 `attacker_model` 不成立。這類錯誤必須修正，基準線不能抵扣，摘要以 `functional_failures` 另計。CLI 摘要的 `usage` 列出 Token 用量、已知費用及未定價次數。分層驗證與截斷後縮批重試見[設定文件](https://github.com/chinchiang/MultiAgentGama/blob/master/docs/configuration.md)。

`sandbox_policy` 記錄主機平台、設定來源、命令列覆寫及各執行環境的限制設定，無法證明作業系統已強制執行。僅對可信任的程式使用本機模式。Windows 無 POSIX 限制，macOS 的位址空間限制可能失效，Node 只限制 V8 老生代堆積區。自動發現的設定若讓 Python 用 Docker 而 Node 留在主機，請改成兩者都使用 Docker。只有可信的明確設定檔可選混合模式。嚴格發布檢查請在 Linux 使用下列設定，從可信任的版本執行 Action，僅在受保護的環境提供模型金鑰。

```yaml
- uses: ./
  with:
    target: examples/vibe_sample_app.py
    mode: live
    sandbox: docker
    fail-on: inconclusive
    max-model-calls: "30"
```


**突變測試開關**：`--mutation` 開啟、`--no-mutation` 關閉；優先順序為 CLI 旗標 > 設定檔 `global.mutation_testing` > 預設關閉，因此設定檔開啟時可用 `--no-mutation` 單次關掉，設定檔關閉時可用 `--mutation` 單次打開。`--mutation-max-mutants N`（≥ 1）覆蓋變異體上限（預設 20）；每個變異體跑一批沙盒、不呼叫模型，`--estimate` 在開啟時會列出上限。報告的指標表有 Mutation Score 一列並列出存活的變異體；其餘鍵見 [`docs/configuration.md`](https://github.com/chinchiang/MultiAgentGama/blob/master/docs/configuration.md)。

**只對新問題把關（`--baseline`）**：把一次 `--format json` 的報告存起來（例如提交到 repo 的 `.vibeharness/baseline.json`），之後以 `--baseline` 指定它：報告中已經存在的白箱測試失敗（以其來源發現識別）、探針失敗、黑箱突破與 HIGH 以上的規則命中仍會列在報告的「基準中的已知問題（不計入） ／ Known from baseline (not counted)」清單與建議中，但不再計入判定與 exit code，只有新出現的問題會讓 CI 失敗。強化建議也和基準比對，並和黑箱突破共用同一個身分：基準裡的突破這次降為強化建議時算已知問題，但基準裡的強化建議若升級為資安突破絕不會被壓制（仍算新的突破）。已知問題依次數計算：基準報告裡出現 K 次的指紋，這次最多抵掉 K 筆，第 K+1 筆同指紋的項目算新的（VH-AI-007 的 key 不含行號，一筆舊命中不再能藏住同檔更多新命中）。比對 key 與執行次序無關（finding 以檔案相對路徑＋符號＋標題正規化、突破以威脅的 STRIDE 分類＋標題＋攻擊向量、靜態命中以規則＋檔案＋證據但不含行號、探針以符號名），所以模型重新編號或無關的行數位移不會讓舊問題變新的。JSON 報告每個項目都帶 `fingerprint` 欄位；0.3.0 之前沒有該欄位的報告會自動重算。崩潰產生的 `.partial.json` 不能當 baseline。

> 註：SARIF 中的檔案路徑以包含 `--target` 的 git repo 根目錄為基準做相對化（找不到 repo 時才以 `--target` 目錄為基準），所以 `--target src` 也會產生 `src/app.py` 這樣與 Code Scanning 對齊的路徑。根目錄之外的檔案改用絕對 `file://` URI（不帶 `uriBaseId`），模型回報的相對路徑若會以 `..` 跳出根目錄就不給位置；絕不輸出 `..`。

Exit code（依序判定）：

| Code | 意義 | 條件 |
| :--- | :--- | :--- |
| `2` | BLOCKED_CRITICAL_RISK | 至少一個黑箱攻擊測試確認防禦被突破（驗證者沒有把它降為強化建議） |
| `1` | NEEDS_FIXES | 至少一個白箱測試失敗（暴露缺陷），或確定性 AI 安全規則有 HIGH 以上的命中，或有強化建議（黑箱測試要求的防禦經跨模型驗證認為目標沒有承諾，見 `docs/adr/0001-hardening-recommendations-stop-at-needs-fixes.md`）；此碼專屬於此判定，harness 自身的錯誤不會使用它 |
| `3` | INCONCLUSIVE | 無失敗，但有證據缺口：使用模擬引擎、模型輸出無效或批次崩潰、`max_model_calls` 用盡、`--cache-only` 執行時快取答不出的呼叫、沒有審查者或審查者少於兩個不同的模型、驗證者少於兩個不同的模型或非模擬發現缺乏有效跨模型裁決、找不到可分析的符號、`max_files` 略過了檔案、檔案超過 `max_file_bytes`、自動發現的設定檔以 `include`／`exclude` 排除了檔案、檔案解析失敗、確定性規則未能完整掃描某些檔案（超過單檔時間上限或出錯）、不支援語言的原始碼檔案、設定類檔案沒有完整做密鑰掃描（超過 200 個的上限、`max_file_bytes` 或時間上限）、確定性規則單檔命中超限而略過其餘命中（`static_hits_capped`）、目標中植入了對 AI 審查者的指令或隱形字元（`VH-AI-008`／`009`）、測試錯誤／未執行、沒有執行任何白箱測試、確認的發現沒有模型生成的測試、JS/TS 程式碼沒有生成任何 JS/TS 測試或測試無法執行（沒有可用的 Node）、TypeScript 測試未執行（Node 低於 22.6）、突變測試的缺口（只在 `--mutation` 時：分數低於 `mutation_min_score`、變異體被 `mutation_max_mutants` 截斷，或沒有結論）、威脅建模沒有產生任何威脅、威脅未測試、黑箱測試失敗但未分類為 exploit 等；未知的判定字串也以此碼 fail closed |
| `0` | READY_TO_SHIP | 以上皆無；成功的 `--estimate`、`--check-models`（每次檢查都正常）、`--init-config`、`--help` 或 `--version` 也以 0 結束（沒有稽核，也沒有判定） |
| `4` | — | live 模式模型呼叫失敗，或在 live 模式以 `--cache-only` 執行時回應快取沒有答案 |
| `5` | — | harness 設定或使用錯誤：`--target` 指定的路徑不存在、config 檔缺失、YAML 損壞、是目錄、無法讀取或是二進位檔，或最上層／區段／項目不是 mapping、`max_files`／`max_model_calls`／`max_concurrent_calls`／逾時等值不合法、`extra_params` 用了保留鍵或名稱像端點／憑證的鍵（含輸出 token 上限 `max_tokens`／`max_completion_tokens`／`max_output_tokens`，以及 `extra_headers`／`headers`）、`models.<alias>` 沒有 `model` 字串、`fallback_model` 為空或設了 `base_url`、`send_temperature` 不是 true／false，或 `send_temperature: false` 卻在 `extra_params` 設了 `temperature`、`agents.<id>.model_alias` 指向 `models` 區段沒有的別名、自動發現的設定檔是符號連結、非一般檔案或超過 1 MB，或設定了安全敏感的鍵（含改了模型字串、新增模型別名或 `whitebox_reviewer_*` agent、自訂審查者 `name`／`focus`、關閉 `sandbox_memory_mb`、拉高花費／逾時／突變上限、開啟 `mutation_testing` 或調低 `mutation_min_score`）、`--cache-only` 卻沒有回應快取（沒有 `--cache-dir` 也沒設 `global.cache_dir`）、`--cache-dir` 無法建立或寫入，或位於目標之內（GitHub Actions 上則是 `GITHUB_WORKSPACE` 之內）、`--baseline` 不是本工具完整的 JSON 報告（含 `.partial.json`）、`--base-url` 不是含主機的 `http(s)` 網址或連接埠不在 1–65535、`--init-config` 的目標已存在（沒加 `--force`）、是目錄、符號連結或其他不是一般檔案的東西，或無法寫入、`--force` 沒有搭配 `--init-config`、Action 的 `extra-args` 不合法（不執行稽核的旗標、有專屬 input 的旗標或無法解析）、安裝不完整（缺少相依套件或模組匯入失敗）、沙盒不可用、`--output`／`--sarif`／`--summary-json` 不可寫、`--changed-since` 的 ref 無法解析、`--check-models` 有任一檢查失敗、不在 live 模式下執行或搭配 `--cache-only`／`--estimate`、CLI 用法錯誤（含 `--conf` 這類縮寫的長旗標），或任何未預期的內部錯誤，不論發生在解析參數、啟動、`--estimate` 或執行期間（崩潰不會誤報成 verdict） |
| `130` | — | 被 Ctrl-C 中斷，未寫出完整報告（已完成的階段在 `<output>.partial.json`） |

### 5. 運行工具包本身單元測試與靜態檢查

```bash
python -m pip install --disable-pip-version-check --no-deps --only-binary=:all: --require-hashes -r requirements-pip.txt
python -m pip install --require-hashes -r requirements-dev.lock
python -m pytest
python -m ruff check .
python -m mypy vibeharness/ main.py
```

另有手動觸發的 `live-smoke.yml`（Actions 頁籤 → live-smoke → Run workflow）：以 repo secrets 中的供應商金鑰對目標跑一次真實模型（可選 live／hybrid、呼叫數上限），再以 `--cache-only --mode hybrid` 從同一個回應快取重跑一次產出 JSON（不呼叫供應商，所以整個 workflow 最多只有上限次真實呼叫；第一次沒能快取的呼叫改用模擬並列為證據缺口），報告與 SARIF 以 artifact 上傳；這是唯一真正打到供應商的檢查，不在每個 PR 上跑。CI（`.github/workflows/tests.yml`）有四個 job：`lint`（ruff 與 mypy）、`audit`（pip-audit）、`package`（建置 wheel 並在檢出目錄之外以 mock 模式跑一次）與 `test`（Ubuntu／Windows × Python 3.11–3.14，另加一格 macOS × Python 3.12，以 `--require-hashes` 從 `requirements.lock` 安裝；Linux 另建 Docker 沙盒映像跑真實容器測試）。`package` 會建置 sdist 與 wheel，在檢出目錄之外以 mock 模式跑一次 wheel，並在解開的 sdist 裡跑完整測試套件；`publish.yml` 發布前會先對 tag 指向的 commit 跑這整個 workflow。`test` job 帶覆蓋率門檻，本機要跑同一條件可用：

```bash
python -m pytest --cov=vibeharness --cov-fail-under=93
```

供應鏈檢查（CI 的 `audit` job 對鎖定版本執行同一指令，含已知 CVE 的依賴會擋在合併前）：

```bash
python -m pip install --disable-pip-version-check --no-deps --only-binary=:all: --require-hashes -r requirements-pip.txt
python -m pip install --require-hashes -r requirements-dev.lock
python -m pip_audit -r requirements-dev.lock -r requirements.lock -r docker/sandbox-requirements.txt -r requirements-build.txt -r requirements-pip.txt --disable-pip --require-hashes
```

可選：安裝 [pre-commit](https://pre-commit.com/) 讓每次 `git commit` 前自動執行 ruff 與 mypy 檢查（貢獻流程見 [CONTRIBUTING.md](https://github.com/chinchiang/MultiAgentGama/blob/master/CONTRIBUTING.md)，弱點通報見 [SECURITY.md](https://github.com/chinchiang/MultiAgentGama/blob/master/SECURITY.md)）：

```bash
pip install pre-commit
pre-commit install
```
