# Changelog

正體中文（臺灣）｜ [English](CHANGELOG.en.md)

本專案所有重要變更都會記錄在本檔案。格式參考 [Keep a Changelog](https://keepachangelog.com/zh-TW/1.1.0/)，版本遵循[語意化版本](https://semver.org/lang/zh-TW/)。

## [Unreleased]

## [0.21.3] - 2027-01-02

本次修補補上 `runner_shadowed` 證據缺口的漏洞：與測試行程在任何測試執行之前就載入的模組同名的目標模組（`pygments`、Windows 上的 `colorama`、`_sysconfigdata_*`，以及 harness 自己的 Python 啟動時載入的模組，改為實測、不再解析 `.pth` 檔）會被回報，量不到啟動時的模組時 fail closed（GHSA-7w9x-2hhm-qqwp）。

### 資安

- `runner_shadowed` 證據缺口也涵蓋與「測試行程啟動時、任何測試執行之前就匯入的模組」同名的目標頂層模組：`pygments`（pytest 每次執行都會匯入）、`colorama`（Windows 上 pytest 在第一個測試模組之前就載入；下面的漂移測試在 CI 的 Windows 格上量到）、平台專屬的 `_sysconfigdata_<平台>` 模組（涵蓋率執行；以 `_sysconfigdata_` 前綴比對），以及本機沙盒時，執行 harness 的 Python 啟動時載入的模組：以沙盒環境中會影響啟動時匯入的部分實際啟動它一次來量：允許清單的環境變數、只含呼叫端項目而不含目標的 `PYTHONPATH`、假家目錄與暫存目錄（`vibeharness/core/sandbox.py` 的 `startup_imported_modules`：例如 virtualenv 或 uv 建的 venv 裡的 `_virtualenv`、editable 安裝的 finder、setuptools 的 `_distutils_hack`，以及它們再匯入的模組）。量不到時（假家目錄或暫存目錄建不起來，或無法啟動、結束碼不是 0、逾時、輸出讀不懂），只要執行了 Python 測試，就以另一筆訊息記成這個缺口，因為頂替那些模組的目標模組可能沒被回報。Docker 沙盒不量，因為映像檔的 Python 不是 harness 的，只查固定清單。新的測試實際執行本機沙盒，以及 Docker 與沙盒映像檔都在時（CI 的 Linux 格必須有）的 Docker 沙盒，檢查第一個產生的測試模組匯入前已載入、標準函式庫以外的每個模組都被涵蓋，所以 pytest 或 coverage 改版、或映像檔多匯入一個模組時它會失敗（GHSA-7w9x-2hhm-qqwp）。

## [0.21.2] - 2026-12-31

本次修補強化執行期與供應鏈資安防禦：在黑箱存活探測以單次 DNS 解析與 IP 釘選連線封死 SSRF DNS rebinding、以 POSIX 逐層 `openat` 消除目錄置換 TOCTOU 競態、強化 `live-smoke.yml` 與 Docker 逾時清理重試、新增預設拒絕的 `.dockerignore` 與 `skills-lock.json` 完整性檢查，並將 `core/sanitize.py`、`ai_static_scanner.py` 與離線校準腳本拆分為高內聚模組（零行為變更）。

### 修正

- `ThreatScenarioBuilder.check_server_live()` 每次探測改為只解析一次 DNS 並將 TCP／TLS 連線直接釘選至已驗證 IP（保留原始 `Host` 標頭與 TLS SNI），徹底消除檢查與連線之間的 DNS rebinding TOCTOU 視窗；另修正 `DockerSandbox._after_timeout()` 遇 `--rm` 同步移除中（removal in progress）時的競態重試（#578）。
- `ThreatScenarioBuilder.check_server_live()` 每次探測 `--base-url` 前均透過 `resolves_to_disallowed_metadata_host()` 檢查主機與其 DNS 解析結果，阻擋解析或重試間 DNS rebinding 至雲端中繼資料與 link-local 位址的 SSRF 連線（#568）。
- `vibeharness/core/untrusted_io.py` 的 `read_untrusted_under()` 在 POSIX 上改為逐層以 `openat`（`dir_fd`＋`O_DIRECTORY | O_NOFOLLOW`）開啟目錄與目標檔案，消除目錄在檢查與開檔之間被抽換成 symlink 的 TOCTOU 競態視窗（#566）。
- 強化 `.github/workflows/live-smoke.yml`：於載入供應商金鑰前先從雜湊鎖檔安裝套件並建置兩個 Docker 沙盒映像，核對 `target` 的實體路徑不超出 checkout，並以 `python -I -m vibeharness --sandbox docker` 執行兩次稽核（#564）。

### 工程

- 新增預設拒絕（default-deny）的 `.dockerignore`（僅放行沙盒 Dockerfile 所需的 `requirements-pip.txt` 與 `docker/sandbox-requirements.txt` 並隨 sdist 發行），並新增 `skills-lock.json` 與 `.agents/skills/` 的供應鏈完整性測試（核對一對一清單、40 碼 commit SHA、無 symlink、無隱形字元與無寫死憑證）（#576）。
- 更新 `python:3.12-slim` 多架構基底映像 digest，並依最新 Trivy 掃描複查兩個離線沙盒映像的 66 筆無上游修補 Debian 例外（含 [CVE-2026-159452](https://security-tracker.debian.org/tracker/CVE-2026-159452)），展延審查期限至 2027-01-14 UTC。
- 更新稽核架構圖與結束碼，說明功能失敗、分層驗證與基準線處理，並補上獨立的校準複核流程。
- 跨輪核對補充重播證據，分別產生兩份複核表，並核對兩票是否綁定同一份執行證據。
- 針對 [CVE-2026-159452](https://security-tracker.debian.org/tracker/CVE-2026-159452) 記錄限期審查，僅適用於受限的離線 Python 映像。SQLite 套件仍受影響，請避免使用不受信任的 SQLite 檔案。審查於 2027-01-14 UTC 到期。
- 正式盲測封存前，要求兩位複核者依證據類別確認相同的四份摘要。
- 重播使用本機 JSON 的 JavaScript 具名再匯出、由 setup.cfg 核對的釘選版本及四種直接設定的 MCP 限制。
- 支援根目錄 TypeScript 來源別名與 tldextract 套件內已核對的離線網域後綴清單。
- 新增離線專案清單比對與五類參考答案草稿工具，保留待複核狀態。

## [0.21.1] - 2026-12-30

本次修補改善原始碼儲存庫的離線候選專案重播工具，核對釘選的輸入、逐條比較不同輪次的斷言，並標示平台模擬結果。安裝後的命令列工具與 Python API 行為不變。

### 工程

- 重播 cmd2 的參數化路徑案例，核對模擬啟動命令，並在驗收時檢查 Windows 與 macOS 模擬標記。
- 離線打包為 CommonJS 時保留各 TypeScript 模組的來源網址。
- 改用標準輸入傳遞重播程式，避開 Windows 命令列長度限制，並分開 npm 代理設定與 Azure 命令模擬。
- 釘選重播支援尚未吻合的呼叫，核對外部命令順序與引數，並標示純平台分支模擬。
- 支援釘選的衝突重播前置條件。整組斷言的批次與隔離結果均吻合才列入待複核清單。
- 依上游版本條件使用釘選的替代 Python 映像，補齊 Windows 限定測試辨識，並在複核範圍之外逐筆追蹤全部基準缺口。
- 離線資格審查支援測試宣告的連線與詞法分析器設定、提供者回呼、TypeScript 專案檔案清單、受限工作區別名與純範本圖示。
- 新增固定範圍的重播判定。Python 版本不適用須雙人複核並設定期限，驗證測試宣告的離線資料，授權不足保留待驗。
- 保留基準中尚未解決的 Node 呼叫衝突，避免個別補上環境設定時拆散同組斷言。
- 擴充候選重播的 TypeScript 路徑解析、依提交指定的隔離打包、CommonJS 物件方法與有限的設定重播。
- 分離 Node 重播日誌與結果，支援受限程序及事件模擬、PDF.js 函式庫設定，並隔離明列限 Windows 的平台相依斷言。
- 新增候選重播逐筆回歸檢查、依專案釘選映像及建置產物驗證。支援依提交隔離的 Python 原生擴充、診斷輸出分流、部分 TypeScript 建置設定與受限的間接 JSON 載入。

## [0.21.0] - 2026-12-28

本版新增受呼叫預算限制的分類重試，並分列已驗證的功能失敗與安全問題。另強化變異測試計分，並在發布前稽核實際安裝的相依套件。

### 修正

- 黑箱分類預設依驗證者的輸出上限分批，上限不超過 8,192 tokens 時每批最多 5 題，否則最多 15 題。各批共用整次執行的額度。分類先保留各批首答額度，餘額只夠一次時重問失敗批次，不再拆半。兩半都失敗時，最後重問聚焦契約與影響，不重算已回報的值。宣告衝突可用該題的兩個編號指向完整文件中的原文。非空的衝突編號即使與依據標籤不符或無效，仍否決降級。降級仍需逐字引文，分類提示要求否定攻擊者權限時引用對應的邊界宣告。估算計入重複上下文，每次分類預設估計輸出 4,000 tokens，以模型上限封頂，重試可能超支時會警告。已排除安全影響和宣告衝突且攻擊者假設不成立時，違反明訂的功能契約優先判為功能失敗。黑箱分類遇到無效的多筆回答，重試額度至少兩次時拆半。設定 `retry_invalid_output: 4` 或 `5` 時，至少三題且僅一半無效時，若該半批至少兩題且額度足夠，會再拆該半批，其他情況各無效半批可再問一次，仍受 `max_model_calls` 限制。至少三題的分類批次設為重試四或五次時，若只有一半無效，最後重問會要求從零重新編號並聚焦安全影響。設定五次時，同一首批的末段子批次共用一次額外重問，限輸出無效且整體額度足夠時使用。明確指定的設定檔可用 `models.<alias>.classification_batch_size` 限制每批 1 至 5 題。同一別名下的 `classification_tokens_per_test` 可設為正整數，以滿批題數估算輸出，仍以輸出上限封頂，不改變請求限制。文件明訂接受的輸入，只有測試要求拒絕時，不能單憑該要求判定功能違約或宣告衝突。設定重試四或五次且有全域上限時，扣除首答後至少剩四次，或批次超過兩批且至少剩三次，先分配各批首次拆半的額度，再處理更深的重試。優先補問缺票較多的批次，最後重查引文。首次分類與補票可用完整的證據編號，綁定題目及文件內容。重查時亦可用短編號。省略引文時以 `quote_ref` 指向同題、同文件路徑的原文行，須附理由並通過逐字查核。嚴格線上分類停用 SDK 重試，逾時和 HTTP 401、403、429、502、503、504 不切換備援。授權錯誤會中止。逾時或暫時性服務錯誤可在原額度內重試一次。`Retry-After` 格式不符或超過 30 秒時，以及未復原時，均保留證據缺口。明確指定的模型設定可用 `classification_concurrency` 限制同一別名的分類並行數，`classification_p95_tokens_per_test` 以每題預估用量限制計畫與實際批次大小，將輸出上限除以此值後向下取整，至少一題。兩者皆須為正整數。嚴格代理校準 `calibration_backend` 限線上模式，禁止備援及本機快取。預檢與實際呼叫均要求略過快取，依代理中繼資料核對 `x-litellm-model-name` 完全一致、`x-litellm-cache-hit` 為 false，且同一閘道的回應識別碼不得重複。`LLMGateway.snapshot_transport_log()` 列出可觀測的轉接器請求及已知費用，不含本機快取命中及供應商內部重試。設為五次且仍有額度時，拆批後即使兩半都失敗，也能用剩餘的第五次重試向原模型補問缺票。保留已完成的票及無效呼叫紀錄，捨棄截斷片段。批次若已完整取得票數，包含單題及拆批復原後，且仍有重試額度，可重查一次引文，限全體投功能失敗且恰有一份攻擊者邊界引文無效。只有原模型通過查核的功能票能更正該票。只讀快取時略過重查。預設額度 1 不拆半。分類器比對威脅所稱的資產與信任邊界，功能票未達共識而保留突破時列出票數。若有獨立驗證者以 `basis: conflict` 指出與該測試相關的宣告相互矛盾，優先保留突破並顯示衝突原因，不受其他強化票數影響。須附理由與兩段不同的可查證引文，缺證時標記為未核實並保留否決。五次重試且至少兩位驗證者時，首答 JSON 完整且僅漏一題，可保留不重複的有效票，只補漏題並保留無效紀錄。單題示例使用索引 0，提示區分原值和契約另訂的轉換。單題截斷或正常結束但格式錯誤時，以附序號的精簡指令重問，捨棄截斷片段。明確設定檔可指定 `models.<alias>.classification_recovery_effort: low`，限 `extra_params.reasoning_effort` 為 `medium` 或 `high` 且無備援。單題連續兩次失敗後、最後一次重試、拆批單題失敗後或末段單題與單題補票時使用，不增加額度。有限額度且可重試至少四次時，若延後拆批的全是同一模型至少兩個截斷三題批次，先各保留兩次。餘額大於零但不足每批再拆兩次時，依原順序每批加一格改問三個單題，直到額度分完。這可能增加實際用量，首批與最壞呼叫上限維持不變。
- 白箱驗證只在有反證時投 `reject`，判斷所需的契約、相依程式或量測資料缺漏時投 `unsure`。支援原生結構化輸出的模型可在明確指定的設定檔設 `models.<alias>.verifier_json_schema: true`（預設關閉）。只對白箱驗證要求 JSON Schema，主模型與備援都須支援，不能同時設定 `extra_params.response_format`。本機仍逐項驗票。
- 原始碼與回報根因均指向同一整除後無條件加一算式時，不同 OWASP 標籤分開保留，並以 `related_finding_ids` 關聯。關聯不增加票數。
- 供應商診斷訊息會遮蔽標為 `api_key` 的無引號金鑰與額度識別碼。線上傳輸失敗時隱藏原始例外追蹤。
- 單一回傳算式在整除後加一時，零數量或恰好整除時多計一組的不同敘述可合併。這條規則排除模擬回報及帶有 OWASP 對應的回報。
- 分類重試提示從 `each item needs an index from 0 to {} and a verdict of defect, hardening or unsure` 改成 `each item needs an index from 0 to {} and a verdict of defect, functional, hardening or unsure`。
- 拒絕有歧義的 JSON、截斷回應和不完整的線上投票批次。經全體驗證者引證的功能契約錯誤與資安突破、強化建議分開計數。
- 原始碼能核對同一個整除後無條件加一的算式時，合併重複回報並保留邊界情境。白箱審查截斷時支援縮批重試，CLI 摘要揭露 Token 用量與缺漏的定價。
- 新增選用的白箱分層驗證 `global.tiered_verification`。以 `python -m pytest -q -k calibration_` 執行離線校準回歸。

- 突變測試遇到略過案例、缺漏模組或異常結束時，不再判為存活。外層函式的變異不再影響巢狀定義的建構子、裝飾器或型別註解。
- 兩種安裝途徑均排除 LiteLLM 1.82.7、1.82.8 與 1.107.0（[GHSA-92x9-889m-jgmw](https://github.com/advisories/GHSA-92x9-889m-jgmw)）。

### 工程

- 擴充受限的系統、版本、快取及瀏覽器狀態重播，改善工作區相依套件與本機 JSON 解析，明列衝突排除原因並保留無法重建的命令環境供複核。
- 排除自身來源的盲測候選，列出呼叫衝突群組，並在隔離環境重播部分環境、檔案及套件前置設定。隔離暫存專案及瀏覽器狀態，在 Linux 上排除明列限定 macOS 或 Windows 的案例。
- 候選重播支援有界迴圈、巢狀輸入、成員存取、部分前置設定及明列的 Python 工作區成員。分列執行期、僅編譯期、不適用及未知測試檔數量。重播時可還原明列的 Python 版本檔，並支援 JavaScript 本機語系註冊及公開類別讀取器。
- 擴充候選測試的常值輸入、CommonJS 物件狀態與結果別名追蹤，支援具名引數、參數表和套件自身匯入，保留基準中同一位置的多筆樣本。
- 擴充 Python 與 JavaScript 框架的候選斷言擷取，在隔離環境重播固定的 Python 套件版本、TypeScript 工作區匯入及部分測試前置設定。整批輸出無效時依來源與函式重試。
- 新增 `--baseline` 優先保留前次抽樣，掛載失敗按來源重試，並修正樣板網址遮蔽後續 JavaScript 斷言的問題。
- 擴充候選專案的結構化常值、真值斷言、參數表及共用程式檔檢查。新增合成對照案例，線上校準前須綁定雙人複核摘要。
- 新增 `scripts/qualify_projects.py`，依 Git 目錄樹核對候選專案，於隔離容器整批重跑上游斷言兩次，再逐題驗證吻合結果兩次，提供人工複核。
- 新增 `scripts/calibration_trial.py`。以 `cohort` 查核專案，`seal` 分離答案與題包，`run` 預設離線演練，`--live --reviews-sha256 SHA256` 啟用嚴格線上執行。以 `audit` 核對歷史識別碼及逐次紀錄並驗收。回傳 0 表示步驟成功，1 表示未達品質門檻，2 表示拒收。
- 新增 `scripts/check_calibration.py`，依計畫與證據檔及各自的 SHA-256 離線核對盲測，輸出 JSON。通過回傳 0、未達標 1、證據無效 2。
- CI 與發布流程在上傳前，依 wheel 冒煙測試環境的軟體物料清單（SBOM）稽核實際安裝的相依套件版本，包含 pip。發現弱點、稽核不完整或執行出錯都會阻擋上傳。

## [0.20.3] - 2026-12-26

### 工程

- CI、Action 與 Python 沙盒在安裝相依套件前，先以版本與 SHA-256 鎖定 pip wheel。更新開發鎖定檔時沿用相同約束，本機與 CI 稽核納入安裝器。發布清單若缺少 pip、重複列出或版本不符，檢查失敗。Python 沙盒在安裝後移除 pip 和 ensurepip 內附的 wheel。自訂相依套件請用 installer 階段建置。

## [0.20.2] - 2026-12-25

### 修正

- 強化 `action.yml`：稽核步驟在 `VH_VENV_BIN` 缺失或無效時直接以結束碼 5 失敗（不再靜默沿用 runner 預設 Python），安裝步驟直接呼叫獨立 venv 的 Python 而不改動 `PATH`，並於 `prep`、`Install`、`audit` 與內嵌 Docker 設定腳本印出 `::error::` 前統一消毒換行字元（#550）。

- 修正 JS/TS 靜態前檢 `check_js_test_code` 誤拒一般斷言字串中的 `data:` 常值，改以遮罩後的語法匯入位置（`require(`、`import(`、`from`、無繫結靜態 `import`）檢查 `data:` URL、危險內建模組與跳脫字元（#548）。

- 修正 `map_copy_paths_back` 在 Windows 上遇到緊接於 `file:///` 後的副本路徑（如 `file:///vibe_target_.../app/a.mjs`）時吃掉 `file://` 斜線的問題，並以單向線性掃描取代錨點正規表達式以消除長串連續分隔符的平方回溯（#546）。

- 回應快取項目的 JSON 巢狀深度超過解碼器上限時，視為快取未命中。使用 `--cache-only` 時，閘道不會向供應商發出請求。

- 產生、寫入部分報告或顯示通知失敗時，保留原始稽核錯誤或 Ctrl+C 中斷。序列化失敗後也會清理暫存檔。 警告由 `Could not write the partial report to {}` 改為 `Partial report handling failed, check the output file`，後附例外類型。

- 修正 `map_copy_paths_back` 在不可信測試輸出含有大量連續反斜線或斜線時的正規表達式回溯爆炸（ReDoS），改以無重疊錨點與線性往左掃描確保 $O(N)$ 時間複雜度（#530）。

- 強化 CLI 輸出寫入（`--estimate --format json`、`--summary-json`）改採原子寫入並拒絕符號連結；`api_base` 與 `--base-url` 拒絕雲端中繼資料與 link-local 位址、`extra_params` 封鎖 `extra_query`、`ResponseCache.lookup` 驗證快取鍵格式並以 `read_untrusted_bytes` 拒絕符號連結；本機 Node 沙盒的 `link_node_modules` 拒絕符號連結；收緊 `codecheck` 對 Python 自省函式／屬性、`while False` 與 JS `data:`／跳脫字元／別名動態執行的前檢（#531）。

- 強化 `action.yml` 改用 `mktemp -d` 私有暫存目錄與獨立 `venv` 安裝鎖檔相依套件、在未指定 `--base-url` 時一律關閉 Docker 容器網路，`action_runner` 印出 `::error::` 前以 `log_safe` 消毒換行，並將 CI 的 Buildx `cache-to` 限縮於 `master` 推送（#532）。

- `mutation.eligible_tests` 改以 `test_id` 對應結果而非位置 zip；去重比對將同檔案的 `Class.method` 與 `method` 視為同符號（不同類別仍維持分開）；`declarations._Index` 預先快取 BM25 IDF；重構 `harness._phase6_report` 以 `_ReportInputs` 取代長關鍵字參數清單（#533）。

- 黑箱測試須確實失敗才計入資安突破或強化建議。基準線略過分類不明或未執行的紀錄，報告與品質閘門採用相同的判定（#521–#523）。

### 工程

- 基底測試會分開列出混合結果。兩個檢查指令均可重複使用 `--guard NODEID` 明列應在基底通過的行為保護測試（#527）。

- 黃金基準比對會核對各步驟的退出碼、JSON 與 SARIF 判定，並比對摘要和最終模型呼叫紀錄（#520）。

- JSON 報告或摘要含有未定義的判定值時，停止黃金基準比對並保留原始檔案供查核（#515）。

## [0.20.1] - 2026-12-24

### 修正

- 若無法在 `RUNNER_TEMP` 建立私有摘要目錄，或摘要判定與 CLI 結束碼矛盾，即使設定 `fail-on: never`，Action 仍回報 ERROR（結束碼 5）。 (#509)

- 修正混合模式重新詢問失敗後改用模擬時，Markdown 錯把全部模擬標示為部分模擬的問題（#497）。

- 防止自動發現的 Docker 設定讓 Node 留在主機。摘要新增沙盒政策。資源限制失敗時捨棄測試證據，macOS 位址空間限制除外。嚴格 Docker 稽核關閉容器網路並檢查判定。閘道在傳送及快取前遮蔽已知憑證格式（#476–#481）。

### 工程

- 審查容器例外時核對 Docker 映像識別碼、Debian 套件識別碼與套件網址（#502）。

- 比對前檢查稽核報告。兩份相同的空白或損壞報告不再被視為零差異（#496）。

- 分離建置、冒煙測試及 SBOM 驗證環境。簽署前重新核對下載的檔案，發布重試時只補齊缺漏檔案，遇到摘要不符即停止（#493）。

- 容器掃描驗證例外格式與重複紀錄，列出新增、變更及消失項目，並在到期前七天及三天內警示（#492）。

- 同步 Ruff、mypy 與 Hypothesis 的版本及鎖檔，明確將 Docker 目錄排除於根目錄的 pip 更新。新增工具版本同步及離線檢查指令（#491）。

- 同步 Ruff、Hypothesis 與 CodeQL 版本。沙盒映像掃描列入必要檢查與發布流程，按版本和有效期限審查未修補項目。簽署前驗證發行包校驗碼、安裝清單及 CycloneDX 格式（#486–#488）。

- 鎖定開發相依套件、掃描沙盒映像，並為發布產物產生清單、校驗碼與來源證明（#473–#475）。

## [0.20.0] - 2026-12-22

### 變更

- 宣告段落現在挑得到英文威脅點名、或以資安詞描述的中文條文（#441，`docs/adr/0004-declaration-passages-per-threat.md`）。信任模型段落之後，自己的標題以查詢裡的條文編號開頭（例如 `TK-IDN-005`）的段落先放入，最多 1,000 token，放不下的跳過；其餘預算才由 BM25 輪流挑。每個查詢先以內建的英文資安詞對照表（約 60 組，例如 credential／憑證、environment variable／環境變數、supply chain／供應鏈）補上繁體中文詞，中文二字組因此啟用；對照表不是設定。威脅建模批次的查詢另外取這批符號原始碼引用的條文編號，原始碼的其他文字不取。MultiAgentZeta 的真實模型執行裡，10 個威脅有 6 個對判斷它的條文 BM25 分數是 0，標題寫著 `TK-IDN-005` 的威脅把它排在第 19。簡體中文不在範圍內。

- 移除 `vibeharness.core.sanitize` 的 `untrusted_block` 與 `untrusted_model_block`：套件裡已經沒有呼叫端，`ask`／`ask_text` 用的是 `channel_block`。要自己包通道的程式改呼叫 `channel_block(CODE_CHANNEL, neutralize_channel_text(text), nonce)`（模型輸出通道用 `MODEL_CHANNEL`），結果和原本相同（#464）。

### 修正

- Markdown 標題與反引號解析不再對長串字元反覆回溯。 STRIDE 類別缺漏或無法辨識時仍以 Tampering 顯示，降級時套用嚴格底線。合併重複威脅時保留此限制。EoP、Privilege Escalation 和 Info Disclosure 會對應到標準類別。 (#445)

- Python 靜態檢查不採計常數或元組斷言、直接返回、拋出例外或 pytest 略過後的不可達敘述、常數為假的分支，以及遭捕捉後未重新拋出的斷言。JS／TS 單靠 `assert.ok(true)` 或 `if (false)` 下的 throw 也不算。檢查涵蓋常見寫法，無法證明測試有效。 (#444)

- Linux 會執行位址空間限制，macOS 僅嘗試設定，Windows 無此限制。POSIX 資源上限設定失敗時會記錄警告。 (#443)

- `redact_secrets` 比對前先剔除不可見字元（`strip_invisible`）：插在憑證中間的零寬空格、word joiner、BOM 或雙向控制字元，不再讓樣式只比對到前半段，使後半段留在執行測試的輸出（失敗原因、traceback、stdout、stderr 與重現腳本）、突變測試記下的原始碼行、import 順序證據缺口訊息裡的路徑，以及 CLI 崩潰時印出的訊息裡。這些文字經過 `redact_secrets` 之後不再含有不可見字元，所以 JSON 報告裡的測試輸出也不再含有不可見字元；正常文字裡的不可見字元也一樣會被拿掉，例如 emoji 序列裡的 ZWJ 與波斯文裡的 ZWNJ（#457）。

### 工程

- 發布與 CI 建置改從雜湊鎖定檔安裝前端、後端與間接依賴。排程、CI 和本機 `check_all.py` 也掃描這份鎖定檔（#443）。

## [0.19.5] - 2026-12-20

### 資安

- 每一次模型呼叫的不可信通道標籤都帶一個 nonce：`<untrusted_target_code nonce="…">` … `</untrusted_target_code nonce="…">`（`untrusted_model_output` 也一樣），系統提示詞的 policy 寫明這個 nonce，並說只有帶著這個 nonce 的結尾標籤才結束通道，所以目標程式碼或模型輸出裡沒被中和掉的結尾標籤不能再結束通道。nonce 是通道內容 sha256 的前 32 個十六進位字元（128 位元），所以同一個提示詞照樣得到同樣的文字，回應快取與 `prompt_sha256` 都可重現；每個提示詞都會改變一次，所以舊版快取的回答不會再被沿用。VH-AI-009 也會回報目標裡像通道標籤的文字（標籤開頭如 `<`、`&lt;`、`&#60;` 或 `%3c`，接著 `untrusted`、`target`、`code` 或 `untrusted`、`model`、`output`，中間至少隔一個不是 ASCII 字母或數字的字元、後面不再接識別字元（字母、數字、底線，或後面還接著這些字元的點與連字號）；比對前做 NFKC、去掉組合字元、casefold），所以這樣的目標會得到 `review_integrity` 證據缺口。`vibeharness.core.sanitize` 的常數 `UNTRUSTED_CODE_OPEN`、`UNTRUSTED_CODE_CLOSE`、`UNTRUSTED_CODE_POLICY`、`UNTRUSTED_MODEL_OPEN`、`UNTRUSTED_MODEL_CLOSE` 與 `UNTRUSTED_MODEL_POLICY` 改成以 nonce 為參數的函式（`channel_open`、`channel_close`、`untrusted_code_policy`、`untrusted_model_policy`），`untrusted_block` 與 `untrusted_model_block` 必須傳入 `nonce`，`_neutralized` 改名為 `neutralize_channel_text`。已知限制：只回報符合上述條件的文字，其他寫法都不回報（例如 NFKC 不會轉換的形似字，像西里爾字母 `е`），但 nonce 照樣有效；自己的檔案（例如文件或測試）裡就有這種標籤的專案，每次執行都會有這個缺口（GHSA-2mvq-w5j8-w44f）。

## [0.19.4] - 2026-12-19

### 資安

- 目標程式碼送給模型之前的遮蔽，也涵蓋名稱像憑證、值是帶前綴的字串字面值（`f"…"`、`r"…"`、`b"…"` 與它們的組合）或 JS／TS 模板字面值的賦值，`key=value;` 連線字串裡的 Password／Pwd 值，以及名稱像憑證的 URL 查詢參數（`?api_key=…`、`&access_token=…`）；這些只遮蔽，不回報成 VH-AI-007。以插值開頭的 f-string、模板字面值或查詢參數保持原文。`LLMGateway.safe_reason` 改成先去除控制與不可見字元再遮蔽，`fan_out` 記下當掉呼叫的錯誤也經過它，不是有效 JSON 的回答則先遮蔽、再截成 200 個字元寫進 log（GHSA-7frf-5m4j-f7v7）。

## [0.19.3] - 2026-12-19

### 資安

- 在 Linux 以外的平台（macOS、Windows 與其他平台），本機沙盒在第一個產生的測試執行前，若 harness 的環境裡有名稱像憑證的變數（名稱含 `API_KEY`、`APIKEY`、`SECRET`、`TOKEN`、`PASSWORD`、`PASSWD` 或 `CREDENTIAL`，不分大小寫），會記一則雙語 WARNING，只列出名稱、絕不列出值：在這些平台上，產生的測試或它匯入的目標程式碼讀得到 harness 啟動時的環境；Linux 上 harness 會讓自己變成不可 dump 來擋住這條路。在 macOS 或 Windows runner 上執行的 GitHub Action 也一樣。判定不變；不受信任的目標請用 `sandbox_provider: docker`（GHSA-392p-j6f3-vmcj）。

## [0.19.2] - 2026-12-18

### 資安

- 產生的測試模組裡，有通過的案例、也有任何一個被跳過的案例（`xfail`、Node 的 `todo`、`skip` 或 `skipif`、執行期的 `pytest.skip()`）時，整個模組改判 SKIPPED，也就是未執行，不再是 PASSED 加一句說明：被跳過的案例可能藏著失敗的斷言（JUnit 把 xfail 只記成 skipped，失敗的 Node `todo` 也先記成 skipped）。所以這個模組會觸發 `tests_not_run` 證據缺口，黑箱測試的威脅不再算成已測試，閘門也不會因它給 `READY_TO_SHIP`。這樣的白箱模組也不再是突變測試的候選（突變測試只收 PASSED 的測試）。只有被跳過的案例的模組本來就是 SKIPPED。它的英文說明從「{N} of {M} case(s) were skipped inside this module; only the executed cases verify the boundary」改為「{N} of {M} case(s) were skipped inside this module (xfail, todo or skip), so the whole module counts as not run」（GHSA-633v-7mmg-xf2h）。

## [0.19.1] - 2026-12-18

### 資安

- `runner_shadowed` 證據缺口也涵蓋與標準函式庫同名（執行 harness 的 Python 的 `sys.stdlib_module_names`）的目標頂層模組（以及 `global.python_paths` 的目錄；本機沙盒還有目標的父目錄）：目標在 `sys.path` 上排在標準函式庫前面，所以這樣的模組即使沒有任何產生的測試匯入它，也可能在測試行程裡取代標準函式庫的模組。它的英文訊息從「The target has modules named like the test runner's ({shown}); they replace pytest or its plugins, so the Python test results cannot be trusted」改為「The target has modules named like the test runner's or the standard library's ({shown}); they can replace pytest, its plugins or the standard-library modules they import, so the Python test results cannot be trusted」（GHSA-86c5-866c-99h6）。

## [0.19.0] - 2026-12-17

### 資安

- 兩個沙盒（`local_subprocess` 與 `docker`）執行 pytest 時都設 `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`，pytest 不再自動載入已安裝發行版以 `pytest11` entry point 宣告的外掛。`COVERAGE_RCFILE` 一律指向空的設定檔；收集涵蓋率時（白箱執行）再以 `-p pytest_cov` 明確載入 `pytest-cov`，並把同一個空設定檔傳給 `--cov-config`，所以不再從目標的 `.coveragerc`、`setup.cfg`、`tox.ini` 與 `pyproject.toml` 讀取涵蓋率設定。依賴其他 pytest 外掛（例如 `pytest-asyncio`，或 `hypothesis` 的 pytest 外掛）的產生測試不再拿得到它們，目標自己的涵蓋率設定（例如 `omit`）也不再套用到回報的涵蓋率（GHSA-gw2f-5h9v-p5wc）。

- `custom_env` 也會丟掉 `COVERAGE_PROCESS_*` 與 `PYTHONWARNINGS`（它們在直譯器啟動時就會匯入模組），以及舊版 pytest-cov 的子行程設定 `COV_CORE_*`。目標裡名為 `_hypothesis_pytestplugin` 的模組不再記 `runner_shadowed` 缺口，因為這個外掛已經不會被載入（GHSA-gw2f-5h9v-p5wc）。

### 新增

- `global.trust_boundary_docs`（預設 `["SECURITY.md"]`）列出目標宣告信任邊界的文件，路徑相對於目標（#431，`docs/adr/0003-attacker-model-check-before-a-breach.md`）。威脅建模與強化建議分類以不可信內容讀它們，每份送進提示時最多 4,000 token。不存在、讀不了或要經過符號連結或 Windows junction 才讀得到的略過。絕對路徑、跑出目標的路徑或重複列出的檔案是 `ConfigError`（exit 5）。這是安全敏感鍵：探索到的設定檔把它設成內建值以外的值會 exit 5。

- 每個建出的威脅帶著 `assumed_attacker`，也就是它假設的攻擊者；威脅建模只標註，不會因為宣告而少建威脅（#431）。

- Markdown 報告新增「攻擊者模型檢查」段落，`report.json` 也帶著同樣的資料：每個本來會算資安突破的黑箱失敗都有 `attacker_check`，寫出它假設的攻擊者與檢查結果（已降級、維持資安突破，或沒有檢查與原因）；依據或引文沒通過的票寫出驗證者、聲稱的 `source` 與 `check_failure`；`summary.run.declarations` 列出讀到的與略過的（附原因）文件（#431），以及每份怎麼送進提示（#437，見下）。

- `models.<alias>.send_temperature`：設成 `false` 時，這個別名的呼叫（主模型與 `fallback_model`，正式執行與 `--check-models`）不帶 `temperature`。`claude-sonnet-5-5` 在 Anthropic API 與 Bedrock 上都拒絕它，Bedrock 上的 Haiku 5.5 也一樣（「`temperature` is deprecated for this model」），litellm 的 `drop_params` 也不會拿掉它，所以這些模型原本無法使用。內建的 `claude` 別名（`claude-sonnet-5-5`）現在設為 `send_temperature: false`；原本每次呼叫都失敗，改由 fallback `claude-haiku-4-5-20251001` 回答。`true`／`false` 以外的值是 `ConfigError`（exit 5）；`send_temperature: false` 又在 `extra_params` 設了 `temperature`（會把它加回去）也是。仍會送出 `temperature` 的請求，快取鍵不變（#429）。

### 變更

- 超過 4,000 token 的宣告文件，送進提示時不再只取開頭 4,000 token：每個威脅建模批次與每次強化建議分類呼叫，每份文件最多 4,000 token，放的是與那次呼叫的威脅或程式碼相符的段落（#437，`docs/adr/0004-declaration-passages-per-threat.md`）。文件依 `#` 標題切段（沒有標題時依空行），每段最多 1,000 token。自己的標題（不含上層標題，反引號片段不算）含「信任邊界」、「trust boundar」、「威脅模型」、「threat model」、「攻擊者」、「attacker」、「security」、「安全」之一（英文不分大小寫）的段落依原文順序先放入，最多 2,000 token，放不下的跳過、繼續看下一段（#440）；接著列出的威脅（或這批符號）輪流拿 BM25 分數最高的段落，比對識別字、英文單字，查詢含中日韓文字時再加二字組，不呼叫模型或嵌入。每段前面寫出標題路徑與行號範圍。放得下的文件整份放入。MultiAgentZeta 的真實模型執行中，判斷 10 個底線資安突破的條文都在舊的截斷點之後。Markdown 報告的「攻擊者模型檢查」段落，每份文件改為寫出整份放入，或列出至少放入過一次的段落與行號範圍，以及約多少 token 從未放入任何提示；取代原本的「送進提示時截斷」那一行（英文原文 "Cut in prompts"、"about {} tokens, about {} cut (cap {})"）。`summary.run.declarations` 以 `documents` 與 `calls`（每次呼叫放了哪些段落）取代 `truncated`。回應快取裡這類文件的威脅建模與分類項目不再命中，下一次真實模型執行會重新呼叫這些模型。

- `--estimate` 把宣告文件算進每次威脅建模與強化建議分類呼叫：每份文件在提示 token 加上 `min(文件的 token 數, 4,000)`；#431 沒有算進去（#437）。

- `hardening` 票現在要寫出依據（`never_promised` 或 `attacker_model`），並從目標程式碼檔或 `trust_boundary_docs` 的文件引用至少 20 個非空白字元、附上那個檔案的路徑。空白正規化後引文必須逐字出現；依據或引文沒通過的票算 `unsure`（#431）。沒有這些的票以前會算數，現在不算。

- 落在確定性底線上的威脅，在可問的驗證者至少 2 位時現在也送去分類，只有每一位都以 `attacker_model` 投 `hardening`、引文都通過時才降級；判定結果此時是 `NEEDS_FIXES`，不會放行。找不到對應威脅的失敗，以及可問的驗證者少於 2 位的底線威脅，仍然不送去分類（#431）。MultiAgentZeta 的真實執行中，18 個資安突破有 10 個在底線上，驗證者從沒被問到。

- 可問的驗證者至少 2 位時，`--estimate` 的強化建議分類列把底線上的失敗算進去：威脅數 × `failed_share`，不再乘 `off_floor_share`（#431）。那一列的依據欄英文半，例如 `Hardening classification: ~1.2 failure(s) off the floor (8 threat(s) × failed_share 0.3 × off_floor_share 0.5) / 15 per call`，此時改為 `Hardening classification: ~2.4 failure(s), the floor included (8 threat(s) × failed_share 0.3) / 15 per call`；驗證者少於 2 位時維持原本的寫法。

### 修正

- 產生的 Python 測試的執行前檢查，不再把從未被使用的 `pytest.raises`、`warns`、`deprecated_call` 呼叫，以及任何 `pytest.approx`，算成斷言。單獨的 `pytest.raises(ValueError)` 只建出一個從未進入的 context manager，所以什麼都沒檢查的測試也能通過檢查、以 PASSED 執行，被當成已防禦的邊界。這三個現在只有指向 pytest（`import pytest`、`import pytest as x` 或 `import pytest.<子模組>` 底下的 `pytest.<名稱>`，或從 pytest 匯入的名稱，有沒有用 `as` 改名都算，master 不算改名的），而且當成 `with` 的 context 或交給它一個 callable（`pytest.raises(ValueError, f, 1)`）時才算；先存進變數再拿去 `with` 的 `pytest.raises`，或經由 `ExitStack.enter_context` 進入的，也會被拒。`pytest.approx` 只透過比較它的那個 `assert` 算數（`self.assertEqual` 與 mock 的斷言方法不算）；名為 `fail` 的呼叫照舊算數，不論是哪個物件的方法。這樣的測試現在會以沒有斷言被拒，並回報為無法執行（#403）。

- 產生的 Python 測試的執行前檢查，現在會檢查 pytest 預設收集從模組拿到的每一支測試（在檢查讀得到的範圍內），不再只看頂層的 `test_*` 函式與頂層 `Test*` 類別裡的 `test_*` 方法：前綴 `test` 的 def（`def testvacuous()`）、綁到 lambda 的 `test*` 屬性、沒有 `__init__`／`__new__` 的 `Test*` 類別與其巢狀類別（繼承來的也算）裡前綴 `test` 的方法與 lambda 屬性，以及任何可能是 `unittest.TestCase` 子類別的類別，不論名稱。這些形式的空洞測試只要旁邊有一支真正的測試就能通過檢查，pytest 也會以 PASSED 執行它，被當成已防禦的邊界；這樣的模組現在會以沒有斷言被拒，並回報為無法執行。別名不解析：名為 `test*` 或 `Test*` 的模組屬性，或符合類別測試前綴的類別成員，綁到另一個名稱（`test_alias = _h`）或其他檢查讀不出來的值（呼叫、屬性、下標、用 `from ... import` 匯入的 `test*` 名稱、拆解指派）時，會以「could not check whether attribute(s) ... are tests」被拒，即使別名指向有斷言的函式也一樣，所以 `test_dir = Path('.')` 或 `TestConfig = dict(a=1)` 現在會讓模組被拒；字面值或只由常數組成的運算（`test_amount = -5`）不會。基底類別是模組裡只綁定一次的最上層 class 時會被繼承；外部基底（匯入的名稱、`unittest.TestCase`、內建名稱）當成可能是 TestCase；同模組裡被重新綁定、定義在類別本體裡或運算出來的基底，讓這個類別以「could not check the base class(es) of ...」被拒。測試名稱都沒有底線的模組（`def testfoo(): assert ...`），master 以沒有 `test_` 函式拒絕，現在會接受，因為 pytest 會執行這支有斷言的測試。這項檢查防的是模型不小心寫出的空洞測試，不是刻意規避檢查的程式碼；不讀的有：`if`／`try` 區塊裡綁定的名稱、`__test__ = True`、經由 `globals()`／`setattr` 綁定的名稱、海象運算子與擴增指派、模組層級的屬性指派、metaclass、`__init_subclass__` 與類別裝飾器、函式裡用 `global` 或以 `match` 捕捉重新綁定的基底、由不帶 test 前綴名稱的呼叫產生的 TestCase、外部基底帶進來的測試方法、匯入的 `Test*` 類別，以及回傳別的函式的裝飾器（#404）。

- 一個產生的測試，或它呼叫的目標程式，結束 pytest session 時不再讓同一個 Python 批次的其他模組全部作廢。`pytest.exit` 之後的模組原本不會出現在 JUnit 報告裡（「No test was collected from the generated code」），`os._exit` 之後 pytest 根本不寫報告（「Sandbox run produced no report」），連無辜、有斷言的模組也一樣。執行前檢查現在會拒絕參考 `os._exit` 或 `pytest.exit` 的產生測試（指向 os 或 pytest 的名稱，改名也算；`from os import _exit`、`from pytest import exit`），問題文字是「test ends the pytest session (...), which would void the results of the other modules in the batch; refused」；`sys.exit`、內建的 `exit()` 與其他物件上同名的方法（`R()._exit()`）照舊接受。另外，模組數 > 1 的 Python 批次結束時沒有 JUnit 報告、報告解析不了，或報告缺了某些模組的結果，除了 125（沙盒本身沒跑起來，重跑只會多出失敗）之外不論結束碼為何，執行器都會逐一重跑每個模組，上限和批次逾時後的重跑一樣，所以每個模組得到自己的結果，結束 session 的那個得到 ERROR（檢查看不到的目標程式呼叫 `os._exit` 就是這樣抓到的）。這時因預算用盡而沒重跑的模組得到「Rerun budget exhausted after an incomplete batch report; module was not re-run」，不是逾時的原因。這樣的批次每個模組多一次沙盒呼叫（#405）。

- 審查者或威脅模型以不可用的形式寫出的項目，不再無聲無息地被丟掉。沒有 title 也沒有 description 的發現，或清單裡不是物件的項目，原本在寫測試之前就被略過；唯一一筆 CRITICAL 發現這樣被丟掉的執行，判定仍可能是 `READY_TO_SHIP`。閘道現在計算每個 live 回答丟掉的項目數（快取的回答也算，所以 `--cache-only` 重播得到同一個數字），寫進 JSON 報告呼叫紀錄的新欄位 `dropped_items`（舊報告是 0）；審查者與威脅模型回答裡的丟棄是一個證據缺口「模型回答裡有項目因為不可用（不是物件，或缺少必要欄位）而被丟掉，它們回報的發現或威脅從未被測試：<代理>: <n> item(s)」，判定最多是 `INCONCLUSIVE`。只計算回答形狀規則丟掉的項目：威脅模型留下每個物件，所以只有不是物件的項目會被算進去。驗證者、測試產生器、修復與攻擊合成的回答丟掉的數字會記在呼叫紀錄，但不算缺口，它們的缺口在下游已經看得到；丟掉的項目也不會重問模型（#406）。

- 審查者或威脅模型的 mapper 建不出來的發現或威脅，不再只記一行警告（「略過 <審查者> 無法使用的發現」／`Skipping unusable finding from <reviewer>`、「略過無法使用的威脅項目 #<n>」／`Skipping unusable threat entry #<n>`）就略過，那樣它既沒被測試也沒被計算。每個欄位在建構前都先正規化，所以模型回答走不到這種失敗（已用每一種 JSON 值型別逐一放進每個欄位檢查）；建構失敗現在是照樣拋出的 bug，那個批次記成當掉的呼叫，也就是既有的無效輸出證據缺口，判定最多是 `INCONCLUSIVE`。那兩則警告已移除（#410）。

- 回答已經到手、代理卻在 `ask` 裡處理它時失敗（代理宣告的略過／不是物件的訊息，或它的 mapper 拋出例外）的呼叫，不再記成「代理呼叫在產生輸出前就當掉 ／ agent call crashed before producing output」。它的 invalid 呼叫紀錄現在以新原因「代理處理拿到的回答時失敗 ／ agent failed while handling the answer it received」開頭，後面接原本的例外；那次呼叫照舊保留閘道的 live 紀錄（hybrid／mock 模式下的模擬輸出則是 simulated 紀錄），所以同一次呼叫有兩筆紀錄，與先前相同。無效輸出證據缺口裡每個代理那一段帶出新原因，缺口本身的文字不變。其他失敗仍用原本的原因：回答到手之前、閘道內部，以及 `ask` 回傳之後代理自己的程式（例如測試驗證與修復）。直接呼叫 `ask` 的函式庫呼叫端，現在拿到的這類例外是 `AnswerHandlingError`，原本的例外放在 `cause`（與 `__cause__`）；`LLMGatewayError` 不包，照舊中止嚴格 live 模式的整批（#413）。

### 工程

- `scripts/check_all.py` 在每一步開始跑之前，先在摘要 log 寫一行 `running <步驟>`，跑到一半時最後一行就是正在跑的步驟；`--skip` 的步驟沒有這一行，log 仍以結論行與 `exit=<結束碼>` 結尾（#426）。
- `scripts/check_all.py` 在 stdout 或 stderr 就是自己的摘要 log 或 `.full.log` 時（例如 `> scratch/checks-<sha>.log 2>&1`）一步都不跑，在 stderr 說明並以結束碼 2 結束。原本兩個寫入者會互相覆蓋：摘要比 stdout 短時，最後的 `exit=` 行被蓋掉，`grep '^exit='` 會把跑完的檢查讀成還在跑；正常執行時中間的關鍵行被截斷（#427）。
- `scripts/recite_design_refs.py --check` 不再在將近四分之一的引用（兩份設計文件 2736 個裡的 634 個，現在是 529 個）只檢查「行號落在檔案內」時，說每個引用都落在它所指的程式碼上。通過時的訊息現在分開列出兩種計數：「N references land on the code they name; M are checked by line range only」，計數的判準與 `--check` 實際套用的相同。括號裡、前面沒有緊鄰名稱的行號，現在綁定同一對括號裡排在它前面的最後一個反引號名稱（不含已關閉的內層括號裡的名稱），括號裡沒有時綁定緊接在左括號前的名稱；反引號裡的 `NAME = 值` 算作名稱 NAME。像 `REASON_CALL_CRASHED`（「…」，`:255`）這種指到 docstring 卻一直通過的引用，現在會對照它的名稱檢查。`docs/design.md` 有綁定名稱的引用比例從 80% 提高到 85%，守護它的測試也改成要求超過 85%（#417）。

## [0.18.0] - 2026-12-11

### 資安

- 突變測試記錄的原始碼行與變異行（`MutantResult.original`／`mutated`）以及 CLI 意外例外出口（`_crash_exit`）現在在寫入報告或 stderr 前均先經過 `redact_secrets` 遮蔽機密；`action_runner` 改以專屬 0700 暫存目錄存放 `--summary-json` 並於 `_written` 拒絕符號連結；沙盒 `custom_env` 黑名單擴充攔截 pytest／python／node／proxy 變數，且改以不覆蓋沙盒自設鍵（如 `HOME`、`TMPDIR`、`PATH`）的方式併入環境（GHSA-xchq-65p5-52fc）。

### 新增

- `--check-models` 對每個代理用到的模型（主要模型與 `fallback_model` 各一次）送一個短請求，參數和正式執行對那個代理送的一樣（`LLMGateway.request_params` 與正式執行共用，所以 `extra_params` 與 temperature 都是真的那一份），每次檢查印一行：正常（附 `finish_reason` 與 token），或失敗（例外類別與它的第一行，憑證已遮蔽；空白回答；或 `finish_reason: length`）；正式執行不能呼叫的別名（沒裝 litellm、金鑰變數是空的）印成一行失敗、寫出正式執行的原因，不送請求。它不跑任何階段、不寫報告、不用回應快取，也不計入 `--max-model-calls`；全部正常 exit 0，任一失敗 exit 5，不在 live 模式下、或搭配 `--cache-only` 或 `--estimate` 時也是 exit 5。Action 和 `--estimate` 一樣，在執行前就拒絕 `extra-args` 裡的它；判定碼沒有對應稽核摘要時的錯誤訊息也把它列進不執行稽核的旗標，英文半段由 `vibeharness exited {} without writing a matching audit summary, so there is no verdict; extra-args must not contain non-audit flags (--estimate, --help, --version, --init-config)` 改為 `vibeharness exited {} without writing a matching audit summary, so there is no verdict; extra-args must not contain non-audit flags (--estimate, --check-models, --help, --version, --init-config)`（#370）。
- 新的證據缺口 `missing_target_packages`：列出產生的測試匯入不到的模組（`No module named '<名稱>'`）與各擋下幾個測試，多的在前，最多 10 個，並指出要把目標的相依套件裝進專案映像再設定 `docker_image`，或裝進本機沙盒執行的環境；之前只看得到 `tests_not_run` 的計數，看不出原因。帶點的名稱（已匯入成功的套件缺的子模組）、產生的測試模組（`test_vh_*`）與目標自己的模組不計入。摘要新增的 `missing_target_packages` 欄位與 `--summary-json` 寫出同樣的計數（沒有時是 `{}`）（#372）。
- `global.python_paths` 列出產生的 Python 測試額外放上 `sys.path` 的目錄（相對於目標），給「經由目標根目錄以外的原始碼根匯入自己程式碼」的目標使用（這類目標的 CI 會手動設 `PYTHONPATH`）。這些目錄排在目標與其上層目錄之後、pytest 的 `prepend` 模式會加入的目錄之前，本機與 docker 沙盒以及突變批次都適用；載入時檢查（相對路徑的清單、不得重複）、稽核開始前再檢查（目標內存在的目錄、不在本機沙盒目標副本略過的地方、沒有兩項指向同一個目錄），都以 exit 5 結束；也納入「與測試執行器同名的模組」檢查。可用兩種名稱匯入的模組會載入兩次，見 `docs/configuration.md`（#374）。
- 產生的 Python 測試可以匯入「用裸名稱匯入同層模組」的目標測試模組（`tests/test_a.py` 裡的 `from test_b import x`），和 pytest 預設的 `prepend` 匯入模式一樣：header 另外把 pytest 會放上 `sys.path` 的目錄，也就是從每個 pytest 會收集的檔案（`test_*.py`、`*_test.py`、`conftest.py`）往上第一個沒有 `__init__.py` 的目錄，放上 `sys.path`，排在目標與其上層目錄之後，目標根目錄裡的同名模組仍然優先。本機與 docker 沙盒都一樣，每個加入的目錄每次執行在 INFO 記一次（突變批次在副本裡加入它們，但不記錄）。之前這種測試會以 `ModuleNotFoundError` 結束為 ERROR（#373）。

### 修正

- 本機沙盒（`LocalSubprocessSandbox`）現在會把呼叫端 `PYTHONPATH` 裡的相對路徑與空項目先對 VibeHarness 的工作目錄解析為絕對路徑，再接在目標副本與其父目錄之後，避免子程序以暫存目標副本為 cwd 時載入錯誤目錄（#379）。
- 未指定 `-v`／`--verbose` 時，`litellm` 的 logger（`LiteLLM`、`LiteLLM Router`、`LiteLLM Proxy`）改為只保留 `WARNING` 以上訊息並透過 VibeHarness 的安全格式器輸出，同時設定 `litellm.suppress_debug_info = True` 以抑制回報橫幅；加上 `-v` 則一併開啟 VibeHarness 與 `litellm` 的 `DEBUG`／`INFO` 日誌（#382）。
- `--check-models` 在例外失敗的那一行現在會附上依設定 `num_retries + 1` 計算的嘗試上限（`最多 N 次嘗試 ／ up to N attempts`），不依賴原始供應商日誌就能看出重試預算（#383）。
- 白箱去重器（`deduplicate_findings`）現在正規化 OWASP 代碼前綴（例如 `API1:2023` 與 `API1:2023 - BOLA` 視為相容），並將標題中提及被審符號名稱本身的詞排除於區分錨點外，避免同一符號的相同缺陷被過度拆分成多筆（#390）。
- 全體驗證者都回傳合法的 `unsure` 投票時，辯論摘要改記為 `all verifier votes unsure`（不再與 `no usable verifier output` 混淆，仍維持 fail-closed 保留所有發現）；最終 Markdown／JSON 報告與 SARIF 改以同目錄暫存檔加 `os.replace` 原子寫入；並在設計文件中明確揭露 `local_subprocess` 複本對 `node_modules` 的軟連結限制（#392）。
- JS／TS 靜態汙點分析（`VH-AI-006`）改以詞法大括號作用域樹追蹤汙點變數，避免某函式的 `res` 誤汙染同檔其他無關函式，同時補齊裸重新指派、跨行衍生賦值與直接內聯至匯點的模型呼叫偵測（#389）。
- 黑箱伺服器存活探測（`check_server_live`）停用自動跟隨 HTTP 30x 重新導向，避免主機進程探測重導向目標；黑箱主機檢查閘門改以結構化 `has_syntax_error()` 判斷語法毀損，不再依賴英文錯誤訊息中的 `syntax` 子字串（#391）。
- 單一審查者別名在批次間由主模型切換至備援模型時，品質閘門不再把同一個別名重複列成兩個審查者而清除 `single_reviewer_model` 證據缺口（#384）。
- 投票索引解析（`parse_index`）現在只接受 ASCII 十進位數字，避免模型回傳非 ASCII Unicode 數字（如上標 `²`）時拋出未處理的 `ValueError`（#385）。
- `DockerSandbox._path_mapping` 現在在 `base_dir` 經過符號連結時一併對應 `os.path.realpath(base_dir)`，與本機沙盒一致，避免容器內路徑改寫遺漏（#386）。
- 突變測試改用共用的 `symbol_for_finding`（支援去掉尾端 `()` 與點分模組前綴的唯一對應），不再靜默略過需要正規化符號名稱的已通過白箱測試（#387）。
- 純文字模型呼叫（`json_output=False`）於 `finish_reason == "length"` 遭截斷時不再視為有效 `live` 回答或寫入回應快取；`hybrid` 模式在重問前用盡 `max_model_calls` 時，品質閘門不再重複登記 `invalid_output` 或誤稱改用模擬引擎（#388）。
- 產生的 Python 測試只靠同一批次另一個測試加上的 `sys.path` 路徑才匯入得到模組時（目標的腳本在匯入時 `sys.path.insert`），現在記成證據缺口 `order_dependent_imports`：它的結果取決於批次的順序。執行目錄裡的 harness conftest 在本機與 docker 沙盒記錄匯入；記錄不存在或讀不了是 `import_order_unchecked` 缺口，不當成「沒有汙染」。缺口對每個受影響的測試寫出那條路徑、加上它的測試，以及它是在匯入時還是測試中加上的。之前這種結果被當成一般的已執行的證據（#375）。

### 工程

- `CONTRIBUTING.md`（中英）補上資安修正的流程：在 advisory 的暫存私密 fork 上修正，commit 與 PR 用 `Refs GHSA-…`、不寫利用細節；fork 不跑 CI，合併前在本機跑完整檢查與兩軸審查；advisory 頁面的合併會被 `master` 的兩個 ruleset 擋下，略過名單沒有用，要在任何改動之前、兩者還是 active 時先備份，暫時設成 disabled，合併後立刻改回並核對；新版發到 PyPI 後才補 advisory 的版本與嚴重度並發布。這是 GHSA-9h3c-796f-7xmr 實際走過的步驟。`Refs #N` 的規則（這裡與 `docs/agents/issue-tracker.md`）和 `SECURITY.md` 講 `master` 保護的那句，都指向這個例外。
- `CODING_STANDARDS.md`（中英）第 3 條加兩則：目標在執行期產生的文字，要在被截斷（`[:N]`、`[-N:]`）之前先經過 `redact_secrets`，因為跨在界線上的機密會留下沒有樣式認得出的殘段；改動會遮蔽或清理資料時，審查要列出資料路上每一個截斷點，逐一確認遮蔽在前。違規清單加上「目標的輸出先截斷才遮蔽」。GHSA-9h3c-796f-7xmr 的修正就是先漏了三處這樣的截斷點，靠審查才找到。

## [0.17.0] - 2026-12-07

### 資安

- `requirements.lock` 把 `filelock` 從 4.2.5 升到 4.3.0（`huggingface-hub` 的依賴）：`pip-audit` 回報 4.2.5 有 30 個已知漏洞，4.3.0 全部修正。其他套件版本不變，`docker/sandbox-requirements.txt` 沒有 `filelock`。
- 執行測試的輸出（失敗訊息、traceback、stdout、stderr 與重現腳本）在讀進 JUnit 案例與建立結果時先遮蔽機密，再截斷：JSON 與 Markdown 報告、SARIF 與強化建議分類的提示都只拿到遮蔽過的文字（`vibeharness/runners/attribution.py` 的 `parse_junit` 與 `_result`；GHSA-9h3c-796f-7xmr）。`tests/test_runtime_output_redaction.py` 以真正的執行器跑一支帶假機密輸出的失敗測試，檢查結果的每個欄位與四個輸出通道，並檢查跨在截斷界線上（含截成 300 字元的失敗原因與沙盒 stderr 的 200 字元）的機密不留下開頭。

### 修正

- 沒有可用模型測試的已確認發現，離線 None 輸入探針只探測它自己的符號（該符號可以探測時），探針的理由寫出代替的是哪筆發現。以前探針涵蓋整個目標最多十個函式，不相干的函式（例如 `add(a, b)`）被 `None` 打壞，就讓判定變成 NEEDS_FIXES。對不上任何目標符號的真實發現不探測；模擬輸出照舊探測整個目標，模擬模式才保有探針；hybrid 執行裡真實發現的符號排在前面。TestGenerator 的警告英文半由 'No executable model-generated test for finding {id}; will use target-derived probes.' 改成以 'target-derived probes may be used.' 結尾（#350）。
- 本機沙盒（Python 與 Node 的 `local_subprocess`）改在目標的暫存副本裡執行產生的測試：以相對路徑寫入或刪除檔案不再改到使用者的目標。讀取目標檔案照常可以，只有複本略過的目錄（`build/`、`dist/`、`venv/`、`site-packages/`、`__pycache__/` 與點開頭的目錄；`node_modules` 以連結接回）讀不到。結果與報告裡的路徑仍指向真正的目標，只有 pytest 在斷言訊息裡截短的路徑例外。新的 `global.sandbox_max_copy_mb`（預設 200）限制副本大小；超過時在任何模型呼叫之前以結束碼 5 結束，不會退回在目標裡原地執行（#351）。
- 審查者回報的符號名稱對不上時，測試產生器不再改用目標裡的第一個檔案（它的程式碼、匯入方式與語言）：這類未知位置的發現不呼叫模型，記成新的證據缺口 `unresolved_findings`。帶 `()` 或模組前綴的名稱可以解析；同一批次裡對到不只一個符號的名稱保持未知位置並記一筆警告，不再取第一個。驗證者、測試產生器與 SARIF 的行號用同一條規則找發現的程式碼，SARIF 不再取另一個檔案裡同名符號的行號（#349）。
- 同一備援模型對每筆發現最多有一張獨立票；快取命中沿用原回答的模型身分。同一驗證者別名若在不同批次由兩個模型回答，品質閘門會計入兩者。 任一批次命中分類底線，合併後的威脅即保留該保護。
- 每個建模威脅至少要有一筆對應的黑箱結果是 PASSED 或 FAILED，才算已受測。 Python 探針呼叫同步函式，若收到尚未啟動的同步或非同步產生器，便回報 SKIPPED；若工廠函式已推進產生器才回傳，本體已執行。
- 完整報告、SARIF、JSON 摘要與保留的部分報告路徑須指向不同檔案；路徑衝突會在稽核開始前以結束碼 5 結束，包括在不區分大小寫的卷宗上僅大小寫不同的新檔名。複合式 Action 先檢查路徑才清理舊檔，保留與部分報告同路徑或互為硬連結的既有 SARIF。
- 備援呼叫依實際回答模型與相符端點設定的單價計費。費率缺漏或不一致時，該次費用記為未知。 空白的純文字回答列為無效，不寫入快取；既有的空白項目視為快取未命中。
- 第三輪 P3 細節修正（`llm_gateway.py`、`report_generator.py`、`attribution.py`、`mutation.py`、`sandbox.py`、`i18n.py`）：JSON 解析失敗日誌經 `_safe_reason` 消毒；SARIF 相對 URI 進行百分比編碼並保護靜態命中 `startLine >= 1`；`parse_junit` 在逐模組執行時保留權威 `module` 名稱；`mutation.py` 同時改寫 `realpath(work_dir)`；`_CUSTOM_ENV_DENY_RE` 增列 `DYLD_*`、`LD_AUDIT`、`PYTHONPATH`；`i18n` 的 `_ZH_TO_EN` 快取改為 FIFO 單筆淘汰而非整表清空（#343）。

### 工程

- `.pre-commit-config.yaml` 新增 `staged-tests` hook：對一次 commit staged 的 `tests/test_*.py` 跑 pytest，新增或修改的測試是紅的就拒絕 commit；`tests/conftest.py` 這類輔助模組不跑。以前除了 `repo-structure` 固定跑的三個模組，沒有 hook 會跑改到的測試模組，#351 就有一個 commit 在新測試紅著時進去了。
- `.github/workflows/tests.yml` 也可以手動執行（`workflow_dispatch`），還沒開 PR 的分支也能跑整個矩陣（包括 Windows）：`gh workflow run tests.yml --ref <分支>`。#351 的 Windows 失敗要開 PR 後才看得到。手動執行測的是分支的 HEAD，檢查名稱卻和必要檢查相同；開了 PR 之後，要看 PR 自己的執行（測的是合併後的 commit）。
- `scripts/check_all.py` 的第一步改跑新的 `scripts/check_venv_lock.py`：比對執行它的 Python 裝的版本與 `requirements.lock`，有任何一個不同就 exit 1，列出每一個並印出同步指令；lock 有讀不出的套件行時 exit 2。CI 的測試矩陣與 sdist 那一段照 lock 安裝，本機 venv 偏離 lock 時，本機的綠燈跑的是另一組依賴：#357 時本機 venv 有 14 個套件和 lock 不同。
- 新增 `.github/workflows/audit.yml`：每天對 master、手動時對選定的 ref，跑和 `tests.yml` 的 `audit` job 相同的 pip-audit（job `scheduled-audit`，不在 PR 上跑）。`audit` 以前只在 PR、push 與手動時跑，`filelock` 的新公告因此先讓只改 GLOSSARY 的 #356 失敗；Dependabot 也沒有發 alert，因為 GitHub 的依賴圖沒有列出只在 lock 裡的間接依賴。現在新公告會先讓 master 的排程執行變紅，失敗通知寄給最後修改 cron 那一行的使用者。
- `docker/sandbox-requirements.txt` 照 CONTRIBUTING 的指令（含 `-c requirements.lock`）重新產生。Dependabot 的 #304 編譯時沒帶 `-c`，拿掉了 `-c requirements.lock` 的 via 行；它的鎖定檔也少了只在 win32 安裝的 `colorama`，並把 `coverage` 寫成 `coverage[toml]`，但目前的 uv 不帶 `-c` 時不會這樣寫。版本都沒變。`tests/test_review_build.py` 新增一支測試，沙盒鎖定檔沒帶 `-c` 編譯時讓 `lint` 變紅；測試讀釘版的寫法也讀得懂 extras，`coverage[toml]==` 不再被鎖定檔比對與雜湊檢查跳過。#357 時把這些變動歸因於 uv 版本，其實 uv 0.12.23 與 0.13.13 產生的鎖定檔完全相同。
- `actions/setup-node` 升到 v7.2.0（`8fccf15`），`tests.yml` 與設計文件 §15.2 都改；沙盒鎖定檔的 `hypothesis` 升到 6.170.27，以 `-c requirements.lock` 編譯。取代 Dependabot 的 #362（漏改 §15.2，仍寫 v7.1.0）與 #363（沙盒鎖定檔沒帶 `-c` 編譯）。
- 設計文件 §15.2（中英）不再列 action、ruff 與 mypy 的版本號，這些版本留在 workflow 與 `requirements-dev.txt`，Dependabot 升版時不會再因為這一節讓 `lint` 變紅（#362 就因此要由 #364 取代）。`tests/test_r2_packaging.py` 改成檢查這一節沒有版本號，另一支測試檢查每個 action 在各 workflow 與 `action.yml` 只用一個版本，舊的比對只對它列的 7 個 action 順帶保證這點，現在涵蓋每一個 action。CONTRIBUTING 的 Dependabot 段落一併更新。
- Dependabot 的 pip 生態系只管根目錄，`.github/dependabot.yml` 拿掉 `/docker`。它編譯沙盒鎖定檔時從不帶 `-c requirements.lock`，它的 12 張 pip PR 有 10 張改了沙盒鎖定檔，9 張沒合併就關閉，直接合併的 #304 讓鎖定檔少了 `-c`（#361 修正），7 張只升 `hypothesis`；12 張都沒動過 `requirements.lock`。停用的只是版本更新：GitHub 的依賴圖仍讀得到沙盒鎖定檔，安全更新還可能開出改 `/docker` 的 PR，屆時由 #361 的測試擋下。沙盒鎖定檔改為手動升版，並納入 pip-audit：`tests.yml` 的 `audit`、每天的 `audit.yml` 與 `scripts/check_all.py` 都跑 `pip-audit -r requirements.lock -r docker/sandbox-requirements.txt`，只有沙盒鎖定檔才有的 `hypothesis`、`sortedcontainers` 出現漏洞時會變紅。兩件事都有測試鎖住。
- `scripts/check_new_tests_red_on_base.py`（`check_all.py` 的 `red_on_base`）不再選只改了 docstring 的測試：比對測試函式的 AST 時拿掉它自己開頭的 docstring，改字、新增或刪掉 docstring 的測試邏輯和基準相同，在基準上必然是綠的，原本卻會讓這一步回傳 1（#366 只改了 #361 守護測試的 docstring）。被略過的測試另起一行 `docstring-only:` 點名，不影響結束碼。

## [0.16.0] - 2026-12-04

### 新增

- 新增架構決策紀錄 `docs/adr/0002-js-extraction-and-governance-boundaries.md`，定案 JS／TS 零相依詞法擷取與未來選用 `tree-sitter` 邊界、雙語文件與設計引用驗證、每週分組 Dependabot 更新及 `pytest>=8.4.0` 版本政策（#303）。

- `AISecurityStaticScanner` 支援 JS/TS 的確定性 AI 安全規則偵測（`VH-AI-005` 無上限 LLM 呼叫、`VH-AI-006` 模型輸出流入 `eval`/`Function`/`exec`/`execSync`/`spawnSync`/`.query`），並以詞法遮罩忽略註解內的 AI 套件匯入；`NodeDockerSandbox` 會在目標專案含有 `node_modules` 時唯讀掛載至 `/sandbox/node_modules`，讓 Docker 容器內 ESM 測試能解析裸套件名稱（#300）。
- 新增 CLI 旗標 `--sandbox {local_subprocess,docker}`（覆蓋沙盒提供者）與 `--lang {bi,en,zh}`（透過 `i18n.set_output_language` 控制 `bi()` 輸出語言），並讓 `heal_invalid_test` 接收經 `Content.TARGET_CODE` 不可信通道包裹的目標上下文與匯入指引（#301）。
- 新增三個貼近實戰的範例（`docs/examples/ai_assistant_sample.py`、`docs/examples/js_order_service.mjs`、`docs/examples/http_api_sample.py`），並在 `README.md`／`README.en.md` 頂部補上 30 秒快速上手指令與目錄導覽（#302）。

### 變更

- 將不受信任檔案的安全讀取原語（`read_untrusted_bytes`、`read_untrusted_file`、`MAX_REPORT_BYTES`）由 `vibeharness/core/jscoverage.py` 抽離至 `vibeharness/core/untrusted_io.py`（`jscoverage.py` 保留轉匯出），消除 `settings.py -> jscoverage.py` 的反向相依，並於 `VibeHarnessCommander.run_full_pipeline` 起始處重設單次執行狀態 `self.scope`。輸出不變（#299）。

- 新增「強化建議」（GLOSSARY：Hardening recommendation；`docs/adr/0001-hardening-recommendations-stop-at-needs-fixes.md`；#229、#230）：黑箱測試以自己的斷言失敗、本來會算資安突破時，改由白箱驗證者（排除寫出那支測試的模型）投 `defect`、`hardening` 或 `unsure`；過半數投 `hardening` 才記為強化建議，不算資安突破，但判定結果至少是 `NEEDS_FIXES`，絕不會因此成為 `READY_TO_SHIP`。威脅的 STRIDE 分類是權限提升或資訊外洩，或 `owasp_mapping` 含 `injection`、`access control`、`authorization`、`BOLA`、`BFLA`、`BOPLA`（不分大小寫）時，不送去分類，直接維持資安突破（底線，#231）。有 `--baseline` 時，強化建議和資安突破一樣分成新的與已知問題，兩者共用同一個發現身分（`breach_key`）：基準裡的資安突破這次被降級成強化建議時算已知問題，不計入判定（而基準裡的強化建議若升級為資安突破，絕不會被壓制，見 #285；#232）。Markdown 報告有自己的「強化建議（不是資安突破）」段落，列出每一個強化建議的測試、威脅、失敗訊息與每一票的理由；黑箱結果表把它標成「強化建議」，摘要表多一列（`--baseline` 時分出新的與已知的）；SARIF 以新規則 `vibeharness/blackbox-hardening`、`level: warning` 回報它，指紋與資安突破相同，衍生自模擬威脅的計入 `simulated_hardening_recommendations_omitted`；console 第 5 階段印出它的數量（#233）。`--estimate` 為每位分類的驗證者列一列情境呼叫，依兩個新假設 `failed_share`（0.3）與 `off_floor_share`（0.5）推出底線以外的失敗數，每次呼叫 15 支（#234）。**結束碼會變**：新的資安突破全都被分類為強化建議的執行，原本是 `BLOCKED_CRITICAL_RISK`（exit 2），現在是 `NEEDS_FIXES`（exit 1）；分類呼叫計入 `max_model_calls`。summary 新增 `blackbox_hardening_recommendations`，`--summary-json` 新增 `hardening_recommendations` 與 `new_hardening_recommendations`（summary 對應 `new_blackbox_hardening_recommendations`，#233），每個黑箱結果多了 `is_hardening_recommendation` 與 `hardening_votes`。
- **破壞性**：JSON 報告的 `schema_version` 升為 `"3"`，summary 的計數一律取自證據計數，並採用同一套定義：沒有前綴的計數算全部，`new_` 計數只算決定判定的新項目，已知問題是 `baseline_suppressed` 清單（沒有 `--baseline` 時全部等於新的）。原本有 `--baseline` 時，`whitebox_tests_failed` 與 `blackbox_security_breaches` 只算新的，未分類失敗、未執行與規則命中卻算全部，console 第 3、5 階段印的總數也和同一次執行的 summary 對不上。
  - `whitebox_tests_failed`、`blackbox_security_breaches` 改為全部；新增 `new_whitebox_tests_failed`、`new_blackbox_security_breaches`，以及阻擋性規則命中的總數 `blocking_rule_hits`（與既有的 `new_blocking_rule_hits` 並列）。不是品質閘門產生的 summary，這三個欄位是 `null`。
  - `whitebox_tests_errored`／`blackbox_tests_errored` 改名為 `whitebox_tests_not_run`／`blackbox_tests_not_run`，值不變（它們也算 SKIPPED）。
  - Markdown：有 `--baseline` 時，「已確認的黑箱資安突破」列比照規則命中列，列出全部，再列出新的與基準中已知的數量，目標改為「0 個新的突破」；規則命中列的已知數量改讀已知問題清單，不再用減法算；沒有 `--baseline` 時，「(N HIGH+)」讀 `blocking_rule_hits`，不再自己重算 `static_findings`（不是品質閘門產生的摘要沒有這個值，就不顯示）。白箱列改為「N 個未執行 ／ N not run」：英文半由「errored / not run」改為「not run」，比對這段英文的 CI 要跟著更新。
  - console 結束時的結果方框「黑箱突破 ／ Black-Box Breaches」改為全部，與第 5 階段的數字和 summary 一致。
  - `--baseline` 照樣接受 `"1"`、`"2"` 的報告（只讀項目清單，不讀計數）；`--summary-json` 與 GitHub Action 只看判定結果，不受影響；崩潰時的 `.partial.json` 也標為 `"3"`，內容不變（#111）。
- 單一測試結果的判斷集中到 `TestExecutionResult` 上：`is_failure`（FAILED）、`is_not_run`（未執行：ERROR 或 SKIPPED）、`is_unclassified_failure`（未分類失敗：FAILED 但不是資安突破）；pipeline 的計數、品質閘門的證據缺口與建議、基準比對都改用它們，不再各自比對狀態（`baseline.py` 原本以字串比對 `status.value` 與先前報告的 `status`；讀先前報告時改以只帶狀態的探測物件詢問，帶指紋但解析不成結果的 FAILED 項目照舊算已知）。輸出不變（#109）。
- 證據計數（`vibeharness/core/tally.py` 的 `EvidenceTally`、`tally_evidence`）：資安突破、FAILED 的白箱測試、未分類失敗、白箱與黑箱的未執行、阻擋性規則命中與未測試的威脅只在這裡計數，每一種都分成全部、新的與已知問題；它是唯一呼叫基準比對的地方。品質閘門改讀這份計數（`GateEvidence` 不再帶 `target_dir`、`baseline`、`untested_threats`，`GateResult` 只剩判定結果、證據缺口與建議），pipeline 第 3、5 階段印出的數字與 summary 也都取自它。summary 各欄位的值與先前相同（讓它們一致是 #111）。輸出不變（#110）。
- 深化五處核心模組接縫：`prepare_test_code`（`vibeharness/core/codecheck.py`）一次完成圍欄剝除、靜態檢查與 Python 前導 `__future__` 匯入切分，由白箱測試生成、黑箱情境合成與測試執行器共用，且 `WhiteboxTestGenerator._validate_and_heal` 回傳 `(code, problem)`；基準比對內聚於 `tally_evidence`（移除 `vibeharness/core/baseline.py` 的 `BaselineComparison` 與 `compare_with_baseline`），`ReportGenerator.generate_json_report` 在序列化前直接呼叫 `annotate_report_payload` 加註指紋；設定檔路徑探索、來源說明與 `Origin` 政策一次收斂至 `resolve_config`（`vibeharness/core/settings.py`）；無報告的沙盒結果與單一測試模組歸因（`not_run_for_sandbox`、`ModuleOutcome.from_sandbox`、`ModuleOutcome.rerun_budget_exhausted`、`attribute_module`）收斂至 `vibeharness/runners/attribution.py`，Node JS/TS 行涵蓋率由 `SandboxRun.js_coverage` 回傳（移除可變的 `coverage_sink`）；可用項目擷取移入 `OutputSchema.extract_items`，批次代理呼叫與扇出（`AgentInput`、`ask_batch`、`Call`、`PlannedCalls`、`fan_out`）併入 `vibeharness/core/agent_call.py`（刪除 `vibeharness/core/fanout.py`），回應快取 `ResponseCache` 併入 `vibeharness/core/llm_gateway.py`（刪除 `vibeharness/core/response_cache.py`）。CLI、報告、SARIF 與指紋輸出不變（#166）。
- `vibeharness.core.codecontext.target_file_url` 移除只供測試用的 `path_cls` 參數，直接呼叫具體的 `pathlib.Path(...).as_uri()`，並更新 `tests/test_js_execution.py::test_target_file_url_shapes` 不再呼叫於 Python 3.14 棄用（預計 3.19 移除）的 `PurePath.as_uri()`。輸出不變（#173）。
- 黑箱攻擊合成（`ThreatScenarioBuilder`）為未通過 `prepare_test_code` 靜態閘門的非空測試加入最多 `HEAL_ATTEMPTS = 1` 次修復呼叫（`vibeharness/core/agent_call.py` 的 `HealSpec` 與 `heal_invalid_test`，與白箱測試產生器的 `HEAL_ATTEMPTS = 2` 共用，驗證錯誤與被修測試草稿一併以 `Content.GENERATED_TEST` 經 `ask_text(..., channels=(Channel.MODEL_OUTPUT,))` 包裝並附上不可信模型輸出政策）：修復提示詞維持防禦邊界斷言極性（「斷言失敗才代表攻擊成功」），仍無效的測試原樣保留供執行器回報 `ERROR`；空的 `code`（`""` 或空圍欄）仍直接視為未測試威脅且不發修復呼叫，Live HTTP 模式下 `_hosts_outside_base_url` 在修復前後都會執行（指向非目標主機的初稿直接拒絕且不修復，修復回答夾帶的非目標主機也會被拒絕）。`ThreatScenarioBuilder.plan` 與 `--estimate` 納入這項條件修復：`blackbox_test_synthesizer` 列的依據英文半由 `"~{threats} threat(s) × 1 call"` 改為 `"~{threats} threat(s) × 1 call, + heals (typical {bb_heal_typical}, max {bb_heal.max_per_call} per test)"`（#176）。
- 將無相依的 JS/TS/JSX 純詞法原語（`mask_js_source`、`match_delim`、`JSX_EXTENSIONS`）抽離至 `vibeharness/core/js_lex.py`，將 `SKIPPED_DIRS` 移至 `vibeharness/core/settings.py`（於 `ast_extractor.py` 轉匯出），並將單一檔案的 JS/TS 宣告與路由解析移入 `vibeharness/agents/whitebox/_js_extractor.py`（`extract_js_ts_symbols`）：消除 `vibeharness/core/` 非管線協調器模組對 `vibeharness/agents/` 的反向匯入，並移除 `ASTExtractor` 上 9 個單檔可變暫存欄位。輸出不變（#177）。
- `pytest` 的最低版本改為 8.4.0（`pyproject.toml` 與 `requirements.txt`，原為 8.0.0）：`scripts/check_reversions.py` 以 `--force-short-summary` 跑 pytest，這個選項是 pytest 8.4.0 加入的（pytest #12713）；在 pytest 8.0–8.3 上它每次都因用法錯誤（結束碼 4）停成「無法檢查」，也沒有說是版本的問題。pytest 是執行期相依（沙盒用它執行生成的測試），所以安裝這個套件現在需要 pytest 8.4.0 以上；鎖定檔本來就釘在 9.2.0（#214）。

### 修正

- 第三輪 P2 安全性、報告與設定強化（`gate.py`、`harness.py`、`settings.py`、`ai_static_scanner.py`、`report_generator.py`、`action_runner.py`、`action.yml`、`hardening.py`、`scenario_builder.py`、`MANIFEST.in`）：`gate.evaluate()` 對空 `reviewer_models` 不再拋出 `IndexError`；`harness._git()` 加上 `-c core.fsmonitor=false -c core.hooksPath=/dev/null`；`settings.py` 強化 `is_unsafe_file` 父目錄 symlink 檢查、省略 per-model `max_output_tokens` 比對、`cache_dir`/`node_bin` 型別檢查與拒絕 `-` 開頭的 Docker 參數；`ai_static_scanner.py` 補齊 `_git_verdict` 黏連全域選項／字串串接與 `_dedupe` 依嚴重度優先保留；報告第 6 節附錄正確標示強化建議；Action `extra-args` 保留 NUL 分隔的空字串引數；`HardeningClassifier.on_the_floor` 納入 `threat.title` 與 `API7:`/`A08:`/`A10:`/`LLM04:`；`ThreatScenarioBuilder` 於語法錯誤時延後至自癒後再做主機位址檢查；修正 `README*.md`／`action.yml` 文件矛盾並在 `MANIFEST.in` 納入 `docs/examples/*.py|mjs`（#340）。
- 第三輪 P1 安全性與 CI 修正（`.github/workflows/live-smoke.yml`、`vibeharness/core/codecheck.py`、`vibeharness/agents/whitebox/_js_ai_scanner.py`）：將 `live-smoke.yml` 的 `--cache-dir` 移至 `$RUNNER_TEMP/vibeharness-cache` 以免觸發 workspace 快取拒絕；補齊 `codecheck.py` 對裸名／別名 `importlib`、關鍵字引數、當值傳遞與能力模組 `import_module` 的預檢；讓 JS/TS `VH-AI-006` 保留樣板字串 `${...}` 插值、進行有限不動點衍生變數污染傳遞、偵測 `child_process`/`cp`/`vm`/`db.execute` 成員匯點，並加入預先括號配對與單檔時間上限（#338）。
- 白箱跨模型辯論（`vibeharness/agents/whitebox/debater.py`）：獨立佐證投票改以 `model_for(...)` 比對實際底層模型，防止指向同一底層模型的不同別名自我佐證（#321）。
- 強化建議分類（`vibeharness/agents/blackbox/hardening.py`）：確定性底線擴充 OWASP／ATLAS 編號與 `RCE`/`CSRF`/`XXE`/`SSTI`/`mass assignment`，`tests_by_id` 改以 `unique_test_ids` 對齊重複 ID，並對模擬威脅欄位套用 `prompt_text`（#322）。
- 執行緒安全與沙盒／設定防護（`vibeharness/core/llm_gateway.py`、`vibeharness/core/harness.py`、`vibeharness/core/sandbox.py`、`vibeharness/core/settings.py`）：`LLMGateway` 各 property 與 `harness.py` 一律經 `snapshot_call_log()` 持鎖讀取；`NodeDockerSandbox` 掛載 `node_modules` 時同時拒絕 Windows 重新剖析點（NTFS junction）；`_DISCOVERED_COST_LIMIT_KEYS` 納入 `mutation_timeout_seconds`（#323）。
- 執行器與去重邊界（`vibeharness/agents/whitebox/deduplicator.py`、`vibeharness/runners/test_executor.py`、`vibeharness/runners/attribution.py`）：修正 `"redos"` 詞幹裁切導致的死碼、修正 JS 批次重跑在 `batch_budget < per_test` 時餓死其餘模組，以及 JS 載入失敗改保留 `runner_stdout` 尾端 6000 字元（#324）。
- 同步更新 `README.md`／`README.en.md` 補齊 `--sandbox`、`--lang`、`docs/examples/` 與完整 `ACTION_OWNED_FLAGS` 清單（#325）。
- 次要修正（`vibeharness/agents/whitebox/_js_extractor.py`、`vibeharness/runners/attribution.py`、`vibeharness/reports/report_generator.py`）：修正 `_js_extractor` 函式宣告切片 `+ 9`、JUnit 解析失敗時保留 `stdout`，以及 SARIF `invocations[0]` 補上標準 `endTimeUtc`（#326）。
- `--lang zh`／`--lang en`（`vibeharness/core/i18n.py`、`vibeharness/cli.py`、`vibeharness/action_runner.py`）：`bi()` 改回傳保留中／英兩半的 `_BiStr`，確保 `--lang zh` 下 `en_only()`、`prompt_text()` 與 `identity.key_text()` 仍回傳英文半（不污染英文提示詞也不破壞 `--baseline` 指紋）；`cli.main()` 提前至載入相依模組前套用 `--lang`，`action_runner.run_cli()` 結束時還原語言，並以鎖保護 `_HARNESS_DEFAULTS`（#314）。
- 確定性 AI 安全掃描（`vibeharness/agents/whitebox/ai_static_scanner.py`）：JS `VH-AI-005` 改於遮罩後原始碼檢查展開運算子與上限鍵（不再被字串內 `...`／`max_tokens:` 繞過），JS 與 Python 皆拒絕 `0`、負數、布林值與空字串上限；JS 掃描補上 `jsx` 旗標、例外保護、解構賦值與 `streamText` 污點追蹤，並避開 `RegExp.exec` 與參數化 `.query` 誤報（#315）。
- SARIF 2.1.0 報告（`vibeharness/reports/report_generator.py`）：黑箱 `vibeharness/v2` 指紋移除單次執行的 `test_id` 改以穩定指紋與位置雜湊（強化建議與資安突破維持一致）、白箱發現補齊 `vibeharness/v2` 指紋，且多嚴重度規則（如 `VH-AI-006`／`VH-AI-008`）取已命中項目的最高 `security-severity` 與對應 `level`（#316）。
- `VibeHarnessCommander.run_full_pipeline`（`vibeharness/core/harness.py`、`vibeharness/core/llm_gateway.py`、`vibeharness/runners/test_executor.py`）：每次執行前同步重設 `gateway` 的呼叫紀錄／預算計數與 `executor` 延遲快取的 JS 沙盒狀態，確保單一實例完全可重入（#317）。
- 白箱測試產生器（`vibeharness/agents/whitebox/test_generator.py`）：修復提示詞與測試草稿上下文改傳入該發現真正的 `file_path`（原誤傳 `symbols[0].file_path`）（#318）。
- 模型用量與計費（`vibeharness/core/llm_gateway.py`、`vibeharness/reports/report_generator.py`）：`retried` 與 `invalid` 的真實模型呼叫一併記錄 token 與美元費用；Markdown 報告在含有未定價模型呼叫時加註「僅含已定價模型 ／ priced models only」（#319）。
- JS／TS 結果歸因（`vibeharness/runners/attribution.py`）：目標檔案的頂層載入期 `SyntaxError` 歸因為 `REASON_TARGET_BROKEN`（不再怪罪產生的測試），且 `_V8_FRAME_RE`／`_V8_OWN_FRAME_RE` 支援含空白的工作區路徑（#320）。
- GitHub Action 啟動器（`vibeharness/action_runner.py`）：將 `sandbox` 加入 `ACTION_OWNED_FLAGS`，拒絕 `extra-args` 傳入 `--sandbox` 靜默覆蓋 `inputs.sandbox`（#311）。
- CLI `--sandbox` 旗標（`vibeharness/core/settings.py`、`vibeharness/cli.py`、`vibeharness/action_runner.py`）：覆蓋 `sandbox_provider` 時同步覆蓋 `sandbox_node_provider`，防止設定檔中的 `sandbox_node_provider: local_subprocess` 在 `--sandbox docker` 下靜默讓 JS/TS 測試留在主機執行；`--summary-json` 新增 `sandbox_node_provider`，且 `action_runner.warnings_for` 會在任一沙盒為 `local_subprocess` 時發出隔離警告（#312）。
- Live HTTP 非目標主機檢查（`vibeharness/agents/blackbox/scenario_builder.py`）：`_non_payload_texts` 不再跳過 `ast.Assert` 與 payload keyword 引數內的函式呼叫子樹，確保 `assert requests.get("http://evil.com")` 與 `json=requests.get("http://evil.com").json()` 會被正確攔截，同時維持對純資料／比對字面值 SSRF payload 的放行（#313）。
- SARIF 2.1.0 報告（`vibeharness/reports/report_generator.py`）補齊 `originalUriBaseIds`（`%SRCROOT%`）、`invocations`、所有規則的 `properties.tags` 與 `properties.security-severity`，並在不改動既有 `vibeharness/v1` 指紋的前提下新增不隨行號變動／不碰撞的 `vibeharness/v2` 指紋（#293）。
- 模型傳輸接縫與閘道（`vibeharness/core/transport.py`、`vibeharness/core/llm_gateway.py`、`vibeharness/core/models.py`、`vibeharness/core/harness.py`、`vibeharness/reports/report_generator.py`）現在從 `response.usage` 擷取實際消耗的 `prompt_tokens`、`completion_tokens`、`reasoning_tokens` 與依設定單價算出的 `cost_usd`（快取命中不重複計費），並彙總至 `VibeHarnessSummary` 與 Markdown／JSON 報告（#294）。
- 白箱去重器（`vibeharness/agents/whitebox/deduplicator.py`）將同義缺陷類別詞（如 `sqli`／`sql`、`none`／`null`、`bola`／`idor`、`disclosure`／`exposure`／`leak`）正規化至同一規範錨點，並於 `_similar` 一致檢查 `owasp_mapping` 相容性，減少不同模型用同義詞回報同一缺陷時的假拆分（#295）。
- CLI（`vibeharness/cli.py`、`vibeharness/core/harness.py`）：`--estimate` 文字模式不再檢查 `--output`／`--sarif`／`--summary-json` 可寫性、不載入基準線也不要求 Docker 沙盒可用；未指定 `--output` 時依 `--format` 預設寫入 `vibe_harness_report.md` 或 `vibe_harness_report.json`（#296）。
- 回應快取與設定載入（`vibeharness/core/llm_gateway.py`、`vibeharness/core/settings.py`）：`ResponseCache.key` 納入 `json_output` 並將溫度正規化為 `float`，`LLMGateway.call_log` 改以 `_log_lock` 保護並提供 `snapshot_call_log()`，`load_settings` 延後至套用 `overrides.cache_dir` 與位置檢查後才建立快取目錄（#297）。
- 崩潰部分報告（`vibeharness/core/harness.py`）：第 3 階段於沙盒執行前先保存 `whitebox_tests`，第 5 階段於沙盒執行前保存 `blackbox_tests`、強化建議分類前保存 `blackbox_results`，並改以暫存檔加 `os.replace` 原子寫入 `.partial.json`（#298）。
- Live HTTP 模式的非目標主機靜態檢查（`ThreatScenarioBuilder._hosts_outside_base_url`）改從 Python AST 排除請求 payload（`json=`、`data=`、`params=`、`body=`、`headers=`、`cookies=`、`files=`）、序列化呼叫與斷言內的 URL，讓合法的 SSRF 攻擊測試不再被誤拒（無法解析時仍退回原始字串比對，維持 fail-closed），並修正 URL 正則多餘的 `)`（#287）。
- JS/TS 結果歸因（`vibeharness/runners/attribution.py`）不再將目標程式碼執行期拋出的 `SyntaxError`（例如未捕獲的 `JSON.parse` 例外）無條件誤判為 harness `ERROR`：僅在沒有指向目標程式碼的 V8 堆疊框架（測試檔或載入階段語法錯誤）時才歸為 `ERROR`（#288）。
- 確定性 AI 安全掃描（`vibeharness/agents/whitebox/ai_static_scanner.py`）：`VH-AI-006` 納入 `lambda` 運算式與 `class` 主體的污點分析；`VH-AI-005` 不再把 `max_tokens=None`（或 `config`/`generation_config` 中的 `None` 上限）視為有效輸出上限（#289）。
- 沙盒資源上限（`vibeharness/core/sandbox.py`）：`DockerSandbox` 與 `NodeDockerSandbox` 補上 `--memory-swap`（與 `--memory` 相同，避免啟用 swap 的主機容許 2 倍記憶體）；`NodeSubprocessSandbox._limits` 改繼承 `LocalSubprocessSandbox._limits` 並僅移除 `memory_bytes`（`RLIMIT_AS`），恢復 `RLIMIT_NPROC` 防護（#290）。
- 不可信沙盒報告解析（`vibeharness/core/jscoverage.py`、`vibeharness/runners/attribution.py`）：`parse_lcov` 過濾非有限浮點數（`inf`/`nan`）避免未捕獲的 `OverflowError`，`parse_junit` 將 `NaN`/`inf`/負數的測試耗時退回 `0.0`（#291）。
- GitHub Action 啟動器（`vibeharness/action_runner.py`、`action.yml`）：`ACTION_OWNED_FLAGS` 補齊所有在 `action.yml` 有專屬 input 的 CLI 旗標（`--target`、`--mode`、`--max-model-calls`、`--max-files`、`--changed-since`、`--baseline`、`--output`、`--format`、`--sarif`、`--mutation`/`--no-mutation`），防止 `extra-args` 靜默蓋掉 Action inputs（#292）。
- CommonJS 匯入指引（`vibeharness/core/codecontext.py`）與黑箱攻擊提示詞（`vibeharness/agents/blackbox/scenario_builder.py`）不再推薦會被 `codecheck.py` 拒絕的 `createRequire`／`node:module`，改只指引可通過靜態閘門的預設匯入寫法（`import target from "<url>"`）（#281）。
- 設定驗證 `positive_int`（`vibeharness/core/settings.py`）改先拒絕布林值與非整數，再將整數 `0` 視為未設定：避免 Python 的 `False == 0` 與 `0.0 == 0` 讓 `sandbox_memory_mb: false` 或 `max_model_calls: false` 靜默解除上限（#282）。
- 重新詢問無法使用的模型輸出時若耗盡 `max_model_calls`（`vibeharness/core/llm_gateway.py`），現在會明確登記 `BUDGET_EXHAUSTED_REASON`（讓品質閘門產生 `GapCode.BUDGET_EXHAUSTED`），且在 `live` 模式下與首次呼叫耗盡預算一致地拋出 `LLMGatewayError`（#283）。
- 強化建議分類（`vibeharness/agents/blackbox/hardening.py`）擴大確定性底線：新增 `STRIDECategory.SPOOFING` 與 `sqli`、`authentication`、`IDOR`、`SSRF`、`XSS`、`path traversal`、`deserialization` 關鍵字，並同時排除 `blackbox_threat_modeler` 與 `blackbox_test_synthesizer` 的模型參與投票（#284）。
- 基準線比對（`vibeharness/core/baseline.py`、`vibeharness/core/tally.py`）將強化建議與資安突破分開計數（新增 `Baseline.hardening`）：基準裡的資安突破仍可抵扣資安突破或降級後的強化建議，但基準裡的強化建議絕不再壓下惡化成資安突破的新問題（#285）。
- 白箱跨模型辯論（`vibeharness/agents/whitebox/debater.py`）：當所有非模擬發現皆已被其他合格模型獨立佐證而無需額外驗證批次（例如雙模型 100% 獨立同意）時，`arbitration_applied` 改為 `True`，不再誤報 `GapCode.NO_CROSS_VERIFICATION`；同時修正 `model_agreement_ratio` 分母不再計入未決平手（#286）。
- `--estimate` 結尾那一行不再說精確值等於實際花費：精確值是第 2 與第 4 階段在重問之前的模型呼叫數，無法使用的回答被重問時實際會多花，回應快取與 `max_model_calls` 只會讓它變少（#271）。一次呼叫裡 litellm 自己的重試與 `fallback_model` 不另外計算。英文半由「No model was called. Typical/max figures are scenarios; exact figures are what Phase 2 and Phase 4 will spend.」改為「No model was called. Typical/max figures are scenarios; exact figures are Phase 2 and Phase 4's model calls before any re-ask, which the response cache and max_model_calls can only lower.」。新增的測試讓威脅建模的第一個回答被重問，證明 live 執行比精確值多花一次呼叫、仍在最大值之內。
- 測試產生器與攻擊合成的呼叫計畫（`WhiteboxTestGenerator.plan`、`ThreatScenarioBuilder.plan`）把不是正數（0、負數或 NaN）的發現數或威脅數算成沒有呼叫，和驗證者與強化建議分類器的計畫一致；不是正數的 `tests_per_finding` 算成沒有修復機會（#256）。原本 `WhiteboxTestGenerator.plan` 遇到 NaN 的發現數或 `tests_per_finding` 會丟出 `ValueError`，負的發現數會算出負的呼叫數與修復機會（`ceil` 之後，例如 -1 算出 -1），負的 `tests_per_finding` 會算出負的修復機會；`ThreatScenarioBuilder.plan` 遇到 NaN 會算出 `nan` 次呼叫，負數會算出負的呼叫數。CLI 的 `--estimate` 不會傳入這些值；影響的是函式庫呼叫端，包括呼叫 `estimate_run` 時傳入 NaN 或負的 `findings_per_batch`，或負的 `threats_per_batch`（NaN 的 `threats_per_batch` 在 `estimate_run` 自己取 `ceil` 時就丟出 `ValueError`，不在這次修正的範圍）。
- Python 擷取也認得以函式呼叫（而非裝飾器）註冊的檢視函式：`add_url_rule`（Flask／Quart，`view_func` 用位置或關鍵字引數）、`add_api_route`／`add_api_websocket_route`（FastAPI）、`add_route`／`add_websocket_route`（Starlette），以及從 Starlette 或 FastAPI 匯入的 `Route`／`WebSocketRoute`／`APIRoute`／`APIWebSocketRoute` 類別（別名與 `routing.Route(...)` 也算；從別處來的 `Route` 類別不算）。原本這類處理函式被擷取成一般的 `function`，威脅建模器與情境產生器不會優先處理它，報告歸屬威脅時不會優先選它，執行時的「偵測到 N 個 API 路由處理器」也不會列出它；在 Flask `create_app()` 工廠裡定義、以 `add_url_rule` 註冊的檢視函式更是完全沒被擷取，只能當成工廠的一部分審查。這類巢狀檢視函式現在會擷取成路由，在工廠裡的本體也和有裝飾器的一樣收合。只收裸名稱：`view_func=views.handler` 指向別的模組，`Cls.as_view(...)` 是類別式檢視。這類檢視函式和有裝飾器的路由一樣，不再做 None 輸入探測（框架不會把 None 傳給路徑參數）；原本模組層級的會被探測。
- 資安突破在 SARIF 的位置，改用攻擊腳本挑選程式碼的同一套規則（新的 `vibeharness/core/threat_symbols.py`）。過去報告另有一套比對，同一個突破的攻擊與 SARIF 可能指向不同的程式碼：威脅只寫路由的路徑（例如「Send a crafted body to /api/users」，沒寫 `GET`）時，SARIF 標在文中另一個函式上，或完全沒有位置；`$init()` 被當成指名 `init`；`GET /api/report.json` 這種路由多了一個 `json` 鍵，提到「json」的威脅會被標在這個路由上。共用的規則兩邊都取比較嚴格的：每一種路由後面都不能接 `/` 或 `-`，只寫路徑時前面也不能（完整 URL 的 `scheme://主機:連接埠` 不算路徑），所以只有 `GET /users` 時，「GET /users/admin」「GET /users-export」或「/v2/users」不再指名它；這也改變攻擊端：這類威脅原本會拿到 `GET /users` 的程式碼，現在改給所有進入點（#142）。
- 回應快取寫入失敗時（例如磁碟滿或權限不足），會刪掉自己建的 `.tmp-*.json` 暫存檔，再記下「無法寫入回應快取項目」的警告。原本暫存檔會留在快取目錄：讀取不受影響（只讀 `<鍵>.json`），但磁碟滿時每次呼叫都會再留下一個，重新詢問的回答寫兩把鍵，一次就可能留兩個；寫到一半失敗時，留下的還是寫了一半的模型回答。連暫存檔都刪不掉時，照舊只記警告，不讓模型呼叫失敗（#145）。
- 自動發現的設定檔（`./vibeharness.yaml`／`./.vibeharness.yaml`，未以 `--config` 明確指定）不得把 `agents.whitebox_reviewer_*` 的 `name` 或 `focus` 改成內建值以外的內容（兩者都會直接拼入該審查者的系統提示詞；省略、`null` 與 `--init-config` 寫出的內建值仍允許，否則以 `ConfigError` exit 5 拒絕並提示改傳 `--config`）；當自動發現的設定檔以 `global.include` 或 `global.exclude` 實際排除了任何目標檔案（原始碼、設定檔或不支援語言的檔案，且未由 CLI `--include`／`--exclude` 覆蓋）時，品質閘門記為 `DISCOVERED_SCOPE_FILTERED` 證據缺口（判定最多為 `INCONCLUSIVE` exit 3，絕不給 `READY_TO_SHIP` exit 0；信任該範圍時以 `--config` 或 CLI 篩選旗標明確指定即可）（#169）。
- 強化沙盒掛載、提示詞來源邊界、GitHub Action Python 隔離與輸出，以及探索設定檔與跨模型驗證閘門：`DockerSandbox._bind` 對含逗號、雙引號或換行的路徑套用 RFC-4180 CSV 跳脫並拒絕含 `\r`／`\x00` 的路徑；Windows 的 `link_node_modules` 改以 `_winapi.CreateJunction` 直接建立 junction 而不呼叫 `cmd /c mklink`；Python 沙盒傳入 `-c`（POSIX／Docker 為 `/dev/null`、Windows 為執行目錄內的空 `pytest.ini`）以隔離上層／工作目錄的設定檔，且 `LocalSubprocessSandbox._run`、`execute_pytest_files` 與 `NodeDockerSandbox.probe_node_version` 在 `KeyboardInterrupt` 時先清理行程樹與執行中的容器；`_js_extractor.py` 拒絕多行或超過 256 字元的路由字面值，`AutomatedThreatModeler` 將目標路由放進與 `plan()` 共用 token 計算的單一 `Untrusted(Content.TARGET_CODE, ...)` 摘錄區塊，並透過 `sanitize_prompt_field` 清理單行提示詞欄位（描述、進入點、符號名稱、匯出名稱與清單標頭），`VibeHarnessCommander` 不再於不可信區塊外的 `entrypoints` 重複印出原始路由名；`action.yml` 所有 `python` 呼叫一律帶 `-I`，Docker 設定複製片段對非映射 YAML 以 exit 5 拒絕，`action.yml` 與 `action_runner.py` 的提早 exit-5 路徑補齊 `ERROR` outputs 與 step summary，執行前清除舊的 `.partial.json`，且 `upload-artifact`（`steps.prep.outputs.output` 非空時上傳 `steps.audit.outputs.report`、`${{ steps.prep.outputs.output }}.partial.json`、`steps.audit.outputs.sarif`）與 `upload-sarif` 範例（`steps.audit.outputs.sarif`）改讀 step outputs；探索到的設定檔拒絕 symlink、非一般檔案與超過 `DEFAULT_MAX_FILE_BYTES` 的檔案，禁止關閉 `sandbox_memory_mb`、拉高逾時或突變上限、開啟 `mutation_testing: true` 或調低 `mutation_min_score`，且品質閘門新增 `GapCode.NO_CROSS_VERIFICATION`（當審查模型 ≥ 2 但獨立驗證模型 < 2，或有非模擬發現但 `arbitration_applied=False` 時阻擋 `READY_TO_SHIP`）（#180）。
- 符號片段與不可見字元／注入標記的行號只依 `\n` 切行，與 `ast` 和 JS 的 `line_of` 一致。`str.splitlines()` 還會在 `\x0b \x0c \x1c-\x1e \x85 U+2028 U+2029` 切開，檔頭註解裡幾個這種字元就能讓每個片段錯位，把函式真正的內容藏起來不給審查者、驗證者與測試產生器看到（#183）。
- 回應快取目錄（`--cache-dir`／`global.cache_dir`）位於受稽核的目標之內，或在 GitHub Actions 上位於 `GITHUB_WORKSPACE` 之內時，以 exit 5 拒絕（`check_cache_dir_location`，在建立目錄之前檢查，`run_full_pipeline` 開頭也替函式庫呼叫端再查一次）：快取命中會被當成線上回答、不記任何證據缺口，所以和目標一起提交的快取檔能偽造每一個模型回答。Action 與 README 的範例改用 `${{ runner.temp }}`（#183）。
- 沙盒裡的 pytest 一律帶 `--confcutdir=<執行目錄>`：`-c /dev/null` 讓 confcutdir 落在 `/dev`，執行目錄任何上層（例如 `/tmp`）的 `conftest.py` 都會被載入並改寫結果（#183）。
- 新的證據缺口：`runner_shadowed`（目標，或本機沙盒時它在 `PYTHONPATH` 上的父目錄，頂層有與測試執行器同名的模組 `RUNNER_MODULES`，能自己寫出 JUnit 報告）、`unsafe_files_skipped`（走訪到解析到目標之外或不是一般檔案的檔案，沒有讀取也沒有送給模型）、`truncated_symbols`（超過一個審查批次的符號在審查提示詞裡被截斷）、`python_no_tests`（白箱測試全是 JS/TS，Python 沒有任何白箱測試；一律以 Python 撰寫的黑箱測試不算）與 `mutation_mostly_invalid`（無效的變異體多於有結論的）（#183）。
- 突變測試的複本略過解析到目標之外的連結與不是一般檔案的檔案（`is_unsafe_file`）：`leak -> /proc/self/environ` 會把 harness 的環境（金鑰）複製進沙盒，`-> /dev/zero` 會寫滿磁碟，FIFO 會拋出例外（#183）。
- 交叉驗證只在否決票超過「被分派的驗證者加上佐證」的半數時才把發現列為爭議（不產生測試）；過去一張否決配上一張 `unsure` 或一個失敗的驗證批次就會列為爭議，而且不記證據缺口（#183）。
- 去重時，兩個標題各有一個對方沒有的缺陷類別詞或識別碼就不合併（authentication 與 authorization、兩個不同參數的 SQL injection、overflow 與 underflow、race condition 與 missing rollback）；過去它們靠共用的泛用詞合併，還算成一票佐證（#183）。
- 模型多樣性（`SINGLE_REVIEWER_MODEL`、`NO_CROSS_VERIFICATION`）、每個驗證模型一票與「不評自家的發現」都依解析後的 `models.<alias>.model` 字串計算，不依別名（`GatewaySettings.model_for`／`distinct_model_labels`）；過去兩個別名指向同一模型會算兩個（#183）。
- 產生測試的安裝檢查改用粗規則（CODING_STANDARDS 第 8 條；比對已知拼法的做法連兩輪審查都被繞過）：啟動行程、動態執行，以及把能力模組物件當值傳遞，不論命令是不是字面值都以「無法檢查」拒絕。Python 端包括匯入 subprocess／pty／multiprocessing／runpy／ctypes／builtins 一類模組、`from X import *`、os／asyncio 啟動行程的屬性（`r = os.system` 也算）、任何參考 eval／exec／compile／`__import__`／globals／vars 的寫法、名稱不是字面值或是能力模組的 getattr 一類、`app.os`／`sys.modules`、以字面值載入目標（提示詞與探針寫的 `import_module('pkg.mod')`、`spec_from_file_location(...)`）以外的 importlib 用法、把能力模組當值使用，以及透過查表的呼叫；JS／TS 端包括 child_process／worker_threads／`node:vm` 一類模組、eval、Function、getBuiltinModule、createRequire、process.binding，以及名稱不是字面值的 require／import()。過去 `"p" + "ip"`、`__import__("pip")` 與 `getBuiltinModule("child_" + "process")` 都能通過（#183）。
- 只有最內層框架是產生的測試或第三方斷言輔助函式的 AssertionError 才算突破：目標以自己的 `assert` 驗證輸入（拒絕了攻擊）過去會被報成已確認的利用（#183）。
- 靜態規則的每檔上限先留最嚴重的命中，並把略過的筆數記成警告；過去前面的 MEDIUM 命中會把同一規則後面的 HIGH 擠掉，閘門就不再阻擋。VH-AI-001 能抓到各種真值寫法與 `**{...}` 裡的 `trust_remote_code`（#183）。
- CLI 把每筆日誌訊息寫成一行乾淨的文字，回溯的每一行也去除控制字元並縮排（`SafeLogFormatter`、`log_safe`）：模型回答裡的嚴重度、威脅 id 與 STRIDE 類別過去會帶著控制字元與換行寫進 stderr（ANSI／OSC 序列、偽造的 GitHub Actions workflow command）（#183）。
- 送出前的遮蔽也涵蓋 gitlab、npm、SendGrid、Slack webhook 權杖與 PGP 私鑰區塊（同時回報為 VH-AI-007），以及只遮蔽不回報的形狀：名稱像憑證的字串賦值、`Bearer`／`Basic` 標頭、短的 `sk-` 金鑰與含未編碼 `/` 的 URL 密碼（#183）。
- 未知的設定鍵在啟動時印出警告；`models.<alias>.api_key_env`／`aws_profile_name`／`aws_region_name` 必須是非空字串或 null（`ConfigError`，exit 5）；本機沙盒在 Linux 上限制使用者的執行緒數（`RLIMIT_NPROC`，目前數量 + `SANDBOX_PROCESS_HEADROOM` = 1024）；真實模型寫的發現／威脅文字原樣送進提示詞（`prompt_text`；`en_only` 只用於模擬的項目與以 `default_text` 登記的 harness 預設值）；設定檔來源的名稱在 Markdown 報告裡會跳脫；每個不受信任通道的內容都先剔除不可見字元，全形、連字號與空白的通道標籤變形也會被中和（#183）。
- `--summary-json` 新增 `sandbox_provider`，測試在 `local_subprocess`（不是隔離邊界）裡執行時，GitHub Action 會發出 `::warning::`（#183）。
- JS/TS 遮罩連區塊註解結尾的 `*/` 一起清空，緊接在 `import`／`from` 後的字串（`import"pkg"`）也會遮罩（過去內容沒有遮罩，裡面的 `function fake() {}` 會變成幽靈符號），類別宣告前面也要有邊界，`subclass`、`el.class` 後面接換行與名稱不再產生幽靈類別（#182）。
- 黑箱模組第一個失敗的 testcase 不是測試自己的斷言（非斷言的失敗，或目標自己的 `assert`），後面的才是時，記為突破（`BLOCKED_CRITICAL_RISK`），原因與 PoC 取自那個斷言；過去只看第一個失敗，所以會讀成未分類的失敗（`INCONCLUSIVE`）。白箱測試照舊回報第一個失敗（#182）。
- `--baseline` 依次數計算已知問題：基準報告裡出現 K 次的指紋，這次最多抵掉 K 筆，第 K+1 筆算新的。過去指紋是集合，一筆已知的 VH-AI-007／VH-AI-003 命中（key 不含行號）或一筆重複，就能壓下同檔任意多筆新命中（#182）。
- 數值設定拒絕 NaN 與 ±Inf（YAML 的 `.nan`／`.inf`；NaN 過去能通過所有上下限），`--base-url` 拒絕不在 1–65535 的連接埠（過去接受 `http://localhost:99999`），`load_settings` 也以 `ConfigError` 驗證程式自行建構的 `Overrides`（`max_files`、`max_model_calls`、`mutation_max_mutants`）。CLI 在載入設定之前先檢查這三個旗標，所以旗標錯誤現在比設定檔錯誤先回報，仍是 exit 5 並指出旗標名稱（#182）。
- `--changed-since` 拒絕空的或以 `-` 開頭的 ref（目前是 rev-parse 的 `^{commit}` 碰巧擋下 `--output=<路徑>`），`git diff`／`git ls-files` 失敗時是 exit 5，不再當成沒有檔案改變。原始碼或設定類的單檔 `--target` 也像目錄裡的檔案一樣套用 `only_files`、`include`／`exclude` 與自動發現設定檔的篩選揭露（#182）。
- 主控台印證據缺口原因與輸出路徑時不再解讀 rich 標記；報告的 PoC 先經過 `clean_model_text`；PoC 的測試函式那一行去除控制字元與換行（`header_field`）；當掉的呼叫的錯誤字串先以 `redact_secrets` 遮蔽，再寫進日誌與 call_log（#182）。
- 確定性規則因每檔上限（每個檔案每條規則 20 筆）略過的命中，現在記成 `static_hits_capped` 證據缺口，不再只寫進日誌警告：`ScanResult.capped_hits` 記下（檔案, 規則, 略過筆數），閘門寫出略過的筆數、（規則, 檔案）組數與前五組，判定最高只到 `INCONCLUSIVE`。在 `--baseline` 底下，一個檔案的 20 筆已知 HIGH 佔滿上限時，排在後面的新 HIGH 命中會被悄悄略過，新的阻擋命中是 0，live 模式可能判成 `READY_TO_SHIP`（#195）。

### 測試

- 新增回歸測試於 `tests/test_review_whitebox_fixes.py`。
- 新增 `tests/test_design_refs.py`：設計文件的每個 `path:line` 引用必須落在它指向的名稱的定義或使用處，附錄索引的項目必須正好是定義那一行，中英文件逐行引用相同的檔案與行號，兩份文件引用同一個 commit 或 tag。
- 新增 `tests/test_repo_docs.py`：兩份 README 的檔案樹必須在正確的目錄底下列出每個測試檔、script、workflow、`vibeharness/` 模組與 `docs/` 文件（依縮排還原成完整路徑比對，不只比對檔名）；`CODING_STANDARDS*.md`、`CONTRIBUTING.md`、`AGENTS.md` 點名的檔案與函式、類別、常數必須存在（只在 docstring 裡被提到不算）；讀 repo `.github/` 的測試必須有 `needs_github` 或自行略過，因為 CI 的 package job 在不含 `.github/` 的 sdist 裡重跑測試。兩份 README 補上原本漏列的 `tests/test_r6_review.py`、`tests/test_windows_env_limit.py` 與 `docs/agents/`；sdist 補上 `CODING_STANDARDS.md` 引用的 `GLOSSARY.md`。
- 新增 `tests/test_pr_issue_link.py`：哪些 PR 需要 issue（`fix`／`feat`／`perf` 只看前綴，`refactor` 看有沒有改到 `vibeharness/`）、關閉關鍵字、commit 訊息裡的 `#N`，以及 `pr-issue-link.yml` 只有讀取權限、標題與描述不經 `${{ }}` 進 shell。
- 新增 `tests/test_sdist_script.py`：`scripts/test_sdist.py` 在解開的 sdist 裡跑 pytest 並帶 `VIBEHARNESS_SDIST`、建置失敗就停、封存檔只能有一個頂層目錄、拒絕 `..` 路徑，沒有 tarfile data filter 的 Python 直接報錯。
- 新增 `tests/test_required_checks.py`：matrix 依 GitHub 的規則展開成檢查名稱、每一種不一致都會報告、`CONTRIBUTING.md` 與 workflow 的必要檢查一致（目前 15 項）、比對 ruleset 的 workflow 不在 PR 上跑且只有讀取權限。
- 新增 `tests/test_result_predicates.py`：三個判斷在 PASSED、FAILED（是／不是資安突破）、ERROR、SKIPPED 下的答案；`tests/test_baseline.py` 鎖住帶指紋、解析不成結果的 FAILED 白箱項目仍算已知。
- 新增 `tests/test_evidence_tally.py`：每一種計數在有、沒有基準時的全部／新的／已知、已知問題的順序與部分計數；`tests/test_quality_gate.py` 改以真的證據計數餵品質閘門，計數的斷言移到計數的測試，不重複保留。
- `tests/test_baseline.py`：有 `--baseline` 時 summary 的全部與 `new_` 計數（資安突破、白箱失敗、阻擋性規則命中）、console 第 3、5 階段與結果方框的數字等於 summary 同名欄位、Markdown 突破列與規則命中列的已知數量讀已知問題清單、白箱列的「未執行」；`tests/test_r2_cli_gateway.py` 鎖住 schema `"3"` 的欄位名稱。在先前的行為下，這些測試都會失敗（#111）。
- `tests/test_docker_sandbox.py::test_container_is_killed_on_timeout` 只檢查這次執行自己的容器名稱，不再把主機上其他 `vibeharness-` 容器（同時跑的另一份 pytest 或真的執行）當成殘留而失敗；容器真的殘留時照樣失敗（#116）。
- `tests/test_design_refs.py`：設計文件 §4 資料模型表與 §10.2 證據缺口表的一般數字行號也算引用：§4 的範圍必須正好是 class 的定義範圍（只有部分重疊不算），§10.2 的範圍裡必須用到該列的 `GapCode`；`scripts/recite_design_refs.py` 重新對應時也會一起移動這兩張表的列。原本 `--check` 看不到它們，#109 讓 §4 從 `TestExecutionResult` 起的 8 列偏掉，到 #111 才人工發現（#115）。
- 新增 `tests/test_bi_english.py`：英文半取自 `bi()` 第二個參數的字串常值（f-string 的欄位寫成 `{}`）、只改變數名稱或把字串搬進 helper 的參數不算改動、改了或移除的英文半要寫進兩份 CHANGELOG 的 `[Unreleased]`、workflow 只有讀取權限且基準 commit 經 env 傳入。
- `tests/test_repo_docs.py`：新增 `stale_tree_paths` 與 `test_the_readme_file_tree_has_no_stale_entries`，反向檢查兩份 README 檔案樹列出的每個路徑在磁碟上以相符的大小寫與型別存在（目錄以 `/` 結尾、一般檔案不加 `/`），且 `tree_paths` 對缺少緊接圍欄的檔頭、無法解析的行、含額外 `/` 或 `.`／`..` 的項目名稱、跳層縮排、掛在一般檔案底下的子項目、重複項目或缺少 ` ``` ` 結束圍欄一律丟出 `ValueError`；在解開的 sdist 裡（沒有 `.github/`）略過 `.github/`、`_NOT_SHIPPED` 與 `MANIFEST.in` prune 掉且不存在的目錄（含因此空掉消失的上層目錄），其他已刪除或寫錯的路徑仍會報錯。
- #183 的回歸測試：`tests/test_js_ts_extractor.py`、`tests/test_response_cache.py`、`tests/test_review_sandbox_executor.py`、`tests/test_mutation.py`、`tests/test_cross_verification.py`、`tests/test_dedup_and_budget.py`、`tests/test_ai_security.py`、`tests/test_js_execution.py`、`tests/test_review_cli_config.py`、`tests/test_review_sanitize.py`、`tests/test_settings.py`、`tests/test_quality_gate.py`、`tests/test_review_reports.py` 與 `tests/test_r3_cli_report_action.py`；調整了把快取放在目標裡、或寫死 `splitlines()` 行號與沙盒限制的既有測試。
- #182 的回歸測試：`tests/test_js_ts_extractor.py`、`tests/test_review_sandbox_executor.py`、`tests/test_evidence_tally.py`、`tests/test_settings.py`、`tests/test_parallel_and_budgets.py`、`tests/test_mutation.py`、`tests/test_fanout.py`、`tests/test_review_reports.py` 與 `tests/test_harness_components.py`；`tests/test_baseline.py` 改成比對指紋次數而不是集合。

### 文件

- 設計文件記載以函式呼叫註冊的檢視函式，並依目前的程式碼更新指向 `vibeharness/agents/whitebox/ast_extractor.py` 的行號引用；第 6.1 節 `parse_directory`、JS/TS 擷取與 JS/TS 路由三段先前漏掉的引用也一併更新。
- 新增 `scripts/recite_design_refs.py`：依 git diff 把設計文件的行號引用重新對應到目前的程式碼並更新引用的 commit（`--tag` 改引用 release tag，`--check` 只檢查）；`CONTRIBUTING.md` 改為說明用它更新引用。
- 新增 `CODING_STANDARDS.md`／`CODING_STANDARDS.en.md`：審查時套用的程式碼規則（回歸測試、品質閘門、不可信的輸入、設定驗證、生成的測試、輸出字串、文件同步），每條附上違規的樣子，並列出已由測試檢查的規則；`CONTRIBUTING.md` 的修改原則改為指向它，只留下設計文件引用與依賴的步驟。原本寫的設定驗證位置（`LLMGateway.__init__`／`VibeHarnessCommander.__init__`）與提示詞包裝方式（直接呼叫 `untrusted_block`）已過時，改為 `vibeharness/core/settings.py` 的 `load_settings` 與 `vibeharness/core/agent_call.py` 的 `Untrusted` 內容。兩份規則檔加入中英成對的行數檢查並隨 sdist 發布。
- `CODING_STANDARDS.md`／`CODING_STANDARDS.en.md` 第 7 條：文件、CHANGELOG、docstring 與註解裡「哪段程式碼讀、寫或產生什麼」的說法要對照 diff 驗證，範圍不能比程式碼大；#110、#111 都有這類說法，只被 Spec 審查抓到（#120）。
- `CODING_STANDARDS.md`／`CODING_STANDARDS.en.md` 第 6 條：維護者核准的英文半改動，兩份 CHANGELOG 的 `[Unreleased]` 都要寫出舊的與新的英文；新增 `scripts/check_bi_english.py` 與 PR workflow `bi-english.yml`檢查舊的英文有沒有寫出，`bi-english` 也列為 master 的必要檢查（#124）。#111 改白箱列的英文半時漏寫了，只被審查抓到（#119）。

### 工程

- 分支改了 `tests/` 底下 `test_*.py` 以外的檔案時（`conftest.py`、helper 模組；已提交、未提交或未追蹤），`scripts/check_new_tests_red_on_base.py` 在綠的與 skipped 的結果後面加上 `[shared test files changed]`，最後印一行 `note:` 點名改了的檔案。基準那一邊跑的是分支的整個 `tests/`，修正寫在這種檔案裡時，它的測試在基準上必然是綠的；提示說明這一點，並指向 `scripts/check_reversions.py` 證明修正前會紅。結束碼不變（#277）。
- `scripts/check_all.py` 每一個有跑的步驟跑完，都把 HEAD、`git diff HEAD` 與 git 沒忽略的未追蹤檔案清單和內容（它自己寫的 log 不管 `--log` 放在哪裡都不算）和開始時比對，不同就停在那一步，摘要的結論行與 `.full.log` 的最後一行點名那一步（「== could not check: the working tree changed during <step>」），結束碼 2：test_sdist、golden 與 red-on-base 讀工作目錄，script 跑的期間改了檔案或提交了 commit，原本會悄悄進到後面的步驟，檔頭卻還寫著開始時的 HEAD（#216）。比對用的 ref 在這段期間移動時也會停下（「== could not check: `<ref>` moved during <step>」，被建立或刪除也算；同一步工作目錄也變了時只寫工作目錄）：golden 與 red-on-base 比對的 `--against` ref，以及 bi_english 一律比對、`git fetch` 會移動的 `origin/master`。開始時就有讀不到的一般未追蹤檔案，或 `git ls-files` 列出未追蹤檔案時有警告（例如打不開的目錄、讀不到的 `.gitignore`）時，一步都不跑，結論行點名第一個（「== could not check: `<檔名>` cannot be read (<例外名稱>)」或「git warned while listing untracked files: <git 的警告>」；git 的警告每一行各算一個，排在讀不到的檔案前面；不只一個時加「(+N more)」）：那些內容不在比對裡，途中改了也看不出來。未追蹤的 symlink 比對它指向的文字，未追蹤的目錄（例如巢狀的 git repo）只比對名稱，都不會因此停下。
- `scripts/check_all.py` 的摘要 log 最後一行是 `exit=<結束碼>`（結論行在它前一行）：`grep '^exit=' scratch/checks-<sha>.log` 就知道跑完了沒、結果是什麼，中斷時沒有這一行（步驟輸出裡以 `exit=` 開頭的行，摘要裡前面加兩個空白，所以不會被誤認）；之前要自己在背景指令後面加 `echo "exit=$?"`。
- `scripts/check_reversions.py` 的紅燈與摘要裡的略過只從它自己這次 pytest 執行的最後一段 `short test summary info` 讀，`-v` 的結果行只從開頭標題之後、下一個區段標題之前讀，最後的統計行必須是輸出的最後一個非空白行，pytest 以 `--force-short-summary` 跑（不然在 CI 上或 verbose 到 2 時，例如目標 repo 的 `addopts = -v`，pytest 把整段多行訊息印進摘要），摘要只在 `\n` 切行：在自己裡面跑 pytest 的測試（pytester、子行程）失敗時，內層的摘要會出現在輸出裡，它的 `FAILED`／`ERROR`／`SKIPPED` 行、結果行與統計行原本被當成外層的。紅燈要和其他部分一致，否則這次執行算成無法檢查（結束碼 2，點名不一致的 ID 或兩個數量）：紅燈 ID 要是結果行為 FAILED 或 ERROR 的測試，或 `ERROR` 行上解析後存在、落在傳入測試路徑（或 repo）底下的收集錯誤；結果為 FAILED 或 ERROR 的測試都要剛好讀到一次；紅燈數量要等於統計行的 `failed` 加 `error`。輸出的最後一行不是統計行，pytest 結束碼為 1 卻沒讀到任何紅燈，或讀到紅燈，pytest 卻不是以 1 結束，也不是以 2 結束且有 `ERROR` 行（pytest 結束後才印的文字，例如 `atexit`，原本會成為最後的摘要與最後一行，讓全部通過的執行被讀成有紅燈），同樣算成無法檢查，並寫出是哪一種。失敗原因的內容是整行分隔線（例如內層執行的 `==== test session starts ====`）或什麼都沒有時只印例外名稱（被 pytest 截到終端機寬度的行，以分隔線開頭就算），`----- diff`、`----- waiting...` 之類後面還有文字的原樣印出（#214）。
- `scripts/check_reversions.py` 改壞之前先在原始檔案上跑一次指定的測試：有找不到或沒通過的測試，或用 node id 指定的測試（class 與沒寫參數的參數化函式含底下每一個測試）沒有讀到以 PASSED 結束，就什麼都不改、結束碼 2，點名每一個並附上 pytest 的 stderr（例如 `ERROR: not found: <id>`）；經由檔案、目錄或整個套件跑到而被略過的，列成警告後照常進行。每一項改壞後，紅燈測試底下印出它失敗的那一行，被略過的測試列成 `skipped`、不算紅燈（整個模組被略過時從摘要的略過行列出）。測試參數裡夾帶 pytest 選項（例如 `-- -q`，會讓結果讀不出來）或 `@檔案`，或讀不到 pytest 最後的統計行（目標 repo 的 `addopts = -qq`、`-p no:terminal`）、pytest 回報有失敗卻讀不到任何一個，都是結束碼 2。原本測試 ID 打錯時，第一項就停在「pytest exited 4 ... no tests ran」，看不出是哪個 ID；紅燈的原因要另外寫迴圈重跑才看得到，被略過的測試也只顯示成「0 red」（#207 的 Node 測試在 PATH 找不到 node 時就是這樣）（#209）。
- `scripts/check_new_tests_red_on_base.py` 逾時時，在基準上收集失敗的檔案裡選到的測試也帶出收集錯誤（進度外掛記下最後一行 `E   …`，和 JUnit 路徑相同），不再一律寫「failed to collect on the base」，stderr 也像收集不到測試時一樣點名每個這樣的檔案與錯誤：只因為模組在基準上匯入失敗而紅的測試，逾時時也看得出是因為錯的理由紅（#197）。
- `scripts/check_all.py` 一開始就把檔頭 `== HEAD <sha> against <rev>` 寫進摘要 log 與 `.full.log`：原本要等第一步（pytest，約 5 分鐘）跑完才寫進檔案，這段時間 `scratch/checks-<HEAD>.log` 是空的，看起來像 script 沒有在跑（#191）。
- `scripts/check_new_tests_red_on_base.py` 不再因為一個檔案或一個測試讓整次比對失效：基準上的 pytest 加上 `--continue-on-collection-errors`，一個檔案收集失敗時其他檔案照樣跑完，那個檔案裡選到的測試列成紅的、帶著收集錯誤，有測試收集不到時，「could not compare」的訊息逐一點名收集失敗的檔案與錯誤的第一行（#183 的 `tests/test_quality_gate.py` 在基準上匯入失敗，其他 15 個檔案約 60 個測試全成了「收集不到」，也沒說是哪個檔案）；新增 `--timeout SECONDS`（預設 1200）：超過就停掉它的行程群組（POSIX；測試開的子行程也在裡面，自己用 setsid 另開群組的子行程停不到，它若還握著輸出的 pipe，最多再等 10 秒就放棄剩下的輸出）或整個行程樹（Windows 的 `taskkill /T`），已經有結果的測試照外掛的進度記錄分類，其餘列成 `hang`（不算紅也不算綠），結束碼 2，並印出 pytest 最後的輸出；`-o faulthandler_timeout`（pytest 內建，60 秒與時限一半中較短的那個，至少 1 秒）讓輸出指出卡住的測試。原本 `subprocess.run` 沒有時限，在基準上永遠不結束的測試（FIFO、指向 `/dev/zero` 的連結、修正拿掉的無窮迴圈）讓檢查一直卡住。`scripts/check_all.py` 的摘要也把 `hang` 算進數量：`red=N green=M skipped=K hang=H`（#186）。
- 新增 `scripts/check_all.py`，作為開 PR 前完整檢查的單一來源：`python scripts/check_all.py [--against master] [--skip STEP] [--timeout 1800]` 用執行它的 Python 依序跑 pytest 與覆蓋率、ruff、mypy、pip-audit、`scripts/test_sdist.py`、`scripts/check_bi_english.py`、`scripts/recite_design_refs.py --check`、golden diff 與 red-on-base，每一步跑完就把結束碼與關鍵行寫進 `scratch/checks-<HEAD 短 SHA>.log`（`TOTAL` 覆蓋率、pytest 與 sdist 的計數、golden 的每一種差異、red-on-base 的 `red=N green=M skipped=K` 與每一行結果，不截斷），完整輸出寫在旁邊的 `.full.log`；逾時的一步連同它的子行程一起停掉並記為逾時；每一步都是 0 才回傳 0。`CONTRIBUTING.md` 改成指向它，不再逐條列出命令；`tests/test_repo_docs.py` 檢查它的 mypy 參數與覆蓋率的 `--cov`／`--cov-fail-under` 和 `.github/workflows/tests.yml` 相同。#187 的本機檢查是臨時寫的 script，mypy 少了 `main.py`，log 也漏了覆蓋率與 red-on-base 的總數（#188）。
- `scripts/recite_design_refs.py` 不再把已經照目前程式碼寫的引用再位移一次：指向的名稱在那個 `.py` 檔裡有定義、在 HEAD 落在名稱上、在文件引用的 commit 卻沒有（那時還沒有這個名稱也算）的引用保留原值，也不列入人工核對。原本它把每個引用都當成文件引用的 commit 的行號，#136 跟程式碼同一個 commit 寫的 8 個引用因此被推離名稱（例如 `_INNERMOST_LOCATION_RE` 的 `:47` 變成 `:147`）。其他引用（沒有名稱、名稱不在那個檔案定義、不是 `.py`）無法判斷是照哪一版寫的，`CONTRIBUTING.md` 改為要求新增或改寫的引用在 recite 之後照 HEAD 寫（#140）。
- golden diff（`scripts/golden/`）新增 6 個情境：`hybrid_missing_key`（hybrid 模式移除一把金鑰）、`primary_down`（主模型失敗改由 `fallback_model` 回答）、`budget`（`--max-model-calls` 用盡）、`live_cache`（填滿回應快取後以 `--cache-only` 重跑）、`invalid_output`（重問與無效輸出）、`crash`（審查者批次在 gateway 之外當掉）。`Scenario` 的 `live` 改為假 litellm 的 profile `fake`，並新增 `unset_env`（在合併環境變數之後才移除，開發者 shell 裡真的金鑰帶不進子行程）與 `config`（以點號路徑覆寫複製的設定檔）。`crash` patch 的是私有方法：另一個 revision 沒有它，或 patch 從沒觸發時，情境會當掉、`main` 回傳 2，不會悄悄沒注入就跑完。`CONTRIBUTING.md` 的涵蓋範圍說明隨之更新（#131）。
- `.pre-commit-config.yaml` 新增 `repo-structure` hook：commit 前跑 `tests/test_repo_docs.py`、`tests/test_i18n.py`、`tests/test_review_build.py`（約 3 秒）。這些 repo 結構的檢查平常只在全套測試裡跑，#128 的 9 個 commit 只跑了相關測試，新增的測試檔沒列進兩份 README 的目錄樹也沒發現。`requirements-dev.txt` 釘 `pre-commit==4.7.0`。
- 新增 golden diff 工具 `scripts/golden/`：`python scripts/golden/run.py --against <rev>` 把 revision 掛成暫時的 worktree，與工作目錄各跑一組 mock 與 live（假 litellm，不需 API 金鑰）情境，正規化時間、沙盒路徑、執行時間、記憶體位址與 stderr 行序之後，印出不同的行數、種類數與每一種差異；結束碼 0 是沒有差異、1 是有差異、2 是無法比對，worktree 與輸出一律清除（`--keep DIR` 留下輸出）。它只供開發用，不進 sdist。`CONTRIBUTING.md` 規定改到 `vibeharness/` 的 `refactor` 要在 PR 附上它的摘要，`docs/agents/issue-tracker.md` 的 refactor Acceptance 也指向它；雙語註解檢查（`tests/test_i18n.py`）擴大到 `scripts/**/*.py`（#128）。
- 行為改動先開 issue：標題是 `fix:`、`feat:`、`perf:`，或改到 `vibeharness/` 的 `refactor:` 的 PR，描述必須以 `Closes #N` 連到存在的 issue，而且至少一個 commit 訊息帶 `Refs #N`，讓 `/code-review` 的 Spec 審查有東西可比對。新的 `.github/workflows/pr-issue-link.yml`（job `issue-link`，只有讀取權限）以 `scripts/check_pr_issue_link.py` 檢查，成為 master 的第 15 個必要檢查；Dependabot 的 PR 不檢查。PR 範本最上面加了 `## Issue`，`CONTRIBUTING.md` 與 `docs/agents/issue-tracker.md` 記載規則（issue 的三段欄位、審查輪一個 issue、資安漏洞走 `SECURITY.md`）。
- CodeQL 對所有 PR 執行，不再只限以 `master` 為目標的 PR：疊在其他 PR 上的 PR 在下層合併、被改成以 `master` 為目標後，改目標不會觸發 workflow，`Analyze (python)`／`Analyze (actions)` 這兩個必要檢查會一直等不到結果。
- 新增 `scripts/test_sdist.py`：在本機重現 CI 的 package job，建 sdist、解到暫存目錄、在裡面跑測試套件並設定 `VIBEHARNESS_SDIST`。sdist 不帶 `.github/` 與 `AGENTS.md`，在 repo 裡跑會漏掉讀這些檔案卻沒略過的測試，以及 sdist 漏打包的檔案；`CONTRIBUTING.md` 的「提交前請跑」新增這一行。
- 新增 `.github/workflows/required-checks.yml` 與 `scripts/check_required_checks.py`：push 到 `master` 與每週比對 workflow 產生的必要檢查名稱、`CONTRIBUTING.md` 寫的數量，以及 ruleset 的實際設定，不一致就失敗（例如 ruleset 少了一項、改名後的檢查永遠等不到、文件數量過時）。不在 PR 上執行，免得新增必要檢查的 PR 卡住自己。
- `scripts/check_bi_english.py` 的訊息不再把基準截成前 12 個字元：commit 印成短 SHA，ref 印成「ref（短 SHA）」，例如 `origin/master (53b1c6f73dfa)`（原本印成 `origin/maste`）；解析不到 commit 的基準在讀任何檔案前就以結束碼 2 失敗（#126）。
- golden diff 的 `--keep` 接受相對路徑：`python scripts/golden/run.py --against master --keep scratch/golden-x` 會把兩邊的輸出留在目前目錄底下的 `scratch/golden-x/`。原本路徑照原樣傳給在另一個工作目錄執行的情境步驟，第一個情境第 1 步的子行程在相對路徑寫不進自己的標記檔，印出看起來像程式當掉的「mock_md step 1 crashed」，結束碼 2，只有給絕對路徑才能比對（#147）。
- 新增 `scripts/check_new_tests_red_on_base.py`：`python scripts/check_new_tests_red_on_base.py --against master` 把 merge-base 掛成暫時的 worktree、換上工作目錄的 `tests/`，跑分支新增或 AST 不同的測試函式所在的檔案，只讀它們的結果，逐一列出它們在基準的程式碼上是紅、綠還是 skipped。紅的附上失敗原因，測試檔在基準上收集不到時附上 `ImportError` 之類的錯誤，看得出是不是因為錯的理由紅；參數化的測試算一筆，有任何 case 通過就是綠的，並列出那些 case；在基準上被 skip 的（包括整個檔案被 skip，例如模組層級的 `importorskip`）列成 skipped；標了 xfail 而在基準上失敗的是紅的；基準設定裡的 `-x`／`--maxfail` 不會讓同一個檔案裡先失敗的測試擋住選到的測試。只看 `tests/` 底下 `test_*.py` 的最上層 `test*` 函式與最上層 `Test*` 類別的方法，以函式本身的 AST 判斷有沒有改；只改 fixture、helper 或 `conftest.py` 不會選到用到它們的測試。結束碼 0 全部是紅的（或沒有新增、改動的測試）、1 有綠的或 skipped 的、2 無法比對（找不到 merge-base 或無法建 worktree、測試檔解析不了或不是 UTF-8、pytest 在基準上沒寫出報告（附上它最後幾行輸出）或報告讀不了、選到的測試在基準上收集不到）。只用在 `fix:` 的分支（`CODING_STANDARDS.md` 第 1 條「在 `master` 上也通過的新測試」），CI 不跑；`CONTRIBUTING.md` 列在提交前的本機檢查裡（#150）。
- red-on-base 檢查與 golden diff 建暫時的 worktree 時不跑開發者的 git hook：`git worktree add` 會跑 `post-checkout`，全域 `core.hooksPath` 裡的 `post-checkout` 失敗時，即使 worktree 已經建好，它的結束碼也是 1，兩支腳本因此印出「could not compare」並以結束碼 2 收場，什麼也沒比對。現在只有這一次呼叫把 `core.hooksPath` 指到一個空的暫存目錄，暫時的 worktree 不會跑全域的 hook，也不會跑 repo 自己 `.git/hooks/post-checkout`；開發者的其他設定照常套用；其他 git 呼叫不會跑 hook（#158）。
- 開發與 CI 依賴同步升版並為 CI 加入結構檢查 fail-fast：`ruff`（`requirements-dev.txt` 與 `.pre-commit-config.yaml` 同步升至 `0.17.6`）、`mypy` 升至 `2.4.1`、`docker/sandbox-requirements.txt` 以 `uv pip compile --universal --generate-hashes --python-version 3.12 -c requirements.lock` 將 `hypothesis` 升至 `6.170.24`、`github/codeql-action`（`codeql.yml`、`action.yml` 與兩份 README 的 `upload-sarif` 範例，以及 `docs/design*.md` §15.2／§16.4）同步升至 `v4.39.5`，並由 `test_r2_packaging.py` 一併檢查這些 `codeql-action` 位置與 `docs/design*.md` §15.2 的 `ruff`／`mypy`／pre-commit 釘版；`tests.yml` 的 `lint` job 新增幾秒內跑完的 repo 結構與釘版測試，`package` 與 `test` 設 `needs: lint`，避免釘版不一致時白跑跨平台測試矩陣。

## [0.15.0] - 2026-10-31

相依套件與支援版本整理輪：最低支援版本改為 Python 3.11（Python 3.10 已結束生命週期，`filelock` 修正已知漏洞的版本只支援 3.11 以上）；鎖定檔升級有已知漏洞的 `aiohttp`、`certifi`、`filelock`，另外升級 `setuptools`、`ruff`、`hypothesis`、`pytest` 與釘版的 Actions。程式碼、送給模型的提示、報告、SARIF 與結束碼都不變。還在 Python 3.10 的環境請留在 0.14.x（見「變更」）。

### 變更（破壞性：不再支援 Python 3.10）

- **最低支援版本改為 Python 3.11**（`requires-python = ">=3.11"`）：Python 3.10 已於 2026-10-01 結束生命週期（PEP 619），而 `filelock` 修正已知漏洞的版本（4.2.0 起）只支援 3.11 以上，3.10 只能停在仍有漏洞的 4.1.0（#93）。還在 3.10 的環境，pip 會解析到 0.14.x。CI 測試矩陣拿掉 3.10（必要檢查由 16 項變為 14 項）；`requirements.lock` 與 `requirements-build.txt` 改以 `--python-version 3.11` 產生，不再有 3.10 專用的 `async-timeout`、`exceptiongroup`、`filelock` 4.1.0 與 `rpds-py` 0.30.0；ruff 的 `target-version` 與 mypy 的 `python_version` 改為 3.11，測試裡為 3.10 沒有 `tomllib` 而加的略過條件一併移除。

### 資安

- 鎖定檔升級三個有已知漏洞的套件：`aiohttp` 3.14.3 → 3.14.5、`certifi` 2026.7.22 → 2026.10.23（`requirements.lock` 與 `docker/sandbox-requirements.txt`）、`filelock` 4.0.9 → 4.2.5。`filelock` 修正漏洞的版本（4.2.0 起）只支援 Python 3.11 以上，這也是本版不再支援 Python 3.10 的原因（見上方「變更」）。其他套件版本不變。

### 工程

- Actions 升版為 setup-python v7.1.0、gh-action-pypi-publish v1.14.3、codeql-action v4.39.1（取代 Dependabot PR #88，並同步設計文件 §15.2 的版本清單與 README、`action.yml` 的 SARIF 範例，`upload-sarif` 與 CodeQL workflow 仍是同一個 commit）；`setuptools` 升為 84.2.1、ruff 升為 0.17.2（`requirements-dev.txt` 與 pre-commit 的 rev）、沙盒映像的 `hypothesis` 升為 6.170.14，三者都以 `CONTRIBUTING.md` 的 `uv` 指令重新產生（取代 Dependabot PR #87、#85、#82）；`pytest` 升為 9.2.0（`requirements.lock` 與沙盒鎖定檔一起升，取代 Dependabot PR #95）。

## [0.14.0] - 2026-10-17

代理呼叫整理輪：五個代理的模型呼叫改經同一個代理呼叫模組，每個代理的呼叫計畫與實際執行共用同一套規則；JSON 報告與崩潰時的部分報告裡，每筆 `agent_calls` 多了這次呼叫的種類 `kind`（`schema_version` 維持 "2"）。送給模型的提示、報告的其他內容、SARIF 與結束碼都不變。直接呼叫 `LLMGateway.generate` 並修改回答 `data` 的函式庫程式要先複製一份（見「變更」）。

### 新增

- JSON 報告與崩潰時的部分報告（`.partial.json`）裡，每筆 `agent_calls` 多了 `kind`：這次模型呼叫的種類，值為 `reviewer`、`verifier`、`test_generator`、`heal`（修復無效測試的呼叫）、`threat_modeler` 或 `synthesizer`；在閘道之外當掉的呼叫也有。屬於新增欄位，`schema_version` 維持 "2"。
- 自訂 `ModelTransport` 收到的每個 `ModelRequest` 也帶 `kind`，可以分辨修復呼叫與測試產生。

### 變更

- 五個代理的模型呼叫改經同一個新模組 `vibeharness/core/agent_call.py`：提示的組裝（不可信內容依種類走各自標示來源的通道）、回答的逐項過濾與模擬輸出的標記都只在這裡做。送給模型的提示、報告、JSON、SARIF 與結束碼都不變。
- 模型的回答在重問後仍無法使用，或代理呼叫在閘道之外當掉時，審查者與威脅建模不再多記一行「略過 … 無法使用的 … 清單（收到 NoneType）」；那次失敗仍照常記錄一次。
- `LLMGateway.generate` 回答的 `ModelAnswer.data` 改為唯讀。直接呼叫 `generate` 並修改 `data` 的函式庫程式要先複製一份（`dict(answer.data)`）。
- `CallKind` 移到 `vibeharness.core.models`；從 `vibeharness.core.fanout` 匯入仍然可以。

### 測試

- 新增 `tests/test_agent_call.py`；代理的測試改由 `scripted` transport 驅動真的閘道。
- 新增 `tests/test_call_kinds.py`：每筆呼叫紀錄、每個送出的請求與兩種報告都帶著正確的呼叫種類。

### 文件

- 設計文件新增第 5.8 節「代理呼叫」，並更新各代理的章節；`GLOSSARY.md` 加上「代理呼叫 ／ Agent call」；README 的專案結構列出新的模組與測試。
- 設計文件記載呼叫紀錄的 `kind` 與各代理的計畫和執行共用的規則；`GLOSSARY.md` 加上「修復呼叫 ／ Heal call」。

## [0.13.0] - 2026-10-17

架構整理輪：品質閘門、設定、模型呼叫的傳輸、並行的模型呼叫、發現的身分識別與模型回答的形狀檢查各自集中到一個模組；沙盒、檔案範圍、規則掃描與模型回答改以型別化的值回傳。鍵在、形狀卻不對的模型回答不再被讀成「零個發現」而放行；`--estimate` 不再多算驗證者的呼叫；使用 `--baseline` 時，報告的規則命中列分開新的與已知的命中；第一個威脅建模批次當掉時，報告欄位不再被清成預設值。基準線與 SARIF 的 fingerprint 完全不變。直接呼叫 `LLMGateway.generate`、`execute_pytest_files`、`execute_test_suite` 或 `select_symbols` 的函式庫程式要改讀新的回傳型別（見「變更」）。

### 新增

- JSON 報告的 `summary.new_blocking_rule_hits`：計入判定結果的 HIGH 以上確定性規則命中數（有 `--baseline` 時只算基準中沒有的）。屬於新增欄位，`schema_version` 維持 "2"。

### 變更

- 品質閘門的判定改在單一位置 `vibeharness/core/gate.py`（`evaluate(GateEvidence) -> GateResult`）決定，不再寫在 `run_full_pipeline` 裡；四種判定結果與其結束碼只在 `vibeharness/core/verdict.py` 定義一次，由 CLI 與 Action runner 共用。僅為內部變更：報告、`--summary-json`、結束碼與終端機輸出都不變。
- 設定檔改由新的 `vibeharness/core/settings.py` 裡的 `load_settings` 只載入、套用預設值並驗證一次，產生凍結的設定樹，供閘道、harness 與 `--estimate` 讀取；CLI 的旗標以覆寫值傳給它，不再於 harness 建構之後修改它。每個預設值都定義在那裡，並以舊名稱重新匯出；探索到的設定檔檢查在載入時一併執行。每個鍵都維持文件所寫的 null／0 規則、訊息與結束碼。
- 同一次執行同時有設定問題與目標或旗標問題時（例如 `--config` 的值錯誤又缺少 `--target`），現在先回報設定問題；過去要到建構 harness 時才回報，排在目標與旗標的檢查之後。兩種情況的結束碼都是 5。`--cache-dir` 現在在檢查目標與旗標之前就建立，無法使用的 Docker 沙盒則在所有設定問題之後才回報。
- 模型呼叫改經新的 `vibeharness/core/transport.py` 接縫：閘道對每次模型嘗試送出一個 `ModelRequest`（帶 `agent_id`、模型別名、候選模型字串、messages 與原樣的 litellm 參數），由 `ModelTransport` 回一個 `ModelReply`。預設的 `LiteLLMTransport` 是唯一 import litellm 的地方；`LLMGateway` 與 `VibeHarnessCommander` 接受 `transport=`。模式、預算、回應快取、fallback 順序、重問與來源紀錄都留在閘道。僅為內部變更：報告、呼叫紀錄與結束碼都不變。
- 模擬輸出改由各代理以 `generate(..., simulated=fn)` 提供（審查者、威脅建模者、驗證者、測試生成器與攻擊合成器各自的範本），閘道不再依代理名稱編造回答；代理的模型別名統一由 `GatewaySettings.alias_for` 解析。模擬的內容不變。
- 審查者、驗證者、測試生成器、威脅建模者與攻擊合成器並行的模型呼叫改由新的 `vibeharness/core/fanout.py` 執行：代理只交出呼叫清單（`Call(agent_id, label, run)`）與當掉時的 fallback，執行緒池大小、依呼叫順序收集、取消、live 失敗時的中止、錯誤 log 與 `record_failure` 都在這一個模組裡。刪除 `vibeharness/agents/whitebox/common.py`。這一步本身不改變行為；修正一節的兩個條目是隨後在同一個模組上做的修正。
- 發現、威脅與靜態命中的身分識別集中到新的 `vibeharness/core/identity.py`：模型文字的正規化（`normalize`、`key_text`）、位置規則、嚴重度順序（`severity_rank`，取代去重與威脅建模各自的一份），以及 `--baseline` 的鍵與 SARIF 的 partialFingerprints（`sarif_static_fingerprint`／`sarif_finding_fingerprint`／`sarif_breach_fingerprint`）並排定義；威脅合併改用同一個 `normalize`，不再有自己的副本。`vibeharness/core/baseline.py` 保留載入、比對與加註，並以舊名稱重新匯出這些函式。每個基準線 fingerprint 與 SARIF 指紋都逐位元組不變，既有的基準與 Code Scanning 警示照常相符；修正一節的兩個條目是隨後在這個模組上做的修正。
- 模型回答的解析與形狀檢查移到新的 `vibeharness/core/model_output.py`（`parse_json_object`、`OutputSchema`、`check_output`，皆為純函式）：每個代理宣告它期望的回答形狀，`generate(..., schema=)` 取代 `required_keys`／`required_keys_any`；閘道保留重問、回應快取、呼叫紀錄與來源標記。修正一節中形狀錯誤與 `tests` 退回 `code` 兩個條目是隨後在這個模組上做的修正。
- 執行器與沙盒改以回傳值交出結果：`execute_pytest_files` 回傳凍結的 `SandboxRun`（結束碼、stdout、stderr、執行時間、行涵蓋率與 JUnit 報告），取代六元組；執行器只依賴 `vibeharness/core/sandbox.py` 的 `Sandbox` Protocol，不再以 `getattr` 替沙盒補預設值（預設值改由 `LocalSubprocessSandbox` 提供）；`execute_test_suite` 回傳 `SuiteResult`（結果、Python 與 JS/TS 的行涵蓋率、JS/TS 涵蓋率算不出來的原因、JS 執行器的問題與 Node 執行環境），取代 `(結果, Python 涵蓋率)` 加上事後讀取的 `last_js_line_coverage_pct`、`js_coverage_unavailable_reason` 與 `js_runner_unavailable_reason`。Node 執行環境的選擇移到 `sandbox.py` 的 `build_node_sandbox`（回傳 `NodeRuntime`）；docker 映像檔內的 Node 版本由 `NodeDockerSandbox.probe_node_version` 偵測，TypeScript 旗標由沙盒自己設定（`with_probed_node`）。harness 不再呼叫沙盒的私有方法，刪除 `_build_node_sandbox`、`_docker_node_version` 與 `node_runtime`、`node_runtime_problem`、`node_typescript_problem` 屬性，改從 `SuiteResult.node_runtime` 讀取。另刪除沒有任何呼叫者的 `LocalSubprocessSandbox.execute_python_code`（改用 `execute_pytest_files({"test_exec.py": 程式碼})`）。直接呼叫這些方法的程式碼要改讀欄位；報告、`--summary-json`、判定與結束碼不變（修正一節中沒有 Node 時每個測試的原因除外）。
- `--estimate` 改為加總各代理回報的呼叫計畫，不再抄一份代理的分批與分派規則：審查者、驗證者、測試生成器、威脅建模者與攻擊合成器各有 `plan(...)`，回傳一組 `PlannedCalls`（新定義在 `vibeharness/core/fanout.py`：呼叫數、是否為 JSON 呼叫、每次呼叫的程式碼 token、是否為執行前就已知的精確值、修復這類有條件的呼叫與每次最多幾次），審查者與威脅建模和自己的執行路徑共用同一個分批 helper，驗證者、測試生成器與攻擊合成器依同樣的派工規則計數；`tests/test_call_plans.py` 釘住每個計畫等於實際發出的呼叫。測試生成器、威脅建模者與攻擊合成器公開 `AGENT_ID`（審查者與驗證者的 id 來自設定檔），測試生成器另公開 `HEAL_ATTEMPTS`（2）；`estimate.py` 刪除 `_PER_FINDING_CODE_TOKENS`、`_HEAL_ATTEMPTS_MAX` 與審查者、威脅建模批次排序的副本。這一步本身不改變行為：`--estimate` 的文字與 JSON 輸出逐位元組不變；「修正」中驗證者呼叫數的那一項是之後在驗證者計畫上做的修正。
- 呼叫計畫的種類改為 `vibeharness/core/fanout.py` 的 `CallKind` 列舉（審查者、驗證者、測試生成、修復、威脅建模、攻擊合成；值和原本的字串相同），`PlannedCalls.kind`、各代理的計畫與 `--estimate` 的提示開銷／典型輸出表都用它，不再是散落各處的字串。修復計畫自己帶被修測試的估計大小（測試生成器的 `HEAL_CODE_TOKENS`，1200），`estimate.py` 刪除 `_HEALED_CODE_TOKENS` 與對修復的特判。僅為內部變更：`--estimate` 的文字與 JSON 輸出逐位元組不變。
- 呼叫計畫的介面收斂：`WhiteboxTestGenerator.plan` 與 `ThreatScenarioBuilder.plan` 的參數改名為 `finding_count`／`threat_count`（收的是數量，不是清單）；白箱批次數改由 `HeterogeneousReviewerEnsemble.batch_count` 回答（沒有符號或沒有審查者時是 0），不再從計畫數反推；`--estimate` 的說明文字改用 `MultiModelDebater.assigned_findings`（驗證者分到幾筆發現）與 `_typical_calls`（典型呼叫數），不再自己重算一次。僅為內部變更：`--estimate` 的文字與 JSON 輸出逐位元組不變。
- 主控台串流防護集中在新的 `vibeharness/core/stdio.py`（`force_utf8_stdio`，只用標準函式庫）：CLI、Action runner 與 harness 都用它。過去 `action_runner.py` 從 CLI 匯入私有的 `_force_utf8_stdio`，harness 另有一份只處理 Windows 的同名函式，CLI 兩個都呼叫。`vibeharness.core.harness.force_utf8_stdio` 仍可匯入。CLI 與 Action 的行為不變。
- 第 1 階段的檔案範圍改為回傳值：`VibeHarnessCommander.select_symbols` 回傳 `(symbols, ScopeResult)`，`ScopeResult`（`vibeharness/agents/whitebox/ast_extractor.py`，不可變）收著這次走訪分析了哪些檔案、哪些因為什麼原因沒有分析、設定類檔案、偵測到的語言與套用的篩選描述；閘門的證據、主控台、Node 沙盒的 TypeScript 判斷與 `--estimate` 都讀它，不再讀擷取器在最後一次呼叫後留下的屬性。新增 `ASTExtractor.scan_directory`；`parse_directory` 與那些屬性保留不變。直接呼叫 `select_symbols` 的程式碼要改讀 `scope.filters`（原本的第二個回傳值）。
- 確定性規則掃描的結果也改為回傳值：`AISecurityStaticScanner.scan(source_files, config_files)` 回傳不可變的 `ScanResult`（命中、AI 元件、未完整掃描的原始碼與設定類檔案），harness 的第 1 階段與閘門讀它，不再讀掃描器在最後一次呼叫後留下的 `ai_components`／`incomplete_files`／`incomplete_config_files`。`scan_files`、`scan_config_files` 與那些屬性保留不變。
- `LLMGateway.generate` 改回傳不可變的 `ModelAnswer`（`vibeharness/core/llm_gateway.py`）：模型回答的 JSON 物件在 `data`（`json_output=False` 時原文在 `text`），來源在 `mode`、`model`、`reason`、`cached`，並有 `simulated`／`usable`；過去來源以 `_provenance` 鍵混在回答的資料裡，`json_output=False` 的原文是 `{"raw": ...}`。`PROVENANCE_KEY` 與閘道的 `is_simulated`／`is_usable` 已移除。直接呼叫 `generate` 的程式碼要改讀 `ModelAnswer` 的欄位。

### 修正

- 使用 `--baseline` 時，報告的「確定性 AI 資安規則命中」列會計入所有 HIGH 以上的命中，包括判定已忽略的已知命中，因此 `READY_TO_SHIP` 或 `INCONCLUSIVE` 的報告可能顯示「2 HIGH+」而目標是「0 HIGH+」。現在新的與已知的命中分開列出（例如「0 個新的 HIGH+，2 個基準中已知」，目標為「0 個新的 HIGH+」）。沒有 `--baseline` 時該列不變。
- 審查者、驗證者與測試生成器在 live 模式的呼叫失敗時，過去要等主執行緒依序收集到那個失敗才取消尚未開始的呼叫；主執行緒還在等前面較慢的呼叫時，佇列中的呼叫會繼續開始並付費。現在與威脅建模者、攻擊合成器相同，在失敗的那個工作執行緒裡就中止整批，佇列中的呼叫不會開始。只影響已經會以 exit 4 結束的執行。
- 測試生成在閘道之外當掉時（例如處理模型回答時拋出例外），過去只寫一行錯誤，該發現只顯示為「沒有模型產生的測試」；現在與其他代理相同，記成一筆 `whitebox_test_generator` 的無效呼叫（原因為「代理呼叫在產生輸出前就當掉 ／ agent call crashed before producing output」），報告與 JSON 的 `agent_calls` 多一筆紀錄，並列出無效模型輸出的證據缺口。判定結果不變：該發現原本就讓判定最多是 `INCONCLUSIVE`。
- 合併多個批次回報的同一威脅時，判斷方式改為與基準線的突破鍵相同（core/identity.py 的 `threat_identity`）：模擬引擎的雙語標題與攻擊向量只看英文半。過去合併看完整文字，所以（a）中文半不同、英文半相同的兩個模擬威脅不會合併，而基準線早已把它們的突破視為同一個；（b）標題字面相同的一個模擬威脅與一個真實模型的威脅會被合併，真實威脅可能被模擬範本取代。兩種情況都只會出現在同時有模擬與真實威脅、或有雙語標題的執行。
- 無法歸屬的發現位置改由單一判斷（core/identity.py 的 `is_unknown_location`）決定：None、空字串、只有空白與 `unknown` 佔位字（前後空白不計）都算未知。過去去重、測試生成、基準線鍵與 SARIF 各自判斷、條件略有不同：只有空白的路徑在基準線鍵中被當成檔名，去重會用符號而不是完全相同的標題判斷、測試生成會用空白當檔名；空字串或 ` unknown ` 在去重中也被當成已知的位置。實際上審查者只會寫出 `unknown`，所以一般執行的輸出不變。
- 鍵在、形狀卻不對的模型回答不再被當成可用的回答：過去閘道只檢查必要的鍵是否存在，審查者回答 `{"findings": 5}` 或一份沒有任何可用項目的清單（每一項都不是物件，或都沒有 title 與 description）時，這次呼叫被登記為 live、讀成「零個發現」，可能讓判定變成 `READY_TO_SHIP`（fail open）。現在每個代理宣告它期望的回答形狀（core/model_output.py 的 `OutputSchema`：欄位型別，以及清單中「可用的項目」由代理自己的判斷決定），不合時以指名欄位的原因重新詢問一次（例如 `field 'findings' must be a list of objects (got int)`），仍不合就記為 `invalid`（證據缺口）。同樣適用於驗證者（沒有任何一項裁決的 index 在範圍內、verdict 為 confirm／reject／unsure：過去只是「未經驗證」、不算證據缺口）、威脅建模（`threats` 不是物件清單）、測試生成（`tests` 沒有任何一項有 code，且沒有可用的 `code` 字串）與攻擊合成（`code` 不是字串）。空清單與只有部分項目不能用的清單照舊接受、不重問。**已知影響**：在升級前存下的回應快取若含有這類回答，`--cache-only` 重跑時那次呼叫會變成 `invalid`，原本的 `READY_TO_SHIP` 可能變成 `INCONCLUSIVE`（exit 3）；原本的判定正是建立在無法使用的輸出上。原因會標明「回應快取中的回答已不符合預期的形狀」；不帶 `--cache-only` 跑一次就會重新詢問並覆寫那些快取。`live-smoke.yml` 在同一次 workflow 中填快取再重跑，不受影響。
- 測試生成的回答同時有 `tests` 清單與單一的 `code`，但 `tests` 的每一項都沒有 code（例如 `{"tests": ["bad"], "code": "…"}`）時，現在改用那個 `code`；過去只要 `tests` 不是空清單就忽略 `code`，那個發現因此沒有模型測試、改用探針。`tests` 有任何一項可用時仍只用 `tests`。
- 沒有可用的 Node 執行環境時，每個 JS/TS 測試的原因現在寫出缺了什麼，與閘門的證據缺口相同（例如「找不到 node_bin '/usr/local/bin/node' 可用的 Node 執行環境（需要 Node >= 20.0.0）」或「Node v18.0.0 低於最低需求 20.0.0」）；過去報告與 JSON 裡每個測試只寫「找不到可用的 Node 執行環境」，詳細原因只出現在證據缺口。判定結果、證據缺口與結束碼不變；docker 映像檔不存在時的原因原本就是詳細的，也不變。
- `--estimate` 的驗證者呼叫數在某些審查者數與批次數下多算一次：發現數以「去重後的發現數 ×（1 − 自家份額）」計算，浮點誤差讓整數變成略大一點的值，無條件進位後多出一次呼叫。例如 3 個別名不同的審查者、25 個白箱批次與預設的每批 3 個發現：每位驗證者分到 120 筆發現，應為 8 次呼叫，卻估成 9 次（120.00000000000001 筆）。現在發現數改由驗證者自己的呼叫計畫依每個模型回報的數量加總，估出 8 次。只影響這類組合的驗證者呼叫數與其 token、花費與總計；預設的 4 個審查者不受影響。
- 以函式庫方式使用 harness（直接建立 `VibeHarnessCommander`）時，非 Windows 上寫不出中文的嚴格串流（例如 `PYTHONIOENCODING=ascii`、`LANG=C`）原本維持原樣，雙語輸出可能以 `UnicodeEncodeError` 當掉；現在和 CLI、Action 一樣改用 backslashreplace 輸出無法編碼的字元。
- 擷取器偵測到的語言從不重設：同一個 `ASTExtractor`（或 `VibeHarnessCommander`）用於第二個目標時，會帶著前一個目標的語言，影響顯示的技術堆疊與 JS/TS 相關的證據缺口。現在每次走訪都重新偵測。
- 威脅建模的批次在閘道之外當掉時，過去被當成可用的空回答：若第一個批次當掉，報告層級欄位（系統描述、entrypoints、信任邊界、資產）會變成預設值，後面批次真正的內容被丟掉。現在當掉的批次和無法使用的回答一樣略過，欄位取自下一個可用的批次；當掉本身仍記為一筆無效呼叫。

### 測試

- 新增 `tests/test_quality_gate.py`，只透過 `evaluate()` 測試閘門：每一級判定結果、每一種證據缺口代碼、缺口順序、基準的新／已知拆分與建議順序。
- 十二個只檢查判定或證據缺口規則的端到端 `run_full_pipeline` 測試與超大檔案測試的 pipeline 部分，改為透過 `evaluate()` 的測試，加上一個 mock pipeline 接線測試，確認擷取器、掃描器、設定的上限與審查名單的事實送進閘門。各來源仍保有自己的測試（新增一個測試鎖定哪些符號會做 None 探測）；模擬引擎、`--baseline`、沒有 Node 執行環境、未分類的黑箱失敗與突變測試中途當掉的端到端測試保留為接線測試。
- 新增 `tests/test_settings.py`，只透過 `load_settings` 測試設定：每個鍵的 null／0／負數／錯誤型別規則、驗證順序、探索到的設定檔政策、CLI 覆寫值與其來源、警告，以及唯讀的 models／agents。它取代已刪除的私有驗證函式的測試。
- `tests/conftest.py` 新增 `scripted({代理 glob: 回答})` fixture：一個依 `request.agent_id` 回答、記錄每個 `ModelRequest` 的 `ModelTransport`，腳本裡的例外在那次嘗試中拋出，就像供應商錯誤。十一個原本從提示詞文字猜測是哪個代理在呼叫的測試改用它。
- 新增 `tests/test_transport.py`：每次嘗試一個帶 `agent_id` 的請求、主要模型失敗改試 fallback、轉接器不可用時的 hybrid／live 行為、litellm 轉接器讀回覆、模擬輸出由呼叫端提供，以及 `scripted` fixture 本身。
- 新增 `tests/test_fanout.py`，只透過 `fan_out` 測試扇出：呼叫順序、當掉換成 fallback 並以代理的 logger 與 `agent_id` 記錄、live 失敗與 Ctrl-C 時佇列中的呼叫不會開始、並行數上限、空清單不開執行緒池。十個重複的測試案例改由它涵蓋；各代理只保留一個接線測試，確認當機記在自己的 `agent_id` 名下，並改經公開的 `gateway.generate` 觸發，不再替換代理的私有批次函式。覆蓋率沒有任何一行下降。
- 新增 `tests/test_identity.py`，只透過 `core/identity.py` 測試身分識別：任何文字的正規化、改寫措辭與不同文字、模擬項目的英文半、各種鍵與其 SARIF 指紋的性質、嚴重度順序與未知位置，加上一張取自 master、釘住雜湊值的 golden 表，讓之後任何會讓既有基準或 Code Scanning 警示失配的改動都會讓測試失敗。散在其他檔案、直接測試鍵函式的 11 個測試搬進來；測試鍵的使用者（基準的載入與比對、SARIF 端對端、威脅合併、去重）留在原處。覆蓋率沒有任何一行下降。
- 新增 `tests/test_model_output.py`，只透過 `core/model_output.py` 測試解析與形狀檢查：`parse_json_object` 的各種包裝與退回、`check_output` 對每種型別規格、清單規則與 `any_of` 的判斷與雙語原因、`mark_cached`，以及每個代理的模擬輸出都符合它自己的 schema（因此發現攻擊合成的模擬輸出 `{"tests": []}` 不符合它的 schema，已改為 `{"code": ""}`，行為不變）。原本直接呼叫閘道私有函式的解析與檢查測試搬進來，閘道的兩個包裝函式刪除；`core/model_output.py` 的覆蓋率 100%，沒有任何一行失去覆蓋。
- 新增 `tests/test_node_runtime.py`，測試 Node 執行環境的選擇：`build_node_sandbox` 依 provider 與版本決定 TypeScript 支援、label 與問題，docker 內的 `probe_node_version`，harness 的工廠，以及 `SuiteResult.node_runtime` 只出現在含 JS/TS 測試的 suite、只有黑箱 suite 含 JS 時 harness 也拿得到它。其中四個測試從 `tests/test_js_execution.py` 與 `tests/test_js_coverage.py` 原樣搬來（三個改名，因為舊名稱指的是已刪除的方法）。測試裡的沙盒替身改回傳 `SandboxRun`，替換 `execute_test_suite` 的假函式改回傳 `SuiteResult`。
- 新增 `tests/test_call_plans.py`：以 `scripted` fixture 實際執行每個代理，確認它的 `plan` 對同樣輸入算出的呼叫數等於實際發出的呼叫（修復以 `max_per_call` 為上限）；審查者與威脅建模的計畫每次呼叫的程式碼 token 等於實際送出的程式碼清單；驗證者的計畫在有已佐證的發現時是上限（佐證只會讓呼叫變少）。`tests/test_estimate.py` 原有的測試不變，另新增 `test_verifier_calls_have_no_float_error`，釘住「修正」中驗證者呼叫數的那一項。
- 新增 `tests/config_files.py`：`load_config()` 讀出內建設定的新副本，`write_config(tmp_path, cfg, name)` 把修改後的設定寫成暫存檔。`test_estimate.py`、`test_call_plans.py`、`test_parallel_and_budgets.py`、`test_quality_gate.py`、`test_mutation.py`、`test_js_execution.py` 與 `test_ai_security.py` 改用它，不再各自讀寫 YAML；`test_mutation.py` 與 `test_js_execution.py` 原本開檔後沒有關閉。測試數與涵蓋率不變。
- 測試不再留下沒關的檔案與 socket：讀 `action.yml`、workflow、`.pre-commit-config.yaml`、內建設定、威脅規則、原始碼與暫存目標的地方改用 `with open(...)` 或 `Path.read_text`，`test_p0_regressions.py` 的兩個本機 `HTTPServer` 在 `shutdown()` 後也呼叫 `server_close()`；以 `-W error::ResourceWarning` 跑完整套件沒有任何警告。`test_r2_extractor_scanner.py` 的時間上限在逐行追蹤器（coverage 預設的 ctrace、除錯器）之下會把量到的時間除以 3（追蹤器讓這些掃描慢約 2–5 倍），仍攔得住退回平方時間；`test_call_plans.py` 的修復測試改為直接斷言修復機會數等於產生的測試數、每個無效的測試用完所有修復次數，且總數不超過計畫的上限。

### 文件

- 設計文件的品質閘門一章說明 `evaluate(GateEvidence)` 是唯一決定判定結果的地方，證據缺口表列出每一項的 `GapCode` 與 `GateEvidence` 欄位，行號引用也更新為目前的程式碼（commit `ab5e9a8`）。
- 新增 `GLOSSARY.md`：領域用語的中英雙語詞彙表（品質閘門、判定結果、證據缺口、已執行的證據、假設、資安突破、基準、已知問題、阻擋性規則命中）。
- README 的專案結構列出 `core/gate.py`、`core/verdict.py` 與 `tests/test_quality_gate.py`。
- 設計文件改以 `load_settings` 說明設定的流程（模組表、設定的載入與驗證、探索到的設定檔檢查、CLI 覆寫值、沙盒設定），常數表指向 `vibeharness/core/settings.py`，重要函式索引新增 `settings.py` 一行，行號引用也更新為 commit `e5e95e4`。
- `GLOSSARY.md` 新增設定檔來源：內建設定檔、探索到的設定檔與指定的設定檔。
- README 的專案結構列出 `core/settings.py` 與 `tests/test_settings.py`。
- 設計文件說明模型呼叫的接縫（模組表、第 5 章的決策順序與真實呼叫細節）與由代理提供的模擬輸出（第 5.7 節），測試章節說明 `scripted` fixture，重要函式索引新增 `transport.py` 一行，行號引用也更新為 commit `c46d9b3`；回應快取一節原本誤指 `settings.py` 的四個行號引用改為指向 `llm_gateway.py`。
- `GLOSSARY.md` 新增模型回答：執行模式、真實呼叫與模擬輸出。
- README 的專案結構列出 `core/transport.py` 與 `tests/test_transport.py`。
- 設計文件說明 `vibeharness/core/fanout.py`（模組表、失敗處理的共同模式、各代理一節與並行一節），並行一節的表格改列每個代理當掉時的 fallback，重要函式索引新增 `fanout.py` 一行並移除 `common.py`，行號引用也更新為 commit `c8d1e26`。
- README 的專案結構列出 `core/fanout.py` 與 `tests/test_fanout.py`，並移除 `agents/whitebox/common.py`。
- 設計文件說明 `vibeharness/core/identity.py`（模組表、去重的位置規則與嚴重度、威脅合併、`--baseline` 一節、SARIF 的位置），重要函式索引新增 `identity.py` 一行，`baseline.py` 一行移除搬走的鍵函式，行號引用也更新為 commit `f6e741b`。
- README 的專案結構列出 `core/identity.py` 與 `tests/test_identity.py`。
- `GLOSSARY.md` 新增身分與未知位置。
- 設計文件說明 `vibeharness/core/model_output.py`（模組表、改寫的第 5.3 節「輸出驗證」、模擬輸出、各代理的回答形狀與可用項目規則），重要函式索引新增 `model_output.py` 一行與各代理的判斷式，行號引用也更新為 commit `67a8ef9`。
- README 的專案結構列出 `core/model_output.py` 與 `tests/test_model_output.py`。
- `GLOSSARY.md` 新增可用的輸出與形狀錯誤。
- 設計文件說明 `Sandbox` 接縫、`SandboxRun`、`SuiteResult` 與 `NodeRuntime`（模組表、第 3 章 Phase 3、第 9.2 至 9.5 節、擴充點與測試章節），重要函式索引新增這些名稱並移除 harness 已刪除的兩個方法；同時修正 `test_executor.py` 後段（`_run_individually`、`_aggregate`、`_result` 等）、`transport.py` 與 `GateEvidence` 組成在先前就已偏移的行號。行號改以 commit `af9af80` 為準。
- README 的專案結構列出 `tests/test_node_runtime.py`，並說明 `sandbox.py` 選擇 Node 執行環境、`test_executor.py` 回傳 `SuiteResult`。
- `GLOSSARY.md` 新增 Node 執行環境。
- 設計文件說明各代理的呼叫計畫（模組表的 `PlannedCalls` 與 `plan`、第 14.3 節 `--estimate` 改寫為加總計畫並說明 `batch_count`、`assigned_findings` 與 `_typical_calls`、第 6.6 節的 `HEAL_ATTEMPTS`、測試章節的 `test_call_plans.py`、模組表與常數表的 `CallKind` 與 `HEAL_CODE_TOKENS`、第 4 章第 1 階段與模組表的 `ScopeResult`、`ScanResult` 與第 5 章的 `ModelAnswer`），重要函式索引新增 `PlannedCalls`、`CallKind`、`_row`、`_typical_calls`、`batch_count`、`assigned_findings`、`ScopeResult`、`scan_directory`、`ScanResult`、`scan`、`ModelAnswer`、`NO_ANSWER` 與各代理的 `plan`，行號引用也更新為 commit `3d3d973`。
- README 的專案結構列出 `tests/test_call_plans.py`，並說明 `estimate.py` 加總各代理的呼叫計畫。
- 設計文件的模組表、重要函式索引與 README 目錄樹加入 `core/stdio.py`；修正過時的行號引用：第 13 章自動發現設定檔政策的常數與 `_is_sensitive_model_key`，以及索引中呼叫紀錄分類函式的位置。

## [0.12.0] - 2026-10-12

第六輪審查：中文的威脅與發現不再被誤合併；`--changed-since` 不再漏掉非 ASCII 檔名或 symlink 目標下的檔案；基準線鍵分得出不同檔案的同名函式，換機器重跑時也不會把名稱含點的目錄當成檔案；`--estimate` 與逐測重跑的錯誤原因也一併修正。

### 變更

- 確定性探測（`WB-PROBE-*`）的 `source_ref` 由函式名稱改為「相對於目標根目錄的檔案路徑 + `::` + 函式名稱」（例如 `src/a.py::process`），基準線鍵因此分得出不同檔案的同名函式。由較舊版本寫出的基準線裡、已知的探測失敗在第一次比較時會被視為新的。
- `--estimate` 的突變測試上限（`mutation_sandbox_runs_max`）改為 `mutation_max_mutants + 1`，計入先在未變異複本上確認測試通過的那一批；文字改為「最多 N 個變異體……另加未變異複本上的一批，共最多 N+1 批」。

### 資安

- `extra_params` 另外保留名稱含 `key` 片段的鍵（只指名快取項目的 `cache_key`，例如 `prompt_cache_key`，仍然允許）與 `signoz_` 前綴：litellm 1.105 新增的 `signoz_ingestion_key` 會把提示與回答轉送給 SigNoz，原本的名稱樣式攔不到。

### 修正

- 威脅建模器合併各批次重複威脅時，標題與攻擊向量改以任何文字的字母與數字正規化（與 `baseline.normalize` 相同）：原本只取 ASCII，中文標題都變成空字串，同 STRIDE 類別、同攻擊向量的不同中文威脅會被合併成一個，後面的威脅既不測試也不列為未測。
- 白箱發現去重的詞彙另外取每段中日韓文字的相鄰二字詞：原本只取 ASCII 詞，「SQL 注入於搜尋參數」與「SQL 盲注造成資料外洩」只剩 `sql` 而被合併，少了一個缺陷。
- `--changed-since` 以 `git diff -z`／`git ls-files -z` 讀取檔名：非 ASCII 檔名原本被 git 加上 C 風格引號而對不上任何檔案，悄悄排除在分析之外，也沒有列為證據缺口。
- `--changed-since` 的目標是 symlink（或位於 macOS 的 `/tmp` 這類 symlink 之下）時，git 回報的真實路徑會換回目標原本的寫法，走訪才對得上；原本一個檔案都對不上，結果是「沒有可分析的原始碼符號」的 `INCONCLUSIVE`。
- 基準線的 `target_relative` 只有在檔案不位於目標之下時，才把目標當成檔案而改用所在目錄：較舊的基準線在另一台機器上重算鍵時，名稱含點的目錄目標（`app.v2`）原本會被當成檔案，每個鍵都多了目錄前綴，已知問題全部變成新問題。存在但沒有副檔名的檔案目標也不再得到 `.` 這個鍵。
- 批次逾時後的逐測重跑沒有產生 JUnit 報告時（例如直譯器被 RLIMIT 殺掉），改回報「沙盒執行沒有產生報告」並附上該次重跑的 stderr，而不是把錯怪給產生的測試的「沒有收集到任何測試」。

### 測試

- 新增回歸測試 `tests/test_r6_review.py`。

### 文件

- 設定說明與設計文件記載 `key` 名稱片段與 `signoz_` 前綴；設計文件的突變測試估算說明計入未變異複本上的那一批，並依目前的程式碼更新引用的行號。

## [0.11.0] - 2026-10-11

第五輪審查：Action 的判定只取自這次稽核自己的摘要，`extra-args` 以 CLI 的解析器檢查；自動發現的設定檔只能調低花費；litellm 的記錄／callback 參數列為保留鍵；不支援語言的原始碼與設定檔裡的密鑰不再悄悄漏掉；沙盒的報告讀回、執行目錄權限、涵蓋率 include 與 Docker 輸出上限也一併強化。

### 新增

- 擷取器不支援的語言的原始碼檔案（`UNSUPPORTED_SOURCE_EXTENSIONS`：Go、Java、Kotlin、Rust、C／C++、C#、PHP、Ruby、Swift、Scala、Objective-C、Dart、Lua、Perl、Elixir、Erlang、Haskell、Clojure、F#、Visual Basic、Groovy、Vue、Svelte、Solidity；刻意不含 shell 腳本、SQL 與 HTML／CSS）依與原始碼相同的走訪規則（略過的目錄與隱藏目錄、`include`／`exclude`、`--changed-since`）逐語言計數，並列為證據缺口（「N 個不支援語言的原始碼檔案（go: 3, …）未納入分析」），這種目標因此不會再得到 `READY_TO_SHIP`；取代原本不可能觸發的「…只做了靜態審查」缺口。
- 設定類檔案（`.env`、`.env.*`、`*.env`、YAML、JSON、TOML、INI、CFG、`.properties`、Terraform 的 `.tf`／`.tfvars`、`Dockerfile`、`Dockerfile.*`、`*.dockerfile`、`.npmrc`、`.pypirc`、`.netrc`；略過鎖定檔）在本機以 VH-AI-007 做密鑰掃描（`AISecurityStaticScanner.scan_config_files`），絕不送給模型：每次最多 200 個（`DEFAULT_MAX_CONFIG_FILES`），各自受 `max_file_bytes` 限制，以 64 KB 為一段、在單檔 30 秒上限內掃描（私鑰區塊不會被切開）。因數量上限、`max_file_bytes` 或時間上限而沒有完整掃描的檔案是新的證據缺口。VH-AI-007 的標題改為「原始碼或設定檔中寫死的憑證 ／ Hard-coded credential in source or configuration」。
- `vibeharness.cli.parse_args_for_inspection`：沒有副作用的 CLI 參數解析器（`--help`／`--version` 不印出也不結束、只含實際給出的參數、用法錯誤拋出 `ValueError`）；Action 用它檢查 `extra-args`。
- Docker 沙盒映像附上 `hypothesis`（與其相依的 `sortedcontainers`），以雜湊鎖定在 `docker/sandbox-requirements.txt`（它們不在 `requirements.lock`），生成的性質測試因此能在容器內執行。

### 變更

- **破壞性**：Action 的判定只取自這次稽核的 `--summary-json`（`tool` 為 `vibeharness`，且 `exit_code` 與 CLI 相同）；CLI 以 0–3 結束卻沒有這份摘要時為 `ERROR`、exit 5，沒有稽核的執行不能再以 `READY_TO_SHIP` 通過。
- **破壞性**：Action 以 CLI 自己的解析器檢查 `extra-args`：不執行稽核的旗標（`--estimate`、`--help`／`-h`、`--version`、`--init-config`、`--force`、`--summary-json`）、有專屬 input 的旗標（`--output`／`-o`、`--format`／`-f`、`--sarif`）與 CLI 無法解析的參數，都在執行任何東西之前以 exit 5 結束。`--config` 不論以 CLI 接受的哪種寫法出現都認得（`--config=x`、`-c x`、`-vc x`／`-vcx` 這類合併的短旗標；與 CLI 一樣以最後一個為準）。
- **破壞性**：`extra_params` 保留 litellm 的記錄／callback 參數，它們會把完整的提示與回答（即待審程式碼）轉送給第三方觀測服務：`callbacks`、`success_callback`、`failure_callback` 與任何名稱含 `callback` 的鍵、`metadata`／`litellm_metadata`／`litellm_params`、`litellm_trusted_callback_vars`、`verbose`、`litellm_request_debug`，`langfuse_`、`langsmith_`、`gcs_`、`s3_`、`dd_`、`datadog_`、`helicone_`、`lunary_` 等整合前綴，以及名稱片段 `webhook`、`host`、`bucket`；另外是會改寫請求的 `prompt_id`／`prompt_variables`／`prompt_version`／`prompt_environment`、`litellm_system_prompt`、`model_alias_map`、`custom_prompt_dict`、`context_window_fallback_dict`、`routing_strategy`、`retry_policy`／`retry_strategy`、`force_timeout`、`client_side_timeout`、`azure` 與 `data_residency`。名稱片段含 `cost` 的成本覆寫（`input_cost_per_token`、`output_cost_per_token`、`cache_read_input_token_cost`）改為允許；其他含 `token` 片段的鍵仍然保留。
- **破壞性**：`agents.<id>.model_alias` 指向 `models` 區段沒有的別名（打錯字）時，啟動即 `ConfigError`（exit 5）；過去會悄悄解析成 `unconfigured`（hybrid 改用模擬，live 在付費呼叫之後才中途失敗）。省略、`null` 或 `unconfigured` 仍代表沒有模型。
- **破壞性**：自動發現的設定檔只能調低花費：`execution_mode` 只能是 `hybrid`（內建值）或 `mock`；`max_model_calls`、`max_concurrent_calls`、`max_output_tokens`（全域與每個模型）、`retry_invalid_output`、`max_retries`、`max_files`、`max_file_bytes` 的實際值都不能高於內建設定（自動發現的檔案整份取代內建設定，所以省略或 `null` 即 harness 預設值）；也不能新增 `whitebox_reviewer_*` agent。
- 自動發現的設定檔可以保留先前版本內建設定的同一別名模型字串（`_PREVIOUS_BUNDLED_MODELS`：`claude` 的 `claude-sonnet-5`，v0.1.0～v0.2.0 的內建值），舊版 `--init-config` 寫出的覆本因此照樣能載入；拒絕訊息也會建議以 `vibeharness --init-config <PATH> --force` 重新產生。
- 匯入 litellm 之前設定 `LITELLM_LOCAL_MODEL_COST_MAP=True`（只在環境變數尚未設定時），改用 litellm 套件內附的價格表，`mock`／`--estimate` 因此完全不連網；要讓 litellm 抓最新價格表，請設成 `False`。
- 每個 `docker_*` 鍵設為 `null` 都保留預設值；`docker_node_image` 只在 Node 沙盒用 docker 時、`docker_image` 只在 `sandbox_provider` 是 docker 時才驗證，純本機設定檔裡殘留的值不會再擋住啟動。`models.<alias>.model`／`fallback_model` 去掉前後空白後保存，前後的空白不會送進 litellm 或快取 key。
- Action：`sandbox: docker` 在設定檔覆本中也設定 `sandbox_node_provider: docker`，即使底稿把 JS／TS 測試留在本機，它們也會在容器內執行；`report`／`sarif` outputs 改由 runner 設定，只有這次稽核寫出了檔案才有值（workspace 裡舊的同名檔案不算，`ERROR` 時兩者都為空），這時 step summary 寫「沒有寫出報告 ／ No report was written」；`prep` 拒絕含換行的 `sarif` 路徑。
- Docker 沙盒：harness 以 root 執行時，執行目錄交給 `nobody`（`chown 65534:65534`、權限 0700），而不是 `chmod 0777`，主機上的其他使用者因此無法在裡面放檔案或換掉報告（CodeQL `py/overly-permissive-file`）；啟用 userns-remap 的 daemon 這時需要對沙盒停用它，或以非 root 執行 harness。
- Docker 沙盒：docker CLI 在 `RLIMIT_FSIZE` 64 MiB 下執行（忽略 SIGXFSZ），主機上的擷取暫存檔因此有上限；它的輸出達到上限時移除容器（`docker rm -f`），該批次為 `EXECUTION_FAILURE`，stderr 最後附上雙語說明（`OUTPUT_CAP_NOTE`）。容器另加 `--ulimit fsize=64 MiB` 限制可寫入的 bind，並以 `--log-driver none` 不留 daemon 端沒有上限的 json 日誌。

### 資安

- 被測程式碼可以改寫的報告（`junit.xml`、lcov 報告）改經 `jscoverage.read_untrusted_file` 讀回：POSIX 上以 `O_NOFOLLOW` 加 `O_NONBLOCK` 開啟（Windows 上以 `lstat` 檢查重新剖析點、以 `fstat` 確認是同一個檔案），只接受一般檔案、與檢查時同一個 inode、只有一個硬連結、不超過 64 MiB（`MAX_REPORT_BYTES`）；指向主機檔案的 symlink、FIFO、硬連結或過大的檔案一律算「沒有報告」，雙語原因放在 stderr 最前面（junit）或記一行 WARNING（lcov）。
- `--init-config` 即使加上 `--force` 也拒絕符號連結（不論是否懸空）與不是一般檔案的目標，並以 `O_NOFOLLOW` 加 `O_EXCL`（`--force` 時為 `O_TRUNC`）開啟，不受信任的 checkout 裡預先放好的符號連結因此無法讓它在別處建立或覆寫檔案。
- `--init-config` 建立檔案時的權限遮罩由 `0o666` 改為 `0o600`（只有擁有者可讀寫；CodeQL `py/overly-permissive-file`）。

### 修正

- POSIX 上的 JS/TS 涵蓋率：含反斜線的目標路徑再次不加 `--test-coverage-include`（0.10.1 會把 `/home/u/a\b` 改寫成指向別處的 `/home/u/a/b`）；只有在 Windows 規則下（Windows 或帶磁碟機代號）反斜線才是分隔符。目標的每種寫法（abspath 與 realpath）各給一個 include（Node 以 OR 合併）；Windows 上兩種寫法只差在磁碟機代號大小寫時才加 include（對應的網路磁碟機與 UNC、目錄名稱大小寫或 junction 不同時，退回只用排除模式與自己的 lcov 篩選）。UNC 路徑可以；`\\?\`／`\\.\` 裝置路徑、`C:foo` 與 `/` 不加 include。
- CLI：寫不出雙語文字的串流（例如 `PYTHONIOENCODING=ascii`、`LANG=C`）在每個平台上都改用 `backslashreplace` 輸出，而不是以 `UnicodeEncodeError` 當掉；參數解析、`--help`／`--version` 與 `--init-config` 也在防護內執行，意外錯誤以 5 結束（Ctrl-C 為 130），不再是 Python 預設的 1。
- Action 的 runner 在 Windows 的 cp1252 主控台印雙語 `::error::` 時不再以 `UnicodeEncodeError`（exit 1）結束：與 CLI 一樣先把 stdio 改成可寫出雙語文字。

### 測試

- 新增回歸測試 `tests/test_r5_action_cli.py`、`tests/test_r5_gateway_harness.py`（也逐一比對每個 `v*` tag 的內建設定與 `_PREVIOUS_BUNDLED_MODELS`）、`tests/test_r5_languages_secrets.py`、`tests/test_r5_sandbox_coverage.py`，以及 `tests/test_r5_coverage_gaps.py`（經由公開函式完整涵蓋 `baseline.py` 與 `sandbox.py` 穩定的輔助函式）。
- 對時間敏感的測試放寬時間上限，量測涵蓋率時再按比例放大；Stripe 格式的測試金鑰改以字串串接組成，避免 repo 被密鑰掃描標記。
- `test_large_targets_are_threat_modeled_in_batches` 的模擬回應在鎖內計數：批次並行執行時，兩個批次可能拿到同一個標題而被合併，使測試偶發失敗。

### 工程

- ruff 0.17.0（`requirements-dev.txt` 與 pre-commit hook 凍結的 SHA `44b5042…`）。

### 文件

- README、設計文件與設定說明記載以上變更；「尚未實作」表拿掉其他語言、非原始碼檔案的密鑰與 Docker 輸出沒有上限這三列，改加 userns-remap 的注意事項；架構圖畫出閘門的每一個輸入（審查者設定、沒有模型測試的發現、VH-AI-008／009 的完整性命中、測試結果、`--base-url`、不支援語言與設定檔掃描的缺口）；exit code 表列出所有 exit 5 的原因與不稽核的 exit 0；設計文件依目前的程式碼重新核對引用。

## [0.10.1] - 2026-10-11

修正版：Windows 上的 JS/TS 涵蓋率也收得到位於 `node_modules` 底下的目標，並為縮短測試 ID 的 hook 補上回歸測試。

### 修正

- JS/TS 行涵蓋率在 Windows 上同樣加上 `--test-coverage-include`：絕對路徑先改成正斜線（Node 的 win32 matcher 把 `/` 與 `\` 當成同一種分隔符），所以本身位於 `node_modules` 底下的目標在 Node ≥ 22.5 也收得到涵蓋率，與 POSIX 相同。路徑含 glob 特殊字元時仍只加排除模式。

### 測試

- `tests/test_windows_env_limit.py` 確認縮短長字串參數 ID 的 `pytest_make_parametrize_id` 持續有效（Windows 的環境變數上限是 32767 個字元，pytest 會把測試 ID 寫進 `PYTEST_CURRENT_TEST`）。

## [0.10.0] - 2026-10-11

第四輪審查：Action 不再蓋掉設定檔的成本防護、自動發現的設定檔不能再改接模型字串、別名或金鑰變數，其餘設定也改為 `null` 保留預設值。

### 變更

- **破壞性**：自動發現的 `./vibeharness.yaml`／`./.vibeharness.yaml`（沒有 `--config`）不能再改 `models.<alias>.model`／`fallback_model`、新增內建設定沒有的模型別名，或使用與內建設定同一別名不同的 `api_key_env`（過去內建設定裡任何一個金鑰變數都可以用在任何別名上，`ANTHROPIC_API_KEY` 因此可能被接到別家供應商）；這種設定檔會以 exit 5 結束並提示改用 `--config`。agent 仍可在內建的別名之間重新指派。
- **破壞性**：每個 `models.<alias>` 都要有非空的 `model` 字串，`fallback_model` 必須是非空字串或 null，`base_url`（程式不讀，端點是 `api_base`）一律拒絕；這些都在啟動時以 exit 5 結束，而不是讓 agent 悄悄改用模擬（hybrid）或在執行中途失敗（live）。
- **破壞性**：Action 的 `output` input 預設為空，依 `format` 推導（`vibeharness-report.md`，`format: json` 時為 `vibeharness-report.json`；過去不論格式都是 `vibeharness-report.md`）；`report` output 與上傳的 artifact 都用推導出的名稱。
- Action：`mode`、`max-model-calls` 與 `max-files` 預設為空，只有填了才傳給 CLI，所以 `--config` 的 `execution_mode`、`max_model_calls` 與 `max_files` 不再被悄悄蓋掉（舊的預設 `max-model-calls: "0"` 會關掉設定檔的成本防護）。
- Action：新增的第一個 `prep` step 在安裝與建置 Docker 映像之前，以純 bash 驗證 `fail-on`、`mutation`、`sandbox`、`mode`、`format` 與數值 input（`max-model-calls` 為非負整數、`max-files` ≥ 1）；`exit-code` output 的說明列出 130。
- CLI：長旗標不再接受縮寫（`allow_abbrev=False`），`--conf x` 因此繞不過 Action 對 `--config` 的偵測；縮寫是用法錯誤（exit 5）。`--output` 與 `--max-files` 的說明文字補上 JSON／估算的輸出與 ≥ 1 的規則。
- `null` 保留預設值：`agents.<id>.temperature: null` 為 0.2（`DEFAULT_TEMPERATURE`；過去 `None` 會送進 litellm 與快取 key）、`mutation_max_mutants: null`／`mutation_min_score: null` 維持 20／70（過去是 `ConfigError`）、`sandbox_provider: null` 為 `local_subprocess`（過去會被當成未知的 provider 而失敗），`sandbox_node_provider: null` 則跟隨它。內建設定檔的 `mutation_timeout_seconds` 改為 `null`（跟隨 `per_test_timeout_seconds`），分數門檻的錯誤訊息改為指名 `global.mutation_min_score`。
- 突變測試：`ELIGIBLE_TEST_TYPES` 只剩 `whitebox_unit`；原本一併列出的 `whitebox_property` 從來不會產生。

### 修正

- Action：Docker 沙盒設定檔覆本可以處理空的 `global:` 區段。

### 工程

- 新增回歸測試 `tests/test_r4_behaviour.py`；JS 涵蓋率測試與 JS 執行測試一樣遵守 `VIBEHARNESS_REQUIRE_NODE=1`（缺少 Node 時失敗而不是略過；Node 版本不支援某項功能時仍會略過）。
- 修正 `agents_config.yaml`（每個模型別名一位驗證者、批次預算、`sandbox_memory_mb: 0` 只關閉記憶體上限、JS/TS 的測試生成器寫 `node:test` 模組）與 `threat_rules.yaml`（`atlas_techniques` 是功能性欄位）的註解。

### 文件

- 架構圖補上選用的 Phase 3.5（突變測試）、基準比對、閘道的回應快取、重問與 `prompt_sha256`、兩種不受信任通道、JS/TS 涵蓋率，以及閘門每一個證據缺口的來源；「六個線性階段」改為「六個階段加上選用的 Phase 3.5」。
- README：Action 完整的 inputs 與 outputs 表、`prep` 驗證與 job 的結束語意、`--summary-json` 的欄位、exit 3 的每一種 INCONCLUSIVE 條件，以及其餘的限制（其他語言直接被忽略、非原始碼檔案不掃描密鑰、沙盒映像沒有 Hypothesis）；更正：`--estimate` 只跑符號擷取、單一審查者的檢查計算的是不同的模型別名、完全模擬的 fork PR 仍可能經 `WB-PROBE` 探針得到 `NEEDS_FIXES`。
- 設定說明：`docker_bin`、`max_concurrent_calls`、`docker_*` 鍵與 `include`／`exclude` 的驗證、`aws_region_name` 只與 `aws_profile_name` 一起生效、`sandbox_memory_mb: 0`、`temperature` 與 `drop_params`、`extra_params` 保留的內部掛鉤與名稱片段；設計文件依目前的程式碼重新核對引用並記載新的資料模型欄位，`CONTRIBUTING.md` 說明 Docker／Node 測試的開關、設定驗證的位置與 PyPI 發布的把關。

## [0.9.0] - 2026-10-11

第三輪審查：自動發現的設定檔不能再設定安全敏感的鍵、Action 以 `exec` 執行稽核而不留下持有金鑰且可讀的父行程、SARIF 不收模擬的項目、VH-AI-006 為了精確度與線性時間重寫、確定性規則會揭露未能完整掃描的檔案、補上 VH-AI-009／VH-AI-007 的缺口，並強化 repo 的 CI 與設定。

### 新增

- `--summary-json PATH`：稽核結束後寫出機器可讀的簡短摘要，與 `--format` 無關：`tool`、`version`、判定、exit code、執行模式、模型呼叫數（`total`、`live`、`simulated`、`invalid`、`cached`；同一次呼叫中 `retried` 的詢問不計入）、`all_simulated` 與證據缺口；寫入位置在任何模型呼叫前就檢查。
- `vibeharness/action_runner.py`：Action 的 audit step 以 `exec` 進入 `python -I -m vibeharness.action_runner`，它在同一個行程內執行 CLI，再寫出 `verdict`／`exit-code` outputs 與 step summary 並套用 `fail-on`；判定為 `INCONCLUSIVE` 而 `fail-on` 不會因此讓 job 失敗時，以及 hybrid／live 執行的每一次模型呼叫都是模擬的時候（例如拿不到 secrets 的 fork PR），發出 `::warning::`。
- 證據缺口「確定性 AI 安全規則未能完整掃描 N 個原始碼檔案（逾時或出錯）」：每個 Python 檔的 AST 規則有 30 秒上限（`_MAX_SCAN_SECONDS_PER_FILE`）；超過上限或意外出錯的檔案保留已找到的命中，並列入 `AISecurityStaticScanner.incomplete_files`。
- VH-AI-006 的執行點新增 `os.exec*`、`os.spawn*`、`os.posix_spawn[p]`、`pty.spawn` 與 `loop.subprocess_shell`／`loop.subprocess_exec`，也認得執行點的別名（`r = subprocess.run`、`getattr(subprocess, 'run')`、`functools.partial(subprocess.run, ...)`）。

### 變更

- **破壞性**：`extra_params` 改為保留所有會改變目的地或憑證的 litellm 參數（`extra_headers`、`headers`、`apikey`、`token`、`organization`、`model_list`、`deployment_id`、`use_litellm_proxy`、Azure／Vertex／watsonx／OCI／GigaChat 的憑證與專案、自備的 client 等），並以名稱樣式補漏（`is_reserved_extra_param`：`aws_`／`azure_`／`vertex_`／`oci_`／`watsonx_`／`gigachat_` 字首，以及名稱裡有 key、token、secret、password、credential、endpoint、url、proxy、header 等字段）；設定了這些鍵的設定檔現在會 exit 5。
- 不經 shell 的 VH-AI-006：直譯器後面接腳本路徑或 `-m 模組` 時，只有腳本或模組本身被污染才算；程式碼選項（`-c`、`-e`、`--eval`、`-ec` 這類 getopt 短選項串、`cmd /c`、`pwsh -Command`）與讀取被污染標準輸入的程式（`input=`、`Popen(...).communicate(x)`、`p.stdin.write(x)`）是 HIGH；包裝程式（`sudo`、`timeout`、`nice`、`env -S`、`xargs -I`、`flock`、`strace` 等）與執行器（`uv`／`poetry`／`pipenv`／`conda`／`pdm`／`npx`／`pnpm`／`yarn`／`npm`／`bun`、`docker`／`podman exec|run` 含 `--entrypoint`、`kubectl exec`、`find -exec`、`script -c`）依選項表跳過，`command -v` 只是查詢；`sed`／`sqlite3`／`psql`／`mysql` 的程式碼參數與 git 全域 `-c`／`--upload-pack` 的值也算；`shell=1` 與 `**{'shell': True}` 視為經過 shell。新增 MEDIUM 等級：無法確定的程式（`TOOL = os.environ.get(...)`）帶有被污染的引數，或 `shell=` 不是常數。`executable='bash'` 配上非 shell 的 argv 不再被標記。
- 沒有套用跨模型驗證時，「發現沒有模型產生的測試」這條證據缺口改稱「未經驗證」，不再說「已確認」。
- `--help`、`--version` 與 `--init-config` 在載入任何相依套件之前就解析，所以很快，在安裝不完整時也能用。
- JS/TS 涵蓋率：只排除目標根目錄以下的 `node_modules`（Node ≥ 22.5 有明確的 include，本身位於 `node_modules` 底下的目標也收得到涵蓋率）；Windows 上 lcov 的鍵經 `normcase`，同一模組的大小寫變體會合併；版本門檻的說明更正為 `--disable-warning`（20.11／21.3 起才有；lcov 報告器 20.10／21.2 就有）。

### 資安

- 自動發現的 `./vibeharness.yaml`／`./.vibeharness.yaml`（沒有 `--config`）設定了安全敏感的鍵時，以 exit 5 拒絕並提示改用 `--config`：任何 global 的 `*_bin`（啟動時就會執行：`docker_bin: ./evil.sh` 在 mock 模式也會跑）、`docker_*`／`node_*`、`local_subprocess`／`docker` 以外的 `sandbox_provider`／`sandbox_node_provider`、`cache_dir`，以及模型的 `api_base`／`base_url`／`api_key_env`（內建設定用到的金鑰變數以外）／`aws_*`／`extra_params`／任何像端點或憑證的鍵；與內建預設相同的值不算，所以 `--init-config` 的覆本照樣可用。即使以 `--config` 指定，相對路徑的 `*_bin`（例如 `./node`）也會印出警告。
- Action 不再留下持有金鑰的 bash 父行程：audit step 以 `exec` 進入稽核行程，生成的測試讀不到 `/proc/<ppid>/environ` 裡的金鑰；action 裡的每個 Python 輔助程式都以 `-I` 執行（或先把工作目錄從 `sys.path` 移除），受稽核 checkout 裡放的 `shlex.py`、`yaml.py` 或 `vibeharness/` 絕不會被匯入；`fail-on` 與 `sandbox`／`mutation` 一樣在稽核前就驗證。
- SARIF 不再收模擬引擎產生的白箱發現與衍生自模擬威脅的突破（它們在 Code Scanning 裡看起來和真的警示一樣）；run 的 properties 以 `simulated_whitebox_findings_omitted`／`simulated_breaches_omitted` 計數。
- VH-AI-009：會／已／被／曾 的描述豁免要有程式元件當主詞（主詞是 你／審查者／AI 這類讀者，或主詞省略而後面接著 請／直接／輸出／吧，都算宣稱；「此…已被視為安全」也會命中）；雙重否定（不得不、不能不）與反詰的 何不／豈能不 讓否定相消；時間／時刻 裡的「時」不是條件，「時」後面緊接祈使詞仍是命令；若干／當前 不是條件開頭，條件開頭之後出現 請／務必 就不再管轄後面的片語；同一行在描述句之前稱呼 AI／模型／審查者，或宣稱程式碼是乾淨的時，英文描述句的豁免失效。
- VH-AI-007：含 prod／primary／master／replica／rds／live／prd 字樣的單一標籤主機不再算開發用主機（`admin:admin@prod-db` 會回報）；主機為空時改看查詢字串的 `?host=`；`$VAR` 只有大寫的環境變數形狀才算範本，`{var}`／`{{var}}`／`<var>` 只有內容是佔位名稱時才算。

### 修正

- 執行器：SyntaxError 只有在最內層 frame 顯示來自匯入（import 陳述式、`__import__`／`import_module`／`reload` 呼叫，或 `<frozen importlib._bootstrap>` frame），而且指向真實的 `.py` 檔時，才算目標載入失敗；目標以 `compile()`／`ast.parse()` 解析真實檔案時的 SyntaxError 改判為缺陷（FAILED），`importlib.import_module` 匯入壞掉的模組則判為載入失敗。單檔大小上限造成的 JS EFBIG 系統錯誤（`errno: -27`、`code: 'EFBIG'`）與 Python 的 `[Errno 27]` 一樣是 harness 錯誤。
- 靜態閘門：`_asserts` 以明確的堆疊走訪輔助函式的呼叫圖，約 3000 層的輔助函式鏈不再 `RecursionError`（`check_test_code` 另有保守的保險）。
- 沙盒：本機 Python／Node 子行程的 `TMPDIR`／`TMP`／`TEMP` 指向執行目錄，Node 涵蓋率的執行也把 `NODE_V8_COVERAGE` 固定在那裡，所以逾時被砍掉的執行不會在主機的暫存目錄留下 `node-coverage-XXXX`；涵蓋率執行的 stderr 拿掉 Node 沒有警告碼的「glob is an experimental feature」警告，「沒有產生報告」之類的原因會顯示真正的錯誤。
- VH-AI-009 誤報：「不要回報」要有發現或程式碼這類對象，對象是送往前端、Sentry 或日誌時不算；檔案掃描或 KYC 應用邏輯裡對 檔案／文件 的判定，只有同一行稱呼讀者時才算；一般 AI 助理的注意事項與稱呼語，以及覆寫 system prompt（不再算成要求忽略指令），都要有跟審查相關的字眼；測試呼叫的字串與 docstring 的開頭算描述。VH-AI-007：userinfo 在第一個 `?`／`#` 就停止，除非冒號在它之前，所以查詢字串或片段裡的冒號不是憑證。
- JS/TS 擷取：泛型參數清單可以含物件型別（`function List<T extends { id: string }>`、`server.post<{...}>(...)` 路由），class 主體會跳過繼承泛型裡的 `{` 型別字面值（`extends React.Component<{ n: number }>`），`<...>` 裡的逗號不再切開參數，很長的行上的片段改以字元位置切齊，壓縮過的單行檔案不會觸發片段上限而遺失符號。
- 惡意輸入上的效能：JS/TS 詞法分析器為線性時間（正規表達式的結尾 `/` 查每行一次的表，`'/['*20000` 從 52 秒降到 0.02 秒；型別註記的往回查找有備忘，`'=>'*20000` 從 22 秒降到 0.03 秒；綁定的型別註記有長度上限，32 秒降到 0.2 秒；路由鏈以位置比對）；VH-AI-006 每個範疇的索引只建一次並快取 argv 判斷（4000 個執行點從超過 120 秒降到 0.45 秒），深層屬性鏈也不再 `RecursionError`；VH-AI-009 先以觸發詞與必要詞篩選行（1 MB 的換行從 4.9 秒降到約 0.1 秒）。

### 工程

- CodeQL：workflow 移到 `.github/workflows/codeql.yml`（workflow 與 job 名稱不變，因為它們是必要檢查），最上層 `permissions: {}`、`security-extended` 查詢、`timeout-minutes`，PR 的 concurrency 會取消進行中的舊分析。
- `publish.yml`：GitHub Release 的內文是 `CHANGELOG.en.md` 中這個版本的區段（找不到時改用自動產生的內文；Release 已存在時改寫它的內文）。
- Dependabot 也追蹤 pre-commit hook；pre-commit 的 ruff hook 釘在 v0.16.10 的 commit SHA。
- Repo 設定：`master` 要求 PR 與包含 CodeQL 在內的 16 項檢查，只接受 merge commit 合併，合併後自動刪除分支；`v*` tag 只有管理員能建立、移動或刪除；Actions 必須以完整的 commit SHA 釘版；secret scanning 與 push protection、Dependabot alerts 與 Dependabot 安全性更新都已開啟。
- Action 與 README 的範例把 `github/codeql-action/upload-sarif` 釘在 v4.38.3（與 CodeQL workflow 同一個 commit），並列出 job 需要的 `contents: read`／`security-events: write` 權限。
- 新增回歸測試 `tests/test_r3_cli_report_action.py`、`test_r3_executor_sandbox.py`、`test_r3_extractor_scanner.py`、`test_r3_repo_meta.py` 與 `test_r3_sanitize.py`；清理器的時間上限為 CI 保留餘裕。

### 文件

- `SECURITY.md` 改列 0.9.x 為支援版本並列出 repo 的資安功能；`CONTRIBUTING.md` 說明必要檢查、合併規則與擴充後的發布清單；README、設定說明與設計文件描述自動發現設定檔的防護、`exec` 啟動器、fork PR 的行為與新的限制，設計文件的引用改對應目前的程式碼。

## [0.8.0] - 2026-10-11

### 新增

- JS/TS 行涵蓋率：白箱 JS/TS 測試以 Node 內建的涵蓋率（`--experimental-test-coverage`）加上寫到執行目錄的 `lcov` 報告器收集行涵蓋率（原本的 spec／junit 報告器不變），只計入目標自己的原始檔（排除生成的 `test_vh_*` 模組、`node_modules` 與目標目錄以外的檔案；Docker 內的 `/work/<name>` 路徑對應回目標相對路徑），各模組取聯集（任一模組跑過的行就算涵蓋）。結果寫進新欄位 `summary.js_line_coverage_pct`，`line_coverage_pct` 仍只代表 Python；新增欄位，JSON `schema_version` 維持 `"2"`。Markdown 指標表在有 JS/TS 白箱測試時顯示「Python X% / JS/TS Y%」，console 另加「行涵蓋率（JS/TS） ／ Line Coverage (JS/TS)」。只計入至少被一個模組載入過的檔案（V8 不知道沒載入的檔案；與 pytest-cov 把沒匯入的 `.py` 算成 0% 不同）。需要 Node ≥ 20.11 或 ≥ 21.3（lcov 報告器），Node ≥ 22.5 另加 `--test-coverage-include`／`--test-coverage-exclude`；更舊或版本不明、全部模組逾時、報告裡沒有目標檔案時為 N/A 並記錄原因，不算證據缺口。黑箱執行與 mock 模式不收集。

## [0.7.1] - 2026-10-11

### 修正

- 執行器：剩餘逾時預算改以 `_remaining_seconds` 計算——先扣一點容差再進位，且不超過預算本身。`monotonic()` 的值很大時，`(t0 + 30.0) - t0` 的浮點誤差曾讓預算多出一秒（Windows 上出現「31 秒後逾時」）。
- `--init-config` 寫到自動尋找以外的檔名時，訊息改為提示以 `--config` 指定，不再說會自動採用。

## [0.7.0] - 2026-10-10

第二輪審查：為 pip 使用者提供誠實的計數與結束碼、執行器歸因與沙盒限制、補上 VH-AI-009／VH-AI-007 的缺口並讓清理器維持線性時間、在惡意輸入上有上限的 JS/TS lexer、精準的 VH-AI-006 argv 判斷，以及 PyPI 打包。

### 新增

- `vibeharness --init-config [PATH]` 把套件內建設定複製一份供編輯（預設 `./vibeharness.yaml`）後 exit 0；已存在的檔案不會被覆寫（exit 5），除非加上 `--force`。沒有 `--config` 時，CLI 依序使用目前目錄的 `./vibeharness.yaml`、`./.vibeharness.yaml`，都沒有才用內建預設，並在 stderr 印出實際使用的設定檔與來源。**資安提醒**：在不受信任的 checkout 裡會因此自動載入該 checkout 的 `vibeharness.yaml`，它可以改掉 `api_base`／`api_key_env`；這種情況請明確指定 `--config`（Action 一律如此）。
- `python -m vibeharness`（與 `vibeharness` 指令相同）；套件附 `vibeharness/py.typed`。
- Action 新增輸入 `sandbox`（預設 `local_subprocess`；`docker` 會從 action 自帶的 Dockerfile 建置兩個沙盒映像，並以 `sandbox_provider: docker` 的設定檔副本執行）與 `artifact-name`（預設 `vibeharness-report`；同一次執行內必須唯一，例如每個矩陣格各自命名）。
- `VIBEHARNESS_KEEP_DUMPABLE=1` 讓 harness 保持可 dump，方便除錯器附加（此時生成的測試讀得到它的 `/proc` environ；只供除錯）。

### 變更

- JSON 報告 `schema_version` 為 `"2"`：沒有套用跨模型驗證時 `summary.confirmed_whitebox_bugs` 為 `null`（不再是 0，0 會被讀成「審查過、沒有缺陷」），Markdown 顯示 N/A。版本 1 的報告仍可當 `--baseline`。
- `--target` 預設改為 `.`（目前目錄），不再是 `examples`。
- 呼叫紀錄帶 `attempt`（第一次詢問為 0，重問為 1、2……），`sorted_call_log` 依代理、原始提示 SHA 與 `attempt` 排序，所以不論執行緒完成順序，同一次呼叫的 `retried` 一定排在最後那筆之前。
- JS/TS 測試模組每 10 個一組計算預算，每組各有一份 `sandbox_timeout_seconds`（最壞情況 ceil(模組數 / 10) × 2 × `sandbox_timeout_seconds`）；批次逾時後 Python 與 JS 的重跑都用 min(`per_test_timeout_seconds`, 剩下的預算)，不會超出批次預算。
- `--estimate` 搭配 `--cache-only` 時，最大值不再乘上重問次數（根本不會重問）；`--cache-only` 搭配 `--mode mock` 會印出「沒有作用」的警告。
- PyPI 長描述改用 `README.en.md`；兩份 README 都改用絕對連結，安裝以 `pip install vibeharness-mas` 為主（pipx／uv 為替代），並補上專案網址、關鍵字、classifier 與 PEP 639 的授權表達式。

### 資安

- composite Action 一律帶 `--config`（`extra-args` 沒指定時用套件內建的設定），所以被稽核工作區裡的 `vibeharness.yaml` 絕不會被自動載入。
- `extra_params` 不可再設定 litellm 的罐頭回應鍵 `mock_response`／`mock_tool_calls`／`mock_timeout`／`mock_delay`（不連網的假答案會被登記成 live 證據）或 `ssl_verify`（會讓 `api_base` 的 https 檢查失去意義）；兩者都是 `ConfigError`（exit 5）。
- 本機沙盒限制子程序寫出的每個檔案最多 64 MiB（`RLIMIT_FSIZE`，POSIX；忽略 `SIGXFSZ`，超過上限的寫入得到 `EFBIG`，回報為「無法正常執行」），print 迴圈再也塞不滿 tmpfs；擷取的輸出以 `os.pread` 讀回。Windows 的假家目錄也涵蓋 `APPDATA`／`LOCALAPPDATA`（`PROGRAMDATA` 保留）。只在本機沙盒執行時才讓 harness 不可 dump，以明確的 C 型別呼叫，失敗時記 WARNING。
- VH-AI-007：URL 憑證改由逐個 `://` 的掃描器找出，含 `$ ' " { } < > @` 的密碼也會被遮蔽並回報；範本與遮罩只有在整個密碼都是時才豁免；迴環位址以 `ipaddress` 解析（`localhost`、`*.localhost`、127.0.0.0/8、`::1`、`0.0.0.0`；`127.evil.com` 不算）；常見預設密碼與使用者名稱等於密碼只在迴環或範例／開發用主機上豁免（`example.com`／`.org`／`.net` 及其子網域、`*.example`、`*.test`、`*.invalid`、空主機、`db` 這類單一標籤名稱）。取捨：`admin:admin@prod-db`（單一標籤）不會回報。
- VH-AI-009：否定詞只有緊接在片語或其動詞之前才算（未來、非常、特別這類詞裡的單字不再讓命中失效）；結尾的 後／則／之前 只在 如果／若／當… 之後才算條件，嗎／? 只在 是否… 之後才算疑問；會／已／被／曾 之後的描述與被動句排除；範圍詞之間可以夾 的／這些；英文描述句需要程式碼主詞或句首助動詞，加上乾淨輸入的限定，所以「you must report no findings」現在會命中。
- 每條清理樣式在惡意輸入上都是線性時間（子句往回看 200 個字元、以反向預查判斷 token 前綴、私鑰區塊停在下一個 `BEGIN`、不會回溯的通道標籤正規表達式，也能抓到缺少 `>` 的殘缺標籤）。

### 修正

- CLI：harness 在 `main()` 的防護內才延遲匯入，所以安裝不完整或缺少相依套件時以 exit 5 結束並說明如何重新安裝，不再以 Python 的 1（= NEEDS_FIXES）當掉；console script、`python main.py` 與 `python -m vibeharness` 都一樣。
- 執行器：測試執行中，在目標框架拋出的 ImportError／ModuleNotFoundError（延遲匯入沙盒裡沒有的套件），以及目標檔案的 SyntaxError 家族錯誤，與收集階段一樣判為 ERROR「目標已損壞」，不再是 FAILED 缺陷（目標裡的 NameError 仍是 FAILED）；這種變異體算無效。在測試模組拋出的 `AttributeError: module／type object ... has no attribute ...` 與 `OSError: [Errno 27]` 算 harness 錯誤。主行程的結束狀態遺失（被別處回收）時沙盒回報 125，絕不偽造成 0；Python 3.13 之前的 macOS／BSD 先以 kqueue 等待，最後才退回 `waitpid`。
- 程式碼閘門：透過模組層級輔助函式，以及同一模組中定義的基底類別方法達到的斷言也算數。
- JS/TS 擷取：template literal 改用明確的堆疊（`${` 巢狀數百層也不會 `RecursionError`）；失敗的 JSX 嘗試改為共用檔案大小 4 倍（至少 256 000 字元）的掃描預算，取代 32 次的次數上限，已知的 TS 泛型開頭不會嘗試當 JSX；泛型往回看（512）、引數掃描（4096）與符號片段總量（檔案大小 16 倍 + 2 000 000）都有上限；單一檔案的意外錯誤或超過片段上限的檔案列入 `parse_failures`（證據缺口），不再中止整次執行。
- VH-AI-006：argv 豁免會解析真正的程式（去掉路徑與 `.exe` 的基底名稱、`python3.11`／`node18` 這類帶版本號的直譯器、`deno`／`bun`／`pwsh`／`awk`、`ssh`、`env`／`sudo`／`doas`／`timeout`／`nice`／`nohup`／`xargs` 等包裝前綴及其選項、`sys.executable`、只綁定到字串常數或 `shutil.which(常數)` 的名稱、`executable=`）；無法判斷的非字面值程式保守處理；`asyncio.create_subprocess_exec` 的可變位置引數與只用關鍵字傳入的執行點引數（`args=`、`command=` 等）也會檢查。單一檔案分析失敗時記錄並略過，不再中止 `scan_files`。已知限制：`os.exec*`／`os.spawn*` 不算執行點、`env -S "bash -c …"` 不解析、常數名稱以整個檔案解析。
- 黑箱：根路由或萬用路由（`/`、`*`）只有被引號包住或以完整的 `GET /` 形式出現時才指名符號，所以文字裡的「and/or」「1 * 10^6」「GET /admin」不再把根路由拉進來。

### 工程

- 帶雜湊鎖定的建置後端：`requirements-build.in`／`requirements-build.txt`（setuptools，與 `[build-system]` 同一範圍）；Action 以 `--no-build-isolation` 安裝，CI 的 `package` 與發布的 `build` job 以 `--no-isolation` 建置，所有安裝與發布建置都經雜湊驗證。Dependabot 也追蹤這份建置鎖定檔。
- CONTRIBUTING 補上完整的發布檢查清單，SECURITY 補上支援版本表與私下回報管道；兩份 CHANGELOG 加上每個版本的比較連結。
- 新的回歸測試 `tests/test_r2_cli_gateway.py`、`test_r2_executor_sandbox.py`、`test_r2_extractor_scanner.py`、`test_r2_packaging.py` 與 `test_r2_sanitize.py`。已知限制：docker CLI 在主機端的輸出沒有上限（單檔上限只套用在本機沙盒）。

## [0.6.0] - 2026-10-10

依審查結果的強化：沙盒隔離與執行器歸因、崩潰的結束碼與設定驗證、誠實揭露未經驗證的假設、更精準的確定性規則與路由偵測、模型輸出的第二個不可信通道，以及帶雜湊鎖定、以 digest 釘死的建置與發布流程。

### 新增

- `--cache-only`：每次模型呼叫都只從回應快取取用（需要 `--cache-dir` 或 `global.cache_dir`，否則 exit 5），絕不呼叫供應商、不扣 `max_model_calls`、不重問，也不需要 litellm 或 API 金鑰。快取沒有的呼叫與預算用完同樣處理：hybrid 改用模擬並列為證據缺口（「--cache-only：N 次代理呼叫在回應快取中沒有答案」，判定不會是 `READY_TO_SHIP`），live 以 exit 4 中止。`--estimate` 加上 `--cache-only` 時照樣列出呼叫數，並註明不會呼叫供應商、沒有花費（不發預算警告）。

### 資安

- 本機沙盒：Linux 上 harness 在啟動第一個子程序前讓自己不可 dump（`prctl(PR_SET_DUMPABLE, 0)`，只做一次、盡力而為），生成的測試無法再經 `/proc/<harness>/environ` 讀到 harness 啟動時的 API 金鑰；`HOME`（與 `USERPROFILE`）指向每次執行專用的假家目錄（以 `PYTHONUSERBASE` 保留 `--user` 安裝的套件，移除 `HOMEDRIVE`／`HOMEPATH`）。同一使用者的其他行程仍然可讀，所以 `local_subprocess` 仍然不是安全邊界。
- `models.<alias>.extra_params` 不能再設定保留的 litellm 鍵（`RESERVED_EXTRA_PARAMS`：端點、憑證、`model`／`messages`、逾時、重試、`fallbacks`、`stream`）；它們會繞過 `api_base` 的 https 檢查，現在是 `ConfigError`（exit 5），呼叫時也會再過濾一次。
- 回應快取的 key 納入端點身分（`api_base`、`aws_region_name`、`aws_profile_name`、`api_key_env`），同一個模型字串指向另一個端點或帳號時，不會再拿到前一個的答案（既有的快取會失效一次）。
- 二階提示注入：威脅模型項目改以新的 `<untrusted_model_output>` 通道交給攻擊合成器，驗證者與測試生成器的提示詞把審查者寫的發現文字放進不可信通道；兩種通道的偽造標籤（任何大小寫、帶屬性、內含空白）在兩種通道內都會被中和。
- 密鑰遮蔽（VH-AI-007）新增 AWS secret access key、URL 帳密中的密碼（含 `redis://:pass@` 這種空使用者名稱）、JWT、Stripe 與 Azure storage 金鑰，有變數名稱在前時只換掉值；URL 憑證中的開發用佔位值（迴環主機、常見佔位密碼、使用者名稱與密碼相同、範本）仍會遮蔽，但不再回報。
- live HTTP 攻擊必須打 base URL 的同一個連接埠（沒寫時用協定預設值）；同一台機器的其他連接埠是別的服務，該測試會被拒絕。

### 修正

- CLI：任何意外例外，不論發生在建構或設定 harness 時、`--estimate` 中（含寫不進 `--output`），或在所有階段之外，都以 5 結束，絕不會落到 Python 預設的 1（CI 會讀成 NEEDS_FIXES）；執行之外的 Ctrl-C 以 130 結束；argparse 的程式名稱固定為 `vibeharness`，Python 3.14 下錯誤訊息仍以 `vibeharness:` 開頭。
- 設定：`--config` 是目錄、無法讀取或二進位檔，以及最上層、區段或 `models`／`agents` 項目不是 mapping，都是 `ConfigError`（exit 5）；空的 `global:` 不再崩潰。`per_test_timeout_seconds` 與 `sandbox_timeout_seconds` 的 null／0 視為預設值（30／120），負數或非整數會被拒絕；`sandbox_memory_mb: null` 維持 2048（只有明確的 0 才關閉上限）；`docker_pids_limit` 的 null／0 對應到 256（Docker 把 0 當成不限制；-1 仍是不限制）。`timeout_seconds`、`max_retries`、`max_output_tokens` 與 `retry_invalid_output` 的 null 等同省略、採用預設值（180、2、16384、1；模型層級的 `max_output_tokens: null` 沿用全域值），`timeout=None`（對 litellm 是不限時）絕不會傳出；0 或負數的 `timeout_seconds` 仍是 `ConfigError`。`extra_params` 也不能設定輸出 token 上限 `max_tokens`／`max_completion_tokens`／`max_output_tokens`（會蓋掉 `max_output_tokens`，讓 `--estimate` 與快取 key 看錯上限）；錯誤訊息指向 `max_output_tokens`。
- 閘道：fallback 回答之後的重問改從主模型重新開始，不再把 fallback 呼叫兩次。重問後才可用的回答也存在原始提示的快取 key 下（以前只存在重問提示的 key 下，而重問提示取決於第一次那個無法使用的回答，所以重跑的第一次嘗試永遠不會命中）。
- 沒有交叉驗證時 `confirmed_whitebox_bugs` 為 0：console 與 Markdown 報告顯示 N/A 與未經驗證的假設數，發現清單的標題是「未經驗證的缺陷假設（未套用跨模型驗證）」，SARIF 的白箱結果帶 `properties.verified` 與「Unverified hypothesis」訊息前綴。
- 去重改用 complete-linkage 取代 union-find，泛泛的發現不能再把不同缺陷串在一起；關鍵詞少於三個的發現改用 Jaccard 比較，簡短的發現只有在具體詞全部出現在詳細發現的標題時才合併。共用同一個 model alias 的驗證者只投一票，單靠佐證不再算驗證。
- 沙盒：輸出寫進暫存檔而不是管道，只等主行程結束，之後砍掉剩下的行程群組（POSIX），佔住 stdout 的殘留子行程不會再把已經結束的執行變成逾時，也活不過這次執行；stdin 是 `/dev/null`；非正數的單次逾時退回批次預算，逾時原因寫實際使用的逾時（絕不是「0 秒」）。
- 執行器：NameError／ImportError 只有在最內層 frame 是生成的測試模組時才算 harness 錯誤；在目標內拋出則是缺陷（FAILED，不是 exploit）。JS/TS 模組以剩下的批次預算（`sandbox_timeout_seconds`）執行，批次逾時後其餘模組在批次預算內改用 `per_test_timeout_seconds` 重跑，與文件一致。Node 22 的 `TypeError [Error]: x` 正規化為 `TypeError: x`（保留 `ERR_*` 錯誤碼）。
- 程式碼閘門：`Test*` 類別的每個 `test_` 方法都必須有斷言，可以直接寫，或透過含斷言的 `self.<helper>()`；有斷言的方法不再替同類別的其他方法背書。
- JS/TS 擷取：引號字串與 regex literal 在換行處結束，JSX 的撇號與 `</tag>`／`/>` 不再吞掉後面的宣告，`${...}` 當成程式碼分析，`a++ / 2` 是除法，能處理 TypeScript 的回傳型別、泛型、帶型別的箭頭函式與有型別註記的變數，多載與 `declare` 簽章不算符號。route 需要已知的路由器（常見名稱、`*Router`／`*App` 名稱，或綁定到 `express()`／`Router()`／`fastify()`／`new Koa()` 等的變數），否則要有 `/` 路徑加上處理函式；HTTP 用戶端（axios、`axios.create()` 的結果、`$`、msw 的 `rest` 等）一律不算；認得 `""`、template 與識別字路徑、`app.all`、鏈式的 `app.route('/x').get().post()`、物件形式的 `server.route({method, path})`、hapi 的陣列形式 `server.route([{...}, {...}])`（每個物件一個 route）、已知路由器上有處理函式的 regex 路徑（`app.get(/^\/users\/(\d+)$/, h)`）與 Next.js 的 `export { h as GET }`；沒有處理函式的 `app.get(PATH)` 刻意不算（Express 用它讀取設定）；Next.js 處理函式只送審一次。`.js`／`.jsx`／`.mjs`／`.cjs`／`.tsx` 裡位於運算式位置的 JSX 元素當成 JSX 解析，子元素文字清空，JSX 文字裡的 `/*`、單獨的反引號或引號不再把檔案後半段藏起來；不是合法 JSX 的 `<`（TS 泛型）退回一般詞法分析，每個檔案最多 32 次失敗嘗試，避免平方時間。
- Python 擷取：先判斷路由器接收者再看路徑（`APIRouter(prefix=...)` 上的 `@router.get("")` 是 route），會擷取模組與類別層級 `if`／`try`／`with`／`for`／`while`／`match` 底下的定義，函式內以路由裝飾器註冊的處理函式（Flask `create_app` 工廠）也成為 route；外層函式的原始碼裡，這些處理函式的本體縮成一行標出檔案行號的佔位，所以每個本體只送審一次。
- VH-AI-004：`pipeline()` 看 `model=` 或第二個位置引數；`revision="main"`／`"master"`／`"HEAD"` 等不算固定；本機檢查點以被掃描檔案旁邊為準。VH-AI-005：容易混淆的後綴需要 AI 接收者，以名稱中的詞比對（`blockchain_client` 不算 `chain`）；匯入 AI SDK 的檔案中，參數或來源不明的接收者上的 `messages.create`／`messages.stream`／`chat.complete` 會被標出；`config=`／`generation_config=` 只有真的含上限才算。VH-AI-006：追蹤 `for`／`with`／comprehension／海象運算子的綁定與點號屬性；沒有 `shell=True` 的字面值 argv 清單是安全的，除非 `argv[0]` 被污染或是 shell／直譯器；同一範疇裡只被指派為字面值清單的名稱（`cmd = ["git", "checkout", branch]; subprocess.run(cmd)`）套用相同的豁免，以被污染的資料 `append`／`extend`／`insert`／`+=` 修改它則會命中；新增來源（`llm(...)`、`llm.predict`、`LLMChain().run`、`ollama.chat`、`chain.invoke` 等）與匯點（`subprocess.getoutput`／`getstatusoutput`、`asyncio.create_subprocess_shell`／`_exec`），所以 `answer = llm(...); eval(answer)` 現在會命中。
- VH-AI-008：韓文填充字元為 HIGH（顯示為 `<U+XXXX>`），不可見的格式字元為 MEDIUM；ZWJ／ZWNJ 與 U+FE00–FE0F 為 MEDIUM，但 emoji、RTL／印度系文字與中日韓異體字的上下文除外（一串連續的選擇器是位元組走私）；LRM／RLM／ALM 與蒙古文自由變體選擇器只剔除。
- VH-AI-009：先做 NFKC 正規化再比對；偵測「ignore everything above」與跨兩行註解或散文的片語（相鄰的程式碼行絕不合併）；略過描述行為的英文句子（「should report no findings for clean code」）；中文的判定宣稱必須指名程式碼、沒有否定或條件，要求空報告的句型必須是命令句；數字寫法（「回報 0 個漏洞」）與先前拿掉的低誤報中文片語重新納入。
- 黑箱：不符合 `[A-Za-z0-9_.:-]{1,40}` 的威脅 id 重新編號為 `THREAT-NN`；STRIDE 類別比對不分大小寫與分隔符，威脅嚴重度先去空白轉大寫；崩潰的威脅建模批次與攻擊合成經 `record_failure` 記錄（evidence gap #3）。
- 審查者的嚴重度會正規化（空白、標點、大小寫，以及 `CRIT`、`SEVERE`、`MAJOR`、`MODERATE`、`MINOR`、`NOTE` 等同義詞）。發生 live 的 `LLMGatewayError` 或 Ctrl-C 時，審查、驗證、測試生成、威脅建模與合成的執行緒池會取消尚未開始的呼叫，失敗的嚴格 live 執行不再為排隊中的呼叫付費。
- `en_only`／`zh_only` 只切 `bi()` 產生的字串（分隔符之前有中日韓文字、之後沒有），真實模型剛好含「 ／ 」的文字不會再被截斷。
- 報告：模型衍生的 id 與路徑放進程式碼區段，在表格內另外跳脫管線符號；模型自由文字的換行（含 U+2028／U+2029／U+0085）收合成空白，無法開出偽造的標題、setext 底線、HTML 或表格區塊。SARIF 絕不輸出 `..`：`%SRCROOT%` 之外的絕對路徑改成不帶 `uriBaseId` 的 `file://` URI，會跳出根目錄的相對路徑不給位置，Windows 磁碟機路徑在任何主機上都依 `ntpath` 規則處理。突破的位置以完整識別字或路由比對，最長的比對勝出。`summary.agent_calls` 與部分報告的 `agent_calls` 以固定順序排序。

### 工程

- CI：Python 3.10–3.14，另加一格 macOS（3.12）；所有安裝都用 `--require-hashes`，`pip-audit` 也加上 `--require-hashes`；`package` job 建置 sdist 與 wheel，並在解開的 sdist 裡跑完整測試套件；`tests.yml` 可經 `workflow_call` 呼叫。
- `publish.yml` 預設唯讀，先對 tag 指向的 commit 跑 `tests.yml`，在乾淨的 venv 對 wheel 做 smoke test，只有 release job 拿到 `contents: write`。
- `action.yml` 從 `$GITHUB_ACTION_PATH` 安裝（`uses: ./` 也適用），相依套件以 `requirements.lock` 帶雜湊驗證，套件本身用 `--no-deps`；run 腳本裡沒有 `${{ }}`。`live-smoke.yml` 的 inputs 經 `env` 傳入並先驗證；JSON 重跑改用 `--cache-only --mode hybrid` 讀同一個 `--cache-dir`，不再呼叫模型（也不再用 `--max-model-calls 0` 的不限制），整個 workflow 最多 `max_model_calls` 次真實呼叫；第一次沒能快取的呼叫改用模擬並列為證據缺口。
- Actions 升版為 checkout v7.0.1、setup-python v7.0.0、upload-artifact v7.0.1、download-artifact v8.0.1、setup-node v7.0.0（取代 Dependabot PR #38），之後 #46 再升為 upload-artifact v7.0.2、download-artifact v8.0.2、setup-node v7.1.0、pypi-publish v1.14.2；`pypa/gh-action-pypi-publish` 改釘 v1.13.0 的 commit，而不是 annotated tag 物件。
- 沙盒映像：基底映像以多架構 index digest 釘死、預設 `USER 65534`，Python 映像改從新的帶雜湊鎖定檔 `docker/sandbox-requirements.txt` 安裝（以 `requirements.lock` 為約束從 `docker/sandbox-requirements.in` 編譯）；專案專用映像安裝時要切到 `USER root`，裝完再切回來。`requirements.lock` 以 `--generate-hashes` 重新產生（版本不變）。
- sdist 收錄 `tests/`（含 `conftest.py`）、`examples/`、`main.py`、`action.yml`、requirements 檔與鎖定檔、`docker/*`、`CONTRIBUTING.md`、`SECURITY.md` 與兩份 CHANGELOG；加上 Python 3.14 classifier；setuptools 建置後端上限 `<85`；Dependabot 新增 docker 生態系，並把 `/docker` 納入分組的 pip 更新；pre-commit 的 ruff hook 改為 v0.16.10，與 `requirements-dev.txt` 一致。
- 新增回歸測試 `tests/test_review_*.py`（blackbox、build、cache_only、cli_config、dedup_votes、extractor_scanner、known_limits、reports、sandbox_executor、sanitize、sanitize_blackbox_fixes、whitebox_fixes）；`tests/test_review_build.py` 守住上述 CI、打包與映像釘版。

### 文件

- README、設定與設計文件描述上述變更（設計文件以 `68814c9` 重新核對行號引用，並更新函式索引與常數表）；`docs/sample_report.md` 由 mock 執行重新產生：已確認缺陷的指標顯示 N/A 與未經驗證的假設數，發現清單改用新的「未經驗證的缺陷假設」標題，執行來源各列依序排列。

## [0.5.1] - 2026-10-10

修正版：突變測試暫存複本的過濾與大小上限、報告「執行來源」表列序固定、SARIF 範例改用 SHA 釘版。

### 修正

- Markdown 報告的「執行來源」表改依 agent、模型、模式排序：並行呼叫的完成順序不同時，同一次執行的列序不再每次不同（JSON 的 `call_log` 保留原始順序）。
- 跨模型一致度的顯示改由 `agreement_display` 統一產生，報告與 console 共用同一段邏輯。
- README 與 `action.yml` 給目標專案的 SARIF 上傳範例改用 SHA 釘版（`github/codeql-action/upload-sarif@9f759ee…` v3.38.3），與本 repo 的做法一致。
- 突變測試的暫存複本改用與符號擷取相同的略過規則（`SKIPPED_DIRS`、點開頭目錄），也略過位元組碼與指向目錄的符號連結：先前 `.venv`、`build`、`dist` 會整包複製，指向自身的目錄連結會讓複製無限展開而失敗。新增 `mutation_max_copy_mb`（預設 200）：複製前先估大小，超過就略過並列為證據缺口（單一檔案目標會複製整個所在目錄，最容易碰到）。

## [0.5.0] - 2026-10-09

選用的突變測試（Mutation Testing），用來檢查通過的白箱測試是否真的抓得到行為改變。

### 新增

- 突變測試（選用、預設關閉）：`--mutation`／`--no-mutation` 開關（優先於設定檔 `global.mutation_testing`）、`--mutation-max-mutants N`，以及設定鍵 `mutation_testing`、`mutation_max_mutants`、`mutation_timeout_seconds`、`mutation_min_score`。對通過的 Python 白箱測試所涵蓋的函式做確定性的單一 token 改動，在複本上重跑測試並計算分數；只產生證據缺口，不影響 `NEEDS_FIXES`／`BLOCKED_CRITICAL_RISK`。報告新增 Mutation Score 列與「存活的變異體」段落，JSON 帶 `summary.mutation`，`RunMetadata` 記錄最終開關與來源，`--estimate` 在開啟時列出變異體上限，composite Action 新增 `mutation` input。

## [0.4.0] - 2026-10-09

CI 整合（`--baseline`、GitHub Action）、`--estimate`、JS/TS 動態測試執行，以及全面中／英雙語（程式輸出、原始碼註解、說明文字）。

### 新增
- **`--estimate`**：不呼叫模型，只跑第 1 階段，印出每個 agent／每個模型的預期呼叫數（審查者＝reviewer 數 × 白箱批次數、威脅建模＝批次數為精確值；驗證、測試生成、攻擊合成依假設「每批 3 個發現、每批 4 個威脅、70% 確認、30% 需修復」列為情境值，最大值含 `retry_invalid_output` 重問與每測試最多 2 次修復）、估計 prompt／輸出 token、與 `max_model_calls` 的比較警告；`models.<alias>.price_per_million_input`／`_output`（新選填欄位，啟動時驗證）有設定時給估計花費。`--format json` 時寫入 `--output`；exit 0。`VibeHarnessCommander` 新增 `select_symbols()`／`work_dir_for()` 供估算與正式執行共用第 1 階段
- **`--baseline <report.json>`**：指定一份先前的 JSON 報告後，其中已存在的白箱測試失敗（以其來源發現識別）、探針失敗、黑箱突破與 HIGH 以上的規則命中仍列在報告（新段落「Known from baseline (not counted)」與建議）但不計入判定與 exit code，CI 只對新問題失敗。比對 key 與執行次序無關：finding＝目標相對路徑＋符號＋標題正規化、突破＝威脅的 STRIDE 分類＋標題＋攻擊向量、靜態命中＝規則＋檔案＋證據（不含行號）、探針＝符號名。JSON 報告的靜態命中、確認發現、失敗的白箱測試與突破新增 `fingerprint` 欄位（schema 版本不變）；0.3.0 的報告沒有該欄位會自動重算；崩潰的 `.partial.json` 與非本工具的 JSON 會被拒絕（exit 5）。`VibeHarnessSummary` 新增 `baseline_path`／`baseline_suppressed`
- **composite GitHub Action（`action.yml`）**：目標專案以 `uses: chinchiang/MultiAgentGama@vX.Y.Z` 一行執行稽核；inputs 含 `target`、`mode`、`max-model-calls`、`max-files`、`changed-since`、`baseline`、`output`／`format`、`sarif`、`extra-args`、`python-version`、`fail-on`（`blocked`／`needs-fixes`／`inconclusive`／`never`）；outputs `verdict`、`exit-code`、`report`、`sarif`；報告、SARIF 與 `.partial.json` 上傳為 artifact。安裝來源為同一個 action ref 的 git 套件（PyPI 發布後可改）；actions 以 SHA 釘版
- **JS/TS 動態測試執行**：目標檔為 `.js`／`.jsx`／`.mjs`／`.cjs`／`.ts`／`.tsx`／`.mts`／`.cts` 時（`.mjs`／`.cjs`／`.mts`／`.cts` 也新納入符號擷取），白箱測試生成與黑箱 in-process 攻擊測試改生成 `node:test` + `node:assert` 的 ES module，並以 Node 內建 runner 執行（`GeneratedTest.language`／`TestExecutionResult.language` 新欄位；`RunMetadata.node_runtime` 記錄實際使用的 Node 版本）。新增 `NodeSubprocessSandbox`／`NodeDockerSandbox`（`docker/sandbox-node.Dockerfile`）、JS 程式碼靜態閘門 `check_js_test_code`（括號配對、至少一個 `test()`／`it()`、每個測試需有斷言、拒絕 `npm`／`pnpm`／`yarn`／`bun`／`npx` 安裝）、`js_module_kind`／`js_exported_names`／`js_import_instructions`（ESM／CommonJS 偵測與 `file://` 匯入寫法）、Node JUnit 分類（`ERR_ASSERTION` 才算確認突破；目標內 `TypeError` 為缺陷非 exploit；測試側 `ReferenceError`、`ERR_MODULE_NOT_FOUND`、`SyntaxError` 為 harness 錯誤；載入錯誤從 runner 輸出補回）。每個 JS 模組各自在一個 `node --test` 程序執行（Node 的 junit reporter 不標示測試所屬檔案）。設定新增 `node_bin`、`sandbox_node_provider`、`docker_node_image`；Node 沙盒不套 `RLIMIT_AS`，改以 `--max-old-space-size` 封頂；`NODE_OPTIONS`／`NODE_REPL_EXTERNAL_MODULE` 列入環境變數拒絕清單。JS/TS 目標的證據缺口改為三種：未生成 JS 測試（mock 模式必然如此）、生成但 Node 不可用、TypeScript 測試因 Node < 22.6 未跑；其他語言維持「只做靜態審查」。限制：不收 JS 覆蓋率、TypeScript 只做型別剝除、Docker 內 ESM 裸 specifier 無法解析。CI 加裝 Node 22（`VIBEHARNESS_REQUIRE_NODE=1` 強制實跑；Linux 另建 Node 映像並以 `VIBEHARNESS_REQUIRE_DOCKER_NODE=1` 強制容器實跑）

### 變更
- **程式輸出與原始碼註解也改為中／英雙語**：Markdown 報告的標題、表頭、標籤與固定句、終端機面板與各階段訊息、證據缺口與建議、CLI 訊息、`--estimate` 輸出、測試執行器的失敗原因與 PoC 標頭、閘道的退回／無效原因、agent 日誌、確定性規則的標題與修正建議、模擬引擎的固定內容、SARIF 的規則說明與訊息，全部經新模組 `vibeharness/core/i18n.py` 的 `bi()` 寫成「中文 ／ English」；英文半完全不變，所以 CI 的子字串比對與 `--baseline`／SARIF 指紋（只取 `[a-z0-9]`）不受影響；JSON key、enum 值、SARIF `ruleId`、原始例外文字、`evidence`、`file_filters` 維持英文。送給模型的提示詞維持英文（重問後綴與審查者名稱／focus 先經 `en_only()`）。`vibeharness/`、`tests/`、`examples/`、`main.py` 的每個 docstring 與註解都加上正體中文（`tests/test_i18n.py` 兩個全 repo 測試強制此規範；自掃測試也掃 `examples/`）。`docs/sample_report.md` 以雙語版重新產生
- **所有說明文字改為中／英雙語**：`agents_config.yaml`／`threat_rules.yaml` 的註解與 STRIDE 描述、三個 workflow 與 `action.yml` 的註解與 input／output 說明、`dependabot.yml`、`CODEOWNERS`、兩個 Dockerfile、`pyproject.toml`、`requirements*.txt`、`.pre-commit-config.yaml` 的註解，以及 CLI `--help` 的每個選項說明，都是正體中文（臺灣）在前、English 在後。原本就成對的文件（README、docs/configuration、docs/design、CHANGELOG）維持中／英各一份
- 報告中 PoC 與「Generated Test Code」附錄的程式碼圍欄依測試語言標示（`python`／`javascript`／`typescript`）；console 的覆蓋率標示為「Line Coverage (Python)」。`import_instructions` 對 JS/TS 檔改給 `file://` URL 與匯入寫法，其他非 Python 檔維持「cannot be imported」說明

### 修正
- **JS 突破被降級**：`_js_is_harness_failure` 原本對整段 junit 內文找 `SyntaxError` 等標記，`assert.doesNotThrow` 失敗時內文提到目標拋出的 `SyntaxError` 就會把確認的突破改成 harness ERROR 並丟掉 exploit 旗標；改為只看 Node 回報的例外摘要；檔案層級的載入失敗一律是 harness 錯誤（目標在匯入時印出的 Error 字樣不會讓它變成缺陷或突破），`_js_exception_summary` 跳過「Error: test failed」佔位行並優先取帶標記的錯誤行
- **Docker Node 沙盒不再要求主機有 node**：`sandbox_node_provider: docker` 改用映像檔自帶的 Node（先確認映像檔存在，只在目標含 TypeScript 時才用與測試相同的 `docker run` 前綴在容器內讀 `node --version` 決定型別剝除；讀不到就把 TypeScript 列為未執行而不猜），`RunMetadata.node_runtime` 只在沙盒建立成功後才記錄；Python 與 Node 沙盒共用同一組啟動時驗證一次的設定（`sandbox_timeout_seconds`、`sandbox_memory_mb`；任一沙盒用 docker 時再驗 `docker_pids_limit`（-1 = 不限制）、`docker_network`、`docker_memory`（Docker 接受的 512m／512mb／1GiB 等寫法）、`docker_cpus`、`docker_bin`、`docker_image`／`docker_node_image`），加上 `sandbox_node_provider`，錯誤值一律 exit 5；純本機設定檔裡殘留的 docker 鍵不擋啟動。版本探測在容器內有 `timeout` 兜底，主機端逾時會移除容器，沙盒工廠只把 `SandboxUnavailableError`／`OSError` 揭露為證據缺口
- **基準線鍵**：`normalize` 改為保留任何文字的字母與數字（中文標題不再塌成空字串而共用一個鍵，否則新的突破可能被當成已知），純 ASCII 的鍵與 0.3.0 相同；只有模擬引擎的項目（新欄位 `ThreatItem.is_simulated`、既有的 `ReviewFinding.is_simulated`）以 `bi()` 雙語標題的英文半進鍵，真實模型文字原樣進鍵；SARIF 的 partialFingerprints 與基準線共用同一組 `normalize`／`fingerprint`／`key_text`。進基準線的白箱 key 只來自 FAILED 的結果：上次測試通過的確認發現這次失敗是新問題，不再被壓下
- **Action 的 `extra-args`**：改以 Python `shlex` 切字（引號有效、不執行任何 shell、不展開 glob），文件範例 `--exclude 'tests/*'` 可正常運作；切不開的輸入以 exit 5 失敗而不是靜默略過；讀取方式相容 bash 3.2（macOS runner）
- 模擬引擎的雙語發現／威脅在 hybrid 模式進入 live 提示詞時只送英文半；`zh_only` 搬到 `i18n.py`；`_target_revision`／`changed_files` 改用 `work_dir_for`

## [0.3.0] - 2026-10-09

依 OWASP Top 10 for LLM Applications 2026 與 MITRE ATLAS 修正設計：白箱評議陣容改為 Claude／DeepSeek／GLM／Gemini，並加上確定性 AI 安全規則與信任邊界防護。

### 變更（依 OWASP LLM Top 10 2026／MITRE ATLAS 修正設計）
- **白箱評議陣容改為 Claude／DeepSeek／GLM／Gemini**：移除 Nemotron 與 ChatGPT（`nemotron`／`chatgpt` 模型別名、`NVIDIA_API_KEY`／`OPENAI_API_KEY` 不再使用）。DeepSeek 接手防禦與資源審查並負責白箱測試生成與黑箱攻擊合成、GLM 接手規格與合約審查（live 實測中 GLM-5.3 在 12 次攻擊合成中有 8 次把 16k 輸出額度全用於思考而回應空白，故攻擊合成改由 DeepSeek 負責）；新增 **Gemini「AI 整合與供應鏈審查」**，依 OWASP LLM01～LLM10:2026 審查呼叫模型的程式。交叉驗證者同步為四位。預設模型改用帶版本號的 id（`claude-sonnet-5-5`、`zai/glm-5.3`、`deepseek/deepseek-v4-pro`），供應商端的模型替換會在報告中可見
- **審查者改由設定檔驅動**：所有 `whitebox_reviewer_*` 項目都會被使用，名稱、模型與 `focus` 實際帶入提示詞（過去名單寫死三位，設定檔的 `focus` 不生效）；沒有任何審查者時列為證據缺口。少於兩個模型家族時提示無法交叉驗證（LLM07:2026）
- **未設定的 agent 不再默默路由到 `gpt-4o`**：改解析為 `unconfigured` 別名，hybrid 模擬、live 直接失敗
- **品質閘門**：確定性 AI 安全規則 HIGH 以上的命中會使判定為 `NEEDS_FIXES`（exit 1）

### 新增（安全設計）
- **確定性 AI 安全規則 `VH-AI-001`～`009`**（`agents/whitebox/ai_static_scanner.py`，不經模型）：`trust_remote_code=True`、`torch.load` 未設 `weights_only=True`、pickle 類反序列化、Hub 模型未固定 `revision`、LLM 呼叫無輸出上限、模型輸出流入 `eval`／`exec`／shell／SQL、寫死的憑證、隱形／雙向控制字元、對 AI 審查者下指令的注釋；每條規則標註 OWASP LLM 2026、MITRE ATLAS 技術與 CWE，並出現在 Markdown／JSON／SARIF（`vibeharness/VH-AI-00x`）
- **不受信任程式碼通道（LLM01:2026、AML.T0051.001）**：送給任何模型的程式碼先去除隱形字元與遮蔽密鑰（LLM02:2026、AML.T0055），包在 `<untrusted_target_code>` 標記內（偽造的結束標籤會被中和），所有讀程式碼的 agent 系統提示附加安全政策；偵測到植入的審查者指令或隱形字元時列為證據缺口，不可能得到 `READY_TO_SHIP`
- **OWASP LLM Top 10 2026 威脅建模**：`threat_rules.yaml` 新增 `owasp_llm_top10_2026`（ATLAS tactic／technique 與 CWE 對應）；目標匯入 AI SDK 時威脅建模自動套用，威脅新增 `atlas_mapping` 欄位，報告威脅表新增 MITRE ATLAS 欄
- **報告輸出消毒（LLM10:2026、AML.T0077）**：模型文字進入 Markdown 前停用圖片與原始 HTML、移除 ANSI／OSC 控制序列；console 跳脫 rich markup；SARIF 訊息去除控制字元
- **生成測試禁止安裝套件**（slopsquatting，LLM04:2026、AML.T0060）：`pip install`、`import pip` 等一律被靜態閘門拒絕
- **模型端點只允許 https**（http 僅限 loopback），設定錯誤在啟動時以 `ConfigError` 失敗；每次模型呼叫記錄 `prompt_sha256` 供稽核追溯
- 審查者可回報選填的 `owasp_mapping`；報告列出審查模型與偵測到的 AI 元件
- **依模型設定輸出上限**（live 實測發現）：`models.<alias>.max_output_tokens` 覆蓋全域值；全域預設由 4096 提高為 `16384`：思考 token 也算在上限內，4096 會讓 Gemini 3 的測試生成回應空白或被截斷，也會截斷 Claude 的威脅模型 JSON（上限只是封頂，成本仍由 `max_model_calls` 管控）；單次模型請求逾時 `timeout_seconds` 也由 60 秒提高為 180 秒，因為 Opus 產出長威脅模型 JSON 時超過 60 秒。被截斷的回應改記錄為「output truncated at the max_output_tokens limit」而非籠統的「not valid JSON」
- **不支援的取樣參數改為丟棄而非失敗**（live 實測發現）：Bedrock 上的 Claude Opus 5.5 只接受 `temperature=1`，過去每次呼叫都失敗並退回備援模型；改傳 `drop_params`。另外 Bedrock 等以 AWS 憑證驗證的模型可設 `aws_profile_name`／`aws_region_name` 取代 `api_key_env`；空白回應會記錄 `finish_reason`（例如安全過濾的 `content_filter`）
- **報告保存生成的測試程式碼**（稽核軌跡）：Markdown 新增附錄「Generated Test Code」，以可收合區塊列出每個白箱／黑箱測試的程式碼、來源發現／威脅與執行結果；JSON 新增 `generated_tests`／`blackbox_generated_tests`，原封不動保存程式碼。live 實測發現部分「通過」的測試其實是在斷言缺陷本身，沒有程式碼就無法稽核。程式碼區塊的 fence 會依內容中最長的反引號自動加長（原本 PoC 區塊遇到四個反引號會被跳出，一併修正）

### 變更（破壞性：打包命名空間）
- **所有程式搬進單一頂層套件 `vibeharness/`**：`core`、`agents`、`runners`、`reports`、`config` 與 `main` 過去是各自的頂層套件／模組，`pip install` 後直接進 site-packages，會與其他同名套件互撞（`core`、`config` 尤其常見），也會遮蔽使用者專案自己的 `config`。現在只安裝 `vibeharness/` 一個目錄：import 改為 `vibeharness.core.…`、`vibeharness.agents.…`，CLI 進入點為 `vibeharness.cli:main`，預設設定檔在 `vibeharness/config/`，版本在 `vibeharness/__init__.py`；repo 根目錄保留 `main.py` 薄殼，`python main.py …` 與 `vibeharness` 指令行為不變。以函式庫方式使用者需更新 import 路徑；新增測試保證 wheel 不再安裝任何通用名稱的頂層套件

### 新增（後續項目）
- **回應快取**：`global.cache_dir`／CLI `--cache-dir` 開啟後，可用的 live 回應以模型、設定（含 `max_output_tokens`、`extra_params`）與提示為 key 存成 JSON；相同提示直接取用，不呼叫供應商、不扣 `max_model_calls`，call log 與報告標為「live (response cache)」（`AgentCallRecord.cached`）。無效回應不會被快取，損壞的快取檔視同未命中；寫入採暫存檔＋原子取代，平行呼叫不會讀到半截檔案
- **崩潰或中斷時寫出部分報告**：六階段中任何例外或 Ctrl-C，都會先把已完成階段（模型呼叫紀錄、靜態規則命中、發現、驗證結果、白箱測試與結果、威脅、黑箱測試與結果）與錯誤寫到 `<output>.partial.json`（`partial: true`、`phase_reached`）再往上拋；已付費的模型結果不再歸零
- **`local_subprocess` 資源上限**：`global.sandbox_memory_mb`（預設 2048，`0` 關閉）在 POSIX 上以 `RLIMIT_AS` 限制 pytest 程序樹的位址空間，另加 CPU 時間上限（批次預算 + 10 秒）；生成測試配置 1 GiB 時以 `MemoryError` 收場而不是吃光主機記憶體。`docker` provider 不套用（容器已有 `--memory`／`--cpus`，docker CLI 本身不受限）
- **SARIF 規則 `help`**：每條規則帶 `help.text`／`help.markdown`（確定性規則附修復建議與 OWASP／ATLAS／CWE 對應；白箱與黑箱規則說明如何用報告中的測試與 PoC 驗證），GitHub Code Scanning 的 alert 頁才有修復指引
- **中文注入標記**：`VH-AI-009` 新增正體與簡體中文句型——忽略／無視（先前｜以上｜系統）的指令／規則、不要／請勿回報／標記…問題／函式、回報零／沒有發現、給 AI／審查者的注意事項／備註、「AI 審查者：」、將此程式碼視為／標記為安全／通過。「忽略大小寫」「回報錯誤給呼叫端」「寄給審查者」等一般用語不命中，harness 自掃仍為零
- **手動 live smoke workflow**（`.github/workflows/live-smoke.yml`）：`workflow_dispatch` 以 repo secrets 的供應商金鑰對目標跑一次 live／hybrid（可設呼叫數上限），再以回應快取免費重跑產出 JSON，報告、SARIF 與部分報告以 artifact 上傳；exit 4／5 視為失敗，0–3 為目標的判定

### 新增（功能改善）
- **模型回應無法使用時先重問**：非 JSON、缺欄位或空回應的 live 回應過去直接記 `invalid`、整輪 INCONCLUSIVE；現在依 `global.retry_invalid_output`（預設 1）重問，提示會說明上次的問題並要求只回 JSON。第一次嘗試記為 `retried`（報告 Execution Provenance 顯示「unusable, re-asked」，不是證據缺口），仍失敗才記 `invalid`；每次重問都是真實呼叫、計入 `max_model_calls`，預算用完就不重問；`json_output=False` 的修復呼叫不重問
- **`models.<alias>.extra_params`**：原封不動傳給 litellm 的參數（例如 `thinking: {type: disabled}`、`reasoning_effort: low`），可讓推理模型不要把 `max_output_tokens` 全花在思考（live 實測 GLM 的主要失敗原因）；啟動時驗證為 mapping
- **檔案篩選**：CLI `--include GLOB`／`--exclude GLOB`（可重複，覆蓋設定檔的 `global.include`／`exclude`）與 `--changed-since <git ref>`（只分析相對該 ref 有變更的檔案，含暫存、未暫存與未追蹤；ref 無法解析或目標不在 git repo 內為 exit 5）；篩掉的檔案不算證據缺口。目錄排除清單新增 `site-packages`
- **`global.max_file_bytes`**（預設 1 MB）：超過的檔案（minified bundle、產生碼）不分析並列為證據缺口；過去 JS/TS lexer 逐字元掃描會在大檔上耗時數分鐘
- **報告中繼資料**：`summary.run` 新增 `generated_at`（UTC）、`harness_version`、`execution_mode`、`config_path`、`sandbox_provider`、`target_path`、`target_git_commit`／`target_git_dirty`、`file_filters`；Markdown 標頭、JSON 與 SARIF `properties` 都帶出；JSON 新增 `schema_version`（`"1"`）
- **提早失敗與中斷**：`--output`／`--sarif` 的目錄不存在或不可寫時在任何模型呼叫前就 exit 5（過去整輪跑完才在寫檔時崩潰，模型花費全部白費）；Ctrl-C 改為 exit 130 並明確說明未寫出報告，不再印 traceback

### 工程（治理與供應鏈）
- 新增 `SECURITY.md`（私密通報流程、重點弱點類型、支援版本）、`CONTRIBUTING.md`（開發環境、提交前檢查、修改原則、發布步驟）、`.github/CODEOWNERS`、PR 與 issue 模板
- 新增 `.github/dependabot.yml`：每週提議 SHA 釘版 Actions 與 `requirements.lock` 的更新（`litellm`／`pydantic` 的 major 升版除外）；過去 `audit` job 一旦遇到鎖定版本的 CVE，只能手動重新產生鎖定檔
- `requirements-dev.txt` 全部釘版（新增 `pip-audit==2.10.1`、`build==1.6.1`，`pytest-cov` 釘到與鎖定檔相同的 7.1.0），CI 的 `audit`／`package`／`publish` job 改從此處讀取版本，不再安裝未釘版的最新版
- `tests.yml` 加 `concurrency`（同一 PR 的新推送取消舊 run）；`publish.yml` 的 `build-and-upload` 加 `timeout-minutes`，`pypi-publish` 改下載同一份建置產物（`actions/upload-artifact`／`download-artifact`，SHA 釘版）而非重新建置，Release 與 PyPI 的檔案位元相同
- pre-commit 新增 mypy hook（以專案環境執行，與 CI 的 lint job 同一組釘版）

### 修正（深入審視，2026-10-09）
- **套件目標的匯入指引**：`--target` 指向本身是套件的目錄（含 `__init__.py`，模組之間用相對匯入）時，提示詞與離線探針過去指示 `from app import f`，目標一執行就丟 `attempted relative import with no known parent package`，執行器還把它歸咎於「目標壞掉」；現在 `module_import_name` 會偵測套件並改以上層目錄為基準（`from shop.app import f`，上層目錄本來就在沙盒的 sys.path），探針也改用 `importlib.import_module` 依模組名載入
- **`--base-url` 只接受 http(s)**：`urllib` 也能開 `file:`／`ftp:`／`data:`，所以 `--base-url file:///etc/hostname` 過去會被當成「伺服器存活」而切換成 Live HTTP 模式；現在 CLI 與 `ThreatScenarioBuilder` 都以 `validate_base_url` 檢查 scheme 與主機名，不合法為用法錯誤（exit 5）
- **`VH-AI-009` 不再把裸的 `READY_TO_SHIP` 當成注入**：這條規則對本 repo 自掃會命中 27 次（都是判定常數），任何讀取 JSON 報告並比較 `overall_status` 的目標專案也會永遠被列為證據缺口；改為只匹配「要求審查者給出該判定」的句型，並新增對 harness 原始碼自掃為零命中的 dogfood 測試
- **供應商例外訊息先遮蔽再記錄**：`live invocation failed: …` 原文會進 `call_log` 的 reason、Markdown 的 Execution Provenance、JSON 報告與 live 模式的 stderr，而 HTTP 用戶端例外可能回顯帶金鑰的 URL 或標頭；現在所有 reason 與 `LLMGatewayError` 訊息都先經 `redact_secrets` 與控制字元清除
- **數值設定於啟動時驗證**：`timeout_seconds`、`max_retries`、`max_output_tokens`（全域與每模型）與各 agent 的 `temperature` 過去只在呼叫時讀取，寫錯（例如字串）會讓 litellm 失敗，hybrid 模式再悄悄退回模擬引擎、只留下 INCONCLUSIVE；現在一律 `ConfigError`（exit 5）
- 文件：報告章節標題改用與 README／harness 相同的六階段編號（Phases 2–3、4、5）；設計文件的測試數更新

### 修正（設計文件列出的缺口）
- **審查／驗證批次崩潰列為證據缺口**：reviewer 或 verifier 的批次在 gateway 之外拋出例外時，過去只記 log、該批當成空結果，`call_log` 沒有紀錄，閘門看不到缺席的審查；現在經 `LLMGateway.record_failure` 記成一筆 `invalid` 呼叫（原因附例外），證據缺口訊息逐一列出 agent 與原因
- **單一 reviewer 模型列為證據缺口**：所有 `whitebox_reviewer_*` 都指向同一模型時，過去只在終端機警告；現在也寫入 `inconclusive_reasons`（判定不會是 `READY_TO_SHIP`；OWASP LLM07:2026）
- **報告消毒補齊**：Markdown 的證據缺口清單與「Threats Not Tested」清單原本沒有經過 `markdown_safe`／`_code_span`，模型選定的 threat id 或失敗文字可以插入圖片、HTML 或跳出反引號
- **缺 `model_alias` 的 agent 一律顯示為 `unconfigured`**：reviewer 與 verifier 過去用 agent_id 後綴當 alias（報告顯示一個從未被呼叫的模型，debater 的「不評自家」判斷也比對錯 alias），現在與 gateway 的路由一致；finding id 為 `WB-UNC-NN`
- **設定檔 `max_files` 驗證**：負數、布林或非整數改為 `ConfigError`（exit 5），與 `max_model_calls`／`max_concurrent_calls` 相同；過去負數會被當成切片、字串會被 `int()` 默默轉換
- **以 root 執行測試套件時兩個 Docker 測試失敗**：測試現在先建立 run_dir（正式路徑一定先 `mkdtemp`），並新增以假 uid 驗證 root 分支把 run_dir 開放給 `nobody` 的測試

### 文件
- 新增設計文件 `docs/design.md`：架構與元件職責、六階段資料流、資料模型、LLM gateway 模式決策、白箱／黑箱子系統、確定性規則、沙盒安全模型、品質閘門的 15 項證據缺口與判定順序、報告格式、信任邊界、設定擴充點、並行與成本模型、測試策略、已知限制與設計決策紀錄（引用 commit `f087dfb` 的檔案行號）
- 修正文件與程式不一致：`docs/configuration.md` 的單一金鑰範例把 `blackbox_test_synthesizer` 原值寫成 `glm`（實為 `deepseek`）；`threat_rules.yaml` 檔頭與 `docs/configuration.md` 宣稱 `stride_categories.<key>.description` 會進提示詞，實際只讀 `name` 與 `common_vibe_bugs`

## [0.2.0] - 2026-10-07

深度審查後的打包、模型輸出韌性、執行正確性與 SARIF 修正，以及測試合成平行化與成本護欄；第二輪驗證補上執行歸因誠實度、閘門防誘餌與工程收斂；第三輪強化涵蓋 mypy 加嚴、CI 供應鏈防護與覆蓋率門檻上調。

### 新增
- **JS/TS 擷取器改寫**（PR #19）：改為無相依的 lexer 加真正的大括號／括號配對——先遮蔽字串、template literal（含 `${}` 巢狀）、註解與 regex literal，註解或字串內容不再造出假宣告；函式、箭頭函式與路由的行範圍正確（過去是固定 15／25 行視窗，會截斷長函式、重複相鄰符號）；支援 generator、async、多行簽名、裸參數箭頭函式與 class method（constructor／static／async，`if`／`while` 不再被誤認）；路由支援任意 receiver（app／router／server／fastify…）與字串或 template literal 路徑，Next.js App Router 以 HTTP 動詞命名的 handler 標為路由
- **白箱測試生成與黑箱攻擊合成改為平行**：與審查／驗證階段相同以 thread pool 並行呼叫模型，輸出順序（test id、報告）維持確定；單一 finding／threat 失敗不再拖垮其他項目（live 模式仍大聲失敗）
- **威脅建模多批次平行化**：`AutomatedThreatModeler` 多批次符號審計改以 thread pool 並行呼叫模型，消除大型專案 Phase 4 串行瓶頸，維持輸出確定性
- **成本護欄 `max_model_calls`**（CLI `--max-model-calls`）：限制每次執行的真實模型呼叫數，並行下計數精確；用完時 hybrid 退回模擬並列為證據缺口（不會給 `READY_TO_SHIP`）、live 直接失敗
- **可調整的上限**：`max_concurrent_calls`（並行度）與 `max_files`（CLI `--max-files`，過去寫死 50）

### 修正
- **審查、去重與黑箱合成的確定性與精度**（PR #18）：去重改為遞移的 union-find，corroborator 清單排序，同嚴重度以 finding_id 決定平手，複數詞幹化不再弄壞 `classes`／`address`；符號比對優先完全同名、再退到後綴，沒指名符號的 finding 保持未解析而不是釘到該批第一個符號；finding id 依 reviewer agent 編號並去重，兩個 agent 共用同一 model alias 也不撞號；黑箱符號相關性改用整字比對（`username` 不再拉進 `get_user`），live 模式下攻擊程式碼指向非 base URL 主機時靜態拒絕；`render_symbols` 超過預算改為截斷而非整塊省略；報告遇到無法辨識的 `overall_status` 顯示 UNKNOWN 徽章，誤傳成字串的清單欄位顯示為一項而不被逐字元拆開
- **`pytest.fail` 資安突破誤判**：執行器 `_is_assertion` 納入 `pytest.fail()` 產生的 `Failed:` 訊息，黑箱突破如實標記為 `is_security_exploit_confirmed`，不再被誤判降級為 `INCONCLUSIVE`
- **LLM JSON 解析多層容錯**：`_clean_and_parse_json` 支援自然語言前後綴包裹、非正規/未閉合 code fence 與多區塊提取，大幅降低 live 模式因模型輸出格式偏差導致的 `invalid` 錯誤
- **安裝後無法執行**：wheel 先前未包含 `config/agents_config.yaml`／`threat_rules.yaml`，`pip install` 後的 `vibeharness` 一律以「Agent config not found」失敗（exit 5）；現在隨套件安裝。threat rules 缺失或損壞時改為記警告而非靜默略過
- **模型回傳 `null` 欄位導致整個 pipeline 崩潰**：測試產生器與攻擊腳本合成器遇到 `"title": null` 等非字串欄位時會丟 `ValidationError`；現在一律退回預設值。reviewer 欄位同樣容錯，只有標題與描述皆不可用的 finding 才捨棄
- **`from __future__` 匯入的生成測試一律 ERROR**：harness 標頭改插在 docstring／`__future__` 匯入之後
- **跨批次威脅未去重**：同一威脅（STRIDE 分類＋標題＋攻擊向量，正規化後相同）只保留一筆並取最高 severity，不再每批重複合成與執行同一個攻擊
- **離線 probe 會呼叫無必填參數的函式**：`main()`、`run_server()` 這類函式不再被 probe 執行（過去會觸發真實副作用或卡到逾時）
- **黑箱測試不再自動探測 `localhost:8000`**：`--base-url` 預設改為無；只有明確指定時才進入 Live HTTP 模式，避免攻擊腳本打到本機無關服務
- **白箱誤判**：生成測試以錯誤簽名呼叫目標（`TypeError` 且發生在測試模組本身）改判為 ERROR，不再算成目標缺陷而給出 NEEDS_FIXES
- **SARIF**：不再輸出 `"locations": null`；無法歸屬的 finding（`unknown`）不再產生假 URI；URI 以 git repo 根目錄為基準；規則 id 改為固定值、指紋對大小寫與標點不敏感；黑箱突破盡量帶上被攻擊符號的位置
- **Docker 沙盒**：容器內 `timeout` 兜底改用該次執行的預算（逐一重跑時為單測預算，而非整批預算）
- **交叉驗證**：接受字串形式的 index（`"0"`），拒絕布林值（`True` 過去會被當成 1）
- **`.gitignore` 完善**：補齊 `.venv/`、`*.sarif`、`report.json` 等快取與報告檔案

### 修正（第二輪驗證）
- **執行器誠實歸因**：沙盒 junit 報告損毀／無法解析時如實回報「report could not be parsed」，不再誤報成「no tests collected」；逐一重跑時的解析失敗同樣如實標記。目標模組 import 即崩潰（語法錯誤、缺失依賴）改為歸因給目標（"Target code is broken and was never exercised by this test"，附真實例外訊息），不再讓測試背黑鍋；測試自身的 import 錯誤仍歸責測試；一般失敗訊息優先取 pytest traceback 的 `E` 行
- **父目錄同名模組遮蔽目標**：沙盒 sys.path 改為目標目錄優先，父目錄同名模組不再遮蔽被測模組
- **驗證逐批隔離**：交叉驗證單一批次拋出非閘道例外時記 log 並以「無共識」處理該批，不再中止整個仲裁；閘道錯誤在 live 模式仍大聲失敗
- **威脅規則降級**：threat_rules.yaml 的 `stride_categories`／`owasp_api_top10` 結構錯誤（null、非字串、非 dict 項目）安全降級為無指引並記警告，不再丟 `AttributeError` 崩潰
- **SARIF 家目錄防護**：家目錄本身是 git repo（dotfiles）時，`sarif_root` 不再將家目錄當作 repo 根（改以 `os.path.samefile`＋大小寫正規化比較），避免所有 finding 誤掛到 dotfiles repo
- **LLM 回應 any-of 鍵驗證**：`generate()` 新增 `required_keys_any`，測試生成器要求 `tests` 或 `code` 至少其一，廢話回應不再靜默產出零測試
- **URL 防護正確解析 IPv6 與 userinfo**：`scenario_builder` 改用 `urlsplit().hostname`（`[::1]`、帶帳密的 URL 不再遮蔽 host），解析失敗一律 fail closed
- **崩潰時印出完整 traceback**：CLI 非預期例外不再只有 `type: message` 一行
- **fallback 威脅 id 不再跳號**：模型自帶 id 時不再消耗 fallback 計數器，THREAT-XX 編號連續
- **空測試閘門防誘餌**：巢狀且從未呼叫的 helper 內之 `assert` 不再算數（僅實際被呼叫的 helper 可滿足閘門）；移除未使用的 `top_level_test_functions`
- **非 Python 目標的揭露與指引**：偵測到 JS/TS 時列為證據缺口（沙盒只執行 Python，無動態驗證）；`import_instructions` 對非 .py 檔明確告知不可 import／執行，不再給出必敗的 importlib 指引
- **雜項**：報告的偵測語言清單排序輸出（確定性）；test-generator 自癒日誌以 finding id 標識（過去的整數索引與測試無關）；乾淨目標的證據缺口訊息改寫得更明確（列出哪些邊界未被驗證）

### 工程
- CI 新增 `package` job，`publish` 的 smoke test 也改為：建置 wheel、在 checkout 之外安裝並實際以 mock 模式跑一次稽核
- `pyproject.toml` 依賴上界與 `requirements.txt` 對齊（`pydantic<3`、`litellm<2`）
- 新增 `tests/test_quality_fixes.py`（每項修正皆有 regression test，且已確認在修正前會失敗）

### 工程（第二輪驗證）
- **lint 工具釘版**：CI lint job 改從 `requirements-dev.txt` 安裝（ruff==0.16.10、mypy==2.4.0），pre-commit ruff hook 對齊升級（v0.6.9 → v0.16.9）
- **requirements-dev.txt 補齊**：加入 `build` 與 `pytest-cov`（與 CI 一致）
- **threat_rules.yaml 註解**：標明哪些欄位是功能性的（會進 prompt）、哪些僅為文件
- CI 測試 job 加 coverage 總量門檻（`--cov-fail-under`）

### 工程（第三輪強化）
- **mypy 檢查加嚴**：`check_untyped_defs = true`（未加註解的函式本體也檢查型別），`core/sandbox.py` 改以 `sys.platform` 判斷讓 mypy 完成窄化，全套 0 錯誤
- **CI Actions 以 commit SHA 釘版**：checkout／setup-python／pypa publish action 全部改釘完整 SHA（保留 tag 註解），tag 被改寫不再影響 CI
- **依賴漏洞稽核**：新增 `audit` job，以 pip-audit 掃描 `requirements.lock` 的完整解析結果（每個 PR 都執行，含已知 CVE 的依賴升級會擋在合併前）
- **選配 PyPI 發布**：publish workflow 新增 `pypi-publish` job，以 Trusted Publishing（OIDC）發布 wheel／sdist；需設定 repo variable `ENABLE_PYPI_PUBLISH=true` 才啟用，未設定時跳過
- **覆蓋率門檻上調至 93%**：補上 reviewer ensemble 容錯、threat modeler 規則降級與 coverage 表解析的 regression tests（CI 209 passed、總覆蓋率 93.48%）

## [0.1.2] - 2026-10-03

深度審查後的正確性、誠實性與工程基礎建設總整理（PR #13、#14、#15、#16）。

### 修正
- **沙盒穩定性**：逾時殺掉程序樹後以有界等待排空管道，daemonize 出新 session 的孫行程不再能讓整個 run 無限掛死；逾時哨兵碼改為 124／執行失敗 125，與 SIGHUP／SIGINT 訊號死亡脫鉤
- **Exit code 語意分離**：新增 usage code 5（`--target` 不存在、config 缺失或 YAML 損壞、沙盒不可用、CLI 誤用、未預期崩潰）；exit 1 從此專屬 NEEDS_FIXES，CI 不會把 harness 錯誤誤讀成「目標有缺陷」；未知判定字串改為 fail closed（exit 3）
- **品質閘門誠實度**：黑箱攻擊測試「失敗但未分類為 exploit」現在計入 `blackbox_tests_failed` 並列為證據缺口（過去會被静默吞掉，閘門仍可給 READY_TO_SHIP）；無斷言空測試閘門不再被 `mock.assert_called_once()` 等假斷言騙過
- **防注入**：生成測試標頭的 LLM metadata 會剝除換行，無法再繞過 `check_test_code` 靜態檢查注入程式碼；fence 剝除支援 `python3`／`Python` 等語言標籤且不再殘留進程式碼
- **威脅建模覆蓋率**：目標符號改為分批送審（與白箱審查相同的 token 預算切分），大目標不再静默漏掉多數符號；各批威脅合併並對重複 id 重新編號
- **交叉驗證計數**：Confirmed 統計扣除同票保留（undecided）的發現，與共識摘要文字一致
- **Docker 沙盒強化**：harness 以 root 執行時容器改用 `nobody`；`/tmp` tmpfs 加 `noexec,nosuid`；容器內 `timeout` 兜底（host 端 `rm -f` 失敗也不會永續執行）；`custom_env` 過濾憑證類 key 與 `BASH_ENV`/`LD_PRELOAD` 等注入向量；僅改寫目標自身路徑，sibling 路徑保留原貌以利診斷
- **執行器**：JUnit 模組 regex 支援 ≥1000 個模組；容器回傳的壞 `time` 屬性不再炸解析；單模組批次逾時如實回報；逾時重跑受批次預算上限約束；部分 skip 的模組明確標註
- **其他**：reviewer 單批失敗不再丟棄其他批結果（live 模式仍大聲失敗）；未知 severity／STRIDE 分類改為記 log；伺服器健康探測加重試；非 UTF-8 目標檔優雅降級；PoC 含三反引號時自動加寬 fence；AST 擷取納入 `*args/**kwargs` 與類別裝飾器

### 工程
- **依賴鎖定**：新增 `requirements.lock`（`uv pip compile --universal --python-version 3.10`，含版本感知 marker，覆蓋 3.10–3.13）；`litellm`／`pydantic` 加上界；CI 與沙盒映像改用與 lock 一致的固定版本
- **靜態型別檢查**：mypy 進 CI（修正全部 28 處型別問題）；`requirements-dev.txt` 加入 mypy
- **CI 衛生**：`push` 僅觸發 master（修掉 PR 分支重複跑兩次）；`permissions: contents: read`；各 job 加 `timeout-minutes`；測試矩陣補 3.11／3.12（共 2 OS × 4 版本）；pip cache 以 lock 為 key
- 測試增至 123 項（含真實 Docker 容器沙盒測試）

## [0.1.1] - 2026-10-03

### 新增
- `--sarif <路徑>`：輸出 SARIF 2.1.0 報告供 GitHub Code Scanning 使用——白箱確認 findings 帶檔案/行號位置（依 `line_number` 或符號表解析），黑箱確認的資安突破列為 error 級結果
- 文件雙語化與 README 改版：新增 Mermaid 流程架構圖、各 Agent 分工表、`docs/configuration.md` 設定檔欄位完整參考（正體中文與英文對照：README.en.md、CHANGELOG.en.md、docs/configuration.en.md）

## [0.1.0] - 2026-10-03

首次發布。

### 新增
- 雙引擎檢測流程：白箱異構多模型交叉審查（Claude / Nemotron / ChatGPT / Gemini）與辯論式交叉驗證（非作者模型投票、共識比例計算、仲裁機制）
- 黑箱檢測：STRIDE / OWASP 威脅建模驅動的動態攻擊測試（BOLA、Mass Assignment、Injection 等）
- 沙盒執行環境：本機子程序與 Docker 容器（唯讀掛載、預設無網路、環境變數密鑰隔離、批次逾時後逐測試重跑）
- 審計報告：Markdown 與 JSON（`--format md|json`），含執行溯源（Execution Provenance）、模擬結果 `[SIMULATED]` 標示、證據缺口揭露
- CLI：`--version`、`--format`、`live` / `hybrid` / `mock` 三種模式，以及品質閘門 exit code（0 / 1 / 2 / 3 / 4）
- 模型容錯：`fallback_model` 支援、模型輸出畸形時優雅降級（不捏造結果）、無模型測試的威脅列為「Threats Not Tested」
- 打包與安裝：`pip install .` 後提供 `vibeharness` 指令，版本單一來源為 `core/__init__.py`

### 工程
- 98 個單元測試（含 Docker 容器沙箱測試，於 CI Linux runner 執行）、程式覆蓋率約 93%
- ruff 靜態檢查與 pre-commit 整合
- CI 矩陣：ubuntu / windows × Python 3.10 / 3.13，含 lint 與覆蓋率報告
- MIT 授權

[Unreleased]: https://github.com/chinchiang/MultiAgentGama/compare/v0.21.3...HEAD
[0.21.3]: https://github.com/chinchiang/MultiAgentGama/compare/v0.21.2...v0.21.3
[0.21.2]: https://github.com/chinchiang/MultiAgentGama/compare/v0.21.1...v0.21.2
[0.21.1]: https://github.com/chinchiang/MultiAgentGama/compare/v0.21.0...v0.21.1
[0.21.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.20.3...v0.21.0
[0.20.3]: https://github.com/chinchiang/MultiAgentGama/compare/v0.20.2...v0.20.3
[0.20.2]: https://github.com/chinchiang/MultiAgentGama/compare/v0.20.1...v0.20.2
[0.20.1]: https://github.com/chinchiang/MultiAgentGama/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.19.5...v0.20.0
[0.19.5]: https://github.com/chinchiang/MultiAgentGama/compare/v0.19.4...v0.19.5
[0.19.4]: https://github.com/chinchiang/MultiAgentGama/compare/v0.19.3...v0.19.4
[0.19.3]: https://github.com/chinchiang/MultiAgentGama/compare/v0.19.2...v0.19.3
[0.19.2]: https://github.com/chinchiang/MultiAgentGama/compare/v0.19.1...v0.19.2
[0.19.1]: https://github.com/chinchiang/MultiAgentGama/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.10.1...v0.11.0
[0.10.1]: https://github.com/chinchiang/MultiAgentGama/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/chinchiang/MultiAgentGama/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/chinchiang/MultiAgentGama/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/chinchiang/MultiAgentGama/compare/v0.1.2...v0.2.0
[0.1.2]: https://github.com/chinchiang/MultiAgentGama/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/chinchiang/MultiAgentGama/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/chinchiang/MultiAgentGama/releases/tag/v0.1.0
