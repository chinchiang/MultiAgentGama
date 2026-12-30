# red-on-base 與 check_reversions

[English](checks.en.md) ｜ 正體中文（臺灣）

[`CONTRIBUTING.md`](../CONTRIBUTING.md) 的「red-on-base」與「敏感度檢查」寫了這兩項檢查是做什麼的、什麼時候跑；這裡寫它們怎麼跑、結果怎麼讀。

## red-on-base

`scripts/check_new_tests_red_on_base.py`，也就是 `scripts/check_all.py` 的 `red_on_base` 步驟。

兩個指令都可以重複使用 `--guard NODEID`。只有預期整個函式在基底通過時才指定完整函式名稱。若參數化測試有混合結果，請逐一指定應通過的案例，例如 `--guard 'tests/test_calc.py::test_sum[zeros]'`，並在 PR 說明原因。保護測試仍會執行且必須通過。

未指定的通過案例會列為 `green` 或 `mixed`（部分案例通過），兩者都會阻擋。通過的保護測試另列為 `guard`，其餘失敗案例提供 `red` 回歸證據。略過、名稱拼錯、指定已失效或執行不完整均無法通過。不可同時使用 `--skip red_on_base`。

- 分支改了 `tests/` 底下 `test_*.py` 以外的檔案時，例如 `conftest.py`，基準也用分支那份檔案，那些結果標上 `[shared test files changed]` 並印出提示。
- 只改了 docstring 的測試不算改動，不會被選到，另起一行 `docstring-only:` 點名。
- 一個檔案在基準上收集失敗時，其他檔案照樣跑，失敗的檔案會被點名。
- 基準上的 pytest 超過 `--timeout` 秒（預設 1200）就停掉（POSIX 停它的行程群組，Windows 停整個行程樹），沒有結果的測試列成 `hang`，這一步回傳 2（無法比對），faulthandler 的輸出指出卡住的測試。

## check_reversions

`python scripts/check_reversions.py <檔案> <清單.json> [測試]`

- 它先在原始檔上跑一次測試（找不到或沒通過的測試，或用 node id 指定、卻沒讀到通過的測試，在改動任何東西之前就結束碼 2；測試參數夾著 pytest 選項或 `@檔案` 會被拒絕，讀不懂的輸出，例如目標的 `addopts = -qq`，也是結束碼 2）。
- 它再逐項把清單裡的修正改回去，用固定的 pytest 參數跑，列出每一項讓哪些測試變紅、每支失敗的那一行，以及被略過的測試（結果行、摘要與統計行只讀它自己這次執行的，測試裡面跑的 pytest 不算；pytest 以 `--force-short-summary` 跑，紅燈和結果行、統計行對不上時結束碼 2）。
- 最後從記憶體把檔案寫回去（工作目錄有未 commit 的改動時拒絕執行）。

## 正式盲測驗收（Blind trial）

1. 事前固定抽樣規則、獨立專案來源、題目與參考答案、初始分批、程式版本、模型及設定。封存未曝光的保留組與計畫，將計畫 SHA-256 交獨立稽核者保存。相同套件、衍生專案與共用範本歸在同一專案。不得挑選成功批次、重複檢定直到通過，或把診斷題加入分母。模型不得取得答案。
2. 計畫 JSON 含 `revision`（40 位 Git SHA）、`config_sha256`、`models`（三個不同的實際後端名稱，包含 `GLM-5.4`）、`cases`（題號對應 `project`、`truth`）和 `roots`（父批編號對應 `model`、有序題號陣列 `ids`）。五類 `functional`、`hardening`、`security`、`conflict`、`pass` 都須具備。除通過控制題外，每題每模型恰在一個同專案父批中。
3. 使用嚴格線上預檢與 8,192 tokens，保留去識別的原始呼叫、設定、逐票引文查核與結果。以獨立紀錄核對呼叫總數、推理設定、來源、無備援及跨輪回應識別碼。證據 JSON 含相同版本與設定摘要、`protocol_sha256`、`decisions`（題號對應 `breach`、`functional`、`hardening`、`pass` 或 `incomplete`）、`calls`（父批編號對應依序的 1 至 6 次嘗試）。每次含 `ids`、`backend`、`mode`（live）、`cache_hit`（false）、`response_id`（原識別碼 SHA-256）、`finish`（stop、length 或 invalid）及 `votes`（題號對應通過查核的 functional、hardening、security、conflict 或 unsure）。僅 stop 可計票，待修的無效引文不填票。逾時缺乏代理證明時整輪不得驗收。範例見 `tests/test_calibration.py`。
4. 於揭盲前固定模型輸出，揭盲評分後另存證據摘要。執行 `python scripts/check_calibration.py PLAN PLAN_SHA256 EVIDENCE EVIDENCE_SHA256`。輸出 JSON，0 通過、1 未達標、2 拒收。工具核對已整理的資料，無法證明蒐集者身分、底層權重、專案獨立或未漏記重試。摘要須由受信管道取得。
5. 非安全兩類判為突破算誤報。首批自然 length 後，同模型取回全部票才算復原。逐題與逐批另依專案彙總，專案任一誤報或任一未復原各算一次失敗。兩種尺度均須滿足單側 95% Clopper–Pearson 誤報上界低於 2%、復原下界至少 95%。零失敗時仍至少需 149 個獨立非安全專案與 59 個獨立自然截斷專案。假設專案獨立同分布，逐筆界限只作輔助。缺票、非全票降級、安全或衝突降級、控制題失敗及功能與強化互判皆阻擋通過。

### 候選專案資格審查

分組前執行 `python scripts/qualify_projects.py REGISTRY REGISTRY_SHA PINS PINS_SHA ARCHIVES OUTPUT`。沿用下方 CSV，每個指定版本準備一份 GitHub 封存檔 `PROJECT_GROUP.zip`。兩份輸入摘要均須獨立保存。PINS 以專案群組為鍵，值為 GitHub GraphQL 儲存庫紀錄，含 `nameWithOwner,isPrivate,isArchived,isDisabled,isTemplate,isFork,parent,templateRepository,licenseInfo{spdxId}` 與提交的 `object{oid tree{oid entries{name mode oid}}}`。範例見 `tests/test_qualify_projects.py`。
預設只檢查原始碼。請在可拋棄的 Linux 主機加上 `--execute PYTHON_IMAGE_ID NODE_IMAGE_ID`，指定受信任的本機沙箱映像 SHA-256 識別碼。每種執行環境均斷網整批重跑兩次，吻合的呼叫再各自單獨重跑兩次，不安裝相依套件。每個專案最多採用 80 個來自 Python 測試或有長度限制的 JavaScript、TypeScript 斷言的常值呼叫。須人工複核匯入、註解、測試前置設定、模擬物件與狀態。同一實作可能重複犯錯或偽造輸出。
Python 另支援 pytest 常值參數表前 40 列、反向相等與布林身分比較。兩種環境皆支援有大小限制的串列、字串鍵物件與真值測試，等值比較會檢查巢狀型別。JavaScript 支援匯入別名和嚴格斷言模組。TypeScript 使用 Node 型別轉換，從 .ts 檔案匯入的相對路徑若缺失，僅在本地 .ts 目標唯一時重試。Python 可讀取與套件模組同目錄或與模組同名的小型 JSON 資源。請檢查資源是否洩漏答案。相依套件須另行建入受信任的映像。缺少模組、檔案與執行錯誤仍記為缺口。
擷取範圍包括 Python 區域匯入、部分 unittest 比較、明確的 await、緊鄰的結果指派、跨行檢查與 Tape、Chai 常值斷言。重播支援特定設值呼叫、瀏覽器模擬值與 PATH 目錄連結下的空白執行檔。須與完整測試核對前置設定。Python 會正規化沿用字串等值比較的子類別，以及非浮點實數型別中能精確表示的安全範圍整數。
最多追蹤八筆連續指派中的結果別名與常值輸入。Python 呼叫識別碼保留具名引數順序。支援可附字串識別碼的 pytest.param 常值列、簡單的 should 與 assume 比較，以及最多 40 列、緊接單一比較的 test.each 或 it.each 常值表。CommonJS 的 disable 呼叫可重播同一物件緊鄰的 enable 與最多兩次陣列快照。須人工核對測試前置狀態與作用域。根套件自身匯入依匯出宣告或套件進入點解析。缺少 dist/index.js 時，若 tsdown 只宣告 src/index.ts，可採用該來源進行匯入。須另行確認建置結果等價。基準中同一位置的重複項目在樣本上限內保留原有筆數。
指定測試路徑的 test_kinds 分別統計具執行期特徵、僅編譯期檢查、不適用與未知的檔案。超過大小限制者列為未知。這是啟發式分類。JSX 與 TSX 只盤點檔案。使用統計前須核對未知項目、型別分類及未追蹤的狀態。候選斷言須經實跑確認。
支援單一斷言的常值迴圈與巢狀引數、最多三張參數不重名的 pytest 表格（共 40 組），以及最多五步公開成員、常值方法或索引存取。呼叫只在容器內執行。部分終端機模擬、色彩控制與代理變數常值納入呼叫識別碼。依前置設定分批重播，呼叫後還原狀態。須核對缺失的前置設定與匯入時的副作用。Python 工作區須同時明列 uv 來源、成員及封存檔內相符的套件。JavaScript 重播可解析唯一的本機無副檔名匯入，在容器內明確建構實例後讀取公開原型讀取器，並註冊明確匯入的本機語系與最多四個明列的外掛。請人工核對匯入順序及建置結果是否等價。
候選審查與保留組建立均排除本儲存庫及明列的同源上游或範本。審查也在擷取前排除登錄表內與自身釘選提交或原始碼樹相同的副本。仍需另查衍生專案、共同歷史及先前曝光紀錄。審查報告按呼叫列出預期答案衝突的成員識別碼及結果統計。衝突解除前整組不得提供參考答案。重播依明列的設定分批，包括部分環境變數變更、檔案攔截器、終端機替身、暫存檔與具名設定函式。測試目錄只提供已辨識的小型資料庫輸入。核准前須查核資源摘要、套件初始化、主題註冊及替身是否忠實重現原始測試。另可重播部分暫存專案設定、命名空間切換及明列的空白文件替身。Linux 重播將標有 needs_macos 或 needs_windows 的測試列為平台限定（platform_specific），不採用其答案。
審查將衝突群組標為 excluded_conflict，成員標為 conflicting_reference。無法重建的 make_exes 前置設定列為 unsupported_fixture。受限重播支援部分外部程序失敗、版本查詢、平台與環境變數、快取及文件中繼標籤。容器使用暫存 XDG 目錄。需要瀏覽器模擬時，請將 jsdom 與 css.escape 預裝在可信任映像的 /node_modules。檢查工作區別名、本機 JSON 輸入及替身行為，版本替代須另行記錄。支援固定命令清單及排除目前目錄的搜尋路徑。含數值運算函式庫的映像請設定 OPENBLAS_NUM_THREADS=1 及 OMP_NUM_THREADS=1，避免超出容器程序數上限。若調整重播映像，請用新映像重跑完整樣本，逐筆比對前次已驗證的答案。新增的答案可能掩蓋既有案例的退步。
Python 動態版本可用 `--versions JSON SHA256`，以專案群組為鍵，內容如 `{"name":"demo","commit":"<完整提交 SHA>","version":"1.2.3"}`。請獨立核實版本與摘要。重播建立套件中繼資料，支援 setuptools_scm（version_file 或 write_to）或 Hatch VCS（version-file）明列的單一套件內 version.py 或 _version.py，禁止覆寫原始碼。
Node 可解析本地工作區相依套件、套件版本匯入與宣告的 `@/*` 來源別名。若需重試 TypeScript 語法轉譯，可在映像內預裝受信任的 `/node_modules/typescript/lib/typescript.js`，並以 `VIBEHARNESS_QUALIFY_NODE_IMAGE` 指定映像識別碼執行選用回歸測試。請保存映像識別碼與相依鎖檔。替換版本的結果應註記為相容性驗證。
重跑時可加上 `--baseline REVIEW SHA256`，傳入相同專案識別碼的前次 review.json 與獨立保存的摘要。在每案 80 題限制內優先保留測試路徑、行號、函式、比較方式與輸入相符的項目，重新擷取期望值並實測。整批掛載失敗按來源重試，輸出無效按來源與函式重試，資源限制不變。
共用來源標記會列出相同程式檔的雙方，範圍為 512 至 256000 位元組的指定 Python 與 JS/TS 副檔名，排除常見測試及發行目錄。分組前須查明重複原因。此篩檢無法證明來源獨立性或授權。
限制新建輸出目錄的存取權限。回傳 0 表示完成報告，2 表示命令失敗。請檢查 review.json 中的排除原因與覆蓋缺口。只有四次吻合且該呼叫沒有相衝期望值的項目，才會在 references.json 暫列為通過。兩份檔案均不得傳給模型。納入前由兩名審查者確認權限、來源獨立性、過往曝光與標籤。結果分歧仍須查證。

### 跨批次資格複查與五類參考答案草稿

以受限制的本機目錄保存下列指令的 JSON 輸出，輸入摘要另行保存。兩種模式都不執行輸入程式碼，也不核准樣本。請勿把開發、合成或已曝光的樣本移入正式保留組。

補充重播僅供複核。先從可信管道取得計畫及紀錄的 SHA-256，再執行下列指令，每個批次依計畫順序各列一次 `--batch`。

`python scripts/replay_evidence.py PLAN PLAN_SHA RUNS RUNS_SHA --batch REGISTRY PINS ARCHIVES REPLAY LOG`

計畫包含原始摘要檔的雜湊陣列 `snapshots`、保留的斷言識別碼陣列 `withheld`，以及以斷言識別碼為鍵的 `scope`。各項釘選容器映像 `image`、設定摘要 `context`、原始碼及測試檔摘要 `source`、`test`。紀錄的 `plan` 綁定計畫雜湊，`runs` 依識別碼列出兩輪交替的 `batch`、`isolated`。每筆含 `mode`、`image`、`context`、具型別的結果雜湊 `value` 及 `evidence`。以證據雜湊為檔名，放在紀錄旁的 `evidence/`，內容為 `mode`、`image`、執行摘要 `run` 及依識別碼對應 `context` 與 `value` 的 `observations`。

`collect` 在批次失敗後仍逐條隔離重播。整理原始紀錄時使用 `batch_values`、`tenant_value` 或 `legacy_bytes`，另外保存原始紀錄及其摘要供稽核。指令核對封存樹、完整呼叫群組與標準化證據，無法證明執行來源或授權。成功僅回報 `pending_review`，不改寫參考答案。

`python scripts/review_replays.py --replay PLAN PLAN_SHA RUNS RUNS_SHA --batch REGISTRY PINS ARCHIVES REPLAY LOG --prepare DIR`

每輪各列一次 `--replay`，每個原始快照依序各列一次 `--batch`。工具重驗各輪，拒絕重複或保留的識別碼，建立新的私有目錄。請另存輸出的 packet.json SHA-256。`evidence/` 內的各專案檔即為執行證據。兩人分別使用 `reviewer-1/` 和 `reviewer-2/` 的空白表單，逐條核對釘選的來源、測試、前置設定與原始執行紀錄。原始紀錄另行保存。

跨輪次檢查時，每個隔離執行摘要只能對應一條斷言。即使多條斷言共用原生測試方法，也須分別執行。只有同一專案、同一映像的批次執行可涵蓋多個識別碼。同一次執行中，同一斷言的觀測紀錄必須一致。明確標記的平台模擬不得作為原生證據。核准證據須與複核封包、專案證據及執行摘要分開。

驗票時將 `--prepare DIR` 換成 `--confirm PACKET_SHA APPROVED_REGISTRY SHA REVIEWS SHA`。複核後的登錄表須通過樣本資格檢查，並保留原專案識別碼、儲存庫、提交及分組。不可用執行紀錄代替授權、曝光或獨立性證據。四份證據與兩份投票檔均以 SHA-256 為檔名，放在複核檔旁的 `evidence/`。沿用盲測複核格式，`cases` 填入證據包摘要，`registry` 填入複核後的登錄表摘要，標籤依證據包順序排列。將各份已填表單轉為投票紀錄，四項摘要依角色放入 `evidence`。兩人須獨立核准相同的標籤與證據，保管人另行查證身分與授權。驗票成功仍為 `formal=false`，正式盲測另須資格審查與封存。

`python scripts/prepare_calibration.py inventory --batch REGISTRY PINS ARCHIVES REPLAY LOG LOG_SHA [--history JSON SHA256]` 可重複指定已執行的批次。使用 `qualify_projects.py` 的登錄表、釘選檔、封存目錄、輸出目錄與標準輸出摘要檔。逐案核對重播證據，重建先前吻合的 Git 樹，跨批比較儲存庫、擁有者、套件名、提交、目錄樹、已填寫的家族及部分相同原始碼。歷史名稱為字串陣列，名稱比對只保留小寫英數字。每案列出一項優先行動及完整阻擋清單。相同名稱可能誤中，未命中也不能證明獨立、未曝光或取得授權。

`python scripts/prepare_calibration.py draft CONTRACTS SHA256 BATCH SHA256 ISOLATED SHA256` 讀取三份分開釘選的 JSON。契約以專案識別碼對應 `commit`（40 位小寫十六進位）與 `panel`。沿用下方 seal 的面板格式，將每題的 `truth` 和 `failure` 換成 `kind` 和 `quotes`。人工標註必要功能 `required`、額外防禦 `optional`、保護承諾 `protected` 或互相矛盾的宣告 `contradictory`，各附一段宣告原文，矛盾時附兩段不同原文。

兩份執行紀錄含契約檔摘要 `contracts`、`mode`（`batch` 或 `isolated`）、不同的執行紀錄摘要 `run` 及 `results`。每份結果以專案識別碼對應依題序排列的陣列，每題含測試文字 UTF-8 的 `test_sha256`、`status` 與 `failure`。兩次須一致。`pass` 的失敗文字須為空。`assertion` 須提供失敗文字，依上述契約順序產生 functional、hardening、security 或 conflict。逾時與環境錯誤不得填成斷言失敗。 原始紀錄須放在各紀錄檔旁的 `evidence/<run>`，包含相同的 contracts、mode、results，以及整數時間戳記 start 和 stop，結束時間須晚於開始時間。

輸出含私有答案與引文。工具檢查原文與證據結構，無法證明語意、執行紀錄真實性或來源獨立性。請另行比對原始紀錄、提交、測試及授權，再依下方流程複核與封存。草稿不可直接當作正式案例檔。

### 盲測自動化（Trial automation）

使用 `python scripts/calibration_trial.py` 加上下列子命令。每份輸入後緊接由獨立管道保存的 SHA-256。成功回傳 0，稽核未達標回傳 1，輸入或執行無效回傳 2。請在受限制的本機目錄保存紀錄，輸出目錄必須尚未存在。
使用 `controls OUTPUT` 執行五個內建對照案例各兩次，寫入 controls.json。這些標籤範例排除於正式封存之外。命令不執行外部提供的程式碼。
正式盲測請在 seal 加上 `--reviews MANIFEST SHA256`。私有清單的 registry 與 cases 分別為登錄表和答案檔摘要，projects 以所有保留組識別碼為鍵。每案提供 permission、exposure、independence、execution 四項證據摘要，以及 reviews 兩份審查紀錄的摘要陣列。檔案置於清單旁的 evidence/，以小寫 SHA-256 命名，不加副檔名。每份審查 JSON 含 reviewer、project、registry、cases、decision（approved）及按原題順序排列的 labels。摘要只能核對一致性，身分、權限、獨立性與證據內容須另行查證。
每份核准紀錄須另含 `evidence` 物件，將 permission、exposure、independence、execution 各自對應至專案項目的四份摘要。更換檔案或調換類別須重新核准。舊紀錄若缺少對照表，須重新複核後才能封存。
審查紀錄須保密，僅另送摘要給獲授權的操作人員。完成路由及快取控制查核後，使用 `--live --reviews-sha256 SHA256`。缺少或不符的摘要將阻止線上呼叫。未綁定複核摘要的稽核無法通過。

1. `cohort projects.csv PROJECTS_SHA` 檢查已審核清單。欄位順序為 `project_group,repository,commit_sha,upstream_family,template_family,license,data_use_approved,prior_exposure,domain,reviewer_1,reviewer_2,split,exclusion_reason`。使用 GitHub HTTPS 網址、40 位小寫提交雜湊、兩位不同審查者、yes 授權、no 曝光、空白排除原因，分組限 development、diagnostic、holdout。每一共同來源或共用範本只保留一個代表，無範本者用專案專屬代碼。工具無法代替授權查證與人工審查。
2. `seal projects.csv PROJECTS_SHA cases.json CASES_SHA sealed` 讀取私有 JSON。以 `revision`、`config_sha256`、`models`（後端名稱對應每批題數）和 `panels`（所有 holdout 代碼對應一個面板）組成。面板含 `source`、`declaration`、選填 `extension`（預設 .py，亦支援 .js、.ts、.jsx、.tsx、.mjs、.cjs）及 `items`。每題含 `name,goal,asset,attacker,boundary,test,failure,truth`，限 pass 的 failure 為空字串。預先實跑斷言並另存證明，人工去除答案提示。只交付 blind.json 與其摘要給執行者，隔離 protocol.json 與原始資料。
3. `run blind.json BLIND_SHA config.yaml CONFIG_SHA history.json HISTORY_SHA trial` 預設使用固定假回答演練，不執行目標或測試程式。明確設定檔只列三位 whitebox_verifier 代理，各模型指定不同的 calibration_backend、可用憑證環境變數與 8192 輸出上限，停用本機快取及備援。設定 retry_invalid_output 為 5，max_model_calls 為每專案上限。演練使用測試用環境變數。須取得授權並使用乾淨且相符的提交。先檢查各面板首批額度，再做三次額外預檢。摘要的呼叫、費用不含預檢，缺少價格或用量時費用為 null。
4. 歷史檔是歷次回應 ID 摘要的 JSON 陣列，確實沒有紀錄才用空陣列。依序執行，勿讓多輪共用相同的歷史快照。成功後封存更新的 history.json。若中止，請先比對代理端紀錄並將 attempts.jsonl 中的新識別碼摘要及漏記請求併入歷史，保留該輪失敗紀錄。演練與正式歷史分開。
5. `audit protocol.json PLAN_SHA blind.json BLIND_SHA history.json HISTORY_SHA trial/evidence.json EVIDENCE_SHA trial/attempts.jsonl LEDGER_SHA` 使用執行前的歷史檔，檢查題包、預檢、回應重播、逐批紀錄與最終有效票，套用前述門檻。收據保存提示與回答的摘要，查核原始引文仍需另存受控原文。演練證據一律拒收。範例見 `tests/test_calibration_trial.py`。

### 重播回歸驗收

根目錄 tsconfig.json 中的 `@/*`、`$lib/*` 必須只指向 `src/*` 或 `./src/*`，且基底網址須為預設值或目前目錄。解析範圍限於 src。Python 重播可載入已驗證的套件資源 `tldextract/.tld_set_snapshot` 供離線查詢網域後綴，並記錄摘要。
使用 setuptools.build_meta、含 setuptools_scm 表但缺少 project 表時，若 setup.cfg 的 metadata 未明列版本，`--versions` 可核對其中的套件名。版本仍須另外對照 Git 提交。Node 資源追蹤在既有限額內支援單行具名相對再匯出。小型 JavaScript 模組有具名函式匯出時，支援的首行本機 JSON require 會轉為 JSON 匯入。仍套用原有資源篩選。

針對 `getTimeoutMs`、`getConcurrencyLimit`、`getMaxRetries`、`getRetryDelayMs`，使用 `--contexts` 指定刪除變數的 `limit-unset` 或指定常值的 `limit-VALUE`。釘選測試的第一個敘述必須是斷言前一行的對應設定。僅可變更對應的 MCP_TIMEOUT、MCP_CONCURRENCY、MCP_MAX_RETRIES 或 MCP_RETRY_DELAY。衝突組必須整組提供。

把每次 `qualify_projects.py` 的標準輸出另存為 JSON 摘要，保留兩輪輸出目錄。獨立保存摘要的 SHA-256、工具提交、建置記錄與相依鎖檔。沿用原登錄表、來源及版本釘選，第二輪加上 `--baseline OLD/review.json SHA256`。
可搭配 `--execute` 指定 `--project-images JSON SHA256`，以專案群組對應兩個可信任映像識別碼的陣列（依序為 Python、Node）。未指定的專案使用預設映像。原生擴充須在隔離環境從相符的來源及鎖檔建置，放入可信任 Python 映像的 `/opt/replay-native/<commit>/<package>/`。僅在一般匯入找不到子模組時查找擴充。Python 診斷輸出不參與答案比對。
需要預先建置的 Node 檔案時，可加上 `--built-assets JSON SHA256`，各群組對應 `{"commit":"<commit>","files":{"dist/client.mjs":"<sha256>"}}`。檔案放在清單旁，以小寫 SHA-256 命名。限 dist 下的 js、mjs 或 cjs，每群組至多 16 個，每檔至多 2 MiB，合計至多 64 MiB。另核對建置來源，禁止覆寫封存檔。重播支援部分 CommonJS 設定、tsdown 套件版本注入、靜態相對匯入的 JSON 及固定 CPU 數量替身。仍須人工核對建置等效性。
Node 重播將一般標準輸出寫入導向診斷通道。可辨識特定的單次 pnpm 模擬、服務套件清單、PDF.js 函式庫旗標、代理程序建構及單次檔案變更。這些結果只驗證模擬條件下的個別斷言。遇到函式層級的 `pytest.mark.skipif(sys.platform != "win32", ...)`，Linux 重播標為 `platform_specific`。唯一例外是經語法及執行時程式碼核對、在非 None 分支直接回傳明確整數引數的函式，標為 `platform_scope=independent_return`。此結果不證明 Windows 相容性。
若受信任的 Node 映像含有 `/opt/replay-bundle/<commit>.json`，可列出至多 32 個專案內的 TypeScript 入口路徑（JSON 陣列）。使用映像內釘選的 esbuild 在隔離容器中將指定入口打包為記憶體內的 CommonJS，單檔輸出上限 8 MiB。另支援特定的前端路徑別名、Vite 掛載點、環境設定層及 Python 測試設定。請核對打包語意和相依版本，模擬的環境與服務不提供線上服務驗證。針對含有 `import.meta.url` 的本機 TypeScript 檔案，esbuild 在打包前代入各檔案在容器內的網址。
保留基準中尚未解決的 Node 呼叫衝突，避免個別補上環境設定時拆散同組斷言。
執行 `python scripts/check_replay.py REGISTRY OLD OLD_LOG OLD_SHA NEW NEW_LOG NEW_SHA`。OLD 和 NEW 是輸出目錄，LOG 是各次摘要檔。結束碼 0 表示無退步，1 表示遺失樹、斷言或既有答案，2 表示證據無效。逐筆結果記錄保留、退步、恢復、未採用、新增與遺失。只允許原本未通過、沒有衝突且能唯一配對的案例補上前置設定。既有答案須保留相同識別碼、資源及兩次批次與兩次獨立觀察。此檢查無法證明執行紀錄的來源，也不授予正式保留組資格。

要重播前置條件不同的衝突呼叫，請先逐條對照上游測試與設定，在獨立保存的 JSON 物件中將每個原始斷言識別碼對應至 `["測試檔 SHA-256","設定名稱"]`。可使用 `_CONTEXTS` 的具名設定或下述經驗證的前置設定。將同一份 `--contexts JSON SHA256` 傳給搭配 `--baseline`、`--execute` 的資格審查及後續比對。保留先前已通過的設定。資格審查從封存檔核對測試摘要，比對工具從新摘要及每筆記錄核對清單。原始呼叫與斷言識別碼維持不變。

對於 `scripts/replay_setup.py` 列出的目標，可用 `qualify_projects.setup_entry(archive, files, case, ordinal)[0]` 產生各筆清單項目。作業系統模擬的 ordinal 是擷取參數表的順序，從零開始，其他呼叫使用零。每筆綁定測試檔及以 `setup-` 開頭的輸入摘要。請提供整組呼叫。資格審查會從封存檔重新推導輸入，拒絕不符的設定。支援環境變數常值、Cookie 狀態、本機無障礙外掛、TypeScript 根目錄與原始碼別名、受限的 Markdown 匯入、Haps 設定、Django 測試設定、規則註冊及平台模擬。Bun 解析器只要呼叫匯入的 spawn 函式就會被拒絕，即使它已捕捉例外。佇列名稱檢查只讀取網址設定常值，不會執行設定檔。請使用具有對應相依套件的映像。模組缺失或執行期錯誤而無法執行的案例也可用前置設定重試。請保留設定及模擬環境紀錄供複核，吻合的結果仍屬暫定。

前置設定重播僅接受已辨識的目錄操作、環境變數、模型掃描、非同步工作階段與離線服務替身。自訂可等待物件由協程等候。重播會檢查已宣告的呼叫與重試序列，不會載入上游測試模組。轉檔僅使用固定的靜態 HTML、CSS 或文字，在各自的暫存目錄中執行。產物須為有界的一般檔案，並符合 JPEG 或 PDF 起訖標記。此檢查不判定視覺內容。

Python 相等比較會將有界 JSON 結構中絕對值小於 2^53 且值為整數的內建浮點數轉成整數。含小數部分或非有限的值仍列為未解。正規表示式比對物件僅可用於真假斷言。輸入及媒體模擬須有上游明示的替換設定與對應呼叫。媒體路徑僅接受暫存目錄中的 JPG 或 MP4 常值檔名，不執行實際上傳。

對指定的序列、持久映射及 JSON 容器，只投影有界的資料，且物件須與投影結果相等。結構比對只允許 cleanEnv 的五個固定、不可列舉的布林旗標。代理僅可讀取輸入已提供的單一公開欄位。儲存區重播核對套件名稱、建置入口、版本與測試寫入順序。IndexedDB 使用隔離的記憶體替身。元件類別名稱限明示 happy-dom 的測試。VAT 查詢與編輯器設定只使用核准的本地替身。

對本機儲存、登錄表、外部服務及設定檔的重播，僅從已釘選的測試擷取支援的常值與操作順序。測試程式不會進入容器。瀏覽器文字節點需在映像內提供 jsdom。模擬可見性、平台、環境變數、快取或 API 回應時，須在複核紀錄列出替代範圍。設定表的各列必須產生相同布林結果才能共用一條斷言。TypeScript 的 ~ 別名只接受設定檔明列的單一來源目錄對應。結構比對允許巢狀的無原型字典，仍拒絕隱藏屬性和自訂序列化。讀取 URL 主機名稱使用原生存取器。

每個專案先固定一組映像及前置設定，再重跑整組。比對原始斷言識別碼、輸入摘要、批次與獨立觀測。缺票、未完成的前置設定或仍有衝突的群組均保留待審。
#### 複核者的環境檢查


Django 服務重播須在既有離線限制內使用拋棄式映像。PostgreSQL 只經由 `/tmp/service` 的本機通訊端連線，以非超級使用者 `replay` 存取 `postgres` 資料庫。Redis 必須為空，且只監聽容器內回環介面的 6379 埠。每個容器均啟動全新服務，禁止連接現有資料庫。結構描述設定只重建有限的建立與重新命名步驟，未驗證遷移及完整租戶生命週期。RDS 前置設定須核對已釘選的本機 Moto 模擬。請一併保存服務設定、實際動作與映像摘要供複核。

完整租戶生命週期須另外驗證。先複核並釘選上游程式與測試，再於無外網的拋棄式容器內逐一執行。每次先遷移共用結構描述，再由租戶模型建立結構描述並套用遷移。記錄複製後的資料、序列、權限及失敗時的清理結果。需要建立角色的測試須單獨隔離。至少在兩個全新資料庫核對原始斷言、整個測試結果及跳過次數。不得沿用前一條測試留下的結構描述。

音訊產物需保留輸入、模型權重及相依套件的來源與摘要。從空目錄開始，核對頻譜的維度及有限值，再解析新產生的 PDF，檢查頁數與標題。脈衝訊號、替代載入器或預先提供的分段只供元件診斷。原生測試與元件診斷均須獨立封存，不得直接匯入正式參考答案。


#### 重播群組與平台範圍

僅支援 CPU 的輪檔需保存原始套件版本、官方索引網址及 SHA-256。分別比對公開版本安全公告與實際 CPU 建置的執行結果。請在乾淨的虛擬環境記錄生效的套件。安全修補回補須保留原始公告、原始碼與修補檔雜湊、上游回歸結果及建置輪檔摘要。本機回補不會改變上游版本的公告狀態。
每組必須完整提供。若同一設定下有不同答案，或任一成員的兩次批次與兩次隔離觀測未全部吻合，整組仍保留衝突。只重播選定前置條件，重複參數列可只取代表案例。Promptfoo 的路由及追蹤測試在容器內取用上游處理函式與生命週期方法，模擬資料儲存、接收器及部分評估工作。這些結果僅供複核，完整整合測試及保留組資格仍須另行驗證。

對於原本為 `disagreement` 的呼叫，也可用同一份清單補上前置條件。同一呼叫識別碼的成員須全部列入，既有通過的設定不得改寫。同組預期值相同但部分重播失敗時，整組標為 `incomplete_context`。外部命令僅在容器內模擬。Azure 套件查詢按順序核對命令及引數。Netplan 的網路狀態、原生代理程式的啟動結果、Docker 憑證路徑與瀏覽器環境皆屬測試替身。模組匯入測試僅額外掛載指定的小型資料模組，並記錄檔案摘要。
`timeout-win32` 限定已標為 Windows 的單一空值引數呼叫，原始碼必須只依空值及平台選擇整數常值或直接回傳引數，且執行時核對函式程式碼。結果保留 `platform_scope` 並加註 `platform_simulation: win32`。此紀錄只能用來複核分支邏輯，不能當成 Windows 原生執行證據。

針對標為 `platform_specific` 的案例，`--contexts` 可釘選 AnyIO 的 `windows-path`、MkDocs 的 `windows-uri`、Watchfiles 的 `windows-split` 及 Typer 的 `windows-app`、`mac-app`、`windows-start`、`windows-select`、`windows-missing`、`mac-open`。重播會核對模組、平台條件及呼叫形式。啟動命令以替身核對引數與等待行為，不會執行命令。成功案例必須保留 `platform_simulation` 的 `win32` 或 `darwin` 標記，原生平台仍須另行驗證。

cmd2 的 `unsupported_fixture` 可釘選 `wildcard-bin` 或 `removed-cwd`。工具核對測試及輔助函式結構，在容器內以實際目錄測試字面名稱 `bin*` 與 `bin?`，或在工作目錄刪除後測試空白項目與相對路徑。每次重播的兩個變體都須符合預期，仍以原斷言計數。

遇到 Python 版本條件時，搭配 `--execute` 指定 `--python-alternates JSON SHA256`。每個受影響的專案群組只對應一筆設定，例如 `{"primary":[3,12],"version":[3,13],"image":"sha256:<64 lowercase hex digits>"}`。掛載專案前先離線量測兩個映像的版本。只有上游唯一明確的版本條件要求略過主要映像且允許替代映像，才能切換。授權限制仍有效，一般執行失敗不觸發切換。依釘選摘要核對選用映像及批次、隔離重播的版本。同一映像摘要跨輪不得宣稱不同的 Python 版本。

Linux 重播亦辨識直接使用 `pytest.mark.skipif(platform.system() != "Windows", ...)` 與 `unittest.skipUnless(sys.platform.startswith("win"), ...)` 的 Windows 條件。直接回傳的例外規則相同，仍需另行取得平台證據。

比對指令加上 `--backlog` 可追蹤基準中所有未取得參考答案的斷言，包含複核範圍外的衝突。每筆列出新舊識別碼、測試位置、判定及執行結果。衝突成員即使個別吻合也只計一次，群組依專案及呼叫識別碼計數。剩餘數包含遺失案例，扣除已恢復案例。既有答案退步及新增案例另查全量比對結果。每筆的 “previous_execution” 記錄基準執行結果，“execution_changes” 彙整有新執行結果且原因改變的筆數。

重播比對通過後仍可能有保留未決的斷言。將參考答案用於獨立評估前，請核對待辦清單與平台模擬標記。

離線重播如需更換編譯器或套件，使用 `--project-images` 釘選專案映像，並重新核對全部既有識別碼。隨執行紀錄保留複核過的相依鎖檔、完整性檢查、稽核報告及映像摘要。TypeScript 涵蓋檢查使用已驗證的封存路徑與映像內的編譯器解析獨立專案設定，只核對檔案清單，未執行型別檢查。SDK 別名只讀取指定的樹內連結宣告，不跟隨檔案系統連結。Vue 靜態圖示範本只供模組載入。提供者回呼經專案的包裝函式執行。連線替身限上游測試明列的情境。這些結果無法證明真實服務連線或畫面呈現行為。

#### 正式重播排除規則

1. 開跑前獨立釘選舊摘要與範圍檔。用 `--scope JSON SHA256` 指定範圍，檔案只含 `baseline`（OLD_SHA）、`assertions`（不重複、尚未驗證且無衝突的基準斷言識別碼）及 `reviewers`（不重複的授權複核者識別碼）。空名冊僅能分類。
2. 核對釘選的測試原始碼，以及在未掛載專案的釘選映像中量得的 Python 版本。只有上游明列的 `pytest.mark.skipif` 以 `<` 或 `>=` 比較 Python 主、次版本（例如 `sys.version_info < (3, 13)`），且唯一版本條件確實要求略過，才能列為 `pending_review`。正式排除須維持原斷言識別碼且無觀測值。缺少憑證列為 `pending_access`。缺少相依套件、執行錯誤、服務不可用、版本未核實及結果分歧都保持待處理。衝突另行隔離。
3. 每條須由兩位獨立且身分已核實的人員複核，審核紀錄載明來源位置、條件、映像、實測版本與到期日。在工具外驗證身分與釘選值，雜湊僅能核對檔案完整性。用 `--reviews JSON SHA256` 匯入核准紀錄，只含 `scope`（範圍檔摘要）、`after`（NEW_SHA）及 `decisions`（以基準斷言識別碼為鍵）。各決定只含 `reason`（`python_version`）、`reviewers`（名冊中兩個不同的識別碼）及 `expires`（YYYY-MM-DD，UTC 當日即失效）。逾期、環境變動、證據無效或發生回歸均不得採認。應在相容版本重測，證據變動須重新複核。
4. 分列 `scope.counts`。正式排除的 `excluded` 在全量統計仍屬 `withheld`，保留原分母，不產生參考答案、票數或保留組資格。零回歸仍可能有未結案項目。錄製的 HTTP 回應與測試宣告的模擬物件只驗證離線路徑。
