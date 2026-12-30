# 設定檔參考（agents_config.yaml）

[English](configuration.en.md) ｜ 正體中文（臺灣）

本文完整說明 `vibeharness/config/agents_config.yaml` 的每一個欄位：語義、預設值與實際生效範圍（以程式碼行為為準）。
離線候選重播的 `--contexts` 可為衝突、分歧、特定平台及參數化路徑指定前置條件。設定格式與模擬限制見[檢查指南](checks.md)。
`prepare_calibration.py` 只讀取命令列指定的私有資料，不讀取模型設定。格式見[檢查指南](checks.md)。
離線雙人複核請使用 `review_replays.py`，輸入及證據與模型設定分開保存。詳見[檢查指南](checks.md)。
正式盲測核准紀錄須包含 `evidence` 對照表，封存前請參閱[盲測檢查](checks.md)。
離線重播以 `--versions` 讀取釘選的 SCM 版本，並以 `--contexts` 指定受限的測試環境設定。
離線重播會讀取根目錄 tsconfig.json 內特定的來源別名。詳見[檢查指南](checks.md)。


設定檔分三大區段：**`global`**（執行與沙盒參數）、**`models`**（模型提供者定義）、**`agents`**（各 Agent 的模型路由）。找不到設定檔或 YAML 損壞會直接報錯（`ConfigError`，CLI 以 exit code 5 中止）；`--config` 指向目錄、無法讀取或二進位檔，最上層不是 mapping，`global`／`models`／`agents` 區段不是 mapping，或 `models.<alias>`／`agents.<id>` 項目不是 mapping，也一樣，不會用讀錯的設定執行。空的 `global:` 區段代表使用 global 的預設值；各區段不會與內建設定合併，所以沒有 `agents`／`models` 的檔案就沒有審查者（證據缺口）。harness 不認得的鍵（例如拼錯的 `max_filez`）沒有作用，啟動時會印出警告。`models.<alias>.api_key_env`、`aws_profile_name` 與 `aws_region_name` 必須是非空字串或 null（`ConfigError`，exit 5）。數值必須是有限的：任何數值鍵寫成 YAML 的 `.nan`／`.inf` 都是 `ConfigError`（exit 5）。函式庫呼叫端的 `Overrides`（`max_files` ≥ 1、`max_model_calls` ≥ 0、`mutation_max_mutants` ≥ 1，都是整數）也依同樣的規則驗證。

要用哪個設定檔的優先序：`--config <路徑>` ＞ 目前目錄的 `./vibeharness.yaml` ＞ `./.vibeharness.yaml` ＞ 套件內的 `vibeharness/config/agents_config.yaml`；CLI 啟動時會在 stderr 印出採用的設定檔與來源（報告的 Config 欄位也記錄路徑）。探索到的檔案與 `--config` 一樣受驗證，損壞即 exit 5；此外，探索到的檔案若是符號連結（不論是否懸空）、非一般檔案（例如 FIFO）或超過 `1,000,000` bytes（`DEFAULT_MAX_FILE_BYTES`），也會在讀取時以 `ConfigError`（exit 5）拒絕。`vibeharness --init-config [PATH]` 把套件內的預設設定複製到 PATH（預設 `./vibeharness.yaml`）後以 exit 0 結束，已存在的檔案不覆寫（exit 5），除非加上 `--force`；目標是符號連結（不論是否懸空）、目錄或其他不是一般檔案的東西時，即使加上 `--force` 也拒絕（exit 5）。**資安**：在不受信任的 checkout 裡執行時，該 checkout 的 `vibeharness.yaml` 會被自動載入，所以自動發現的檔案（不是以 `--config` 指定的）不得設定安全敏感的鍵；設定了就以 exit 5 拒絕，並說明信任該檔案時請以 `--config` 指定，若是較舊或較新版本寫出的覆本則以 `--init-config <PATH> --force` 重新產生。除非與套件內建預設相同（或為 null），以下都會被拒絕：`global` 的可執行檔路徑（`docker_bin`、`node_bin` 等任何 `*_bin`）、`docker_*`、`node_*`、`sandbox_provider`／`sandbox_node_provider`（允許 `local_subprocess` 與 `docker`）、`cache_dir`（預先放好的快取會被當成 live 回答）與 `trust_boundary_docs`（#431）；每個模型的 `api_base`、`base_url`、`model`、`fallback_model`、`api_key_env`（都必須與內建設定的同一別名相同，或是先前版本內建設定的同一別名值，所以舊版 `--init-config` 寫出的覆本照樣可用；內建設定沒有的新別名也會被拒絕，agent 仍可改指到其他內建別名，但不能新增 `whitebox_reviewer_*` agent，也不能自訂其 `name` 或 `focus`）、`aws_*`、`extra_params`，以及任何像端點或憑證的鍵。花費與資源相關的設定只能調緊或維持內建值：`execution_mode` 只能是 `hybrid`（內建值）或 `mock`，`mutation_testing` 不得設為 `true`、`mutation_min_score` 不得低於內建值，`sandbox_memory_mb` 不得設為 `0`（停用記憶體上限）或高於內建值，且 `max_model_calls`、`max_concurrent_calls`、`max_output_tokens`（含每個模型的）、`retry_invalid_output`、`max_retries`、`max_files`、`max_file_bytes`、`timeout_seconds`、`sandbox_timeout_seconds`、`per_test_timeout_seconds`、`mutation_max_mutants`、`mutation_max_copy_mb` 的實際值都不能高於內建設定（自動發現的檔案整份取代內建設定，省略或 `null` 即 harness 預設值；內建的 `max_model_calls` 是 `null`，不限制，所以任何值都可以）。自動發現的檔案以 `include`／`exclude` 實際排除了目標檔案時（除非由 CLI `--include`／`--exclude` 覆蓋），會記為證據缺口（判定最多為 `INCONCLUSIVE`，絕不是 `READY_TO_SHIP`）；其他設定仍可由自動發現的檔案改變，所以不受信任的 checkout 請明確指定 `--config`。相對路徑的 `*_bin`（例如 `./node`）即使以 `--config` 指定也會印出警告：它相對於目前目錄解析，請用絕對路徑或 PATH 上的名稱。GitHub Action 一律會帶 `--config`（`extra-args` 沒指定時用套件內建的設定）。

CLI 啟動時可用 `--config <路徑>` 改用其他設定檔、`--mode` 覆蓋 `execution_mode`（優先序：CLI `--mode` ＞ `global.execution_mode` ＞ 預設 `hybrid`）；`--max-files`、`--max-model-calls` 同樣覆蓋對應的 `global` 欄位。

若無法在 `RUNNER_TEMP` 建立私有摘要目錄，或摘要判定與 CLI 結束碼矛盾，即使設定 `fail-on: never`，Action 仍回報 ERROR（結束碼 5）。

---

## `global` 區段

| 欄位 | 預設值 | 說明 |
| :--- | :--- | :--- |
| `execution_mode` | `"hybrid"` | `live`／`hybrid`／`mock` 三選一，行為見下方表格；其他值啟動即報錯。離線 Python 探針會略過同步函式傳回的未啟動同步或非同步產生器 |
| `timeout_seconds` | `180` | 單次 LLM 請求的逾時（秒），傳給 litellm；須為 ≥ 1 的數字（啟動時驗證，否則 `ConfigError`）。`null` 等同預設 180（絕不會以不限時呼叫 litellm）；`0` 或負數是 `ConfigError` |
| `max_retries` | `2` | litellm 層級的重試次數（同一主模型重試；全部失敗後才會嘗試 `fallback_model` 一次）；須為 ≥ 0 的整數，`null` 等同預設 2 |
| `max_output_tokens` | `16384` | 單次模型回應的 token 上限；`models.<alias>.max_output_tokens` 可個別覆蓋；須為 ≥ 1 的整數，`null` 等同預設 16384 |
| `max_model_calls` | `null`（不限） | 成本護欄：每次執行最多幾次真實模型呼叫（同一次呼叫內 litellm 的重試與 `fallback_model` 不另計）。用完後 `hybrid` 改走模擬引擎、列為證據缺口（判定不會是 `READY_TO_SHIP`）；`live` 直接擲出 `LLMGatewayError`（exit 4）。須為非負整數，`0` 等同不限 |
| `max_concurrent_calls` | `6` | 每個 Agent 階段（審查、驗證、白箱測試生成、威脅建模、黑箱攻擊合成、強化建議分類）同時進行的模型呼叫上限；設 `1` 即完全循序。須為非負整數；`0`／`null` 維持 6，負數、bool 或非整數是 `ConfigError`（exit 5） |
| `max_file_bytes` | `1000000` | 單一原始碼檔案的大小上限（bytes），超過的檔案不分析並列入證據缺口（minified bundle、產生碼）。只在本機做 VH-AI-007 密鑰掃描的設定類檔案（`.env`、YAML、JSON、TOML、`Dockerfile`、Terraform 等；每次最多 200 個）也受同一上限約束，超過的同樣列為證據缺口。須為非負整數，`0`／`null` 等同預設 |
| `include` | `[]` | 單一 glob 字串或 glob 清單，只分析相對於 `--target` 的路徑或檔名符合其一的檔案（例如 `["src/*"]`）；空清單＝全部。在本機做密鑰掃描的設定類檔案，以及計入證據缺口的不支援語言檔案，也依同樣的篩選。CLI `--include` 會整個覆蓋此清單；若來自自動發現的設定檔且實際排除了檔案（未由 `--config` 或 CLI `--include` 指定），記為證據缺口；空字串或非字串的項目是 `ConfigError`（exit 5） |
| `exclude` | `[]` | 單一 glob 字串或 glob 清單，符合其一的檔案不分析（例如 `["tests/*", "vendor/*", "*.min.js"]`；exclude 的 `vendor` 或 `vendor/` 也匹配整個目錄）；以 `--config` 或 CLI `--exclude` 明確排除的檔案不算證據缺口，自動發現的設定檔實際排除的檔案則算證據缺口。CLI `--exclude` 會整個覆蓋；空字串或非字串的項目是 `ConfigError`（exit 5） |
| `python_paths` | `[]` | 產生的 Python 測試額外放上 `sys.path` 的目錄，相對於目標（單一檔案目標時是它所在的目錄），例如 `["src"]`（#374）。排在目標目錄與其上層目錄之後、依清單順序，在 pytest 的 `prepend` 模式會加入的目錄之前（兩邊都有的目錄只插入一次）；本機與 docker 沙盒以及突變批次都適用，JS/TS 測試不適用。值是非空、非絕對路徑的字串清單，以 `/` 或 `\` 分隔；兩項指向同一個目錄、不是清單或有非字串的項目都是 `ConfigError`（exit 5）。稽核開始前，某一項就是目標目錄本身、在目標目錄之外（`..`、指向外面的 symlink、另一個磁碟）、落在本機沙盒與突變測試的目標副本會略過的地方（路徑上有 `SKIPPED_DIRS`、以 `.` 開頭的目錄或 symlink；用 docker 時也拒絕，同一份設定的結果一致）、不是存在的目錄，或和前面某一項是同一個目錄（以 `os.path.samefile` 判斷，所以不分大小寫的檔案系統上 `app` 與 `APP` 算同一個），也以 exit 5 結束。與 `include`／`exclude`／`max_files` 無關；探索到的設定檔可以設；列出的目錄也納入「與測試執行器同名的模組」檢查。已知限制：同一個模組既能經由列出的目錄、也能從目標目錄匯入時（`backend.db` 與 `app.backend.db`），會載入兩次，各有一份模組狀態 |
| `trust_boundary_docs` | `["SECURITY.md"]` | 目標宣告信任邊界的文件，相對於目標的檔案路徑（#431，`docs/adr/0003-attacker-model-check-before-a-breach.md`）。威脅建模與強化建議分類以不可信內容讀它們，每份每次呼叫最多 4,000 token：放得下的整份放入，更長的每次呼叫送出與那次呼叫的威脅或程式碼相符的段落（依 `#` 標題切段；#437，`docs/adr/0004-declaration-passages-per-threat.md`），報告列出放入過的段落；威脅建模只用來寫出每個威脅假設的攻擊者；hardening 票可以引用它們的完整內容。不存在、讀不了或要經過符號連結或 Windows junction 才讀得到的略過並寫進報告；`[]` 或 `null` 表示不讀。絕對路徑、跑出目標的路徑或重複列出同一個檔案是 `ConfigError`（exit 5）。安全敏感：探索到的設定檔只能沿用內建值 長文件每次有 4,000 個 token，點名條文的優先階段最多用 1,000 個。後續 BM25 排序仍可選入其他點名條文，並為符合的英文資安詞補上繁體中文詞。 |
| `cache_dir` | `null`（關閉） | 回應快取目錄（不存在會建立）：可用的 live 回應以模型、設定（含端點：`api_base`、`aws_region_name`、`aws_profile_name`、`api_key_env`）與提示為 key 存成 JSON，之後相同的提示直接取用，不呼叫供應商、不扣 `max_model_calls`；報告「執行來源 ／ Execution Provenance」標為「真實（回應快取） ／ live (response cache)」。CLI `--cache-dir` 會覆蓋。CLI `--cache-only` 只從此快取（或 `--cache-dir`）取用、絕不呼叫供應商，也不重問；快取沒有的呼叫列為證據缺口（`hybrid` 改走模擬，`live` 以 exit 4 中止），沒有快取目錄時 `--cache-only` 是 exit 5；`mock` 模式不讀快取，`--cache-only` 沒有作用，CLI 會印出警告後照常執行。`--estimate` 搭配 `--cache-only` 時最大呼叫數不乘重問次數（不會重問）。目錄內是模型原始回應（可能引用待審程式碼），請比照報告保管。目錄位於目標之內，或在 GitHub Actions 上位於 `GITHUB_WORKSPACE` 之內時以 exit 5 拒絕：那裡的檔案可能來自受稽核的程式碼，會被當成線上回答使用（Actions 上請用 `${{ runner.temp }}`）。回應快取項目的 JSON 巢狀深度超過解碼器上限時，視為快取未命中。使用 `--cache-only` 時，閘道不會向供應商發出請求。 |
| `tiered_verification` | `false` | 限明確指定的設定檔啟用。每筆白箱發現先問依 ID 排序的前兩位合格驗證者。兩位都確認且支持票已超過全部合格票數一半才提前停止，其餘情形繼續詢問。費用預估採完整陣容，黑箱分類仍詢問全部合格驗證者。 |
| `retry_invalid_output` | `1` | 模型回應無法使用（非 JSON、缺欄位、空回應）時再問幾次（提示會說明上次的問題）才記為 `invalid`；每次重問都是真實呼叫、計入 `max_model_calls`，報告「執行來源 ／ Execution Provenance」以「無法使用，已重問 ／ unusable, re-asked」列出。`null` 等同未設定（用預設值），`0` 關閉；須為 0–5 的整數。Markdown 模擬提示與 JSON 摘要只計算最終輸出。重新詢問的中間紀錄仍保留在呼叫紀錄與用量統計中。白箱審查多個符號時，若輸出因長度上限截斷且剩餘重試次數至少兩次，改成兩個半批各送一次，每次都計入呼叫上限。 |
| `max_files` | `50` | 每次分析的原始碼檔案上限，超出的檔案列入證據缺口（判定不會是 `READY_TO_SHIP`）。須為非負整數，`0`／`null` 等同預設；負數或非整數啟動即報 `ConfigError`（exit 5） |
| `sandbox_provider` | `"local_subprocess"` | `local_subprocess`（本機子程序，**非安全邊界**）或 `docker`（一次性隔離容器；容器寫進執行目錄的單一檔案以 `--ulimit fsize` 限制在 64 MiB、不留 daemon 端日誌（`--log-driver none`），主機上 docker CLI 寫出的 stdout／stderr 也各以 64 MiB 為上限，超過時移除容器、該批次歸為無法正常執行）；`null` 同省略（`local_subprocess`）；其他值啟動即報錯 |
| `docker_image` | `"vibeharness-sandbox:latest"` | docker 沙盒映像，需預裝 `pytest`、`pytest-cov` 與目標的相依套件（由 `docker/sandbox.Dockerfile` 建置的映像另附 `requests` 與 `hypothesis`）。執行映像不含 pip，自訂相依套件請用 `installer` 階段建置（見 README）。`docker_*` 鍵只在有沙盒使用 docker（`sandbox_provider` 或 `sandbox_node_provider`）時才於啟動時驗證，`docker_image` 只在 `sandbox_provider` 是 `docker` 時、`docker_node_image` 只在 Node 沙盒用 `docker` 時才檢查；每個 `docker_*` 鍵設為 `null` 都保留預設值，空字串或格式錯誤才是 `ConfigError`（exit 5） |
| `docker_bin` | `"docker"` | Docker 沙盒執行的 docker CLI（PATH 上的名稱或絕對路徑）；`./docker` 這類相對路徑會印出警告，自動發現的設定檔不得設定它 |
| `docker_network` | `"none"` | 容器網路模式；`none` 全斷網。黑箱測試要打執行中的服務時需放行（例如 Linux 上的 `host`），但會降低隔離程度 |
| `docker_memory` | `"1g"` | 容器記憶體上限；須為 Docker 的記憶體字串（數字加上可省略的 `b`／`k`／`m`／`g`／`t` 單位，也接受 `kb`／`kib` 這類寫法，例如 `512m`、`1GiB`），其他值是 `ConfigError` |
| `docker_cpus` | `"2"` | 容器 CPU 上限；須為正數（字串或數字），否則是 `ConfigError` |
| `docker_pids_limit` | `256` | 容器程序數上限；≥ -1 的整數。`null` 與 `0` 都維持 256（Docker 會把 `--pids-limit 0` 當成不限制）；只有明確的 `-1` 才是不限制 |
| `sandbox_memory_mb` | `2048` | 僅 `local_subprocess`：Linux 會執行位址空間限制，macOS 僅嘗試設定，Windows 無此限制。POSIX 資源上限設定失敗時會記錄警告。POSIX 上為 pytest 要求 `RLIMIT_AS`，另加 CPU 時間上限（批次預算 + 10 秒）；不論此值為何，子程序寫出的單一檔案一律以 `RLIMIT_FSIZE` 限制在 64 MiB（超過的寫入得到 `OSError: [Errno 27]`，歸為無法正常執行而非缺陷）。`null` 維持 2048；只有明確的 `0` 才關閉，而且只關閉記憶體上限（CPU 時間與單檔大小上限仍在）。Node 沙盒不套 `RLIMIT_AS`（V8 啟動會失敗），改以 `--max-old-space-size=<值>` 封頂堆積、保留 CPU 上限。不是安全邊界，只是擋住失控的記憶體與 CPU 消耗；`docker` provider 改用 `docker_memory`／`docker_cpus` |
| `sandbox_max_copy_mb` | `200` | 僅 `local_subprocess`（Python 或 Node 沙盒）：每次本機沙盒執行所用的工作目錄暫存複本的大小上限（MiB，非負整數；`null`／`0` 維持 200，負數或非整數是 `ConfigError`；自動發現的設定檔只能調低，#351）。稽核開始前依突變測試複本的規則估計大小（略過 `SKIPPED_DIRS`、點開頭的目錄、位元組碼與指向目錄的符號連結）。超過上限時在任何模型呼叫之前以 exit 5 結束：請調高上限，或改用 `--sandbox docker`。略過的目錄不在副本裡，測試讀取它們會找不到 |
| `node_bin` | `"node"` | 執行 JS/TS 測試的 Node 可執行檔（名稱或路徑）；第一次需要時才偵測，需 ≥ 20（`.ts` 需 ≥ 22.6 的型別剝除）。找不到或版本過舊時 JS/TS 測試列為 ERROR 並寫入證據缺口，不會在啟動時失敗。白箱 JS/TS 行涵蓋率（`js_line_coverage_pct`）需 ≥ 20.11 或 ≥ 21.3（門檻是一起傳入的 `--disable-warning`；lcov 報告器本身 20.10／21.2 起就有），Node ≥ 22.5 另加 `--test-coverage-include`／`--test-coverage-exclude` 篩選，更舊時測試照跑、涵蓋率為 N/A；不需要額外設定 |
| `sandbox_node_provider` | `null` | JS/TS 測試的沙盒：`null` 跟隨 `sandbox_provider`；可單獨設 `local_subprocess`（本機 Node）或 `docker`（Node 容器，用映像檔自帶的 Node，主機不需要 node）。其他值在啟動時即報錯（exit 5） |
| `docker_node_image` | `"vibeharness-sandbox-node:latest"` | Node 容器映像（`docker/sandbox-node.Dockerfile`，node:22-slim）；容器內設 `NODE_PATH=/work/<目標>/node_modules`（供 CommonJS 使用），且目標 `node_modules` 為實體目錄時另唯讀掛載至 `/sandbox/node_modules` 供 ESM 解析 |
| `sandbox_timeout_seconds` | `120` | 單批 pytest 的總逾時（秒），逾時會終止整個程序樹／移除容器。JS/TS 模組依序每 10 個一批，每批各有一份這個預算（每個模組在各自的 `node --test` 程序中，用這一批剩下的預算執行；Node 每個模組都要付一次啟動成本，所以預算隨模組數成長）。`null`／`0` 維持 120；負數或非整數是 `ConfigError`（exit 5） |
| `per_test_timeout_seconds` | `30` | 批次（Python 或 JS/TS）逾時後改為逐測重跑時，單一測試的逾時（秒），總時間仍受批次預算限制；也是 `mutation_timeout_seconds` 的預設值。`null`／`0` 維持 30；負數或非整數是 `ConfigError`（exit 5） |
| `mutation_testing` | `false` | 突變測試總開關（預設關閉）；CLI `--mutation`／`--no-mutation` 優先於此值。只支援 Python，完全離線、不呼叫模型。只有批次結束碼為零、回報的模組與預期完全一致，且每個模組都有案例並全數通過，才算存活。 |
| `mutation_max_mutants` | `20` | 單次執行的變異體上限（≥ 1；`null` 維持 20）；超過的略過並列為證據缺口。CLI `--mutation-max-mutants` 可覆蓋 |
| `mutation_timeout_seconds` | 同 `per_test_timeout_seconds` | 每個變異體那一批沙盒的逾時（秒）；逾時視為殺死。`null`／`0` 跟隨 `per_test_timeout_seconds`（內建設定檔為 `null`）；負數或非整數是 `ConfigError`（exit 5） |
| `mutation_min_score` | `70` | 分數（百分比，0–100）低於此值就列為證據缺口，不會造成 `NEEDS_FIXES`；`null` 維持 70，範圍外是 `ConfigError`（exit 5） |
| `mutation_max_copy_mb` | `200` | 工作目錄暫存複本的大小上限（MiB，非負整數；`null`／`0` 維持 200，負數或非整數是 `ConfigError`）；工作目錄即目標目錄，單一檔案目標則是它所在的整個目錄（所以特別容易碰到）。複製前先依複本相同的規則估計大小：略過與符號擷取相同的目錄（`SKIPPED_DIRS`、點開頭）、位元組碼與指向目錄的符號連結。超過上限就不跑任何變異體，突變測試沒有結論，列為證據缺口 |

### `execution_mode` 行為

| 值 | 行為 |
| :--- | :--- |
| `live` | 只呼叫真實模型。缺金鑰、模型定義缺 `api_key_env`、或呼叫失敗，立即擲出 `LLMGatewayError`（CLI 以 exit code 4 中止） |
| `hybrid`（預設） | 有金鑰就走真實 API；缺金鑰或呼叫失敗退回模擬引擎，並在報告的「執行來源 ／ Execution Provenance」標示 |
| `mock` | 全部使用模擬引擎（離線體驗工作流用；模擬輸出與目標程式碼無關，品質門禁不會給 `READY_TO_SHIP`） |

---

各執行模式都只把確實失敗的黑箱測試列為分類失敗。重新詢問的中間回覆會計入用量，邏輯呼叫次數依最終結果計算。

## `models` 區段

每個**鍵**是一個 `model_alias`（供 `agents` 區段的 `model_alias` 指向），每個別名可設：

| 欄位 | 必要 | 說明 |
| :--- | :--- | :--- |
| `model` | ✅ | [litellm model string](https://docs.litellm.ai/docs/providers)，例如 `"claude-sonnet-5-5"`、`"zai/glm-5.3"`、`"gemini/gemini-3.8-flash"`。建議用帶版本的 id 而非會漂移的別名（例如用 `deepseek/deepseek-v4-pro` 而非 `deepseek-chat`），供應商端換模型時才會反映在報告上。缺少或為空字串時啟動即 `ConfigError`（exit 5）；前後空白會被去掉（`fallback_model` 也一樣） |
| `api_key_env` | live 模式必填 | 存放 API 金鑰的環境變數名稱；金鑰會明確傳給 litellm，因此即使 litellm 預設的環境變數名與 `api_key_env` 不同也能驗證。缺此欄位時 live 呼叫會擲出 `LLMGatewayError` |
| `fallback_model` | 選填 | 主模型在 `max_retries` 次重試後仍失敗時，改試這個 litellm model string **一次**；報告會記錄實際使用的模型。須為非空字串或 `null`，否則啟動即 `ConfigError`（exit 5） 同一備援模型對每筆發現最多有一張獨立票；快取命中沿用原回答的模型身分。同一驗證者別名若在不同批次由兩個模型回答，品質閘門會計入兩者。 |
| `api_base` | 選填 | 自訂 API 端點（例如自架的 OpenAI 相容閘道 `https://llm-gateway.example.com/v1`，或本機 Ollama 的 `http://localhost:11434`）。**必須是 `https://`**（`base_url` 不會被讀取，寫了啟動即 `ConfigError`，請改用 `api_base`）；`http://` 只允許迴路位址（`localhost`／`127.0.0.1`／`::1`），其他一律在啟動時報 `ConfigError`（exit 5）。目標原始碼會送往這些端點，因此只接受明確允許的端點（OWASP LLM04:2026 供應鏈） |
| `aws_profile_name`／`aws_region_name` | 選填 | 以 AWS 憑證鏈驗證的模型（例如 `bedrock/...`）改用這兩欄取代 `api_key_env`：使用指定的 AWS profile（含 SSO）與區域；設定 profile 即視為具備 live 憑證。`aws_region_name` 只有與 `aws_profile_name` 一起設定時才會傳給 litellm（單獨設定時除了列入快取 key 之外不起作用） |
| `price_per_million_input`／`price_per_million_output` | 選填 | 每百萬 token 的價格（美元，非負數）；兩者都設定時 `--estimate` 會算出該模型的估計花費，否則只列 token 數。程式本身不會用它控管成本（請用 `max_model_calls`） 備援呼叫依實際回答模型與相符端點設定的單價計費。費率缺漏或不一致時，該次費用記為未知。 |
| `extra_params` | 選填 | 原封不動傳給 litellm 的額外參數（mapping），例如 `{thinking: {type: disabled}}`、`{reasoning_effort: low}`，用來讓推理模型不要把輸出額度全花在思考；非 mapping 啟動即 `ConfigError`。保留鍵不可放進來（啟動即 `ConfigError`，exit 5）：端點與憑證 `api_base`、`base_url`、`api_key`、`api_version`、`custom_llm_provider`、`aws_*`（`aws_profile_name`、`aws_region_name`、`aws_access_key_id`、`aws_secret_access_key`、`aws_session_token`、`aws_bedrock_runtime_endpoint`、`aws_role_name`、`aws_web_identity_token`），以及 harness 自己設定的 `model`、`messages`、`timeout`、`request_timeout`、`num_retries`、`max_retries`、`fallbacks`、`stream`；否則就能繞過 `api_base` 的 https 檢查，把待審程式碼送到任意主機。輸出 token 上限 `max_tokens`、`max_completion_tokens`、`max_output_tokens` 也不行（會覆蓋 `max_output_tokens`，讓 `--estimate` 與快取 key 看錯上限）。litellm 的罐頭回應鍵 `mock_response`、`mock_tool_calls`、`mock_timeout`、`mock_delay` 也不行（完全不連網就回傳假答案，模擬的輸出會被記成 live 證據），`ssl_verify` 也不行（關掉 TLS 驗證會讓 https 檢查失去意義）。其他會改變目的地或憑證的 litellm 參數同樣保留：別名寫法（`apikey`、`token`）、路由（`model_list`、`deployment_id`、`engine`、`organization`、`use_litellm_proxy`、`custom_endpoint`、`sagemaker_base_url`、`deployment_url`）、可能覆寫 Authorization 的標頭（`extra_headers`、`headers`、`provider_specific_header`）、自備的用戶端（`client`、`shared_session`），以及雲端憑證與專案（`azure_ad_token`、`azure_ad_token_provider`、`azure_*`、`tenant_id`、`client_id`、`client_secret`、`vertex_project`、`vertex_location`、`vertex_credentials`、`vertex_ai_*`、`watsonx_*`、`project_id`、`account_id`、`oci_*`、`gigachat_*`、其餘的 `aws_*`）、驗證方式的開關 `use_xai_oauth`、`use_psc_endpoint_format`、`use_bearer_for_custom_base`，以及 litellm 的內部掛鉤 `logger_fn`、`litellm_logging_obj`、`proxy_server_request`、`_litellm_internal_model_credentials`；litellm 的記錄／callback 參數也保留，因為它們會把完整的提示與回答（即待審程式碼）轉送給第三方觀測服務：`callbacks`、`success_callback`、`failure_callback`、`_async_success_callback` 等任何名稱含 `callback` 的鍵、`metadata`／`litellm_metadata`／`litellm_params`（litellm 會從其中讀取同一組 callback 參數，例如 `metadata.langfuse_host`）、`litellm_trusted_callback_vars`、`verbose`、`litellm_request_debug`；會改寫請求或改送其他模型的 `prompt_id`、`prompt_variables`、`prompt_version`、`prompt_environment`、`litellm_system_prompt`、`model_alias_map`、`custom_prompt_dict`、`context_window_fallback_dict`、`routing_strategy`、`retry_policy`、`retry_strategy`、`force_timeout`、`client_side_timeout`、`azure`、`data_residency` 也一樣。任何以 `aws_`、`azure_`、`vertex_`、`oci_`、`watsonx_`、`gigachat_`，或觀測服務整合的 `langfuse_`、`langsmith_`、`gcs_`、`s3_`、`dd_`、`datadog_`、`helicone_`、`lunary_`、`humanloop_`、`arize_`、`posthog_`、`braintrust_`、`slack_`、`newrelic_`、`wandb_`、`otel_`、`signoz_` 等開頭，或以 `_` 分隔的名稱片段含 `api_key`／`apikey`、`key`（`signoz_ingestion_key`、`public_key` 等；只指名快取項目的 `cache_key`，例如 `prompt_cache_key`，可以使用）、`token`（`access_token`、`api_token`、`id_token` 等）、`secret`、`password`、`credential(s)`、`endpoint`、`url`、`api_base`、`base_url`、`proxy`、`header(s)`、`webhook`、`host`、`bucket` 的鍵也一律拒絕；只改價格的成本覆寫（名稱片段含 `cost`，例如 `input_cost_per_token`、`output_cost_per_token`、`cache_read_input_token_cost`）不改變目的地，可以使用。端點請用 `api_base`，逾時與重試用 `global.timeout_seconds`／`max_retries`，輸出上限用 `max_output_tokens` |
| `max_output_tokens` | 選填 | 覆蓋 `global.max_output_tokens`（`null` 等同未設定，沿用全域值）。會思考的模型（GLM、DeepSeek、Gemini 3）的思考 token 也算在此上限內；太小時回應會是空的或被截斷，報告會標示「output truncated at the max_output_tokens limit」 |
| `send_temperature` | 選填 | `true`（預設）或 `false`；其他值（包括 `null`）在啟動時就是 `ConfigError`（exit 5）；設成 `false` 又在 `extra_params` 設了 `temperature`（會把它加回去）也是。設成 `false` 時，這個別名的呼叫不帶 `temperature`，主模型與 `fallback_model` 都一樣，正式執行與 `--check-models` 也一樣，代理的 `temperature` 對這個別名不生效：有些模型拒絕這個參數（`claude-sonnet-5-5`，以及 Bedrock 上的 Haiku 5.5，回答「`temperature` is deprecated for this model」），而 litellm 的 `drop_params` 不知道。回應快取會把這類請求和送出 `temperature` 的分開；`true` 或沒設時快取鍵不變。不算安全敏感鍵，所以自動發現的 `vibeharness.yaml` 可以設。內建的 `claude` 別名設為 `false` |
| `provider` | 選填 | **僅供標註，程式不讀取**（實際路由完全由 litellm model string 決定） |

內建別名與預設值：

| 別名 | model | api_key_env | fallback_model |
| :--- | :--- | :--- | :--- |
| `claude` | `claude-sonnet-5-5` (`send_temperature: false`) | `ANTHROPIC_API_KEY` | `claude-haiku-4-5-20251001` |
| `glm` | `zai/glm-5.3`（智譜 AI／Z.AI，litellm 的 `zai/` provider） | `ZAI_API_KEY` | `zai/glm-5.3-flash` |
| `deepseek` | `deepseek/deepseek-v4-pro` | `DEEPSEEK_API_KEY` | `deepseek/deepseek-v4-flash` |
| `gemini` | `gemini/gemini-3.8-flash` | `GEMINI_API_KEY` | `gemini/gemini-3.5-flash` |

> 註：`gemini-2.5-flash` 已不再供新申請的 Google API 金鑰使用，請使用 3.x 版本。
>
> 資料處理：目標原始碼會送往每個被 agent 指到的供應商（送出前已移除隱形 Unicode 字元，寫死的密鑰也已遮蔽為 `<REDACTED:kind>`），請只設定資料保留條款可接受的供應商。報告中每筆呼叫紀錄都帶有 `prompt_sha256`（system＋user 提示詞的 SHA-256），稽核時可把判定對回確切的輸入，而報告本身不必保存程式碼。
>
> 網路：litellm 匯入時預設會以 HTTPS 從 GitHub 抓取模型價格表，連 `mock` 與 `--estimate` 也一樣。VibeHarness 在匯入 litellm 前設定 `LITELLM_LOCAL_MODEL_COST_MAP=True`（只在環境變數尚未設定時），改用 litellm 套件內附的價格表，因此 `mock` 與 `--estimate` 完全不連網；要讓 litellm 抓最新價格表，請自行設定 `LITELLM_LOCAL_MODEL_COST_MAP=False`。

---

## `agents` 區段

每個**鍵**是一個 `agent_id`，可設：

| 欄位 | 預設值 | 說明 |
| :--- | :--- | :--- |
| `model_alias` | 無（解析為 `unconfigured`） | 指向 `models` 區段的別名；**這是實際生效的模型路由欄位**。省略、`null` 或 `unconfigured` 時沒有模型也沒有金鑰：`hybrid` 以模擬引擎執行該 agent，`live` 擲出 `LLMGatewayError`；指向 `models` 區段不存在的別名（打錯字）在啟動時就是 `ConfigError`（exit 5） |
| `temperature` | `0.2` | 取樣溫度（驗證投票類的 agent 建議 `0.0`）；須為 0–2 的數字（啟動時驗證）；`null` 同省略（`0.2`）。送出時帶 litellm 的 `drop_params=True`，不支援它（或只接受固定值）的模型會直接丟掉這個參數，而不是讓呼叫失敗 |
| `name` | — | `whitebox_reviewer_*`：審查者名稱，用於其提示詞與報告（「Identified by ...」；自動發現的設定檔不得改成內建值以外的內容）；其他 agent 僅供說明 |
| `focus` | — | `whitebox_reviewer_*`：審查焦點，**會放進該審查者的提示詞**（預設為「General correctness and security defects」；自動發現的設定檔不得改成內建值以外的內容） |
| `role` | — | 說明性欄位，程式不讀取 |

### 實際生效範圍（重要）

- **白箱審查者由設定檔決定**：所有以 `whitebox_reviewer_` 為前綴的條目都是審查者，各自使用自己的 `name`、`model_alias`、`temperature` 與 `focus`；**新增或刪除條目即改變審查陣容**。發現編號以模型別名前三碼為前綴（`WB-CLA-01`、`WB-DEE-01`、`WB-GLM-01`、`WB-GEM-01`）。審查者可選擇性回傳 `owasp_mapping`（例如 `LLM01:2026`、`API1:2023`），報告會標在該發現旁。若完全沒有 `whitebox_reviewer_*` 條目，白箱審查會跳過並列為證據缺口（判定不會是 `READY_TO_SHIP`）。
- 供應商診斷訊息會遮蔽標為 `api_key` 的無引號金鑰與額度識別碼。線上傳輸失敗時隱藏原始例外追蹤。
- 黑箱分類預設依驗證者的輸出上限分批，上限不超過 8,192 tokens 時每批最多 5 題，否則最多 15 題。各批共用整次執行的額度。分類先保留各批首答額度，餘額只夠一次時重問失敗批次，不再拆半。兩半都失敗時，最後重問聚焦契約與影響，不重算已回報的值。宣告衝突可用該題的兩個編號指向完整文件中的原文。非空的衝突編號即使與依據標籤不符或無效，仍否決降級。降級仍需逐字引文，分類提示要求否定攻擊者權限時引用對應的邊界宣告。估算計入重複上下文，每次分類預設估計輸出 4,000 tokens，以模型上限封頂，重試可能超支時會警告。已排除安全影響和宣告衝突且攻擊者假設不成立時，違反明訂的功能契約優先判為功能失敗。黑箱分類遇到無效的多筆回答，重試額度至少兩次時拆半。設定 `retry_invalid_output: 4` 或 `5` 時，至少三題且僅一半無效時，若該半批至少兩題且額度足夠，會再拆該半批，其他情況各無效半批可再問一次，仍受 `max_model_calls` 限制。至少三題的分類批次設為重試四或五次時，若只有一半無效，最後重問會要求從零重新編號並聚焦安全影響。設定五次時，同一首批的末段子批次共用一次額外重問，限輸出無效且整體額度足夠時使用。明確指定的設定檔可用 `models.<alias>.classification_batch_size` 限制每批 1 至 5 題。同一別名下的 `classification_tokens_per_test` 可設為正整數，以滿批題數估算輸出，仍以輸出上限封頂，不改變請求限制。文件明訂接受的輸入，只有測試要求拒絕時，不能單憑該要求判定功能違約或宣告衝突。設定重試四或五次且有全域上限時，扣除首答後至少剩四次，或批次超過兩批且至少剩三次，先分配各批首次拆半的額度，再處理更深的重試。優先補問缺票較多的批次，最後重查引文。首次分類與補票可用完整的證據編號，綁定題目及文件內容。重查時亦可用短編號。省略引文時以 `quote_ref` 指向同題、同文件路徑的原文行，須附理由並通過逐字查核。嚴格線上分類停用 SDK 重試，逾時和 HTTP 401、403、429、502、503、504 不切換備援。授權錯誤會中止。逾時或暫時性服務錯誤可在原額度內重試一次。`Retry-After` 格式不符或超過 30 秒時，以及未復原時，均保留證據缺口。明確指定的模型設定可用 `classification_concurrency` 限制同一別名的分類並行數，`classification_p95_tokens_per_test` 以每題預估用量限制計畫與實際批次大小，將輸出上限除以此值後向下取整，至少一題。兩者皆須為正整數。嚴格代理校準 `calibration_backend` 限線上模式，禁止備援及本機快取。預檢與實際呼叫均要求略過快取，依代理中繼資料核對 `x-litellm-model-name` 完全一致、`x-litellm-cache-hit` 為 false，且同一閘道的回應識別碼不得重複。`LLMGateway.snapshot_transport_log()` 列出可觀測的轉接器請求及已知費用，不含本機快取命中及供應商內部重試。設為五次且仍有額度時，拆批後即使兩半都失敗，也能用剩餘的第五次重試向原模型補問缺票。保留已完成的票及無效呼叫紀錄，捨棄截斷片段。批次若已完整取得票數，包含單題及拆批復原後，且仍有重試額度，可重查一次引文，限全體投功能失敗且恰有一份攻擊者邊界引文無效。只有原模型通過查核的功能票能更正該票。只讀快取時略過重查。預設額度 1 不拆半。分類器比對威脅所稱的資產與信任邊界，功能票未達共識而保留突破時列出票數。若有獨立驗證者以 `basis: conflict` 指出與該測試相關的宣告相互矛盾，優先保留突破並顯示衝突原因，不受其他強化票數影響。須附理由與兩段不同的可查證引文，缺證時標記為未核實並保留否決。五次重試且至少兩位驗證者時，首答 JSON 完整且僅漏一題，可保留不重複的有效票，只補漏題並保留無效紀錄。單題示例使用索引 0，提示區分原值和契約另訂的轉換。單題截斷或正常結束但格式錯誤時，以附序號的精簡指令重問，捨棄截斷片段。明確設定檔可指定 `models.<alias>.classification_recovery_effort: low`，限 `extra_params.reasoning_effort` 為 `medium` 或 `high` 且無備援。單題連續兩次失敗後、最後一次重試、拆批單題失敗後或末段單題與單題補票時使用，不增加額度。有限額度且可重試至少四次時，若延後拆批的全是同一模型至少兩個截斷三題批次，先各保留兩次。餘額大於零但不足每批再拆兩次時，依原順序每批加一格改問三個單題，直到額度分完。這可能增加實際用量，首批與最壞呼叫上限維持不變。
- 白箱驗證只在有反證時投 `reject`，判斷所需的契約、相依程式或量測資料缺漏時投 `unsure`。支援原生結構化輸出的模型可在明確指定的設定檔設 `models.<alias>.verifier_json_schema: true`（預設關閉）。只對白箱驗證要求 JSON Schema，主模型與備援都須支援，不能同時設定 `extra_params.response_format`。本機仍逐項驗票。
- 原始碼與回報根因均指向同一整除後無條件加一算式時，不同 OWASP 標籤分開保留，並以 `related_finding_ids` 關聯。關聯不增加票數。
- **交叉驗證者是動態的**：系統依代理 ID 排序 `whitebox_verifier_*` 條目，再依模型別名解析出的模型分組。每組保留第一個驗證者，其餘條目會被略過並記錄警告。計票時，每個實際回應的模型對每筆發現最多一票；多個驗證者若由同一備援模型回答，合計仍最多一票。每筆發現只由「沒有回報它」的模型投票（模型不評審自己的發現）；其他模型也回報過同一缺陷（去重合併時記錄）則算一票確認。若無須派發驗證批次，且至少有一筆非模擬發現、每筆非模擬發現都有獨立佐證，即可套用仲裁。若已派發批次卻未收到任何有效的 confirm 或 reject，發現仍是未經驗證的假設（已確認數顯示 N/A）。當設定了至少兩個不同的審查模型時，若設定的獨立驗證模型少於兩個，或存在非模擬的審查發現但未完成有效交叉驗證（全為 `unsure` 或無法使用），品質閘門會記錄 `NO_CROSS_VERIFICATION` 證據缺口（判定最多為 `INCONCLUSIVE`，不會是 `READY_TO_SHIP`）。
- 其餘 agent（測試生成、威脅建模、攻擊場景合成）由程式以固定 `agent_id` 呼叫，設定檔控制其模型與溫度。 Python 靜態檢查不採計常數或元組斷言、直接返回、拋出例外或 pytest 略過後的不可達敘述、常數為假的分支，以及遭捕捉後未重新拋出的斷言。JS／TS 單靠 `assert.ok(true)` 或 `if (false)` 下的 throw 也不算。檢查涵蓋常見寫法，無法證明測試有效。
- **驗證者也替黑箱失敗分類**：每個本來會算資安突破的黑箱失敗，交給 `whitebox_verifier_*` 中排除 `blackbox_test_synthesizer` 與 `blackbox_threat_modeler` 所用模型的驗證者，投 `defect`／`functional`／`hardening`／`unsure`。`hardening` 票要寫出依據（`never_promised` 或 `attacker_model`），並從目標程式碼檔或 `trust_boundary_docs` 的文件引用至少 20 個非空白字元、附上那個檔案的路徑；空白正規化後找不到逐字相同的引文，那張票算 `unsure`（#431）。被問到的驗證者過半數投 `hardening`，才記為強化建議（`NEEDS_FIXES`，不是 `BLOCKED_CRITICAL_RISK`；`docs/adr/0001-hardening-recommendations-stop-at-needs-fixes.md`）。所以改掉攻擊合成的 `model_alias`，會改變由哪些驗證者分類。威脅落在底線上時（STRIDE 分類是權限提升、資訊外洩或仿冒，或 `owasp_mapping`／`atlas_mapping`／標題指向注入、存取控制失效或 ADR 0001 列出的其他高危類別，不分大小寫；#231），只有被問到的驗證者至少 2 位、全數以 `attacker_model` 投 `hardening` 且引文都通過時才降級；可問的驗證者少於 2 位時不送去分類，維持資安突破（`docs/adr/0003-attacker-model-check-before-a-breach.md`）。分類呼叫算進 `max_model_calls`；`--estimate` 為每位分類的驗證者列一列情境呼叫：威脅數 × `failed_share`（0.3，攻擊測試以自己的斷言失敗的比例）支失敗，驗證者少於 2 位時再乘上 `off_floor_share`（0.5，失敗中不在底線上的比例），每次依驗證者的有效批次大小分配（預設上限為 5 或 15 支）（#234、#431）。 STRIDE 類別缺漏或無法辨識時仍以 Tampering 顯示，降級時套用嚴格底線。合併重複威脅時保留此限制。EoP、Privilege Escalation 和 Info Disclosure 會對應到標準類別。

### 現行 agent 一覽

| agent_id | 預設 `model_alias` | `temperature` | 職責 |
| :--- | :--- | :--- | :--- |
| `whitebox_reviewer_claude` | claude | 0.2 | 邏輯與狀態：深度邏輯邊界、未處理例外、狀態不一致、隱藏的 null／型別錯誤 |
| `whitebox_reviewer_deepseek` | deepseek | 0.1 | 安全與防禦：輸入清洗、注入（SQL／命令／路徑）、防禦性檢查、資源耗盡、不安全的並行 |
| `whitebox_reviewer_glm` | glm | 0.2 | 規格與契約：API 簽章遵守、業務規格一致性、契約違反、授權檢查（BOLA／BFLA） |
| `whitebox_reviewer_gemini` | gemini | 0.2 | AI 整合與供應鏈：呼叫模型的程式碼對照 OWASP Top 10 for LLM Applications 2026（LLM01–LLM10），以及寫死的憑證與未鎖版的相依套件 |
| `whitebox_verifier_claude`／`_deepseek`／`_glm`／`_gemini` | 各自同名模型 | 0.0 | 對非自家模型回報的發現投票：confirm／reject／unsure；排除威脅與測試的作者模型後，也對黑箱失敗投 defect／functional／hardening／unsure |
| `whitebox_test_generator` | deepseek | 0.3 | 針對確認缺陷生成可執行 pytest 測試 |
| `blackbox_threat_modeler` | claude | 0.2 | STRIDE、OWASP API 與（AI 整合型目標的）OWASP LLM 威脅建模 |
| `blackbox_test_synthesizer` | deepseek | 0.2 | 威脅場景轉黑箱攻擊腳本（BOLA、注入、限流、提示詞注入） |

---

## 常見設定範例

### 只有一組 API 金鑰（全部指向同一模型）

手上只有 Gemini 金鑰時，把 `agents` 區段中所有 `model_alias` 改成 `gemini` 即可跑 live 模式：

```yaml
agents:
  whitebox_reviewer_claude:
    model_alias: "gemini"      # 原為 claude
  whitebox_reviewer_deepseek:
    model_alias: "gemini"      # 原為 deepseek
  whitebox_reviewer_glm:
    model_alias: "gemini"      # 原為 glm
  whitebox_reviewer_gemini:
    model_alias: "gemini"      # 原本就是 gemini
  whitebox_verifier_claude:
    model_alias: "gemini"
  whitebox_verifier_deepseek:
    model_alias: "gemini"
  whitebox_verifier_glm:
    model_alias: "gemini"
  whitebox_verifier_gemini:
    model_alias: "gemini"
  whitebox_test_generator:
    model_alias: "gemini"      # 原為 deepseek
  blackbox_threat_modeler:
    model_alias: "gemini"      # 原為 claude
  blackbox_test_synthesizer:
    model_alias: "gemini"      # 原為 deepseek
```

> 註：只有單一模型家族時，**跨模型驗證無法執行**：所有發現都來自 `gemini`，而驗證者不評審自家模型的發現，因此沒有任何發現會得到投票；攻擊合成也是 `gemini`，所以沒有驗證者能替黑箱失敗分類，每個以自己斷言失敗的黑箱測試都維持資安突破（不會被過濾，共識率與已確認數都顯示 N/A；四個 verifier 條目都路由到 `gemini`，所以只保留第一個），終端機會警告「Fewer than two distinct reviewer models」，並列為證據缺口（判定不會是 `READY_TO_SHIP`）。四位審查者仍會各自依不同的 `focus` 審查，但同一顆模型的多份副本彼此同意只是一致，不是佐證（OWASP LLM07:2026）。

### 改用 Docker 沙盒

```yaml
global:
  sandbox_provider: "docker"
  docker_image: "vibeharness-sandbox:latest"   # 需先 docker build -t ... -f docker/sandbox.Dockerfile .
  docker_node_image: "vibeharness-sandbox-node:latest"   # 目標含 JS/TS 時：docker build -t ... -f docker/sandbox-node.Dockerfile .
  docker_network: "none"                        # 黑箱打執行中服務時改 "host"（Linux）
  docker_memory: "1g"
  docker_cpus: "2"
  docker_pids_limit: 256
```

### 新增自訂模型並指派給 agent

```yaml
models:
  my_model:
    model: "openai/qwen2.5-72b-instruct"   # 任何 litellm 支援的字串（此例為 OpenAI 相容端點）
    api_key_env: "MY_API_KEY"
    api_base: "https://llm-gateway.example.com/v1"   # 必須是 https（http 只限 localhost）
    fallback_model: "openai/qwen2.5-32b-instruct"   # 沿用同一組 api_key_env 與 api_base

agents:
  whitebox_reviewer_claude:
    model_alias: "my_model"
```

### 新增第五位審查者

任何新的 `whitebox_reviewer_*` 條目都會加入審查陣容，其 `focus` 直接放進它的提示詞。若希望該模型也對其他審查者的發現投票，再加一個對應的 `whitebox_verifier_*` 條目：

```yaml
agents:
  whitebox_reviewer_local:
    name: "Concurrency Reviewer (local Qwen)"
    model_alias: "my_model"
    temperature: 0.1
    focus: "Race conditions, lock ordering, async cancellation and shared mutable state"
  whitebox_verifier_local:
    model_alias: "my_model"
    temperature: 0.0
```

agent 沒有 `model_alias`（或為 `null`）時，會解析為 `unconfigured`（沒有模型也沒有金鑰）：`hybrid` 改用模擬引擎並在報告中標示，`live` 直接擲出 `LLMGatewayError`（exit 4）。`model_alias` 指向 `models` 區段不存在的別名（例如拼錯）在啟動時就以 `ConfigError` 結束（exit 5），不會在付費呼叫之後才中途失敗。絕不會默默改走其他供應商。`my_model` 這種新別名、新的 `whitebox_reviewer_*`，以及自訂的審查者 `name`／`focus` 都只能放在以 `--config` 指定的檔案裡：自動發現的 `./vibeharness.yaml` 新增模型別名或審查者、改了審查者 `name`／`focus`，或改了內建別名的模型字串，都會以 exit 5 結束。

---

## 相關檔案：`vibeharness/config/threat_rules.yaml`

威脅建模器會把 `vibeharness/config/threat_rules.yaml` 中的少數欄位當作提示詞指引讀取；其餘內容（`code`、`target_components`、`cwe`、`atlas_tactics` 等）僅供說明，修改不影響執行。

| 區段 | 程式讀取的欄位 | 使用時機 |
| :--- | :--- | :--- |
| `stride_categories.<key>` | `name`／`common_vibe_bugs` | 一律使用（`description` 僅供說明，不進提示詞） |
| `owasp_api_top10[*]` | `id`／`name` | 一律使用；id 供 `owasp_mapping` 引用 |
| `owasp_llm_top10_2026[*]` | `id`／`name`／`common_vibe_bugs`／`atlas_techniques` | 僅在目標匯入 AI／LLM SDK（`openai`、`anthropic`、`litellm`、`langchain`、`transformers`、`@ai-sdk/*` 等）時使用；由確定性規則偵測，並在報告中列為 `ai_components` |

`owasp_llm_top10_2026` 列出 OWASP Top 10 for LLM Applications 2026 的 LLM01:2026 至 LLM10:2026。威脅建模器會被要求以這些 id 填 `owasp_mapping`、以所列的 MITRE ATLAS 技術 id 填 `atlas_mapping`（顯示在報告的 MITRE ATLAS 欄）。`cwe` 與 `atlas_tactics` 取自 2026 文件附錄 A 的對照表（ATLAS 內容 v2026.06，戰術層級）；`atlas_techniques` 則是本工具自訂的技術層級對照，已比對 ATLAS 內容 2026.07 版。
