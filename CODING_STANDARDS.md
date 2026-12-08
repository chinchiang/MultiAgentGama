# 程式碼規則

[English](CODING_STANDARDS.en.md) ｜ 正體中文（臺灣）

審查 diff 時逐條套用下列規則。這裡只收需要判斷的規則；機械性的規則由測試與 CI 擋下，列在最後一節，審查時不必重查。用語以 `GLOSSARY.md` 為準。

## 1. 每個修正都有一個修正前會紅的回歸測試

- 證明這個修正的那支測試要走到這次改動的分支：把修正拿掉，它就會失敗。只驗證「不會當掉」或結構存在的測試不算。
- 另外固定修正所依賴或所描述的既有行為的測試，可以在 `master` 上也通過：PR 要說明原因，並用敏感度檢查（`scripts/check_reversions.py`）證明它察覺得到它守的那個改動。`scripts/check_new_tests_red_on_base.py` 會列出哪些新測試在 merge-base 上是紅的。
- 測試套件離線執行，也不受機器環境影響：mock 執行模式加上 `tests/conftest.py` 的假 litellm，不需要 API 金鑰或網路；結果只取決於 tmp_path 與 repo 本身，上層目錄與真正的家目錄都不能左右它（`tests/conftest.py` 把家目錄指到 pytest 的 basetemp，清掉外洩的 `GIT_*`，並把 basetemp 設成 git 的 `GIT_CEILING_DIRECTORIES`；golden diff 讓子行程以 work 根目錄當家目錄，也當 git 的 `GIT_CEILING_DIRECTORIES`）。
- 代理呼叫經 `vibeharness/core/agent_call.py` 的 `fan_out` 以執行緒並行，測試裡的假回應器若有共用狀態，要加鎖。
- 會注入錯誤的假物件要記錄注入有沒有觸發；從沒觸發時，測試要失敗。
- 違規的樣子：修正沒有附測試；證明修正的測試在 `master` 上也會通過；測試需要真實模型或網路，或結果會因 tmp_path 上層、真正的家目錄裡的 `.git` 或檔案而改變；注入的錯誤沒有觸發，測試卻照樣通過。

## 2. 判定結果只由已執行的證據決定

- 「假設」「模擬輸出」「形狀錯誤」怎麼影響判定結果，依 `GLOSSARY.md` 的定義比對。
- 任何讓判定不可信的情況都記成證據缺口（有穩定代碼），交給品質閘門，不靜默略過。
- 違規的樣子：模型的回答直接改變判定結果；`except` 吞掉錯誤後繼續，卻沒有記證據缺口；空清單被當成「沒有發現」。

## 3. 目標程式碼與模型輸出都是不可信的輸入

- 送進提示詞的不可信內容，一律以 `Untrusted(Content.X, text)` 傳給 `vibeharness/core/agent_call.py` 的 `ask`／`ask_text`，由它依種類包進標示來源的通道並附上對應的 policy。
- 模型寫的文字進報告前，要經 `markdown_safe`（`vibeharness/core/sanitize.py`）或報告產生器的 `_cell`／`_code_span`／`_cell_code`。
- 目標在執行期產生的文字（測試輸出、執行器的 stdout 與 stderr），在被截斷（`[:N]`、`[-N:]`）之前先經過 `redact_secrets`：先截斷再遮蔽，跨在界線上的機密會留下沒有樣式認得出的殘段。
- 改動會遮蔽或清理資料時，審查要列出這份資料在路上每一個截斷點，逐一確認遮蔽都在它前面。GHSA-9h3c-796f-7xmr 的修正一開始漏了三處：300 字元的失敗原因摘要、`not_run_for_sandbox` 裡 200 字元的沙箱 stderr，以及 Node 執行器 stdout 的 6,000 字元尾段。
- 違規的樣子：用 f-string 把檔案內容或模型回答直接接進提示詞；繞過 `ask` 自己呼叫 `untrusted_block`；模型文字原樣寫進 Markdown 或 SARIF；目標的輸出先截斷才遮蔽。

## 4. 設定錯誤在啟動時大聲失敗

- 新的設定鍵在 `vibeharness/core/settings.py` 的 `load_settings` 載入時驗證型別與範圍（`_validate_endpoints`、`_validate_models_and_agents`、`_sandbox_settings`、`_mutation_settings`、`_pattern_list` 等），錯誤是 `ConfigError`／`ValueError`（exit 5）。
- 使用端讀已驗證好的型別化設定值，不再自己解析原始設定。
- 違規的樣子：在使用處才用 `.get(key, default)` 讀新的鍵；型別錯誤要等到呼叫時才炸；null 被當成 0 或空字串。

## 5. 生成的測試能做的事只能收緊

- `vibeharness/core/codecheck.py` 的執行前檢查只能收緊；不安裝任何東西到使用者環境。
- 修復呼叫的界線依 `GLOSSARY.md` 的「修復呼叫」比對。
- 違規的樣子：放寬允許的 import 或系統呼叫；`pip install` 或寫入目標以外的路徑；把無效測試換成 `assert True`。

## 6. 固定輸出字串雙語，英文半不變

- 報告、終端機、日誌、失敗原因與 SARIF 文字的固定字串，一律經 `vibeharness/core/i18n.py` 的 `bi("中文", "English")`。
- 既有字串的英文半不改：CI 與指紋比對靠它。改動要經維護者核准，兩份 CHANGELOG 的 `[Unreleased]` 都要寫出舊的與新的英文。
- 送給模型的提示詞維持英文；雙語的原因進提示詞前先經 `en_only()`。
- 違規的樣子：新的固定字串只有一種語言；改了既有 `bi()` 的英文半；中文或雙語文字進了提示詞。

## 7. 文件跟著行為一起改

- 行為改了，同一個 PR 更新 `README.md`／`README.en.md`、`docs/configuration*.md`，以及兩份 CHANGELOG `[Unreleased]` 的同一個區段；設計層面的改動更新 `docs/design*.md`。
- 設定檔、workflow、`action.yml`、Dockerfile、打包檔的註解與說明文字，以及 CLI `--help`，正體中文（臺灣）在前、English 在後。
- 文件、CHANGELOG、docstring 與註解裡「哪段程式碼讀、寫或產生什麼」的每一句說法，都對照 diff 驗證；範圍不能比程式碼大（說「全部」其實只有一部分，說「一律」其實只在某個旗標下）。
- 違規的樣子：新增設定鍵或 CLI 參數，文件沒提；只寫了一份 CHANGELOG，或兩份寫在不同區段；中英文件內容不一致；寫「閘門、console 與 summary 都讀同一份計數」，但 console 讀的是各階段的部分計數。

## 8. 守門程式只接受白名單裡的寫法，看不懂的一律擋下

- 依另一個程式的輸入做決定的檢查（Claude Code hook、執行前檢查）只接受它完全看得懂的寫法，其他的一律擋下並說明原因（「無法檢查」），讀錯時最多只會誤擋；檢查本身出錯也擋下。白名單列的是守門程式完全看得懂的寫法，不是它看不懂的寫法：觸發「無法檢查」的名稱清單屬於後者。
- 使用者同意之前，它不執行任何被檢查的輸入能控制的東西：指令自己的選項、設定與環境變數不帶進守門程式自己跑的東西，守門程式自己跑的部分也固定好（語系、設定）。
- 違規的樣子：比對另一個工具語法裡已知的危險寫法，於是每多一種拼法就漏一個；用已知名稱的清單（函式、模組、屬性）判斷「無法檢查」，別名（`x = f`）、`import *`、經由別的物件取屬性（`app.os`）與查表（`vars(m)[k]`）都能繞過；出錯或看不懂的寫法被放行；把指令自己的選項或設定轉給守門程式自己的探測。

## 由測試與 CI 檢查（審查時不必重查）

| 規則 | 由誰檢查 |
| :--- | :--- |
| `.py` 的 docstring 與註解雙語（docstring 內先中文行再英文行；獨立註解在英文上方加一行中文；行尾註解 `# 中文 ／ English`） | `tests/test_i18n.py` |
| 中文用詞通過注入自掃（避免「忽略…指令」「不要回報…」「視為…安全」這類句型） | `tests/test_ai_security.py` |
| 雜湊鎖定檔與沙盒鎖定檔一致、沙盒鎖定檔以 `-c requirements.lock` 編譯、sdist 內容 | `tests/test_review_build.py` |
| 第三方 action 釘 commit SHA 並附版本註解 | `tests/test_review_build.py`、repo 的 Actions 設定 |
| 中英文件成對的行數相同、版本號一致 | `tests/test_r2_packaging.py` |
| 設計文件的 `path:line` 引用 | `tests/test_design_refs.py` |
| 既有 `bi()` 的英文半改了或拿掉，兩份 CHANGELOG 的 `[Unreleased]` 要寫出它 | `scripts/check_bi_english.py`（`.github/workflows/bi-english.yml`、pre-commit） |
| 行為改動的 PR 連到 issue（`Closes #N`，commit 帶 `Refs #N`） | `.github/workflows/pr-issue-link.yml` |
| lint、型別、覆蓋率 ≥ 93% | CI 的 `ruff check .`、`mypy`、`pytest --cov-fail-under=93` |
