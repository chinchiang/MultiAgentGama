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
