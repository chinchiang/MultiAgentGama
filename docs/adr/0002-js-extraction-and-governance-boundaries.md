---
status: accepted
---

# JS／TS 詞法擷取與儲存庫治理邊界 ／ JS/TS lexical extraction and repository governance boundaries

本決定記錄 #303 針對四項架構與維護成本議題的評估結論：JS／TS 符號擷取是否引入 `tree-sitter`、`docs/design*.md` 引用形式、`pytest>=8.4.0` 執行期版本要求，以及儲存庫自動化與 Dependabot 治理開銷。

This decision records the conclusions of #303 on four architecture and maintenance-cost questions: whether JS/TS symbol extraction should adopt `tree-sitter`, the reference style in `docs/design*.md`, the `pytest>=8.4.0` runtime pin, and repository automation / Dependabot governance overhead.

## 決定 ／ Decisions

1. **JS／TS 擷取維持零相依純 Python 詞法方案為預設；未來若擴展多語言 AST，以選用 extra 引入 `tree-sitter`**。 ／ **Keep the zero-dependency pure-Python JS/TS lexer as the default; adopt `tree-sitter` only as an optional extra if multi-language AST support is added later.**
   - `vibeharness/core/js_lex.py` 與 `vibeharness/agents/whitebox/_js_extractor.py` 不依賴任何原生 C 擴充套件，可在 Python 3.11–3.14 與 Linux／macOS／Windows 之間免編譯安裝。
   - 若未來需要支援 Go／Java／Rust 或更深層的 TypeScript 語法分析，應透過擷取器協定（extractor protocol）提供選用的 `vibeharness-mas[treesitter]` extra，並保留零相依詞法分析器作為預設 fallback。
   - `vibeharness/core/js_lex.py` and `vibeharness/agents/whitebox/_js_extractor.py` need no native C extensions and install cleanly across Python 3.11–3.14 on Linux, macOS, and Windows. If Go / Java / Rust or deeper TypeScript AST analysis is later needed, expose `vibeharness-mas[treesitter]` as an optional extra behind an extractor protocol while keeping the zero-dependency lexer as the default fallback.

2. **保留雙語文件行數對齊與 `scripts/recite_design_refs.py` 驗證，新引用優先標註符號名稱**。 ／ **Retain bilingual doc parity and `scripts/recite_design_refs.py` verification, preferring symbol-named anchors for new references.**
   - `README*.md`、`CHANGELOG*.md`、`docs/design*.md` 的行數對齊與 `recite_design_refs.py --check` 能機械化確保中英文規格與安全不變量不飄移，收益高於重算成本。
   - `docs/design*.md` 新增引用時應同時寫出符號名稱（便於 `recite_design_refs.py` 自動重算），減少人工校對次數。
   - Line-count parity across `README*.md`, `CHANGELOG*.md`, and `docs/design*.md` plus `recite_design_refs.py --check` mechanically prevents bilingual spec drift and security-invariant rot; new citations should name the symbol alongside the location so `recite_design_refs.py` can remap them automatically.

3. **維持 `.github/dependabot.yml` 每週依生態系分組更新**。 ／ **Keep `.github/dependabot.yml` weekly grouped updates per ecosystem.**
   - 目前 `.github/dependabot.yml` 已將 `github-actions`、`pip`（合併 `/` 與 `/docker`）、`pre-commit` 與 `docker` 分別群組化並採每週排程，已在安全修補速度（`pip-audit`）與 PR 雜訊之間取得平衡，無需額外刪減工作流程。
   - `.github/dependabot.yml` already groups `github-actions`, `pip` (`/` and `/docker` together), `pre-commit`, and `docker` on a weekly schedule, balancing `pip-audit` responsiveness against PR volume.

4. **維持 `pytest>=8.4.0`（#214）直到移除 `--force-short-summary` 相依或拆離開發期工具**。 ／ **Keep `pytest>=8.4.0` (#214) unless `scripts/check_reversions.py` drops `--force-short-summary` or dev/runtime pins are split.**
   - 執行期沙盒本身只需要 `--junitxml` 與 `-q`，但維持單一版本下限可讓開發者環境與 `scripts/check_reversions.py` 行為一致；若下游使用者因 `pytest 8.0–8.3` 遭遇相依衝突，可再將 `pyproject.toml` 放寬為 `pytest>=8.0.0` 並把 `pytest>=8.4.0` 移至開發期相依。
   - The runtime sandbox only needs `--junitxml` and `-q`, but keeping one floor keeps developer environments aligned with `scripts/check_reversions.py`; if downstream users hit `pytest 8.0–8.3` conflicts, relax `pyproject.toml` to `pytest>=8.0.0` and keep `pytest>=8.4.0` in dev dependencies.
