## Issue

<!-- fix／feat／perf，以及動到 vibeharness/ 的 refactor 必填（pr-issue-link 會檢查）。 / Required for fix / feat / perf, and refactor touching vibeharness/ (checked by pr-issue-link). -->
Closes #

## 摘要／Summary

<!-- 做了什麼、為什麼。修正類請說明原本的錯誤行為與根因。 / What and why; for fixes, the old behaviour and root cause. -->

## 驗證／Verification

- [ ] `python scripts/check_all.py`（完整檢查的單一來源：venv_lock、pytest 與覆蓋率、ruff、mypy、pip_audit、test_sdist、bi_english、recite_check、golden、red_on_base；見 CONTRIBUTING.md） / the full check, its single source: venv_lock, pytest with coverage, ruff, mypy, pip_audit, test_sdist, bi_english, recite_check, golden, red_on_base (see CONTRIBUTING.md)
- [ ] 每個修正都有「修正前會失敗」的 regression test / every fix has a regression test that fails before it
- [ ] 行為變更已同步 `README*.md`、`docs/configuration*.md` 與兩份 `CHANGELOG` 的 `[Unreleased]` / docs and both CHANGELOGs updated

## 備註／Notes

<!-- 已知限制、後續工作、需要審查者特別看的地方。 / Known limitations, follow-ups, what reviewers should look at. -->
