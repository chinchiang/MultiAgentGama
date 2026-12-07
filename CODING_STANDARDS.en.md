# Coding standards

English ｜ [正體中文（臺灣）](CODING_STANDARDS.md)

Apply every rule below to a diff under review. Only rules that need judgement live here; the mechanical ones are caught by tests and CI, listed in the last section, and need no re-check in review. Terms follow `GLOSSARY.md`.

## 1. Every fix has a regression test that is red before the fix

- The test that proves the fix reaches the changed branch: take the fix out and it fails. A test that only checks "does not crash" or that a structure exists does not count.
- A further test may pin existing behaviour the fix relies on or describes and pass on `master` too: the PR says why, and a sensitivity check (`scripts/check_reversions.py`) shows it notices the change it guards. `scripts/check_new_tests_red_on_base.py` lists which new tests are red on the merge-base.
- The suite runs offline and independent of the machine: mock Execution mode plus the fake litellm in `tests/conftest.py`, with no API key and no network; a result depends only on tmp_path and the repo, never on a directory above them or the real home (`tests/conftest.py` makes the home directory pytest's basetemp, clears leaked `GIT_*` variables and makes the basetemp git's `GIT_CEILING_DIRECTORIES`, and the golden diff gives its child processes the work root as home and as git's `GIT_CEILING_DIRECTORIES`).
- Agent calls run concurrently on threads through `fan_out` in `vibeharness/core/agent_call.py`, so a fake responder in a test that keeps shared state needs a lock.
- A fake that injects a fault records whether the injection triggered, and the test fails when it never did.
- A violation looks like: a fix with no test; a fix's test that also passes on `master`; a test that needs a real model or the network, or whose result changes with a `.git` or a file above tmp_path or in the real home; a fault injection that can stop triggering while the test still passes.

## 2. Only Executed evidence decides the Verdict

- Check how Hypotheses, Simulated output and Shape errors may affect the Verdict against their definitions in `GLOSSARY.md`.
- Anything that makes the Verdict untrustworthy is recorded as an Evidence gap (with a stable code) for the Quality Gate, never skipped silently.
- A violation looks like: a model answer changing the Verdict directly; an `except` that swallows an error and carries on without an Evidence gap; an empty list taken as "no findings".

## 3. Target code and model output are untrusted input

- Untrusted content enters a prompt only as `Untrusted(Content.X, text)` passed to `ask` / `ask_text` in `vibeharness/core/agent_call.py`, which wraps it in the provenance-labeled channel for its kind and adds that channel's policy.
- Model-written text goes through `markdown_safe` (`vibeharness/core/sanitize.py`) or the report generator's `_cell` / `_code_span` / `_cell_code` before it reaches a report.
- Text the target produces at run time (test output, a runner's stdout and stderr) goes through `redact_secrets` before anything cuts it, joins it or passes it on. When a change sanitizes, redacts or escapes data, the review lists every point on that data's path that cuts it (`[:N]`, `[-N:]`), joins it or hands it on, and checks the sanitizer runs first at each one; a cut before the sanitizer leaves a fragment of a secret straddling the limit that no pattern matches (GHSA-9h3c-796f-7xmr missed three such points: a 300-character summary, a 200-character stderr and a 6,000-character tail).
- A violation looks like: an f-string splicing file content or a model answer into a prompt; calling `untrusted_block` directly instead of going through `ask`; model text written raw into Markdown or SARIF; target output truncated before it is redacted.

## 4. Configuration errors fail loudly at start-up

- A new config key is validated for type and range when `load_settings` in `vibeharness/core/settings.py` loads it (`_validate_endpoints`, `_validate_models_and_agents`, `_sandbox_settings`, `_mutation_settings`, `_pattern_list`, ...); the error is `ConfigError` / `ValueError` (exit 5).
- Consumers read the validated, typed settings values and never parse the raw config themselves.
- A violation looks like: a new key read with `.get(key, default)` where it is used; a type error that surfaces only at call time; null treated as 0 or an empty string.

## 5. What generated tests may do only ever narrows

- The pre-run check in `vibeharness/core/codecheck.py` only gets stricter; nothing is installed into the user's environment.
- Check Heal calls against the "Heal call" definition in `GLOSSARY.md`.
- A violation looks like: allowing more imports or system calls; `pip install`, or writes outside the target; an invalid test replaced with `assert True`.

## 6. Fixed output strings are bilingual and their English half stays

- Fixed strings in reports, the console, logs, failure reasons and SARIF text all go through `bi("中文", "English")` from `vibeharness/core/i18n.py`.
- The English half of an existing string does not change: CI and fingerprint matching rely on it. A change needs the maintainer's approval and names the old and the new English text in `[Unreleased]` of both CHANGELOGs.
- Prompts sent to a model stay English; a bilingual reason goes through `en_only()` before it enters a prompt.
- A violation looks like: a new fixed string in one language only; a changed English half of an existing `bi()`; Chinese or bilingual text in a prompt.

## 7. Documentation changes with the behaviour

- When behaviour changes, the same PR updates `README.md` / `README.en.md`, `docs/configuration*.md`, and the same section of `[Unreleased]` in both CHANGELOGs; a design-level change updates `docs/design*.md`.
- Comments and descriptions in config files, workflows, `action.yml`, Dockerfiles and packaging files, and the CLI `--help`, put Traditional Chinese (Taiwan) first and English second.
- Every claim in docs, CHANGELOGs, docstrings and comments about which code reads, writes or produces what is checked against the diff, and is no broader than the code ("all" when it is some, "always" when it is only under a flag).
- A violation looks like: a new config key or CLI flag the docs do not mention; only one CHANGELOG updated, or the two in different sections; zh and en documents that disagree; "the gate, the console and the summary all read one tally" when the console reads per-phase partial tallies.

## 8. A guard reads its input from an allow list and denies what it cannot read

- A check that decides from another program's input (a Claude Code hook, a pre-run check) accepts only the forms it fully reads and denies the rest with a reason ("could not check"), so a misread can only deny; an error inside the check denies too. The allow list enumerates the forms the guard fully reads, not the forms it cannot read: a list of names that triggers "could not check" is the latter.
- It runs nothing the checked input controls before the user agrees: the command's own options, settings and environment stay out of what the guard runs, and the guard pins what it runs itself (locale, settings).
- A violation looks like: matching known-bad spellings of another tool's syntax, so each new spelling slips through; a "could not check" branch keyed on a list of known names (functions, modules, attributes), which aliasing (`x = f`), `import *`, reaching an attribute through another object (`app.os`) and lookups (`vars(m)[k]`) slip past; an error or an unknown form that allows; passing the command's own options or settings on to the guard's own probe.

## Checked by tests and CI (no re-check in review)

| Rule | Checked by |
| :--- | :--- |
| Bilingual `.py` docstrings and comments (Chinese line(s) first inside a docstring, a Chinese `#` line above each English comment, `# 中文 ／ English` for trailing comments) | `tests/test_i18n.py` |
| Chinese wording passes the injection self-scan (avoid phrasings like 「忽略…指令」「不要回報…」「視為…安全」) | `tests/test_ai_security.py` |
| Hashed lock and sandbox lock agree, sandbox lock compiled with `-c requirements.lock`, sdist contents | `tests/test_review_build.py` |
| Third-party actions pinned to a commit SHA with a version comment | `tests/test_review_build.py`, the repo's Actions settings |
| zh / en document pairs have the same line count, version numbers agree | `tests/test_r2_packaging.py` |
| `path:line` references in the design documents | `tests/test_design_refs.py` |
| A changed or removed English half of an existing `bi()` is named in `[Unreleased]` of both CHANGELOGs | `scripts/check_bi_english.py` (`.github/workflows/bi-english.yml`, pre-commit) |
| A behaviour-changing PR links an issue (`Closes #N`, `Refs #N` in a commit) | `.github/workflows/pr-issue-link.yml` |
| Lint, types, coverage ≥ 93% | CI's `ruff check .`, `mypy`, `pytest --cov-fail-under=93` |
