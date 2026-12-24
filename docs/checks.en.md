# red-on-base and check_reversions

English (US) ｜ [正體中文（臺灣）](checks.md)

[`CONTRIBUTING.md`](../CONTRIBUTING.md)'s **Red-on-base** and **Sensitivity check** say what these two checks are for and when to run them; this page says how they run and how to read their output.

## red-on-base

`scripts/check_new_tests_red_on_base.py`, the `red_on_base` step of `scripts/check_all.py`.

Both commands accept repeated `--guard NODEID` options. Select an exact changed function only if every case should pass on the base. For a mixed function, name each passing case separately, for example `--guard 'tests/test_calc.py::test_sum[zeros]'`. List the reason in the PR. The test still runs. A guard must pass.

Without an explicit guard, passing cases produce `green` or `mixed` (some cases passed), and both fail the step. A passing guard appears as `guard`. Any remaining failing cases provide `red` regression evidence. Skips, misspelled or stale selectors and incomplete runs cannot pass. Do not combine guards with `--skip red_on_base`.

- When the branch changes a file under `tests/` other than `test_*.py`, such as `conftest.py`, the base uses the branch's copy too, and those results are marked `[shared test files changed]` with a note.
- A test whose only change is its docstring does not count as changed and is not selected, and a `docstring-only:` line names it.
- A file that fails to collect on the base no longer stops the other files and is named.
- A pytest run on the base past `--timeout` seconds (default 1200) is stopped (its process group on POSIX, its whole process tree on Windows), the tests without a result are listed as `hang`, the step exits 2 (could not compare), and faulthandler's output points at the stuck test.

## check_reversions

`python scripts/check_reversions.py <file> <reversions.json> [tests]`

- It first runs the tests on the unmodified file (a test not found or failing, or one named by node id that is not read as passing, exits 2 before anything changes; pytest options and `@file` arguments among the tests are refused, and output it cannot read, such as under a target's `addopts = -qq`, exits 2).
- It then reverts the listed items one at a time, runs pytest with fixed arguments, lists the tests each item turns red with each one's failure line and the tests it skips (outcome lines, the summary and the count line are read from its own run's only, so a pytest run inside a test does not count; pytest runs with `--force-short-summary`, and red tests that disagree with the outcome lines or the count line exit 2).
- It writes the file back from memory (it refuses a working tree with uncommitted changes).
