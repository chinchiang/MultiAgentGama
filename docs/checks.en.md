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

## Formal blind trial

1. Preregister sampling, independent project sources, cases and labels, initial groups, revision, models and settings. Seal the unused holdout and protocol and deposit the protocol SHA-256 with an independent reviewer. Group forks, related packages and shared templates together. Exclude diagnostic data. Do not select successes or repeat testing until acceptance. Keep labels hidden from models.
2. Protocol JSON contains `revision` (40-character Git SHA), `config_sha256`, `models` (three distinct backend names including `GLM-5.4`), `cases` (case ID to `project` and `truth`) and `roots` (parent batch ID to `model` and ordered case array `ids`). Include all five classes `functional`, `hardening`, `security`, `conflict`, `pass`. Each non-pass case occurs once per model in a single-project parent batch.
3. Use strict live preflight and 8,192 tokens. Archive redacted calls, settings, citation checks and decisions. Independently reconcile attempts, reasoning settings, provenance, absence of fallback and response IDs across runs. Evidence JSON contains matching revision and configuration digest, `protocol_sha256`, `decisions` (case ID to `breach`, `functional`, `hardening`, `pass` or `incomplete`) and `calls` (parent ID to 1–6 ordered attempts). Each attempt contains `ids`, `backend`, `mode` (live), `cache_hit` (false), `response_id` (SHA-256 of original ID), `finish` (stop, length or invalid) and `votes` (case ID to validated functional, hardening, security, conflict or unsure). Count only stop votes. Omit invalid citations awaiting repair. Timeouts without proxy attestation invalidate the trial. See `tests/test_calibration.py` for examples.
4. Seal outputs before unblinding and deposit the evidence digest separately after scoring. Run `python scripts/check_calibration.py PLAN PLAN_SHA256 EVIDENCE EVIDENCE_SHA256`. JSON output accompanies exit 0 for acceptance, 1 for unmet gates and 2 for rejected input. The checker audits normalized data. It cannot attest collector identity, weights, independence or absence of omitted retries. Obtain digests through trusted channels.
5. Count breaches on functional and hardening cases as false positives. Count initial natural length stops as recovered only after all same-model votes arrive. Also group by project, counting any false positive or any failed recovery as a project failure in its metric. Both scales require one-sided 95% Clopper–Pearson upper FPR below 2% and lower recovery at least 95%. Even with zero failures this takes at least 149 independent negative projects and 59 independent naturally truncated projects. Assume IID projects and treat individual bounds as supplementary. Gaps, nonunanimous demotions, security or conflict demotions, failed controls and functional/hardening swaps block acceptance.

### Candidate qualification

Run `python scripts/qualify_projects.py REGISTRY REGISTRY_SHA PINS PINS_SHA ARCHIVES OUTPUT` before cohort selection. Use the CSV below and one GitHub ZIP per commit named `PROJECT_GROUP.zip`. Pin both input digests independently. PINS maps project groups to GitHub GraphQL repository records with `nameWithOwner,isPrivate,isArchived,isDisabled,isTemplate,isFork,parent,templateRepository,licenseInfo{spdxId}` and commit `object{oid tree{oid entries{name mode oid}}}`. See `tests/test_qualify_projects.py`.
By default, inspect without running code. On a disposable Linux host, append `--execute PYTHON_IMAGE_ID NODE_IMAGE_ID` with trusted local sandbox SHA-256 image IDs. Run each batch twice, then repeat each match twice in isolation without networking or dependency installation. Each project supplies up to 40 literal calls from Python tests or single-line JavaScript or TypeScript checks. Review imports, comments, fixtures, mocks and state manually. The same implementation can repeat an error or fabricate output.
Keep the new output directory private. Exit 0 means the report was written, 2 means the command failed. Inspect review.json for blockers and missing coverage. Only four matching observations without a conflicting expectation for that call enter references.json as provisional pass answers. Never send either file to models. Confirm permissions, independent origins, exposure and labels with two reviewers before admission. A mismatch alone cannot establish a defect.

### Blind trial automation

Use `python scripts/calibration_trial.py` with the subcommands below. Supply each input with its independently retained SHA-256. Exit 0 means success, 1 unmet audit gates, 2 invalid input or execution. Keep artifacts in a restricted local directory. Output directories must be new.

1. `cohort projects.csv PROJECTS_SHA` checks reviewed rows. Use columns `project_group,repository,commit_sha,upstream_family,template_family,license,data_use_approved,prior_exposure,domain,reviewer_1,reviewer_2,split,exclusion_reason` in order. Use GitHub HTTPS URLs, lowercase 40-character commits, distinct reviewers, yes for permission, no for exposure, a blank exclusion reason and development, diagnostic or holdout. Retain one representative per shared origin or template. Use project-specific codes when no template applies. Verify permissions and provenance independently.
2. `seal projects.csv PROJECTS_SHA cases.json CASES_SHA sealed` reads private JSON containing `revision`, `config_sha256`, `models` (backend to batch width) and `panels` (all holdout IDs to one panel each). Each panel contains `source`, `declaration`, optional `extension` (default .py, also .js, .ts, .jsx, .tsx, .mjs, .cjs) and `items`. Each item has `name,goal,asset,attacker,boundary,test,failure,truth`. Only pass has an empty failure. Execute assertions beforehand, archive proof separately and review inputs for label leakage. Deliver only blind.json and its digest to the operator. Isolate protocol.json and the source manifest.
3. `run blind.json BLIND_SHA config.yaml CONFIG_SHA history.json HISTORY_SHA trial` rehearses with fixed responses by default. It executes neither target nor test code. Configure exactly three whitebox_verifier agents with distinct calibration_backend values, available credential variables, 8192 output tokens, no local cache and no fallback. Set retry_invalid_output to 5 and max_model_calls per project. Use dummy variables for rehearsal. Add `--live` only with authorization and a clean matching commit. Initial coverage checks precede three additional probes. Summary calls and costs exclude probes. Missing pricing or usage yields null cost.
4. History is a JSON array of previous response ID digests. Use an empty array only for a genuine first trial. Serialize runs and archive the updated history.json on success. After an abort, reconcile attempts.jsonl with the proxy, include missing requests and newly observed IDs in history, and retain the failed trial. Keep rehearsal and live histories separate.
5. `audit protocol.json PLAN_SHA blind.json BLIND_SHA history.json HISTORY_SHA trial/evidence.json EVIDENCE_SHA trial/attempts.jsonl LEDGER_SHA` takes the pre-run history, checks packet binding, probes, replay and per-batch receipts against collected votes, then applies the gates above. Receipts contain prompt and answer hashes. Retain protected originals separately for citation review. Rehearsals are always rejected. See `tests/test_calibration_trial.py` for examples.
