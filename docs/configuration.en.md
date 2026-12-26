# Configuration Reference (agents_config.yaml)

English (US) ｜ [正體中文（臺灣）](configuration.md)

This document covers every field in `vibeharness/config/agents_config.yaml`: semantics, defaults, and what actually takes effect (as implemented).

The file has three top-level sections: **`global`** (execution and sandbox parameters), **`models`** (provider definitions), and **`agents`** (per-agent model routing). A missing or invalid-YAML config file fails loudly (`ConfigError`; the CLI exits with code 5), and so does a `--config` that is a directory, unreadable or binary, a top level that is not a mapping, a `global` / `models` / `agents` section that is not a mapping, or a `models.<alias>` / `agents.<id>` entry that is not a mapping; the harness never runs on a misread configuration. An empty `global:` section means the global defaults; the sections are not merged with the bundled config, so a file without `agents` / `models` has no reviewers (an evidence gap). A key the harness does not know (e.g. a misspelled `max_filez`) has no effect and prints a warning at start-up. `models.<alias>.api_key_env`, `aws_profile_name` and `aws_region_name` must be non-empty strings or null (`ConfigError`, exit 5). Numeric values must be finite: YAML `.nan` / `.inf` is a `ConfigError` (exit 5) for every numeric key. A library caller's `Overrides` (`max_files` ≥ 1, `max_model_calls` ≥ 0, `mutation_max_mutants` ≥ 1, integers) are validated the same way.

Which config file is used, in order of precedence: `--config <path>` > `./vibeharness.yaml` in the current directory > `./.vibeharness.yaml` > the bundled `vibeharness/config/agents_config.yaml`; at start-up the CLI prints the config used and where it came from on stderr (the report's Config field records the path too). A discovered file is validated like `--config`: a broken one exits 5, and a discovered file that is a symlink (dangling or not), a non-regular file (such as a FIFO) or larger than `1,000,000` bytes (`DEFAULT_MAX_FILE_BYTES`) is refused at read time with `ConfigError` (exit 5). `vibeharness --init-config [PATH]` copies the bundled default config to PATH (default `./vibeharness.yaml`) and exits 0; an existing file is not overwritten (exit 5) unless `--force` is given, and a symlink (dangling or not), a directory or another non-regular target is refused (exit 5) even with `--force`. **Security**: run inside an untrusted checkout, the checkout's `vibeharness.yaml` is loaded automatically, so a discovered file (one not passed with `--config`) must not set security-sensitive keys; if it does, the CLI refuses it with exit 5 and says to pass it with `--config` if it is trusted, or to regenerate it with `--init-config <PATH> --force` if an older or newer version wrote it. Refused unless equal to the bundled default (or null): `global` executable paths (`docker_bin`, `node_bin`, any `*_bin`), `docker_*`, `node_*`, `sandbox_provider` / `sandbox_node_provider` (`local_subprocess` and `docker` are allowed) `cache_dir` (pre-planted cache entries would be served as live answers) and `trust_boundary_docs` (#431); per model `api_base`, `base_url`, `model`, `fallback_model`, `api_key_env` (each must equal the bundled config's value for the same alias, or a previous release's bundled value for that alias, so a copy written by an older `--init-config` still works; a new alias the bundled config lacks is refused too, while agents may still point at another bundled alias, but no `whitebox_reviewer_*` agent may be added and its `name` or `focus` may not be customized), `aws_*`, `extra_params` and any endpoint- or credential-like key. Cost- and resource-related settings may only be tightened or kept at the bundled values: `execution_mode` may only be `hybrid` (the bundled value) or `mock`, `mutation_testing` may not be set to `true`, `mutation_min_score` may not be lowered below the bundled value, `sandbox_memory_mb` may not be `0` (disabling the memory cap) or exceed the bundled value, and the effective `max_model_calls`, `max_concurrent_calls`, `max_output_tokens` (per model too), `retry_invalid_output`, `max_retries`, `max_files`, `max_file_bytes`, `timeout_seconds`, `sandbox_timeout_seconds`, `per_test_timeout_seconds`, `mutation_max_mutants` and `mutation_max_copy_mb` may not exceed the bundled config (a discovered file replaces the bundled one as a whole, so omitted or `null` means the harness default; the bundled `max_model_calls` is `null`, unlimited, so any value is fine). When a discovered file's `include` / `exclude` actually excludes target files (unless overridden by CLI `--include` / `--exclude`), it is recorded as an evidence gap (the verdict is at best `INCONCLUSIVE`, never `READY_TO_SHIP`); the other settings remain open to a discovered file, so pass `--config` explicitly for an untrusted checkout. A relative `*_bin` path (e.g. `./node`) prints a warning even with `--config`: it resolves against the current directory; use an absolute path or a name on PATH. The GitHub Action always passes `--config` (the bundled config unless `extra-args` names one).

From the CLI, use `--config <path>` to point at a different file and `--mode` to override `execution_mode` (precedence: CLI `--mode` > `global.execution_mode` > default `hybrid`); `--max-files` and `--max-model-calls` override their `global` fields the same way.

The Action returns ERROR (exit 5) if it cannot create its private summary directory under `RUNNER_TEMP` or if the reported verdict contradicts the CLI exit code, even with `fail-on: never`.

---

## The `global` section

| Field | Default | Description |
| :--- | :--- | :--- |
| `execution_mode` | `"hybrid"` | One of `live` / `hybrid` / `mock` (see table below); anything else fails at startup. Offline Python probes skip fresh generators and async generators returned by synchronous functions |
| `timeout_seconds` | `180` | Per-LLM-request timeout in seconds, passed to litellm; must be a number ≥ 1 (validated at start-up, else `ConfigError`). `null` means the default 180 (litellm is never called without a timeout); `0` or a negative value is a `ConfigError` |
| `max_retries` | `2` | Retry count at the litellm level (retries the same primary model; the `fallback_model` is tried once only after all retries fail); must be an integer ≥ 0, `null` means the default 2 |
| `max_output_tokens` | `16384` | Token cap per model response; `models.<alias>.max_output_tokens` overrides it per model; must be an integer ≥ 1, `null` means the default 16384 |
| `max_model_calls` | `null` (unlimited) | Cost guard: real model invocations per run (litellm retries and the `fallback_model` of one invocation are not counted separately). Once exhausted, `hybrid` falls back to the simulation engine and it is listed as an evidence gap (the verdict cannot be `READY_TO_SHIP`); `live` raises `LLMGatewayError` (exit 4). Must be a non-negative integer; `0` means unlimited |
| `max_concurrent_calls` | `6` | Concurrent model calls per agent phase (review, verification, white-box test generation, threat modeling, black-box attack synthesis, Hardening classification); `1` makes everything sequential. Must be a non-negative integer; `0` / `null` keep 6, a negative, boolean or non-integer value is a `ConfigError` (exit 5) |
| `max_file_bytes` | `1000000` | Size cap (bytes) for a single source file; larger files are not analyzed and are listed as an evidence gap (minified bundles, generated code). The same cap applies to the config-like files that only get the local VH-AI-007 secret scan (`.env`, YAML, JSON, TOML, `Dockerfile`, Terraform, ...; at most 200 per run), and a larger one is an evidence gap too. Non-negative integer; `0` / `null` keep the default |
| `include` | `[]` | A glob string or a list of them: only files whose path relative to `--target` (or file name) matches one of them are analyzed (e.g. `["src/*"]`); empty = everything. The config-like files secret-scanned locally and the unsupported-language files counted as an evidence gap follow the same selection. CLI `--include` replaces the list; when it comes from a discovered config and actually excludes files (without `--config` or CLI `--include`), it is an evidence gap; an empty or non-string entry is a `ConfigError` (exit 5) |
| `exclude` | `[]` | A glob string or a list of them: matching files are not analyzed (e.g. `["tests/*", "vendor/*", "*.min.js"]`; for exclude, `vendor` or `vendor/` also matches the whole directory); files excluded explicitly via `--config` or CLI `--exclude` are not an evidence gap, whereas files actually excluded by a discovered config are. CLI `--exclude` replaces the list; an empty or non-string entry is a `ConfigError` (exit 5) |
| `python_paths` | `[]` | Extra directories, relative to the target (for a single-file target, its directory), that generated Python tests get on `sys.path` (e.g. `["src"]`, #374). They go after the target directory and its parent, in the listed order, before the directories pytest's `prepend` mode would add (a directory in both is inserted once); the local and the docker sandbox and mutant batches all get them, JS/TS tests do not. A list of non-empty, non-absolute strings, `/` or `\` separated; two entries naming the same directory, a non-list or a non-string entry are a `ConfigError` (exit 5). Before the audit, an entry also exits 5 when it is the target directory itself, lies outside it (`..`, a symlink leading out, another drive), lies where the local sandbox's and mutation testing's target copy leaves things out (a `SKIPPED_DIRS` or dot directory, or a symlink, on its path; refused under docker too, so one config behaves the same), is not an existing directory, or names the same directory as an earlier entry (`os.path.samefile`, so `app` and `APP` on a case-insensitive file system). Independent of `include` / `exclude` / `max_files`; a discovered config may set it; the listed directories join the check for modules named like the test runner's. Known limit: a module reachable both through a listed directory and from the target directory (`backend.db` and `app.backend.db`) loads twice, with separate module state |
| `trust_boundary_docs` | `["SECURITY.md"]` | Documents in which the target declares its trust boundaries, as file paths relative to the target (#431, `docs/adr/0003-attacker-model-check-before-a-breach.md`). Threat modeling and Hardening classification read them as untrusted content, at most 4,000 tokens per document per call: a document that fits goes in whole, and a longer one reaches each call as the passages (split at its `#` headings) that match that call's threats or code (#437, `docs/adr/0004-declaration-passages-per-threat.md`), with the report listing the passages included; threat modeling uses them only to state the attacker each threat assumes, and a hardening vote may quote their whole text. A missing or unreadable one, or one reached through a symlink or a Windows junction, is skipped and reported; `[]` or `null` reads none. An absolute path, a path leaving the target or the same file listed twice is a `ConfigError` (exit 5). Security-sensitive: a discovered config may only keep the bundled value For long documents, named clauses get up to 1,000 of the 4,000 tokens in a priority pass. BM25 can still select more of them, with Traditional Chinese terms added for matching English security terms. |
| `cache_dir` | `null` (off) | Response cache directory (created if missing): usable live answers are stored as JSON keyed by model, settings (including the endpoint: `api_base`, `aws_region_name`, `aws_profile_name`, `api_key_env`) and prompt, and an identical prompt later is served from it with no provider call and no `max_model_calls` spend; the "執行來源 ／ Execution Provenance" table shows it as "真實（回應快取） ／ live (response cache)". CLI `--cache-dir` overrides. CLI `--cache-only` serves only from this cache (or `--cache-dir`) and never calls a provider or re-asks; a call the cache cannot answer is an evidence gap (simulated in `hybrid`, exit 4 in `live`), and `--cache-only` without a cache directory is exit 5; `mock` mode never reads the cache, so there `--cache-only` has no effect and the CLI prints a warning and runs on. With `--cache-only`, `--estimate` does not multiply the max calls by re-asks (there are none). The directory holds raw model answers (which may quote the audited code), so treat it like the reports. A directory inside the target, or on GitHub Actions inside `GITHUB_WORKSPACE`, is refused with exit 5: files there may come from the audited code and would be served as live answers (use `${{ runner.temp }}` on Actions). A response cache entry that exceeds the JSON decoder’s nesting limit counts as a miss. With `--cache-only`, the gateway makes no provider request. |
| `tiered_verification` | `false` | Explicit config only. For each white-box finding, ask the first two eligible verifier IDs in sorted order. Stop only when both confirm and support exceeds half of the entire eligible panel. Escalate other cases. Estimates assume the full panel. Black-box classification always uses the full panel. |
| `retry_invalid_output` | `1` | How many times an unusable answer (not JSON, missing keys, empty) is re-asked, naming the problem, before it is booked `invalid`; every re-ask is a real call against `max_model_calls` and shows as "無法使用，已重問 ／ unusable, re-asked" in the "執行來源 ／ Execution Provenance" table. `null` means unset (the default), `0` disables; integer 0–5 The Markdown simulation notice and JSON summary count only final outputs. Intermediate retries remain in the call log and usage accounting. When at least two retries remain, a length-truncated multi-symbol white-box review uses one attempt per half instead of resending the full batch. Each attempt counts toward the call cap. |
| `max_files` | `50` | Source files analyzed per run; files beyond the cap are listed as an evidence gap (the verdict cannot be `READY_TO_SHIP`). Must be a non-negative integer; `0` / `null` keep the default, a negative or non-integer value fails at startup with `ConfigError` (exit 5) |
| `sandbox_provider` | `"local_subprocess"` | `local_subprocess` (local subprocess, **not a security boundary**) or `docker` (disposable isolated container; a single file the container writes into the run dir is capped at 64 MiB with `--ulimit fsize`, no daemon-side log is kept (`--log-driver none`), and the docker CLI's stdout / stderr on the host are capped at 64 MiB each, beyond which the container is removed and the batch is classified as not run correctly); `null` means omitted (`local_subprocess`); anything else fails at startup |
| `docker_image` | `"vibeharness-sandbox:latest"` | Docker sandbox image; must ship `pytest`, `pytest-cov`, and the target's dependencies (the image built from `docker/sandbox.Dockerfile` also ships `requests` and `hypothesis`). The runtime image excludes pip. Use the `installer` stage for custom dependencies (see README). The `docker_*` keys are validated at start-up only when a sandbox uses docker (`sandbox_provider` or `sandbox_node_provider`); `docker_image` is checked only when `sandbox_provider` is `docker`, `docker_node_image` only when the Node sandbox uses `docker`. `null` keeps the default for every `docker_*` key; an empty string or a malformed value is a `ConfigError` (exit 5) |
| `docker_bin` | `"docker"` | The docker CLI the Docker sandboxes run (a name on PATH or an absolute path); a relative path such as `./docker` prints a warning, and a discovered config may not set it |
| `docker_network` | `"none"` | Container network mode; `none` blocks all network. Black-box tests against a running service need network access (e.g. `host` on Linux), which reduces isolation |
| `docker_memory` | `"1g"` | Container memory limit; a Docker memory string (a number with an optional `b` / `k` / `m` / `g` / `t` unit, `kb` / `kib` style too, e.g. `512m`, `1GiB`), anything else is a `ConfigError` |
| `docker_cpus` | `"2"` | Container CPU limit; must be a positive number (string or number), else a `ConfigError` |
| `docker_pids_limit` | `256` | Container process limit; an integer ≥ -1. `null` and `0` keep 256 (Docker would read `--pids-limit 0` as unlimited); only an explicit `-1` means unlimited |
| `sandbox_memory_mb` | `2048` | `local_subprocess` only: Linux enforces the address-space cap. On macOS treat it as best effort. Windows has no such cap. A failed POSIX limit request logs a warning. On POSIX it requests `RLIMIT_AS` for pytest and adds a CPU-time cap of the batch budget + 10 s; whatever this value, any single file the child writes is capped at 64 MiB with `RLIMIT_FSIZE` (a write beyond it gets `OSError: [Errno 27]`, classified as not run correctly rather than a defect). `null` keeps 2048; only an explicit `0` disables, and it disables the memory cap only (the CPU-time and per-file size caps stay). The Node sandbox sets no `RLIMIT_AS` (V8 would fail to start) and caps the heap with `--max-old-space-size=<value>` instead, keeping the CPU cap. Not a security boundary, just a stop on runaway memory / CPU use; the `docker` provider uses `docker_memory` / `docker_cpus` instead |
| `sandbox_max_copy_mb` | `200` | `local_subprocess` only (the Python or the Node sandbox): size cap (MiB, a non-negative integer; `null` / `0` keep 200, a negative or non-integer value is a `ConfigError`; a discovered config may only lower it) of the throwaway copy of the work directory that every local sandbox run executes in (#351). The size is estimated before the audit under the mutation copy's rules (`SKIPPED_DIRS`, dot directories, bytecode and symlinks to directories left out). Above the cap the run stops before any model call with exit 5: raise the cap or use `--sandbox docker`. The directories left out are absent from the copy, so a test reading them finds nothing |
| `node_bin` | `"node"` | Node executable (name or path) that runs JS/TS tests; detected the first time one is needed, needs >= 20 (>= 22.6 for `.ts`, type stripping). When it is missing or too old, JS/TS tests are reported as ERROR and as an evidence gap, never as a start-up failure. White-box JS/TS line coverage (`js_line_coverage_pct`) needs >= 20.11 or >= 21.3 (the gate is the `--disable-warning` passed along; the lcov reporter itself exists from 20.10 / 21.2), and Node >= 22.5 also gets `--test-coverage-include` / `--test-coverage-exclude` filters; on an older Node the tests still run and the coverage is N/A; nothing to configure |
| `sandbox_node_provider` | `null` | Sandbox for JS/TS tests: `null` follows `sandbox_provider`; set `local_subprocess` (local Node) or `docker` (Node container, which uses the image's own Node, so the host needs none) on its own. Any other value fails at start-up (exit 5) |
| `docker_node_image` | `"vibeharness-sandbox-node:latest"` | Node container image (`docker/sandbox-node.Dockerfile`, node:22-slim); the container sets `NODE_PATH=/work/<target>/node_modules` (for CommonJS) and bind-mounts `<target>/node_modules` read-only at `/sandbox/node_modules` for ESM resolution when it is a real directory |
| `sandbox_timeout_seconds` | `120` | Total timeout for one batched pytest run; on timeout the whole process tree is killed / the container removed. JS/TS modules are grouped 10 at a time, each group getting one such budget (each module runs in its own `node --test` process on what is left of its group's budget; Node pays a start-up per module, so the budget grows with the module count). `null` / `0` keep 120; a negative or non-integer value is a `ConfigError` (exit 5) |
| `per_test_timeout_seconds` | `30` | Per-test timeout used when a timed-out batch (Python or JS/TS) is re-run test by test, still within the batch budget; also the default `mutation_timeout_seconds`. `null` / `0` keep 30; a negative or non-integer value is a `ConfigError` (exit 5) |
| `mutation_testing` | `false` | Master switch for mutation testing (off by default); CLI `--mutation` / `--no-mutation` wins over it. Python only, fully offline, no model calls. Survival requires exit code zero, exactly the expected modules and only passing cases in each. |
| `mutation_max_mutants` | `20` | Mutant cap per run (≥ 1; `null` keeps 20); the rest are skipped and listed as an evidence gap. CLI `--mutation-max-mutants` overrides |
| `mutation_timeout_seconds` | same as `per_test_timeout_seconds` | Timeout (seconds) of the sandbox batch for one mutant; a timeout counts as killed. `null` / `0` follow `per_test_timeout_seconds` (`null` in the bundled config); a negative or non-integer value is a `ConfigError` (exit 5) |
| `mutation_min_score` | `70` | A score (percent, 0–100) below this is an evidence gap; it never causes `NEEDS_FIXES`. `null` keeps 70; out of range is a `ConfigError` (exit 5) |
| `mutation_max_copy_mb` | `200` | Size cap (MiB, a non-negative integer; `null` / `0` keep 200, a negative or non-integer value is a `ConfigError`) of the scratch copy of the work directory, i.e. the target directory, or the whole containing directory of a single-file target (so that is the likely case). The size is estimated before copying under the same rules the copy uses: it leaves out the directories symbol extraction skips (`SKIPPED_DIRS`, dot-names), bytecode and symlinks to directories. Above the cap no mutant runs and mutation testing has no conclusion, which is an evidence gap |

### `execution_mode` behavior

| Value | Behavior |
| :--- | :--- |
| `live` | Real models only. A missing key, a model definition without `api_key_env`, or a failed call raises `LLMGatewayError` immediately (the CLI aborts with exit code 4) |
| `hybrid` (default) | Calls real APIs when keys are present; falls back to the simulation engine on missing keys or failures, disclosed in the report's "執行來源 ／ Execution Provenance" table |
| `mock` | Simulation engine only (offline workflow preview; simulated output is unrelated to the target code, so the quality gate never yields `READY_TO_SHIP`) |

---

In every execution mode, the gate counts only failed black-box tests as classified failures. A retried model response contributes to usage, while its final outcome determines the logical call count.

## The `models` section

Each **key** is a `model_alias` (referenced by the `agents` section's `model_alias`). Each alias supports:

| Field | Required | Description |
| :--- | :--- | :--- |
| `model` | ✅ | A [litellm model string](https://docs.litellm.ai/docs/providers), e.g. `"claude-sonnet-5-5"`, `"zai/glm-5.3"`, `"gemini/gemini-3.8-flash"`. Prefer versioned ids over moving aliases (e.g. `deepseek/deepseek-v4-pro` rather than `deepseek-chat`) so a provider-side model swap shows up in the report. Missing or empty is a `ConfigError` at start-up (exit 5); leading and trailing whitespace is stripped (for `fallback_model` too) |
| `api_key_env` | Required for live mode | Name of the environment variable holding the API key. The key is passed explicitly to litellm, so providers whose litellm default env var differs from `api_key_env` still authenticate. Without this field, live calls raise `LLMGatewayError` |
| `fallback_model` | Optional | Litellm model string tried **once** after the primary model still fails after `max_retries`; the report records which model was actually used. Must be a non-empty string or `null`, else a `ConfigError` at start-up (exit 5) A shared fallback has one independent vote per finding. Cached replies keep their recorded model identity. The gate counts both responding verifier models when one alias switches models across batches. |
| `api_base` | Optional | Custom API endpoint (e.g. a self-hosted OpenAI-compatible gateway at `https://llm-gateway.example.com/v1`, or a local Ollama at `http://localhost:11434`). **Must be `https://`** (`base_url` is never read: setting it is a `ConfigError` at start-up, use `api_base`); plain `http://` is accepted only for loopback hosts (`localhost` / `127.0.0.1` / `::1`); anything else fails at startup with `ConfigError` (exit 5). Target source code is sent to these endpoints, so only allow-listed endpoints are accepted (OWASP LLM04:2026 Supply Chain) |
| `aws_profile_name` / `aws_region_name` | Optional | For models that authenticate through the AWS credential chain (e.g. `bedrock/...`), use these instead of `api_key_env`: the named AWS profile (SSO included) and region; a configured profile counts as live credentials. `aws_region_name` is passed to litellm only together with `aws_profile_name` (on its own it is ignored, apart from being part of the cache key) |
| `price_per_million_input` / `price_per_million_output` | Optional | Price per million tokens (USD, non-negative); with both set, `--estimate` prints the model's estimated cost, otherwise tokens only. Never used to control spend (use `max_model_calls`) Fallback usage is priced using a matching model and endpoint configuration. Missing or conflicting rates leave that call’s cost unknown. |
| `extra_params` | Optional | Extra parameters passed verbatim to litellm (a mapping), e.g. `{thinking: {type: disabled}}` or `{reasoning_effort: low}`, so a reasoning model does not spend the whole output budget thinking; anything but a mapping is a `ConfigError` at start-up. Reserved keys are refused (a `ConfigError` at start-up, exit 5): the endpoint and credentials `api_base`, `base_url`, `api_key`, `api_version`, `custom_llm_provider`, `aws_*` (`aws_profile_name`, `aws_region_name`, `aws_access_key_id`, `aws_secret_access_key`, `aws_session_token`, `aws_bedrock_runtime_endpoint`, `aws_role_name`, `aws_web_identity_token`), and the harness-controlled `model`, `messages`, `timeout`, `request_timeout`, `num_retries`, `max_retries`, `fallbacks`, `stream`; otherwise they would bypass the https check on `api_base` and send the audited code to an arbitrary host. The output-token caps `max_tokens`, `max_completion_tokens` and `max_output_tokens` are refused too (they would override `max_output_tokens`, so `--estimate` and the cache key would see the wrong cap). So are litellm's canned-response keys `mock_response`, `mock_tool_calls`, `mock_timeout` and `mock_delay` (they return a fake answer with no network call, so simulated output would be booked as live evidence), and `ssl_verify` (turning TLS verification off would make the https check meaningless). Every other litellm parameter that changes the destination or the credentials is reserved as well: alias spellings (`apikey`, `token`), routing (`model_list`, `deployment_id`, `engine`, `organization`, `use_litellm_proxy`, `custom_endpoint`, `sagemaker_base_url`, `deployment_url`), headers that could override Authorization (`extra_headers`, `headers`, `provider_specific_header`), caller-supplied clients (`client`, `shared_session`), and cloud credentials and projects (`azure_ad_token`, `azure_ad_token_provider`, `azure_*`, `tenant_id`, `client_id`, `client_secret`, `vertex_project`, `vertex_location`, `vertex_credentials`, `vertex_ai_*`, `watsonx_*`, `project_id`, `account_id`, `oci_*`, `gigachat_*`, the remaining `aws_*`), the auth switches `use_xai_oauth`, `use_psc_endpoint_format` and `use_bearer_for_custom_base`, and litellm's internal hooks `logger_fn`, `litellm_logging_obj`, `proxy_server_request` and `_litellm_internal_model_credentials`; litellm's logging / callback parameters are reserved too, since they forward the full prompt and answer (the audited code) to third-party observability services: `callbacks`, `success_callback`, `failure_callback`, `_async_success_callback` and any other key whose name contains `callback`, `metadata` / `litellm_metadata` / `litellm_params` (litellm reads the same callback parameters from them, e.g. `metadata.langfuse_host`), `litellm_trusted_callback_vars`, `verbose` and `litellm_request_debug`; so are `prompt_id`, `prompt_variables`, `prompt_version`, `prompt_environment`, `litellm_system_prompt`, `model_alias_map`, `custom_prompt_dict`, `context_window_fallback_dict`, `routing_strategy`, `retry_policy`, `retry_strategy`, `force_timeout`, `client_side_timeout`, `azure` and `data_residency`, which rewrite the request or send it to another model. Any key starting with `aws_`, `azure_`, `vertex_`, `oci_`, `watsonx_`, `gigachat_`, or an observability integration prefix such as `langfuse_`, `langsmith_`, `gcs_`, `s3_`, `dd_`, `datadog_`, `helicone_`, `lunary_`, `humanloop_`, `arize_`, `posthog_`, `braintrust_`, `slack_`, `newrelic_`, `wandb_`, `otel_` or `signoz_`, or with a `_`-separated name part `api_key` / `apikey`, `key` (`signoz_ingestion_key`, `public_key`, ...; `cache_key`, e.g. `prompt_cache_key`, only names a cache entry and is allowed), `token` (`access_token`, `api_token`, `id_token`, ...), `secret`, `password`, `credential(s)`, `endpoint`, `url`, `api_base`, `base_url`, `proxy`, `header(s)`, `webhook`, `host` or `bucket`, is refused too; cost overrides that only change the price (a `cost` name part, e.g. `input_cost_per_token`, `output_cost_per_token`, `cache_read_input_token_cost`) do not change the destination and are allowed. Use `api_base` for the endpoint, `global.timeout_seconds` / `max_retries` for timeouts and retries, and `max_output_tokens` for the output cap |
| `max_output_tokens` | Optional | Overrides `global.max_output_tokens` (`null` means unset, so the global value applies). Reasoning models (GLM, DeepSeek, Gemini 3) count thinking tokens against this limit; too small a value yields empty or cut-off answers, reported as "output truncated at the max_output_tokens limit" |
| `send_temperature` | Optional | `true` (the default) or `false`; anything else, `null` included, is a `ConfigError` at start-up (exit 5), and so is `false` with a `temperature` in `extra_params`, which would put it back. With `false` the alias's calls carry no `temperature`, to the primary and the `fallback_model` alike, in a run and in `--check-models`, and the agents' `temperature` has no effect on that alias: some models reject the parameter (`claude-sonnet-5-5` and, on Bedrock, Haiku 5.5 answer "`temperature` is deprecated for this model") and litellm's `drop_params` does not know it. The response cache keeps such requests apart from those that send `temperature`; with `true` or unset, cache keys are unchanged. Not security-sensitive, so a discovered `vibeharness.yaml` may set it. The bundled `claude` alias sets `false` |
| `provider` | Optional | **Label only — not read by the code** (routing is determined entirely by the litellm model string) |

Built-in aliases and defaults:

| Alias | model | api_key_env | fallback_model |
| :--- | :--- | :--- | :--- |
| `claude` | `claude-sonnet-5-5` (`send_temperature: false`) | `ANTHROPIC_API_KEY` | `claude-haiku-4-5-20251001` |
| `glm` | `zai/glm-5.3` (Zhipu AI / Z.AI, litellm `zai/` provider) | `ZAI_API_KEY` | `zai/glm-5.3-flash` |
| `deepseek` | `deepseek/deepseek-v4-pro` | `DEEPSEEK_API_KEY` | `deepseek/deepseek-v4-flash` |
| `gemini` | `gemini/gemini-3.8-flash` | `GEMINI_API_KEY` | `gemini/gemini-3.5-flash` |

> Note: `gemini-2.5-flash` is no longer available to newly issued Google API keys; use a 3.x version.
>
> Data handling: target source code is sent to every provider an agent points at (after invisible Unicode is stripped and hard-coded secrets are redacted to `<REDACTED:kind>`), so only configure providers whose data-retention terms you accept. Each call record in the report carries a `prompt_sha256` (SHA-256 of the system + user prompt), so an audit can tie a verdict to its exact inputs without the report storing the code.
>
> Network: by default litellm fetches its model cost map from GitHub over HTTPS when it is imported, even for `mock` and `--estimate`. VibeHarness sets `LITELLM_LOCAL_MODEL_COST_MAP=True` before importing litellm (only when the variable is not already set), so the cost map bundled with litellm is used and `mock` and `--estimate` make no network call at all; set `LITELLM_LOCAL_MODEL_COST_MAP=False` yourself to let litellm fetch the latest map.

---

## The `agents` section

Each **key** is an `agent_id` and supports:

| Field | Default | Description |
| :--- | :--- | :--- |
| `model_alias` | none (resolves to `unconfigured`) | Points at a `models` alias; **this is the field that actually routes the model**. Omitted, `null` or `unconfigured` means no model and no key: `hybrid` simulates that agent, `live` fails with `LLMGatewayError`; an alias missing from `models` (a typo) is a `ConfigError` at start-up (exit 5) |
| `temperature` | `0.2` | Sampling temperature (`0.0` recommended for verification/voting agents); must be a number between 0 and 2 (validated at start-up); `null` means omitted (`0.2`). It is sent with litellm's `drop_params=True`, so a model that does not support it (or only accepts a fixed value) has it dropped instead of failing the call |
| `name` | — | For `whitebox_reviewer_*`: the reviewer name used in its prompt and in the report ("Identified by ..."; a discovered config may not change it from the bundled value); descriptive only for other agents |
| `focus` | — | For `whitebox_reviewer_*`: the review focus, **inserted into the reviewer's prompt** (default "General correctness and security defects"; a discovered config may not change it from the bundled value) |
| `role` | — | Descriptive only; not read by the code |

### What actually takes effect (important)

- **White-box reviewers are config-driven**: every entry prefixed with `whitebox_reviewer_` is a reviewer, each with its own `name`, `model_alias`, `temperature`, and `focus`; **adding or removing entries changes the ensemble**. Finding ids are prefixed with the first three letters of the model alias (`WB-CLA-01`, `WB-DEE-01`, `WB-GLM-01`, `WB-GEM-01`). Reviewers may return an optional `owasp_mapping` (e.g. `LLM01:2026`, `API1:2023`), shown next to the finding in the report. With no `whitebox_reviewer_*` entries the white-box review is skipped and listed as an evidence gap (the verdict cannot be `READY_TO_SHIP`).
- Provider diagnostics redact unquoted API key values and quota identifiers labelled `api_key`. A live transport failure suppresses the original exception traceback.
- Black-box classification splits invalid multi-test batches with at least two retries. With `retry_invalid_output: 4` or `5`, a batch of four or more with only one invalid half splits that half again. Otherwise each invalid half gets one more attempt. All calls stay within `max_model_calls`. The default of 1 does not split. Classifiers check the claimed asset and trust boundary. Retained Breaches with functional dissent show the functional vote count. An independent verifier flagging contradictory declarations for that test with `basis: conflict` takes precedence. The report shows the conflict instead and keeps the Breach even with a hardening majority. A conflict needs a reason and two distinct sourced excerpts. An unverified flag still blocks demotion.
- White-box verifiers are instructed to reject only with counterevidence and vote `unsure` when a required contract, dependency or measurement is missing. Set `models.<alias>.verifier_json_schema: true` in an explicit configuration to request native structured output for white-box verification only (off by default). Both primary and fallback must support JSON Schema. Omit `extra_params.response_format`. Local vote validation still applies.
- When the source and reported cause identify the same unconditional increment after floor division, reports with different OWASP labels stay separate and link through `related_finding_ids`. This link grants no votes.
- **Cross-verification is dynamic**: Verifier entries matching `whitebox_verifier_*` are sorted by agent ID and grouped by the model their aliases resolve to. The first verifier in each group is retained, and each duplicate is skipped with a warning. Each responding model contributes at most one vote per finding, even when multiple verifiers use the same fallback model. Each finding is voted on only by models that did *not* report it (models never judge their own findings); a defect also reported by another model (recorded during deduplication) counts as one confirm vote. If no verifier batch is needed, arbitration applies when there is at least one non-simulated finding and each such finding has independent corroboration. If batches are dispatched but none returns a valid confirm or reject, the findings remain unverified hypotheses (confirmed count: N/A). When at least two distinct reviewer models are configured, having fewer than two distinct verifier models, or having non-simulated findings without decisive cross-verification (all `unsure` or unusable), records a `NO_CROSS_VERIFICATION` Evidence gap (capping the Verdict at `INCONCLUSIVE`, never `READY_TO_SHIP`).
- The remaining agents (test generator, threat modeler, scenario synthesizer) are invoked with fixed `agent_id`s; the config controls their model and temperature. The static check ignores literal and tuple assertions in Python, unreachable statements after a direct return, raise or pytest skip, constant-false branches and assertions caught without a re-raise. In JS/TS, `assert.ok(true)` and a throw under `if (false)` alone do not count. These checks cover common forms and cannot prove test effectiveness.
- **The verifiers also classify black-box failures**: each black-box failure that would be a Breach goes to the `whitebox_verifier_*` agents minus the model of `blackbox_test_synthesizer` (the model that wrote the tests never judges them), which vote `defect` / `functional` / `hardening` / `unsure`. A `hardening` vote names its basis, `never_promised` or `attacker_model`, and quotes at least 20 non-whitespace characters from a target code file or a `trust_boundary_docs` document, with that file's path; a quote not found verbatim (whitespace normalized) counts as `unsure` (#431). Only a strict majority of `hardening` among those asked makes it a Hardening recommendation (`NEEDS_FIXES`, not `BLOCKED_CRITICAL_RISK`; `docs/adr/0001-hardening-recommendations-stop-at-needs-fixes.md`). So changing the synthesizer's `model_alias` changes which verifiers classify. A threat on the floor (STRIDE category Elevation of Privilege, Information Disclosure or Spoofing, or an `owasp_mapping` / `atlas_mapping` / title naming injection, broken access control or the other critical classes in ADR 0001, any case; #231) is demoted only when at least 2 verifiers are asked and every one votes `hardening` on `attacker_model` with a quote that passes; with fewer than 2 to ask it is not classified and stays a Breach (`docs/adr/0003-attacker-model-check-before-a-breach.md`). The classification calls count against `max_model_calls`; `--estimate` lists one scenario row per classifying verifier: threats × `failed_share` (0.3, the share of attack tests failing on their own assertion) failures, and with fewer than 2 verifiers also × `off_floor_share` (0.5, the share of those failures off the floor), 15 per call (#234, #431). Missing or unrecognized STRIDE labels still display as Tampering. They require the stricter demotion rule, including after duplicate threats merge. EoP, Privilege Escalation and Info Disclosure map to their standard categories.

### Current agents

| agent_id | Default `model_alias` | `temperature` | Responsibility |
| :--- | :--- | :--- | :--- |
| `whitebox_reviewer_claude` | claude | 0.2 | Logic & State: deep logical edge cases, unhandled exceptions, state inconsistencies, hidden null/type bugs |
| `whitebox_reviewer_deepseek` | deepseek | 0.1 | Safety & Defensive: input sanitization, injection (SQL/command/path), defensive guards, resource exhaustion, unsafe concurrency |
| `whitebox_reviewer_glm` | glm | 0.2 | Specification & Contract: API signature compliance, business-spec adherence, contract violations, authorization checks (BOLA/BFLA) |
| `whitebox_reviewer_gemini` | gemini | 0.2 | AI Integration & Supply Chain: OWASP Top 10 for LLM Applications 2026 (LLM01–LLM10) in code that calls models, plus hard-coded credentials and unpinned dependencies |
| `whitebox_verifier_claude` / `_deepseek` / `_glm` / `_gemini` | their matching models | 0.0 | Vote confirm / reject / unsure on findings reported by other models; minus the synthesizer's model, also vote defect / hardening / unsure on black-box failures |
| `whitebox_test_generator` | deepseek | 0.3 | Generates executable pytest tests targeting confirmed defects |
| `blackbox_threat_modeler` | claude | 0.2 | STRIDE, OWASP API and (for AI-integrated targets) OWASP LLM threat modeling |
| `blackbox_test_synthesizer` | deepseek | 0.2 | Turns threat scenarios into black-box attack scripts (BOLA, injection, rate limiting, prompt injection) |

---

## Common configuration examples

### Only one API key (point everything at a single model)

With only a Gemini key, change every `model_alias` in the `agents` section to `gemini` to run live mode:

```yaml
agents:
  whitebox_reviewer_claude:
    model_alias: "gemini"      # was claude
  whitebox_reviewer_deepseek:
    model_alias: "gemini"      # was deepseek
  whitebox_reviewer_glm:
    model_alias: "gemini"      # was glm
  whitebox_reviewer_gemini:
    model_alias: "gemini"      # already gemini
  whitebox_verifier_claude:
    model_alias: "gemini"
  whitebox_verifier_deepseek:
    model_alias: "gemini"
  whitebox_verifier_glm:
    model_alias: "gemini"
  whitebox_verifier_gemini:
    model_alias: "gemini"
  whitebox_test_generator:
    model_alias: "gemini"      # was deepseek
  blackbox_threat_modeler:
    model_alias: "gemini"      # was claude
  blackbox_test_synthesizer:
    model_alias: "gemini"      # was deepseek
```

> Note: with a single model family, **cross-model verification cannot run**: every finding comes from `gemini`, and verifiers never rule on their own model's findings, so no finding gets a vote, and the attack synthesizer is `gemini` too, so no verifier is left to classify black-box failures and every one that fails on its own assertion stays a Breach (none are filtered, the agreement ratio and the confirmed count show N/A, and only the first of the four verifier entries is kept, since they all route to `gemini`). The console warns "Fewer than two distinct reviewer models" and the run records an evidence gap (the verdict cannot be `READY_TO_SHIP`). The four reviewers still contribute their different `focus` areas, but agreement among copies of one model is consistency, not corroboration (OWASP LLM07:2026).

### Switch to the Docker sandbox

```yaml
global:
  sandbox_provider: "docker"
  docker_image: "vibeharness-sandbox:latest"   # requires docker build -t ... -f docker/sandbox.Dockerfile . first
  docker_node_image: "vibeharness-sandbox-node:latest"   # when the target has JS/TS: docker build -t ... -f docker/sandbox-node.Dockerfile .
  docker_network: "none"                        # use "host" (Linux) for black-box tests against a running service
  docker_memory: "1g"
  docker_cpus: "2"
  docker_pids_limit: 256
```

### Add a custom model and assign it to an agent

```yaml
models:
  my_model:
    model: "openai/qwen2.5-72b-instruct"   # any litellm-supported string (here: an OpenAI-compatible endpoint)
    api_key_env: "MY_API_KEY"
    api_base: "https://llm-gateway.example.com/v1"   # must be https (http only for localhost)
    fallback_model: "openai/qwen2.5-32b-instruct"   # uses the same api_key_env and api_base

agents:
  whitebox_reviewer_claude:
    model_alias: "my_model"
```

### Add a fifth reviewer

Any new `whitebox_reviewer_*` entry joins the ensemble; its `focus` goes straight into its prompt. Add a matching `whitebox_verifier_*` entry if that model should also vote on the other reviewers' findings:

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

An agent without `model_alias` (or with `null`) resolves to `unconfigured` (no model, no key): `hybrid` runs it on the simulation engine and discloses that in the report, `live` fails loudly with `LLMGatewayError` (exit 4). A `model_alias` that names an alias missing from `models` (e.g. a typo) fails at start-up with `ConfigError` (exit 5), not mid-run after paid calls. It is never silently routed to some other provider. A new alias such as `my_model`, a new `whitebox_reviewer_*` and custom reviewer `name` / `focus` values only work from a file passed with `--config`: a discovered `./vibeharness.yaml` that adds a model alias or a reviewer, customizes a reviewer's `name` / `focus` or changes a bundled alias's model strings exits 5.

---

## Related: `vibeharness/config/threat_rules.yaml`

The threat modeler reads a few fields of `vibeharness/config/threat_rules.yaml` as prompt guidance; everything else in that file (`code`, `target_components`, `cwe`, `atlas_tactics`, ...) is documentation and has no runtime effect.

| Section | Fields the code reads | When it is used |
| :--- | :--- | :--- |
| `stride_categories.<key>` | `name` / `common_vibe_bugs` | Always (`description` is documentation only; it is not sent in the prompt) |
| `owasp_api_top10[*]` | `id` / `name` | Always; ids are suggested for `owasp_mapping` |
| `owasp_llm_top10_2026[*]` | `id` / `name` / `common_vibe_bugs` / `atlas_techniques` | Only when the target imports an AI/LLM SDK (`openai`, `anthropic`, `litellm`, `langchain`, `transformers`, `@ai-sdk/*`, ...), detected deterministically and listed as `ai_components` in the report |

`owasp_llm_top10_2026` lists LLM01:2026 to LLM10:2026 of the OWASP Top 10 for LLM Applications 2026. The threat modeler is told to use those ids for `owasp_mapping` and the listed MITRE ATLAS technique ids for `atlas_mapping` (shown in the report's MITRE ATLAS column). `cwe` and `atlas_tactics` follow the 2026 document's Appendix A mapping tables (ATLAS content v2026.06, tactic level); `atlas_techniques` is the harness's own technique-level mapping, checked against ATLAS content release 2026.07.
