"""設定（core/settings.py）：只透過 load_settings 測試——每個鍵的 null／0／負數／錯誤型別規則、驗證順序、探索到的設定檔政策、
CLI 覆寫值與其來源、相對路徑警告，以及載入後唯讀的 models／agents。
Settings (core/settings.py): tested only through load_settings — every key's null / 0 / negative / wrong-type rule,
the validation order, the Discovered config policy, the CLI overrides and their sources, the relative-path warnings,
and the models / agents that are read-only once loaded."""
import copy
import json
import os
import pickle
import subprocess
import sys

import pytest
import yaml

from vibeharness.core.settings import (
    DEFAULT_CONFIG_PATH, ConfigError, FrozenDict, FrozenList, Overrides, Settings, load_settings, resolve_config,
)

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
with open(DEFAULT_CONFIG_PATH, encoding="utf-8") as _f:
    BUNDLED = yaml.safe_load(_f)


def _write(tmp_path, cfg, name="agents.yaml"):
    path = tmp_path / name
    path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    return str(path)


def _config(global_=None, models=None, agents=None):
    """內建設定檔的副本，套上變更；值為 ... 表示刪除該鍵 ／ A copy of the Bundled config with changes; a value of ... deletes the key."""
    cfg = copy.deepcopy(BUNDLED)
    for section, changes in (("global", global_), ("models", models), ("agents", agents)):
        for key, value in (changes or {}).items():
            if isinstance(value, dict) and isinstance(cfg[section].get(key), dict):
                for sub, v in value.items():
                    if v is ...:
                        cfg[section][key].pop(sub, None)
                    else:
                        cfg[section][key][sub] = v
            elif value is ...:
                cfg[section].pop(key, None)
            else:
                cfg[section][key] = value
    return cfg


def _load(tmp_path, origin="explicit", overrides=None, **sections):
    return load_settings(_write(tmp_path, _config(**sections)), origin=origin, overrides=overrides)


def test_null_docker_keys_keep_their_defaults(tmp_path):
    """重現：null 的 docker_network／docker_memory／docker_cpus／docker_bin 過去是錯誤；現在保留預設值。
    Reproduction: a null docker_network / docker_memory / docker_cpus / docker_bin used to be an error; it now keeps the default."""
    nulls = {key: None for key in ("docker_network", "docker_memory", "docker_cpus", "docker_bin", "docker_pids_limit",
                                   "docker_image", "docker_node_image")}
    s = _load(tmp_path, global_={"sandbox_provider": "docker", **nulls})
    d = s.sandbox.docker
    assert (d.network, d.memory, d.cpus, d.bin, d.pids_limit, d.image) == ("none", "1g", "2", "docker", 256, "vibeharness-sandbox:latest")
    assert s.node.image == "vibeharness-sandbox-node:latest"


def test_null_mutation_settings_keep_the_defaults(tmp_path):
    """mutation_* 的 null（以及 timeout／copy 的 0）保留預設值 ／ null mutation_* (and 0 for timeout / copy) keep the defaults."""
    m = _load(tmp_path, global_={"mutation_max_mutants": None, "mutation_min_score": None, "mutation_timeout_seconds": 0,
                                 "mutation_max_copy_mb": None, "per_test_timeout_seconds": 45}).mutation
    assert (m.max_mutants, m.min_score, m.timeout, m.max_copy_mb) == (20, 70.0, 45, 200)


def test_the_python_and_node_sandboxes_share_one_validated_timeout(tmp_path):
    """兩個沙盒共用同一組驗證過的設定，不會各自解讀（例如逾時 0 一邊是 0、一邊是 120）。
    Both sandboxes share one validated set of settings, so a value is never interpreted differently (e.g. a timeout
    of 0 becoming 0 on one side and 120 on the other)."""
    s = _load(tmp_path, global_={"sandbox_timeout_seconds": 0, "sandbox_node_provider": "docker"})
    assert s.sandbox.timeout == 120 and s.node.image == "vibeharness-sandbox-node:latest"


def test_bundled_config_resolves_to_the_documented_defaults():
    s = load_settings(DEFAULT_CONFIG_PATH, origin="bundled")
    assert isinstance(s, Settings) and s.origin == "bundled" and s.warnings == ()
    g = s.gateway
    assert (g.execution_mode, g.max_model_calls, g.max_concurrent_calls, g.retry_invalid_output) == ("hybrid", None, 6, 1)
    assert (g.timeout_seconds, g.max_retries, g.max_output_tokens, g.cache_dir, g.cache_only) == (180, 2, 16384, None, False)
    assert set(g.models) == {"claude", "deepseek", "gemini", "glm"} and "whitebox_reviewer_claude" in g.agents
    sb = s.sandbox
    assert (sb.provider, sb.timeout, sb.per_test_timeout, sb.memory_mb) == ("local_subprocess", 120, 30, 2048)
    assert (sb.docker.pids_limit, sb.docker.network, sb.docker.memory, sb.docker.cpus, sb.docker.bin) == (256, "none", "1g", "2", "docker")
    assert (s.node.provider, s.node.node_bin, s.node.image) == ("local_subprocess", "node", "vibeharness-sandbox-node:latest")
    m = s.mutation
    assert (m.enabled, m.max_mutants, m.timeout, m.min_score, m.max_copy_mb) == (False, 20, 30, 70.0, 200)
    assert (s.scope.max_files, s.scope.max_file_bytes, s.scope.include, s.scope.exclude) == (50, 1_000_000, (), ())
    assert s.sources == {"mutation_testing": "config"}


# --- 每個鍵的規則（docs/configuration.md）／ every key's rule (docs/configuration.md) -----------------

def _get(s, attr):
    obj = s
    for part in attr.split("."):
        obj = getattr(obj, part)
    return obj


DOCKER = {"sandbox_provider": "docker"}
NODE_DOCKER = {"sandbox_node_provider": "docker"}
RULES = [
    # (global 變更, Settings 屬性, 期望值；或 ConfigError 訊息片段) ／ (global changes, Settings attribute, expected value; or a ConfigError message fragment)
    ({"execution_mode": None}, "gateway.execution_mode", "hybrid"),
    ({"execution_mode": "mock"}, "gateway.execution_mode", "mock"),
    ({"execution_mode": "fast"}, None, "Unknown execution_mode 'fast' (expected live, hybrid or mock)"),
    ({"max_model_calls": None}, "gateway.max_model_calls", None),
    ({"max_model_calls": 0}, "gateway.max_model_calls", None),
    ({"max_model_calls": 7}, "gateway.max_model_calls", 7),
    ({"max_model_calls": -1}, None, "global.max_model_calls must be a non-negative integer, got -1"),
    ({"max_model_calls": True}, None, "global.max_model_calls must be a non-negative integer, got True"),
    ({"max_concurrent_calls": ...}, "gateway.max_concurrent_calls", 6),
    ({"max_concurrent_calls": None}, "gateway.max_concurrent_calls", 6),
    ({"max_concurrent_calls": 0}, "gateway.max_concurrent_calls", 6),
    ({"max_concurrent_calls": 2.5}, None, "global.max_concurrent_calls must be a non-negative integer, got 2.5"),
    ({"retry_invalid_output": None}, "gateway.retry_invalid_output", 1),
    ({"retry_invalid_output": 0}, "gateway.retry_invalid_output", 0),
    ({"retry_invalid_output": 6}, None, "global.retry_invalid_output must be an integer between 0 and 5, got 6"),
    ({"timeout_seconds": None}, "gateway.timeout_seconds", 180),
    ({"timeout_seconds": 2.5}, "gateway.timeout_seconds", 2.5),
    ({"timeout_seconds": 0}, None, "global.timeout_seconds must be a number >= 1, got 0"),
    ({"max_retries": None}, "gateway.max_retries", 2),
    ({"max_retries": 0}, "gateway.max_retries", 0),
    ({"max_retries": 1.5}, None, "global.max_retries must be an integer >= 0, got 1.5"),
    ({"max_output_tokens": None}, "gateway.max_output_tokens", 16384),
    ({"max_output_tokens": 0}, None, "global.max_output_tokens must be an integer >= 1, got 0"),
    ({"sandbox_timeout_seconds": None}, "sandbox.timeout", 120),
    ({"sandbox_timeout_seconds": 0}, "sandbox.timeout", 120),
    ({"sandbox_timeout_seconds": -1}, None, "global.sandbox_timeout_seconds must be a non-negative integer, got -1"),
    ({"per_test_timeout_seconds": None}, "sandbox.per_test_timeout", 30),
    ({"per_test_timeout_seconds": 0}, "sandbox.per_test_timeout", 30),
    ({"per_test_timeout_seconds": "x"}, None, "global.per_test_timeout_seconds must be a non-negative integer, got 'x'"),
    # null 保留預設值，只有明確的 0 停用上限 ／ null keeps the default, only an explicit 0 disables the cap
    ({"sandbox_memory_mb": None}, "sandbox.memory_mb", 2048),
    ({"sandbox_memory_mb": 0}, "sandbox.memory_mb", 0),
    ({"sandbox_memory_mb": ...}, "sandbox.memory_mb", 2048),
    ({"sandbox_memory_mb": 512}, "sandbox.memory_mb", 512),
    ({"sandbox_memory_mb": -5}, None, "global.sandbox_memory_mb must be a non-negative integer, got -5"),
    ({"sandbox_provider": None}, "sandbox.provider", "local_subprocess"),
    ({"sandbox_provider": "k8s"}, None, "sandbox_provider 'k8s' is not implemented; supported: 'local_subprocess', 'docker'"),
    ({**DOCKER}, "node.provider", "docker"),  # null 的 sandbox_node_provider 跟隨 sandbox_provider ／ a null node provider follows
    ({"sandbox_node_provider": "k8s"}, None, "sandbox_node_provider 'k8s' is not implemented"),
    # docker_* 只在任一沙盒用 docker 時才驗證 ／ docker_* is validated only when either sandbox uses docker
    ({"docker_pids_limit": -2}, "sandbox.docker.pids_limit", 256),
    ({**DOCKER, "docker_pids_limit": None}, "sandbox.docker.pids_limit", 256),
    ({**DOCKER, "docker_pids_limit": 0}, "sandbox.docker.pids_limit", 256),
    ({**DOCKER, "docker_pids_limit": -1}, "sandbox.docker.pids_limit", -1),
    ({**DOCKER, "docker_pids_limit": 64}, "sandbox.docker.pids_limit", 64),
    ({**DOCKER, "docker_pids_limit": "lots"}, None, "global.docker_pids_limit must be an integer (-1 = unlimited), got 'lots'"),
    ({**DOCKER, "docker_pids_limit": True}, None, "global.docker_pids_limit must be an integer (-1 = unlimited), got True"),
    ({**NODE_DOCKER, "docker_pids_limit": -2}, None, "global.docker_pids_limit must be an integer (-1 = unlimited), got -2"),
    ({**DOCKER, "docker_network": " host "}, "sandbox.docker.network", "host"),
    ({**DOCKER, "docker_network": ""}, None, "global.docker_network must be a non-empty string"),
    ({**DOCKER, "docker_memory": "512m"}, "sandbox.docker.memory", "512m"),
    ({**DOCKER, "docker_memory": "lots"}, None, "global.docker_memory must be a Docker memory string"),
    *[({**DOCKER, "docker_memory": m}, "sandbox.docker.memory", m) for m in ("512mb", "1GiB", "2g", "1073741824")],
    ({**DOCKER, "docker_memory": " 512m "}, "sandbox.docker.memory", "512m"),
    ({**DOCKER, "docker_cpus": " 1.5 "}, "sandbox.docker.cpus", "1.5"),
    # 純本機設定檔裡殘留的 docker 鍵不擋啟動 ／ stale docker keys in a local-only config never block start-up
    ({"docker_memory": 1, "docker_network": None, "docker_cpus": "two"}, "sandbox.docker.memory", "1g"),
    ({**DOCKER, "docker_image": 123}, None, "docker_image must be a non-empty string"),
    ({**DOCKER, "docker_cpus": 1.5}, "sandbox.docker.cpus", "1.5"),
    ({**DOCKER, "docker_cpus": 0}, None, "global.docker_cpus must be a positive number, got 0"),
    ({**DOCKER, "docker_bin": " "}, None, "global.docker_bin must be a non-empty string"),
    ({**DOCKER, "docker_image": " img:1 "}, "sandbox.docker.image", "img:1"),
    ({**DOCKER, "docker_image": ""}, None, "docker_image must be a non-empty string"),
    ({"docker_image": ""}, "sandbox.docker.image", "vibeharness-sandbox:latest"),
    ({**NODE_DOCKER, "docker_node_image": ""}, None, "docker_node_image must be a non-empty string"),
    # 只有 Node 沙盒用 docker 時才驗證 ／ validated only when the Node sandbox uses docker
    ({"docker_node_image": ""}, "node.image", ""),
    ({**NODE_DOCKER, "docker_node_image": None}, "node.image", "vibeharness-sandbox-node:latest"),
    ({"node_bin": None}, "node.node_bin", "node"),
    ({"node_bin": "/opt/node/bin/node"}, "node.node_bin", "/opt/node/bin/node"),
    ({"mutation_testing": None}, "mutation.enabled", False),
    ({"mutation_testing": True}, "mutation.enabled", True),
    ({"mutation_testing": "yes"}, None, "global.mutation_testing must be true or false, got 'yes'"),
    ({"mutation_max_mutants": None}, "mutation.max_mutants", 20),
    ({"mutation_max_mutants": 0}, None, "global.mutation_max_mutants must be an integer >= 1, got 0"),
    ({"mutation_timeout_seconds": None, "per_test_timeout_seconds": 12}, "mutation.timeout", 12),
    ({"mutation_timeout_seconds": 0}, "mutation.timeout", 30),
    ({"mutation_min_score": None}, "mutation.min_score", 70.0),
    ({"mutation_min_score": 101}, None, "global.mutation_min_score must be a number between 0 and 100, got 101"),
    ({"mutation_max_copy_mb": 0}, "mutation.max_copy_mb", 200),
    ({"mutation_max_copy_mb": -1}, None, "global.mutation_max_copy_mb must be a non-negative integer, got -1"),
    ({"mutation_timeout_seconds": -1}, None, "global.mutation_timeout_seconds must be a non-negative integer, got -1"),
    ({"max_files": 0}, "scope.max_files", 50),
    ({"max_files": None}, "scope.max_files", 50),
    ({"max_files": -3}, None, "global.max_files must be a non-negative integer, got -3"),
    ({"max_file_bytes": None}, "scope.max_file_bytes", 1_000_000),
    ({"include": "src/*"}, "scope.include", ("src/*",)),
    ({"include": [" a/* ", "b"]}, "scope.include", ("a/*", "b")),
    ({"exclude": None}, "scope.exclude", ()),
    ({"exclude": [""]}, None, "global.exclude must be a list of glob patterns, got ['']"),
    # #374：python_paths 是相對於工作目錄的目錄清單，存成以 / 分隔的正規化形式；存在與否在稽核開始前才查
    # #374: python_paths is a list of directories relative to the work directory, stored normalized with / separators;
    # whether they exist is checked before the audit
    ({"python_paths": None}, "sandbox.python_paths", ()),
    ({"python_paths": ["app", "a\\b/", "./c/../d"]}, "sandbox.python_paths", ("app", "a/b", "d")),
    ({"python_paths": "app"}, None, "global.python_paths must be a list of directories relative to the target, "
                                    "got 'app'"),
    ({"python_paths": [""]}, None, "global.python_paths must be a list of directories relative to the target, got ['']"),
    ({"python_paths": [3]}, None, "global.python_paths must be a list of directories relative to the target, got [3]"),
    ({"python_paths": ["/abs"]}, None, "global.python_paths entries must be relative to the target, got '/abs'"),
    ({"python_paths": ["C:\\abs"]}, None, "global.python_paths entries must be relative to the target, got 'C:\\\\abs'"),
    ({"python_paths": ["\\\\srv\\share"]}, None,
     "global.python_paths entries must be relative to the target, got '\\\\\\\\srv\\\\share'"),
    ({"python_paths": ["a", "./a/"]}, None, "global.python_paths lists the same directory twice: 'a'"),
]


@pytest.mark.parametrize("changes, attr, expected", RULES, ids=[repr(c) for c, _, _ in RULES])
def test_each_global_key_follows_its_documented_rule(tmp_path, changes, attr, expected):
    if attr is None:
        with pytest.raises(ConfigError) as info:
            _load(tmp_path, global_=changes)
        assert expected in str(info.value)
    else:
        assert _get(_load(tmp_path, global_=changes), attr) == expected


MODEL_RULES = [
    ({"claude": {"model": ""}}, None, "models.claude.model must be a non-empty litellm model string, got ''"),
    ({"claude": {"model": ...}}, None, "models.claude.model must be a non-empty litellm model string, got None"),
    ({"claude": {"model": "  claude-x  ", "fallback_model": " f "}}, "claude", {"model": "claude-x", "fallback_model": "f"}),
    ({"claude": {"fallback_model": ""}}, None, "models.claude.fallback_model must be a non-empty string or null, got ''"),
    ({"claude": {"base_url": "https://x"}}, None, "models.claude.base_url is not read; use models.claude.api_base"),
    ({"claude": {"api_base": "http://evil.example"}}, None, "models.claude.api_base must be an https:// URL"),
    ({"claude": {"api_base": "http://localhost:4000"}}, "claude", {"api_base": "http://localhost:4000"}),
    ({"claude": {"max_output_tokens": 0}}, None, "models.claude.max_output_tokens must be an integer >= 1, got 0"),
    ({"claude": {"price_per_million_input": -1}}, None, "models.claude.price_per_million_input must be a number >= 0"),
    ({"claude": {"extra_params": ["a"]}}, None, "models.claude.extra_params must be a mapping of litellm parameter names"),
    ({"claude": {"extra_params": {"max_tokens": 1}}}, None, "models.claude.extra_params must not set the output-token cap: max_tokens"),
    ({"claude": {"extra_params": {"api_key": "k"}}}, None, "must not set reserved litellm parameter(s): api_key"),
]


@pytest.mark.parametrize("models, alias, expected", MODEL_RULES, ids=[repr(m) for m, _, _ in MODEL_RULES])
def test_models_rules(tmp_path, models, alias, expected):
    if alias is None:
        with pytest.raises(ConfigError) as info:
            _load(tmp_path, models=models)
        assert expected in str(info.value)
    else:
        info = _load(tmp_path, models=models).gateway.models[alias]
        assert {k: info[k] for k in expected} == expected


def test_agent_aliases_and_temperatures_are_checked(tmp_path):
    with pytest.raises(ConfigError, match=r"model_alias 'typo' is not defined in the models section \(defined: claude, deepseek, gemini, glm\)"):
        _load(tmp_path, agents={"whitebox_reviewer_claude": {"model_alias": "typo"}})
    with pytest.raises(ConfigError, match="agents.whitebox_reviewer_claude.temperature must be a number between 0 and 2, got 3"):
        _load(tmp_path, agents={"whitebox_reviewer_claude": {"temperature": 3}})
    for alias in (None, "unconfigured"):
        assert _load(tmp_path, agents={"whitebox_reviewer_claude": {"model_alias": alias}})


def test_alias_for_resolves_every_agent(tmp_path):
    g = _load(tmp_path, agents={"whitebox_reviewer_claude": {"model_alias": None},
                                "whitebox_reviewer_glm": {"model_alias": "unconfigured"}}).gateway
    assert g.alias_for("whitebox_reviewer_gemini") == "gemini"
    assert g.alias_for("whitebox_reviewer_claude") == "unconfigured" == g.alias_for("whitebox_reviewer_glm")
    assert g.alias_for("no_such_agent") == "unconfigured"


def test_cache_dir_is_created_and_must_be_writable(tmp_path):
    cache = tmp_path / "nested" / "cache"
    assert _load(tmp_path, global_={"cache_dir": str(cache)}).gateway.cache_dir == str(cache) and cache.is_dir()
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    with pytest.raises(ConfigError, match="cannot be created"):
        _load(tmp_path, global_={"cache_dir": str(blocker / "cache")})


def test_file_structure_errors(tmp_path):
    with pytest.raises(ConfigError, match="Agent config not found"):
        load_settings(str(tmp_path / "missing.yaml"), origin="explicit")
    (tmp_path / "list.yaml").write_text("- a\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="must be a YAML mapping at the top level, got list"):
        load_settings(str(tmp_path / "list.yaml"), origin="explicit")
    (tmp_path / "empty.yaml").write_text("", encoding="utf-8")
    assert load_settings(str(tmp_path / "empty.yaml"), origin="explicit").gateway.models == {}


def test_config_errors_are_value_errors():
    assert issubclass(ConfigError, ValueError)


# --- 驗證順序 ／ validation order ---------------------------------------------------------------

@pytest.mark.parametrize("changes, first", [
    ({"max_model_calls": -1, "sandbox_timeout_seconds": -1}, "global.max_model_calls"),
    ({"sandbox_timeout_seconds": -1, "mutation_max_mutants": 0}, "global.sandbox_timeout_seconds"),
    ({"mutation_max_mutants": 0, "max_files": -1}, "global.mutation_max_mutants"),
    ({"max_files": -1, "include": [""]}, "global.max_files"),
    ({"timeout_seconds": 0, "retry_invalid_output": 9}, "global.timeout_seconds"),
])
def test_the_first_error_follows_the_former_start_up_order(tmp_path, changes, first):
    """閘道的鍵先於沙盒、沙盒先於突變測試、突變測試先於檔案上限：多個錯誤時最先回報的不變。
    The gateway's keys before the sandbox, the sandbox before mutation testing, mutation testing before the file limits:
    with several errors the first one reported is unchanged."""
    with pytest.raises(ConfigError) as info:
        _load(tmp_path, global_=changes)
    assert first in str(info.value)


def test_a_bad_agent_alias_is_reported_before_a_bad_sandbox_key(tmp_path):
    with pytest.raises(ConfigError, match="model_alias 'typo'"):
        _load(tmp_path, global_={"sandbox_memory_mb": -1}, agents={"whitebox_reviewer_claude": {"model_alias": "typo"}})


# --- 探索到的設定檔 ／ Discovered config ----------------------------------------------------------

def test_a_discovered_config_may_not_set_security_sensitive_keys(tmp_path):
    path = _write(tmp_path, _config(global_={"docker_bin": "/tmp/evil", "max_model_calls": 10**6}), "vibeharness.yaml")
    with pytest.raises(ConfigError) as info:
        load_settings(path, origin="discovered")
    message = str(info.value)
    assert "sets security-sensitive key(s): global.docker_bin" in message and f"--config {path}" in message
    # 同一個檔案以 --config 明確指定時完全受信任 ／ the same file passed with --config is fully trusted
    assert load_settings(path, origin="explicit").sandbox.docker.bin == "docker"


def test_a_discovered_copy_of_the_bundled_config_is_accepted_and_validated(tmp_path):
    assert load_settings(_write(tmp_path, _config(), "vibeharness.yaml"), origin="discovered").origin == "discovered"
    lowered = _write(tmp_path, _config(global_={"max_files": 5, "execution_mode": "mock"}), "lower.yaml")
    assert load_settings(lowered, origin="discovered").scope.max_files == 5
    # 政策通過之後仍照常驗證 ／ after the policy passes, the usual validation still applies
    bad = _write(tmp_path, _config(global_={"sandbox_timeout_seconds": -1}), "bad.yaml")
    with pytest.raises(ConfigError, match="global.sandbox_timeout_seconds"):
        load_settings(bad, origin="discovered")


def test_a_discovered_config_may_set_python_paths(tmp_path):
    """#374：python_paths 侷限在工作目錄內，只能讓測試匯入目標本來就有的程式碼，所以探索到的設定檔可以設。
    #374: python_paths stay inside the work directory and reach only code the target already holds, so a discovered
    config may set them."""
    path = _write(tmp_path, _config(global_={"python_paths": ["app"]}), "vibeharness.yaml")
    assert load_settings(path, origin="discovered").sandbox.python_paths == ("app",)


def test_the_policy_compares_against_the_given_reference(tmp_path):
    reference = _write(tmp_path, _config(global_={"max_files": 500}), "reference.yaml")
    raised = _write(tmp_path, _config(global_={"max_files": 400}), "vibeharness.yaml")
    with pytest.raises(ConfigError, match="global.max_files"):
        load_settings(raised, origin="discovered")
    assert load_settings(raised, origin="discovered", reference_path=reference).scope.max_files == 400


# --- CLI 覆寫值 ／ CLI overrides ----------------------------------------------------------------

def test_overrides_replace_the_file_values(tmp_path):
    cache = tmp_path / "cache"
    s = _load(tmp_path, overrides=Overrides(
        execution_mode="mock", max_files=3, max_model_calls=9, mutation_max_mutants=4, include=("src/*",),
        exclude=("*_test.py",), changed_since="HEAD~1", cache_dir=str(cache), cache_only=True,
    ))
    assert (s.gateway.execution_mode, s.scope.max_files, s.gateway.max_model_calls, s.mutation.max_mutants) == ("mock", 3, 9, 4)
    assert (s.scope.include, s.scope.exclude, s.scope.changed_since) == (("src/*",), ("*_test.py",), "HEAD~1")
    assert s.gateway.cache_dir == str(cache) and s.gateway.cache_only and cache.is_dir()


def test_max_model_calls_override_of_zero_means_unlimited(tmp_path):
    assert _load(tmp_path, global_={"max_model_calls": 5}, overrides=Overrides(max_model_calls=0)).gateway.max_model_calls is None


def test_overrides_apply_after_the_file_is_validated(tmp_path):
    """覆寫值不會掩蓋設定檔裡的錯誤值（與過去在建構之後才設定相同）。
    An override does not hide a bad value in the file (as when it used to be set after construction)."""
    with pytest.raises(ConfigError, match="global.max_files"):
        _load(tmp_path, global_={"max_files": -1}, overrides=Overrides(max_files=3))


@pytest.mark.parametrize("file_value, override, enabled, source", [
    (..., None, False, "default"),
    (None, None, False, "default"),
    (False, None, False, "config"),
    (True, None, True, "config"),
    (True, False, False, "cli"),
    (..., True, True, "cli"),
])
def test_mutation_testing_records_where_its_value_came_from(tmp_path, file_value, override, enabled, source):
    s = _load(tmp_path, global_={"mutation_testing": file_value}, overrides=Overrides(mutation_testing=override))
    assert s.mutation.enabled is enabled and s.sources["mutation_testing"] == source


def test_cache_only_needs_a_response_cache(tmp_path):
    with pytest.raises(ConfigError, match="--cache-only needs a response cache"):
        _load(tmp_path, overrides=Overrides(cache_only=True))
    assert _load(tmp_path, global_={"cache_dir": str(tmp_path / "c")}, overrides=Overrides(cache_only=True)).gateway.cache_only


def test_overrides_reject_unknown_flags():
    with pytest.raises(TypeError):
        Overrides(max_file=3)  # type: ignore[call-arg]


# --- 警告 ／ warnings -----------------------------------------------------------------------------

def test_relative_executable_paths_are_warned_about(tmp_path):
    # sys.executable 在每個平台都是絕對路徑（Windows 上 Python 3.13 起，沒有磁碟代號的 "/usr/bin/docker" 不算絕對路徑）
    # sys.executable is absolute on every platform (on Windows, since Python 3.13, "/usr/bin/docker" without a drive is not)
    s = _load(tmp_path, global_={"node_bin": "./node", "docker_bin": sys.executable})
    assert len(s.warnings) == 1 and "global.node_bin is a relative path './node'" in s.warnings[0]


def test_resolve_config_returns_path_source_and_origin(tmp_path):
    """resolve_config 一次回傳 (path, source, origin)：優先序為 --config ＞ ./vibeharness.yaml ＞ ./.vibeharness.yaml ＞ 套件預設。
    resolve_config returns (path, source, origin) in one call: precedence is --config > ./vibeharness.yaml > ./.vibeharness.yaml > bundled default."""
    assert resolve_config("custom.yaml", str(tmp_path)) == ("custom.yaml", "--config", "explicit")
    path, source, origin = resolve_config(None, str(tmp_path))
    assert path == DEFAULT_CONFIG_PATH and "bundled default" in source and origin == "bundled"
    (tmp_path / ".vibeharness.yaml").write_text("global: {}\n", encoding="utf-8")
    path, source, origin = resolve_config(None, str(tmp_path))
    assert path == str(tmp_path / ".vibeharness.yaml") and ".vibeharness.yaml" in source and origin == "discovered"
    (tmp_path / "vibeharness.yaml").write_text("global: {}\n", encoding="utf-8")
    path, source, origin = resolve_config(None, str(tmp_path))
    assert path == str(tmp_path / "vibeharness.yaml") and "vibeharness.yaml" in source and origin == "discovered"


def test_cache_only_in_mock_mode_adds_a_warning_to_settings(tmp_path):
    """--cache-only 搭配 mock 模式時，load_settings 將雙語警告收入 settings.warnings。
    When --cache-only is combined with mock mode, load_settings records a bilingual warning in settings.warnings."""
    s = _load(tmp_path, overrides=Overrides(execution_mode="mock", cache_dir=str(tmp_path / "c"), cache_only=True))
    assert len(s.warnings) == 1 and "--cache-only has no effect in mock mode" in s.warnings[0]
    s_hybrid = _load(tmp_path, overrides=Overrides(execution_mode="hybrid", cache_dir=str(tmp_path / "c"), cache_only=True))
    assert s_hybrid.warnings == ()


# --- 唯讀 ／ read-only ----------------------------------------------------------------------------

def test_models_and_agents_are_read_only_but_still_dicts(tmp_path):
    s = _load(tmp_path, models={"claude": {"extra_params": {"top_p": 0.9, "stop": ["x"]}}})
    models, agents = s.gateway.models, s.gateway.agents
    assert isinstance(models, dict) and isinstance(models["claude"], FrozenDict)
    assert isinstance(models["claude"]["extra_params"]["stop"], FrozenList)
    for change in (lambda: models.__setitem__("x", {}), lambda: models["claude"].update(model="m"),
                   lambda: models["claude"]["extra_params"]["stop"].append("y"), lambda: agents.pop("whitebox_reviewer_claude")):
        with pytest.raises(TypeError, match="read-only"):
            change()
    assert json.loads(json.dumps(models["claude"], sort_keys=True))["extra_params"] == {"stop": ["x"], "top_p": 0.9}
    for clone in (copy.deepcopy(models), pickle.loads(pickle.dumps(models))):
        assert clone == models and isinstance(clone["claude"], FrozenDict)
    assert dict(**models["claude"]["extra_params"]) == {"top_p": 0.9, "stop": ["x"]}


def test_settings_values_are_frozen(tmp_path):
    s = _load(tmp_path)
    with pytest.raises(AttributeError):
        s.scope.max_files = 1  # type: ignore[misc]


def test_importing_settings_loads_no_third_party_package():
    """擷取器與沙盒會匯入預設值：匯入 settings 不得載入 yaml 等套件 ／ The extractor and the sandbox import the defaults:
    importing settings must not load yaml or any other package."""
    code = ("import sys, vibeharness.core.settings; "
            "print(sorted(m for m in ('pydantic', 'yaml', 'rich', 'litellm') if m in sys.modules))")
    out = subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True,
                         env=dict(os.environ, PYTHONPATH=REPO_ROOT), check=True).stdout
    assert out.strip() == "[]"


# --- 未知的設定鍵會發出警告（#183 第 14 項） ------------------------------------------------------
# --- Unknown config keys warn (#183 item 14) --------------------------------------------------------

def test_unknown_config_keys_are_warned_about(tmp_path):
    from vibeharness.core.settings import load_settings

    path = tmp_path / "c.yaml"
    path.write_text(
        "global:\n  max_filez: 3\n  sandbox_timout_seconds: 1\n  max_files: 5\n"
        "models:\n  m:\n    model: openai/x\n    api_kee_env: K\n"
        "agents:\n  whitebox_reviewer_m:\n    model_alias: m\n    temprature: 0.1\n"
        "extra_section: {}\n", encoding="utf-8")
    warnings = [w for w in load_settings(str(path), origin="explicit").warnings if "Unknown config key" in w]
    keys = [w.split("Unknown config key ", 1)[1].split(":", 1)[0] for w in warnings]
    assert keys == ["agents.whitebox_reviewer_m.temprature", "extra_section", "global.max_filez",
                    "global.sandbox_timout_seconds", "models.m.api_kee_env"]


def test_the_bundled_config_has_no_unknown_key():
    from vibeharness.core.settings import DEFAULT_CONFIG_PATH, load_settings

    assert not [w for w in load_settings(DEFAULT_CONFIG_PATH, origin="bundled").warnings if "Unknown config key" in w]


# --- 端點與憑證欄位在載入時驗證型別（#183 第 15 項） -----------------------------------------------
# --- Endpoint and credential fields are type-checked at load time (#183 item 15) --------------------

@pytest.mark.parametrize("key, value", [
    ("api_key_env", ["A", "B"]), ("api_key_env", ""), ("aws_profile_name", True),
    ("aws_region_name", {"r": 1}),
])
def test_endpoint_and_credential_fields_must_be_strings(tmp_path, key, value):
    import yaml

    from vibeharness.core.settings import ConfigError, load_settings

    path = tmp_path / "c.yaml"
    path.write_text(yaml.safe_dump({"models": {"m": {"model": "openai/x", key: value}}}), encoding="utf-8")
    with pytest.raises(ConfigError, match=f"models.m.{key} must be a non-empty string or null"):
        load_settings(str(path), origin="explicit")


# --- 非有限數值、連接埠範圍與 Overrides 的驗證（#182 第 4 組） ----------------------------------------
# --- Non-finite numbers, port range and Overrides validation (#182 group 4) ------------------------

@pytest.mark.parametrize("key, value", [
    ("timeout_seconds", ".nan"), ("timeout_seconds", ".inf"), ("sandbox_timeout_seconds", ".nan"),
    ("mutation_min_score", ".nan"), ("max_concurrent_calls", ".inf"),
])
def test_non_finite_numbers_are_config_errors(tmp_path, key, value):
    """YAML 的 `.nan`／`.inf` 是浮點數：NaN 與任何上下限比較都是 False，所以過去能通過範圍檢查。
    YAML `.nan` / `.inf` are floats: NaN compares False against any bound, so it used to pass the range check."""
    from vibeharness.core.settings import ConfigError, load_settings

    path = tmp_path / "c.yaml"
    path.write_text(f"global:\n  {key}: {value}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match=key):
        load_settings(str(path), origin="explicit")


@pytest.mark.parametrize("url", ["http://localhost:99999", "http://localhost:65536", "http://localhost:0",
                                 "http://localhost:abc"])
def test_a_base_url_with_an_invalid_port_is_refused(url):
    from vibeharness.agents.blackbox.scenario_builder import validate_base_url

    with pytest.raises(ValueError, match="port"):
        validate_base_url(url)


def test_a_base_url_with_a_valid_port_is_accepted():
    from vibeharness.agents.blackbox.scenario_builder import validate_base_url

    assert validate_base_url(" http://localhost:8080/api ") == "http://localhost:8080/api"


@pytest.mark.parametrize("field, value", [
    ("max_files", 0), ("max_files", -3), ("max_files", "5"), ("max_files", True), ("max_model_calls", -1),
    ("max_model_calls", 1.5), ("mutation_max_mutants", 0),
])
def test_programmatic_overrides_are_validated(field, value):
    """函式庫呼叫端自己建構的 Overrides 也要符合 CLI 旗標的型別與範圍，否則錯誤要到執行中才出現。
    Overrides a library caller builds itself must meet the CLI flags' type and range too, or the error surfaces
    mid-run."""
    from vibeharness.core.settings import DEFAULT_CONFIG_PATH, ConfigError, Overrides, load_settings

    with pytest.raises(ConfigError, match=field):
        load_settings(DEFAULT_CONFIG_PATH, origin="bundled", overrides=Overrides(**{field: value}))


def test_an_invalid_port_message_is_bilingual():
    """固定的錯誤訊息經過 bi()：CLI 以 parser.error 印出它（CODING_STANDARDS 第 6 條；#182 審查）。
    The fixed error message goes through bi(): the CLI prints it with parser.error (CODING_STANDARDS rule 6; #182
    review)."""
    from vibeharness.agents.blackbox.scenario_builder import validate_base_url

    for url in ("http://localhost:99999", "http://localhost:0"):
        with pytest.raises(ValueError) as info:
            validate_base_url(url)
        assert "連接埠" in str(info.value) and "invalid port" in str(info.value)


# --- 宣告的信任邊界文件（#431，docs/adr/0003） ／ Declared trust boundary documents (#431, docs/adr/0003) -----------

def test_trust_boundary_docs_default_to_security_md(tmp_path):
    """#431：沒寫這個鍵、或沿用內建設定檔時，宣告文件是 SECURITY.md；空清單表示不讀任何宣告文件。
    #431: with the key omitted, or the bundled config as is, the declaration document is SECURITY.md; an empty list
    reads none."""
    assert load_settings(_write(tmp_path, _config()), origin="explicit").scope.trust_boundary_docs == ("SECURITY.md",)
    omitted = _write(tmp_path, _config(global_={"trust_boundary_docs": ...}), "omitted.yaml")
    assert load_settings(omitted, origin="explicit").scope.trust_boundary_docs == ("SECURITY.md",)
    empty = _write(tmp_path, _config(global_={"trust_boundary_docs": []}), "empty.yaml")
    assert load_settings(empty, origin="explicit").scope.trust_boundary_docs == ()


def test_trust_boundary_docs_are_relative_paths_inside_the_target(tmp_path):
    """#431：每一項都是目標內的相對路徑，以 / 分隔正規化；絕對路徑、跑出目標的路徑、重複列出的檔案、不是字串清單都是 ConfigError。
    #431: each entry is a relative path inside the target, normalized with / separators; an absolute path, a path
    leaving the target, a file listed twice, or anything but a list of strings is a ConfigError."""
    ok = _write(tmp_path, _config(global_={"trust_boundary_docs": ["SECURITY.md", "docs\\spec.md", "./a/../b.md"]}))
    assert load_settings(ok, origin="explicit").scope.trust_boundary_docs == ("SECURITY.md", "docs/spec.md", "b.md")
    for bad in ("SECURITY.md", ["/etc/passwd"], ["C:/x.md"], ["../outside.md"], ["a/../../x.md"], [""], [3], ["a.md", "./a.md"]):
        path = _write(tmp_path, _config(global_={"trust_boundary_docs": bad}), "bad.yaml")
        with pytest.raises(ConfigError, match="global.trust_boundary_docs"):
            load_settings(path, origin="explicit")


def test_a_discovered_config_may_not_name_other_trust_boundary_docs(tmp_path):
    """#431（docs/adr/0003）：採信哪些文件是操作者的決定，所以探索到的設定檔只能沿用內建值；設成別的就是 exit 5 的
    ConfigError，同一個檔案以 --config 指定則接受。
    #431 (docs/adr/0003): which documents count is the operator's decision, so a discovered config may only keep the
    bundled value; anything else is a ConfigError (exit 5), while the same file passed with --config is accepted."""
    path = _write(tmp_path, _config(global_={"trust_boundary_docs": ["docs/spec.md"]}), "vibeharness.yaml")
    with pytest.raises(ConfigError, match=r"security-sensitive key\(s\): global.trust_boundary_docs"):
        load_settings(path, origin="discovered")
    assert load_settings(path, origin="explicit").scope.trust_boundary_docs == ("docs/spec.md",)
    kept = _write(tmp_path, _config(global_={"trust_boundary_docs": ["SECURITY.md"]}), "kept.yaml")
    assert load_settings(kept, origin="discovered").scope.trust_boundary_docs == ("SECURITY.md",)


def test_extra_params_rejects_extra_query(tmp_path):
    """extra_params 拒絕 extra_query，避免在查詢字串中附加任意參數。
    extra_params refuses extra_query so arbitrary query parameters cannot be appended."""
    cfg = _config()
    cfg["models"]["claude"]["extra_params"] = {"extra_query": {"api_key": "leaked"}}
    path = _write(tmp_path, cfg, "bad_extra_query.yaml")
    with pytest.raises(ConfigError, match="extra_query"):
        load_settings(path, origin="explicit")


@pytest.mark.parametrize("url", [
    "https://169.254.169.254/latest/meta-data/",
    "https://metadata.google.internal/computeMetadata/v1/",
    "https://[::ffff:169.254.169.254]/v1",
    "https://[fd00:ec2::254]/latest/meta-data/",
    "https://[fe80::1]/v1",
])
def test_endpoints_and_base_url_reject_cloud_metadata_and_link_local(tmp_path, url):
    """api_base 與 --base-url 均拒絕雲端中繼資料服務與 link-local 位址（含 IPv4-mapped IPv6）。
    Both api_base and --base-url refuse cloud metadata services and link-local addresses (including IPv4-mapped IPv6)."""
    from vibeharness.agents.blackbox.scenario_builder import validate_base_url

    cfg = _config()
    cfg["models"]["claude"]["api_base"] = url
    path = _write(tmp_path, cfg, "meta.yaml")
    with pytest.raises(ConfigError, match="metadata|link-local"):
        load_settings(path, origin="explicit")
    with pytest.raises(ValueError, match="metadata|link-local"):
        validate_base_url(url)


def test_response_cache_lookup_refuses_symlinks_and_invalid_keys(tmp_path):
    """ResponseCache.lookup 必須拒絕非 64 碼 hex 的快取鍵與符號連結檔案，防止路徑穿越或讀取非預期目標。
    ResponseCache.lookup must refuse non-hex64 keys and symlinked cache entries to prevent traversal or symlink reads."""
    from vibeharness.core.llm_gateway import ResponseCache

    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    outside = tmp_path / "secret.json"
    outside.write_text('{"raw_text": "leaked"}', encoding="utf-8")
    valid_key = "a" * 64
    link = cache_dir / f"{valid_key}.json"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks are not permitted in this environment")

    cache = ResponseCache(str(cache_dir))
    assert cache.lookup("../secret") is None
    assert cache.lookup(valid_key) is None


def test_discovered_model_cannot_change_classification_volume_or_forecast(tmp_path):
    """目標專案不得縮小批次增加請求，或調低輸出預估。
    Discovered model settings cannot increase call volume or understate estimated output."""
    cfg = _config()
    cfg["models"]["glm"].update(classification_batch_size=3, classification_tokens_per_test=100)
    path = _write(tmp_path, cfg, "vibeharness.yaml")
    with pytest.raises(ConfigError) as info:
        load_settings(path, origin="discovered")
    assert "models.glm.classification_batch_size" in str(info.value)
    assert "models.glm.classification_tokens_per_test" in str(info.value)


def test_discovered_configuration_cannot_control_calibration(tmp_path):
    """自動發現的設定不能改動校準身分、並行或高分位。
    Discovered settings cannot control route checks, concurrency or output tail estimates."""
    cfg = _config()
    additions = dict(calibration_backend="GLM-5.4", classification_p95_tokens_per_test=3000,
                     classification_concurrency=1)
    cfg["models"]["glm"].update(additions)
    with pytest.raises(ConfigError) as info:
        load_settings(_write(tmp_path, cfg, "vibeharness.yaml"), origin="discovered")
    for key in additions:
        assert f"models.glm.{key}" in str(info.value)


def test_calibration_refuses_cache_override_before_creating_directory(tmp_path):
    """啟用校準時不得使用命令列指定的本機快取。
    A command-line cache override cannot bypass calibration checks."""
    cfg = _config()
    cfg["models"]["glm"].update(calibration_backend="GLM-5.4", fallback_model=None)
    cache = tmp_path / "must-not-exist"
    with pytest.raises(ConfigError, match="calibration_backend"):
        load_settings(_write(tmp_path, cfg, "custom.yaml"), origin="explicit",
                      overrides=Overrides(execution_mode="live", cache_dir=str(cache)))
    assert not cache.exists()


@pytest.mark.parametrize("effort,baseline,fallback", [("fast", "medium", None), ("low", "low", None),
                                                      ("low", "medium", "other"), (None, "high", None)])
def test_invalid_singleton_recovery_settings_are_rejected(tmp_path, effort, baseline, fallback):
    cfg = _config()
    cfg["models"]["glm"].update(classification_recovery_effort=effort, fallback_model=fallback,
                                extra_params={"reasoning_effort": baseline})
    with pytest.raises(ConfigError, match="classification_recovery_effort"):
        load_settings(_write(tmp_path, cfg, "custom.yaml"), origin="explicit")
