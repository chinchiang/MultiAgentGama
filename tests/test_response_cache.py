"""回應快取（`vibeharness/core/llm_gateway.py` 的 `ResponseCache`）：鍵、讀取與寫入，以及重新詢問時存兩把鍵的規則。
透過閘道的整合行為（`--cache-only`、重新詢問、預算）在 tests/test_review_cache_only.py 與
tests/test_parallel_and_budgets.py。
The response cache (`ResponseCache` in `vibeharness/core/llm_gateway.py`): the key, lookup and store, and the rule
that stores a re-asked answer under both keys. The integration through the gateway (`--cache-only`, re-asks, the
budget) is in tests/test_review_cache_only.py and tests/test_parallel_and_budgets.py."""
import json
import os

import pytest

import vibeharness.core.llm_gateway as lg
from vibeharness.core.llm_gateway import ResponseCache

INFO = {"model": "anthropic/claude-x", "fallback_model": "openai/gpt-y", "max_output_tokens": 1234,
        "extra_params": {"top_p": 0.9}, "api_key_env": "K", "api_base": "https://a.example/v1",
        "aws_region_name": "us-east-1", "aws_profile_name": "p"}


def _key(**overrides):
    parts = dict(model_alias="claude", model_info=INFO, temperature=0.2, max_output_tokens=1234,
                 system_prompt="sys prompt", user_prompt="user prompt")
    parts.update(overrides)
    return ResponseCache.key(**parts)


def lookup(cache_dir, cache_key):
    return ResponseCache(cache_dir).lookup(cache_key)


def _store(cache_dir, k, **overrides):
    fields = dict(agent_id="whitebox_reviewer_claude", model="anthropic/claude-x", raw_text='{"findings": []}',
                  finish_reason="stop", prompt_sha256="abc")
    fields.update(overrides)
    ResponseCache(cache_dir).store(k, **fields)


# --- 鍵 ／ key --------------------------------------------------------------------------------------------------

def test_the_key_is_the_one_master_computes():
    """同一個請求的鍵與 master（`LLMGateway._cache_key`，`ef0d19c`）算出的完全相同：搬家後，舊的快取仍然命中。
    The key of a request is exactly the one master computes (`LLMGateway._cache_key`, `ef0d19c`): after the move an
    existing cache still hits."""
    assert _key() == "73c2bbb6a4077b1f3a90172f6b4c9b75313a45d74aaa6e8779f7435bbe844f6d"


@pytest.mark.parametrize("part, value", [
    ("model_alias", "gpt"), ("temperature", 0.3), ("max_output_tokens", 4096), ("system_prompt", "other sys"),
    ("user_prompt", "other user"), ("model_info", dict(INFO, model="anthropic/claude-z")),
    ("model_info", dict(INFO, fallback_model=None)), ("model_info", dict(INFO, extra_params={"top_p": 0.5})),
])
def test_every_part_of_the_request_is_in_the_key(part, value):
    """請求的每一部分都在鍵內：任何一部分不同，就不會取用到別的請求的回答。
    Every part of the request is in the key: when any part differs, another request's answer is never served."""
    assert _key(**{part: value}) != _key()


@pytest.mark.parametrize("field, value", [
    ("api_base", "https://other.example/v1"), ("aws_region_name", "eu-west-1"),
    ("aws_profile_name", "other"), ("api_key_env", "OTHER_KEY"),
])
def test_the_key_changes_with_the_endpoint(field, value):
    """同一個模型字串指向不同端點／區域／帳號時，快取鍵不同（從 tests/test_review_cli_config.py 搬來）。
    The same model string pointed at another endpoint / region / account gets a different cache key (moved from
    tests/test_review_cli_config.py)."""
    assert _key(model_info=dict(INFO, **{field: value})) != _key()
    assert _key(model_info=dict(INFO)) == _key()


# --- 讀取 ／ lookup ---------------------------------------------------------------------------------------------

def test_lookup_without_a_cache_directory_is_a_miss():
    assert lookup(None, _key()) is None


@pytest.mark.parametrize("content", [
    None,                                   # 沒有檔案 ／ no file
    "{corrupt",                             # 毀損的 JSON ／ corrupt JSON
    "[1, 2]",                               # 不是物件 ／ not an object
    '{"raw_text": 5}',                      # raw_text 不是字串 ／ raw_text is not a string
], ids=["missing", "corrupt", "not-an-object", "raw-text-not-a-string"])
def test_lookup_reads_an_unusable_file_as_a_miss(tmp_path, content):
    """沒有檔案、毀損或形狀不對的檔案都算未命中（毀損的情況從 tests/test_parallel_and_budgets.py 搬來）。
    A missing, corrupt or wrongly shaped file is a miss (the corrupt case moved from
    tests/test_parallel_and_budgets.py)."""
    k = _key()
    if content is not None:
        (tmp_path / f"{k}.json").write_text(content, encoding="utf-8")
    assert lookup(str(tmp_path), k) is None


# --- 寫入 ／ store ----------------------------------------------------------------------------------------------

def test_store_then_lookup_returns_the_entry(tmp_path):
    """寫入的項目讀得回來，磁碟上的欄位與 master 相同，沒有留下暫存檔。
    A stored entry reads back, with the same fields on disk as master, and no temporary file is left."""
    k = _key()
    _store(str(tmp_path), k)
    entry = lookup(str(tmp_path), k)
    assert entry is not None
    assert set(entry) == {"agent_id", "model", "finish_reason", "raw_text", "prompt_sha256", "created_at"}
    assert (entry["agent_id"], entry["model"], entry["finish_reason"], entry["raw_text"], entry["prompt_sha256"]) == (
        "whitebox_reviewer_claude", "anthropic/claude-x", "stop", '{"findings": []}', "abc")
    assert [p.name for p in tmp_path.iterdir()] == [f"{k}.json"]
    assert json.loads((tmp_path / f"{k}.json").read_text(encoding="utf-8")) == entry


def test_store_after_a_re_ask_writes_both_keys(tmp_path):
    """重新詢問後的可用回答存到原始提示的鍵與重新詢問的鍵：之後 --cache-only 對第一次嘗試也會命中。
    A usable answer after a re-ask is stored under the original prompt's key and the re-ask's key: a later
    --cache-only run then hits on the first attempt."""
    original, reask = _key(), _key(user_prompt="user prompt\n\nYour previous answer was unusable")
    _store(str(tmp_path), original, reask_key=reask)
    assert lookup(str(tmp_path), original) == lookup(str(tmp_path), reask)
    assert lookup(str(tmp_path), original) is not None
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted([f"{original}.json", f"{reask}.json"])


def test_store_without_a_cache_directory_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    _store(None, _key())
    assert list(tmp_path.iterdir()) == []


def _leftover_temp_files(cache_dir):
    return sorted(p.name for p in cache_dir.iterdir() if p.name.startswith(".tmp-"))


def test_a_write_that_fails_halfway_leaves_no_torn_entry_and_no_temp_file(tmp_path, monkeypatch, caplog):
    """寫到一半失敗（例如磁碟滿）時，這把鍵的位置不會出現寫了一半的檔案：並行的讀取端只會看到完整的項目或未命中。
    快取目錄也不會留下 `.tmp-*.json`：磁碟滿時每次呼叫都會再失敗一次，留下的暫存檔會越積越多，
    裡面還是寫了一半的模型回答（#145）。
    A write that fails halfway (e.g. a full disk) leaves no half-written file at the key: a concurrent reader only ever
    sees a whole entry or a miss. Nor does it leave a `.tmp-*.json` in the cache directory: on a full disk every
    further call fails again, so leftovers would pile up, each holding a half-written model answer (#145)."""
    def half_then_fail(obj, f, **kwargs):
        f.write('{"raw_text": "par')
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(lg.json, "dump", half_then_fail)
    k = _key()
    _store(str(tmp_path), k)
    assert not (tmp_path / f"{k}.json").exists()
    assert _leftover_temp_files(tmp_path) == []
    assert "Could not write the response cache entry" in caplog.text


def test_a_publish_that_fails_leaves_no_temp_file(tmp_path, monkeypatch, caplog):
    """暫存檔已經寫完，卻無法換到這把鍵的位置（例如權限不足）時，暫存檔也要刪掉（#145）。
    When the temporary file is fully written but cannot be moved onto the key (e.g. a permission error), it is
    removed too (#145)."""
    def refuse_replace(src, dst):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(lg.os, "replace", refuse_replace)
    k = _key()
    _store(str(tmp_path), k)
    assert _leftover_temp_files(tmp_path) == []
    assert not (tmp_path / f"{k}.json").exists()
    assert "Could not write the response cache entry" in caplog.text


def test_a_temp_file_that_cannot_be_removed_still_only_warns(tmp_path, monkeypatch, caplog):
    """寫入失敗後，連暫存檔都刪不掉時，`store` 仍然只記警告、不丟例外：快取寫不進去不能讓模型呼叫失敗（#145）。
    假的 `os.unlink` 記下它收到的路徑：沒有試著刪掉暫存檔時，這個測試要失敗，而不是因為根本沒刪就通過。
    When the write fails and the temporary file cannot be removed either, `store` still only logs a warning and
    does not raise: a cache that cannot be written must not fail the model call (#145). The fake `os.unlink` records
    the paths it gets, so the test fails when no removal of the temporary file was tried, instead of passing because
    nothing was removed."""
    removed = []

    def full_disk(obj, f, **kwargs):
        raise OSError(28, "No space left on device")

    def refuse_unlink(path):
        removed.append(os.path.basename(path))
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(lg.json, "dump", full_disk)
    monkeypatch.setattr(lg.os, "unlink", refuse_unlink)
    _store(str(tmp_path), _key())
    assert len(removed) == 1 and removed[0].startswith(".tmp-"), \
        f"os.unlink should be tried once on the temporary file, got {removed}"
    assert "Could not write the response cache entry" in caplog.text


def test_store_that_cannot_write_warns_and_does_not_raise(tmp_path, caplog):
    """寫不進去（目錄不存在）時只記警告，不讓模型呼叫失敗。
    When it cannot write (the directory does not exist) it only logs a warning; the model call does not fail."""
    _store(str(tmp_path / "missing"), _key())
    assert "Could not write the response cache entry" in caplog.text


# --- 快取目錄的位置（#183 第 2 項） ------------------------------------------------------
# --- Where the cache directory may live (#183 item 2) ----------------------------------

def _run_cli_with_cache(monkeypatch, target, cache_dir):
    """以 mock 模式和 --cache-dir 執行 CLI；回傳（結束碼, 管線是否被執行）。
    Runs the CLI in mock mode with --cache-dir; returns (exit code, whether the pipeline ran)."""
    import sys

    from vibeharness import cli

    ran = []

    def run(self, **kwargs):
        ran.append(kwargs["target_dir"])
        raise SystemExit(0)

    monkeypatch.setattr(cli.VibeHarnessCommander, "run_full_pipeline", run)
    monkeypatch.setattr(sys, "argv", ["vibeharness", "-t", str(target), "-m", "mock", "--cache-dir", str(cache_dir)])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code, bool(ran)


def test_cache_dir_inside_the_target_is_refused(monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    target = tmp_path / "repo"
    target.mkdir()
    assert _run_cli_with_cache(monkeypatch, target, target / ".vibeharness-cache") == (5, False)
    assert "is inside the target" in capsys.readouterr().err


def test_cache_dir_inside_the_actions_workspace_is_refused(monkeypatch, tmp_path, capsys):
    workspace = tmp_path / "workspace"
    target = workspace / "src"
    target.mkdir(parents=True)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(workspace))
    assert _run_cli_with_cache(monkeypatch, target, workspace / ".vibeharness-cache") == (5, False)
    assert "is inside the GITHUB_WORKSPACE" in capsys.readouterr().err


def test_cache_dir_outside_the_target_is_accepted(monkeypatch, tmp_path):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    target = tmp_path / "repo"
    target.mkdir()
    assert _run_cli_with_cache(monkeypatch, target, tmp_path / "cache") == (0, True)


def test_a_refused_cache_dir_is_never_created_inside_the_target(monkeypatch, tmp_path):
    """--cache-dir 的位置在建立目錄之前就檢查：被拒絕時目標裡不會多出一個空目錄（#183 審查第 2 輪）。
    --cache-dir's location is checked before the directory is created: a refused one leaves no empty directory in
    the target (#183 review round 2)."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    target = tmp_path / "repo"
    target.mkdir()
    assert _run_cli_with_cache(monkeypatch, target, target / ".vibeharness-cache") == (5, False)
    assert not (target / ".vibeharness-cache").exists()


def test_library_callers_cannot_use_a_cache_dir_inside_the_target(tmp_path):
    """不經過 CLI 的呼叫端（set_cache_dir）也一樣被拒絕：檢查在 run_full_pipeline 的開頭（#183 審查第 2 輪）。
    Callers that skip the CLI (set_cache_dir) are refused too: the check is at the start of run_full_pipeline
    (#183 review round 2)."""
    from vibeharness.core.harness import VibeHarnessCommander
    from vibeharness.core.settings import ConfigError

    target = tmp_path / "repo"
    target.mkdir()
    (target / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    commander = VibeHarnessCommander(execution_mode="mock")
    commander.gateway.set_cache_dir(str(target / "cache"))
    with pytest.raises(ConfigError, match="is inside the target"):
        commander.run_full_pipeline(str(target), output_report_path=str(tmp_path / "r.md"))


# master（`ec215c4`）上這個請求的快取鍵，獨立算好寫成字面值 ／ This request's cache key on master (`ec215c4`), computed apart and written as a literal
_SEND_INFO = {"model": "bedrock/global.anthropic.claude-sonnet-5-5",
              "fallback_model": "bedrock/global.anthropic.claude-haiku-5-5",
              "aws_profile_name": "p", "aws_region_name": "r"}
_MASTER_KEY = "6e7ea8118fa274aad307de7479faf12660c59d1cb7072a2828d7efa45c90bad8"


@pytest.mark.parametrize("send", ["unset", True])
def test_a_request_that_sends_temperature_keeps_the_key_it_had_before_send_temperature(send):
    """`send_temperature` 沒設或為 true 時，快取鍵和加入這個設定之前（master）完全相同，既有的快取照樣命中（#429）。
    With `send_temperature` unset or true the cache key is exactly what it was before the setting existed (master),
    so existing cache entries still hit (#429)."""
    info = dict(_SEND_INFO) if send == "unset" else dict(_SEND_INFO, send_temperature=True)
    assert ResponseCache.key("claude", info, 0.7, 1024, "s", "u") == _MASTER_KEY


def test_a_request_sent_without_temperature_has_its_own_key_whatever_the_agent_temperature():
    """`send_temperature: false` 的請求不帶 temperature，所以它的鍵和帶 temperature 的同一個請求不同（不會互相取用
    回答），而且不隨代理的 temperature 改變：那個值根本沒送出去（#429）。
    A request with `send_temperature: false` carries no temperature, so its key differs from the same request with
    temperature (neither is served the other's answer) and does not change with the agent's temperature, which is
    never sent (#429)."""
    info = dict(_SEND_INFO, send_temperature=False)
    without = ResponseCache.key("claude", info, 0.7, 1024, "s", "u")
    assert without != _MASTER_KEY
    assert ResponseCache.key("claude", info, 0.2, 1024, "s", "u") == without
