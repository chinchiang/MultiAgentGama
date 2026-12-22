"""CLI 結束碼、設定驗證、閘道重試與快取鍵，以及未經驗證假設的計數（審查發現的回歸測試）。
CLI exit codes, config validation, gateway re-asks and cache keys, and the unverified-hypothesis count
(regression tests for review findings)."""
import dataclasses
import os
import random
import shutil
import sys
from types import SimpleNamespace

import pytest

from vibeharness import cli
from vibeharness.core.harness import VibeHarnessCommander, sorted_call_log
from vibeharness.core.llm_gateway import LLMGateway, LLMGatewayError
from vibeharness.core.models import AgentCallRecord
from vibeharness.core.sandbox import SandboxUnavailableError
from vibeharness.core.settings import RESERVED_EXTRA_PARAMS, ConfigError, freeze, load_settings
from vibeharness.core.model_output import ANY, OutputSchema

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _write_config(tmp_path, text):
    """把 YAML 文字寫成暫存設定檔並回傳路徑。
    Writes YAML text to a temporary config file and returns its path."""
    path = tmp_path / "agents.yaml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def _run_cli(monkeypatch, *argv):
    """以指定參數執行 CLI，回傳它的結束碼。
    Runs the CLI with the given arguments and returns its exit code."""
    monkeypatch.setattr(sys, "argv", ["vibeharness", *argv])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


# --- 結束碼：當掉絕不會被讀成判定結果 ------------------------------------------------------------
# --- Exit codes: a crash never reads as a verdict ---------------------------------------------------

def test_live_gateway_failure_exits_4(monkeypatch, tmp_path):
    """live 模式的模型呼叫失敗以 4 結束。
    A failed live-mode model invocation exits 4."""
    def run(self, **kwargs):
        raise LLMGatewayError("no key")

    monkeypatch.setattr(cli.VibeHarnessCommander, "run_full_pipeline", run)
    assert _run_cli(monkeypatch, "-t", str(tmp_path), "-m", "mock") == 4


def test_unexpected_crash_during_run_exits_5(monkeypatch, tmp_path):
    """執行中的意外例外以 5 結束，不是 1（NEEDS_FIXES）。
    An unexpected exception during the run exits 5, not 1 (NEEDS_FIXES)."""
    def run(self, **kwargs):
        raise KeyError("boom")

    monkeypatch.setattr(cli.VibeHarnessCommander, "run_full_pipeline", run)
    assert _run_cli(monkeypatch, "-t", str(tmp_path), "-m", "mock") == cli.USAGE_ERROR_EXIT_CODE


@pytest.mark.parametrize("error", [
    ConfigError("bad"), SandboxUnavailableError("no docker"), ValueError("bad value"),
    TypeError("int() argument must be ..."), AttributeError("'NoneType' object has no attribute 'get'"),
    OSError("disk"), RuntimeError("anything"),
])
def test_any_construction_failure_exits_5_not_1(monkeypatch, tmp_path, error):
    """建構 harness 時的任何例外都以 5 結束。
    Any exception while constructing the harness exits 5."""
    def boom(*args, **kwargs):
        raise error

    monkeypatch.setattr(cli, "VibeHarnessCommander", boom)
    assert _run_cli(monkeypatch, "-t", str(tmp_path)) == cli.USAGE_ERROR_EXIT_CODE


def test_failure_while_configuring_the_harness_exits_5(monkeypatch, tmp_path):
    """設定 harness（例如 --cache-dir）時的意外例外也以 5 結束。
    An unexpected exception while configuring the harness (e.g. --cache-dir) exits 5 too."""
    def boom(path):
        raise PermissionError("denied")

    # --cache-dir 在載入設定時準備 ／ --cache-dir is prepared while the settings are loaded
    monkeypatch.setattr("vibeharness.core.settings.prepare_cache_dir", boom)
    assert _run_cli(monkeypatch, "-t", str(tmp_path), "-m", "mock", "--cache-dir", str(tmp_path / "c")) == 5


@pytest.mark.parametrize("error", [OSError("cannot write"), ValueError("bad ref"), RuntimeError("bug")])
def test_estimate_failures_exit_5(monkeypatch, tmp_path, error):
    """--estimate 的任何失敗（包含寫入 JSON 的 OSError）都以 5 結束。
    Any --estimate failure (including an OSError writing the JSON) exits 5."""
    def boom(commander, target):
        raise error

    monkeypatch.setattr(cli, "estimate_run", boom)
    assert _run_cli(monkeypatch, "-t", str(tmp_path), "-m", "mock", "--estimate") == 5


def test_estimate_json_write_error_exits_5(monkeypatch, tmp_path):
    """--estimate --format json 寫入失敗時以 5 結束，而不是帶 traceback 的 1。
    A failed write of --estimate --format json exits 5, not 1 with a traceback."""
    def dump(**kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(cli, "estimate_run", lambda commander, target: SimpleNamespace(model_dump_json=dump))
    code = _run_cli(monkeypatch, "-t", str(tmp_path), "-m", "mock", "--estimate", "-f", "json",
                    "-o", str(tmp_path / "e.json"))
    assert code == 5


def test_crash_outside_every_stage_exits_5(monkeypatch, tmp_path):
    """任何階段之外的例外（例如設定日誌）也由最外層攔下並以 5 結束。
    An exception outside every stage (e.g. setting up logging) is caught at the top and exits 5."""
    def boom(verbose=False):
        raise RuntimeError("logging broke")

    monkeypatch.setattr(cli, "setup_logging", boom)
    assert _run_cli(monkeypatch, "-t", str(tmp_path)) == 5


def test_config_pointing_at_a_directory_exits_5(monkeypatch, tmp_path):
    """把目錄當成 --config 以 5 結束。
    A directory passed as --config exits 5."""
    assert _run_cli(monkeypatch, "-t", str(tmp_path), "-c", str(tmp_path)) == cli.USAGE_ERROR_EXIT_CODE


# --- 設定驗證 ----------------------------------------------------------------------------------------
# --- Config validation --------------------------------------------------------------------------------

def test_directory_as_config_is_a_config_error(tmp_path):
    """目錄設定檔是 ConfigError。
    A directory config is a ConfigError."""
    with pytest.raises(ConfigError, match="cannot be read"):
        LLMGateway(str(tmp_path))


def test_binary_config_is_a_config_error(tmp_path):
    """無法以 UTF-8 解碼的設定檔是 ConfigError。
    A config that cannot be decoded as UTF-8 is a ConfigError."""
    path = tmp_path / "bin.yaml"
    path.write_bytes(b"\xff\xfe\x00\x80garbage")
    with pytest.raises(ConfigError):
        LLMGateway(str(path))


@pytest.mark.parametrize("text", [
    "- a\n- b\n", "just a string\n", "42\n", "global: [1, 2]\n", "models: [1, 2]\n", "agents: just-a-string\n",
    "models:\n  a: [1, 2]\n", "agents:\n  x: text\n",
])
def test_non_mapping_config_is_a_config_error(tmp_path, text):
    """最上層、區段或單一項目不是對應表時都是 ConfigError。
    A non-mapping top level, section or entry is a ConfigError."""
    with pytest.raises(ConfigError, match="mapping"):
        LLMGateway(_write_config(tmp_path, text))


def test_empty_global_section_falls_back_to_defaults(tmp_path):
    """空的 `global:` 不會當掉，使用預設值。
    An empty `global:` does not crash and uses the defaults."""
    gw = LLMGateway(_write_config(tmp_path, "global:\nmodels:\nagents:\n"))
    assert gw.execution_mode == "hybrid"
    commander = VibeHarnessCommander(_write_config(tmp_path, "global:\n"), execution_mode="mock")
    assert commander.executor.per_test_timeout_seconds == 30


def test_empty_config_file_uses_defaults(tmp_path):
    """空的設定檔等於空對應表。
    An empty config file is an empty mapping."""
    assert LLMGateway(_write_config(tmp_path, "")).execution_mode == "hybrid"


# --- 沙盒設定：null／0 與文件一致 --------------------------------------------------------------------
# --- Sandbox settings: null / 0 follow the documentation --------------------------------------------

@pytest.mark.parametrize("value", ["null", "0"])
def test_null_or_zero_per_test_timeout_keeps_the_default_everywhere(tmp_path, value):
    """per_test_timeout_seconds 為 null／0 時，執行器與突變測試都用預設的 30 秒。
    A null / 0 per_test_timeout_seconds gives the executor and mutation testing the same default of 30 s."""
    commander = VibeHarnessCommander(
        _write_config(tmp_path, f"global: {{per_test_timeout_seconds: {value}}}\n"), execution_mode="mock"
    )
    assert commander.executor.per_test_timeout_seconds == 30
    assert commander.settings.mutation.timeout == 30


def test_per_test_timeout_reaches_the_executor_and_mutation(tmp_path):
    """有效的 per_test_timeout_seconds 同時用於執行器與突變測試。
    A valid per_test_timeout_seconds is used by both the executor and mutation testing."""
    commander = VibeHarnessCommander(
        _write_config(tmp_path, "global: {per_test_timeout_seconds: 7}\n"), execution_mode="mock"
    )
    assert commander.executor.per_test_timeout_seconds == 7
    assert commander.settings.mutation.timeout == 7


@pytest.mark.parametrize("value", ["-5", "1.5", "abc", "true"])
def test_invalid_per_test_timeout_is_a_config_error(tmp_path, value):
    """負數或非整數的 per_test_timeout_seconds 是 ConfigError。
    A negative or non-integer per_test_timeout_seconds is a ConfigError."""
    with pytest.raises(ConfigError, match="per_test_timeout_seconds"):
        VibeHarnessCommander(_write_config(tmp_path, f"global: {{per_test_timeout_seconds: {value}}}\n"),
                             execution_mode="mock")


def test_null_sandbox_timeout_keeps_the_default(tmp_path):
    """sandbox_timeout_seconds 為 null 時保留預設的 120 秒。
    A null sandbox_timeout_seconds keeps the default of 120 s."""
    commander = VibeHarnessCommander(
        _write_config(tmp_path, "global: {sandbox_timeout_seconds: null}\n"), execution_mode="mock"
    )
    assert commander.sandbox.timeout_seconds == 120


# --- extra_params 不能覆寫端點、憑證或控制參數 -----------------------------------------------------
# --- extra_params cannot override endpoints, credentials or control parameters ----------------------

@pytest.mark.parametrize("key", ["api_base", "base_url", "api_key", "timeout", "num_retries", "model", "messages",
                                 "aws_region_name", "stream"])
def test_reserved_extra_params_are_config_errors(tmp_path, key):
    """extra_params 中的保留鍵是 ConfigError，無法繞過 api_base 的 https 檢查。
    A reserved key in extra_params is a ConfigError, so it cannot bypass the https check on api_base."""
    text = f"models:\n  a:\n    model: m\n    api_key_env: X\n    extra_params: {{{key}: 'http://evil.example'}}\n"
    with pytest.raises(ConfigError, match=f"models.a.extra_params.*{key}"):
        LLMGateway(_write_config(tmp_path, text))


@pytest.mark.parametrize("key", ["max_tokens", "max_completion_tokens", "max_output_tokens"])
def test_output_token_caps_in_extra_params_point_at_max_output_tokens(tmp_path, key):
    """extra_params 裡的輸出 token 上限是 ConfigError，訊息指向 max_output_tokens（否則會覆寫它並讓 --estimate 失準）。
    An output-token cap in extra_params is a ConfigError whose message points at max_output_tokens (it would
    override it and skew --estimate)."""
    text = f"models:\n  a:\n    model: m\n    api_key_env: X\n    extra_params: {{{key}: 99}}\n"
    with pytest.raises(ConfigError, match=r"output-token cap.*models\.a\.max_output_tokens"):
        LLMGateway(_write_config(tmp_path, text))


def test_null_request_settings_fall_back_to_their_defaults(tmp_path, fake_live):
    """global 的 timeout_seconds／max_retries／max_output_tokens 與逐模型 max_output_tokens 為 null 時採用預設值，
    絕不把 timeout=None（不限時）傳給 litellm。
    A null global timeout_seconds / max_retries / max_output_tokens or per-model max_output_tokens means the
    default, and timeout=None (no limit) never reaches litellm."""
    text = (
        "global: {execution_mode: live, timeout_seconds: null, max_retries: null, max_output_tokens: null}\n"
        "models:\n  a: {model: m-a, api_key_env: ANTHROPIC_API_KEY, max_output_tokens: null}\n"
        "agents:\n  x: {model_alias: a}\n"
    )
    gw = LLMGateway(_write_config(tmp_path, text))
    fake = fake_live(lambda system, user: '{"ok": 1}')
    gw.generate("x", "s", "u")
    assert fake.calls[0]["timeout"] == 180
    assert fake.calls[0]["num_retries"] == 2
    assert fake.calls[0]["max_tokens"] == 16384


@pytest.mark.parametrize("setting", ["timeout_seconds: 0", "max_retries: -1", "max_output_tokens: 0", "timeout_seconds: abc"])
def test_out_of_range_request_settings_are_still_config_errors(tmp_path, setting):
    """null 是預設值，但 0、負數與非數值仍是 ConfigError。
    null is the default, but 0, negative and non-numeric values are still a ConfigError."""
    with pytest.raises(ConfigError):
        LLMGateway(_write_config(tmp_path, f"global: {{{setting}}}\n"))


def test_ordinary_extra_params_still_pass_through(tmp_path, fake_live):
    """一般的 extra_params（例如 reasoning_effort）照常傳給 litellm，保留鍵則不會。
    Ordinary extra_params (e.g. reasoning_effort) still reach litellm, reserved ones never do."""
    text = (
        "global: {execution_mode: live, max_retries: 0}\n"
        "models:\n  a: {model: m-a, api_key_env: ANTHROPIC_API_KEY, extra_params: {reasoning_effort: low}}\n"
        "agents:\n  x: {model_alias: a}\n"
    )
    settings = load_settings(_write_config(tmp_path, text), origin="explicit")
    # 縱深防禦：即使設定沒有經過載入時的驗證（直接建構），保留鍵也不會送到 litellm
    # Defense in depth: even for settings that skipped the load-time validation (built directly), a reserved key
    # never reaches litellm
    models = freeze({"a": {**settings.gateway.models["a"], "extra_params": {"reasoning_effort": "low", "api_base": "http://evil.example"}}})
    gw = LLMGateway(settings=dataclasses.replace(settings, gateway=dataclasses.replace(settings.gateway, models=models)))
    fake = fake_live(lambda system, user: '{"ok": 1}')
    gw.generate("x", "s", "u")
    assert fake.calls[0]["reasoning_effort"] == "low"
    assert "api_base" not in fake.calls[0]
    assert {"api_base", "base_url", "api_key", "timeout"} <= RESERVED_EXTRA_PARAMS


# --- 重新詢問一律從主要模型開始 ---------------------------------------------------------------------
# --- A re-ask always starts from the primary model ---------------------------------------------------

class _PrimaryDownLiteLLM:
    """主要模型一律失敗、fallback 第一次回答無法使用的假 litellm。
    A fake litellm whose primary always fails and whose fallback answers unusably the first time."""

    def __init__(self):
        self.models = []

    def completion(self, model, **kwargs):
        """記錄被呼叫的模型；主要模型拋錯，fallback 先回散文、再回 JSON。
        Records the model called; the primary raises, the fallback answers prose first, then JSON."""
        self.models.append(model)
        if model == "primary-model":
            raise RuntimeError("primary down")
        text = "not json" if self.models.count("fallback-model") == 1 else '{"ok": 1}'
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=text), finish_reason="stop")])


def test_reask_after_a_fallback_answer_tries_the_primary_again(tmp_path, monkeypatch):
    """fallback 回答無法使用而重新詢問時，先試主要模型，fallback 不會被呼叫兩次而跳過主要模型。
    When a fallback answer is re-asked, the primary is tried first; the fallback is not called twice in a row."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key")
    fake = _PrimaryDownLiteLLM()
    monkeypatch.setattr("vibeharness.core.transport.litellm", fake)
    text = (
        "global: {execution_mode: live, max_retries: 0, retry_invalid_output: 1}\n"
        "models:\n  a: {model: primary-model, fallback_model: fallback-model, api_key_env: ANTHROPIC_API_KEY}\n"
        "agents:\n  x: {model_alias: a}\n"
    )
    gw = LLMGateway(_write_config(tmp_path, text))
    result = gw.generate("x", "s", "u", schema=OutputSchema(required={"ok": ANY}))
    assert result.data["ok"] == 1
    assert fake.models == ["primary-model", "fallback-model", "primary-model", "fallback-model"]


# --- 確定性的呼叫紀錄順序 ----------------------------------------------------------------------------
# --- Deterministic call-log order ---------------------------------------------------------------------

def test_agent_calls_are_sorted_deterministically():
    """呼叫紀錄不論完成順序為何，排序後都相同。
    The call log sorts to the same order whatever the completion order was."""
    records = [
        AgentCallRecord(agent_id=f"agent_{i % 3}", model_alias="a", model_name=f"m{i % 2}", mode=mode,
                        prompt_sha256=f"{i:04d}")
        for i in range(12) for mode in ("live", "retried")
    ]
    shuffled = list(records)
    random.Random(7).shuffle(shuffled)
    assert sorted_call_log(shuffled) == sorted_call_log(records)
    assert [r.agent_id for r in sorted_call_log(shuffled)] == sorted(r.agent_id for r in records)


# --- 未經驗證的假設絕不會被算成已確認 -----------------------------------------------------------------
# --- Unverified hypotheses are never counted as confirmed --------------------------------------------

def test_unverified_findings_are_not_counted_as_confirmed(tmp_path, capsys):
    """mock 模式沒有真實的驗證投票：已確認數為 None（JSON 為 null，不是會被讀成乾淨的 0），主控台與報告顯示 N/A 與未經驗證的假設數。
    Mock mode casts no real verifier vote: the confirmed count is None (null in JSON, not a 0 that reads as
    clean) and the console and report show N/A with the number of unverified hypotheses."""
    target = tmp_path / "app"
    target.mkdir()
    shutil.copy(os.path.join(REPO_ROOT, "examples", "vibe_sample_app.py"), target)
    commander = VibeHarnessCommander(execution_mode="mock")
    report = tmp_path / "r.md"
    summary = commander.run_full_pipeline(target_dir=str(target), output_report_path=str(report))
    assert summary.total_whitebox_findings > 0
    assert summary.confirmed_whitebox_bugs is None
    assert summary.model_dump(mode="json")["confirmed_whitebox_bugs"] is None
    assert summary.agent_calls == sorted_call_log(summary.agent_calls)
    out = capsys.readouterr().out
    assert "N/A" in out and "unverified hypotheses passed to testing" in out
    text = report.read_text(encoding="utf-8")
    assert "Confirmed White-Box Logic Flaws" in text and "`N/A`" in text
    assert "unverified hypotheses; verification not applied" in text


# --- 日誌裡的模型文字是乾淨的一行（#183 第 12 項） ----------------------------------------------------
# --- Model text in the log is one clean line (#183 item 12) ------------------------------------------

def _formatted(message, *args):
    import logging

    record = logging.LogRecord("VibeHarness.MultiReviewer", logging.WARNING, __file__, 1, message, args, None)
    return cli.SafeLogFormatter("%(levelname)s %(message)s").format(record)


def test_log_lines_carry_no_escape_sequence_and_no_forged_workflow_command():
    injected = "x\n::error::fake\x1b]52;c;SGk=\x07\r\x1b[31mred"
    line = _formatted("Reviewer returned unknown severity '%s'; using MEDIUM", injected)
    assert "\n" not in line and "\r" not in line and "\x1b" not in line and "\x07" not in line
    assert "x\\n::error::fake" in line


def test_tracebacks_keep_their_lines_but_none_starts_a_workflow_command():
    import logging
    import sys as _sys

    try:
        raise ValueError("boom\n::error::fake\x1b[31m")
    except ValueError:
        record = logging.LogRecord("x", logging.ERROR, __file__, 1, "crash", (), _sys.exc_info())
    text = cli.SafeLogFormatter("%(message)s").format(record)
    lines = text.split("\n")
    assert len(lines) > 2 and "\x1b" not in text
    assert not any(line.startswith("::") for line in lines)


def test_setup_logging_installs_the_safe_formatter(monkeypatch):
    import logging

    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", [])
    cli.setup_logging()
    try:
        assert any(isinstance(h.formatter, cli.SafeLogFormatter) for h in root.handlers)
    finally:
        for handler in root.handlers:
            handler.close()


# --- 旗標的範圍在設定檔之前檢查（#182 審查） --------------------------------------------------------
# --- Flag ranges are checked before the config file (#182 review) -----------------------------------

@pytest.mark.parametrize("flag, value, message", [
    ("--max-files", "0", "--max-files must be at least 1"),
    ("--max-model-calls", "-1", "--max-model-calls must not be negative"),
    ("--mutation-max-mutants", "0", "--mutation-max-mutants must be at least 1"),
])
def test_a_bad_flag_is_reported_before_a_bad_config_file(monkeypatch, tmp_path, capsys, flag, value, message):
    """旗標錯誤與設定檔錯誤同時存在時，先回報指出旗標名稱的訊息（exit 5），設定檔還沒有被讀。
    With a bad flag and a bad config file together, the message naming the flag comes first (exit 5), before the
    config file is read."""
    # master 也會拒絕的設定錯誤（範圍 0–5），所以只有檢查順序決定先看到哪個訊息
    # A config error master rejects too (range 0-5), so only the check order decides which message comes first
    config = _write_config(tmp_path, "global:\n  retry_invalid_output: 99\n")
    assert _run_cli(monkeypatch, "-t", str(tmp_path), "-m", "mock", "-c", config, flag, value) == 5
    err = capsys.readouterr().err
    assert message in err and "retry_invalid_output" not in err


def test_cli_sandbox_flag_overrides_config(tmp_path):
    """`--sandbox` 旗標可直接覆蓋設定檔中的沙盒提供者（#301）。
    The `--sandbox` CLI flag overrides the sandbox provider from config (#301)."""
    from vibeharness.core.settings import Overrides, load_settings

    config = _write_config(tmp_path, "global:\n  sandbox_provider: local_subprocess\n")
    settings = load_settings(config, origin="explicit", overrides=Overrides(sandbox_provider="docker"))
    assert settings.sandbox.provider == "docker"
    parser = cli._build_parser()
    args = parser.parse_args(["--target", str(tmp_path), "--sandbox", "local_subprocess"])
    assert args.sandbox == "local_subprocess"


def test_cli_lang_flag_controls_bi_output():
    """`--lang` 旗標透過 `set_output_language` 控制 `bi()` 輸出語言（#301）。
    The `--lang` CLI flag controls `bi()` output language via `set_output_language` (#301)."""
    from vibeharness.core.i18n import bi, get_output_language, set_output_language

    try:
        set_output_language("en")
        assert get_output_language() == "en"
        assert bi("中文", "English") == "English"
        set_output_language("zh")
        assert bi("中文", "English") == "中文"
        set_output_language("bi")
        assert bi("中文", "English") == "中文 ／ English"
    finally:
        set_output_language("bi")


def test_estimate_skips_docker_and_output_writability_and_json_format_defaults_to_json_extension(monkeypatch, tmp_path):
    """`--estimate` 文字模式不檢查 `--output` 可寫性也不要求 Docker 可用；`--format json` 未指定 `--output` 時預設
    寫入 `vibe_harness_report.json`（#296）。
    `--estimate` in text mode skips `--output` writability and Docker availability checks; `--format json` without
    `--output` defaults to `vibe_harness_report.json` (#296)."""
    target = tmp_path / "src"
    target.mkdir()
    (target / "app.py").write_text("def f(x):\n    return x\n", encoding="utf-8")
    docker_cfg = _write_config(tmp_path, "global:\n  sandbox_provider: docker\n  docker_bin: nonexistent-docker-bin\n")
    monkeypatch.chdir(tmp_path)
    # 指向不存在目錄的 --output 在 --estimate 文字模式下不應失敗 ／ missing parent dir for --output must not fail text --estimate
    assert _run_cli(monkeypatch, "-t", str(target), "-c", docker_cfg, "-o", str(tmp_path / "no_such_dir" / "r.md"),
                    "--estimate") == 0
    # --estimate --format json 未給 -o 時預設寫到 vibe_harness_report.json ／ defaults to vibe_harness_report.json
    assert _run_cli(monkeypatch, "-t", str(target), "-m", "mock", "--estimate", "--format", "json") == 0
    assert (tmp_path / "vibe_harness_report.json").is_file()
    assert not (tmp_path / "vibe_harness_report.md").exists()


@pytest.mark.parametrize("bad_value", [False, True, 0.0])
def test_positive_int_rejects_bool_and_float_before_zero_check(tmp_path, bad_value):
    """`positive_int` 必須拒絕布林值與浮點數（含 `False == 0`、`0.0 == 0`），不能靜默解除上限（#282）。
    `positive_int` must reject booleans and floats (including `False == 0` and `0.0 == 0`), never silently disabling
    a cap (#282)."""
    from vibeharness.core.settings import ConfigError, load_settings, positive_int

    with pytest.raises(ConfigError):
        positive_int(bad_value, "sandbox_memory_mb")
    assert positive_int(0, "sandbox_memory_mb") is None
    assert positive_int(None, "sandbox_memory_mb") is None

    yaml_val = "false" if bad_value is False else ("true" if bad_value is True else "0.0")
    config = _write_config(tmp_path, f"global:\n  sandbox_memory_mb: {yaml_val}\n")
    with pytest.raises(ConfigError):
        load_settings(config, origin="explicit")


def test_discovered_config_cannot_raise_mutation_timeout_seconds(tmp_path):
    """自動發現的設定檔不得拉高 `mutation_timeout_seconds`（#323）。
    A discovered config must not raise `mutation_timeout_seconds` (#323)."""
    from vibeharness.core.settings import ConfigError, load_settings

    cfg = _write_config(tmp_path, "global:\n  mutation_timeout_seconds: 9999\n")
    with pytest.raises(ConfigError, match="mutation_timeout_seconds"):
        load_settings(cfg, origin="discovered")


def test_cli_sandbox_override_also_overrides_sandbox_node_provider(tmp_path):
    """`--sandbox docker` 必須同時覆蓋 `sandbox_provider` 與 `sandbox_node_provider`，不可讓設定檔的
    `sandbox_node_provider: local_subprocess` 靜默留在主機執行（#312）。
    `--sandbox docker` must override both `sandbox_provider` and `sandbox_node_provider`, never letting a config's
    `sandbox_node_provider: local_subprocess` silently stay on the host (#312)."""
    from vibeharness.core.settings import Overrides, load_settings

    cfg = _write_config(
        tmp_path,
        "global:\n  sandbox_provider: local_subprocess\n  sandbox_node_provider: local_subprocess\n",
    )
    settings = load_settings(cfg, origin="discovered", overrides=Overrides(sandbox_provider="docker"))
    assert settings.sandbox.provider == "docker"
    assert settings.node.provider == "docker"


def test_discovered_docker_policy_cannot_leave_node_on_host(tmp_path):
    from vibeharness.core.settings import ConfigError, Overrides, load_settings

    path = _write_config(tmp_path, "global:\n  sandbox_provider: docker\n  sandbox_node_provider: local_subprocess\n")
    with pytest.raises(ConfigError, match="sandbox_node_provider"):
        load_settings(path, origin="discovered")
    assert load_settings(path, origin="explicit").node.provider == "local_subprocess"
    settings = load_settings(path, origin="discovered", overrides=Overrides(sandbox_provider="docker"))
    assert settings.node.provider == settings.sandbox.provider == "docker"
