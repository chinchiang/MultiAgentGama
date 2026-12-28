"""#370：--check-models 在正式執行前，對每個代理用到的模型送一次短請求，看模型接不接受這次執行要送的參數。
#370: --check-models sends one short request per model an agent uses before a live run, to see whether the model
accepts the parameters the run will send."""
import sys
from types import SimpleNamespace

import pytest

from config_files import load_config, write_config
from vibeharness import cli

# 一把會被 redact_secrets 認出來的 OpenAI 格式金鑰 ／ An OpenAI-shaped key redact_secrets recognizes
_LEAKED_KEY = "sk-proj-AbCdEf1234567890AbCdEf1234567890"


class AuthenticationError(Exception):
    """供應商拒絕憑證時 litellm 拋出的那種例外 ／ The kind of exception litellm raises when a provider rejects the key."""


class _ModelAwareLiteLLM:
    """依 `model` 回答的 litellm 替身：`failing` 裡的模型拋出 `AuthenticationError`（第一行帶著金鑰，第二行是回應內容），
    其餘回答 "OK"，finish_reason 是 "stop"，並附上 token 用量。
    A litellm stand-in answering by `model`: the models in `failing` raise `AuthenticationError` (its first line
    carrying the key, its second the response body), the others answer "OK" with finish_reason "stop" and usage."""

    def __init__(self, failing):
        self.failing = set(failing)
        self.calls = []

    def completion(self, **kwargs):
        self.calls.append(kwargs)
        if kwargs["model"] in self.failing:
            raise AuthenticationError(f"Incorrect API key provided: {_LEAKED_KEY} (401)\n"
                                      '{"error": {"message": "second line of the response body"}}')
        usage = SimpleNamespace(prompt_tokens=12, completion_tokens=1,
                                completion_tokens_details=SimpleNamespace(reasoning_tokens=0))
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="OK"), finish_reason="stop")],
                               usage=usage)


def _run_cli(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["vibeharness", *argv])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


def test_check_models_prints_each_model_and_exits_5_when_one_fails(fake_live, monkeypatch, tmp_path, capsys):
    """#370：--check-models 對每個代理用到的模型送一次短請求：一個別名正常、一個別名的供應商拒絕憑證時，結束碼是 5，
    兩行都印出；失敗那行有例外類別與它的第一行，裡面的金鑰已遮罩，第二行不印。
    #370: --check-models sends one short request per model an agent uses: with one alias fine and one whose provider
    rejects the key, the exit code is 5 and both lines are printed; the failing one has the exception class and its
    first line, with the key redacted and the second line left out."""
    fake_live(lambda system, user: "unused")  # 假的 API 金鑰 ／ fake API keys
    fake = _ModelAwareLiteLLM(failing={"zai/glm-5.3", "zai/glm-5.3-flash"})
    monkeypatch.setattr("vibeharness.core.transport.litellm", fake)
    config = write_config(tmp_path, load_config())
    code = _run_cli(monkeypatch, "--check-models", "-m", "live", "-c", config, "-t", str(tmp_path))
    captured = capsys.readouterr()
    out = captured.out + captured.err
    assert code == 5, out
    lines = out.splitlines()
    glm = [line for line in lines if "zai/glm-5.3 " in line or line.rstrip().endswith("zai/glm-5.3")]
    claude = [line for line in lines if "claude-sonnet-5-5" in line]
    assert glm and claude, out
    assert "AuthenticationError" in glm[0] and "<REDACTED:openai-key>" in glm[0], glm[0]
    assert _LEAKED_KEY not in out and "second line of the response body" not in out, out
    assert "OK" in claude[0] and "stop" in claude[0], claude[0]


def test_a_check_sends_the_params_the_run_sends_for_the_same_agent(scripted, tmp_path):
    """#370：檢查送出的 ModelRequest.params 要和正式執行對同一個代理、同一個別名送出的一樣（含 extra_params），
    手寫的檢查腳本就是在這裡和真正的呼叫走樣的。同一個別名被幾個參數不同的代理用到時，每組參數各檢查一次，所以斷言
    正式執行的參數在該別名的檢查請求之中。
    #370: the ModelRequest.params a check sends equal those the run sends for the same agent and alias (extra_params
    included), which is where a hand-written check script drifted from the real call. An alias several agents use
    with different params is checked once per distinct params, so the run's params must be among that alias's check
    requests."""
    from vibeharness.core.llm_gateway import LLMGateway
    from vibeharness.core.model_check import check_models
    from vibeharness.core.settings import Overrides, load_settings

    cfg = load_config()
    cfg["models"]["deepseek"]["extra_params"] = {"reasoning_effort": "low"}
    settings = load_settings(write_config(tmp_path, cfg), origin="explicit", overrides=Overrides(execution_mode="live"))
    agent = "whitebox_test_generator"
    assert settings.gateway.alias_for(agent) == "deepseek"

    run_transport = scripted({"*": "OK"})
    LLMGateway(settings=settings, transport=run_transport).generate(agent, "system", "user", json_output=False)
    run_params = run_transport.requests[0].params

    check_transport = scripted({"*": "OK"})
    check_models(LLMGateway(settings=settings, transport=check_transport))
    check_params = [r.params for r in check_transport.requests if r.model_alias == "deepseek"]

    # 前提：正式執行確實帶著 extra_params ／ premise: the run does carry extra_params
    assert run_params.get("reasoning_effort") == "low", run_params
    # 同一組（temperature 相同）的檢查請求，逐鍵比對，紅燈時寫出不一樣的鍵 ／ the check request of the same group (equal
    # temperature), compared key by key so a red names the keys that differ
    same = [c for c in check_params if c.get("temperature") == run_params["temperature"]]
    assert same, (run_params["temperature"], [c.get("temperature") for c in check_params])
    differing = {k: (run_params.get(k), same[0].get(k)) for k in sorted(set(run_params) | set(same[0]))
                 if run_params.get(k) != same[0].get(k)}
    assert differing == {}, differing


def test_a_check_sends_no_temperature_for_an_alias_set_not_to_send_it(scripted, tmp_path):
    """`send_temperature: false` 的別名，檢查送給主模型與 fallback 的請求都不帶 temperature，和正式執行一樣；其他別名照舊
    帶著（#429）。不然檢查會因為 `claude-sonnet-5-5` 拒絕 temperature 而失敗，正式執行卻能成功。
    For an alias with `send_temperature: false`, the check's requests to the primary and the fallback carry no
    temperature, as in the run; other aliases still carry it (#429). Otherwise the check would fail on
    `claude-sonnet-5-5` rejecting temperature while the run succeeds."""
    from vibeharness.core.llm_gateway import LLMGateway
    from vibeharness.core.model_check import check_models
    from vibeharness.core.settings import Overrides, load_settings

    cfg = load_config()
    cfg["models"]["claude"]["send_temperature"] = False
    cfg["models"]["gemini"].pop("send_temperature", None)
    settings = load_settings(write_config(tmp_path, cfg), origin="explicit", overrides=Overrides(execution_mode="live"))
    transport = scripted({"*": "OK"})
    check_models(LLMGateway(settings=settings, transport=transport))
    claude = [r for r in transport.requests if r.model_alias == "claude"]
    gemini = [r for r in transport.requests if r.model_alias == "gemini"]
    assert {r.model for r in claude} == {cfg["models"]["claude"]["model"], cfg["models"]["claude"]["fallback_model"]}
    assert all("temperature" not in r.params for r in claude), [r.params for r in claude]
    assert gemini and all("temperature" in r.params for r in gemini), [r.params for r in gemini]


class _RepliesByModel:
    """依 `model` 給出 (回答文字, finish_reason) 的 litellm 替身；沒列出的模型回答 ("OK", "stop")；`calls` 記下每次呼叫。
    A litellm stand-in giving (text, finish_reason) by `model`; a model not listed answers ("OK", "stop"); `calls`
    records every call."""

    def __init__(self, replies):
        self.replies = dict(replies)
        self.calls = []

    def completion(self, **kwargs):
        self.calls.append(kwargs)
        text, finish_reason = self.replies.get(kwargs["model"], ("OK", "stop"))
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=text),
                                                        finish_reason=finish_reason)], usage=None)


def _check_with(fake_live, monkeypatch, tmp_path, capsys, replies):
    """以 `replies` 的回答跑 `--check-models -m live`，回傳 (結束碼, glm 主要模型那一行, 全部輸出)。
    Runs `--check-models -m live` with the answers in `replies`; returns (exit code, the glm primary's line, all
    output)."""
    fake_live(lambda system, user: "unused")  # 假的 API 金鑰 ／ fake API keys
    monkeypatch.setattr("vibeharness.core.transport.litellm", _RepliesByModel(replies))
    code = _run_cli(monkeypatch, "--check-models", "-m", "live", "-c", write_config(tmp_path, load_config()),
                    "-t", str(tmp_path))
    captured = capsys.readouterr()
    out = captured.out + captured.err
    glm = [line for line in out.splitlines() if "zai/glm-5.3 " in line]
    assert glm, out
    return code, glm[0], out


def test_an_empty_answer_is_a_failed_check(fake_live, monkeypatch, tmp_path, capsys):
    """#370：模型回答了，但文字是空的（#370 裡的 glm 把整個輸出預算花在推理上時就是這樣），這次檢查算失敗：結束碼 5，
    那一行寫著空白回答。
    #370: the model answered with empty text (as the glm of #370 did when it spent the whole output budget on
    reasoning): the check fails, exit 5, and its line says the answer was empty."""
    code, glm, out = _check_with(fake_live, monkeypatch, tmp_path, capsys, {"zai/glm-5.3": ("", "stop")})
    assert code == 5, out
    assert "FAILED" in glm and "empty" in glm, glm


def test_an_answer_cut_off_by_the_token_limit_is_a_failed_check(fake_live, monkeypatch, tmp_path, capsys):
    """#370：回答有文字，但 finish_reason 是 "length"（輸出被 token 上限截斷），這次檢查算失敗：結束碼 5，那一行寫著
    finish_reason: length。
    #370: the answer has text but finish_reason is "length" (the token limit cut the output off): the check fails,
    exit 5, and its line says finish_reason: length."""
    code, glm, out = _check_with(fake_live, monkeypatch, tmp_path, capsys, {"zai/glm-5.3": ("O", "length")})
    assert code == 5, out
    # 不只找 "length"：正常的那一行也印著 finish_reason=length ／ not just "length": an OK line prints
    # finish_reason=length too
    assert "FAILED" in glm and "finish_reason: length" in glm, glm



def test_a_fallback_model_is_checked_even_when_its_primary_is_ok(fake_live, monkeypatch, tmp_path, capsys):
    """#370：正式執行時，備援模型只在主要模型失敗時才會被呼叫，所以它的問題要等主要模型出錯才看得到；檢查時主要模型
    正常，備援模型也照樣送一次請求、有自己的一行。glm 的備援是 zai/glm-5.3-flash（內建設定）。
    #370: in a run a fallback model is called only when its primary fails, so its problems show only once the primary
    errs; a check sends the fallback its own request and gives it its own line even when the primary is OK. glm's
    fallback is zai/glm-5.3-flash (the bundled config)."""
    fake_live(lambda system, user: "unused")  # 假的 API 金鑰 ／ fake API keys
    fake = _RepliesByModel({})
    monkeypatch.setattr("vibeharness.core.transport.litellm", fake)
    code = _run_cli(monkeypatch, "--check-models", "-m", "live", "-c", write_config(tmp_path, load_config()),
                    "-t", str(tmp_path))
    captured = capsys.readouterr()
    out = captured.out + captured.err
    assert code == 0, out
    assert "zai/glm-5.3-flash" in [c["model"] for c in fake.calls], sorted({c["model"] for c in fake.calls})
    assert any("zai/glm-5.3-flash " in line and "OK" in line for line in out.splitlines()), out


def _check_in_mode(fake_live, monkeypatch, tmp_path, capsys, mode_flag, config_mode=None):
    """以 `mode_flag`（例如 ["-m", "mock"]，或 [] 表示不給 -m）跑 `--check-models`；`config_mode` 改設定檔的
    execution_mode。回傳 (結束碼, 全部輸出, 送出的呼叫)。
    Runs `--check-models` with `mode_flag` (e.g. ["-m", "mock"], or [] for no -m); `config_mode` sets the config's
    execution_mode. Returns (exit code, all output, the calls sent)."""
    fake_live(lambda system, user: "unused")  # 假的 API 金鑰 ／ fake API keys
    fake = _RepliesByModel({})
    monkeypatch.setattr("vibeharness.core.transport.litellm", fake)
    cfg = load_config()
    if config_mode is not None:
        cfg["global"]["execution_mode"] = config_mode
    code = _run_cli(monkeypatch, "--check-models", *mode_flag, "-c", write_config(tmp_path, cfg), "-t", str(tmp_path))
    captured = capsys.readouterr()
    return code, captured.out + captured.err, fake.calls


@pytest.mark.parametrize("mode", ["mock", "hybrid"])
def test_check_models_outside_live_mode_is_a_usage_error(fake_live, monkeypatch, tmp_path, capsys, mode):
    """#370：--check-models 只在 live 模式下有意義：mock 不呼叫模型，hybrid 缺金鑰時改用模擬，檢查的結果就不是真實
    模型的回答。搭配 -m mock 或 -m hybrid 時以 exit 5 結束、說明要用 live，而且一個請求都不送。
    #370: --check-models only means something in live mode: mock calls no model, and hybrid falls back to simulation
    without a key, so a check would not see a real model's answer. With -m mock or -m hybrid it exits 5, says to use
    live, and sends no request."""
    code, out, calls = _check_in_mode(fake_live, monkeypatch, tmp_path, capsys, ["-m", mode])
    assert code == 5, out
    # 要求我們自己的訊息：沒有這個旗標時 argparse 的 usage 也會印出 --check-models 與 live ／ require our own message:
    # without the flag, argparse's usage prints --check-models and live too
    assert "unrecognized arguments" not in out and "--check-models runs in live mode only" in out, out
    assert calls == [], [c["model"] for c in calls]


def test_check_models_follows_the_config_mode_when_no_mode_flag_is_given(fake_live, monkeypatch, tmp_path, capsys):
    """#370：沒給 -m 時看實際生效的模式：內建設定的 execution_mode 是 hybrid，所以單獨下 --check-models 以 exit 5
    結束、不送請求；設定檔改成 live 就照常檢查。
    #370: with no -m the effective mode decides: the bundled config's execution_mode is hybrid, so a bare
    --check-models exits 5 and sends nothing; a config set to live runs the check."""
    assert load_config()["global"]["execution_mode"] == "hybrid"  # 前提 ／ premise
    code, out, calls = _check_in_mode(fake_live, monkeypatch, tmp_path, capsys, [])
    assert code == 5 and calls == [], out
    assert "unrecognized arguments" not in out and "--check-models runs in live mode only" in out, out
    code, out, calls = _check_in_mode(fake_live, monkeypatch, tmp_path, capsys, [], config_mode="live")
    assert code == 0 and calls, out


def test_a_model_without_credentials_is_a_failed_check_not_a_crash(fake_live, monkeypatch, tmp_path, capsys):
    """#370：別名沒有設定 api_key_env（也沒有 aws_profile_name）時，正式執行會在呼叫前就失敗；檢查把它印成失敗的那一行、
    說明缺什麼，其他模型照樣檢查，整個指令以 exit 5 結束，而不是當掉。
    #370: an alias with no api_key_env (and no aws_profile_name) makes a run fail before the call; a check prints it
    as a failed line saying what is missing, still checks the other models, and the command exits 5 instead of
    crashing."""
    fake_live(lambda system, user: "unused")  # 假的 API 金鑰 ／ fake API keys
    fake = _RepliesByModel({})
    monkeypatch.setattr("vibeharness.core.transport.litellm", fake)
    cfg = load_config()
    del cfg["models"]["glm"]["api_key_env"]
    code = _run_cli(monkeypatch, "--check-models", "-m", "live", "-c", write_config(tmp_path, cfg), "-t", str(tmp_path))
    captured = capsys.readouterr()
    out = captured.out + captured.err
    assert code == 5, out
    glm = [line for line in out.splitlines() if line.startswith("glm ")]
    assert glm and all("FAILED" in line and "api_key_env" in line for line in glm), out
    assert any("claude-sonnet-5-5" in line and "OK" in line for line in out.splitlines()), out
    assert not any(c["model"].startswith("zai/") for c in fake.calls), [c["model"] for c in fake.calls]


def test_a_model_whose_key_env_var_is_empty_is_a_failed_check(fake_live, monkeypatch, tmp_path, capsys):
    """#370：api_key_env 有設定、但那個環境變數是空的時，正式執行在 live 模式下不呼叫模型就失敗（API key env var … is
    not set）；檢查也一樣判成失敗、用同一句話，而不是帶著 api_key=None 送出請求、可能被供應商預設的金鑰接受而顯示 OK。
    #370: with api_key_env set but that variable empty, a live run fails without calling the model (API key env var
    … is not set); the check fails it the same way with the same words, instead of sending api_key=None, which a
    provider default key might accept and show as OK."""
    fake_live(lambda system, user: "unused")  # 假的 API 金鑰 ／ fake API keys
    monkeypatch.setenv("ZAI_API_KEY", "")
    fake = _RepliesByModel({})
    monkeypatch.setattr("vibeharness.core.transport.litellm", fake)
    code = _run_cli(monkeypatch, "--check-models", "-m", "live", "-c", write_config(tmp_path, load_config()),
                    "-t", str(tmp_path))
    captured = capsys.readouterr()
    out = captured.out + captured.err
    assert code == 5, out
    glm = [line for line in out.splitlines() if line.startswith("glm ")]
    assert glm and all("FAILED" in line and "API key env var ZAI_API_KEY is not set" in line for line in glm), out
    assert not any(c["model"].startswith("zai/") for c in fake.calls), [c["model"] for c in fake.calls]


def test_an_alias_that_cannot_be_called_gets_one_line_naming_its_agents_and_the_exception(fake_live, monkeypatch,
                                                                                         tmp_path, capsys):
    """#370：同一個別名不能呼叫時（這裡是 glm 的金鑰是空的），它的幾個代理只印一行，列出全部代理，並和其他失敗一樣寫出
    例外類別（正式執行在 live 模式下會拋 LLMGatewayError），而不是每個代理各印一行一樣的話。
    #370: when an alias cannot be called (here glm's key is empty), its agents get one line listing them all, with
    the exception class like any other failure (a live run raises LLMGatewayError), not one identical line per
    agent."""
    fake_live(lambda system, user: "unused")  # 假的 API 金鑰 ／ fake API keys
    monkeypatch.setenv("ZAI_API_KEY", "")
    monkeypatch.setattr("vibeharness.core.transport.litellm", _RepliesByModel({}))
    code = _run_cli(monkeypatch, "--check-models", "-m", "live", "-c", write_config(tmp_path, load_config()),
                    "-t", str(tmp_path))
    captured = capsys.readouterr()
    out = captured.out + captured.err
    assert code == 5, out
    glm = [line for line in out.splitlines() if line.startswith("glm ")]
    assert len(glm) == 1, glm
    assert "whitebox_reviewer_glm" in glm[0] and "whitebox_verifier_glm" in glm[0], glm[0]
    assert "FAILED" in glm[0] and "LLMGatewayError" in glm[0], glm[0]


def test_without_litellm_every_check_fails_with_the_runs_reason(fake_live, monkeypatch, tmp_path, capsys):
    """#370：沒有安裝 litellm 時，正式執行說「未安裝 litellm」而不呼叫模型；檢查每一行也是這句話的失敗、不送請求，
    而不是對 None 呼叫 completion 印出 AttributeError。
    #370: without litellm installed, a run says "litellm is not installed" and calls no model; each check line fails
    with the same words and sends nothing, instead of printing the AttributeError of calling completion on None."""
    fake_live(lambda system, user: "unused")  # 假的 API 金鑰 ／ fake API keys
    monkeypatch.setattr("vibeharness.core.transport.litellm", None)
    code = _run_cli(monkeypatch, "--check-models", "-m", "live", "-c", write_config(tmp_path, load_config()),
                    "-t", str(tmp_path))
    captured = capsys.readouterr()
    out = captured.out + captured.err
    assert code == 5, out
    lines = [line for line in out.splitlines() if "FAILED" in line or "OK" in line]
    assert lines and all("FAILED" in line and "litellm is not installed" in line for line in lines), out
    assert "AttributeError" not in out, out


def _check_with_flags(fake_live, monkeypatch, tmp_path, capsys, *flags):
    """以 `--check-models -m live` 加上 `flags` 跑 CLI，回傳 (結束碼, 全部輸出, 送出的呼叫)。
    Runs the CLI with `--check-models -m live` plus `flags`; returns (exit code, all output, the calls sent)."""
    fake_live(lambda system, user: "unused")  # 假的 API 金鑰 ／ fake API keys
    fake = _RepliesByModel({})
    monkeypatch.setattr("vibeharness.core.transport.litellm", fake)
    # 目標放在子目錄：--cache-dir 等路徑可以指到目標外面 ／ the target is a subdirectory, so paths such as --cache-dir
    # can point outside it
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    code = _run_cli(monkeypatch, "--check-models", "-m", "live", *flags,
                    "-c", write_config(tmp_path, load_config()), "-t", str(target))
    captured = capsys.readouterr()
    return code, captured.out + captured.err, fake.calls


def test_check_models_with_cache_only_is_a_usage_error(fake_live, monkeypatch, tmp_path, capsys):
    """#370：--cache-only 保證不連網，--check-models 卻一定要連網：兩個一起給時以 exit 5 結束、點名兩個旗標、不送請求，
    而不是悄悄違反 --cache-only。
    #370: --cache-only promises no network call and --check-models must make some: together they exit 5, naming both
    flags and sending nothing, instead of quietly breaking --cache-only."""
    code, out, calls = _check_with_flags(fake_live, monkeypatch, tmp_path, capsys,
                                         "--cache-only", "--cache-dir", str(tmp_path / "cache"))
    assert code == 5, out
    assert calls == [], [c["model"] for c in calls]
    # 要求我們自己的訊息：沒有這個旗標時 argparse 的 usage 也會列出這兩個旗標 ／ require our own message: without
    # the flag, argparse's usage lists both flags too
    assert "unrecognized arguments" not in out and "--check-models cannot be combined with --cache-only" in out, out


def test_check_models_with_estimate_is_a_usage_error(fake_live, monkeypatch, tmp_path, capsys):
    """#370：--estimate 不呼叫模型，--check-models 卻要呼叫：兩個一起給時以 exit 5 結束、點名兩個旗標、不送請求，
    而不是只做其中一個、悄悄略過另一個。
    #370: --estimate calls no model and --check-models calls some: together they exit 5, naming both flags and
    sending nothing, instead of doing one and quietly skipping the other."""
    code, out, calls = _check_with_flags(fake_live, monkeypatch, tmp_path, capsys, "--estimate")
    assert code == 5, out
    assert calls == [], [c["model"] for c in calls]
    # 要求我們自己的訊息（同上） ／ require our own message (as above)
    assert "unrecognized arguments" not in out and "--check-models cannot be combined with --estimate" in out, out


def test_setup_logging_quiets_litellm_and_routes_through_safe_formatter(capsys, monkeypatch):
    """#382：沒有 -v 時 litellm 只輸出 WARNING 以上、停用 feedback banner、且每筆紀錄只經 SafeLogFormatter 印出一次；
    有 -v 時顯示 INFO 與 WARNING 各一次；VibeHarness 自己的 INFO 在沒有 -v 時照常顯示。
    #382: without -v, litellm logs WARNING+ only, suppresses the feedback banner, and prints each record once through
    SafeLogFormatter; with -v both INFO and WARNING appear once; VibeHarness INFO still shows without -v."""
    import logging
    import sys
    import types
    from vibeharness import cli

    fake_litellm = types.SimpleNamespace(suppress_debug_info=False)
    monkeypatch.setitem(sys.modules, "litellm", fake_litellm)

    root = logging.getLogger()
    ll = logging.getLogger("LiteLLM")
    old_root_handlers, old_root_level = list(root.handlers), root.level
    old_ll_handlers, old_ll_level, old_ll_prop = list(ll.handlers), ll.level, ll.propagate
    try:
        # 模擬 litellm 匯入時掛上的自家 handler ／ simulate litellm's own import-time handler
        ll.handlers = [logging.StreamHandler(sys.stderr)]
        ll.propagate = True
        ll.setLevel(logging.INFO)
        root.handlers.clear()

        cli.setup_logging(verbose=False)
        assert fake_litellm.suppress_debug_info is True
        ll.info("litellm info noise")
        ll.warning("::error::provider warning")
        logging.getLogger("VibeHarness.Test").info("vibeharness info line")
        err = capsys.readouterr().err
        assert "litellm info noise" not in err
        assert err.count("provider warning") == 1
        assert not any(line.startswith("::") for line in err.splitlines())
        assert "vibeharness info line" in err

        # -v 時 INFO 與 WARNING 各印一次且不抑制 debug info ／ with -v both INFO and WARNING appear once
        ll.handlers = [logging.StreamHandler(sys.stderr)]
        root.handlers.clear()
        cli.setup_logging(verbose=True)
        assert fake_litellm.suppress_debug_info is False
        ll.info("litellm verbose info")
        ll.warning("litellm verbose warn")
        err_v = capsys.readouterr().err
        assert err_v.count("litellm verbose info") == 1
        assert err_v.count("litellm verbose warn") == 1
    finally:
        root.handlers[:] = old_root_handlers
        root.setLevel(old_root_level)
        ll.handlers[:] = old_ll_handlers
        ll.setLevel(old_ll_level)
        ll.propagate = old_ll_prop


def test_failed_check_models_line_shows_attempt_budget_from_num_retries(tmp_path, monkeypatch):
    """#383：失敗的 `--check-models` 行必須顯示該次設定允許的嘗試上限（`num_retries + 1`），OK 行保持不變。
    #383: a failed `--check-models` line must show the attempt budget (`num_retries + 1`) from the run's settings;
    OK lines stay unchanged."""
    from config_files import load_config, write_config
    from vibeharness.core.llm_gateway import LLMGateway
    from vibeharness.core.model_check import check_lines, check_models
    from vibeharness.core.transport import ModelReply

    class _OneFailTransport:
        @property
        def unavailable_reason(self):
            return None

        def complete(self, request):
            if request.model_alias == "claude":
                raise RuntimeError("model unavailable")
            return ModelReply(text="OK", finish_reason="stop", prompt_tokens=10, completion_tokens=1, reasoning_tokens=0)

    cfg = load_config()
    cfg["global"]["max_retries"] = 2
    cfg["agents"] = {
        "whitebox_reviewer_claude": cfg["agents"]["whitebox_reviewer_claude"],
        "whitebox_reviewer_deepseek": cfg["agents"]["whitebox_reviewer_deepseek"],
    }
    cfg["models"]["claude"].pop("fallback_model", None)
    cfg["models"]["deepseek"].pop("fallback_model", None)

    monkeypatch.setenv("ANTHROPIC_API_KEY", "k1")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "k2")
    gw = LLMGateway(write_config(tmp_path, cfg), execution_mode="live", transport=_OneFailTransport())
    lines = check_lines(check_models(gw))
    failed_line = next(ln for ln in lines if ln.startswith("claude "))
    ok_line = next(ln for ln in lines if ln.startswith("deepseek "))
    assert "up to 3 attempts" in failed_line and "最多 3 次嘗試" in failed_line, failed_line
    assert "attempt" not in ok_line and "嘗試" not in ok_line, ok_line


def test_calibration_requires_fresh_attested_backend_on_probe_and_run(tmp_path, monkeypatch, fake_live):
    """校準預檢及實際請求都要核對後端與快取，不洩漏回應識別碼。
    Check backend and cache on probes and live requests without exposing response IDs."""
    from vibeharness.core.llm_gateway import LLMGateway, LLMGatewayError
    from vibeharness.core.model_check import check_models

    cfg = load_config()
    cfg["models"]["glm"].update(calibration_backend="GLM-5.4", fallback_model=None)
    cfg["agents"] = {"whitebox_verifier_glm": {"model_alias": "glm"}}
    fake_live(lambda *_: "ok")
    fake = _ModelAwareLiteLLM([])
    headers = {"x-litellm-model-name": "GLM-5.3", "x-litellm-cache-hit": "false"}

    def complete(**kwargs):
        reply = fake.completion(**kwargs)
        reply.id = _LEAKED_KEY
        reply._hidden_params = {"additional_headers": headers}
        return reply

    monkeypatch.setattr("vibeharness.core.transport.litellm", SimpleNamespace(completion=complete))
    gw = LLMGateway(write_config(tmp_path, cfg), execution_mode="live")
    assert not check_models(gw)[0].ok
    headers["x-litellm-model-name"] = "GLM-5.4"
    headers.pop("x-litellm-cache-hit")
    assert not check_models(gw)[0].ok
    headers["x-litellm-cache-hit"] = "true"
    assert not check_models(gw)[0].ok
    headers["x-litellm-cache-hit"] = "false"
    assert check_models(gw)[0].ok
    with pytest.raises(LLMGatewayError) as exc:
        gw.generate("whitebox_verifier_glm", "system", "question", json_output=False)
    assert _LEAKED_KEY not in str(exc.value)
    assert all(c["num_retries"] == 0 and "no-store" in c["extra_headers"]["Cache-Control"] for c in fake.calls)
