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
