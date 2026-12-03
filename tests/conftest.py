"""共用夾具：litellm 的替身與依代理回答的模型轉接器，讓「live」程式路徑不需網路或真實金鑰也能執行。
Shared fixtures: a stand-in for litellm and a model transport that answers per agent, so 'live' code paths run
without network or real keys."""
import fnmatch
import json
import os
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from vibeharness.core.transport import ModelReply, ModelRequest  # noqa: E402

# clean_live 不是測試模組，它的 assert 要在第一次匯入前註冊改寫，失敗時才看得到兩邊的值（例如
# 'READY_TO_SHIP' == 'INCONCLUSIVE'）
# clean_live is not a test module; its asserts are registered for rewriting before its first import, so a failure
# shows both sides (such as 'READY_TO_SHIP' == 'INCONCLUSIVE')
pytest.register_assert_rewrite("clean_live")

# 共用 Node 標記的 hook（tests/node_marks.py）：pytest 只認 conftest 裡的名稱，node_marks 新增的 hook 也要加進這行
# （非根目錄的 conftest 不能用 pytest_plugins）
# The shared Node markers' hooks (tests/node_marks.py): pytest only sees names in the conftest, so a hook added to
# node_marks goes into this line too (a non-root conftest cannot use pytest_plugins)
from node_marks import pytest_configure, pytest_runtest_call, pytest_runtest_setup  # noqa: E402,F401

_FAKE_KEY_VARS = ("ANTHROPIC_API_KEY", "ZAI_API_KEY", "DEEPSEEK_API_KEY", "GEMINI_API_KEY")


@pytest.fixture(autouse=True)
def _sarif_root_stops_at_the_basetemp(tmp_path_factory, monkeypatch):
    """每支測試的家目錄（`os.path.expanduser("~")`）都是 pytest 的 basetemp：SARIF 的 `%SRCROOT%`
    （`ReportGenerator._sarif_root`）從目標往上找 `.git`，到家目錄就停，所以不會越過 basetemp，找到機器上
    `/tmp/.git` 這類測試管不到的版本庫；`tmp_path` 裡的 `.git` 照樣找得到。少了它，上層目錄一有 `.git`，斷言
    `uri` 的測試就會紅。`os.path.expanduser` 只換掉 `"~"` 本身，`"~/..."` 照舊展開；pathlib 的 `~`（`Path.home()`、
    `Path("~/...").expanduser()`）也會變成 basetemp。要真正的家目錄就讀 `os.environ["HOME"]`。
    Every test's home directory (`os.path.expanduser("~")`) is pytest's basetemp: the SARIF `%SRCROOT%`
    (`ReportGenerator._sarif_root`) walks up from the target looking for `.git` and stops at the home directory,
    so it never climbs past the basetemp into a repository on the machine that no test controls, such as a
    `/tmp/.git`; a `.git` inside `tmp_path` is still found. Without it, any `.git` above turns the tests that
    assert a `uri` red. `os.path.expanduser` swaps only `"~"` itself, `"~/..."` expands as before; pathlib's `~`
    (`Path.home()`, `Path("~/...").expanduser()`) becomes the basetemp too. Read `os.environ["HOME"]` for the real home."""
    home = str(tmp_path_factory.getbasetemp())
    real_expanduser = os.path.expanduser
    monkeypatch.setattr(os.path, "expanduser", lambda p: home if p == "~" else real_expanduser(p))


@pytest.fixture(autouse=True)
def _git_stays_inside_the_basetemp(tmp_path_factory, monkeypatch):
    """每支測試的 git 都只看得到 basetemp 之內的版本庫：git 往上找版本庫不看家目錄（上面的 fixture 管不到它），
    所以先清掉外洩的 `GIT_*`（例如在 git hook 裡跑測試時的 `GIT_DIR`），再把 basetemp 設成 git 的
    `GIT_CEILING_DIRECTORIES`。`tmp_path` 裡的版本庫照樣找得到，測試開的子行程也繼承這兩項。少了它，basetemp
    上層一有真正的版本庫或外洩的 `GIT_DIR`，記錄目標 commit 的地方就拿到測試管不到的值。
    Every test's git sees only repositories inside the basetemp: git's search for a repository ignores the home
    directory (the fixture above cannot reach it), so leaked `GIT_*` variables (such as `GIT_DIR` when tests run
    inside a git hook) are cleared first and the basetemp becomes git's `GIT_CEILING_DIRECTORIES`. A repository
    inside `tmp_path` is still found, and child processes a test starts inherit both. Without it, a real repository
    above the basetemp or a leaked `GIT_DIR` gives whatever records the target's commit a value no test controls."""
    _isolate_git(monkeypatch, tmp_path_factory)


def _isolate_git(monkeypatch, tmp_path_factory):
    """從 os.environ 清掉每一個 `GIT_*`，再把 basetemp 設成 git 的 `GIT_CEILING_DIRECTORIES`。清掉 `GIT_*` 的
    fixture 都經過這裡，git 的上限就不會跟著外洩的變數一起被清掉。
    Deletes every `GIT_*` variable from os.environ, then makes the basetemp git's `GIT_CEILING_DIRECTORIES`. Every
    fixture that clears `GIT_*` goes through here, so git's ceiling is never cleared along with the leaked ones."""
    for key in [k for k in os.environ if k.upper().startswith("GIT_")]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path_factory.getbasetemp()))


class _FakeLiteLLM:
    """litellm 的替身；`responder(system_prompt, user_prompt)` 回傳模型的原始文字。
    Stands in for litellm; `responder(system_prompt, user_prompt)` returns the raw model text."""

    def __init__(self, responder):
        self.responder = responder
        self.calls = []

    def completion(self, **kwargs):
        self.calls.append(kwargs)
        msgs = kwargs["messages"]
        text = self.responder(msgs[0]["content"], msgs[1]["content"])
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=text))])


@pytest.fixture
def fake_live(monkeypatch):
    """設定假的 API 金鑰；呼叫回傳的函式並傳入 responder 以安裝假的 litellm。
    Sets fake API keys; call the returned function with a responder to install the fake litellm."""
    for var in _FAKE_KEY_VARS:
        monkeypatch.setenv(var, "test-key")

    def install(responder):
        fake = _FakeLiteLLM(responder)
        monkeypatch.setattr("vibeharness.core.transport.litellm", fake)
        return fake
    return install


@pytest.fixture
def clean_live_run(fake_live, tmp_path):
    """乾淨小目標（`tests/clean_live.py` 的 CLEAN_TARGET）用假 litellm 跑完整個 pipeline（預設 live 模式），回傳摘要。
    `run(files=None, baseline=None, config=None, report="r.md", output_format="md", sarif=None, responder=None,
    mode="live")`：
    先把 files（相對路徑 -> 內容，需要的子目錄會建立）寫進目標（同一個測試裡的後續呼叫沿用同一個目標，前一次寫的
    檔案還在）；`baseline` 是 `--baseline` 的 Baseline；`config` 是修改設定字典的函式，套在內建設定的副本上（夾具
    先固定關掉突變測試，`config` 可以再改）；報告寫到 `tmp_path / report`，有給 `sarif` 時 SARIF 寫到
    `tmp_path / sarif`；`responder` 取代這次呼叫的假模型回答（預設是 `clean_live.respond`，換掉一部分用
    `clean_live.respond_with`）；`mode` 是執行模式（預設 live；hybrid 讓缺金鑰或預算用盡的呼叫改用模擬）。
    `run.config_path` 是最近一次用的設定檔，`run.target` 是目標目錄（給 `files` 寫不出來的東西用，例如 symlink）。乾淨的一次是 READY_TO_SHIP
    （`tests/test_clean_live_run.py`）。
    Runs the whole pipeline on the clean small target (CLEAN_TARGET in `tests/clean_live.py`) with the fake litellm
    (live mode by default) and returns the summary. `run(files=None, baseline=None, config=None, report="r.md",
    output_format="md", sarif=None, responder=None, mode="live")`: files (relative path -> content, with any
    subdirectory they need created) are written into the target first (later calls in the same test reuse that target, so earlier files are
    still there); `baseline` is the Baseline of `--baseline`; `config` is a function editing the config dict, applied
    to a copy of the bundled config (the fixture first turns mutation testing off, which `config` may change again);
    the report goes to `tmp_path / report`, and with `sarif` the SARIF goes to `tmp_path / sarif`; `responder`
    replaces the fake model answers for that call (`clean_live.respond` by default; `clean_live.respond_with` replaces
    part of them); `mode` is the execution mode (live by default; hybrid simulates a call whose key is missing or
    whose budget ran out). `run.config_path` is the config file of the latest call, `run.target` the target directory
    (for what `files` cannot write, such as a symlink). A clean run is READY_TO_SHIP
    (`tests/test_clean_live_run.py`)."""
    from clean_live import CLEAN_TARGET, respond
    from config_files import load_config, write_config
    from vibeharness.core.harness import VibeHarnessCommander

    target = tmp_path / "clean_target"
    target.mkdir()
    for name, text in CLEAN_TARGET.items():
        (target / name).write_text(text, encoding="utf-8")

    def run(files=None, baseline=None, config=None, report="r.md", output_format="md", sarif=None,
            responder=None, mode="live"):
        for name, text in (files or {}).items():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            (target / name).write_text(text, encoding="utf-8")
        fake_live(responder or respond)
        cfg = load_config()
        cfg["global"]["mutation_testing"] = False
        if config is not None:
            config(cfg)
        run.config_path = write_config(tmp_path, cfg, "clean_live.yaml")
        commander = VibeHarnessCommander(config_path=run.config_path, execution_mode=mode)
        commander.baseline = baseline
        return commander.run_full_pipeline(target_dir=str(target), output_report_path=str(tmp_path / report),
                                           output_format=output_format,
                                           output_sarif_path=str(tmp_path / sarif) if sarif else None)
    run.target = target
    return run


class ScriptedTransport:
    """依 `request.agent_id` 回答的 ModelTransport，並記錄每個 ModelRequest。
    腳本的鍵是代理 id 或 `*` glob（完全相符優先，其次依插入順序比對 glob）；值可以是原始文字、會轉成 JSON 的
    dict／list、例外（在那次嘗試中拋出，就像供應商錯誤），或吃 ModelRequest 並回傳上述任一種的函式。
    沒有腳本的代理會讓測試失敗。
    A ModelTransport that answers by `request.agent_id` and records every ModelRequest.
    Script keys are agent ids or `*` globs (an exact match wins, then globs in insertion order); a value is raw text, a
    dict / list dumped as JSON, an exception (raised in that attempt, like a provider error), or a function taking the
    ModelRequest and returning any of those. An agent without a script fails the test."""

    unavailable_reason = None

    def __init__(self, script):
        self.script = dict(script)
        self.requests = []

    def complete(self, request: ModelRequest) -> ModelReply:
        self.requests.append(request)
        answer = self._answer_for(request.agent_id)
        if callable(answer):
            answer = answer(request)
        if isinstance(answer, BaseException):
            raise answer
        return ModelReply(answer if isinstance(answer, str) else json.dumps(answer))

    def prompts(self, agent_pattern="*"):
        """符合 glob 的代理收到的 (系統提示詞, 使用者提示詞) ／ (system prompt, user prompt) for agents matching the glob."""
        return [(r.messages[0]["content"], r.messages[1]["content"])
                for r in self.requests if fnmatch.fnmatchcase(r.agent_id, agent_pattern)]

    def _answer_for(self, agent_id):
        if agent_id in self.script:
            return self.script[agent_id]
        for pattern, answer in self.script.items():
            if fnmatch.fnmatchcase(agent_id, pattern):
                return answer
        pytest.fail(f"no scripted answer for agent {agent_id!r}")


@pytest.fixture
def scripted(monkeypatch):
    """設定假的 API 金鑰；`scripted({代理 glob: 回答})` 回傳 ScriptedTransport，以 `transport=` 交給閘道或 Commander。
    Sets fake API keys; `scripted({agent_glob: answer})` returns a ScriptedTransport to pass as `transport=` to the
    gateway or the Commander."""
    for var in _FAKE_KEY_VARS:
        monkeypatch.setenv(var, "test-key")
    return ScriptedTransport


# 夾具自己的 git 身分 ／ The fixture's own git identity
_GIT_IDENTITY = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
                 "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}


@pytest.fixture
def needs_git():
    """PATH 上沒有 git 時略過這個測試（#154）。
    Skips the test when git is not on the PATH (#154)."""
    if shutil.which("git") is None:
        pytest.skip("git is not installed")


@pytest.fixture
def git_repo(needs_git, tmp_path_factory):
    """`git_repo(root)` 在 root 建一個 git repo，把裡面的檔案全部提交成 `base`，回傳在 root 執行 git 的
    `git(*args)`：輸出以 UTF-8 文字擷取，失敗時丟出 AssertionError，訊息附上 git 的 stderr 與 stdout。
    這些 git 指令不讀開發者的全域與系統設定（簽章、hook 等都碰不到），外洩的 `GIT_*` 環境變數（例如在 hook 裡跑
    測試時的 `GIT_DIR`）也先清掉，身分由夾具自己給；沒有 git 時略過測試（`needs_git`）（#154）。
    `git_repo(root)` makes root a git repo and commits everything in it as `base`, then returns `git(*args)`, which
    runs git in root: output is captured as UTF-8 text, and a failure raises AssertionError carrying git's stderr and
    stdout. These git commands read neither the developer's global nor system config (signing, hooks and the like
    never reach them), leaked `GIT_*` variables (such as `GIT_DIR` when tests run inside a hook) are cleared first,
    and the fixture supplies its own identity; without git the test is skipped (`needs_git`) (#154)."""
    empty_config = tmp_path_factory.mktemp("git-config") / "gitconfig"
    empty_config.write_text("", encoding="utf-8")

    def make(root):
        root.mkdir(parents=True, exist_ok=True)

        def git(*args):
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
            env.update(_GIT_IDENTITY, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(empty_config))
            done = subprocess.run(["git", *args], cwd=root, env=env, capture_output=True, text=True,
                                  encoding="utf-8")
            if done.returncode != 0:
                output = "\n".join(part.strip() for part in (done.stderr, done.stdout) if part.strip())
                raise AssertionError(f"git {' '.join(args)} exited {done.returncode}: {output}")
            return done

        git("init", "-q")
        git("add", "-A")
        git("commit", "-q", "-m", "base")
        return git

    return make


@pytest.fixture
def failing_post_checkout(git_repo, tmp_path_factory, monkeypatch):
    """把開發者的全域 git 設定（`GIT_CONFIG_GLOBAL`）換成一份 `core.hooksPath` 只有一個一定失敗的 `post-checkout` 的
    設定。夾具先證明它真的擋得住：不經過 `git_repo` 時，`git worktree add` 會因為這個 hook 結束碼不是 0（#158）。
    Replaces the developer's global git config (`GIT_CONFIG_GLOBAL`) with one whose `core.hooksPath` holds only a
    `post-checkout` that always fails. The fixture first proves it really blocks: without `git_repo`, `git worktree
    add` exits non-zero because of that hook (#158)."""
    home = tmp_path_factory.mktemp("hostile-git")
    hooks = home / "hooks"
    hooks.mkdir()
    hook = hooks / "post-checkout"
    hook.write_text("#!/bin/sh\necho 'hostile post-checkout hook' >&2\nexit 1\n", encoding="utf-8")
    hook.chmod(0o755)
    config = home / "gitconfig"
    config.write_text(f"[core]\n\thooksPath = {hooks.as_posix()}\n", encoding="utf-8")
    # 先從 os.environ 清掉外洩的 `GIT_*`（例如在 hook 裡跑測試時的 `GIT_DIR` 或蓋過全域設定的 `GIT_CONFIG_PARAMETERS`），
    # 讓底下的 Guard 與繼承 os.environ 的受測腳本跑在完全相同的環境裡；git 的上限照樣留著
    # Clear leaked `GIT_*` variables from os.environ first (e.g. `GIT_DIR` inside a hook or `GIT_CONFIG_PARAMETERS`
    # overriding global config), so the Guard below and the script under test see the exact same environment; git's
    # ceiling stays
    _isolate_git(monkeypatch, tmp_path_factory)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    # Guard：照開發者的環境執行 worktree add，這個 hook 真的跑了而且擋下來，否則用到它的測試什麼也沒證明
    # Guard: worktree add run the developer's way really runs this hook and is blocked, else a test using it proves
    # nothing
    repo = home / "guard"
    repo.mkdir()
    (repo / "g.txt").write_text("g\n", encoding="utf-8")
    git_repo(repo)
    added = subprocess.run(["git", "worktree", "add", "--detach", str(home / "guard-wt"), "HEAD"], cwd=repo,
                           capture_output=True, text=True, encoding="utf-8")
    assert added.returncode != 0 and "hostile post-checkout hook" in added.stderr, \
        f"the hostile post-checkout hook did not block worktree add: {added}"


def pytest_make_parametrize_id(config, val, argname):
    """長字串參數改用「名稱-長度-雜湊」當測試 ID：pytest 會把測試 ID 寫進 PYTEST_CURRENT_TEST，
    而 Windows 的環境變數上限是 32767 個字元，數十 KB 的惡意輸入會讓整個測試在 setup 就失敗。
    Long string parameters get a "name-length-hash" test id: pytest writes the test id into PYTEST_CURRENT_TEST,
    and Windows caps an environment variable at 32767 characters, so tens of KB of adversarial input would fail
    the test at setup."""
    if isinstance(val, str) and len(val) > 80:
        import hashlib
        return f"{argname}-{len(val)}chars-{hashlib.sha1(val.encode('utf-8', 'surrogatepass')).hexdigest()[:8]}"
    return None
