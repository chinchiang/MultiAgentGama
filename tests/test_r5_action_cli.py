"""第五輪審查的回歸測試：GitHub Action 的判定只取自稽核摘要、extra-args 以 CLI 自己的解析器檢查（拒絕不執行稽核的旗標、
認得合併的短旗標 --config）、docker 沙盒也涵蓋 JS／TS 測試、report／sarif outputs 只指向實際寫出的檔案，
以及 CLI 的 --init-config 不跟隨符號連結、在無法編碼雙語文字的 stdout 上也不會當掉。
Regression tests from the fifth review round: the GitHub Action takes its verdict from the audit summary only,
extra-args are checked with the CLI's own parser (non-audit flags are refused, a --config in combined short flags is
recognized), the docker sandbox covers JS / TS tests too, the report / sarif outputs only point at files actually
written, and the CLI's --init-config never follows symlinks and does not crash on a stdout that cannot encode the
bilingual text."""
import json
import os
import shutil
import subprocess
import sys

import pytest
import yaml

from vibeharness import action_runner, cli
from vibeharness.core.llm_gateway import DEFAULT_CONFIG_PATH
from vibeharness.core.verdict import Verdict

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SMALL_TARGET = os.path.join(REPO_ROOT, "vibeharness", "core", "i18n.py")
_BASH = shutil.which("bash")
needs_bash = pytest.mark.skipif(_BASH is None or sys.platform == "win32", reason="bash unavailable")


def _action():
    with open(os.path.join(REPO_ROOT, "action.yml"), encoding="utf-8") as f:
        return yaml.safe_load(f)


def _step(step_id):
    return next(s for s in _action()["runs"]["steps"] if s.get("id") == step_id)


def _env(tmp_path, **extra):
    """在 tmp_path 執行 runner／CLI 子行程的環境：從工作樹匯入 ／ The environment for runner / CLI subprocesses in
    tmp_path: imports come from the working tree."""
    env = {**os.environ, "PYTHONPATH": REPO_ROOT, "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "out"),
           "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"), "VH_FAIL_ON": "needs-fixes"}
    env.pop("PYTHONIOENCODING", None)
    env.update(extra)
    return env


def _outputs(tmp_path):
    path = tmp_path / "out"
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    return dict(line.split("=", 1) for line in lines)


def _run_cli(monkeypatch, *argv):
    """以指定參數在同一個行程內執行 CLI，回傳結束碼 ／ Runs the CLI in-process with the arguments; returns the exit code."""
    monkeypatch.setattr(sys, "argv", ["vibeharness", *argv])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


# --- 1. 判定只取自稽核摘要；不執行稽核的旗標被拒絕 -------------------------------------------------------
# --- 1. The verdict comes from the audit summary only; non-audit flags are refused --------------------------

@pytest.mark.parametrize("extra", [["--estimate"], ["--help"], ["-h"], ["-vh"], ["--version"], ["--init-config"],
                                   ["--init-config", "x.yaml", "--force"], ["--summary-json", "s.json"]])
def test_runner_refuses_non_audit_flags_before_running(monkeypatch, tmp_path, capsys, extra):
    """重現：--estimate 等讓 CLI 不稽核就以 0 結束，job 以 READY_TO_SHIP 通過。現在 runner 不執行 CLI，verdict=ERROR、exit 5。
    Reproduction: --estimate and friends made the CLI exit 0 without an audit, so the job passed as READY_TO_SHIP.
    Now the runner does not run the CLI: verdict=ERROR, exit 5."""
    monkeypatch.setattr(action_runner, "run_cli", lambda argv: pytest.fail("the CLI must not run"))
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
    monkeypatch.setenv("VH_FAIL_ON", "needs-fixes")
    assert action_runner.main(["--target", ".", *extra]) == 5
    assert _outputs(tmp_path) == {"verdict": "ERROR", "exit-code": "5", "report": "", "sarif": ""}
    assert "::error::" in capsys.readouterr().out


def test_runner_refuses_check_models_before_running_and_names_it(monkeypatch, tmp_path, capsys):
    """#370：--check-models 不稽核就以 0 結束（每次檢查都正常時），和 --estimate 一樣：runner 在執行 CLI 之前就拒絕，
    verdict=ERROR、exit 5，錯誤訊息點名 --check-models，而不是等 CLI 結束後才靠缺少的稽核摘要判成 ERROR。
    #370: --check-models exits 0 without an audit (when every check is OK), like --estimate: the runner refuses it
    before running the CLI, verdict=ERROR, exit 5, with the error naming --check-models, instead of reading it as
    ERROR afterwards through the missing audit summary."""
    monkeypatch.setattr(action_runner, "run_cli", lambda argv: pytest.fail("the CLI must not run"))
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
    monkeypatch.setenv("VH_FAIL_ON", "needs-fixes")
    assert action_runner.main(["--target", ".", "--check-models"]) == 5
    assert _outputs(tmp_path) == {"verdict": "ERROR", "exit-code": "5", "report": "", "sarif": ""}
    out = capsys.readouterr().out
    assert "::error::" in out and "non-audit flags: --check-models" in out, out


@pytest.mark.parametrize("summary", [None, {"tool": "vibeharness", "exit_code": 1}, {"exit_code": 0}, ["not", "a dict"]])
@pytest.mark.parametrize("policy", ["never", "inconclusive"])
def test_a_verdict_code_without_a_matching_audit_summary_is_an_error(monkeypatch, tmp_path, capsys, summary, policy):
    """CLI 以 0 結束卻沒有寫出對應的稽核摘要（或摘要不符）：verdict=ERROR、exit 5，絕不是 READY_TO_SHIP。
    The CLI exits 0 without writing a matching audit summary (or a mismatching one): verdict=ERROR, exit 5, never
    READY_TO_SHIP."""
    def fake_cli(argv):
        if summary is not None:
            with open(argv[argv.index("--summary-json") + 1], "w", encoding="utf-8") as f:
                json.dump(summary, f)
        return 0

    monkeypatch.setattr(action_runner, "run_cli", fake_cli)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "r.md").write_text("stale report from the checkout\n", encoding="utf-8")
    for name, value in {"RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "out"), "VH_FAIL_ON": policy,
                        "VH_OUTPUT": "r.md", "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}.items():
        monkeypatch.setenv(name, value)
    assert action_runner.main(["--target", "."]) == 5
    assert _outputs(tmp_path) == {"verdict": "ERROR", "exit-code": "5", "report": "", "sarif": ""}
    out = capsys.readouterr().out
    assert "without writing a matching audit summary" in out and "non-audit flags" in out
    assert "No report was written" in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_the_real_runner_refuses_estimate_and_reports_a_real_audit(tmp_path):
    """端到端：--estimate 以 exit 5 拒絕；真正的 mock 稽核得到判定，report output 指向寫出的報告。
    End to end: --estimate is refused with exit 5; a real mock audit gets a verdict and the report output points at
    the written report."""
    base = ["-m", "vibeharness.action_runner", "-m", "mock", "-t", SMALL_TARGET, "-o", "r.md"]
    out = subprocess.run([sys.executable, *base, "--estimate"], cwd=tmp_path, capture_output=True, text=True,
                         encoding="utf-8", env=_env(tmp_path, VH_OUTPUT="r.md"))
    assert out.returncode == 5 and _outputs(tmp_path)["verdict"] == "ERROR"
    assert not (tmp_path / "vibeharness.yaml").exists()
    (tmp_path / "out").unlink()
    out = subprocess.run([sys.executable, *base], cwd=tmp_path, capture_output=True, text=True, encoding="utf-8",
                         env=_env(tmp_path, VH_OUTPUT="r.md", VH_SARIF="none.sarif", VH_FAIL_ON="never"))
    assert out.returncode == 0, out.stdout + out.stderr
    outputs = _outputs(tmp_path)
    assert Verdict.parse(outputs["verdict"]) is not None
    assert outputs["report"] == "r.md" and (tmp_path / "r.md").is_file()
    # 沒有傳 --sarif 給 CLI：檔案不存在，output 為空 ／ No --sarif was passed to the CLI: no file, so an empty output
    assert outputs["sarif"] == ""


# --- 1 / 2. extra-args 以 CLI 自己的解析器檢查 ------------------------------------------------------------
# --- 1 / 2. extra-args are checked with the CLI's own parser ----------------------------------------------

@pytest.mark.parametrize("extra,config", [
    ([], None), (["--exclude", "x"], None), (["-c", "a.yaml"], "a.yaml"), (["--config=a.yaml"], "a.yaml"),
    (["-ca.yaml"], "a.yaml"), (["-vc", "my.yaml"], "my.yaml"), (["-vcmy.yaml"], "my.yaml"),
    (["-c", "a.yaml", "--config", "b.yaml"], "b.yaml"),
])
def test_check_extra_args_finds_the_config_the_cli_would_use(extra, config):
    """重現：bash 的樣式比對認不得 `-vc my.yaml`／`-vcmy.yaml`，使用者的設定檔被內建設定檔悄悄取代。
    Reproduction: bash pattern matching missed `-vc my.yaml` / `-vcmy.yaml`, silently replacing the user's config
    with the bundled one."""
    assert action_runner.check_extra_args(extra) == (config, [])
    assert action_runner.config_from_extra_args(extra) == config


@pytest.mark.parametrize("extra,needle", [
    (["--estimate"], "--estimate"), (["-vh"], "--help/-h"), (["--version"], "--version"),
    (["--init-config"], "--init-config"), (["--summary-json", "x"], "--summary-json"),
    (["-o", "x.md"], "--output/-o"), (["--format", "json"], "--format/-f"), (["--sarif", "x.sarif"], "--sarif"),
    (["--no-such-flag"], "not valid vibeharness arguments"), (["--max-files", "many"], "not valid vibeharness arguments"),
])
def test_check_extra_args_refuses_bad_flags(extra, needle):
    """不執行稽核的旗標、有專屬 input 的旗標與無法解析的參數都是錯誤 ／ Non-audit flags, flags with a dedicated input
    and unparsable arguments are errors."""
    _, errors = action_runner.check_extra_args(extra)
    assert errors and needle in " ".join(errors)


def test_inspection_parsing_has_no_side_effects(capsys):
    """parse_args_for_inspection：--help／--version 不印出也不結束，命名空間只含給出的參數。
    parse_args_for_inspection: --help / --version neither print nor exit, the namespace holds only the given arguments."""
    assert vars(cli.parse_args_for_inspection([])) == {}
    assert vars(cli.parse_args_for_inspection(["-vh", "--version"])) == {"verbose": True, "help": True, "version": True}
    assert capsys.readouterr().out == ""
    with pytest.raises(ValueError):
        cli.parse_args_for_inspection(["--conf", "x"])


def _audit_config_block(tmp_path):
    """audit step 從切字到決定 config_override 的那一段，python 改用目前的直譯器（PYTHONPATH 指向工作樹）。
    The audit step from the split up to choosing config_override, with python replaced by the current interpreter
    (PYTHONPATH points at the working tree)."""
    lines = _step("audit")["run"].splitlines()
    begin = next(i for i, line in enumerate(lines) if "extra-args-split-begin" in line)
    end = next(i for i, line in enumerate(lines) if line.strip().startswith('case "$VH_SANDBOX" in'))
    block = "\n".join(lines[begin:end])
    block = block.replace("python -I -c", f'"{sys.executable}" -c').replace("python -c", f'"{sys.executable}" -c')
    return block + '\necho "has_config=$has_config"\n'


@needs_bash
@pytest.mark.parametrize("extra,code,has_config", [
    ("--exclude 'tests/*'", 0, "0"), ("-vc my.yaml", 0, "1"), ("-vcmy.yaml", 0, "1"), ("--config=x.yaml", 0, "1"),
    ("--estimate", 5, None), ("-vh", 5, None), ("--init-config", 5, None), ("--output other.md", 5, None),
])
def test_the_audit_step_checks_extra_args_with_the_cli_parser(tmp_path, extra, code, has_config):
    """audit step：合併的短旗標 --config 也算 has_config；不執行稽核的旗標以 ::error:: exit 5，不建立任何檔案。
    The audit step: a --config in combined short flags counts for has_config; non-audit flags exit 5 with ::error::
    and create no file."""
    out = subprocess.run([_BASH, "-c", _audit_config_block(tmp_path)], cwd=tmp_path, capture_output=True, text=True,
                         encoding="utf-8", env=_env(tmp_path, VH_EXTRA=extra))
    assert out.returncode == code, out.stdout + out.stderr
    if code:
        assert "::error::" in out.stdout and not (tmp_path / "vibeharness.yaml").exists()
    else:
        assert f"has_config={has_config}" in out.stdout


def test_the_audit_step_no_longer_pattern_matches_config_flags():
    """audit step 不再以 bash 樣式比對 --config，docker 片段也改用 CLI 的解析器 ／ The audit step no longer pattern-matches
    --config in bash, and the docker snippet uses the CLI's parser too."""
    script = _step("audit")["run"]
    assert "-c?*" not in script and 'arg.startswith("-c")' not in script
    assert "extra_args_main" in script and "config_from_extra_args" in script


# --- 3. docker 沙盒也涵蓋 JS／TS 測試 ---------------------------------------------------------------------
# --- 3. The docker sandbox covers JS / TS tests too ---------------------------------------------------------

def _sandbox_config_snippet():
    script = _step("audit")["run"]
    body = script.split("<<'PY'", 1)[1].split("\nPY\n", 1)[0]
    return body.split("\n", 1)[1]


@pytest.mark.parametrize("extra", [["-vc", "{base}"], ["-vc{base}"], ["--config", "{base}"]])
def test_docker_config_copy_moves_js_tests_into_docker_too(tmp_path, extra):
    """重現：底稿的 sandbox_node_provider: local_subprocess 讓 JS 測試留在 runner 上；覆本現在兩者都設為 docker，
    合併短旗標的 --config 也被當成底稿。
    Reproduction: a base's sandbox_node_provider: local_subprocess kept JS tests on the runner; the copy now sets both
    to docker, and a --config in combined short flags is used as the base."""
    base = tmp_path / "custom.yaml"
    base.write_text("global:\n  max_files: 7\n  docker_network: host\n  sandbox_node_provider: local_subprocess\n", encoding="utf-8")
    script = tmp_path / "snippet.py"
    script.write_text(_sandbox_config_snippet(), encoding="utf-8")
    args_file = tmp_path / "args"
    args_file.write_text("".join(a.format(base=base) + "\0" for a in extra), encoding="utf-8")
    out = tmp_path / "out.yaml"
    subprocess.run([sys.executable, str(script), str(args_file), str(out)], check=True, env=_env(tmp_path, VH_FAIL_ON="inconclusive"),
                   capture_output=True, text=True, cwd=str(tmp_path))
    config = yaml.safe_load(out.read_text(encoding="utf-8"))["global"]
    assert config["sandbox_provider"] == "docker" and config["sandbox_node_provider"] == "docker"
    assert config["max_files"] == 7
    assert config["docker_network"] == "none"


def test_sandbox_input_documents_the_node_provider():
    """sandbox input 的說明提到 sandbox_node_provider ／ The sandbox input's description mentions sandbox_node_provider."""
    assert "sandbox_node_provider: docker" in _action()["inputs"]["sandbox"]["description"]


# --- 7. report／sarif outputs 只指向這次寫出的檔案 ---------------------------------------------------------
# --- 7. The report / sarif outputs only point at files this audit wrote ----------------------------------------

def test_report_and_sarif_outputs_come_from_the_runner():
    """outputs.report／sarif 由 audit step（runner）設定，說明提到失敗時為空 ／ outputs.report / sarif are set by the
    audit step (the runner) and their descriptions say they are empty on failure."""
    outputs = _action()["outputs"]
    assert outputs["report"]["value"] == "${{ steps.audit.outputs.report }}"
    assert outputs["sarif"]["value"] == "${{ steps.audit.outputs.sarif }}"
    for name in ("report", "sarif"):
        assert "ERROR" in outputs[name]["description"]


@needs_bash
def test_prep_refuses_a_sarif_path_with_a_line_break(tmp_path):
    """sarif 路徑會寫進 GITHUB_OUTPUT：含換行時 prep step 以 exit 5 拒絕 ／ The sarif path goes into GITHUB_OUTPUT: the prep
    step refuses one with a line break with exit 5."""
    env = _env(tmp_path, VH_MUTATION="", VH_SANDBOX="local_subprocess", VH_FORMAT="md", VH_MODE="", VH_MAX_CALLS="",
               VH_MAX_FILES="", VH_OUTPUT="", VH_SARIF="a.sarif\nverdict=READY_TO_SHIP")
    out = subprocess.run([_BASH, "-e", "-c", _step("prep")["run"]], cwd=tmp_path, capture_output=True, text=True,
                         encoding="utf-8", env=env)
    assert out.returncode == 5 and "sarif must not contain a line break" in out.stdout


# --- 4. --init-config 不跟隨符號連結 -----------------------------------------------------------------------
# --- 4. --init-config never follows symlinks ----------------------------------------------------------------

def _symlink(target, link):
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")


@pytest.mark.parametrize("force", [False, True])
def test_init_config_refuses_a_dangling_symlink(monkeypatch, tmp_path, force):
    """重現：不可信 checkout 裡懸空的 vibeharness.yaml 符號連結讓 --init-config 在別處建立檔案。現在 exit 5，目標不會出現。
    Reproduction: a dangling vibeharness.yaml symlink in an untrusted checkout made --init-config create a file
    elsewhere. Now it exits 5 and the target never appears."""
    elsewhere = tmp_path / "elsewhere.yaml"
    _symlink(str(elsewhere), str(tmp_path / "vibeharness.yaml"))
    monkeypatch.chdir(tmp_path)
    assert _run_cli(monkeypatch, "--init-config", *(["--force"] if force else [])) == 5
    assert not elsewhere.exists()


def test_init_config_force_does_not_clobber_a_symlink_target(monkeypatch, tmp_path, capsys):
    """--force 也不經由符號連結覆寫目標檔案 ／ --force does not overwrite the target file through a symlink either."""
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me\n", encoding="utf-8")
    link = tmp_path / "link.yaml"
    _symlink(str(victim), str(link))
    assert _run_cli(monkeypatch, "--init-config", str(link), "--force") == 5
    assert victim.read_text(encoding="utf-8") == "keep me\n"
    assert "symlink" in capsys.readouterr().err


def test_init_config_force_overwrites_a_regular_file(tmp_path):
    """--force 照常覆寫一般檔案，內容與內建設定檔相同 ／ --force still overwrites a regular file with the bundled config."""
    path = tmp_path / "vibeharness.yaml"
    path.write_text("old\n", encoding="utf-8")
    assert cli._init_config(str(path), force=True) == 0
    with open(DEFAULT_CONFIG_PATH, "rb") as f:
        assert path.read_bytes() == f.read()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="no FIFOs")
def test_init_config_refuses_a_fifo_even_with_force(tmp_path):
    """FIFO 不是一般檔案：--force 也拒絕，而不是卡在開啟 ／ A FIFO is not a regular file: refused even with --force
    instead of blocking on open."""
    fifo = tmp_path / "vibeharness.yaml"
    os.mkfifo(fifo)
    assert cli._init_config(str(fifo), force=True) == 5


def test_an_unexpected_init_config_error_exits_5_not_1(monkeypatch, tmp_path):
    """--init-config 的意外錯誤在防護內：exit 5，不是 Python 預設的 1（= NEEDS_FIXES）。
    An unexpected --init-config error is inside the guard: exit 5, not Python's default 1 (= NEEDS_FIXES)."""
    def boom(path, force):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "_init_config", boom)
    assert _run_cli(monkeypatch, "--init-config", str(tmp_path / "x.yaml")) == 5


# --- 5. 無法編碼雙語文字的 stdout ---------------------------------------------------------------------------
# --- 5. A stdout that cannot encode the bilingual text ---------------------------------------------------------

@pytest.mark.parametrize("encoding", ["ascii", "latin-1"])
@pytest.mark.parametrize("argv,code", [(["--help"], 0), (["--version"], 0), (["--init-config"], 0),
                                       (["-m", "mock", "-t", SMALL_TARGET, "-o", "r.md"], None)])
def test_cli_works_on_a_non_utf8_stdout(tmp_path, encoding, argv, code):
    """重現：PYTHONIOENCODING=ascii 時 --help／--init-config 以 1（UnicodeEncodeError）結束、完整稽核以 5 結束。
    現在無法編碼的字元以 backslashreplace 輸出：--help 等為 0，稽核得到判定碼（0-3）。
    Reproduction: with PYTHONIOENCODING=ascii, --help / --init-config exited 1 (UnicodeEncodeError) and a full audit
    exited 5. Unencodable characters are now written with backslashreplace: --help and friends exit 0, the audit gets
    a verdict code (0-3)."""
    out = subprocess.run([sys.executable, "-m", "vibeharness.cli", *argv], cwd=tmp_path, capture_output=True,
                         env=_env(tmp_path, PYTHONIOENCODING=encoding))
    stderr = out.stderr.decode("ascii", "replace")
    if code is None:
        assert out.returncode in (0, 1, 2, 3), stderr
        assert (tmp_path / "r.md").is_file()
    else:
        assert out.returncode == code, stderr
    assert "UnicodeEncodeError" not in stderr
    if argv == ["--init-config"]:
        assert (tmp_path / "vibeharness.yaml").is_file()
    if argv == ["--help"]:
        assert b"--init-config" in out.stdout


def test_the_runner_survives_a_cp1252_console(tmp_path):
    """Windows runner 的主控台是 cp1252：雙語的 ::error:: 不能讓 runner 以 UnicodeEncodeError 結束（exit 1）。
    A Windows runner's console is cp1252: the bilingual ::error:: must not end the runner with UnicodeEncodeError (exit 1)."""
    out = subprocess.run([sys.executable, "-m", "vibeharness.action_runner", "-t", ".", "--estimate"], cwd=tmp_path,
                         capture_output=True, env=_env(tmp_path, VH_OUTPUT="r.md", PYTHONIOENCODING="cp1252"))
    assert out.returncode == 5, out.stderr.decode("cp1252", "replace")
    assert b"UnicodeEncodeError" not in out.stderr
    assert _outputs(tmp_path)["verdict"] == "ERROR"


def test_action_error_paths_always_write_outputs_and_summary_and_guard_sarif_upload(monkeypatch, tmp_path, capsys):
    """early exit-5（無效 fail-on、non-audit 旗標、prep 失敗、非映射設定檔）皆寫出完整 ERROR outputs 與摘要；
    舊的 `.partial.json` 會在執行前清掉，upload-artifact 與 upload-sarif 範例只讀 audit 實際寫出的路徑。
    Early exit-5 paths (bad fail-on, non-audit flags, prep failure, non-mapping config) always write complete ERROR
    outputs and step summary; stale `.partial.json` is cleared before running, and upload-artifact / upload-sarif use
    runner-verified outputs."""
    # 1. action_runner：無效 fail-on 與 non-audit 旗標都寫出 GITHUB_OUTPUT 與 GITHUB_STEP_SUMMARY
    # action_runner: both bad fail-on and non-audit flags write GITHUB_OUTPUT and GITHUB_STEP_SUMMARY
    for idx, (fail_on, argv) in enumerate([("bogus", ["--target", "."]), ("needs-fixes", ["--target", ".", "--estimate"])]):
        cell = tmp_path / f"case_{idx}"
        cell.mkdir()
        monkeypatch.setenv("RUNNER_TEMP", str(cell))
        monkeypatch.setenv("GITHUB_OUTPUT", str(cell / "out"))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(cell / "summary.md"))
        monkeypatch.setenv("VH_FAIL_ON", fail_on)
        assert action_runner.main(argv) == 5
        assert _outputs(cell) == {"verdict": "ERROR", "exit-code": "5", "report": "", "sarif": ""}
        summary_text = (cell / "summary.md").read_text(encoding="utf-8")
        assert "ERROR (exit 5)" in summary_text and "No report was written" in summary_text
    capsys.readouterr()

    # 2. 舊的 `<output>.partial.json` 在稽核開始前會被清除，不會在正常完成或用法錯誤後殘留上傳
    # Stale `<output>.partial.json` is removed before the audit starts so it is not uploaded from a prior run
    run_cell = tmp_path / "stale_partial"
    run_cell.mkdir()
    stale_partial = run_cell / "r.md.partial.json"
    stale_partial.write_text('{"stale": true}\n', encoding="utf-8")
    monkeypatch.chdir(run_cell)
    for k, v in {"RUNNER_TEMP": str(run_cell), "GITHUB_OUTPUT": str(run_cell / "out"),
                 "GITHUB_STEP_SUMMARY": str(run_cell / "summary.md"), "VH_FAIL_ON": "never",
                 "VH_OUTPUT": "r.md", "VH_SARIF": ""}.items():
        monkeypatch.setenv(k, v)

    def ok_cli(argv):
        (run_cell / "r.md").write_text("# report\n", encoding="utf-8")
        with open(argv[argv.index("--summary-json") + 1], "w", encoding="utf-8") as f:
            json.dump({"tool": "vibeharness", "exit_code": 0}, f)
        return 0

    monkeypatch.setattr(action_runner, "run_cli", ok_cli)
    assert action_runner.main(["--target", "."]) == 0
    assert not stale_partial.exists()

    # 3. Docker 設定複製片段：非 dict YAML 或非 dict global 以 ::error:: exit 5 拒絕，不噴 AttributeError
    # Docker config-copy snippet: non-dict YAML or non-dict global exits 5 cleanly with ::error::, no traceback
    snippet = tmp_path / "docker_cfg.py"
    snippet.write_text(_sandbox_config_snippet(), encoding="utf-8")
    for bad_idx, content in enumerate(["- just\n- a\n- list\n", "global: 123\n"]):
        bad_cfg = tmp_path / f"bad_{bad_idx}.yaml"
        bad_cfg.write_text(content, encoding="utf-8")
        args_file = tmp_path / f"args_{bad_idx}"
        args_file.write_text(f"--config\0{bad_cfg}\0", encoding="utf-8")
        res = subprocess.run(
            [sys.executable, str(snippet), str(args_file), str(tmp_path / f"out_{bad_idx}.yaml")],
            capture_output=True, text=True, env=_env(tmp_path), cwd=str(tmp_path),
        )
        assert res.returncode == 5 and "::error::" in res.stdout and "Traceback" not in res.stderr

    # 4. prep／install 失敗亦寫出 ERROR outputs 與摘要；prep 只輸出報告路徑，舊檔交由 runner 驗證後清理
    # prep / install failures write ERROR outputs & summary; prep leaves stale files for the runner to validate before cleanup
    if _BASH is not None and sys.platform != "win32":
        prep_cell = tmp_path / "prep_fail"
        prep_cell.mkdir()
        prep_res = subprocess.run(
            [_BASH, "-e", "-c", _step("prep")["run"]], cwd=prep_cell, capture_output=True, text=True,
            encoding="utf-8", env=_env(prep_cell, VH_FAIL_ON="typo", VH_MUTATION="", VH_SANDBOX="local_subprocess",
                                       VH_FORMAT="md", VH_MODE="", VH_MAX_CALLS="", VH_MAX_FILES="", VH_OUTPUT="",
                                       VH_SARIF=""),
        )
        assert prep_res.returncode == 5
        assert _outputs(prep_cell) == {"verdict": "ERROR", "exit-code": "5", "report": "", "sarif": ""}
        assert "ERROR (exit 5)" in (prep_cell / "summary.md").read_text(encoding="utf-8")

        prep_ok = tmp_path / "prep_ok"
        prep_ok.mkdir()
        stale_prep = prep_ok / "vibeharness-report.md.partial.json"
        stale_prep.write_text('{"old": 1}\n', encoding="utf-8")
        prep_ok_res = subprocess.run(
            [_BASH, "-e", "-c", _step("prep")["run"]], cwd=prep_ok, capture_output=True, text=True,
            encoding="utf-8", env=_env(prep_ok, VH_FAIL_ON="never", VH_MUTATION="", VH_SANDBOX="local_subprocess",
                                       VH_FORMAT="md", VH_MODE="", VH_MAX_CALLS="", VH_MAX_FILES="", VH_OUTPUT="",
                                       VH_SARIF=""),
        )
        assert prep_ok_res.returncode == 0 and stale_prep.exists()
        assert _outputs(prep_ok) == {"output": "vibeharness-report.md"}

        inst_step = next(s for s in _action()["runs"]["steps"] if str(s.get("name", "")).startswith("Install"))
        inst_cell = tmp_path / "inst_fail"
        inst_cell.mkdir()
        inst_res = subprocess.run(
            [_BASH, "-e", "-c", inst_step["run"]], cwd=inst_cell, capture_output=True, text=True,
            encoding="utf-8", env=_env(inst_cell, GITHUB_ACTION_PATH="", VH_ACTION_REF="test"),
        )
        assert inst_res.returncode == 5
        assert _outputs(inst_cell) == {"verdict": "ERROR", "exit-code": "5", "report": "", "sarif": ""}
        assert "ERROR (exit 5)" in (inst_cell / "summary.md").read_text(encoding="utf-8")

    action_data = _action()
    upload_step = next(s for s in action_data["runs"]["steps"] if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert "steps.audit.outputs.partial != ''" in upload_step["if"]
    upload_paths = [ln.strip() for ln in upload_step["with"]["path"].splitlines() if ln.strip()]
    assert "${{ steps.audit.outputs.report }}" in upload_paths
    assert "${{ steps.audit.outputs.partial }}" in upload_paths
    assert "${{ steps.audit.outputs.sarif }}" in upload_paths
    assert "${{ inputs.sarif }}" not in upload_paths

    for doc_name in ("action.yml", "README.md", "README.en.md"):
        with open(os.path.join(REPO_ROOT, doc_name), encoding="utf-8") as f:
            doc = f.read()
        assert "steps.audit.outputs.sarif != ''" in doc, doc_name
        assert "${{ steps.audit.outputs.sarif }}" in doc, doc_name


def test_action_owned_flags_blocks_every_flag_emitted_by_action_yml():
    """`action.yml` 每個有專屬 input 的 CLI 旗標都必須在 `ACTION_OWNED_FLAGS` 裡被 `extra-args` 拒絕（#292）。
    Every CLI flag emitted from a dedicated input in `action.yml` must be refused in `extra-args` via
    `ACTION_OWNED_FLAGS` (#292)."""
    for extra in (["--mode", "mock"], ["--target", "."], ["--max-model-calls", "1"], ["--max-files", "5"],
                  ["--changed-since", "HEAD"], ["--baseline", "b.json"], ["--mutation"], ["--no-mutation"]):
        _, errors = action_runner.check_extra_args(extra)
        assert errors, f"expected {extra} to be refused by ACTION_OWNED_FLAGS"

    import re as _re
    audit_run = _step("audit")["run"]
    emitted = set(_re.findall(r"(?:args=\(|args\+=\()(--[a-z0-9-]+)", audit_run))
    assert emitted
    for flag in sorted(emitted):
        probe = [flag] if flag in ("--mutation", "--no-mutation") else [flag, "x"]
        _, errors = action_runner.check_extra_args(probe)
        assert errors, f"action.yml flag {flag} is not refused by ACTION_OWNED_FLAGS"


def test_action_owned_flags_blocks_sandbox_and_warnings_cover_node_sandbox():
    """`extra-args` 傳入 `--sandbox` 必須被 `ACTION_OWNED_FLAGS` 拒絕（#311），且 `warnings_for` 在僅 `sandbox_node_provider`
    為 `local_subprocess` 時也要發出隔離警告（#312）。
    `--sandbox` in `extra-args` must be refused by `ACTION_OWNED_FLAGS` (#311), and `warnings_for` must emit the
    isolation warning when only `sandbox_node_provider` is `local_subprocess` (#312)."""
    _, errors = action_runner.check_extra_args(["--sandbox", "local_subprocess"])
    assert errors
    _, eq_errors = action_runner.check_extra_args(["--sandbox=docker"])
    assert eq_errors

    warnings = action_runner.warnings_for(
        0, "blocked", {"sandbox_provider": "docker", "sandbox_node_provider": "local_subprocess"}
    )
    assert any("local_subprocess" in w for w in warnings)


def test_extra_args_main_preserves_empty_quoted_argument(tmp_path):
    """NUL 分隔的 `extra-args` 含空字串引數（例如 `--desc ""`）時不得丟棄該空引數，避免誤觸 exit 5（#340）。
    NUL-delimited `extra-args` with an empty quoted argument (e.g. `--desc ""`) must preserve it instead of exiting 5 (#340)."""
    args_file = tmp_path / "vh_extra_args"
    config_file = tmp_path / "vh_config"
    args_file.write_text("--desc\0\0", encoding="utf-8")
    assert action_runner.extra_args_main(str(args_file), str(config_file)) == 0


@needs_bash
@pytest.mark.parametrize("hardlink", [False, True], ids=["same-path", "hard-link"])
def test_composite_action_rejects_partial_report_collision_before_cleanup(tmp_path, monkeypatch, hardlink):
    partial = tmp_path / "report.partial.json"
    partial.write_bytes(b"previous SARIF\n")
    sarif = partial
    if hardlink:
        sarif = tmp_path / "previous.sarif"
        sarif.hardlink_to(partial)
    env = _env(tmp_path, VH_OUTPUT="report", VH_SARIF=sarif.name, VH_FORMAT="md", VH_MAX_CALLS="",
               VH_MAX_FILES="", VH_MUTATION="", VH_MODE="mock", VH_SANDBOX="local_subprocess")
    prep = subprocess.run([_BASH, "-e", "-c", _step("prep")["run"]], cwd=tmp_path, env=env, capture_output=True)
    if prep.returncode == 0:
        monkeypatch.chdir(tmp_path)
        for name in ("RUNNER_TEMP", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "VH_OUTPUT", "VH_SARIF", "VH_FAIL_ON"):
            monkeypatch.setenv(name, env[name])
        monkeypatch.setattr(action_runner, "run_cli", lambda argv: pytest.fail("audit started with colliding outputs"))
        assert action_runner.main(["--target", ".", "--output", "report", "--sarif", sarif.name]) == 5
    else:
        assert prep.returncode == 5
    assert _outputs(tmp_path)["verdict"] == "ERROR"
    assert "partial" not in _outputs(tmp_path)
    assert partial.read_bytes() == sarif.read_bytes() == b"previous SARIF\n"


def test_interrupted_action_registers_its_new_partial_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    env = _env(tmp_path, VH_OUTPUT="report", VH_SARIF="")
    for name in ("VH_OUTPUT", "VH_SARIF", "RUNNER_TEMP", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "VH_FAIL_ON"):
        monkeypatch.setenv(name, env[name])
    partial = tmp_path / "report.partial.json"
    partial.write_bytes(b"old")

    def interrupt(argv):
        assert not partial.exists()
        partial.write_bytes(b"new")
        raise KeyboardInterrupt

    monkeypatch.setattr(action_runner, "run_cli", interrupt)
    with pytest.raises(KeyboardInterrupt):
        action_runner.main(["--target", ".", "--output", "report"])
    assert _outputs(tmp_path)["partial"] == partial.name
    assert partial.read_bytes() == b"new"


def test_action_runner_written_rejects_symlinks(tmp_path):
    """`action_runner._written` 必須拒絕符號連結，避免將工作區裡的 symlink 當成稽核報告輸出（GHSA-xchq-65p5-52fc）。
    `action_runner._written` must reject symlinks so a workspace symlink is never reported as an audit artifact (GHSA-xchq-65p5-52fc)."""
    real_file = tmp_path / "real.md"
    real_file.write_text("report\n", encoding="utf-8")
    link = tmp_path / "link.md"
    _symlink(str(real_file), str(link))
    assert action_runner._written(str(real_file)) == str(real_file)
    assert action_runner._written(str(link)) == ""


def test_action_runner_uses_private_mkdtemp_for_summary_json(tmp_path, monkeypatch):
    """`action_runner.main` 應在專屬私密暫存目錄建立 summary JSON（而非固定 `vibeharness-summary.json`），並於結束後清理（GHSA-xchq-65p5-52fc）。
    `action_runner.main` must place the summary JSON inside a private mkdtemp directory rather than a fixed `vibeharness-summary.json` path, and clean it up afterward (GHSA-xchq-65p5-52fc)."""
    import json
    import stat

    monkeypatch.chdir(tmp_path)
    env = _env(tmp_path, VH_OUTPUT="report.md", VH_SARIF="")
    for name in ("VH_OUTPUT", "VH_SARIF", "RUNNER_TEMP", "GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY", "VH_FAIL_ON"):
        monkeypatch.setenv(name, env[name])
    seen = {}

    def fake_cli(argv):
        idx = argv.index("--summary-json")
        summary_path = argv[idx + 1]
        seen["path"] = summary_path
        seen["dir"] = os.path.dirname(summary_path)
        seen["mode"] = stat.S_IMODE(os.stat(seen["dir"]).st_mode)
        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump({"tool": "vibeharness", "exit_code": 0}, f)
        (tmp_path / "report.md").write_text("ok\n", encoding="utf-8")
        return 0

    monkeypatch.setattr(action_runner, "run_cli", fake_cli)
    assert action_runner.main(["--target", ".", "--output", "report.md"]) == 0
    assert seen["path"] != os.path.join(env["RUNNER_TEMP"], "vibeharness-summary.json")
    assert os.path.dirname(seen["dir"]) == env["RUNNER_TEMP"]
    if os.name == "posix":
        assert seen["mode"] == 0o700
    assert not os.path.exists(seen["dir"])


@pytest.mark.parametrize("code", [0, 1, 2, 3, 4, 5])
def test_strict_job_requires_ready_evidence(tmp_path, monkeypatch, code):
    def run(argv):
        if code < 4:
            with open(argv[-1], "w", encoding="utf-8") as f:
                json.dump({"tool": "vibeharness", "exit_code": code, "verdict": action_runner.Verdict.from_exit_code(code)}, f)
        return code

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("VH_FAIL_ON", "inconclusive")
    monkeypatch.setattr(action_runner, "run_cli", run)
    assert (action_runner.main(["--target", "."]) == 0) == (code == 0)


def test_runner_temp_failure_is_a_usage_error_before_the_audit(tmp_path, monkeypatch, capsys):
    """暫存目錄不可用時，回報設定錯誤，避免把路徑帶進註解。
    An unusable temporary directory is a setup error. Keep the path out of annotations."""
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path / "private-missing-root"))
    monkeypatch.setenv("VH_FAIL_ON", "never")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "step.md"))
    monkeypatch.setattr(action_runner, "run_cli", lambda argv: pytest.fail("the CLI must not run"))
    assert action_runner.main(["--target", "."]) == 5
    assert _outputs(tmp_path) == {"verdict": "ERROR", "exit-code": "5", "report": "", "sarif": ""}
    assert "ERROR (exit 5)" in (tmp_path / "step.md").read_text(encoding="utf-8")
    text = capsys.readouterr().out
    assert "::error::" in text and "RUNNER_TEMP" in text and "private-missing-root" not in text


def test_cli_output_writes_refuse_symlinks(tmp_path):
    """CLI 的 _writable_location 與 _write_output_file 必須拒絕符號連結，避免 --estimate --format json 與
    --summary-json 在不可信目錄中被預置的 symlink 誘導覆寫任意檔案。
    The CLI's _writable_location and _write_output_file must refuse symlinks so --estimate --format json and
    --summary-json cannot be tricked into overwriting an arbitrary file through a planted symlink."""
    from vibeharness import cli

    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    link = tmp_path / "vibe_harness_report.json"
    try:
        link.symlink_to(victim)
    except OSError:
        pytest.skip("symlinks are not permitted in this environment")

    assert cli._writable_location(str(link)) is False
    with pytest.raises(OSError, match="symlink"):
        cli._write_output_file(str(link), '{"ok": true}')
    assert victim.read_text(encoding="utf-8") == "keep"


def test_docker_config_copy_disables_network_without_base_url_under_default_fail_on(tmp_path):
    """預設 fail-on: needs-fixes 下未指定 --base-url 時，sandbox: docker 覆本仍強制 docker_network: none；
    指定 --base-url 時才保留底稿的 docker_network 設定。
    Under default fail-on: needs-fixes without --base-url, the sandbox: docker config copy still forces
    docker_network: none; when --base-url is given, the base config's docker_network is preserved."""
    base = tmp_path / "custom.yaml"
    base.write_text("global:\n  docker_network: host\n", encoding="utf-8")
    script = tmp_path / "snippet.py"
    script.write_text(_sandbox_config_snippet(), encoding="utf-8")

    # 未傳 --base-url：強制 none ／ Without --base-url: force none
    args_no_url = tmp_path / "args_no_url"
    args_no_url.write_text(f"--config\0{base}\0", encoding="utf-8")
    out_no_url = tmp_path / "out_no_url.yaml"
    subprocess.run([sys.executable, str(script), str(args_no_url), str(out_no_url)], check=True,
                   env=_env(tmp_path, VH_FAIL_ON="needs-fixes"), capture_output=True, text=True, cwd=str(tmp_path))
    assert yaml.safe_load(out_no_url.read_text(encoding="utf-8"))["global"]["docker_network"] == "none"

    # 有傳 --base-url：保留底稿設定 ／ With --base-url: keep base setting
    args_with_url = tmp_path / "args_with_url"
    args_with_url.write_text(f"--config\0{base}\0--base-url\0http://127.0.0.1:8000\0", encoding="utf-8")
    out_with_url = tmp_path / "out_with_url.yaml"
    subprocess.run([sys.executable, str(script), str(args_with_url), str(out_with_url)], check=True,
                   env=_env(tmp_path, VH_FAIL_ON="needs-fixes"), capture_output=True, text=True, cwd=str(tmp_path))
    assert yaml.safe_load(out_with_url.read_text(encoding="utf-8"))["global"]["docker_network"] == "host"


def test_action_uses_mktemp_private_dirs_in_runner_temp():
    """action.yml 使用 mktemp -d 建立私有暫存目錄，不再於 $RUNNER_TEMP 下使用可預測的固定檔名。
    action.yml creates private temp directories with mktemp -d instead of writing predictable fixed paths under $RUNNER_TEMP."""
    from pathlib import Path

    text = (Path(__file__).resolve().parent.parent / "action.yml").read_text(encoding="utf-8")
    for fixed in (
        '"$RUNNER_TEMP/vibeharness-src"',
        '"$RUNNER_TEMP/vh_extra_args"',
        '"$RUNNER_TEMP/vh_config_arg"',
        '"$RUNNER_TEMP/vibeharness-sandbox-config.yaml"',
    ):
        assert fixed not in text, f"action.yml still uses fixed temp path: {fixed}"
    assert 'mktemp -d "$RUNNER_TEMP/vibeharness-src-XXXXXX"' in text
    assert 'mktemp -d "$RUNNER_TEMP/vibeharness-audit-XXXXXX"' in text


def test_action_runner_sanitizes_newlines_in_error_annotations(tmp_path, monkeypatch, capsys):
    """action_runner 印出 ::error:: 註解前必須消毒換行字元，避免 workflow command injection。
    action_runner must sanitize newlines before printing ::error:: annotations to prevent workflow command injection."""
    monkeypatch.setenv("VH_FAIL_ON", "bad\n::add-mask::injected")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "out"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "step.md"))
    assert action_runner.main(["--target", "."]) == 5
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1 and lines[0].startswith("::error::")
    assert not any(line.startswith("::add-mask::") for line in lines)


def test_action_installs_into_isolated_venv_and_scopes_path_to_audit_step():
    """action.yml 在私有暫存目錄建立獨立 venv 安裝相依套件，只在 audit step 內將其置於 PATH 前段，不污染呼叫端環境。
    action.yml installs dependencies into a private venv under RUNNER_TEMP and prepends it to PATH only inside the audit step."""
    from pathlib import Path

    text = (Path(__file__).resolve().parent.parent / "action.yml").read_text(encoding="utf-8")
    assert 'venv=$(mktemp -d "$RUNNER_TEMP/vibeharness-venv-XXXXXX")' in text
    assert 'python -I -m venv "$venv"' in text
    assert "VH_VENV_BIN: ${{ steps.Install.outputs.venv-bin }}" in text
    assert 'export PATH="$VH_VENV_BIN:$PATH"' in text


def test_tests_workflow_limits_buildx_cache_to_master_pushes():
    """CI 的 Buildx GHA cache-to 僅在推送至 master 時寫入，避免 PR 分支寫入共享快取。
    CI restricts Buildx GHA cache-to writes to pushes on master so PR runs do not write to shared cache."""
    from pathlib import Path

    wf = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "tests.yml"
    if not wf.is_file():
        pytest.skip("workflow files are not shipped in sdist")
    text = wf.read_text(encoding="utf-8")
    for scope in ("sandbox-python", "sandbox-node"):
        expected = (
            "cache-to: ${{ github.event_name == 'push' && github.ref == 'refs/heads/master' "
            f"&& matrix.python-version == '3.12' && 'type=gha,mode=max,scope={scope},ignore-error=true' || '' }}"
        )
        assert expected in text, f"missing master-only cache-to guard for {scope}"


@needs_bash
@pytest.mark.parametrize("venv_bin", ["", "nonexistent-venv-dir"])
def test_action_audit_step_fails_loudly_when_vh_venv_bin_is_missing(tmp_path, venv_bin):
    """audit step 缺少或無效的 VH_VENV_BIN 時必須以 exit 5 與 ::error:: 明確失敗，不得靜默沿用 runner 預設環境（#550）。
    The audit step must fail loudly with exit 5 and ::error:: when VH_VENV_BIN is empty or missing instead of
    silently falling back to the runner's default Python environment (#550)."""
    lines = _step("audit")["run"].splitlines()
    end = next(i for i, line in enumerate(lines) if "extra-args-split-begin" in line)
    prefix = "\n".join(lines[:end]) + "\necho FELL_THROUGH\n"
    out_file = tmp_path / "gh_out"
    summary_file = tmp_path / "gh_summary"
    val = str(tmp_path / venv_bin) if venv_bin else ""
    res = subprocess.run(
        [_BASH, "-c", prefix],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=_env(
            tmp_path,
            VH_VENV_BIN=val,
            GITHUB_OUTPUT=str(out_file),
            GITHUB_STEP_SUMMARY=str(summary_file),
        ),
    )
    assert res.returncode == 5, res.stdout + res.stderr
    assert "::error::" in res.stdout and "VH_VENV_BIN" in res.stdout
    assert "FELL_THROUGH" not in res.stdout
    assert "verdict=ERROR" in out_file.read_text(encoding="utf-8")


@needs_bash
def test_action_shell_errors_sanitize_newlines_against_command_injection(tmp_path):
    """action.yml 的 prep 與 audit shell 錯誤註解在印出 ::error:: 前必須消毒換行字元，避免 workflow command injection（#550）。
    action.yml's prep and audit shell error annotations must strip newlines before printing ::error:: to prevent
    workflow command injection (#550)."""
    prep = subprocess.run(
        [_BASH, "-c", _step("prep")["run"]],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=_env(
            tmp_path,
            VH_FAIL_ON="bad\n::add-mask::injected",
            VH_MUTATION="",
            VH_SANDBOX="local_subprocess",
            VH_MODE="mock",
            VH_FORMAT="md",
            VH_MAX_CALLS="",
            VH_MAX_FILES="",
            VH_OUTPUT="",
            VH_SARIF="",
        ),
    )
    assert prep.returncode == 5, prep.stdout + prep.stderr
    prep_lines = [line for line in prep.stdout.splitlines() if line.strip()]
    assert len(prep_lines) == 1 and prep_lines[0].startswith("::error::")
    assert not any(line.startswith("::add-mask::") for line in prep_lines)

    audit = subprocess.run(
        [_BASH, "-c", _audit_config_block(tmp_path)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=_env(tmp_path, VH_EXTRA="'unclosed\n::add-mask::injected"),
    )
    assert audit.returncode == 5, audit.stdout + audit.stderr
    audit_lines = [line for line in audit.stdout.splitlines() if line.strip()]
    assert len(audit_lines) == 1 and audit_lines[0].startswith("::error::")
    assert not any(line.startswith("::add-mask::") for line in audit_lines)


def test_action_docker_config_snippet_sanitizes_error_newlines(tmp_path):
    """action.yml 內嵌的 Docker 設定複製腳本印出 ::error:: 前必須消毒路徑與錯誤訊息中的換行（#550）。
    action.yml's embedded Docker config-copy Python snippet must sanitize newlines in paths and errors before
    printing ::error:: (#550)."""
    script = tmp_path / "docker_cfg.py"
    script.write_text(_sandbox_config_snippet(), encoding="utf-8")
    args_file = tmp_path / "args"
    args_file.write_text("--config\0missing\n::add-mask::injected.yaml\0", encoding="utf-8")
    res = subprocess.run(
        [sys.executable, str(script), str(args_file), str(tmp_path / "out.yaml")],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=_env(tmp_path, VH_FAIL_ON="needs-fixes"),
    )
    assert res.returncode == 5, res.stdout + res.stderr
    lines = [line for line in res.stdout.splitlines() if line.strip()]
    assert len(lines) == 1 and lines[0].startswith("::error::")
    assert not any(line.startswith("::add-mask::") for line in lines)
