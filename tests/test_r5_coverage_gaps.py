"""補齊 core/baseline.py 與 core/sandbox.py 穩定輔助函式的涵蓋率缺口：只經由公開函式測試目前的行為。
Fills the coverage gaps of core/baseline.py and the stable helpers of core/sandbox.py: tests the current behaviour
through public functions only."""
import json
import logging
import os
import subprocess
import sys

import pytest

from split_key import SPLIT_KEY_HEAD, SPLIT_KEY_TAIL
import vibeharness.core.sandbox as sandbox_mod
from vibeharness.core import baseline as bl
from vibeharness.core.i18n import bi
from vibeharness.core.models import (
    FindingSeverity, ReviewFinding, STRIDECategory, StaticFinding, TestExecutionResult, TestStatus, ThreatItem,
)
from vibeharness.core.sandbox import (
    DockerSandbox, LocalSubprocessSandbox, NodeSubprocessSandbox, SandboxUnavailableError, build_safe_env,
    filter_custom_env, link_node_modules, rewrite_host_paths, sandbox_home_env, sandbox_temp_env,
)


def _finding(fid="WB-CLA-01", title="Unchecked null", path="/t/app.py", simulated=False):
    return ReviewFinding(
        finding_id=fid, reviewer_name="Claude", model_alias="claude", file_path=path, symbol_name="f",
        line_number=3, severity=FindingSeverity.HIGH, title=title, description="d", root_cause="r",
        suspected_vibe_flaw="v", suggested_test_scenario="s", is_simulated=simulated,
    )


def _threat(tid="THREAT-01", title="BOLA", simulated=False):
    return ThreatItem(
        threat_id=tid, stride_category=STRIDECategory.ELEVATION_OF_PRIVILEGE, title=title, description="",
        asset_at_risk="a", attack_vector="PUT /u/{id}", trust_boundary_crossed="b", severity=FindingSeverity.CRITICAL,
        attack_scenario="", test_verification_goal="", is_simulated=simulated,
    )


def _static(line=1, evidence="pickle.load(x)"):
    return StaticFinding(rule_id="VH-AI-003", title="t", severity=FindingSeverity.MEDIUM, file_path="/t/app.py",
                         line_number=line, evidence=evidence)


def _result(tid, status=TestStatus.FAILED, ref=None, ttype="whitebox_unit", exploit=False):
    return TestExecutionResult(test_id=tid, test_type=ttype, status=status, source_ref=ref,
                               is_security_exploit_confirmed=exploit)


def _write(tmp_path, payload):
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"tool": bl.TOOL_NAME, **payload}), encoding="utf-8")
    return str(path)


# --- baseline：從沒有 fingerprint 的報告重算鍵，略過壞掉的項目 ---------------------------------------------
# --- baseline: keys recomputed from reports without fingerprints, broken items skipped ---------------------

def test_load_skips_bad_items(tmp_path):
    sim_finding = _finding("WB-SIM-01", bi("未檢查的空值", "Unchecked null"), simulated=True)
    sim_threat = _threat("THREAT-07", bi("越權", "BOLA"), simulated=True)
    item_finding = sim_finding.model_dump(mode="json")
    item_finding.pop("is_simulated")
    item_threat = sim_threat.model_dump(mode="json")
    item_threat.pop("is_simulated")
    payload = {
        "target_path": "/t",
        "summary": {
            "run": "not a dict",
            "static_findings": [{"rule_id": "broken"}, _static().model_dump(mode="json"), "not a dict"],
        },
        "whitebox": {
            "debate": {"is_simulated": True, "confirmed_findings": [{"finding_id": "broken"}, item_finding]},
            "test_results": [
                {"status": "FAILED"},  # 缺 test_id：略過 ／ no test_id: skipped
                {"test_id": "WB-TEST-01", "test_type": "whitebox_unit", "status": "PASSED", "source_ref": "WB-SIM-01"},
                {"test_id": "WB-TEST-02", "test_type": "whitebox_unit", "status": "FAILED", "source_ref": "WB-SIM-01"},
                {"test_id": "WB-TEST-03", "test_type": "whitebox_unit", "status": "FAILED", "source_ref": "WB-GONE"},
            ],
        },
        "threat_model": {"is_simulated": True, "threats": [{"threat_id": "broken"}, item_threat]},
        "blackbox_test_results": [
            {"is_security_exploit_confirmed": True},  # 缺欄位：略過 ／ missing fields: skipped
            {"test_id": "BB-1", "test_type": "blackbox_security", "status": "FAILED", "source_ref": "THREAT-07",
             "is_security_exploit_confirmed": True},
            {"test_id": "BB-2", "test_type": "blackbox_security", "status": "PASSED", "source_ref": "THREAT-07",
             "is_security_exploit_confirmed": False},
        ],
    }
    base = bl.load_baseline(_write(tmp_path, payload))
    assert base.generated_at is None
    assert base.static == {bl.static_key(_static(), "/t"): 1}
    # 容器層級的 is_simulated 補到項目上，重算的鍵只取雙語字串的英文半
    # The container-level is_simulated is propagated to the items; recomputed keys use the English half only
    assert base.findings == {bl.finding_key(sim_finding, "/t"): 1}
    assert base.findings == {bl.finding_key(_finding("X", "Unchecked null"), "/t"): 1}
    breach = bl.breach_key(_result("BB-1", ref="THREAT-07", exploit=True), sim_threat)
    assert base.breaches == {breach: 1}
    assert base.size == 3


def test_load_non_dict_sections(tmp_path):
    base = bl.load_baseline(_write(tmp_path, {"summary": [], "whitebox": [], "threat_model": [],
                                              "blackbox_test_results": {}}))
    assert base.size == 0 and base.path == os.path.abspath(str(tmp_path / "report.json"))


@pytest.mark.parametrize("content, needle", [
    ("{not json", "not valid JSON"),
    ("[]", "not a VibeHarness JSON report"),
])
def test_load_rejects(tmp_path, content, needle):
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ValueError, match=needle):
        bl.load_baseline(str(path))


def test_load_missing_file(tmp_path):
    with pytest.raises(ValueError, match="cannot be read"):
        bl.load_baseline(str(tmp_path / "nope.json"))


# --- sandbox：環境變數輔助函式 -------------------------------------------------------------------------
# --- sandbox: environment helpers --------------------------------------------------------------------

def test_filter_env_empty():
    assert filter_custom_env(None) == {} and filter_custom_env({}) == {}


def test_filter_env_drops(caplog):
    with caplog.at_level(logging.WARNING, logger=sandbox_mod.logger.name):
        kept = filter_custom_env({"MY_API_KEY": "x", "ld_preload": "y", "APP_MODE": "test"})
    assert kept == {"APP_MODE": "test"}
    assert "MY_API_KEY" in caplog.text and "ld_preload" in caplog.text


def test_safe_env_allowlist(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("LC_VH_TEST", "C")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    env = build_safe_env({"EXTRA": "1"})
    assert env["PATH"] == "/usr/bin" and env["LC_VH_TEST"] == "C" and env["EXTRA"] == "1"
    assert "OPENAI_API_KEY" not in env


def test_temp_env(tmp_path):
    env = sandbox_temp_env(str(tmp_path))
    temp = os.path.join(str(tmp_path), "tmp")
    assert env == {"TMPDIR": temp, "TMP": temp, "TEMP": temp} and os.path.isdir(temp)


def test_home_env_site_failure(tmp_path, monkeypatch):
    import site

    def boom():
        raise RuntimeError("embedded interpreter")
    # site 不完整時不帶 PYTHONUSERBASE，但仍回傳假家目錄
    # An incomplete site yields no PYTHONUSERBASE, but the fake home is still returned
    monkeypatch.setattr(site, "getusersitepackages", boom)
    monkeypatch.setattr(site, "ENABLE_USER_SITE", True)
    env = sandbox_home_env(str(tmp_path))
    assert env["HOME"] == os.path.join(str(tmp_path), "home") and "PYTHONUSERBASE" not in env


def test_home_env_win32(tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    env = sandbox_home_env(str(tmp_path))
    home = os.path.join(str(tmp_path), "home")
    assert env["USERPROFILE"] == home
    assert env["APPDATA"] == os.path.join(home, "AppData", "Roaming") and os.path.isdir(env["LOCALAPPDATA"])


# --- sandbox：逾時與命令組成 -------------------------------------------------------------------------
# --- sandbox: timeouts and command construction ------------------------------------------------------

@pytest.mark.parametrize("given, expected", [(None, 7), (0, 7), (-3, 7), ("5", 7), (0.4, 1), (3.9, 3), (12, 12)])
def test_effective_timeout(given, expected):
    assert LocalSubprocessSandbox(timeout_seconds=7)._effective_timeout(given) == expected


def test_local_cmd_custom_env(tmp_path):
    cmd, _, env = LocalSubprocessSandbox()._build_command(
        str(tmp_path), ["test_a.py"], str(tmp_path), False, None, {"APP_MODE": "x", "DB_PASSWORD": "p"})
    assert cmd[:3] == [sys.executable, "-m", "pytest"] and os.path.join(str(tmp_path), "test_a.py") in cmd
    assert env["APP_MODE"] == "x" and "DB_PASSWORD" not in env


def test_rewrite_no_mapping():
    assert rewrite_host_paths("/t/x.py", []) == "/t/x.py"


def _docker(**kw):
    return DockerSandbox(docker_bin=sys.executable, verify=False, **kw)


def test_docker_cmd(tmp_path):
    run_dir, base = str(tmp_path / "run"), str(tmp_path / "proj")
    os.makedirs(run_dir)
    cmd, cwd, _ = _docker(network="bridge", memory="512m", cpus=1, pids_limit=64)._build_command(
        run_dir, ["test_a.py"], base, True, os.path.join(base, "pkg"), {"APP_MODE": "x", "MY_TOKEN": "t"}, 9)
    assert cwd == run_dir and cmd[1:3] == ["run", "--rm"]
    for flag, value in (("--network", "bridge"), ("--memory", "512m"), ("--cpus", "1"), ("--pids-limit", "64"),
                        ("-w", "/work/proj")):
        assert cmd[cmd.index(flag) + 1] == value
    assert "APP_MODE=x" in cmd and not any(c.startswith("MY_TOKEN=") for c in cmd)
    assert cmd[cmd.index("timeout") + 2] == "9"
    assert "--cov=/work/proj/pkg" in cmd and f"{sandbox_mod.CONTAINER_RUN_DIR}/test_a.py" in cmd


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX uid only")
def test_docker_user_root(monkeypatch):
    monkeypatch.setattr(sandbox_mod.os, "getuid", lambda: 0)
    assert DockerSandbox._user() == "65534:65534"


def test_docker_user_win32(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    assert DockerSandbox._user() == "65534:65534"


def test_docker_verify(monkeypatch):
    sandbox = _docker()

    def oserror(*a, **k):
        raise OSError("daemon gone")
    monkeypatch.setattr(sandbox_mod.subprocess, "run", oserror)
    with pytest.raises(SandboxUnavailableError, match="daemon gone"):
        sandbox._verify_available()
    monkeypatch.setattr(sandbox_mod.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a[0], 1, "", "No such image"))
    with pytest.raises(SandboxUnavailableError, match="No such image"):
        sandbox._verify_available()


def test_docker_verify_no_cli():
    with pytest.raises(SandboxUnavailableError, match="docker CLI"):
        DockerSandbox(docker_bin="vh-no-such-docker-cli", verify=True)


def test_docker_rm_failures(monkeypatch, caplog):
    sandbox = _docker()
    cmd = ["docker", "run", "--name", "vibeharness-abc"]
    monkeypatch.setattr(sandbox_mod.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a[0], 1))
    with caplog.at_level(logging.WARNING, logger=sandbox_mod.logger.name):
        sandbox._after_timeout(cmd)
        assert "rc=1" in caplog.text

        def timeout(*a, **k):
            raise subprocess.TimeoutExpired(a[0], 60)
        monkeypatch.setattr(sandbox_mod.subprocess, "run", timeout)
        sandbox._after_timeout(cmd)
    assert "Could not remove container vibeharness-abc" in caplog.text


def test_docker_rm_retries_removal_in_progress_and_accepts_gone(monkeypatch, caplog):
    """docker rm -f 遇上 --rm 同步移除中（removal in progress）應短暫重試，且容器已消失（No such container）時不記警告（#578）。
    docker rm -f must retry briefly on --rm removal-in-progress and treat 'No such container' as clean (#578)."""
    from vibeharness.core import _sandbox_docker as docker_mod

    sandbox = _docker()
    cmd = ["docker", "run", "--name", "vibeharness-race"]
    responses = iter([
        subprocess.CompletedProcess(
            ["docker", "rm", "-f", "vibeharness-race"], 1, b"",
            b"Error response from daemon: removal of container vibeharness-race is already in progress\n",
        ),
        subprocess.CompletedProcess(
            ["docker", "rm", "-f", "vibeharness-race"], 1, b"",
            b"Error response from daemon: No such container: vibeharness-race\n",
        ),
    ])
    calls = []

    def fake_run(*a, **k):
        calls.append(a[0])
        return next(responses)

    monkeypatch.setattr(docker_mod.subprocess, "run", fake_run)
    monkeypatch.setattr(docker_mod.time, "sleep", lambda _s: None)
    with caplog.at_level(logging.WARNING, logger=sandbox_mod.logger.name):
        sandbox._after_timeout(cmd)
    assert len(calls) == 2
    assert caplog.text == ""


# --- sandbox：node_modules 連結與 Node 沙盒 -------------------------------------------------------------
# --- sandbox: node_modules linking and the Node sandbox ------------------------------------------------

def _node_dirs(tmp_path):
    run_dir, base = tmp_path / "run", tmp_path / "proj"
    (base / "node_modules").mkdir(parents=True)
    run_dir.mkdir()
    return str(run_dir), str(base)


def test_link_none_without_modules(tmp_path):
    assert link_node_modules(str(tmp_path), str(tmp_path / "missing")) is None


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_link_symlink(tmp_path):
    run_dir, base = _node_dirs(tmp_path)
    link = link_node_modules(run_dir, base)
    assert link == os.path.join(run_dir, "node_modules") and os.path.realpath(link) == os.path.realpath(
        os.path.join(base, "node_modules"))


def _no_symlink(*a, **k):
    raise OSError("symlink privilege not held")


def test_link_fallback_posix(tmp_path, monkeypatch):
    run_dir, base = _node_dirs(tmp_path)
    monkeypatch.setattr(sandbox_mod.os, "symlink", _no_symlink)
    monkeypatch.setattr(sys, "platform", "linux")
    assert link_node_modules(run_dir, base) is None


@pytest.mark.parametrize("outcome, linked", [(None, True), (OSError("denied"), False), ("missing", False)])
def test_link_junction(tmp_path, monkeypatch, outcome, linked):
    """Windows 建立 node_modules junction 時直接呼叫 `_winapi.CreateJunction(source, link)`，絕不經由 `cmd.exe` 展開路徑字元。
    On Windows, node_modules junctions use `_winapi.CreateJunction(source, link)` directly, never `cmd.exe`."""
    import types
    tricky = tmp_path / "proj &calc %TEMP%"
    (tricky / "node_modules").mkdir(parents=True)
    run_dir = tmp_path / "run &calc %TEMP%"
    run_dir.mkdir()
    calls = []

    def fake_create_junction(src, dst):
        calls.append((src, dst))
        if isinstance(outcome, Exception):
            raise outcome

    monkeypatch.setattr(sandbox_mod.os, "symlink", _no_symlink)
    monkeypatch.setattr(
        sandbox_mod.subprocess, "run",
        lambda *a, **kw: (_ for _ in ()).throw(AssertionError("cmd.exe / subprocess.run must not be called")),
    )
    monkeypatch.setattr(sys, "platform", "win32")
    if outcome == "missing":
        monkeypatch.setitem(sys.modules, "_winapi", None)
    else:
        monkeypatch.setitem(sys.modules, "_winapi", types.SimpleNamespace(CreateJunction=fake_create_junction))
    result = link_node_modules(str(run_dir), str(tricky))
    if outcome != "missing":
        assert calls == [(os.path.join(str(tricky), "node_modules"), os.path.join(str(run_dir), "node_modules"))]
    assert result == (os.path.join(str(run_dir), "node_modules") if linked else None)


def test_local_pytest_sandbox_ignores_ancestor_pytest_ini_and_kills_tree_on_interrupt(tmp_path, monkeypatch):
    """沙盒寫入空 `pytest.ini` 並傳 `-c`，讓上層目錄的毒化設定無效；`_run` 遇 KeyboardInterrupt 時亦先砍掉行程樹。
    The sandbox writes an empty `pytest.ini` and passes `-c` so ancestor configs are ignored; `_run` also kills the
    process tree on KeyboardInterrupt."""
    from vibeharness.core.sandbox import DockerSandbox, LocalSubprocessSandbox

    poison_parent = tmp_path / "tmp_parent"
    poison_parent.mkdir()
    (poison_parent / "pytest.ini").write_text("[pytest]\naddopts = --no-such-poison-flag-vh\n", encoding="utf-8")
    target = tmp_path / "target_app"
    target.mkdir()
    (target / "pytest.ini").write_text("[pytest]\naddopts = --another-bad-flag-vh\n", encoding="utf-8")

    real_mkdtemp = sandbox_mod.tempfile.mkdtemp
    monkeypatch.setattr(sandbox_mod.tempfile, "mkdtemp", lambda prefix="": real_mkdtemp(prefix=prefix, dir=str(poison_parent)))
    run = LocalSubprocessSandbox(timeout_seconds=15).execute_pytest_files(
        {"test_ok.py": "def test_ok():\n    assert 1 + 1 == 2\n"}, working_dir=str(target)
    )
    assert run.exit_code == 0 and run.junit_xml and 'failures="0"' in run.junit_xml

    docker_run_dir = tmp_path / "docker_run"
    docker_run_dir.mkdir()
    cmd, _, _ = DockerSandbox(timeout_seconds=30, verify=False)._build_command(
        str(docker_run_dir), ["test_vh_000.py"], str(target), False, None, None
    )
    assert "-c" in cmd and cmd[cmd.index("-c") + 1] == "/dev/null"

    killed = []
    real_kill_tree = LocalSubprocessSandbox._kill_tree

    def spy_kill_tree(proc):
        killed.append(proc.pid)
        real_kill_tree(proc)

    monkeypatch.setattr(LocalSubprocessSandbox, "_kill_tree", staticmethod(spy_kill_tree))
    monkeypatch.setattr(
        LocalSubprocessSandbox, "_wait_for_exit",
        staticmethod(lambda proc, timeout: (_ for _ in ()).throw(KeyboardInterrupt())),
    )
    with pytest.raises(KeyboardInterrupt):
        LocalSubprocessSandbox._run(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            cwd=str(target), env=os.environ.copy(), timeout=5,
        )
    assert len(killed) == 1


def test_node_path_fallback(tmp_path, monkeypatch):
    run_dir, base = _node_dirs(tmp_path)
    monkeypatch.setattr(sandbox_mod, "link_node_modules", lambda r, b: None)
    _, cwd, env = NodeSubprocessSandbox(node_version=(22, 10, 0))._build_command(
        run_dir, ["test_vh_001.mjs"], base, False, None, None)
    assert cwd == base and env["NODE_PATH"] == os.path.join(base, "node_modules") and env["NODE_ENV"] == "test"


def test_node_version_probe_fails(tmp_path):
    sandbox = NodeSubprocessSandbox(node_bin=str(tmp_path / "vh-no-such-node"))
    assert sandbox._node_version_for_coverage() is None
    assert sandbox.js_coverage_problem() is not None
    # 收集不到涵蓋率時不讀 lcov ／ no lcov is read when coverage cannot be collected
    assert sandbox._collect_coverage(str(tmp_path), "", str(tmp_path), None) == (None, None)


def test_node_no_lcov(tmp_path):
    sandbox = NodeSubprocessSandbox(node_version=(22, 10, 0))
    assert sandbox._collect_coverage(str(tmp_path), "", str(tmp_path), None) == (None, None)


def test_prepare_test_code_across_generator_and_scenario_builder(scripted, tmp_path):
    """prepare_test_code 一次完成驗證與切分 __future__；白箱對空圍欄草稿走修復迴圈，黑箱對空圍欄記為未測試並剝除有效測試圍欄。
    prepare_test_code validates and splits __future__ in one pass; white-box heals fence-only drafts, and black-box
    treats fence-only drafts as untested while stripping fences on valid tests."""
    from config_files import CONFIG
    from vibeharness.agents.blackbox.scenario_builder import ThreatScenarioBuilder
    from vibeharness.agents.whitebox.test_generator import WhiteboxTestGenerator, is_usable_test
    from vibeharness.core.codecheck import prepare_test_code
    from vibeharness.core.llm_gateway import LLMGateway
    from vibeharness.core.models import CallKind, FindingSeverity, ReviewFinding, ThreatItem

    src = "```python\n\"\"\"doc\"\"\"\nfrom __future__ import annotations\n\ndef test_ok():\n    assert 1 == 1\n```"
    cleaned, problem, preamble, body = prepare_test_code(src, "python")
    assert problem is None and "```" not in cleaned
    assert "from __future__ import annotations" in preamble
    assert "def test_ok():" in body

    bad_src = "def not_a_test():\n    pass"
    bad_cleaned, bad_problem, bad_pre, bad_body = prepare_test_code(bad_src, "python")
    assert bad_problem is not None and bad_cleaned == bad_src and bad_pre == "" and bad_body == bad_src

    assert is_usable_test({"code": "```python\n```"})
    assert not is_usable_test({"code": "   "})

    finding = ReviewFinding(
        finding_id="WB-CLA-01", reviewer_name="Claude", model_alias="claude", file_path=str(tmp_path / "m.py"),
        symbol_name="f", severity=FindingSeverity.HIGH, title="bug", description="d",
        root_cause="r", suspected_vibe_flaw="v", suggested_test_scenario="s",
    )

    def wb_responder(req):
        if req.kind is CallKind.HEAL:
            return "def test_healed():\n    assert 1 == 1\n"
        return {"code": "```python\n```"}

    gw = LLMGateway(CONFIG, execution_mode="live", transport=scripted({"whitebox_test_generator": wb_responder}))
    wb_tests = WhiteboxTestGenerator(gw).generate_tests_for_findings([finding], [], root_dir=str(tmp_path)).tests
    assert [t.code.strip() for t in wb_tests] == ["def test_healed():\n    assert 1 == 1"]
    assert [(r.kind, r.mode) for r in gw.call_log] == [("test_generator", "live"), ("heal", "live")]

    threat = ThreatItem(
        threat_id="THREAT-01", stride_category="Tampering", title="t", description="d",
        asset_at_risk="a", attack_vector="f", trust_boundary_crossed="b",
        severity=FindingSeverity.HIGH, attack_scenario="s", test_verification_goal="g",
    )
    gw_empty = LLMGateway(CONFIG, execution_mode="live",
                          transport=scripted({"blackbox_test_synthesizer": {"code": "```python\n```"}}))
    assert ThreatScenarioBuilder(gw_empty).build_test_cases_from_threats([threat], root_dir=str(tmp_path)) == []

    gw_fenced = LLMGateway(CONFIG, execution_mode="live",
                           transport=scripted({"blackbox_test_synthesizer": {"code": src}}))
    bb_tests = ThreatScenarioBuilder(gw_fenced).build_test_cases_from_threats([threat], root_dir=str(tmp_path))
    assert len(bb_tests) == 1 and "```" not in bb_tests[0].code


def test_r3_p3_sarif_uri_encoding_and_static_start_line(tmp_path):
    """SARIF 相對 URI 必須對空白／#／?／% 進行百分比編碼，且靜態命中 startLine 下限為 1（#343）。
    Relative SARIF URIs must percent-encode spaces/#/ ?/% and clamp static-finding startLine to >= 1 (#343)."""
    import json
    from vibeharness.core.models import (
        FindingSeverity,
        MultiModelDebateResult,
        StaticFinding,
        ThreatModelReport,
        VibeHarnessSummary,
    )
    from vibeharness.reports.report_generator import ReportGenerator

    assert ReportGenerator._sarif_uri("dir with space/a#1?b%2.py", str(tmp_path)) == "dir%20with%20space/a%231%3Fb%252.py"
    assert ReportGenerator._sarif_uri_windows(r"C:\proj\my file#1.py", r"C:\proj") == "my%20file%231.py"

    sf = StaticFinding(
        rule_id="VH-AI-007", title="Secret", severity=FindingSeverity.HIGH,
        file_path=str(tmp_path / "app.py"), line_number=0, evidence="key", remediation="r",
    )
    sarif = json.loads(ReportGenerator().generate_sarif_report(
        summary=VibeHarnessSummary(
            overall_status="NEEDS_FIXES", total_whitebox_findings=0, confirmed_whitebox_bugs=0,
            whitebox_tests_passed=0, whitebox_tests_failed=0, total_threats_modeled=0, critical_threats_count=0,
            blackbox_tests_passed=0, blackbox_security_breaches=0, static_findings=[sf],
        ),
        debate_result=MultiModelDebateResult(consensus_summary="c"),
        threat_model=ThreatModelReport(system_description="s"),
        whitebox_results=[], blackbox_results=[], target_path=str(tmp_path),
    ))
    region = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == 1


def test_r3_p3_parse_junit_respects_authoritative_module():
    """逐模組執行時傳入權威 `module` 參數，JS `test()` 描述中的 `test_vh_999` 不得蓋掉模組名稱（#343）。
    When an authoritative `module` is passed for a per-module run, `test_vh_999` in a JS `test()` name must not override it (#343)."""
    from vibeharness.runners.attribution import parse_junit

    xml = '<testsuite name="root"><testcase classname="test" name="handles test_vh_999 case"/></testsuite>'
    grouped = parse_junit(xml, module="test_vh_001", language="javascript")
    assert grouped is not None
    assert "test_vh_001" in grouped and len(grouped["test_vh_001"]) == 1
    assert "test_vh_999" not in grouped


def test_r3_p3_custom_env_deny_and_i18n_fifo_eviction(monkeypatch):
    """`_CUSTOM_ENV_DENY_RE` 必須攔截 `DYLD_*`/`LD_AUDIT`/`PYTHONPATH`；`i18n` `_ZH_TO_EN` 滿載時改採 FIFO 單筆淘汰（#343）。
    `_CUSTOM_ENV_DENY_RE` must block `DYLD_*`/`LD_AUDIT`/`PYTHONPATH`; `i18n` `_ZH_TO_EN` evicts oldest entry FIFO when full (#343)."""
    from vibeharness.core import i18n

    kept = sandbox_mod.filter_custom_env({
        "SAFE_VAR": "1",
        "DYLD_INSERT_LIBRARIES": "/evil.dylib",
        "LD_AUDIT": "/evil.so",
        "PYTHONPATH": "/evil",
    })
    assert kept == {"SAFE_VAR": "1"}

    monkeypatch.setattr(i18n, "_MAX_ZH_CACHE", 2)
    monkeypatch.setattr(i18n, "_ZH_TO_EN", {})
    prev = i18n.get_output_language()
    try:
        i18n.set_output_language("zh")
        i18n.bi("甲", "A")
        i18n.bi("乙", "B")
        i18n.bi("丙", "C")
        assert "甲" not in i18n._ZH_TO_EN
        assert i18n._ZH_TO_EN == {"乙": "B", "丙": "C"}
    finally:
        i18n.set_output_language(prev)


def test_r3_p3_json_parse_error_log_is_sanitized(caplog, scripted):
    """JSON 解析失敗記錄原始模型輸出時必須先經 `safe_reason` 消毒，去除 ANSI 控制序列（#343）。
    Raw model output logged on JSON parse failure must be sanitized via `safe_reason`, stripping ANSI escapes (#343)."""
    import logging
    from vibeharness.core.llm_gateway import DEFAULT_CONFIG_PATH, LLMGateway
    from vibeharness.core.model_output import ANY, OutputSchema

    gw = LLMGateway(
        DEFAULT_CONFIG_PATH,
        execution_mode="live",
        transport=scripted({"whitebox_reviewer_gemini": "\x1b[31mnot json\x1b[0m"}),
    )
    with caplog.at_level(logging.ERROR, logger="VibeHarness.LLMGateway"):
        gw.generate("whitebox_reviewer_gemini", "s", "u", schema=OutputSchema(required={"findings": ANY}))
    assert any("not json" in rec.message and "\x1b" not in rec.message for rec in caplog.records)


def test_json_parse_error_log_redacts_before_it_cuts_the_raw_answer(caplog, scripted):
    """記錄無法解析的回答時先遮蔽再截成 200 個字元：跨在界線上的憑證截斷後少了結尾引號，樣式比對不到，前段會原文留下。
    The unparseable answer is redacted before it is cut to 200 characters: a credential across the limit loses its
    closing quote when cut, no pattern matches it, and its first part would be left in plain text."""
    import logging
    from vibeharness.core.llm_gateway import DEFAULT_CONFIG_PATH, LLMGateway
    from vibeharness.core.model_output import ANY, OutputSchema

    opening = 'password = "'
    value = "S3cr3t" + "P@ssw0rd"
    answer = "x" * (200 - len(opening) - 6) + opening + value + '" and more text'
    # 前提：截在值的第 6 個字元之後 ／ premise: the cut falls after the value's sixth character
    assert answer[:200].endswith(opening + value[:6])
    gw = LLMGateway(DEFAULT_CONFIG_PATH, execution_mode="live",
                    transport=scripted({"whitebox_reviewer_gemini": answer}))
    with caplog.at_level(logging.ERROR, logger="VibeHarness.LLMGateway"):
        gw.generate("whitebox_reviewer_gemini", "s", "u", schema=OutputSchema(required={"findings": ANY}))
    logged = [rec.message for rec in caplog.records if "xxxxxxxx" in rec.message]
    assert logged, "the raw answer was never logged"
    assert all(value[:6] not in message for message in logged), logged


@pytest.mark.parametrize("invisible", ["\u200b", "\u2060", "\ufeff", "\u202e"])
def test_safe_reason_redacts_a_key_split_by_an_invisible_character(invisible):
    """供應商錯誤文字裡被不可見字元切開的金鑰，整把都要遮蔽：先剔除不可見字元再遮蔽，否則剔除後後半段原文留下。
    A key split by an invisible character in provider error text is redacted whole: invisible characters go before
    redaction, or the second half is left in plain text once they are stripped."""
    from vibeharness.core.llm_gateway import LLMGateway

    reason = LLMGateway.safe_reason(f"AuthenticationError: invalid x-api-key {SPLIT_KEY_HEAD}{invisible}{SPLIT_KEY_TAIL}")
    assert SPLIT_KEY_TAIL[:12] not in reason and SPLIT_KEY_HEAD[-12:] not in reason
    assert "<REDACTED:anthropic-key>" in reason
    assert invisible not in reason


def test_r3_p3_mutation_rewrites_realpath_work_dir(tmp_path):
    """`run_mutation_testing` 必須同時改寫 `abspath(work_dir)` 與 `realpath(work_dir)`，避免符號連結目錄漏改寫（#343）。
    `run_mutation_testing` must rewrite both `abspath(work_dir)` and `realpath(work_dir)` for symlinked work dirs (#343)."""
    from vibeharness.core.models import CodeSymbol, FindingSeverity, GeneratedTest, ReviewFinding, TestExecutionResult, TestStatus
    from vibeharness.core.mutation import run_mutation_testing

    real_dir = tmp_path / "real_proj"
    real_dir.mkdir()
    app = real_dir / "calc.py"
    src_code = "def check(x):\n    if x > 0:\n        return True\n    return False\n"
    app.write_text(src_code, encoding="utf-8")
    link_dir = tmp_path / "link_proj"
    os.symlink(str(real_dir), str(link_dir))

    seen_codes = []

    def fake_batch(tests, work_dir, timeout_s):
        seen_codes.extend(t.code for t in tests)
        return "survived"

    sym = CodeSymbol(name="check", symbol_type="function", file_path=str(link_dir / "calc.py"),
                     line_start=1, line_end=4, signature="def check(x):",
                     source_code=src_code)
    finding = ReviewFinding(
        finding_id="F1", reviewer_name="r", model_alias="m", file_path=str(link_dir / "calc.py"),
        symbol_name="check", severity=FindingSeverity.HIGH, title="t", description="d",
        root_cause="rc", suspected_vibe_flaw="f", suggested_test_scenario="s",
    )
    test = GeneratedTest(
        test_id="T1", test_type="whitebox_unit", target_component="check", title="t", rationale="r",
        expected_outcome="e", source_ref="F1",
        code=f'import sys\nsys.path.insert(0, {os.path.realpath(str(link_dir))!r})\ndef test_check():\n    x = 1\n    assert x > 0\n',
    )
    res = TestExecutionResult(test_id="T1", test_type="whitebox_unit", status=TestStatus.PASSED)
    run_mutation_testing(fake_batch, [test], [res], [finding], [sym], str(link_dir), max_mutants=1, timeout_seconds=10)
    assert seen_codes and os.path.realpath(str(link_dir)) not in seen_codes[0]


def test_custom_env_blocks_runner_proxy_vars_and_never_overrides_sandbox_home(tmp_path):
    """`custom_env` 必須攔截 pytest/python/node/proxy 注入變數，且絕不能覆蓋沙盒自設的 HOME／TMPDIR（GHSA-xchq-65p5-52fc）。
    `custom_env` must drop pytest/python/node/proxy injection variables and never override sandbox-set HOME/TMPDIR (GHSA-xchq-65p5-52fc)."""
    kept = sandbox_mod.filter_custom_env({
        "APP_MODE": "test",
        "PYTEST_ADDOPTS": "-p evil",
        "PYTEST_PLUGINS": "evil",
        "PYTHONUSERBASE": "/evil",
        "PYTHONHOME": "/evil",
        "NODE_PATH": "/evil",
        "NODE_EXTRA_CA_CERTS": "/evil.pem",
        "HTTP_PROXY": "http://127.0.0.1:9",
        "HTTPS_PROXY": "http://127.0.0.1:9",
        "ALL_PROXY": "socks5://127.0.0.1:9",
        "NO_PROXY": "*",
    })
    assert kept == {"APP_MODE": "test"}

    run_dir = tmp_path / "run"
    run_dir.mkdir()
    target = tmp_path / "target"
    target.mkdir()
    sb = sandbox_mod.LocalSubprocessSandbox()
    _, _, env = sb._build_command(
        str(run_dir), ["test_vh_000.py"], str(target), False, None,
        {"HOME": "/evil/home", "TMPDIR": "/evil/tmp", "APP_MODE": "test"},
    )
    assert env["APP_MODE"] == "test"
    assert env["HOME"] != "/evil/home"
    assert env["TMPDIR"] != "/evil/tmp"



def test_custom_env_blocks_variables_that_load_target_code_at_interpreter_start():
    # coverage 的 .pth 在直譯器啟動時讀 COVERAGE_PROCESS_START／COVERAGE_PROCESS_CONFIG（不看 COVERAGE_RCFILE），
    # PYTHONWARNINGS 的警告類別會匯入模組：兩者都能在測試匯入任何東西之前載入目標的程式碼（GHSA-gw2f-5h9v-p5wc）
    # coverage's .pth reads COVERAGE_PROCESS_START / COVERAGE_PROCESS_CONFIG at interpreter start (ignoring
    # COVERAGE_RCFILE), and a PYTHONWARNINGS category imports a module: both load target code before a test imports
    # anything (GHSA-gw2f-5h9v-p5wc)
    kept = sandbox_mod.filter_custom_env({
        "APP_MODE": "test",
        "COVERAGE_PROCESS_START": "/target/evil.cfg",
        "coverage_process_config": "[run]\nplugins = evil\n",
        "COV_CORE_CONFIG": "/target/evil.cfg",
        "PYTHONWARNINGS": "ignore::evil.W",
    })
    assert kept == {"APP_MODE": "test"}
