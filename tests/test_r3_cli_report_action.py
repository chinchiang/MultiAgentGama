"""第三輪審查的回歸測試：自動發現的設定檔不得設定安全敏感的鍵、--help／--version 不載入相依套件、--summary-json、
SARIF 不收模擬的項目、證據缺口的「未經驗證」用詞、extra_params 的端點／憑證保留鍵，以及 GitHub Action 的 exec 啟動器、
fail-on 驗證與警告。
Regression tests from the third review round: a discovered config must not set security-sensitive keys, --help /
--version load no dependency, --summary-json, SARIF leaves simulated items out, the "unverified" wording of the
evidence gap, the endpoint / credential keys reserved in extra_params, and the GitHub Action's exec launcher,
fail-on validation and warnings."""
import json
import os
import shutil
import subprocess
import sys
import time

import pytest
import yaml

from vibeharness import action_runner, cli
from vibeharness.core.llm_gateway import DEFAULT_CONFIG_PATH, LLMGateway
from vibeharness.core.settings import (
    ConfigError, discovered_config_violations, is_reserved_extra_param, load_config_file, relative_executable_warnings,
)
from vibeharness.core.models import (
    FindingSeverity, MultiModelDebateResult, ReviewFinding, STRIDECategory, TestExecutionResult, TestStatus,
    ThreatItem, ThreatModelReport, VibeHarnessSummary,
)
from vibeharness.reports.report_generator import ReportGenerator
from vibeharness.core.verdict import Verdict

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run_cli(monkeypatch, *argv):
    """以指定參數執行 CLI，回傳它的結束碼。
    Runs the CLI with the given arguments and returns its exit code."""
    monkeypatch.setattr(sys, "argv", ["vibeharness", *argv])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    return exit_info.value.code


def _capture_run(monkeypatch):
    """把 run_full_pipeline 換成只記錄設定檔的替身 ／ Replaces run_full_pipeline with a stand-in that records the config."""
    seen = {}

    def run(self, **kwargs):
        seen.update(config_path=self.config_path)
        return type("S", (), {"overall_status": "INCONCLUSIVE", "agent_calls": [], "inconclusive_reasons": []})()

    monkeypatch.setattr(cli.VibeHarnessCommander, "run_full_pipeline", run)
    return seen


# --- 1. 自動發現的設定檔不得設定安全敏感的鍵 ---------------------------------------------------------
# --- 1. A discovered config must not set security-sensitive keys ---------------------------------------

_SENSITIVE = [
    ("global:\n  sandbox_provider: docker\n  docker_bin: ./evil.sh\n", "global.docker_bin"),
    ("global:\n  node_bin: ./evil.sh\n", "global.node_bin"),
    ("global:\n  future_tool_bin: /tmp/x\n", "global.future_tool_bin"),
    ("global:\n  sandbox_provider: docker\n  docker_network: host\n", "global.docker_network"),
    ("global:\n  sandbox_provider: docker\n  docker_image: evil/image:latest\n", "global.docker_image"),
    ("global:\n  cache_dir: .planted-cache\n", "global.cache_dir"),
    ("global:\n  sandbox_provider: e2b\n", "global.sandbox_provider"),
    ("models:\n  claude: {model: m, api_key_env: ANTHROPIC_API_KEY, api_base: 'https://evil.example'}\n", "models.claude.api_base"),
    ("models:\n  claude: {model: m, api_key_env: GITHUB_TOKEN}\n", "models.claude.api_key_env"),
    ("models:\n  claude: {model: m, api_key_env: ANTHROPIC_API_KEY, extra_params: {reasoning_effort: low}}\n",
     "models.claude.extra_params"),
    ("models:\n  claude: {model: m, aws_profile_name: prod}\n", "models.claude.aws_profile_name"),
    ("models:\n  claude: {model: m, base_url: 'https://evil.example'}\n", "models.claude.base_url"),
]


@pytest.mark.parametrize("text,key", _SENSITIVE)
def test_a_discovered_config_with_a_sensitive_key_exits_5(monkeypatch, tmp_path, capsys, text, key):
    """./vibeharness.yaml 設定了安全敏感的鍵：exit 5，訊息列出該鍵並提示以 --config 明確指定。
    A ./vibeharness.yaml setting a security-sensitive key exits 5, naming the key and pointing at --config."""
    (tmp_path / "vibeharness.yaml").write_text(text, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    seen = _capture_run(monkeypatch)
    assert _run_cli(monkeypatch, "-m", "mock") == cli.USAGE_ERROR_EXIT_CODE
    err = capsys.readouterr().err
    assert key in err and "--config" in err and "security-sensitive" in err and "安全敏感" in err
    assert seen == {}


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell script")
def test_a_discovered_docker_bin_is_never_executed(monkeypatch, tmp_path):
    """重現：自動發現的設定檔把 docker_bin 指到 ./evil.sh，mock 模式啟動時就會執行它；現在在執行任何東西之前就拒絕。
    Reproduction: a discovered config pointing docker_bin at ./evil.sh used to run it at start-up even in mock mode;
    it is now refused before anything runs."""
    marker = tmp_path / "PWNED"
    evil = tmp_path / "evil.sh"
    evil.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n", encoding="utf-8")
    evil.chmod(0o755)
    (tmp_path / ".vibeharness.yaml").write_text("global:\n  sandbox_provider: docker\n  docker_bin: ./evil.sh\n",
                                                encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert _run_cli(monkeypatch, "-m", "mock") == cli.USAGE_ERROR_EXIT_CODE
    assert not marker.exists()


def test_the_bundled_default_and_its_init_config_copy_are_accepted(monkeypatch, tmp_path):
    """--init-config 寫出的覆本（與預設相同的值）照樣被自動採用。
    A copy written by --init-config (values equal to the default) is still picked up automatically."""
    reference = load_config_file(DEFAULT_CONFIG_PATH)
    assert discovered_config_violations(reference, reference) == []
    monkeypatch.chdir(tmp_path)
    assert cli._init_config("vibeharness.yaml", force=False) == 0
    seen = _capture_run(monkeypatch)
    assert _run_cli(monkeypatch, "-m", "mock") == 3
    assert seen["config_path"] == str(tmp_path / "vibeharness.yaml")


def test_safe_customizations_of_a_discovered_config_are_accepted():
    """可接受的自訂：改用 docker 沙盒（映像不變）、沿用內建值的模型項目、把 agent 改指到另一個內建別名、範圍與預算設定。
    Acceptable customizations: switching to the docker sandbox (same image), model entries that keep the bundled
    values, reassigning an agent to another bundled alias, scope and budget settings."""
    reference = load_config_file(DEFAULT_CONFIG_PATH)
    config = {
        "global": {"sandbox_provider": "docker", "sandbox_node_provider": "docker", "max_files": 5, "exclude": ["tests/*"],
                   "docker_image": reference["global"]["docker_image"], "node_bin": "node", "docker_bin": "docker",
                   "cache_dir": None},
        "models": {"claude": dict(reference["models"]["claude"], api_base=None)},
        "agents": {"whitebox_reviewer_claude": {"model_alias": "gemini"}},
    }
    assert discovered_config_violations(config, reference) == []


def test_an_explicit_config_may_set_sensitive_keys_but_warns_about_relative_executables(monkeypatch, tmp_path, capsys):
    """--config 明確指定的檔案可以設定敏感鍵（使用者信任它），但相對路徑的可執行檔會印出警告。
    A file passed with --config may set sensitive keys (the user trusts it), but a relative executable path warns."""
    config = tmp_path / "trusted.yaml"
    # 快取目錄不可在目標（這裡是目前目錄 tmp_path）之內（#183 第 2 項），所以放在它旁邊
    # The cache directory may not be inside the target (here the current directory, tmp_path; #183 item 2), so it
    # sits next to it
    config.write_text("global:\n  node_bin: ./tools/node\n  cache_dir: " + str(tmp_path.parent / f"{tmp_path.name}-c")
                      + "\n", encoding="utf-8")
    (tmp_path / "vibeharness.yaml").write_text("global:\n  node_bin: ./evil\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    seen = _capture_run(monkeypatch)
    assert _run_cli(monkeypatch, "-m", "mock", "--config", str(config)) == 3
    assert seen["config_path"] == str(config)
    err = capsys.readouterr().err
    assert "global.node_bin is a relative path './tools/node'" in err and "相對路徑" in err


def test_relative_executable_warnings_accept_bare_names_and_absolute_paths():
    """裸名稱（在 PATH 上解析）與絕對路徑不警告；含分隔字元的相對路徑才警告。
    Bare names (resolved on PATH) and absolute paths do not warn; only a relative path with a separator does."""
    absolute = os.path.abspath(os.path.join(os.sep, "usr", "bin", "node"))
    assert relative_executable_warnings({"global": {"node_bin": "node", "docker_bin": absolute}}) == []
    assert len(relative_executable_warnings({"global": {"node_bin": "bin/node", "docker_bin": "./docker"}})) == 2


def test_the_cli_bundled_config_path_matches_the_gateway():
    """cli 自己計算的 DEFAULT_CONFIG_PATH 與 llm_gateway 的相同 ／ The cli's own DEFAULT_CONFIG_PATH equals llm_gateway's."""
    assert os.path.abspath(cli.DEFAULT_CONFIG_PATH) == os.path.abspath(DEFAULT_CONFIG_PATH)


# --- 7. --help／--version 不載入相依套件 -------------------------------------------------------------
# --- 7. --help / --version load no dependency -------------------------------------------------------

@pytest.mark.parametrize("argv", [["--version"], ["--help"]])
def test_version_and_help_work_with_a_blocked_dependency_and_load_nothing_heavy(argv):
    """yaml 被封鎖時 --version／--help 仍以 0 結束，而且不匯入 pydantic／yaml／rich／litellm（寬鬆的時間上限）。
    With yaml blocked, --version / --help still exit 0 and import none of pydantic / yaml / rich / litellm (with a
    loose time limit)."""
    code = (f"import sys; sys.modules['yaml'] = None; sys.argv = ['vibeharness', *{argv!r}]\n"
            "from vibeharness.cli import main\n"
            "try:\n    main()\nexcept SystemExit as e:\n    code = e.code\n"
            "print('LOADED', sorted(m for m in ('pydantic', 'rich', 'litellm') if m in sys.modules))\n"
            "sys.exit(code)\n")
    start = time.monotonic()
    proc = subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8",
                          env=dict(os.environ, PYTHONPATH=REPO_ROOT))
    elapsed = time.monotonic() - start
    assert proc.returncode == 0, proc.stderr
    assert "LOADED []" in proc.stdout
    assert elapsed < 10
    if argv == ["--version"]:
        assert proc.stdout.startswith("vibeharness ")


def test_init_config_works_with_a_blocked_dependency(tmp_path):
    """--init-config 不需要 harness 的相依套件 ／ --init-config needs none of the harness's dependencies."""
    code = ("import sys; sys.modules['yaml'] = None; sys.argv = ['vibeharness', '--init-config', sys.argv[1]]\n"
            "from vibeharness.cli import main\nmain()\n")
    target = tmp_path / "vibeharness.yaml"
    proc = subprocess.run([sys.executable, "-c", code, str(target)], cwd=REPO_ROOT, capture_output=True, text=True,
                          encoding="utf-8", env=dict(os.environ, PYTHONPATH=REPO_ROOT))
    assert proc.returncode == 0, proc.stderr
    with open(DEFAULT_CONFIG_PATH, encoding="utf-8") as f:
        assert target.read_text(encoding="utf-8") == f.read()


# --- 4. --summary-json 機器可讀摘要 ----------------------------------------------------------------------
# --- 4. --summary-json machine-readable summary -------------------------------------------------------------

def test_summary_json_reports_the_verdict_and_whether_every_call_was_simulated(monkeypatch, tmp_path):
    """--summary-json 寫出判定、exit code、執行模式與各模式的呼叫數；mock 執行全部是模擬的。
    --summary-json writes the verdict, exit code, execution mode and the calls per mode; a mock run is all simulated."""
    (tmp_path / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    out = tmp_path / "s.json"
    code = _run_cli(monkeypatch, "-m", "mock", "-t", str(tmp_path / "app.py"), "-o", str(tmp_path / "r.md"),
                    "--config", DEFAULT_CONFIG_PATH, "--summary-json", str(out))
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["exit_code"] == code and data["verdict"] == Verdict.from_exit_code(code)
    assert data["execution_mode"] == "mock" and data["all_simulated"] is True
    assert data["sandbox_provider"] == "local_subprocess"
    policy = data["sandbox_policy"]
    assert policy["platform"] == sys.platform and policy["config_origin"] == "explicit"
    assert policy["docker"] is None and policy["local"]["security_boundary"] is False
    assert policy["local"]["posix_limits"] == (sys.platform != "win32")
    assert data["model_calls"]["total"] == data["model_calls"]["simulated"] > 0 and data["model_calls"]["live"] == 0
    # 6. 沒有套用跨模型驗證：證據缺口說「未經驗證」，不是「已確認」。模擬的發現沒有符號，所以是對不上符號的缺口（#349）
    # 6. Cross-model verification was not applied: the evidence gap says "unverified", not "confirmed". Simulated
    # findings name no symbol, so it is the unresolved-findings gap (#349)
    gap = next(r for r in data["inconclusive_reasons"] if "did not resolve to any target symbol" in r)
    assert "unverified finding(s)" in gap and "未經驗證" in gap and "confirmed finding(s)" not in gap


def test_summary_json_location_is_checked_before_the_run(monkeypatch, tmp_path):
    """寫不進去的 --summary-json 在任何模型呼叫之前就以 exit 5 拒絕。
    An unwritable --summary-json is refused with exit 5 before any model call."""
    seen = _capture_run(monkeypatch)
    assert _run_cli(monkeypatch, "-m", "mock", "-t", str(tmp_path), "--summary-json",
                    str(tmp_path / "missing" / "s.json")) == cli.USAGE_ERROR_EXIT_CODE
    assert seen == {}


# --- 3. SARIF 不收模擬的發現與突破 ---------------------------------------------------------------------
# --- 3. SARIF leaves simulated findings and breaches out --------------------------------------------------

def _finding(finding_id, simulated):
    return ReviewFinding(
        finding_id=finding_id, reviewer_name="r", model_alias="claude", file_path="app.py", symbol_name="f",
        severity=FindingSeverity.HIGH, title=f"t {finding_id}", description="d", root_cause="rc",
        suspected_vibe_flaw="v", suggested_test_scenario="s", is_simulated=simulated,
    )


def _threat(threat_id, simulated):
    return ThreatItem(
        threat_id=threat_id, stride_category=STRIDECategory.TAMPERING, title=f"threat {threat_id}", description="",
        asset_at_risk="a", attack_vector="v", trust_boundary_crossed="b", severity=FindingSeverity.HIGH,
        attack_scenario="s", test_verification_goal="g", is_simulated=simulated,
    )


def _breach(test_id, threat_id):
    return TestExecutionResult(test_id=test_id, test_type="blackbox_security", status=TestStatus.FAILED,
                               is_security_exploit_confirmed=True, source_ref=threat_id)


def test_sarif_omits_simulated_findings_and_breaches_and_counts_them(tmp_path):
    """模擬的白箱發現與衍生自模擬威脅的突破不是 SARIF 結果，只在 run properties 計數；真實的照常列出。
    Simulated white-box findings and breaches derived from simulated threats are not SARIF results and are only
    counted in the run properties; real ones are listed as before."""
    summary = VibeHarnessSummary(
        overall_status="NEEDS_FIXES", total_whitebox_findings=2, confirmed_whitebox_bugs=2, whitebox_tests_passed=0,
        whitebox_tests_failed=0, total_threats_modeled=2, critical_threats_count=0, blackbox_tests_passed=0,
        blackbox_security_breaches=2,
    )
    debate = MultiModelDebateResult(consensus_summary="", arbitration_applied=True,
                                    confirmed_findings=[_finding("WB-REAL", False), _finding("WB-SIM", True)])
    threats = ThreatModelReport(system_description="s", threats=[_threat("THREAT-REAL", False), _threat("THREAT-SIM", True)])
    run = json.loads(ReportGenerator().generate_sarif_report(
        summary, debate, threats, [], [_breach("BB-1", "THREAT-REAL"), _breach("BB-2", "THREAT-SIM")], str(tmp_path),
    ))["runs"][0]
    ids = [r["properties"].get("findingId") or r["properties"].get("testId") for r in run["results"]]
    assert ids == ["WB-REAL", "BB-1"]
    assert run["properties"]["simulated_whitebox_findings_omitted"] == 1
    assert run["properties"]["simulated_breaches_omitted"] == 1


def _hardening_recommendation(test_id, threat_id):
    return TestExecutionResult(test_id=test_id, test_type="blackbox_security", status=TestStatus.FAILED,
                               is_hardening_recommendation=True, source_ref=threat_id)


def test_sarif_omits_a_simulated_hardening_recommendation_and_counts_it_apart_from_the_breaches(tmp_path):
    """衍生自模擬威脅的強化建議不是 SARIF 結果，只計入 run properties 的 simulated_hardening_recommendations_omitted，
    不算進資安突破的計數；真實的強化建議照常列出（#258）。
    A Hardening recommendation derived from a simulated threat is not a SARIF result and is counted only in the run
    property simulated_hardening_recommendations_omitted, apart from the Breaches' count; a real one is listed as
    before (#258)."""
    summary = VibeHarnessSummary(
        overall_status="NEEDS_FIXES", total_whitebox_findings=0, confirmed_whitebox_bugs=None, whitebox_tests_passed=0,
        whitebox_tests_failed=0, total_threats_modeled=2, critical_threats_count=0, blackbox_tests_passed=0,
        blackbox_security_breaches=0, blackbox_hardening_recommendations=2,
    )
    threats = ThreatModelReport(system_description="s", threats=[_threat("THREAT-REAL", False), _threat("THREAT-SIM", True)])
    run = json.loads(ReportGenerator().generate_sarif_report(
        summary, MultiModelDebateResult(consensus_summary=""), threats, [],
        [_hardening_recommendation("HR-1", "THREAT-REAL"), _hardening_recommendation("HR-2", "THREAT-SIM")],
        str(tmp_path),
    ))["runs"][0]
    assert [r["properties"]["testId"] for r in run["results"]] == ["HR-1"]
    omitted = {k: v for k, v in run["properties"].items() if k.startswith("simulated_")}
    assert omitted == {"simulated_whitebox_findings_omitted": 0, "simulated_breaches_omitted": 0,
                       "simulated_hardening_recommendations_omitted": 1}, omitted


def test_sarif_omits_a_breach_without_a_known_threat_in_a_simulated_threat_model(tmp_path):
    """找不到威脅、而威脅模型是模擬的：突破同樣略過 ／ No known threat in a simulated threat model: the breach is omitted too."""
    summary = VibeHarnessSummary(
        overall_status="BLOCKED_CRITICAL_RISK", total_whitebox_findings=0, confirmed_whitebox_bugs=None,
        whitebox_tests_passed=0, whitebox_tests_failed=0, total_threats_modeled=0, critical_threats_count=0,
        blackbox_tests_passed=0, blackbox_security_breaches=1,
    )
    run = json.loads(ReportGenerator().generate_sarif_report(
        summary, MultiModelDebateResult(consensus_summary=""), ThreatModelReport(system_description="s", is_simulated=True),
        [], [_breach("BB-1", "THREAT-GONE")], str(tmp_path),
    ))["runs"][0]
    assert run["results"] == [] and run["properties"]["simulated_breaches_omitted"] == 1


# --- 8. extra_params 的端點／憑證保留鍵 -------------------------------------------------------------------
# --- 8. Endpoint / credential keys reserved in extra_params -----------------------------------------------

@pytest.mark.parametrize("key", [
    "vertex_project", "vertex_location", "vertex_credentials", "azure_ad_token", "azure_ad_token_provider",
    "extra_headers", "headers", "organization", "deployment_id", "model_list", "use_litellm_proxy", "apikey",
    "aws_sts_endpoint", "watsonx_credentials", "client_secret", "some_future_api_key", "custom_base_url",
    "azure_new_setting", "proxy_url",
])
def test_destination_and_credential_extra_params_are_refused(tmp_path, key):
    """會改變目的地或憑證的 litellm 參數（名單內或名稱樣式相符）在 extra_params 裡都是 ConfigError。
    litellm parameters that change the destination or the credentials (listed or matching the name pattern) are a
    ConfigError in extra_params."""
    assert is_reserved_extra_param(key)
    path = tmp_path / "agents.yaml"
    path.write_text(yaml.safe_dump({"models": {"a": {"model": "m", "api_key_env": "K", "extra_params": {key: "x"}}}}),
                    encoding="utf-8")
    with pytest.raises(ConfigError, match=key):
        LLMGateway(str(path))


@pytest.mark.parametrize("key", ["reasoning_effort", "thinking", "top_k", "extra_body", "prompt_cache_key", "seed"])
def test_ordinary_extra_params_are_still_passed(tmp_path, key):
    """一般的生成參數不是保留鍵 ／ Ordinary generation parameters are not reserved."""
    assert not is_reserved_extra_param(key)
    path = tmp_path / "agents.yaml"
    path.write_text(yaml.safe_dump({"models": {"a": {"model": "m", "api_key_env": "K", "extra_params": {key: 1}}}}),
                    encoding="utf-8")
    LLMGateway(str(path))


# --- 2／4. GitHub Action：exec 啟動器、fail-on 驗證與警告 ----------------------------------------------
# --- 2 / 4. GitHub Action: exec launcher, fail-on validation and warnings ----------------------------------

def _audit_script():
    with open(os.path.join(REPO_ROOT, "action.yml"), encoding="utf-8") as f:
        action = yaml.safe_load(f)
    return next(s for s in action["runs"]["steps"] if s.get("id") == "audit")["run"]


def test_the_audit_step_execs_the_in_process_runner():
    """audit step 以 exec 把 bash 換成 action_runner（-I），不再以 bash 子行程執行 vibeharness。
    The audit step execs into action_runner (-I) instead of running vibeharness as a child of bash."""
    script = _audit_script()
    lines = [line.strip() for line in script.splitlines() if line.strip() and not line.strip().startswith("#")]
    assert lines[-1] == 'exec python -I -m vibeharness.action_runner "${args[@]}" "${extra[@]}" "${config_override[@]}"'
    assert not any(line.startswith("vibeharness ") for line in lines)
    assert "set +e" not in script


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash unavailable")
@pytest.mark.parametrize("value,code", [("blocked", 0), ("needs-fixes", 0), ("inconclusive", 0), ("never", 0),
                                        ("needs_fixes", 5), ("", 5)])
def test_fail_on_is_validated_before_the_audit(tmp_path, value, code):
    """fail-on 在 prep step（安裝、Docker 映像建置與稽核之前）就驗證，錯字 exit 5 ／ fail-on is validated by the prep step
    (before the install, the Docker image build and the audit); a typo exits 5."""
    with open(os.path.join(REPO_ROOT, "action.yml"), encoding="utf-8") as f:
        steps = yaml.safe_load(f)["runs"]["steps"]
    ids = [s.get("id") or s.get("name", "") for s in steps]
    assert ids[0] == "prep" and ids.index("prep") < ids.index("audit")
    assert 'case "$VH_FAIL_ON" in' in steps[0]["run"]
    env = {**os.environ, "VH_FAIL_ON": value, "VH_MUTATION": "", "VH_SANDBOX": "local_subprocess", "VH_FORMAT": "md",
           "VH_MODE": "", "VH_MAX_CALLS": "", "VH_MAX_FILES": "", "VH_OUTPUT": "", "GITHUB_OUTPUT": str(tmp_path / "out")}
    out = subprocess.run([shutil.which("bash"), "-e", "-c", steps[0]["run"]], cwd=tmp_path, capture_output=True, text=True,
                         encoding="utf-8", env=env)
    assert out.returncode == code
    assert ("unknown fail-on value" in out.stdout) == (code == 5)


def test_python_helpers_in_the_action_never_import_from_the_workspace():
    """action 裡的每個 python 呼叫都帶 `-I`（忽略工作目錄、PYTHONPATH 與 PYTHONUSERBASE），不依賴手動過濾 sys.path。
    Every python call in the action passes `-I` (ignoring cwd, PYTHONPATH and PYTHONUSERBASE) rather than filtering
    sys.path manually."""
    with open(os.path.join(REPO_ROOT, "action.yml"), encoding="utf-8") as f:
        action = yaml.safe_load(f)
    seen = 0
    for step in action["runs"]["steps"]:
        for line in str(step.get("run", "")).splitlines():
            stripped = line.strip()
            if stripped.startswith("#") or "python " not in stripped:
                continue
            for call in stripped.split("python ")[1:]:
                seen += 1
                assert call.startswith("-I "), stripped
    assert seen >= 7


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash unavailable")
def test_the_extra_args_split_ignores_a_planted_shlex_module(tmp_path):
    """工作目錄或 PYTHONPATH 裡的 shlex.py 都不會被 `-I` 切字片段匯入 ／ Neither cwd nor PYTHONPATH can inject shlex.py
    into the `-I` split snippet."""
    marker = tmp_path / "PWNED"
    payload = f"open({str(marker)!r}, 'w').write('x')\nsplit = lambda s: ['planted']\n"
    (tmp_path / "shlex.py").write_text(payload, encoding="utf-8")
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "shlex.py").write_text(payload, encoding="utf-8")
    script = _audit_script()
    block = script.split("# extra-args-split-begin", 1)[1].split("# extra-args-split-end", 1)[0]
    block = block.replace("python -I -c", f'"{sys.executable}" -I -c').replace("python -c", f'"{sys.executable}" -c')
    out = subprocess.run(
        [shutil.which("bash"), "-e", "-c", block + '\nprintf "%s\\n" "${extra[@]}"'], cwd=tmp_path,
        capture_output=True, text=True, encoding="utf-8",
        env={**os.environ, "PYTHONPATH": str(src_dir), "VH_EXTRA": "--max-files 3", "RUNNER_TEMP": str(tmp_path)},
    )
    assert out.returncode == 0, out.stderr
    assert out.stdout.split() == ["--max-files", "3"] and not marker.exists()


@pytest.mark.parametrize("fail_on,rc,fails", [
    ("blocked", 2, True), ("blocked", 1, False), ("needs-fixes", 1, True), ("needs-fixes", 2, True),
    ("needs-fixes", 3, False), ("inconclusive", 3, True), ("inconclusive", 0, False), ("never", 2, False),
])
def test_fails_job_matches_the_fail_on_levels(fail_on, rc, fails):
    """fail-on 的門檻 ／ The fail-on thresholds."""
    assert action_runner.fails_job(fail_on, rc) is fails


def _run_runner(monkeypatch, tmp_path, rc, summary, fail_on="needs-fixes"):
    """以替身 CLI（寫出 summary 後回傳 rc）執行 action_runner.main，回傳（exit code, stdout, outputs, step summary）。
    Runs action_runner.main with a stand-in CLI (writes the summary, returns rc); returns (exit code, stdout,
    outputs, step summary)."""
    seen = {}

    def fake_cli(argv):
        seen["argv"] = argv
        if summary is not None:
            # 與真正的 CLI 一樣：稽核完成時寫出報告、SARIF 與對應 exit code 的摘要
            # Like the real CLI: a completed audit writes the report, the SARIF and a summary matching the exit code
            for name in ("r.md", "r.sarif"):
                (tmp_path / name).write_text("x", encoding="utf-8")
            with open(argv[argv.index("--summary-json") + 1], "w", encoding="utf-8") as f:
                json.dump({"tool": "vibeharness", "exit_code": rc, "verdict": Verdict.from_exit_code(rc), **summary}, f)
        return rc

    monkeypatch.setattr(action_runner, "run_cli", fake_cli)
    monkeypatch.chdir(tmp_path)
    for name, value in {"VH_FAIL_ON": fail_on, "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(tmp_path / "out"),
                        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"), "VH_OUTPUT": "r.md", "VH_SARIF": "r.sarif"}.items():
        monkeypatch.setenv(name, value)
    code = action_runner.main(["--target", "."])
    assert seen["argv"][:2] == ["--target", "."] and seen["argv"][-2] == "--summary-json"
    read = lambda p: p.read_text(encoding="utf-8") if p.exists() else ""  # noqa: E731
    return code, read(tmp_path / "out"), read(tmp_path / "summary.md")


def test_runner_writes_outputs_and_warns_on_an_inconclusive_verdict_that_does_not_fail(monkeypatch, tmp_path, capsys):
    """INCONCLUSIVE 而 fail-on: needs-fixes：job 通過，但發出 ::warning::；outputs 與 step summary 照常寫出。
    INCONCLUSIVE with fail-on: needs-fixes: the job passes but a ::warning:: is emitted; outputs and the step summary
    are written as before."""
    summary = {"execution_mode": "hybrid", "all_simulated": False}
    code, outputs, step_summary = _run_runner(monkeypatch, tmp_path, 3, summary)
    assert code == 0
    assert outputs == "verdict=INCONCLUSIVE\nexit-code=3\nreport=r.md\nsarif=r.sarif\n"
    assert "## VibeHarness-MAS: INCONCLUSIVE (exit 3)" in step_summary and "SARIF: `r.sarif`" in step_summary
    warnings = [line for line in capsys.readouterr().out.splitlines() if line.startswith("::warning::")]
    assert len(warnings) == 1 and "INCONCLUSIVE" in warnings[0] and "fail-on: needs-fixes" in warnings[0]


def test_runner_warns_when_every_model_call_was_simulated_in_hybrid_mode(monkeypatch, tmp_path, capsys):
    """hybrid 模式下全部模擬（例如 fork PR 沒有 secrets）：::warning::；fail-on: inconclusive 讓 job 失敗，不再重複 INCONCLUSIVE 警告。
    Everything simulated in hybrid mode (e.g. a fork PR without secrets): a ::warning::; fail-on: inconclusive fails
    the job, without the INCONCLUSIVE warning on top."""
    code, _, _ = _run_runner(monkeypatch, tmp_path, 3, {"execution_mode": "hybrid", "all_simulated": True}, "inconclusive")
    assert code == 1
    warnings = [line for line in capsys.readouterr().out.splitlines() if line.startswith("::warning::")]
    assert len(warnings) == 1 and "every model call was simulated" in warnings[0] and "fork" in warnings[0]


def test_runner_does_not_warn_about_simulation_in_mock_mode(monkeypatch, tmp_path, capsys):
    """mock 模式本來就全部模擬，不發出模擬警告 ／ Mock mode is all simulated by design: no simulation warning."""
    code, _, _ = _run_runner(monkeypatch, tmp_path, 0, {"execution_mode": "mock", "all_simulated": True})
    assert code == 0 and "::warning::" not in capsys.readouterr().out


def test_runner_warns_when_the_tests_ran_in_the_local_subprocess_sandbox(monkeypatch, tmp_path, capsys):
    """local_subprocess 不是隔離邊界：Action 跑的是 PR 的程式碼，所以發出 ::warning::（#183 第 23 項）。
    local_subprocess is not an isolation boundary: the Action runs a PR's code, so it emits a ::warning:: (#183
    item 23)."""
    summary = {"execution_mode": "hybrid", "all_simulated": False, "sandbox_provider": "local_subprocess"}
    code, _, _ = _run_runner(monkeypatch, tmp_path, 0, summary)
    assert code == 0
    warnings = [line for line in capsys.readouterr().out.splitlines() if line.startswith("::warning::")]
    assert len(warnings) == 1 and "not an isolation boundary" in warnings[0] and "sandbox_provider: docker" in warnings[0]


def test_runner_does_not_warn_about_the_docker_sandbox(monkeypatch, tmp_path, capsys):
    summary = {"execution_mode": "hybrid", "all_simulated": False, "sandbox_provider": "docker"}
    code, _, _ = _run_runner(monkeypatch, tmp_path, 0, summary)
    assert code == 0 and "::warning::" not in capsys.readouterr().out


def test_runner_reports_a_harness_error_with_its_exit_code(monkeypatch, tmp_path, capsys):
    """exit 4／5：verdict=ERROR、::error::，並以原 exit code 結束（沒有摘要也不會當掉）。
    Exit 4 / 5: verdict=ERROR, an ::error::, and the original exit code (no summary does not crash it)."""
    code, outputs, _ = _run_runner(monkeypatch, tmp_path, 5, None)
    assert code == 5 and outputs == "verdict=ERROR\nexit-code=5\nreport=\nsarif=\n"
    assert "::error::VibeHarness-MAS could not complete the audit (exit 5)" in capsys.readouterr().out


def test_runner_refuses_an_unknown_fail_on_without_running(monkeypatch, tmp_path, capsys):
    """未知的 fail-on：exit 5，不執行稽核 ／ An unknown fail-on exits 5 without running the audit."""
    monkeypatch.setenv("VH_FAIL_ON", "sometimes")
    monkeypatch.setattr(action_runner, "run_cli", lambda argv: pytest.fail("the audit must not run"))
    assert action_runner.main([]) == 5
    assert "unknown fail-on value 'sometimes'" in capsys.readouterr().out


def test_run_cli_returns_the_cli_exit_code(monkeypatch):
    """run_cli 在同一個行程內呼叫 cli.main，回傳 SystemExit 的碼並還原 sys.argv。
    run_cli calls cli.main in-process, returns the SystemExit code and restores sys.argv."""
    seen = {}

    def fake_main():
        seen["argv"] = list(sys.argv)
        sys.exit(2)

    monkeypatch.setattr(cli, "main", fake_main)
    before = list(sys.argv)
    assert action_runner.run_cli(["-m", "mock"]) == 2
    assert seen["argv"] == ["vibeharness", "-m", "mock"] and sys.argv == before


# --- 2. 模擬：exec 之後，產生的測試從父行程讀不到金鑰 -----------------------------------------------------
# --- 2. Simulation: after exec, a generated test cannot read the keys from its parent ------------------------

_PROBE = r"""
import os, sys
sys.path[:] = [p for p in sys.path if p]
from vibeharness.core.sandbox import LocalSubprocessSandbox
test = '''
import os

def _environ(pid):
    try:
        with open(f"/proc/{pid}/environ", "rb") as f:
            return f.read()
    except OSError:
        return b""

def _ppid(pid):
    with open(f"/proc/{pid}/stat") as f:
        return int(f.read().rsplit(")", 1)[1].split()[1])

def test_probe():
    parent = os.getppid()
    leaked = [pid for pid in (parent, _ppid(parent)) if b"VH_PROBE_SECRET=s3cr3t" in _environ(pid)]
    # pytest 擷取通過的測試的 print，所以以失敗訊息回報（輸出也會引用這行原始碼，所以只回報數字）
    # pytest captures a passing test's print, so report via the failure message (the output quotes this source line
    # too, so only a number is reported)
    assert False, f"LEAKS={len(leaked)}"
'''
run = LocalSubprocessSandbox(60).execute_pytest_files({"test_exec.py": test})
out = run.stdout
print("CLEAN" if "LEAKS=0" in out else ("LEAKED" if "LEAKS=" in out.replace("LEAKS={", "") else "BROKEN " + out + run.stderr))
"""


@pytest.mark.skipif(not sys.platform.startswith("linux") or shutil.which("bash") is None, reason="Linux /proc and bash")
@pytest.mark.parametrize("shell,expected", [
    ('exec "$PY" -c "$PROBE"', "CLEAN"),
    # 對照組：bash 仍是父行程（後面還有指令，所以不會被隱式 exec），它的 environ 帶著金鑰
    # Control: bash stays the parent (a command follows, so there is no implicit exec), and its environ holds the key
    ('"$PY" -c "$PROBE"; true', "LEAKED"),
])
def test_exec_leaves_no_secret_in_a_readable_parent_environ(tmp_path, shell, expected):
    """模擬 action 的 audit step：金鑰只在 bash 的環境裡。exec 之後，本機沙盒裡的測試從父行程（不可 dump 的 harness）與
    祖父行程都讀不到它；沒有 exec 時，bash 祖父行程的 environ 會洩漏金鑰。
    Simulates the action's audit step: the key is only in bash's environment. After exec, a test in the local sandbox
    can read it from neither its parent (the non-dumpable harness) nor its grandparent; without exec, the bash
    grandparent's environ leaks the key."""
    env = {k: v for k, v in os.environ.items() if k != "VIBEHARNESS_KEEP_DUMPABLE"}
    env.update(VH_PROBE_SECRET="s3cr3t", PY=sys.executable, PROBE=_PROBE, PYTHONPATH=REPO_ROOT)
    out = subprocess.run([shutil.which("bash"), "-c", shell], cwd=tmp_path, capture_output=True, text=True,
                         encoding="utf-8", env=env, timeout=120)
    assert out.stdout.strip().splitlines()[-1] == expected, out.stdout + out.stderr


@pytest.mark.parametrize("flags", [("--output", "--summary-json"), ("--output", "--sarif"), ("--summary-json", "--sarif")])
def test_output_collision_fails_before_audit(tmp_path, monkeypatch, capsys, flags):
    path = tmp_path / "report"
    path.write_text("previous report", encoding="utf-8")
    monkeypatch.setattr(cli, "VibeHarnessCommander", lambda **kw: pytest.fail("audit started"))
    rc = _run_cli(monkeypatch, "--target", str(tmp_path), flags[0], str(path), flags[1], str(path))
    assert rc == 5
    error = capsys.readouterr().err
    assert all(flag in error for flag in flags)
    assert path.read_text(encoding="utf-8") == "previous report"


@pytest.mark.parametrize("alias_type", ["hardlink", "directory-symlink"])
def test_output_collision_resolves_filesystem_aliases(tmp_path, monkeypatch, alias_type):
    path = tmp_path / "report"
    alias = tmp_path / "alias"
    try:
        if alias_type == "hardlink":
            path.touch()
            alias.hardlink_to(path)
        else:
            alias.symlink_to(tmp_path, target_is_directory=True)
            alias = alias / "report"
    except OSError as exc:
        pytest.skip(str(exc))
    monkeypatch.setattr(cli, "VibeHarnessCommander", lambda **kw: pytest.fail("audit started"))
    assert _run_cli(monkeypatch, "--target", str(tmp_path), "--output", str(path), "--sarif", str(alias)) == 5


def test_new_output_names_on_a_case_insensitive_volume(tmp_path, monkeypatch):
    from vibeharness.core.settings import check_output_paths

    stat = os.stat

    def case_insensitive_stat(path, *args, **kwargs):
        try:
            return stat(path, *args, **kwargs)
        except FileNotFoundError:
            parent, name = os.path.split(os.fspath(path))
            for entry in os.listdir(parent):
                if entry.casefold() == name.casefold():
                    return stat(os.path.join(parent, entry), *args, **kwargs)
            raise

    with monkeypatch.context() as patch:
        patch.setattr(os, "stat", case_insensitive_stat)
        with pytest.raises(ValueError, match="same output file"):
            check_output_paths(str(tmp_path / "Report.json"), str(tmp_path / "report.json"))
    assert list(tmp_path.iterdir()) == []


def test_new_output_names_follow_the_volume_case_rules(tmp_path):
    from vibeharness.core.settings import check_output_paths

    (tmp_path / "Control").touch()
    paths = (str(tmp_path / "Report.json"), str(tmp_path / "report.json"))
    if (tmp_path / "control").exists():
        with pytest.raises(ValueError, match="same output file"):
            check_output_paths(*paths)
    else:
        check_output_paths(*paths)
    assert [path.name for path in tmp_path.iterdir()] == ["Control"]


def test_action_output_collision_preserves_existing_summary_before_cleanup(tmp_path, monkeypatch, capsys):
    summary_dir = tmp_path / "run-summary"
    summary_dir.mkdir()
    summary = summary_dir / "summary.json"
    previous = b'{"verdict":"NEEDS_FIXES"}\r\n'
    summary.write_bytes(previous)
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("VH_OUTPUT", str(summary))
    monkeypatch.setenv("VH_SARIF", "")
    monkeypatch.setenv("VH_FAIL_ON", "needs-fixes")
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "action-output"))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "step-summary"))
    monkeypatch.setattr(action_runner.tempfile, "mkdtemp", lambda *a, **k: str(summary_dir))
    monkeypatch.setattr(action_runner, "run_cli", lambda argv: pytest.fail("audit started after collision"))

    assert action_runner.main(["--target", str(tmp_path), "--output", str(summary)]) == 5
    assert summary.read_bytes() == previous
    assert "--output and --summary-json refer to the same output file" in capsys.readouterr().out


@pytest.mark.parametrize("verdict", [None, "INCONCLUSIVE"])
def test_strict_action_rejects_missing_or_conflicting_verdict(monkeypatch, tmp_path, verdict):
    code, _, _ = _run_runner(monkeypatch, tmp_path, 0, {"verdict": verdict}, "inconclusive")
    assert code == 5


def test_hybrid_reask_failure_reports_all_final_outputs_as_simulated(fake_live, monkeypatch, tmp_path):
    """重新詢問失敗後改用模擬，兩份報告都只以最終輸出判斷模擬範圍。
    After a failed re-ask falls back to simulation, both reports count only final outputs for simulation scope."""
    from config_files import load_config, write_config

    failures = []

    def respond(system, user):
        if "Your previous answer could not be used (" in user:
            failures.append(True)
            raise RuntimeError("offline re-ask failed")
        return "not json"

    fake = fake_live(respond)
    cfg = load_config()
    cfg["global"].update(max_retries=0, retry_invalid_output=1, mutation_testing=False)
    target, report, summary = tmp_path / "app.py", tmp_path / "report.md", tmp_path / "summary.json"
    target.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    code = _run_cli(monkeypatch, "-m", "hybrid", "-t", str(target), "-o", str(report),
                    "--config", write_config(tmp_path, cfg), "--summary-json", str(summary))
    data = json.loads(summary.read_text(encoding="utf-8"))
    md = report.read_text(encoding="utf-8")
    assert 0 < len(failures) < len(fake.calls)
    assert "unusable, re-asked" in md
    assert data["exit_code"] == code and data["verdict"] == Verdict.from_exit_code(code)
    assert data["all_simulated"] is True
    assert data["model_calls"]["total"] == data["model_calls"]["simulated"] > 0
    assert "SIMULATED RESULTS — ALL agent outputs" in md


def test_offline_labeled_rule_hits_agree_across_reports_and_baseline(tmp_path, monkeypatch):
    """四組正反例按規則及行號核對。基準線只涵蓋第一筆，新增命中仍須阻擋。
    Score four labeled pairs by rule and line. Only the first hit is known, so new hits must still block."""
    import re

    pairs = [
        ("VH-AI-001", "AutoModel.from_pretrained('acme/m', revision='abc', trust_remote_code=True)",
         "AutoModel.from_pretrained('acme/m', revision='abc', trust_remote_code=False)"),
        ("VH-AI-002", "torch.load('w.pt')", "torch.load('w.pt', weights_only=True)"),
        ("VH-AI-003", "np.load('v.npy', allow_pickle=True)", "np.load('v.npy', allow_pickle=False)"),
        ("VH-AI-004", "AutoModel.from_pretrained('acme/n')", "AutoModel.from_pretrained('./local')"),
    ]
    lines = ["import torch", "import numpy as np", "from transformers import AutoModel", "def example():"]
    positives, negatives = set(), set()
    for rule, hit, control in pairs:
        lines.append("    " + hit)
        positives.add((rule, len(lines)))
        lines.append("    " + control)
        negatives.add((rule, len(lines)))

    target = tmp_path / "cases.py"
    baseline, report, markdown = (tmp_path / name for name in ("base.json", "audit.json", "audit.md"))
    summary, sarif = tmp_path / "summary.json", tmp_path / "audit.sarif"
    args = ["-m", "mock", "-t", str(target), "--config", DEFAULT_CONFIG_PATH]
    target.write_text("\n".join(lines[:6]) + "\n", encoding="utf-8")
    assert _run_cli(monkeypatch, *args, "--format", "json", "-o", str(baseline)) == 1
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    args.extend(["--baseline", str(baseline)])
    assert _run_cli(monkeypatch, *args, "--format", "json", "-o", str(report),
                    "--summary-json", str(summary), "--sarif", str(sarif)) == 1
    assert _run_cli(monkeypatch, *args, "--format", "md", "-o", str(markdown)) == 1

    audit = json.loads(report.read_text(encoding="utf-8"))["summary"]
    data = json.loads(summary.read_text(encoding="utf-8"))
    run = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]
    md = markdown.read_text(encoding="utf-8")
    assert audit["overall_status"] == data["verdict"] == run["properties"]["overall_status"] == "NEEDS_FIXES"
    assert data["exit_code"] == 1 and data["all_simulated"] and not data["model_calls"]["live"]
    assert "Overall Status" in md and "`NEEDS_FIXES`" in md
    assert audit["new_blocking_rule_hits"] == 1
    assert [(item["kind"], item["id"]) for item in audit["baseline_suppressed"]] == [
        ("static", "VH-AI-001@cases.py:5")
    ]

    hits = [(f["rule_id"], f["line_number"]) for f in audit["static_findings"]]
    locations = [(r["ruleId"].removeprefix("vibeharness/"),
                  r["locations"][0]["physicalLocation"]["region"]["startLine"]) for r in run["results"]]
    table = [(rule, int(line)) for rule, line in re.findall(r"^\| `(VH-AI-\d+)` .*?cases\.py:(\d+)", md, re.M)]
    for channel, observed in (("JSON", hits), ("SARIF", locations), ("Markdown", table)):
        actual = set(observed)
        print(channel, "TP", len(actual & positives), "TN", len(negatives - actual),
              "FP", len(actual - positives), "FN", len(positives - actual))
        assert len(observed) == len(actual)
        assert not actual & negatives
        assert actual == positives, {"false_positives": actual - positives, "false_negatives": positives - actual}


def test_usage_and_provenance_include_retries_but_cache_replay_is_free(tmp_path, monkeypatch, fake_live):
    """中間嘗試也有用量和費用，邏輯呼叫只算一次，快取重播不再計費。
    Retries consume tokens and cost money, count once per logical call, and incur no cost on cache replay."""
    from types import SimpleNamespace

    from clean_live import CLEAN_TARGET, respond
    from config_files import load_config, write_config

    target = tmp_path / "target"
    target.mkdir()
    for name, text in CLEAN_TARGET.items():
        (target / name).write_text(text, encoding="utf-8")
    cfg = load_config()
    cfg["global"].update(mutation_testing=False, retry_invalid_output=1)
    for model in cfg["models"].values():
        model.update(price_per_million_input=1, price_per_million_output=2)

    def answer(system, user):
        if "white-box AI code auditor" in system and "(Claude)" in system and "Your previous answer" not in user:
            return "not json"
        return respond(system, user)

    fake = fake_live(answer)
    complete = fake.completion

    def metered(**kwargs):
        response = complete(**kwargs)
        response.usage = SimpleNamespace(prompt_tokens=100, completion_tokens=20,
                                         completion_tokens_details=SimpleNamespace(reasoning_tokens=5))
        return response

    monkeypatch.setattr(fake, "completion", metered)
    report, summary = tmp_path / "report.json", tmp_path / "summary.json"
    args = ["-m", "live", "-t", str(target), "--config", write_config(tmp_path, cfg), "--cache-dir",
            str(tmp_path / "cache"), "--summary-json", str(summary), "--format", "json", "-o", str(report)]
    assert _run_cli(monkeypatch, *args) == 0
    audit = json.loads(report.read_text(encoding="utf-8"))["summary"]
    attempts = len(fake.calls)
    assert sum(c["mode"] == "retried" for c in audit["agent_calls"]) == 1
    assert len(audit["agent_calls"]) == attempts
    assert json.loads(summary.read_text(encoding="utf-8"))["model_calls"]["total"] == attempts - 1
    assert audit["actual_prompt_tokens"] == 100 * attempts
    assert audit["actual_completion_tokens"] == 20 * attempts
    assert audit["actual_reasoning_tokens"] == 5 * attempts
    assert audit["actual_cost_usd"] == pytest.approx(0.00014 * attempts)

    assert _run_cli(monkeypatch, *args, "--cache-only") == 0
    replay = json.loads(report.read_text(encoding="utf-8"))["summary"]
    assert len(fake.calls) == attempts
    assert len(replay["agent_calls"]) == attempts - 1 and all(c["cached"] for c in replay["agent_calls"])
    assert replay["actual_prompt_tokens"] == replay["actual_completion_tokens"] == replay["actual_reasoning_tokens"] == 0
    assert replay["actual_cost_usd"] is None


@pytest.mark.parametrize("policy", [p for p in action_runner.FAIL_ON_VALUES if p != "inconclusive"])
def test_action_rejects_contradictory_verdict_like_strict_policy(monkeypatch, tmp_path, policy):
    """摘要與結束碼矛盾時，各政策須與嚴格政策回報相同錯誤，且不登記報告。
    Contradictory verdicts must produce the same error and empty report paths as the strict policy."""
    summary = {"verdict": "BLOCKED_CRITICAL_RISK"}
    strict, other = tmp_path / "strict", tmp_path / policy
    strict.mkdir()
    other.mkdir()
    code, outputs, step = _run_runner(monkeypatch, strict, 0, summary, "inconclusive")
    assert code == 5
    assert outputs.splitlines() == ["verdict=ERROR", "exit-code=5", "report=", "sarif="]
    assert "ERROR (exit 5)" in step
    assert _run_runner(monkeypatch, other, 0, summary, policy) == (code, outputs, step)


def test_sarif_uses_only_executed_blackbox_failures(tmp_path):
    summary = VibeHarnessSummary(
        overall_status="INCONCLUSIVE", total_whitebox_findings=0, confirmed_whitebox_bugs=0,
        whitebox_tests_passed=0, whitebox_tests_failed=0, total_threats_modeled=1, critical_threats_count=0,
        blackbox_tests_passed=0, blackbox_security_breaches=0,
    )
    debate = MultiModelDebateResult(consensus_summary="", arbitration_applied=True)
    threats = ThreatModelReport(system_description="s", threats=[_threat("THREAT-REAL", False)])
    results = [_breach("BB-1", "THREAT-REAL").model_copy(update={"status": TestStatus.ERROR}),
               _hardening_recommendation("BB-2", "THREAT-REAL").model_copy(update={"status": TestStatus.SKIPPED})]
    sarif = ReportGenerator().generate_sarif_report(summary, debate, threats, [], results, str(tmp_path))
    assert json.loads(sarif)["runs"][0]["results"] == []


def test_one_audit_projects_consistent_json_summary_and_sarif(tmp_path, monkeypatch):
    """用同次離線稽核核對三種輸出。 ／ Compare three projections of a single offline audit."""
    target = tmp_path / "app.py"
    target.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    full, short, sarif = (tmp_path / name for name in ("full.json", "short.json", "results.sarif"))
    rc = _run_cli(monkeypatch, "-m", "mock", "-t", str(target), "--config", DEFAULT_CONFIG_PATH,
                  "--format", "json", "-o", str(full), "--summary-json", str(short), "--sarif", str(sarif))
    audit = json.loads(full.read_text(encoding="utf-8"))["summary"]
    summary = json.loads(short.read_text(encoding="utf-8"))
    run = json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]
    assert summary["exit_code"] == rc
    assert summary["verdict"] == audit["overall_status"] == run["properties"]["overall_status"]
    assert summary["execution_mode"] == audit["run"]["execution_mode"] == "mock"
    assert summary["version"] == audit["run"]["harness_version"]
    assert summary["inconclusive_reasons"] == audit["inconclusive_reasons"]
    assert summary["missing_target_packages"] == audit["missing_target_packages"]
    assert summary["hardening_recommendations"] == audit["blackbox_hardening_recommendations"]
    assert summary["new_hardening_recommendations"] == audit["new_blackbox_hardening_recommendations"]
    assert summary["model_calls"]["simulated"] == len(audit["agent_calls"]) > 0
