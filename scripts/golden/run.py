"""golden diff 的進入點：在一個 revision 與工作目錄上跑同一組情境並比對輸出（#128）。
The golden diff entry point: runs one set of scenarios on a revision and on the working tree and compares the
output (#128)."""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import yaml

if __package__ in (None, ""):
    # 以 `python scripts/golden/run.py` 執行時，讓 `golden` 套件可以匯入
    # When run as `python scripts/golden/run.py`, make the `golden` package importable
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from golden.compare import IMPORT_MARKER, compare  # noqa: E402
from golden.targets import LIVE_TARGET, LIVE_TARGET_CHANGED, MOCK_TARGET  # noqa: E402

# 子行程：從指定的 repo 匯入 vibeharness、記下匯入位置，有 fake 的情境再以它的 profile 裝上這份工具的假 litellm
# （兩邊用同一份），最後以其餘參數執行 CLI
# The child process: imports vibeharness from the given repo, records where it came from, for a scenario with a fake
# installs this tool's fake litellm with that profile (the same one on both sides), then runs the CLI with the
# remaining arguments
_CHILD = """\
import os, sys
repo, marker, golden_parent, fake = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
sys.path.insert(0, repo)
import vibeharness
with open(marker, "w", encoding="utf-8") as f:
    f.write(os.path.dirname(os.path.abspath(vibeharness.__file__)) + "\\n")
if fake:
    sys.path.append(golden_parent)
    from golden.fake_llm import install, verify
    install(fake)
from vibeharness.cli import main
sys.argv = ["vibeharness"] + sys.argv[5:]
try:
    main()
finally:
    # sys.exit 時也執行：沒觸發的注入以 traceback 收場，run_scenarios 會把它當成無法比對
    # Runs on sys.exit too: an injection that never fired ends in a traceback, which run_scenarios treats as a
    # failure to compare
    if fake:
        verify()
"""

# 主控台寬度固定，輸出才不隨終端機而變。子行程以 -I 執行，PYTHON* 環境變數對它無效，UTF-8 改由命令列的 -X utf8 指定
# A fixed console width, so the output does not vary with the terminal. The child runs with -I, which ignores the
# PYTHON* environment variables, so UTF-8 comes from -X utf8 on its command line instead
_ENV = {"COLUMNS": "120"}
# live 模式要求有 API 金鑰；假 litellm 不會用到它們
# Live mode requires API keys; the fake litellm never uses them
_FAKE_KEYS = {var: "golden-fake-key" for var in ("ANTHROPIC_API_KEY", "ZAI_API_KEY", "DEEPSEEK_API_KEY", "GEMINI_API_KEY")}
_GOLDEN_PARENT = str(Path(__file__).resolve().parent.parent)
# 這份工具所在的 repo：工作目錄那一邊，也是 worktree 掛上去的地方
# The repo this tool lives in: the working-tree side, and where the worktree is added
_REPO = str(Path(__file__).resolve().parent.parent.parent)
_TRACEBACK = "Traceback (most recent call last)"


class ScenarioCrashed(RuntimeError):
    """情境的某一步當掉（stderr 有未捕捉例外的 traceback）、沒寫出宣告的輸出檔，或它的設定覆寫套不上這一邊的設定檔。
    A scenario step crashed (an uncaught exception's traceback in its stderr), did not write a declared output, or its
    config overrides do not fit this side's config."""


@dataclass(frozen=True)
class Scenario:
    """一個情境：目標檔案、依序執行的各步驟 CLI 參數（例如 --baseline 要先有一份報告）、要收集的輸出檔、
    要裝上的假 litellm profile（None 是不裝，mock 情境用）、第 2 步起換上的目標檔案（基準線之後目標改了），
    要從子行程環境移除的變數，以及寫進設定檔的覆寫值。
    One scenario: the target files, the CLI arguments of each step in order (--baseline, say, needs a report
    first), the output files to collect, the fake litellm profile to install (None installs none, as mock
    scenarios do), the target files swapped in from step 2 on (the target changed after the baseline), the variables
    to remove from the child's environment, and the overrides written into the config."""

    target: dict[str, str]
    steps: tuple[tuple[str, ...], ...]
    outputs: tuple[str, ...]
    fake: Optional[str] = None
    changed_target: Optional[dict[str, str]] = None
    # 在 os.environ 與假金鑰合併之後才移除：開發者 shell 裡真的金鑰也帶不進去
    # Removed after os.environ and the fake keys are merged, so a real key in the developer's shell cannot get in
    unset_env: tuple[str, ...] = ()
    # 點號路徑 → 值，例如 {"global.max_concurrent_calls": 1}；兩邊都經過同樣的讀寫，設定內容的差異仍然看得到
    # Dotted path -> value, e.g. {"global.max_concurrent_calls": 1}; both sides go through the same load and dump, so
    # a difference in the config's content still shows
    config: Optional[dict[str, Any]] = None


_MOCK = ("-m", "mock")
_LIVE = ("-m", "live")

SCENARIOS = {
    "mock_md": Scenario(MOCK_TARGET, ((*_MOCK, "--format", "md", "-o", "report.md"),), ("report.md",)),
    "mock_json": Scenario(MOCK_TARGET, (
        (*_MOCK, "--format", "json", "-o", "report.json", "--sarif", "report.sarif", "--summary-json", "summary.json"),
    ), ("report.json", "report.sarif", "summary.json")),
    "mock_estimate": Scenario(MOCK_TARGET, ((*_MOCK, "--estimate"),), ()),
    "mock_estimate_json": Scenario(MOCK_TARGET, (
        (*_MOCK, "--estimate", "--format", "json", "-o", "estimate.json"),
    ), ("estimate.json",)),
    "mock_mutation": Scenario(MOCK_TARGET, ((*_MOCK, "--mutation", "--format", "json", "-o", "report.json"),),
                              ("report.json",)),
    "mock_baseline": Scenario(MOCK_TARGET, (
        (*_MOCK, "--format", "json", "-o", "baseline.json"),
        (*_MOCK, "--baseline", "baseline.json", "--format", "json", "-o", "report.json"),
    ), ("baseline.json", "report.json")),
    "live_json": Scenario(LIVE_TARGET, (
        (*_LIVE, "--format", "json", "-o", "report.json", "--sarif", "report.sarif"),
    ), ("report.json", "report.sarif"), fake="standard"),
    "live_md": Scenario(LIVE_TARGET, ((*_LIVE, "--format", "md", "-o", "report.md"),), ("report.md",), fake="standard"),
    "live_baseline_json": Scenario(LIVE_TARGET, (
        (*_LIVE, "--format", "json", "-o", "baseline.json"),
        (*_LIVE, "--baseline", "baseline.json", "--format", "json", "-o", "report.json"),
    ), ("baseline.json", "report.json"), fake="standard"),
    "live_baseline_md": Scenario(LIVE_TARGET, (
        (*_LIVE, "--format", "json", "-o", "baseline.json"),
        (*_LIVE, "--baseline", "baseline.json", "--format", "md", "-o", "report.md"),
    ), ("baseline.json", "report.md"), fake="standard"),
    "live_baseline_changed": Scenario(LIVE_TARGET, (
        (*_LIVE, "--format", "json", "-o", "baseline.json"),
        (*_LIVE, "--baseline", "baseline.json", "--format", "json", "-o", "report.json", "--sarif", "report.sarif"),
    ), ("baseline.json", "report.json", "report.sarif"), fake="standard", changed_target=LIVE_TARGET_CHANGED),
    "hybrid_missing_key": Scenario(LIVE_TARGET, (("-m", "hybrid", "--format", "json", "-o", "report.json"),),
                                   ("report.json",), fake="standard", unset_env=("GEMINI_API_KEY",)),
    "primary_down": Scenario(LIVE_TARGET, ((*_LIVE, "--format", "json", "-o", "report.json"),), ("report.json",),
                             fake="primary_down"),
    # 呼叫一次一個：哪幾次拿到預算才每次相同（並行時，最後一次預算由先完成的驗證者搶到）
    # One call at a time, so the same calls get the budget on every run (concurrently, the last unit of budget goes to
    # whichever verifier finishes first)
    "budget": Scenario(LIVE_TARGET, (("-m", "hybrid", "--max-model-calls", "5", "--format", "json", "-o", "report.json"),),
                       ("report.json",), fake="standard", config={"global.max_concurrent_calls": 1}),
    # 兩步共用工作目錄：提示詞帶著路徑，換目錄快取鍵就不同
    # Both steps share the working directory: prompts carry paths, so another directory gives other cache keys
    "live_cache": Scenario(LIVE_TARGET, (
        (*_LIVE, "--cache-dir", "cache", "--format", "json", "-o", "fill.json"),
        (*_LIVE, "--cache-dir", "cache", "--cache-only", "--format", "json", "-o", "replay.json"),
    ), ("fill.json", "replay.json"), fake="standard"),
    "invalid_output": Scenario(LIVE_TARGET, ((*_LIVE, "--format", "json", "-o", "report.json"),), ("report.json",),
                               fake="invalid_output"),
    "crash": Scenario(LIVE_TARGET, ((*_LIVE, "--format", "json", "-o", "report.json"),), ("report.json",),
                      fake="crash"),
}


def run_scenarios(repo, out, work, names: Optional[list[str]] = None) -> None:
    """在子行程裡以 repo 的 vibeharness 跑各情境，結果寫到 out/<情境>/；work 是兩邊共用的工作目錄。
    某一步當掉或宣告的報告缺漏、無法使用時丟出 ScenarioCrashed（已寫出的輸出留在 out）。
    Runs each scenario with repo's vibeharness in a child process and writes the results to out/<scenario>/; work is
    the working directory both sides share. Raises ScenarioCrashed when a step crashes or a declared report is
    missing or unusable (the output written so far stays in out)."""
    repo = os.path.abspath(repo)
    # work 根目錄會成為子行程的 HOME／USERPROFILE 與 git 的 GIT_CEILING_DIRECTORIES，而 git 默默忽略相對路徑的上限：
    # 先轉成絕對路徑
    # The work root becomes the child's HOME / USERPROFILE and git's GIT_CEILING_DIRECTORIES, and git silently ignores
    # a relative ceiling: make it absolute first
    work = Path(os.path.abspath(work))
    for name in names or list(SCENARIOS):
        _run(repo, name, SCENARIOS[name], Path(out) / name, work / name, work)


def _run(repo: str, name: str, scenario: Scenario, out: Path, work: Path, home: Path) -> None:
    """在全新的 work 裡寫出目標與設定、依序跑每一步，把輸出收進 out（第 N 步的主控台輸出是 stepN.*）；子行程以 home
    （兩邊共用的 work 根目錄）當家目錄，也當 git 往上找版本庫的上限。
    Writes the target and the config into a fresh work, runs each step in order and collects the output into out
    (step N's console output is stepN.*); the child process has home (the work root both sides share) as its home
    directory and as the ceiling of git's search for a repository."""
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir(parents=True)
    out.mkdir(parents=True, exist_ok=True)
    for rel, content in scenario.target.items():
        (work / rel).write_text(content, encoding="utf-8")
    # 設定檔複製進 work：報告記下的路徑兩邊相同，設定內容的改動仍然看得到
    # The config is copied into work: the path the report records is the same on both sides, and a change to its
    # content still shows
    shutil.copyfile(os.path.join(repo, "vibeharness", "config", "agents_config.yaml"), work / "vibeharness.yaml")
    if scenario.config:
        _override(work / "vibeharness.yaml", scenario.config)
    target = next(iter(scenario.target)) if len(scenario.target) == 1 else "."
    env = {**os.environ, **_ENV, **(_FAKE_KEYS if scenario.fake else {})}
    # 子行程的家目錄是兩邊共用的 work 根目錄：SARIF 往上找版本庫到家目錄就停，所以上層目錄的 .git（例如 Codex 的
    # sandbox 短暫建出的 /tmp/.git）不會只讓其中一邊的 uri 變長。POSIX 讀 HOME、Windows 讀 USERPROFILE，兩個都設
    # The child's home is the work root both sides share: the SARIF search for a repository stops at the home
    # directory, so a .git above it (such as the /tmp/.git Codex's sandbox briefly creates) cannot lengthen one
    # side's uris. POSIX reads HOME and Windows USERPROFILE, so both are set
    env["HOME"] = env["USERPROFILE"] = str(home)
    # git 往上找版本庫不看家目錄：上限也設成 work 根目錄，上層真正的版本庫才不會讓報告的 target_git_commit 與
    # target_git_dirty 只在其中一邊有值
    # git's search for a repository ignores the home directory: its ceiling is the work root too, so a real
    # repository above it cannot give target_git_commit and target_git_dirty a value on one side only
    env["GIT_CEILING_DIRECTORIES"] = str(home)
    for var in scenario.unset_env:
        env.pop(var, None)
    exit_codes: dict[str, int] = {}
    for number, args in enumerate(scenario.steps, 1):
        if number == 2 and scenario.changed_target:
            for rel, content in scenario.changed_target.items():
                (work / rel).write_text(content, encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", "-c", _CHILD, repo, str(out / IMPORT_MARKER), _GOLDEN_PARENT, scenario.fake or "",
             "-t", target, "-c", "vibeharness.yaml", *args],
            cwd=work, env=env, capture_output=True,
            text=True, encoding="utf-8",
        )
        (out / f"step{number}.stdout").write_text(proc.stdout, encoding="utf-8")
        (out / f"step{number}.stderr").write_text(proc.stderr, encoding="utf-8")
        (out / f"step{number}.exit_code").write_text(f"{proc.returncode}\n", encoding="utf-8")
        # 結束碼不能拿來判斷當掉：mock 的 1、2、3 本來就是判定結果。兩邊以同樣方式當掉時輸出相同，卻不代表行為不變
        # The exit code cannot tell a crash: mock's 1, 2 and 3 are Verdicts. Two sides crashing the same way give the
        # same output, which does not mean the behaviour is unchanged
        if _TRACEBACK in proc.stderr:
            raise ScenarioCrashed(f"{name} step {number} crashed; see {out / f'step{number}.stderr'}")
        # 基準與當前報告可有不同判定。 ／ The baseline and current report can have different verdicts.
        for flag in ("-o", "--summary-json", "--sarif"):
            if flag in args:
                exit_codes[args[args.index(flag) + 1]] = proc.returncode
    _collect_reports(name, scenario, work, out, exit_codes)


def _collect_reports(name: str, scenario: Scenario, work: Path, out: Path, exit_codes: dict[str, int]) -> None:
    """先保留所有報告的原始內容，再驗證，讓失敗時仍能檢查其他檔案。
    Preserve all original reports before validation so siblings remain available for diagnosis."""
    missing = []
    for rel in scenario.outputs:
        if (work / rel).is_file():
            shutil.copyfile(work / rel, out / rel)
        else:
            missing.append(rel)
    if missing:
        raise ScenarioCrashed(f"{name} wrote no {', '.join(missing)}; see the stepN.stderr files in {out}")
    reports: dict[str, Any] = {}
    for rel in scenario.outputs:
        path = out / rel
        try:
            text = path.read_text(encoding="utf-8")
            if path.suffix in (".json", ".sarif"):
                reports[rel] = json.loads(text)
                valid = _usable_report(path, exit_codes.get(rel), reports[rel])
            else:
                valid = bool(text.strip())
        except (ValueError, RecursionError) as exc:
            raise ScenarioCrashed(f"{name}: 報告解析失敗 ／ Cannot parse report: {path}") from exc
        if not valid:
            raise ScenarioCrashed(f"{name}: 報告空白或結構不符 ／ Blank or malformed report: {path}")

    if "summary.json" in reports and "report.json" in reports:
        if not _counts_agree(reports["summary.json"], reports["report.json"]["summary"]):
            raise ScenarioCrashed(f"{name}: 摘要計數不符 ／ Inconsistent counters in summary.json and report.json")


def _counts_agree(summary: dict, report: dict) -> bool:
    """舊報告可省略統計。重試只供追溯，快取命中另計。
    Older reports can omit counts. Retries are provenance only and cache hits overlap outcomes."""
    if "model_calls" not in summary:
        return True
    counts = summary["model_calls"]
    modes = ("live", "simulated", "invalid")
    if not isinstance(counts, dict) or any(
        type(counts.get(k)) is not int or counts[k] < 0 for k in ("total", "cached", *modes)
    ):
        return False
    total = counts["total"]
    if total != sum(counts[k] for k in modes) or counts["cached"] > total:
        return False
    if "all_simulated" in summary and summary["all_simulated"] is not (total > 0 and total == counts["simulated"]):
        return False
    if "agent_calls" not in report:
        return True
    calls = report["agent_calls"]
    if not isinstance(calls, list) or not all(isinstance(c, dict) for c in calls):
        return False
    final = [c for c in calls if c.get("mode") != "retried"]
    return (len(final) == total
            and counts["cached"] == sum(c.get("cached") is True for c in final)
            and all(counts[k] == sum(c.get("mode") == k for c in final) for k in modes))


# 不匯入任一受測版本。 ／ Keep the comparator independent of both revisions.
_VERDICT_CODES = {"READY_TO_SHIP": 0, "NEEDS_FIXES": 1, "BLOCKED_CRITICAL_RISK": 2, "INCONCLUSIVE": 3}


def _usable_report(path: Path, rc: Optional[int], payload: Any) -> bool:
    """僅檢查比對所需的基本結構，不匯入任一版本的模型。
    Check minimum report structure without importing either revision's models."""
    if not isinstance(payload, dict):
        return False
    if path.suffix == ".sarif":
        runs = payload.get("runs")
        if not isinstance(runs, list) or not runs:
            return False
        for run in runs:
            if not isinstance(run, dict) or not isinstance(run.get("results"), list):
                return False
            invocations = run.get("invocations", [])
            if not isinstance(invocations, list):
                return False
            for entry in (run, *invocations):
                props = entry.get("properties", {}) if isinstance(entry, dict) else None
                if not isinstance(props, dict):
                    return False
                if "overall_status" in props and not _matches_exit(props["overall_status"], rc):
                    return False
        return True
    if path.name == "estimate.json":
        return type(payload.get("files_analyzed")) is int
    if rc is None or payload.get("partial", False) is not False:
        return False
    if path.name == "summary.json":
        verdict = payload.get("verdict")
        if "exit_code" in payload and (type(payload["exit_code"]) is not int or payload["exit_code"] != rc):
            return False
    else:
        summary = payload.get("summary")
        verdict = summary.get("overall_status") if isinstance(summary, dict) else None
    return _matches_exit(verdict, rc)


def _matches_exit(verdict: Any, rc: Optional[int]) -> bool:
    return rc is not None and isinstance(verdict, str) and _VERDICT_CODES.get(verdict) == rc


def _override(path: Path, overrides: dict[str, Any]) -> None:
    """把點號路徑的覆寫值寫進 YAML 設定檔。路徑上的每一層、包括最後的鍵，都必須已經存在：vibeharness 不會拒絕
    不認得的鍵，悄悄新增的鍵沒人讀，覆寫就失效了，所以兩邊的設定形狀不同時丟出 ScenarioCrashed。
    Writes dotted-path overrides into a YAML config. Every level of the path, the final key included, must already
    exist: vibeharness does not reject an unknown key, so a quietly added one is read by nothing and the override is
    lost; a config whose shape differs on one side raises ScenarioCrashed."""
    config = yaml.safe_load(path.read_text(encoding="utf-8"))
    for dotted, value in overrides.items():
        node = config
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                raise ScenarioCrashed(f"config override {dotted!r} does not fit {path}: no {part!r}")
            parent, node = node, node[part]
        parent[part] = value
    path.write_text(yaml.safe_dump(config, sort_keys=False, allow_unicode=True), encoding="utf-8")


def main(argv: Optional[list[str]] = None, repo: str = _REPO) -> int:
    """把 --against 的 revision 掛成 detached worktree，兩邊跑同一組情境並印出差異摘要。
    結束碼：0 沒有差異、1 有差異、2 無法比對（git 失敗、某一邊的情境步驟丟出 traceback 或沒寫出宣告的輸出檔、參數錯誤，
    或這份工具本身出錯）。worktree 與輸出一律移除，只有 --keep 留下輸出。
    Adds the --against revision as a detached worktree, runs the same scenarios on both sides and prints a summary of
    the differences. Exit code: 0 no differences, 1 differences, 2 could not compare (git failed, a scenario step on
    either side printed a traceback or wrote no declared output, a bad argument, or this tool itself failed). The
    worktree and the outputs are always removed; only --keep keeps the outputs."""
    parser = argparse.ArgumentParser(prog="python scripts/golden/run.py", description=main.__doc__)
    parser.add_argument("--against", required=True, metavar="REV", help="the revision to compare the working tree with")
    parser.add_argument("--keep", metavar="DIR", help="keep both sides' outputs in DIR (base/ and head/)")
    parser.add_argument("scenarios", nargs="*", metavar="SCENARIO",
                        help="the scenarios to run (default: all): " + ", ".join(SCENARIOS))
    args = parser.parse_args(argv)
    unknown = [name for name in args.scenarios if name not in SCENARIOS]
    if unknown:
        parser.error("unknown scenario(s): " + ", ".join(unknown))
    names = args.scenarios or None
    # Python 3.11 在 `TMPDIR=.` 時 mkdtemp 回傳相對路徑（其他相對值它都轉成絕對路徑），而 git worktree add 在 repo 裡
    # 執行：先轉成絕對路徑，兩邊才指到同一個地方
    # With `TMPDIR=.` Python 3.11's mkdtemp returns a relative path (it makes every other relative value absolute), and
    # git worktree add runs in the repo: make it absolute first, so both point at the same place
    scratch = Path(tempfile.mkdtemp(prefix="vh_golden_")).resolve()
    worktree = scratch / "base"
    # 情境步驟在另一個工作目錄執行：相對的 --keep 要先轉成絕對路徑，才會落在呼叫時的目前目錄底下（#147）
    # Scenario steps run in another working directory: a relative --keep is made absolute first, so it lands under
    # the directory the tool was called from (#147)
    out = Path(args.keep).resolve() if args.keep else scratch / "out"
    # --keep 指到先前用過的目錄時，舊的輸出不能混進這次的比對
    # When --keep points at a directory used before, its old outputs must not mix into this comparison
    for side in ("base", "head"):
        shutil.rmtree(out / side, ignore_errors=True)
    try:
        # worktree add 會跑 post-checkout：hook 指到一個空目錄，開發者的 hook 失敗也不會讓比對失敗（#158）
        # worktree add runs post-checkout: hooks point at an empty directory, so a failing hook of the developer's
        # cannot fail the comparison (#158)
        no_hooks = scratch / "no-hooks"
        no_hooks.mkdir()
        subprocess.run(["git", "-c", f"core.hooksPath={no_hooks.as_posix()}", "worktree", "add", "--detach",
                        str(worktree), args.against], cwd=repo, check=True, capture_output=True, text=True)
        # 兩邊用同一個工作目錄：報告裡的目標與設定路徑才相同
        # Both sides use the same working directory, so the target and config paths in the reports are the same
        run_scenarios(worktree, out / "base", scratch / "work", names)
        run_scenarios(repo, out / "head", scratch / "work", names)
        summary = compare(out / "base", out / "head")
    except Exception as exc:
        # git 的錯誤訊息在它的 stderr 裡；當掉的情境已經指向它的 stderr 檔；其他例外是這份工具的錯，印出 traceback
        # git's error message is in its stderr; a crashed scenario already points at its stderr file; any other
        # exception is this tool's fault and prints its traceback
        if isinstance(exc, subprocess.CalledProcessError):
            detail = exc.stderr
        elif isinstance(exc, ScenarioCrashed):
            detail = ""
        else:
            detail = traceback.format_exc()
        print(f"golden diff could not compare: {exc}\n{detail}", file=sys.stderr)
        return 2
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(worktree)], cwd=repo, capture_output=True)
        subprocess.run(["git", "worktree", "prune"], cwd=repo, capture_output=True)
        shutil.rmtree(scratch, ignore_errors=True)
    print(f"{summary.lines} differing line(s), {len(summary.distinct)} distinct")
    for count, line in summary.distinct:
        print(f"{count:>5}  {line}")
    return 1 if summary.lines else 0


if __name__ == "__main__":
    sys.exit(main())
