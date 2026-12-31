"""建置、CI 與打包設定的回歸測試：釘 SHA 的 Actions、workflow 輸入不內插進腳本、沙盒映像的 digest 與雜湊、
帶雜湊的鎖定檔、sdist 內容，以及各處版本範圍的一致性。
Regression tests for the build, CI and packaging setup: SHA-pinned Actions, workflow inputs never interpolated
into scripts, sandbox image digests and hashes, the hashed locks, the sdist contents, and consistent version
ranges everywhere."""
import importlib.util
import os
import re
import tarfile

import pytest
import yaml

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = os.path.join(REPO_ROOT, ".github", "workflows")
# sdist 不含 .github：那些檢查在 sdist 裡略過 ／ The sdist does not ship .github: those checks skip there
needs_github = pytest.mark.skipif(not os.path.isdir(WORKFLOWS), reason=".github/ is not shipped in the sdist")

_SHA_PIN_RE = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
# 名稱後面可以有 extras（`coverage[toml]==…`），讀不到就會默默跳過那個套件
# The name may carry extras (`coverage[toml]==…`); a pin not read is a package skipped quietly
_REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)")


def _read(*parts):
    """讀取 repo 內的文字檔。
    Reads a text file inside the repository."""
    with open(os.path.join(REPO_ROOT, *parts), encoding="utf-8") as f:
        return f.read()


def _workflow_files():
    """所有 workflow 檔與 action.yml 的路徑（沒有 .github 時只有 action.yml）。
    Paths of every workflow file plus action.yml (only action.yml when .github is absent)."""
    files = [os.path.join(REPO_ROOT, "action.yml")]
    if os.path.isdir(WORKFLOWS):
        files += sorted(os.path.join(WORKFLOWS, f) for f in os.listdir(WORKFLOWS) if f.endswith((".yml", ".yaml")))
    return files


def _steps(doc):
    """產生 workflow 或複合 action 的每一個 step（含所屬 job 名稱）。
    Yields every step of a workflow or composite action (with the job it belongs to)."""
    if "runs" in doc:
        for step in doc["runs"].get("steps", []):
            yield "action", step
    for job_name, job in (doc.get("jobs") or {}).items():
        for step in job.get("steps", []) or []:
            yield job_name, step


def _pins(text):
    """解析 requirements 風格檔案的 名稱==版本（名稱正規化為小寫、底線轉連字號）。
    Parses name==version pins of a requirements-style file (names normalized to lower case with dashes)."""
    pins = {}
    for line in text.splitlines():
        m = _REQ_RE.match(line)
        if m:
            pins[re.sub(r"[._]+", "-", m.group(1)).lower()] = m.group(2)
    return pins


def _requirement_blocks(text):
    """把帶雜湊的鎖定檔切成每個需求一段（需求行加上其後的接續行）。
    Splits a hashed lock into one block per requirement (the requirement line plus its continuation lines)."""
    blocks, current = [], None
    for line in text.splitlines():
        if _REQ_RE.match(line):
            current = [line]
            blocks.append(current)
        elif current is not None and line.startswith(" "):
            current.append(line)
        else:
            current = None
    return blocks


# --- Actions 與 workflow -------------------------------------------------------------------------
# --- Actions and workflows -----------------------------------------------------------------------

def test_every_action_is_pinned_to_a_commit_sha_with_a_version_comment():
    """每個 `uses:` 都釘在 40 字元的 SHA，且行尾註解標出版本 tag（本地的 ./ 與 reusable workflow 除外）。
    Every `uses:` is pinned to a 40-character SHA with the version tag in a trailing comment (local ./ refs and
    reusable workflows excepted)."""
    offenders = []
    for path in _workflow_files():
        with open(path, encoding="utf-8") as f:
            lines = list(f)
        for lineno, line in enumerate(lines, 1):
            m = re.match(r"^\s*(?:-\s+)?uses:\s*(\S+)(.*)$", line)
            if not m or m.group(1).startswith("./"):
                continue
            if not _SHA_PIN_RE.match(m.group(1)) or not re.search(r"#\s*v\d", m.group(2)):
                offenders.append(f"{os.path.relpath(path, REPO_ROOT)}:{lineno}: {line.strip()}")
    assert offenders == [], "\n".join(offenders)


def test_pypi_publish_is_not_pinned_to_the_annotated_tag_object():
    """v1.13.0 的 annotated tag 物件 SHA（106e0b0…）不是 commit；釘版必須是它指向的 commit。
    The annotated tag object SHA of v1.13.0 (106e0b0...) is not a commit; the pin must be the commit it points to."""
    for path in _workflow_files():
        with open(path, encoding="utf-8") as f:
            assert "106e0b0b7c337fa67ed433972f777c6357f78598" not in f.read(), path


def test_no_expression_is_interpolated_into_a_run_script():
    """`run:` 本文不得含 `${{ }}`：inputs、ref 等一律經 env 傳入並加引號，避免 shell 注入（有些 step 帶著金鑰）。
    `run:` bodies must not contain `${{ }}`: inputs, refs and the like go through env and are quoted, preventing
    shell injection (some steps hold secrets)."""
    offenders = []
    for path in _workflow_files():
        with open(path, encoding="utf-8") as f:
            doc = yaml.safe_load(f)
        for job, step in _steps(doc):
            if "${{" in str(step.get("run", "")):
                offenders.append(f"{os.path.relpath(path, REPO_ROOT)}:{job}:{step.get('name', step.get('run', '')[:40])}")
    assert offenders == [], "\n".join(offenders)


def test_action_installs_from_its_own_path_with_hash_verified_dependencies():
    """action 從 $GITHUB_ACTION_PATH 安裝（`uses: ./` 也可用），相依套件以 requirements.lock 帶雜湊安裝。
    The action installs from $GITHUB_ACTION_PATH (so `uses: ./` works too), with hash-verified dependencies from
    requirements.lock."""
    action = yaml.safe_load(_read("action.yml"))
    install = next(s for s in action["runs"]["steps"] if s.get("name", "").startswith("Install"))
    script = install["run"]
    assert "git+https://" not in script
    assert '--require-hashes -r "$GITHUB_ACTION_PATH/requirements.lock"' in script
    assert '--no-deps --no-build-isolation "$src"' in script
    assert "exit 5" in script


@needs_github
def test_live_smoke_validates_inputs_and_never_runs_uncapped():
    """live-smoke：inputs 經 env 傳入並驗證；唯一會呼叫模型的執行用正數上限，絕不傳 `--max-model-calls 0`（0 = 不限）；
    JSON 重跑用 `--cache-only` 與同一個 `--cache-dir`，不會再呼叫模型。
    live-smoke: inputs go through env and are validated; the only run that calls models uses the positive cap
    and never passes `--max-model-calls 0` (0 = unlimited); the JSON re-run uses `--cache-only` with the same
    `--cache-dir` and makes no further model calls."""
    doc = yaml.safe_load(_read(".github", "workflows", "live-smoke.yml"))
    step = next(s for s in doc["jobs"]["live"]["steps"] if "-m vibeharness" in str(s.get("run", "")))
    script = step["run"]
    assert {"VH_TARGET", "VH_MODE", "VH_MAX_CALLS"} <= set(step["env"])
    assert not re.search(r"--max-model-calls\s+\"?0\"?\s", script)
    # 只看指令本身：註解裡也會提到這些旗標 ／ Only the commands themselves: the comments mention the flags too
    commands = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
    runs = commands.split("python -I -m vibeharness")[1:]
    assert len(runs) == 2
    first, rerun = runs
    assert '--max-model-calls "$VH_MAX_CALLS"' in first and "--cache-only" not in first
    assert "--cache-only" in rerun and "--format json" in rerun
    # 兩次執行共用同一個快取目錄，且位於 $RUNNER_TEMP 下（絕不放在 $GITHUB_WORKSPACE 內，否則會被 #183 拒絕；#338）
    # Both runs share one cache directory under $RUNNER_TEMP (never inside $GITHUB_WORKSPACE, which #183 rejects; #338)
    cache_dirs = [re.search(r'--cache-dir\s+"?([^"\s]+)"?', chunk).group(1) for chunk in runs]
    assert cache_dirs[0] == cache_dirs[1]
    assert cache_dirs[0].startswith("$RUNNER_TEMP/"), cache_dirs[0]
    assert "live|hybrid)" in script and "^[1-9][0-9]" in script


@needs_github
def test_live_smoke_uses_docker_sandbox_and_isolated_python():
    """live-smoke：在持有供應商金鑰的步驟之前先以雜湊鎖檔安裝套件並建置兩個 Docker 沙盒映像；稽核步驟核對
    VH_TARGET 的 realpath 不逃逸出 checkout，並以 `python -I -m vibeharness --sandbox docker` 執行（#564）。
    live-smoke: installs the package from hash-locked build dependencies and builds both Docker sandbox images before
    the secret-bearing step; the audit step verifies realpath(VH_TARGET) stays inside the checkout and runs both
    invocations with `python -I -m vibeharness --sandbox docker` (#564)."""
    doc = yaml.safe_load(_read(".github", "workflows", "live-smoke.yml"))
    steps = doc["jobs"]["live"]["steps"]
    audit_idx = next(i for i, s in enumerate(steps) if "-m vibeharness" in str(s.get("run", "")))
    prior = steps[:audit_idx]
    prior_run = "\n".join(str(s.get("run", "")) for s in prior)
    assert re.search(r"--require-hashes\b.*-r\s+requirements-build\.txt", prior_run), prior_run
    assert "--no-deps --no-build-isolation ." in prior_run
    assert "-t vibeharness-sandbox:latest -f docker/sandbox.Dockerfile ." in prior_run
    assert "-t vibeharness-sandbox-node:latest -f docker/sandbox-node.Dockerfile ." in prior_run
    # 建置與安裝步驟不得載入任何供應商金鑰 ／ Build and install steps must hold no provider secrets
    assert all("secrets." not in str(s.get("env", "")) for s in prior)
    script = steps[audit_idx]["run"]
    assert "os.path.realpath" in script and "os.path.commonpath" in script
    commands = "\n".join(line for line in script.splitlines() if not line.lstrip().startswith("#"))
    runs = commands.split("python -I -m vibeharness")[1:]
    assert len(runs) == 2
    assert all("--sandbox docker" in chunk for chunk in runs), runs


@needs_github
def test_publish_grants_write_only_to_the_release_job_and_gates_on_tests():
    """publish：預設唯讀，只有 release job 有 contents: write；建置前先跑 tests workflow。
    publish: read-only by default, only the release job has contents: write; the tests workflow runs before the build."""
    doc = yaml.safe_load(_read(".github", "workflows", "publish.yml"))
    assert doc["permissions"] == {"contents": "read"}
    writers = [name for name, job in doc["jobs"].items() if (job.get("permissions") or {}).get("contents") == "write"]
    assert writers == ["release"]
    assert doc["jobs"]["tests"]["uses"] == "./.github/workflows/tests.yml"
    assert set(doc["jobs"]["build"]["needs"]) == {"tests", "images"}
    assert doc["jobs"]["images"]["uses"] == "./.github/workflows/sandbox-scan.yml"
    scan = yaml.safe_load(_read(".github", "workflows", "sandbox-scan.yml"))
    assert "workflow_call" in scan[True]
    tests = yaml.safe_load(_read(".github", "workflows", "tests.yml"))
    # PyYAML 把 `on` 讀成 True ／ PyYAML reads the `on` key as True
    assert "workflow_call" in tests[True]


@needs_github
def test_tests_workflow_triggers_include_a_manual_run():
    """tests workflow 的觸發條件固定為這四個：push 只對 master、所有 PR、publish 的 workflow_call，加上手動的
    workflow_dispatch，讓還沒開 PR 的分支也能在 CI 矩陣（例如 Windows）上跑（#351 的 Windows 失敗要開 PR 才看得到）。
    The tests workflow has exactly these four triggers: push for master only, every PR, publish's workflow_call, and
    a manual workflow_dispatch, so a branch with no PR yet can run on the CI matrix (Windows, say); #351's Windows
    failures only showed once its PR was open."""
    tests = yaml.safe_load(_read(".github", "workflows", "tests.yml"))
    # PyYAML 把 `on` 讀成 True ／ PyYAML reads the `on` key as True
    triggers = tests[True]
    assert isinstance(triggers, dict), f"`on:` is not a mapping: {triggers!r}"
    assert set(triggers) == {"push", "pull_request", "workflow_call", "workflow_dispatch"}, triggers
    assert (triggers["push"] or {}).get("branches") == ["master"], f"push trigger: {triggers['push']!r}"
    assert not triggers["pull_request"], f"pull_request is filtered: {triggers['pull_request']!r}"


@needs_github
def test_the_audit_workflow_runs_the_ci_audit_on_a_schedule_and_by_hand():
    """audit workflow 只在排程與手動時執行（不在 PR 上），唯讀，步驟與 tests.yml 的 audit job 完全相同：新公告的漏洞
    先讓 master 的排程執行變紅，而不是出現在某張不相關的 PR 上（#356 只改 GLOSSARY，卻因 filelock 的新公告失敗）。
    The audit workflow runs only on a schedule and by hand (never on PRs), read-only, with exactly the steps of
    tests.yml's audit job: a newly published advisory turns master's scheduled run red first, instead of showing up on
    an unrelated PR (#356 only changed GLOSSARY and still failed on filelock's new advisories)."""
    doc = yaml.safe_load(_read(".github", "workflows", "audit.yml"))
    # PyYAML 把 `on` 讀成 True ／ PyYAML reads the `on` key as True
    triggers = doc[True]
    assert isinstance(triggers, dict), f"`on:` is not a mapping: {triggers!r}"
    assert set(triggers) == {"schedule", "workflow_dispatch"}, triggers
    assert triggers["schedule"] and all(set(entry) == {"cron"} for entry in triggers["schedule"]), triggers["schedule"]
    # 每天：日、月、星期三欄都是 `*` ／ Daily: the day-of-month, month and weekday fields are all `*`
    assert all(entry["cron"].split()[2:] == ["*", "*", "*"] for entry in triggers["schedule"]), triggers["schedule"]
    assert doc["permissions"] == {"contents": "read"}
    (name, job), = doc["jobs"].items()
    assert name == "scheduled-audit", "a job named like tests.yml's required `audit` check would read as that check"
    ci_audit = yaml.safe_load(_read(".github", "workflows", "tests.yml"))["jobs"]["audit"]
    assert job["steps"] == ci_audit["steps"], "the scheduled audit must run what the PR check runs"
    assert {k: v for k, v in job.items() if k != "steps"} == {k: v for k, v in ci_audit.items() if k != "steps"}, job


_AUDITED_LOCKS = ("requirements-pip.txt", "requirements-dev.lock", "requirements-build.txt",
                  "requirements.lock", "docker/sandbox-requirements.txt")


def _audited(command):
    """pip-audit 命令以 `-r` 讀的檔案。
    The files a pip-audit command reads with `-r`."""
    words = command.split()
    return {words[i + 1] for i, word in enumerate(words[:-1]) if word == "-r"}


@needs_github
def test_every_pip_audit_run_covers_all_locks():
    """tests.yml 的 audit、audit.yml 與 check_all.py 的 pip_audit 都檢查五份鎖定檔。Dependabot 不再為 `/docker`
    開版本更新 PR，沙盒鎖定檔才有的 hypothesis 與 sortedcontainers 出現漏洞時，PR 與 master 上的 audit 也會變紅。
    tests.yml's audit, audit.yml and check_all.py's pip_audit each check all five locks. With Dependabot no longer opening
    version updates for `/docker`, an advisory for hypothesis or sortedcontainers, which only the sandbox lock holds,
    still turns the audit red on PRs and on master."""
    runs = {}
    for workflow, job in (("tests.yml", "audit"), ("audit.yml", "scheduled-audit")):
        steps = yaml.safe_load(_read(".github", "workflows", workflow))["jobs"][job]["steps"]
        (runs[workflow],) = [s["run"] for s in steps if "pip_audit" in s.get("run", "")]
    spec = importlib.util.spec_from_file_location("check_all", os.path.join(REPO_ROOT, "scripts", "check_all.py"))
    assert spec is not None and spec.loader is not None
    check_all = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(check_all)
    runs["check_all.py"] = " ".join(dict(check_all.steps("python", "master"))["pip_audit"])
    assert {where: _audited(run) for where, run in runs.items()} == {where: set(_AUDITED_LOCKS) for where in runs}
    assert all("--require-hashes" in run.split() for run in runs.values()), runs
    assert all("requirements-pip.txt" in _audited(run) for run in runs.values()), runs


@needs_github
def test_dependabot_pip_updates_only_the_root_directory():
    """Dependabot 的 pip 生態系只管根目錄。它編譯 `/docker` 的沙盒鎖定檔時從不帶 `-c requirements.lock`：12 張 pip
    PR 有 10 張改了沙盒鎖定檔，9 張沒合併就關閉，直接合併的 #304 讓鎖定檔少了 `-c`（#361 起 lint 會擋下）。沙盒鎖定檔
    改用 CONTRIBUTING 的指令手動升版。
    Dependabot's pip ecosystem watches the root only. It never compiles `/docker`'s sandbox lock with
    `-c requirements.lock`; 10 of its 12 pip PRs touched the sandbox lock, 9 were closed unmerged, and #304, merged as
    it was, left the lock without `-c` (lint blocks such PRs since #361). The sandbox lock is bumped by hand with
    CONTRIBUTING's command."""
    config = yaml.safe_load(_read(".github", "dependabot.yml"))
    (pip,) = [u for u in config["updates"] if u["package-ecosystem"] == "pip"]
    assert pip.get("directories", [pip.get("directory")]) == ["/"], pip
    assert "docker/**" in pip.get("exclude-paths", [])


@needs_github
def test_python_versions_agree_across_ci_classifiers_and_requires_python():
    """CI 矩陣的每個 Python 版本都有 classifier，且矩陣最低版本等於 requires-python 的下限。
    Every Python version in the CI matrix has a classifier, and the lowest matrix version equals requires-python's floor."""
    import tomllib
    with open(os.path.join(REPO_ROOT, "pyproject.toml"), "rb") as f:
        project = tomllib.load(f)["project"]
    matrix = yaml.safe_load(_read(".github", "workflows", "tests.yml"))["jobs"]["test"]["strategy"]["matrix"]
    versions = set(matrix["python-version"]) | {c["python-version"] for c in matrix.get("include", [])}
    classifiers = {c.rsplit(":: ", 1)[1] for c in project["classifiers"] if re.search(r"Python :: 3\.\d+$", c)}
    assert versions <= classifiers, versions - classifiers
    assert project["requires-python"] == ">=" + min(versions, key=lambda v: tuple(map(int, v.split("."))))


def test_pre_commit_ruff_matches_the_dev_pin():
    """.pre-commit-config.yaml 的 ruff rev 釘在 40 字元的 commit SHA，行尾 `# frozen: vX.Y.Z` 等於 requirements-dev.txt 的 ruff 釘版。
    The ruff rev in .pre-commit-config.yaml is a 40-character commit SHA whose trailing `# frozen: vX.Y.Z` equals the
    ruff pin in requirements-dev.txt."""
    path = os.path.join(REPO_ROOT, ".pre-commit-config.yaml")
    if not os.path.exists(path):
        pytest.skip(".pre-commit-config.yaml is not shipped in the sdist")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    config = yaml.safe_load(text)
    rev = next(r["rev"] for r in config["repos"] if r["repo"].endswith("/ruff-pre-commit"))
    assert re.fullmatch(r"[0-9a-f]{40}", rev), rev
    # 版本在 YAML 讀不到的行尾註解裡 ／ The version lives in the trailing comment, which YAML drops
    frozen = re.search(r"^\s*rev:\s*" + rev + r"\s+#\s*frozen:\s*v(\S+)\s*$", text, re.MULTILINE)
    assert frozen, "missing `# frozen: vX.Y.Z` comment on the ruff-pre-commit rev"
    assert frozen.group(1) == _pins(_read("requirements-dev.txt"))["ruff"]


def test_pre_commit_runs_the_staged_test_modules():
    """pre-commit 把這次 staged 的 `tests/test_*.py` 交給 pytest：新測試是紅的就不能 commit（#351 的 c107b22 在測試
    紅著時 commit 了，其他 hook 都沒有跑到那支測試）。輔助模組（conftest.py、clean_live.py）不是測試模組，不會被交給它。
    pre-commit hands the staged `tests/test_*.py` to pytest, so a red new test blocks the commit (#351's c107b22 was
    committed with its test red, and no other hook ran that test). Helper modules (conftest.py, clean_live.py) are not
    test modules and are not handed to it."""
    path = os.path.join(REPO_ROOT, ".pre-commit-config.yaml")
    if not os.path.exists(path):
        pytest.skip(".pre-commit-config.yaml is not shipped in the sdist")
    config = yaml.safe_load(_read(".pre-commit-config.yaml"))
    hooks = [h for r in config["repos"] if r["repo"] == "local" for h in r["hooks"]]
    (hook,) = [h for h in hooks if h["id"] == "staged-tests"]
    assert hook["entry"] == "python -m pytest -q -p no:cacheprovider", hook["entry"]
    assert hook.get("pass_filenames", True) is True and not hook.get("always_run", False)
    assert hook.get("require_serial") is True, "parallel batches would split one commit's tests across pytest runs"
    assert "stages" not in hook and "exclude" not in hook, hook
    selected = re.compile(hook["files"])
    assert all(selected.search(p) for p in ("tests/test_probe_scope.py", "tests/test_golden.py"))
    assert not any(selected.search(p) for p in (
        "tests/conftest.py", "tests/clean_live.py", "vibeharness/core/sandbox.py", "scripts/golden/test_x.py"))


# --- 鎖定檔與沙盒映像 ----------------------------------------------------------------------------
# --- Locks and the sandbox images ----------------------------------------------------------------

@pytest.mark.parametrize("lock", ["requirements-dev.lock", "requirements.lock", "docker/sandbox-requirements.txt"])
def test_every_locked_requirement_carries_hashes(lock):
    """鎖定檔的每個需求都帶 --hash，才能用 --require-hashes 安裝。
    Every requirement in the lock carries --hash, so it can be installed with --require-hashes."""
    blocks = _requirement_blocks(_read(*lock.split("/")))
    assert blocks
    unhashed = [b[0] for b in blocks if not any("--hash=sha256:" in line for line in b)]
    assert unhashed == []


def test_sandbox_requirements_match_requirements_lock():
    """沙盒映像的雜湊鎖定檔與 requirements.lock 的版本相同，容器行為與 CI 一致。
    The sandbox image's hashed lock pins the same versions as requirements.lock, so the container behaves like CI."""
    lock = _pins(_read("requirements.lock"))
    sandbox = _pins(_read("docker", "sandbox-requirements.txt"))
    assert {"pytest", "pytest-cov", "requests", "hypothesis"} <= set(sandbox)
    # 只有 hypothesis 與其相依 sortedcontainers 不在 requirements.lock 中，由沙盒鎖定檔自行釘版
    # Only hypothesis and its dependency sortedcontainers are absent from requirements.lock; the sandbox lock pins them
    sandbox_only = {"hypothesis", "sortedcontainers"}
    assert sandbox_only.isdisjoint(lock)
    assert {name: v for name, v in sandbox.items() if name not in sandbox_only and lock.get(name) != v} == {}


def test_a_pin_with_extras_is_read_with_its_name_and_version():
    """`coverage[toml]==7.16.2` 這種帶 extras 的釘版也要讀得到：讀不到時，鎖定檔之間的比對與雜湊檢查都會默默跳過那個
    套件（#304 的沙盒鎖定檔把 coverage 寫成 `coverage[toml]`，兩項檢查都沒看到它）。
    A pin with extras such as `coverage[toml]==7.16.2` is read too: when it is not, the comparison between the locks
    and the hash check skip that package quietly (#304's sandbox lock wrote coverage as `coverage[toml]`, and neither
    check saw it)."""
    text = "coverage[toml]==7.16.2 \\\n    --hash=sha256:aaaa\n    # via pytest-cov\nPyYAML==6.0.3 \\\n"
    assert _pins(text) == {"coverage": "7.16.2", "pyyaml": "6.0.3"}
    assert [block[0] for block in _requirement_blocks(text)] == ["coverage[toml]==7.16.2 \\", "PyYAML==6.0.3 \\"]


def test_the_sandbox_lock_is_compiled_against_requirements_lock():
    """沙盒鎖定檔裡凡是 requirements.lock 也有的套件，`# via` 都要列出 `-c requirements.lock`：少了就是編譯時沒帶
    `-c requirements.lock`。Dependabot 編譯 `/docker` 時不帶它（#304 的沙盒鎖定檔沒有 `-c` 的 via 行），版本湊巧相同時
    其他檢查都是綠的。它對 `/docker` 的版本更新已經停用，只剩安全更新還可能開這種 PR；這裡讓那種 PR 的 lint 變紅，照
    CONTRIBUTING 另開 PR 取代。
    Every package of the sandbox lock that requirements.lock also holds lists `-c requirements.lock` under `# via`:
    when it does not, the lock was compiled without `-c requirements.lock`. Dependabot compiles `/docker` without it
    (#304's sandbox lock had no `-c` via lines), and every other check stayed green as long as the versions happened
    to match. Its version updates for `/docker` are off, so only a security update could still open such a PR; this
    turns that PR's lint red, so it is superseded as CONTRIBUTING describes."""
    lock = _pins(_read("requirements.lock"))
    blocks = _requirement_blocks(_read("docker", "sandbox-requirements.txt"))
    shared = [b for b in blocks if next(iter(_pins(b[0]))) in lock]
    assert len(shared) > 5, [b[0] for b in blocks]
    unconstrained = [b[0].split(" ")[0] for b in shared if not any("-c requirements.lock" in line for line in b)]
    assert unconstrained == [], ("compiled without -c requirements.lock; regenerate with the command in "
                                 f"docker/sandbox-requirements.in: {unconstrained}")


@pytest.mark.parametrize("dockerfile", ["sandbox.Dockerfile", "sandbox-node.Dockerfile"])
def test_sandbox_images_pin_the_base_by_digest_and_run_as_nobody(dockerfile):
    """沙盒 Dockerfile 以 tag＋多架構 digest 釘基底映像，最後的 USER 是 65534（nobody）。
    The sandbox Dockerfiles pin the base image by tag + multi-arch digest and end on USER 65534 (nobody)."""
    text = _read("docker", dockerfile)
    froms = re.findall(r"^FROM\s+(\S+)", text, re.MULTILINE)
    if dockerfile == "sandbox.Dockerfile":
        assert froms[1:] == ["installer"]
        assert re.search(r"^FROM \S+ AS installer$", text, re.MULTILINE)
        froms = froms[:1]
    assert froms and all(re.fullmatch(r"[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64}", f) for f in froms), froms
    users = re.findall(r"^USER\s+(\S+)", text, re.MULTILINE)
    assert users and users[-1] == "65534:65534"


def test_python_sandbox_installs_only_hash_verified_packages():
    """Python 沙盒映像只以 --require-hashes 從 docker/sandbox-requirements.txt 安裝。
    The Python sandbox image installs only with --require-hashes from docker/sandbox-requirements.txt."""
    text = _read("docker", "sandbox.Dockerfile")
    installs = re.findall(r"^RUN .*pip install.*$", text, re.MULTILINE)
    assert installs and all("--require-hashes" in line for line in installs)
    assert "COPY docker/sandbox-requirements.txt" in text


# --- sdist（原始碼封存檔）-----------------------------------------------------------------------
# --- sdist (source archive) ----------------------------------------------------------------------

SDIST_REQUIRED = [
    "PKG-INFO", "pyproject.toml", "MANIFEST.in", "LICENSE", "README.md", "README.en.md", "CHANGELOG.md",
    "CHANGELOG.en.md", "CONTRIBUTING.md", "SECURITY.md", "main.py", "action.yml", ".dockerignore", "requirements.txt",
    "requirements-pip.txt", "requirements-dev.txt", "requirements-dev.lock", "requirements.lock",
    "requirements-build.in", "requirements-build.txt",
    "docker/image-reviews.csv", "docker/sandbox.Dockerfile", "docker/sandbox-node.Dockerfile", "vibeharness/py.typed",
    "docker/sandbox-requirements.in", "docker/sandbox-requirements.txt", "examples/vibe_sample_app.py",
    "tests/conftest.py", "tests/test_review_build.py", "vibeharness/config/agents_config.yaml", "docs/design.md",
    "scripts/recite_design_refs.py", "CODING_STANDARDS.md", "CODING_STANDARDS.en.md", "GLOSSARY.md",
]


def test_sdist_ships_everything_needed_to_rebuild_and_test():
    """VIBEHARNESS_SDIST 指向的 sdist（CI 的 package job 設定）必須含有重建與測試所需的全部檔案，
    包括 tests/ 底下的每一個 .py，但不含只供開發用的 scripts/golden/；沒有設定時略過。
    The sdist VIBEHARNESS_SDIST points at (set by CI's package job) must ship everything needed to rebuild and
    test, including every .py under tests/, but not the development-only scripts/golden/; skipped when unset."""
    sdist = os.environ.get("VIBEHARNESS_SDIST")
    if not sdist:
        pytest.skip("VIBEHARNESS_SDIST is not set (CI's package job sets it)")
    with tarfile.open(sdist) as tar:
        names = {n.split("/", 1)[1] for n in tar.getnames() if "/" in n}
    missing = [p for p in SDIST_REQUIRED if p not in names]
    assert missing == []
    tests_dir = os.path.join(REPO_ROOT, "tests")
    local_tests = {f"tests/{f}" for f in os.listdir(tests_dir) if f.endswith(".py")}
    assert local_tests - names == set()
    assert not [n for n in names if "__pycache__" in n or n.endswith(".pyc")]
    assert not [n for n in names if n.startswith("scripts/golden")]


def test_manifest_lists_the_sdist_extras():
    """MANIFEST.in 明列 sdist 額外需要的檔案（setuptools 預設不會帶的那些），並排除只供開發用的 scripts/golden/。
    MANIFEST.in lists the extra files the sdist needs (the ones setuptools would not include by default) and leaves
    out the development-only scripts/golden/."""
    manifest = _read("MANIFEST.in")
    for needle in ("CONTRIBUTING.md", "CODING_STANDARDS.md", "CODING_STANDARDS.en.md", "SECURITY.md", "main.py", "action.yml", "requirements.lock", "requirements-build.txt",
                   "requirements-dev.txt", "docker/image-reviews.csv", "docker/sandbox-requirements.txt", "recursive-include tests *.py",
                   "recursive-include examples *.py", "recursive-include scripts *.py", "CHANGELOG.en.md"):
        assert needle in manifest, needle
    assert "prune scripts/golden" in manifest


def test_dev_lock_tracks_direct_and_shared_pins():
    """開發工具與共用相依套件不得漂移。 ／ Keep developer tools and shared dependencies aligned."""
    dev = _pins(_read("requirements-dev.lock"))
    direct = _pins(_read("requirements-dev.txt"))
    assert direct.items() <= dev.items()
    for name in ("requirements.lock", "requirements-build.txt"):
        pins = _pins(_read(name))
        versions = [_pins(line) for line in _read("requirements-dev.lock").splitlines() if "==" in line]
        assert all({k: pins[k]} in versions for k in dev.keys() & pins.keys())


@needs_github
def test_release_evidence_is_separate_from_publication():
    """簽署工作只處理產物。 ／ The signing job handles artifacts only."""
    jobs = yaml.safe_load(_read(".github", "workflows", "publish.yml"))["jobs"]
    assert jobs["release"]["needs"] == "attest"
    job = jobs["attest"]
    assert job["needs"] == "verify"
    assert jobs["verify"]["needs"] == "build"
    assert "permissions" not in jobs["verify"]
    assert job["permissions"] == {"contents": "read", "attestations": "write", "id-token": "write"}
    assert all(step["uses"].startswith(("actions/download-artifact@", "actions/attest@")) for step in job["steps"])
    assert job["steps"][-1]["with"]["subject-path"] == "dist/*"
    assert all(s["with"].get("create-storage-record") is False for s in job["steps"] if s["uses"].startswith("actions/attest@"))


def test_image_review_is_scoped_and_expires(tmp_path):
    """即使有例外，可修補的項目也必須失敗。 ／ A reviewed finding must still fail when a fix appears."""
    import json
    import subprocess
    import sys
    from datetime import datetime, timezone

    today = datetime.now(timezone.utc).date()
    purl = "pkg:deb/debian/lib@1"
    package = dict(ID="lib@1", Name="lib", Identifier={"PURL": purl})
    finding = dict(VulnerabilityID="CVE-2026-0001", PkgName="lib", InstalledVersion="1", Severity="HIGH", Status="affected",
                   PkgID="lib@1", PkgIdentifier={"PURL": purl})
    report = {"SchemaVersion": 2, "ArtifactName": "local/sandbox-node:scan",
              "Results": [{"Class": "os-pkgs", "Type": "debian", "Packages": [package], "Vulnerabilities": [finding]}]}
    register = tmp_path / "reviews.csv"
    scan = tmp_path / "scan.json"

    def accepted(days=1):
        scan.write_text(json.dumps(report), encoding="utf-8")
        expires = today.fromordinal(today.toordinal() + days)
        register.write_text("image,cve,package,version,severity,status,owner,reason,expires\n"
                            f"sandbox-node,CVE-2026-0001,lib,1,HIGH,affected,maintainers,pending fix,{expires}\n",
                            encoding="utf-8")
        return subprocess.run([sys.executable, os.path.join(REPO_ROOT, "scripts", "check_image_scan.py"),
                               "sandbox-node", str(scan), str(register)],
                              env={**os.environ, "PYTHONIOENCODING": "cp1252", "VH_EXPECTED_IMAGE_ID": "sha256:" + "1" * 64}).returncode == 0

    report["Metadata"] = {"ImageID": "sha256:" + "1" * 64}
    assert accepted()
    report["Metadata"]["ImageID"] = "sha256:" + "2" * 64
    assert not accepted()
    report["Metadata"]["ImageID"] = "sha256:" + "1" * 64
    assert not accepted(0)
    for key, value in (("FixedVersion", "2"), ("InstalledVersion", "3"), ("Severity", "CRITICAL"),
                       ("VulnerabilityID", "CVE-2026-0002"), ("Status", "fixed")):
        original = finding.copy()
        finding[key] = value
        assert not accepted()
        finding.clear()
        finding.update(original)
    report["Results"] = []
    assert not accepted()


def test_release_files_and_inventory_are_verified_before_signing(tmp_path):
    """在合成安裝環境比對產物與清單。 ／ Compare artifacts and inventory in a synthetic installation."""
    import json
    import subprocess
    import sys

    site = tmp_path / "site"
    import shutil
    import packaging
    shutil.copytree(os.path.dirname(packaging.__file__), site / "packaging")
    for name in ("vibeharness_mas", "example"):
        meta = site / f"{name}-1.0.dist-info"
        meta.mkdir(parents=True)
        (meta / "METADATA").write_text(f"Name: {name}\nVersion: 1.0\n", encoding="utf-8")
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "vibeharness_mas-1.0-py3-none-any.whl"
    source = dist / "vibeharness_mas-1.0.tar.gz"
    wheel.write_bytes(b"wheel")
    source.write_bytes(b"archive")

    def run(*args):
        return subprocess.run([sys.executable, "-S", os.path.join(REPO_ROOT, "scripts", "release_evidence.py"), *args],
                              cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(site)}).returncode

    pip_meta = site / "pip.dist-info"
    assert run() != 0
    pip_meta.mkdir()
    metadata = pip_meta / "METADATA"
    metadata.write_text("Name: pip\nVersion: 25.0.1\n", encoding="utf-8")
    assert run() != 0
    version = _pins(_read("requirements-dev.lock"))["pip"]
    metadata.write_text(f"Name: pip\nVersion: {version}\n", encoding="utf-8")
    assert run() == 0
    inventory = tmp_path / "evidence" / "sbom.cdx.json"
    assert json.loads(inventory.read_text(encoding="utf-8"))["components"][0]["name"] == "example"
    assert run("--verify") == 0
    duplicate = site / "pip-25.0.1.dist-info"
    duplicate.mkdir()
    (duplicate / "METADATA").write_text("Name: pip\nVersion: 25.0.1\n", encoding="utf-8")
    assert run() != 0
    shutil.rmtree(duplicate)
    for file in (source, wheel, inventory, inventory.parent / "SHA256SUMS"):
        original = file.read_bytes()
        file.write_bytes(original + b"changed")
        assert run("--verify") != 0
        file.write_bytes(original)
    assert run("--verify") == 0


def test_image_review_reports_deadlines_and_changes_and_rejects_bad_records(tmp_path):
    """以命令列驗證審查到期及差異。 ／ Verify review deadlines and changes through the CLI."""
    import json
    import subprocess
    import sys
    from datetime import datetime, timedelta, timezone

    today = datetime.now(timezone.utc).date()
    purl = "pkg:deb/debian/lib@1"
    package = dict(ID="lib@1", Name="lib", Identifier={"PURL": purl})
    finding = dict(VulnerabilityID="CVE-2026-0001", PkgName="lib", InstalledVersion="1", Severity="HIGH", Status="affected",
                   PkgID="lib@1", PkgIdentifier={"PURL": purl})
    scan = tmp_path / "scan.json"
    register = tmp_path / "reviews.csv"
    header = "image,cve,package,version,severity,status,owner,reason,expires\n"
    row = "sandbox-node,CVE-2026-0001,lib,1,HIGH,affected,maintainers,pending fix,"

    def run(days, findings, prefix=row, duplicate=False):
        record = prefix + str(today + timedelta(days=days)) + "\n"
        register.write_text(header + record * (2 if duplicate else 1), encoding="utf-8")
        scan.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "local/sandbox-node:scan",
                                   "Results": [{"Class": "os-pkgs", "Type": "debian", "Packages": [package], "Vulnerabilities": findings}]}),
                        encoding="utf-8")
        return subprocess.run([sys.executable, os.path.join(REPO_ROOT, "scripts", "check_image_scan.py"),
                               "sandbox-node", str(scan), str(register)], capture_output=True, encoding="utf-8")

    for days, status in [(8, "reviewed"), (7, "due-7d"), (3, "due-3d"), (0, "expired")]:
        result = run(days, [finding])
        assert status in result.stdout and result.returncode == int(days == 0)
    assert "removed" in run(5, []).stdout
    for update in ({"PkgID": "lib@2"}, {"PkgIdentifier": {"PURL": "pkg:deb/debian/other@1"}}):
        assert run(5, [{**finding, **update}]).returncode == 1
    package["Identifier"]["PURL"] = "pkg:deb/debian/lib@2"
    assert run(5, [finding]).returncode == 1
    package["Identifier"]["PURL"] = purl
    for update, status in [({"Severity": "CRITICAL"}, "changed"), ({"PkgName": "other"}, "new"),
                           ({"FixedVersion": "2"}, "fixable")]:
        result = run(7, [{**finding, **update}])
        assert status in result.stdout and result.returncode == 1
    assert run(7, [finding], duplicate=True).returncode != 0
    for key in ("CVE-2026-0001", "maintainers", "pending fix", "HIGH", "sandbox-node"):
        assert run(7, [], row.replace(key, "")).returncode != 0
    assert run(7, [], row.replace("sandbox-node", "sandbox-typo")).returncode != 0


@needs_github
def test_schema_tools_use_a_separate_environment():
    """開發工具不進入建置和冒煙測試環境。 ／ Keep schema tools out of the build and smoke environments."""
    for file, job in (("publish.yml", "build"), ("tests.yml", "package")):
        steps = yaml.safe_load(_read(".github", "workflows", file))["jobs"][job]["steps"]
        step, = [s["run"] for s in steps if "release_evidence.py --schema" in s.get("run", "")]
        assert 'python -m venv "$RUNNER_TEMP/schema"' in step
        assert '"$RUNNER_TEMP/schema/bin/python" -m pip install --require-hashes -r requirements-dev.lock' in step
        assert '"$RUNNER_TEMP/schema/bin/python" scripts/release_evidence.py --schema' in step


@needs_github
@pytest.mark.skipif(os.name == "nt", reason="Ubuntu release job")
def test_artifact_handoff_and_retry_are_verified_offline(tmp_path):
    """執行 workflow 的交接與重試步驟，模擬遠端狀態。 ／ Exercise workflow handoff and retry with offline release data."""
    import hashlib
    import json
    import subprocess

    jobs = yaml.safe_load(_read(".github", "workflows", "publish.yml"))["jobs"]
    verify = jobs["verify"]["steps"][-1]["run"]
    retry = jobs["release"]["steps"][-1]["run"]
    (tmp_path / "dist").mkdir()
    (tmp_path / "evidence").mkdir()
    files = [tmp_path / name for name in ("dist/demo.whl", "dist/demo.tar.gz", "evidence/sbom.cdx.json")]
    for path in files:
        path.write_bytes(path.name.encode())
    manifest = tmp_path / "evidence" / "SHA256SUMS"
    manifest.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in files), encoding="utf-8")
    env = {**os.environ, "GITHUB_REF_NAME": "v0.0.0", "RUNNER_TEMP": str(tmp_path), "GH_REPO": "offline/demo"}

    def execute(script):
        stub = """
        gh() {
          case "$1 $2" in
            'release view') return 0 ;;
            'release upload') echo "$@" >> uploaded ;;
            'api '*) cat remote.json ;;
            *) return 1 ;;
          esac
        }
        """
        return subprocess.run(["bash", "-eo", "pipefail", "-c", stub + script], env=env, cwd=tmp_path).returncode

    assert execute(verify) == 0
    remote = tmp_path / "remote.json"
    remote.write_text(json.dumps({"assets": [{"name": files[0].name,
                                               "digest": "sha256:" + hashlib.sha256(files[0].read_bytes()).hexdigest()}]}),
                      encoding="utf-8")
    assert execute(retry) == 0
    uploaded = tmp_path / "uploaded"
    assert "demo.whl" not in uploaded.read_text() and "demo.tar.gz" in uploaded.read_text()
    uploaded.unlink()
    files[0].write_bytes(b"changed")
    assert execute(verify) != 0
    assert execute(retry) != 0 and not uploaded.exists()


def test_installer_lock_matches_audited_development_wheel():
    """僅允許已稽核的 pip wheel，並隨原始碼發行。 ／ Ship only the audited pip wheel pin in the sdist."""
    from packaging.version import Version

    lock = _read("requirements-pip.txt").strip()
    pin = re.fullmatch(r"pip==([0-9.]+) --hash=sha256:([a-f0-9]{64})", lock)
    assert pin and Version(pin[1]) >= Version("26.2")
    dev, = [b for b in _requirement_blocks(_read("requirements-dev.lock")) if b[0].startswith("pip==")]
    assert pin[1] == _pins(dev[0])["pip"]
    assert "-c requirements-pip.txt" in "\n".join(dev)
    assert f"--hash=sha256:{pin[2]}" in " ".join(dev)
    assert "requirements-pip.txt" in _read("MANIFEST.in")


@needs_github
@pytest.mark.parametrize("workflow,job,envs", [
    ("tests.yml", "lint", ["python"]),
    ("tests.yml", "audit", ["python"]),
    ("audit.yml", "scheduled-audit", ["python"]),
    ("tests.yml", "test", ["python"]),
    ("live-smoke.yml", "live", ["python"]),
    ("required-checks.yml", "compare", ["python"]),
    ("tests.yml", "package", ["python", "venv", "schema", "sdist-venv"]),
    ("publish.yml", "build", ["python", "venv", "schema"]),
])
def test_ci_installer_runs_first_in_each_environment(workflow, job, envs):
    """每個環境先更新安裝器才安裝相依套件。 ／ Bootstrap each interpreter before it installs dependencies."""
    steps = yaml.safe_load(_read(".github", "workflows", workflow))["jobs"][job]["steps"]
    script = "\n".join(s.get("run", "") for s in steps)
    for env in envs:
        python = "python" if env == "python" else f'"$RUNNER_TEMP/{env}/bin/python"'
        installs = [line.strip() for line in script.splitlines() if line.strip().startswith(python + " -m pip install ")]
        assert len(installs) >= 2 and installs[0].endswith(
            "--no-deps --only-binary=:all: --require-hashes -r requirements-pip.txt"
        ), installs
        if env != "python":
            assert script.index(f'python -m venv "$RUNNER_TEMP/{env}"') < script.index(installs[0])


def test_action_bootstraps_pip_before_other_packages():
    """Action 先安裝釘版的 pip。 ／ Bootstrap the pinned pip first in the action."""
    steps = yaml.safe_load(_read("action.yml"))["runs"]["steps"]
    script = next(s["run"] for s in steps if s.get("id") == "Install")
    first, *_ = [line.strip() for line in script.splitlines() if " -m pip install " in line]
    assert first == ('PATH="$venv_bin:$PATH" python -I -m pip install --disable-pip-version-check '
                     '--no-deps --only-binary=:all: --require-hashes -r "$GITHUB_ACTION_PATH/requirements-pip.txt"')


def test_sandbox_bootstraps_pip_before_other_packages():
    """沙盒先安裝釘版的 pip。 ／ Bootstrap the pinned pip first in the sandbox."""
    docker = _read("docker", "sandbox.Dockerfile")
    runtime = docker.split("FROM installer AS runtime")[-1]
    assert "python -m pip uninstall -y pip" in runtime
    assert "ensurepip/_bundled/pip-*.whl" in runtime
    assert "COPY requirements-pip.txt /tmp/requirements-pip.txt" in docker
    first, *_ = re.findall(r"^RUN .*pip install.*$", docker, re.MULTILINE)
    assert "--no-deps --only-binary=:all: --require-hashes -r /tmp/requirements-pip.txt" in first


def test_sandbox_inventory_excludes_the_installer(tmp_path):
    """即使沒有高風險公告，也要核對映像內的安裝器。 ／ Check the image installer even without HIGH findings."""
    import json
    import subprocess
    import sys

    scan = tmp_path / "scan.json"
    deb = {"ID": "lib@1", "Name": "lib", "Identifier": {"PURL": "pkg:deb/debian/lib@1"}}
    for versions in (["25.0.1"], [_pins(_read("requirements-dev.lock"))["pip"]], []):
        results = [
            {"Class": "os-pkgs", "Type": "debian", "Packages": [deb]},
            {"Class": "lang-pkgs", "Type": "python-pkg",
             "Packages": [{"Name": "pytest", "Version": "9"}] + [{"Name": "pip", "Version": v} for v in versions]},
        ]
        scan.write_text(json.dumps({"SchemaVersion": 2, "ArtifactName": "local/sandbox:scan",
                                    "Results": results}), encoding="utf-8")
        result = subprocess.run([sys.executable, os.path.join(REPO_ROOT, "scripts", "check_image_scan.py"),
                                 "sandbox", str(scan), os.path.join(REPO_ROOT, "docker", "image-reviews.csv")],
                                capture_output=True)
        assert (result.returncode == 0) == (not versions), (versions, result.stderr)


@needs_github
def test_inventory_audit_precedes_upload():
    """兩條流程先驗證再稽核，最後才能上傳。 ／ Both workflows verify and audit before uploading."""
    for file, job in (("publish.yml", "build"), ("tests.yml", "package")):
        steps = yaml.safe_load(_read(".github", "workflows", file))["jobs"][job]["steps"]
        audit, = [i for i, step in enumerate(steps) if 'scripts/release_evidence.py --audit' in step.get("run", "")]
        assert any("release_evidence.py --verify" in s.get("run", "") for s in steps[:audit])
        assert not any("upload-artifact" in s.get("uses", "") for s in steps[:audit])
        assert not steps[audit].get("continue-on-error")


def test_inventory_audit_requires_exact_coverage(tmp_path, monkeypatch):
    """每項相依套件都要查到同版的乾淨結果。 ／ Every dependency needs a clean result for its exact version."""
    import json
    import subprocess
    from pathlib import Path

    from scripts import release_evidence

    inventory = tmp_path / "sbom.cdx.json"
    pip = _read("requirements-pip.txt").split("==")[1].split()[0]
    components = [{"name": name, "version": v, "purl": f"pkg:pypi/{name}@{v}"} for name, v in (("pip", pip), ("demo", "1.0"))]
    inventory.write_text(json.dumps({"components": components}), encoding="utf-8")
    clean = [dict(c, vulns=[]) for c in components]
    report = {"dependencies": clean}
    exit_code = 0

    def audit(command, **kwargs):
        pins = Path(command[command.index("-r") + 1]).read_text(encoding="utf-8")
        assert sorted(pins.splitlines()) == ["demo==1.0", f"pip=={pip}"]
        assert {"--strict", "--disable-pip", "--no-deps"} <= set(command)
        return subprocess.CompletedProcess(command, exit_code, json.dumps(report))

    monkeypatch.setattr(subprocess, "run", audit)
    release_evidence.audit_inventory(inventory)
    for result in ([], clean[:1], clean * 2, [clean[0], dict(clean[1], version="2")],
                   [clean[0], dict(clean[1], skip_reason="offline")], [clean[0], dict(clean[1], vulns=[{"id": "V"}])]):
        report["dependencies"] = result
        with pytest.raises(ValueError):
            release_evidence.audit_inventory(inventory)
    report["dependencies"] = clean
    exit_code = 1
    with pytest.raises(subprocess.CalledProcessError):
        release_evidence.audit_inventory(inventory)
    for bad in ([], components * 2, [dict(components[0], version="1.0\n--extra-index-url example")]):
        inventory.write_text(json.dumps({"components": bad}), encoding="utf-8")
        with pytest.raises(ValueError):
            release_evidence.audit_inventory(inventory)


def test_dockerignore_is_default_deny_and_allows_dockerfile_copies():
    """根目錄 .dockerignore 採預設拒絕（*）並明確放行每個沙盒 Dockerfile 的 COPY 來源，避免 scratch/ 或 .git/ 進入建置上下文。
    Root .dockerignore is default-deny (*) and explicitly allows every COPY source of the sandbox Dockerfiles so
    scratch/ or .git/ never enter the Docker build context."""
    lines = [
        line.strip()
        for line in _read(".dockerignore").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert lines and lines[0] == "*", "first non-comment rule in .dockerignore must be default-deny '*'"
    allowed = {line[1:].rstrip("/") for line in lines[1:] if line.startswith("!")}
    for dockerfile in ("sandbox.Dockerfile", "sandbox-node.Dockerfile"):
        text = _read("docker", dockerfile)
        for match in re.finditer(r"^\s*COPY\s+(?:--[^\s]+\s+)*([^\s]+)\s+", text, re.MULTILINE):
            src = match.group(1).lstrip("./")
            assert src in allowed, f"{dockerfile} copies {src!r} which is not allowlisted in .dockerignore"
            if "/" in src:
                assert src.split("/", 1)[0] in allowed, f"parent dir of {src!r} must be un-ignored in .dockerignore"


def test_skills_lock_matches_installed_skills_and_is_clean():
    """skills-lock.json 與 .agents/skills/ 必須一對一吻合、釘死完整 commit SHA 與雜湊，且不含符號連結、隱形字元或寫死憑證。
    skills-lock.json and .agents/skills/ must match 1-to-1 with pinned full commit SHAs and hashes, and contain no
    symlinks, invisible Trojan-Source characters, or hard-coded credentials."""
    import json
    from pathlib import Path

    from vibeharness.core.sanitize import find_invisible, find_secrets

    lock_path = Path(REPO_ROOT) / "skills-lock.json"
    skills_dir = Path(REPO_ROOT) / ".agents" / "skills"
    if not lock_path.is_file() or not skills_dir.is_dir():
        pytest.skip("skills-lock.json / .agents/skills/ are not shipped in the sdist")

    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    assert lock.get("version") == 2
    skills = lock.get("skills")
    assert isinstance(skills, dict) and skills

    disk_skills = {p.name for p in skills_dir.iterdir() if p.is_dir()}
    assert set(skills) == disk_skills, (
        f"lock-only={sorted(set(skills) - disk_skills)}, disk-only={sorted(disk_skills - set(skills))}"
    )

    hex40 = re.compile(r"^[0-9a-f]{40}$")
    hex64 = re.compile(r"^[0-9a-f]{64}$")
    for name, entry in skills.items():
        assert isinstance(entry, dict), name
        assert entry.get("sourceType") == "github", (name, entry)
        assert isinstance(entry.get("source"), str) and "/" in entry["source"], (name, entry)
        assert isinstance(entry.get("commit"), str) and hex40.fullmatch(entry["commit"]), (name, entry)
        assert isinstance(entry.get("computedHash"), str) and hex64.fullmatch(entry["computedHash"]), (name, entry)
        skill_path = entry.get("skillPath", "")
        assert isinstance(skill_path, str) and skill_path.endswith("/SKILL.md"), (name, skill_path)
        assert not skill_path.startswith("/") and ".." not in skill_path.split("/"), (name, skill_path)

        skill_md = skills_dir / name / "SKILL.md"
        assert skill_md.is_file() and skill_md.stat().st_size > 0, name

    for path in sorted(skills_dir.rglob("*")):
        assert not path.is_symlink(), f"symlink not allowed in .agents/skills/: {path}"
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        assert find_invisible(text) == [], f"invisible characters in {path}"
        assert find_secrets(text) == [], f"hard-coded secret in {path}"
