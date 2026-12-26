"""只更新指定的工具與相關鎖檔。 ／ Update selected tool pins and their constrained locks together."""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEV = "requirements-dev.txt"
HOOK = ".pre-commit-config.yaml"
SANDBOX = "docker/sandbox-requirements.txt"


def hook_commit(version: str) -> str:
    def lookup(path):
        return json.loads(subprocess.check_output(["gh", "api", f"repos/astral-sh/ruff-pre-commit/git/{path}"]))["object"]

    obj = lookup(f"ref/tags/v{version}")
    if obj["type"] == "tag":
        obj = lookup("tags/" + obj["sha"])
    if obj["type"] != "commit" or not re.fullmatch("[0-9a-f]{40}", obj["sha"]):
        raise ValueError("無效的提交 ／ Invalid commit")
    return obj["sha"]


def replace_pin(path: Path, pattern: str, replacement: str) -> None:
    text, count = re.subn(pattern, replacement, path.read_text(encoding="utf-8"), flags=re.MULTILINE)
    if count != 1:
        raise ValueError(f"找不到唯一版本 ／ Expected exactly one pin in {path}")
    path.write_text(text, encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    for package in ("ruff", "mypy", "hypothesis"):
        parser.add_argument(f"--{package}")
    args = vars(parser.parse_args())
    check = args.pop("check")
    updates = {k: v for k, v in args.items() if v is not None}
    if check:
        if updates:
            parser.error("--check 不更新檔案 ／ --check cannot update files")
        subprocess.run([sys.executable, "-m", "pytest", "-q", "tests/test_review_build.py",
                        "tests/test_r2_packaging.py"], cwd=ROOT, check=True)
        return
    if not updates or not all(re.fullmatch(r"\d+\.\d+\.\d+", v) for v in updates.values()):
        parser.error("請指定版本 x.y.z ／ Supply at least one x.y.z version")
    with tempfile.TemporaryDirectory() as directory:
        stage = Path(directory)
        (stage / "docker").mkdir()
        for name in (DEV, HOOK, SANDBOX, "requirements.txt", "requirements.lock", "requirements-dev.lock",
                     "requirements-build.txt", "requirements-pip.txt", "docker/sandbox-requirements.in"):
            shutil.copyfile(ROOT / name, stage / name)
        outputs = []
        command = ["uv", "pip", "compile", "--quiet", "--universal", "--generate-hashes", "--python-version"]
        if "ruff" in updates:
            sha = hook_commit(updates["ruff"])
            replace_pin(stage / HOOK, r"^    rev: [a-f0-9]{40}  # frozen: v[\d.]+$", f"    rev: {sha}  # frozen: v{updates['ruff']}")
            outputs.append(HOOK)
        if updates.keys() & {"ruff", "mypy"}:
            for name in ("ruff", "mypy"):
                if name in updates:
                    replace_pin(stage / DEV, rf"^{name}==[\d.]+$", f"{name}=={updates[name]}")
            subprocess.run([*command, "3.11", "-c", "requirements.lock", "-c", "requirements-build.txt",
                            "-c", "requirements-pip.txt", DEV, "-o", "requirements-dev.lock"], cwd=stage, check=True)
            outputs.extend([DEV, "requirements-dev.lock"])
        if "hypothesis" in updates:
            subprocess.run([*command, "3.12", "-c", "requirements.lock", "docker/sandbox-requirements.in",
                            "-o", SANDBOX, "-P", f"hypothesis=={updates['hypothesis']}"], cwd=stage, check=True)
            outputs.append(SANDBOX)
        for name in outputs:
            shutil.copyfile(stage / name, ROOT / name)


if __name__ == "__main__":
    main()
