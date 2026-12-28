"""從乾淨的 wheel 冒煙測試環境產生清單與校驗碼。 ／ Inventory the clean wheel smoke environment and hash release files."""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from importlib.metadata import distributions
from pathlib import Path

from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename
from packaging.version import Version


def check_installer(packages: list[tuple[str, str]]) -> None:
    """只接受一筆符合釘版的 pip。 ／ Require exactly one pip distribution at the pinned version."""
    lock = Path(__file__).resolve().parents[1] / "requirements-pip.txt"
    pin = re.fullmatch(r"pip==([0-9.]+) --hash=sha256:[a-f0-9]{64}", lock.read_text(encoding="utf-8").strip())
    if pin is None:
        raise ValueError("安裝器鎖定檔格式錯誤 ／ Invalid pip lock")
    versions = [version for name, version in packages if name.lower() == "pip"]
    if versions != [pin[1]]:
        raise ValueError(f"安裝器版本不符 ／ Expected pip=={pin[1]}, found {versions}")


def audit_inventory(inventory: Path) -> None:
    """逐一稽核實際安裝的相依套件，缺漏即失敗。 ／ Require a complete audit of the installed dependencies."""
    components = json.loads(inventory.read_text(encoding="utf-8"))["components"]
    pins: dict[str, str] = {}
    for component in components:
        name = canonicalize_name(component["name"], validate=True)
        version = str(Version(component["version"]))
        if name in pins or component["purl"] != f"pkg:pypi/{name}@{version}":
            raise ValueError(f"清單項目重複或不一致 ／ Duplicate or inconsistent component: {name}")
        pins[name] = version
    check_installer(list(pins.items()))
    with tempfile.TemporaryDirectory() as directory:
        requirements = Path(directory) / "inventory.txt"
        requirements.write_text("".join(f"{name}=={version}\n" for name, version in pins.items()), encoding="utf-8")
        result = subprocess.run(
            [sys.executable, "-I", "-m", "pip_audit", "--strict", "--disable-pip", "--no-deps",
             "--format", "json", "-r", str(requirements)],
            stdout=subprocess.PIPE, text=True,
        )
    if result.returncode:
        print(result.stdout, file=sys.stderr)
        result.check_returncode()
    outstanding = pins.copy()
    for entry in json.loads(result.stdout)["dependencies"]:
        name = canonicalize_name(entry["name"], validate=True)
        if ("skip_reason" in entry or entry["vulns"] != [] or name not in outstanding
                or outstanding.pop(name) != entry["version"]):
            raise ValueError(f"稽核結果不符 ／ Unexpected audit result: {name}")
    if outstanding:
        raise ValueError(f"未稽核 ／ Missing audit results: {sorted(outstanding)}")
    print(f"已稽核 {len(pins)} 個相依套件 ／ Audited {len(pins)} dependencies")


def main() -> None:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--schema", action="store_true")
    mode.add_argument("--audit", action="store_true")
    args = parser.parse_args()
    evidence = Path("evidence")
    inventory = evidence / "sbom.cdx.json"
    if args.audit:
        audit_inventory(inventory)
        return
    if args.schema:
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator

        error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(inventory.read_text(encoding="utf-8"))
        if error is not None:
            raise ValueError(str(error))
        return
    dist = Path("dist")
    wheel, = dist.glob("*.whl")
    source, = dist.glob("*.tar.gz")
    if set(dist.iterdir()) != {wheel, source}:
        raise ValueError("產物目錄有額外檔案 ／ Unexpected distribution files")
    packages = sorted((canonicalize_name(d.metadata["Name"]), d.version) for d in distributions())
    check_installer(packages)
    components = [
        {"type": "library", "name": name, "version": version, "purl": f"pkg:pypi/{name}@{version}"}
        for name, version in packages
    ]
    root, = [c for c in components if c["name"] == "vibeharness-mas"]
    components.remove(root)
    name, version = parse_sdist_filename(source.name)
    if (name, version) != parse_wheel_filename(wheel.name)[:2] or (name, str(version)) != (root["name"], root["version"]):
        raise ValueError("套件名稱或版本不符 ／ Package name or version mismatch")
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": root}, "components": components}
    expected = (json.dumps(sbom, indent=2) + "\n").encode()
    manifest = evidence / "SHA256SUMS"
    if args.verify:
        if set(evidence.iterdir()) != {inventory, manifest} or inventory.read_bytes() != expected:
            raise ValueError("清單與安裝環境不符 ／ Inventory differs from the installed environment")
    else:
        evidence.mkdir()
        inventory.write_bytes(expected)
    checksums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in (wheel, source, inventory))
    if args.verify:
        if manifest.read_bytes() != checksums.encode():
            raise ValueError("校驗碼不符 ／ Checksum mismatch")
    else:
        manifest.write_bytes(checksums.encode())


if __name__ == "__main__":
    main()
