"""從乾淨的 wheel 冒煙測試環境產生清單與校驗碼。 ／ Inventory the clean wheel smoke environment and hash release files."""
import argparse
import hashlib
import json
from importlib.metadata import distributions
from pathlib import Path

from packaging.utils import canonicalize_name, parse_sdist_filename, parse_wheel_filename


def main() -> None:
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--schema", action="store_true")
    args = parser.parse_args()
    evidence = Path("evidence")
    inventory = evidence / "sbom.cdx.json"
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
