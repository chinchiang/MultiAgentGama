"""從乾淨的 wheel 冒煙測試環境產生清單與校驗碼。 ／ Inventory the clean wheel smoke environment and hash release files."""
import hashlib
import json
from importlib.metadata import distributions
from pathlib import Path

from packaging.utils import canonicalize_name


def main() -> None:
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
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"component": root}, "components": components}
    evidence = Path("evidence")
    evidence.mkdir()
    inventory = evidence / "sbom.cdx.json"
    inventory.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    checksums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in (wheel, source, inventory))
    (evidence / "SHA256SUMS").write_text(checksums, encoding="utf-8")


if __name__ == "__main__":
    main()
