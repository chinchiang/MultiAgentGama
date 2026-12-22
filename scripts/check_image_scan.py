"""比對 Trivy 報告與有期限的審查紀錄。 ／ Gate Trivy results on time-limited review records."""
import csv
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path


def check(image: str, report: Path, register: Path) -> int:
    today = datetime.now(timezone.utc).date()
    approved = set()
    with register.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream, strict=True):
            if not row["owner"].strip() or not row["reason"].strip():
                raise ValueError("缺少審查資料 ／ Missing review information")
            if row["image"] == image and date.fromisoformat(row["expires"]) > today:
                approved.add(tuple(row[k] for k in ("cve", "package", "version", "severity", "status")))

    scan = json.loads(report.read_text(encoding="utf-8"))
    if scan["SchemaVersion"] != 2 or scan["ArtifactName"] != f"local/{image}:scan":
        raise ValueError("掃描來源不符 ／ Unexpected scan source")
    results = scan["Results"]
    classes = {(r["Class"], r["Type"]) for r in results}
    if ("os-pkgs", "debian") not in classes or (image == "sandbox" and ("lang-pkgs", "python-pkg") not in classes):
        raise ValueError("缺少必要的套件掃描 ／ Missing package scan")
    blocked = 0
    for result in results:
        for v in result.get("Vulnerabilities", []):
            key = tuple(v[k] for k in ("VulnerabilityID", "PkgName", "InstalledVersion", "Severity", "Status"))
            if (v.get("FixedVersion") or v["Status"] == "fixed" or key not in approved
                    or result["Type"] != "debian" or result["Class"] != "os-pkgs"):
                print("需要修補或重新審查 ／ Fix or review required", image, *key)
                blocked += 1
    print(f"{image} — 阻擋項目 ／ Blocked findings = {blocked}")
    return int(blocked > 0)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    image, report, register = sys.argv[1:]
    sys.exit(check(image, Path(report), Path(register)))
