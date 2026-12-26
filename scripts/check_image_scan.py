"""比對 Trivy 報告與有期限的審查紀錄。 ／ Gate Trivy results on time-limited review records."""
import csv
import json
import os
import re
import sys
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path

_FIELDS = "image,cve,package,version,severity,status,owner,reason,expires".split(",")
_IMAGES = {"sandbox", "sandbox-node"}
_BLOCK = {"new", "changed", "expired", "fixable"}


def reviews(register: Path, image: str) -> dict:
    """整份清單都要合法，避免拼錯映像名而略過檢查。 ／ Validate both images so typos cannot hide records."""
    records = {}
    seen = set()
    with register.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        if reader.fieldnames != _FIELDS or image not in _IMAGES:
            raise ValueError("審查欄位或映像不符 ／ Unexpected columns or image")
        for row in reader:
            if (None in row or any(not value or value != value.strip() for value in row.values())
                    or row["image"] not in _IMAGES or row["severity"] not in {"HIGH", "CRITICAL"}
                    or row["status"] not in {"affected", "fix_deferred", "will_not_fix"}
                    or not re.fullmatch(r"CVE-\d{4}-\d{4,}", row["cve"])
                    or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["expires"])):
                raise ValueError(f"審查紀錄格式錯誤 ／ Invalid review at line {reader.line_num}")
            identity = row["image"], row["cve"], row["package"]
            if identity in seen:
                raise ValueError(f"重複審查 ／ Duplicate review at line {reader.line_num}")
            seen.add(identity)
            expires = date.fromisoformat(row["expires"])
            if row["image"] == image:
                records[identity[1:]] = (row["version"], row["severity"], row["status"]), expires
    return records


def check(image: str, report: Path, register: Path) -> int:
    today = datetime.now(timezone.utc).date()
    records = reviews(register, image)
    scan = json.loads(report.read_text(encoding="utf-8"))
    if scan["SchemaVersion"] != 2 or scan["ArtifactName"] != f"local/{image}:scan":
        raise ValueError("掃描來源不符 ／ Unexpected scan source")
    expected = os.environ.get("VH_EXPECTED_IMAGE_ID")
    if expected is not None and (not re.fullmatch(r"sha256:[0-9a-f]{64}", expected)
                                 or scan.get("Metadata", {}).get("ImageID") != expected):
        raise ValueError("映像識別碼不符 ／ Image ID mismatch")
    results = scan["Results"]
    classes = {(r["Class"], r["Type"]) for r in results}
    if ("os-pkgs", "debian") not in classes or (image == "sandbox" and ("lang-pkgs", "python-pkg") not in classes):
        raise ValueError("缺少必要的套件掃描 ／ Missing package scan")
    if image == "sandbox":
        names = {pkg["Name"].lower() for result in results
                 if (result["Class"], result["Type"]) == ("lang-pkgs", "python-pkg")
                 for pkg in result["Packages"]}
        if "pytest" not in names or "pip" in names:
            raise ValueError("沙盒必須有 pytest 且不含 pip ／ Expected pytest and no pip in the sandbox")
    counts: Counter[str] = Counter()
    remaining = set(records)
    for result in results:
        debian = (result["Class"], result["Type"]) == ("os-pkgs", "debian")
        inventory = {(pkg["ID"], pkg["Name"], pkg["Identifier"]["PURL"])
                     for pkg in result["Packages"] if pkg["Identifier"]["PURL"].startswith("pkg:deb/debian/")} if debian else set()
        if debian and not inventory:
            raise ValueError("缺少 Debian 套件清單 ／ Missing Debian inventory")
        for v in result.get("Vulnerabilities", []):
            key = v["VulnerabilityID"], v["PkgName"]
            current = v["InstalledVersion"], v["Severity"], v["Status"]
            record = records.get(key) if debian else None
            if record:
                remaining.discard(key)
            if v.get("FixedVersion") or v["Status"] == "fixed":
                state = "fixable"
            elif not record:
                state = "new"
            elif record[0] != current:
                state = "changed"
            elif (v.get("PkgID") != f"{key[1]}@{current[0]}"
                  or (v["PkgID"], key[1], v.get("PkgIdentifier", {}).get("PURL")) not in inventory):
                state = "changed"
            else:
                days = (record[1] - today).days
                state = "expired" if days <= 0 else "due-3d" if days <= 3 else "due-7d" if days <= 7 else "reviewed"
            counts[state] += 1
            print(state, image, *key, *current, record[1] if record else "-", v.get("FixedVersion", "-"))
    for key in sorted(remaining):
        print("removed", image, *key)
    for state in ("due-7d", "due-3d"):
        if counts[state]:
            print(f"::warning::{image} {state} — 審查即將到期 ／ Reviews expiring = {counts[state]}")
    blocked = sum(counts[s] for s in _BLOCK)
    print(f"{image} — 阻擋項目 ／ Blocked findings = {blocked}, removed = {len(remaining)}, {dict(counts)}")
    return int(blocked > 0)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    image, report, register = sys.argv[1:]
    sys.exit(check(image, Path(report), Path(register)))
