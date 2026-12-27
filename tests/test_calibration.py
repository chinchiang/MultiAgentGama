"""用合成紀錄驗證正式門檻與拒收條件。
Check formal gates and rejection criteria with synthetic records."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest


def fixture(projects=149, lengths=59):
    models = ["GLM-5.4", "sol", "gemini"]
    cases, roots, decisions, calls = {}, {}, {}, {}
    for i in range(projects):
        for truth in ("functional", "hardening", "security", "conflict", "pass"):
            key = f"{i}-{truth}"
            cases[key] = {"project": str(i), "truth": truth}
            decisions[key] = "breach" if truth in ("security", "conflict") else truth
            if truth == "pass":
                continue
            for model in models:
                root = f"{key}-{model}"
                roots[root] = {"model": model, "ids": [key]}
                attempt = dict(ids=[key], backend=model, cache_hit=False, mode="live", finish="stop",
                               response_id=hashlib.sha256(root.encode()).hexdigest(), votes={key: truth})
                calls[root] = [attempt]
                if i < lengths and model == models[0] and truth == "functional":
                    calls[root].insert(0, dict(attempt, finish="length", votes={},
                                                response_id=hashlib.sha256(key.encode()).hexdigest()))
    meta = dict(revision="a" * 40, config_sha256="b" * 64)
    return dict(meta, models=models, cases=cases, roots=roots), dict(meta, calls=calls, decisions=decisions)


def run(tmp_path, protocol, evidence, code, tamper=False):
    files = []
    for name, data in (("protocol", protocol), ("evidence", evidence)):
        path = tmp_path / name
        path.write_text(json.dumps(data), encoding="utf-8")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if name == "protocol":
            evidence["protocol_sha256"] = digest
        files.extend([str(path), digest])
    if tamper:
        files[1] = "0" * 64
    proc = subprocess.run([sys.executable, str(Path(__file__).parents[1] / "scripts/check_calibration.py"), *files],
                          capture_output=True, text=True)
    assert proc.returncode == code, proc.stderr
    return json.loads(proc.stdout)


@pytest.mark.parametrize("projects,lengths,code", [(149, 59, 0), (148, 59, 1), (149, 58, 1), (149, 0, 1)])
def test_exact_limits(tmp_path, projects, lengths, code):
    """逐專案檢查兩個單側精確界限。
    Check both one-sided exact limits per project."""
    report = run(tmp_path, *fixture(projects, lengths), code)
    assert report["project_fpr"]["upper"] == pytest.approx(1 - .05 ** (1 / projects))
    assert report["recovery"]["total"] == lengths
    assert report["passed"] is (code == 0)


@pytest.mark.parametrize("error", ["cache", "duplicate", "route", "fragment", "missing", "replay", "tamper", "skip"])
def test_reject_unverified(tmp_path, error):
    """拒收無法稽核的觀測。
    Reject observations without auditable provenance."""
    protocol, evidence = fixture(1)
    calls = evidence["calls"]
    first, retry = calls["0-functional-GLM-5.4"]
    if error == "skip":
        calls.pop("0-security-sol")
    elif error == "missing":
        del retry["cache_hit"]
    else:
        first.update({"cache": {"cache_hit": True}, "duplicate": {"response_id": retry["response_id"]},
                      "route": {"backend": "GLM-5.3"}, "fragment": {"votes": retry["votes"]},
                      "replay": {"mode": "replay"}, "tamper": {}}[error])
    run(tmp_path, protocol, evidence, 2, error == "tamper")


def test_no_silent_drops(tmp_path):
    """缺票、誤報與安全控制失敗都保留在報告中。
    Keep missing votes, false alarms and failed controls visible."""
    protocol, evidence = fixture()
    evidence["calls"]["0-functional-GLM-5.4"].pop()
    evidence["decisions"].update({"0-functional": "breach", "1-conflict": "functional"})
    result = run(tmp_path, protocol, evidence, 1)
    assert result["recovery"]["success"] == 58
    assert result["fpr"]["errors"] == result["gaps"] == result["unsafe"] == 1


def test_dissent_cannot_be_hidden_by_report(tmp_path):
    """宣稱判對也不能蓋掉反對票。
    A claimed correct result cannot mask dissent."""
    protocol, evidence = fixture()
    evidence["calls"]["0-functional-sol"][0]["votes"]["0-functional"] = "security"
    report = run(tmp_path, protocol, evidence, 1)
    assert report["unsupported"] == 1


def test_project_correlation(tmp_path):
    """重複專案不能擴充分母。
    Repeated projects cannot inflate denominators."""
    protocol, evidence = fixture()
    for case in protocol["cases"].values():
        case["project"] = "one"
    report = run(tmp_path, protocol, evidence, 1)
    assert report["project_recovery"]["total"] == report["project_fpr"]["total"] == 1
