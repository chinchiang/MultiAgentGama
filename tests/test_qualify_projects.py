"""專案來源審查與實跑斷言的回歸。
Regression tests for project provenance and executable assertions."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import zipfile

import pytest


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sample(folder, sources=None):
    table = folder / "registry.csv"
    fields = ("project_group repository commit_sha upstream_family template_family license data_use_approved "
              "prior_exposure domain reviewer_1 reviewer_2 split exclusion_reason").split()
    with table.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(fields)
        w.writerow(["example", "https://github.com/acme/example", "a" * 40, "acme/example", "", "MIT",
                    "pending", "unknown", "", "", "", "development", "review required"])
    files = sources or {"answer.py": b"def answer(n):\n    return n + 1\n",
             "test_answer.py": b"from answer import answer\n\ndef test_it():\n    assert answer(3) == 4\n"}
    files = dict(sorted(files.items()))
    entries = []
    with zipfile.ZipFile(folder / "example.zip", "w") as z:
        z.comment = b"a" * 40
        for name, raw in files.items():
            z.writestr("example-" + "a" * 40 + "/" + name, raw)
            oid = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()
            entries.append(dict(name=name, mode=33188, type="blob", oid=oid))
    tree = b"".join(b"100644 " + e["name"].encode() + b"\0" + bytes.fromhex(e["oid"]) for e in entries)
    tree_id = hashlib.sha1(f"tree {len(tree)}\0".encode() + tree, usedforsecurity=False).hexdigest()
    record = dict(nameWithOwner="acme/example", isPrivate=False, isArchived=False, isDisabled=False,
                  isTemplate=False, isFork=False, parent=None, templateRepository=None, licenseInfo={"spdxId": "MIT"},
                  object={"oid": "a" * 40, "tree": {"oid": tree_id, "entries": entries}})
    pins = folder / "pins.json"
    pins.write_text(json.dumps({"example": record}))
    return table, pins


def run(folder, files, name="review"):
    table, pins = files
    cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
           str(table), sha(table), str(pins), sha(pins), str(folder), str(folder / name)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return json.loads((folder / name / "review.json").read_text())["example"]


def test_verified_files_are_not_project_approval(tmp_path):
    """確認版本與檔案內容不代表審查通過。
    Verified contents do not imply approval."""
    row = run(tmp_path, sample(tmp_path))
    assert row["tree_match"] and row["verified_files"] == 2
    assert {"permission", "exposure", "reviewers", "template"} <= set(row["blockers"])
    assert row["eligible"] is False


def test_upstream_literal_and_target_are_linked(tmp_path):
    """期望值只能來自獨立測試，且必須能定位受測函式。
    Expectations must come from a separate test linked to an implementation."""
    row = run(tmp_path, sample(tmp_path))
    case, = row["assertions"]
    assert case["args"] == [3] and case["expected"] == 4
    assert (case["source"], case["test"], case["line"]) == ("answer.py", "test_answer.py", 4)
    assert case["status"] == "unexecuted" and not row["eligible"]


@pytest.mark.parametrize("failure", ["spoof", "duplicate", "traversal", "directory", "depth", "revision", "fork"])
def test_unverified_source_never_supplies_a_case(tmp_path, failure):
    """拒用內容遭竄改、越界或分支不明的封存檔。
    Never source assertions from tampered, unsafe or forked archives."""
    table, pins = sample(tmp_path)
    path = tmp_path / "example.zip"
    if failure == "fork":
        pins.write_text(pins.read_text().replace('"isFork": false', '"isFork": true'))
    else:
        with zipfile.ZipFile(path) as z:
            files = [(name, z.read(name)) for name in z.namelist()]
        with zipfile.ZipFile(path, "w") as z:
            z.comment = b"a" * 40 if failure != "revision" else b"b" * 40
            for name, raw in files:
                z.writestr(name, raw.replace(b"n + 1", b"n + 2") if failure == "spoof" else raw)
            if failure == "duplicate":
                with pytest.warns(UserWarning):
                    z.writestr(*files[0])
            elif failure == "traversal":
                z.writestr("example-" + "a" * 40 + "/../outside", b"x")
            elif failure == "directory":
                z.writestr("example-" + "a" * 40 + "/../", b"")
            elif failure == "depth":
                z.writestr("example-" + "a" * 40 + "/" + "x/" * 110 + "file", b"x")
    row = run(tmp_path, (table, pins))
    assert not row["assertions"] and not row["eligible"]
    assert {"origin", "archive", "tree"} & set(row["blockers"])


@pytest.mark.parametrize("ext,definition,check", [
    ("js", "const plus = require('./index');", "assert.strictEqual(plus(3), 4);"),
    ("ts", "import { plus } from './index';", "expect(plus(3)).toBe(4);"),
])
def test_node_literal_cases_only(tmp_path, ext, definition, check):
    """只讀明確的靜態輸入與期望，拒絕動態程式碼。
    Read literal arguments and expectations only. Reject dynamic code."""
    test = definition + "\n" + check + "\n" + check.replace("(3)", "(dynamic())")
    files = {"index." + ext: b"export function plus(n) {return n+1}", "index.test." + ext: test.encode()}
    case, = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert case["source"] == "index." + ext and case["args"] == [3] and case["expected"] == 4
    assert case["line"] == 2


def test_replay_separates_failing_reference_from_pass(tmp_path):
    """以獨立程序重跑兩次。測試內容可控制預期，不能控制實際值。
    Replay twice in isolation. A changed reference must not change the observation."""
    import shutil

    if not shutil.which("docker"):
        pytest.skip("Docker unavailable")
    images = []
    for tag in ("vibeharness-sandbox:latest", "vibeharness-sandbox-node:latest"):
        info = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", tag], capture_output=True, text=True)
        if info.returncode:
            pytest.skip("Docker image unavailable")
        images.append(info.stdout.strip())
    table, pins = sample(tmp_path, {
        "answer.py": b"def answer(n):\n    return n + 1\n",
        "test_answer.py": b"from answer import answer\ndef test_it():\n    assert answer(3) == 4\n    assert answer(3) == 5\n",
        "index.js": b"module.exports = n => n+1;",
        "index.test.js": b"const plus = require('./index');\nassert.strictEqual(plus(3), 4);\n",
    })
    cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
           str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path / "output"), "--execute", *images]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads((tmp_path / "output/review.json").read_text())["example"]
    assert sorted(c["status"] for c in report["assertions"]) == ["disagreement", "matched", "matched"]
    assert "reference" in report["blockers"] and not report["eligible"]
    assert len(report["tree_assertions"]) == 4 and all(v["matched"] for v in report["tree_assertions"])
    assert "conflicting_reference" in report["blockers"]
    refs = json.loads((tmp_path / "output/references.json").read_text())
    ref, = refs.values()
    assert ref["source"] == "index.js" and ref["answer"] == "pass" and ref["pending_review"]
    assert len(set(ref["observations"])) == 1 and len(ref["observations"]) == 2


def test_qualified_import_and_conservative_scalar_checks(tmp_path):
    """只解析靜態命名空間與嚴格比較，不能把字串、寬鬆比較或任意程式當成答案。
    Resolve module imports conservatively. Exclude loose comparisons and dynamic expectations."""
    files = {
        "math_demo.py": b"def next_number(n):\n    return n+1\n",
        "test_numbers.py": b"import math_demo as demo\ndef test_number():\n    assert demo.next_number(3) == 4\n",
        "index.ts": b"export function plus(n) {return n+1}",
        "spec.ts": (b"import * as demo from './index';\nexpect(demo.plus(2)).toEqual(3);\n"
                          b"assert.equal(demo.plus(1),true);\nassert.deepStrictEqual(demo.plus(3),4);\n"),
    }
    result = run(tmp_path, sample(tmp_path, files))
    assert sorted((c["name"], c["expected"]) for c in result["assertions"]) == [
        ("next_number", 4), ("plus", 3), ("plus", 4)]


def test_test_helpers_are_never_treated_as_production_targets(tmp_path):
    """測試輔助函式不能當成待測產品，也不能阻擋其他有效斷言。
    Test helpers cannot masquerade as production code or block other assertions."""
    files = {
        "test_helpers.js": b"module.exports = n => n;",
        "index.js": b"module.exports = n => n;",
        "index.test.js": (b"const helper = require('./test_helpers');\nconst real = require('./index');\n"
                          b"assert.strictEqual(helper(1), 1);\nassert.strictEqual(real(2), 2);\n"),
    }
    case, = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert case["source"] == "index.js"


def test_group_state_cannot_certify_a_reference(tmp_path):
    """只在先前呼叫改變狀態後才成功的斷言，必須排除。
    Reject observations that only match after a previous call changes state."""
    import shutil

    if not shutil.which("docker"):
        pytest.skip("Docker unavailable")
    info = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", "vibeharness-sandbox:latest"],
                          capture_output=True, text=True)
    if info.returncode:
        pytest.skip("Docker image unavailable")
    image = info.stdout.strip()
    table, pins = sample(tmp_path, {
        "counter.py": b"n = 0\ndef tick(step):\n    global n\n    n += step\n    return n\n",
        "test_counter.py": b"from counter import tick\ndef test_it():\n    assert tick(1) == 1\n    assert tick(2) == 3\n",
    })
    cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
           str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path / "output"), "--execute", image, image]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads((tmp_path / "output/review.json").read_text())["example"]
    assert [c["status"] for c in report["assertions"]] == ["matched", "isolation_gap"]
    ref, = json.loads((tmp_path / "output/references.json").read_text()).values()
    assert ref["expected"] == 1 and ref["isolated_observations"] == ref["observations"]
