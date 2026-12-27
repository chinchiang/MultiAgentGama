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


def test_literal_parametrization_preserves_row_identity(tmp_path):
    """同一行的參數化測試按列區分，拒絕動態引數及被改寫的參數。
    Preserve each parametrized row and reject computed or reassigned arguments."""
    files = {
        "answer.py": b"def ok(n): return n > 0",
        "test_answer.py": b"""import pytest
from answer import ok

@pytest.mark.parametrize("n, expected", [(1, True), (0, False), (dynamic(), False)])
def test_ok(n, expected):
    assert ok(n) is expected

@pytest.mark.parametrize("n", [2])
def test_changed(n):
    n = 0
    assert ok(n) is False

def test_direct():
    assert True == ok(3)
""",
    }
    cases = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert sorted((c["args"][0], c["expected"]) for c in cases) == [(0, False), (1, True), (3, True)]
    assert len({c["assertion_id"] for c in cases}) == 3


def test_node_strict_import_and_aliases(tmp_path):
    """辨識明確的嚴格斷言及匯入別名，排除註解與寬鬆比較。
    Recognize strict imports and aliases without accepting comments or loose equality."""
    files = {
        "index.js": b"export function plus(n) { return n+1 }",
        "index.test.js": b"""import assert from 'node:assert/strict';
import {plus as add} from './index.js';
assert.equal(add(1), 2);
expect(add(2)).to.equal(3);
expect(add(3)).toBe(true);
/*
expect(add(4)).toBe(5);
*/
""",
        "unit.test.js": b"""const assert = require('assert');
const {plus: add} = require('./index.js');
assert.equal(add(5), 6);
assert.strictEqual(add(6), 7);
""",
    }
    cases = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert sorted((c["args"][0], c["expected"]) for c in cases) == [(1, 2), (2, 3), (3, True), (6, 7)]


def test_structured_literal_cases(tmp_path):
    """接受簡單陣列和物件，拒絕指令運算式及同名鍵。
    Accept literal arrays and objects without expressions or duplicate keys."""
    files = {
        "answer.py": b"def items(data): return data['items']",
        "test_answer.py": b"""from answer import items
def test_data():
    assert items({'items': [0, True]}) == [0, True]
    assert items({'items': [0], 'items': [1]}) == [1]
    assert items({'items': unsafe()}) == []
""",
        "index.js": b"export function first(a) {return a[0]}",
        "index.test.js": b"""import {first} from './index.js';
expect(first([1,2])).toBe(1);
assert.deepStrictEqual(first([{"id":1}]), {"id":1});
expect(first([1+2])).toBe(3);
expect(first([{"id":1,"id":2}])).toEqual({"id":2});
expect(first([{"id":1}])).toBe({"id":1});
""",
    }
    cases = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert len(cases) == 3
    assert [c["expected"] for c in cases] == [1, {"id": 1}, [0, True]]


def replay_files(tmp_path, files):
    import shutil

    if not shutil.which("docker"):
        pytest.skip("Docker unavailable")
    images = []
    for tag in ("vibeharness-sandbox:latest", "vibeharness-sandbox-node:latest"):
        info = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", tag], capture_output=True, text=True)
        if info.returncode:
            pytest.skip("Docker image unavailable")
        images.append(info.stdout.strip())
    table, pins = sample(tmp_path, files)
    cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
           str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path / "output"), "--execute", *images]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    return json.loads((tmp_path / "output/review.json").read_text())["example"]


def test_structured_replay_compares_nested_types(tmp_path):
    """巢狀值也要分辨布林與整數，禁止替換成序列化後的近似值。
    Nested booleans must not match integers or lossy serialization."""
    report = replay_files(tmp_path, {
        "answer.py": b"def items(data): return [data]",
        "test_answer.py": b"""from answer import items
def test_data():
    assert items(True) == [1]
    assert items({'a': 2}) == [{'a': 2}]
""",
        "index.js": b"export function first(a) {return a[0]}",
        "index.test.js": b"""import {first} from './index.js';
assert.deepStrictEqual(first([{"id":1}]), {"id":1});
""",
    })
    assert sorted(c["status"] for c in report["assertions"]) == ["disagreement", "matched", "matched"]


def test_typescript_local_dependency_and_missing_package(tmp_path):
    """唯讀沙箱解析本地型別模組，缺失的外部套件須保留缺口。
    Resolve local TypeScript dependencies and retain missing package gaps."""
    report = replay_files(tmp_path, {
        "package.json": b'{"type":"module"}',
        "helper.ts": b"export enum Offset { ONE = 1 }",
        "math.ts": b"import {Offset} from './helper.js'; export function plus(n:number) {return n+Offset.ONE}",
        "missing.ts": b"import 'absent-package'; export function other() {return 2}",
        "index.test.ts": b"""import {plus} from './math.ts';
import {other} from './missing.ts';
expect(plus(1)).toBe(2);
expect(other()).toBe(2);
""",
    })
    good, bad = report["assertions"]
    assert good["status"] == "matched"
    assert bad["status"] == "unavailable" and bad["reason"] == "missing_module"
    assert not report["eligible"]


def test_param_rows_do_not_displace_direct_checks(tmp_path):
    """重複參數不占用多個名額，保留後面的直接斷言。
    Duplicate parameters must not consume the budget and hide later checks."""
    files = {
        "answer.py": b"def plus(n): return n + 1",
        "test_answer.py": (b"import pytest\nfrom answer import plus\n"
                           b"@pytest.mark.parametrize('x', [" + b"1," * 40 +
                           b"])\ndef test_rows(x):\n    assert plus(x) == 2\n"
                           b"def test_direct():\n    assert plus(9) == 10\n"),
    }
    cases = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert [c["expected"] for c in cases] == [2, 10]


def test_package_json_resource_is_data_only(tmp_path):
    """只讀取已核實的套件資源，測試資料仍不得掛載。
    Read verified package resources while keeping fixtures outside the sandbox."""
    report = replay_files(tmp_path, {
        "catalog.py": (b"import json, pathlib\ndef lookup():\n"
                       b"    assert not pathlib.Path('test_data.json').exists()\n"
                       b"    return json.loads(pathlib.Path('catalog.json').read_text())['count']"),
        "catalog.json": b'{"count": 2}',
        "test_data.json": b'{"count": 9}',
        "test_catalog.py": b"from catalog import lookup\ndef test_data():\n    assert lookup() == 2\n",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_shared_sources_block_both_projects(tmp_path):
    """不同提交與擁有者若共用完整原始檔，兩案都須回到來源複核。
    Flag both owners when distinct revisions share production files."""
    table, pins = sample(tmp_path, {"answer.py": b"data = '" + b"a"*512 + b"'",
                                   "test_answer.py": b"def test_it(): pass"})
    rows = list(csv.reader(table.open()))
    row = rows[-1].copy()
    row[:4] = ["second", "https://github.com/other/second", "b"*40, "other/second"]
    with table.open("a", newline="") as f:
        csv.writer(f).writerow(row)
    records = json.loads(pins.read_text())
    second = json.loads(json.dumps(records["example"]))
    second["object"]["oid"] = row[2]
    second["nameWithOwner"] = row[3]
    pins.write_text(json.dumps(dict(records, second=second)))
    with zipfile.ZipFile(tmp_path / "example.zip") as src, zipfile.ZipFile(tmp_path / "second.zip", "w") as dest:
        dest.comment = row[2].encode()
        for path in src.namelist():
            dest.writestr("second-" + row[2] + "/" + path.partition("/")[2], src.read(path))
    run(tmp_path, (table, pins))
    reports = json.loads((tmp_path / "review/review.json").read_text())
    for item in reports.values():
        assert item["tree_match"] and "shared_source" in item["blockers"]
        assert item["shared_source_files"] == 1


def test_predicate_semantics_do_not_create_scalar_conflicts(tmp_path):
    """真值與等值比較分開，保留各語言對空陣列的判定。
    Separate truth tests from equality and honor runtime-specific empty array truth."""
    result = replay_files(tmp_path, {
        "values.py": b"def values(): return []",
        "test_values.py": b"""from values import values
def test_value():
    assert not values()
    assert values() == []
""",
        "index.js": b"export function values() {return []}",
        "index.test.js": b"""import {values} from './index';
expect(values()).toBeTruthy();
expect(values()).toEqual([]);
""",
    })
    assert len(result["assertions"]) == 4
    assert all(c["status"] == "matched" for c in result["assertions"])
    assert "conflicting_reference" not in result["blockers"]


def test_staging_gap_does_not_block_other_targets(tmp_path):
    """個別目標不能掛載時，同批其他來源仍應執行。
    An unstaged target must not suppress other verified modules."""
    report = replay_files(tmp_path, {
        "index.js": b"module.exports = n => n+1",
        "odd name.js": b"module.exports = n => n",
        "test.js": b"""const plus = require('./index.js');
const other = require('./odd name.js');
assert.strictEqual(plus(1), 2);
assert.strictEqual(other(1), 1);
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "staging_gap"]


def test_pinned_baseline_keeps_late_direct_assertions(tmp_path):
    """前輪的斷言即使排序在後面也應保留，結果與答案不得沿用。
    Reserve previously sampled assertions without carrying forward their status."""
    files = {
        "answer.py": b"def plus(n): return n + 1",
        "test_answer.py": (b"from answer import plus\ndef test_direct():\n"
                           + b"".join(f"    assert plus({n}) == {n+1}\n".encode() for n in range(100))),
    }
    table, pins = sample(tmp_path, files)
    initial = run(tmp_path, (table, pins))
    assert len(initial["assertions"]) == 80
    baseline = tmp_path / "baseline.json"
    previous = dict(initial["assertions"][0], line=102, args=[99], expected=999, status="matched")
    baseline.write_text(json.dumps({"example": {"assertions": [previous]}}))
    cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
           str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path / "out"),
           "--baseline", str(baseline), sha(baseline)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads((tmp_path / "out/review.json").read_text())["example"]
    assert len(report["assertions"]) == 80
    late, = [c for c in report["assertions"] if c["args"] == [99]]
    assert late["status"] == "unexecuted" and late["expected"] == 100


def test_backtick_in_string_does_not_hide_real_checks(tmp_path):
    """引號內的反引號不應遮蔽真正的檢查，樣板字串內的假斷言仍須忽略。
    A quoted backtick must not hide checks or expose template contents."""
    tick = bytes([96])
    result = run(tmp_path, sample(tmp_path, {
        "index.js": b"module.exports = n => n",
        "index.test.js": (b"const f = require('./index');\nconst quoted = '" + tick +
                          b"';\nassert.strictEqual(f(1), 1);\nconst sample = " + tick +
                          b"\nassert.strictEqual(f(2), 2);\n" + tick + b";\n"),
    }))
    assert [c["args"] for c in result["assertions"]] == [[1]]


def test_template_url_does_not_open_a_comment(tmp_path):
    """樣板字串的網址不會讓後續斷言被誤認為註解。
    Slashes inside template URLs cannot hide subsequent checks."""
    tick = bytes([96])
    result = run(tmp_path, sample(tmp_path, {
        "index.js": b"module.exports = n => n",
        "index.test.js": (b"const f = require('./index');\nconst url = " + tick +
                          b"https://example.test" + tick + b";\nassert.strictEqual(f(1), 1);\n"),
    }))
    assert [c["args"] for c in result["assertions"]] == [[1]]
