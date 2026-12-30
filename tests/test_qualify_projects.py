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


class LinkTarget(bytes):
    pass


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
            path = "example-" + "a" * 40 + "/" + name
            if isinstance(raw, LinkTarget):
                info = zipfile.ZipInfo(path)
                info.create_system = 3
                info.external_attr = 0o120777 << 16
                z.writestr(info, raw)
            else:
                z.writestr(path, raw)
            oid = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()
            entries.append(dict(name=name, mode=0o120000 if isinstance(raw, LinkTarget) else 33188, type="blob", oid=oid))
    while any("/" in e["name"] for e in entries):
        prefix = max((e["name"] for e in entries), key=lambda name: name.count("/")).rsplit("/", 1)[0]
        children = [e for e in entries if e["name"].startswith(prefix + "/")]
        data = b"".join(f'{e["mode"]:o} '.encode() + e["name"].split("/")[-1].encode()
                        + bytes([0]) + bytes.fromhex(e["oid"]) for e in children)
        subtree = hashlib.sha1(f"tree {len(data)}".encode() + bytes([0]) + data, usedforsecurity=False)
        entries = [e for e in entries if e not in children]
        entries.append(dict(name=prefix, mode=16384, type="tree", oid=subtree.hexdigest()))
        entries.sort(key=lambda e: e["name"] + ("/" if e["type"] == "tree" else ""))
    tree = b"".join(f'{e["mode"]:o} '.encode() + e["name"].encode() + b"\0" + bytes.fromhex(e["oid"]) for e in entries)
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


def replay_files(tmp_path, files, node_image="vibeharness-sandbox-node:latest"):
    import shutil

    if not shutil.which("docker"):
        pytest.skip("Docker unavailable")
    images = []
    for tag in ("vibeharness-sandbox:latest", node_image):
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


def test_multiline_test_frameworks_and_bound_results(tmp_path):
    """支援跨行匯入與相鄰的常數結果，不接受動態計算及已改寫的變數。
    Accept multiline imports and adjacent constant bindings without evaluating expressions."""
    files = {
        "math.js": b"export function inc(n) { return n+1 }",
        "math.spec.js": b"""import {
  inc as add,
} from './math';
expect(
  add(1)
).toBe(2);
const result = add(3);
expect(result).toEqual(4);
t.same(add(4), 5);
it('next', () => expect(add(6)).toBe(7));
let changed = add(8);
changed = 5;
expect(changed).toBe(5);
expect(
  add(run())
).toBe(100);
""",
    }
    cases = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert [(c["line"], c["expected"]) for c in cases] == [(4, 2), (8, 4), (9, 5), (10, 7)]


def test_python_local_imports_and_unittest_predicates(tmp_path):
    """不同測試不可共用區域匯入，也不還原已變更的中間結果。
    Keep local imports scoped and avoid replaying modified intermediate results."""
    files = {"even.py": b"def even(n): return n % 2 == 0",
             "test_even.py": b"""class TestEven:
    def test_predicate(self):
        from even import even as check
        self.assertTrue(check(2))
        self.assertFalse(check(3))
        result = check(4)
        self.assertEqual(result, True)
        result = False
        assert result == False
    def test_other(self):
        assert check(5) == False
"""}
    cases = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert [(c["args"], c["expected"], c["predicate"]) for c in cases] == [
        ([2], True, True), ([3], False, True), ([4], True, False)]


def test_async_framework_checks_await_only_explicit_promises(tmp_path):
    """明確等待完成的測試可擷取，拒絕將未等待的承諾視為回傳值。
    Await explicit asynchronous tests without treating promises as scalar values."""
    report = replay_files(tmp_path, {
        "math.js": b"export async function add(n) {return n+1}",
        "test.js": b"""import {add} from './math.js';
await expect(add(1)).resolves.toBe(2);
expect(await add(2)).toEqual(3);
assert.strictEqual(await add(3), 4);
expect(add(4)).toBe(5);
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 3 + ["unavailable"]


def test_same_module_setup_is_replayed_inside_each_container(tmp_path):
    """重播同一模組明確的前置呼叫，保留獨立執行及無前置的對照。
    Replay the explicit same-module setter in isolation and retain the plain control."""
    report = replay_files(tmp_path, {
        "prefix.ts": b"""let x = '';
export function setInfo(data: unknown, value: string) {x = value}
export function getPrefix() {return x}
""",
        "test.ts": b"""import { setInfo, getPrefix } from './prefix';
expect(getPrefix()).toBe('');
setInfo(null as any, 'abc');
expect(getPrefix()).toBe('abc');
""",
    })
    first, second = report["assertions"]
    assert first["status"] == second["status"] == "matched"
    assert second["isolated_status"] == "matched"
    assert first["call_id"] != second["call_id"]
    assert second["setup"] == {"name": "setInfo", "args": [None, "abc"]}


def test_package_metadata_and_string_subclass(tmp_path):
    """只採用已核實的版本宣告，純字串子類別須保留原始文字。
    Use verified package metadata and preserve the text of string subclasses."""
    report = replay_files(tmp_path, {
        "pyproject.toml": b'[project]\nname = "counter-example"\nversion = "1.4.2"\n',
        "counter.py": b"""from importlib.metadata import version
class Label(str):
    pass
def label():
    return Label(version("counter-example"))
""",
        "test_counter.py": b"from counter import label\ndef test_label():\n    assert label() == '1.4.2'\n",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_dynamic_versions_must_match_commit_and_distribution(tmp_path):
    """拒收其他版本及套件的動態版本紀錄。
    Reject version records for unrelated commits and distributions."""
    table, pins = sample(tmp_path, {
        "pyproject.toml": b'[project]\nname = "example"\ndynamic = ["version"]\n',
        "answer.py": b"def example(): return 4",
        "test_answer.py": b"from answer import example\ndef test_answer():\n    assert example() == 4\n",
    })
    versions = tmp_path / "versions.json"
    for index, (name, rev, expected) in enumerate([("example", "a", 0), ("example", "b", 2), ("other", "a", 2)]):
        versions.write_text(json.dumps({"example": dict(name=name, version="1.2.dev3", commit=rev*40)}))
        folder = tmp_path / str(index)
        cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
               str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(folder),
               "--versions", str(versions), sha(versions)]
        result = subprocess.run(cmd, capture_output=True, text=True)
        assert result.returncode == expected, result.stderr
        if not expected:
            row = json.loads((folder / "review.json").read_text())["example"]
            assert row["assertions"][0]["distribution"]["version"] == "1.2.dev3"


def test_exact_integer_results_preserve_fractional_gaps(tmp_path):
    """精確整數可比對，非整數不得截短成整數。
    Match exact integer-valued real numbers without truncating fractions."""
    report = replay_files(tmp_path, {
        "numbers_demo.py": b"from fractions import Fraction\ndef half(n): return Fraction(n, 2)",
        "test_demo.py": b"""from numbers_demo import half
def test_values():
    assert half(4) == 2
    assert half(5) == 2
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "unavailable"]


def test_typescript_type_only_import_with_pinned_compiler(tmp_path):
    """受信任的映像內編譯器須移除僅用於型別的匯入。
    The image-provided compiler must elide imports used only as types."""
    import os

    image = os.environ.get("VIBEHARNESS_QUALIFY_NODE_IMAGE")
    if not image:
        pytest.skip("Optional compiler image unavailable")
    report = replay_files(tmp_path, {
        "types.ts": b"export interface User { count: number }",
        "math.ts": (b"import {User} from './types'; export function total(n:number) {"
                    b"const u:User = {count:n}; return u.count}"),
        "math.test.ts": b"import {total} from './math';\nexpect(total(2)).toBe(2);",
    }, image)
    assert report["assertions"][0]["status"] == "matched"


def test_local_workspace_does_not_need_an_installed_copy(tmp_path):
    """套件可引用同一封存檔中明確宣告的相依套件，不安裝外部副本。
    Resolve declared workspace dependencies from verified local sources."""
    report = replay_files(tmp_path, {
        "packages/ui/package.json": b'{"name":"@demo/ui","dependencies":{"@demo/value":"workspace:*"}}',
        "packages/ui/index.ts": b"import {n} from '@demo/value'; export function next() {return n+1}",
        "packages/value/package.json": b'{"name":"@demo/value","main":"./index.ts"}',
        "packages/value/index.ts": b"export const n = 1;",
        "packages/ui/test.ts": b"import {next} from './index';\nexpect(next()).toBe(2);",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_tape_and_javascript_object_literals(tmp_path):
    """只接受固定的物件與串列，忽略套件的描述文字和動態屬性。
    Parse literal Tape checks, without evaluating messages, getters or computed properties."""
    cases = run(tmp_path, sample(tmp_path, {
        "index.js": b"module.exports = n => n",
        "index.test.js": b"""const test = require('tape');
const echo = require('./index');
t.equal(echo('abc'), 'abc', 'label');
t.equal(echo('def'), 'def');
t.deepEqual(echo({tags: ['a', false, null]}), {tags: ['a', false, null]}, 'copy');
expect(echo({foo: 1})).toEqual({foo: 1});
expect(echo({foo: run()})).toEqual({foo: 1});
expect(echo({['a']: 1})).toEqual({a: 1});
expect(echo({foo: 1, foo: 2})).toEqual({foo: 2});
expect(echo({__proto__: {}})).toEqual({});
""",
    }))["assertions"]
    assert [c["expected"] for c in cases] == ["abc", "def", {"tags": ["a", False, None]}, {"foo": 1}]


def test_typescript_package_metadata_and_declared_alias(tmp_path):
    """TypeScript 可讀取套件資訊，只解析宣告的本地路徑別名。
    Read package metadata and resolve the exact local alias declared by the project."""
    report = replay_files(tmp_path, {
        "packages/demo/package.json": b'{"name":"demo","version":"1.0.1","type":"module"}',
        "packages/demo/tsconfig.json": b'{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}',
        "packages/demo/src/add.ts": b"export function add(n:number) {return n+1}",
        "packages/demo/src/index.ts": (b"import pkg from '../package.json'; import {add} from '@/add';"
                                       b"export function name(n:number) {return pkg.version + add(n)}"),
        "packages/demo/test.ts": b"import {name} from './src/index';\nexpect(name(1)).toBe('1.0.12');",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_async_python_and_unittest_collections(tmp_path):
    """只等待顯式 await，確認串列及空值斷言語意。
    Resolve explicit awaits, list equality and None assertions."""
    report = replay_files(tmp_path, {
        "reading.py": (b"async def read(n): return [n]\n"
                       b"def stop(): return None\n"),
        "test_reading.py": b"""from reading import read, stop
class TestReader:
    async def test_read(self):
        self.assertListEqual(await read(3), [3])
        assert await read(4) == [4]
        self.assertIsNone(stop())
""",
    })
    assert len(report["assertions"]) == 3
    assert all(c["status"] == "matched" for c in report["assertions"])


def test_local_index_import_and_navigation_fixture(tmp_path):
    """支援明確的瀏覽器模擬值，還原前置狀態，不改變其他斷言。
    Bind a literal user agent to one assertion and restore the previous state."""
    report = replay_files(tmp_path, {
        "package.json": b'{"type":"module"}',
        "index.ts": b"export function isExample() {return navigator.userAgent === 'Example/1.0'}",
        "caller.ts": b"import { isExample } from '.'; export function called() {return isExample()}",
        "test.ts": b"""import {called} from './caller';
const browser =
    "Example/1.0";
jest.spyOn(navigator, "userAgent", "get").mockReturnValue(
  browser
);
expect(called()).toBe(true);
expect(called()).toBe(false);
""",
    })
    cases = report["assertions"]
    assert len(cases) == 2 and all(c["status"] == "matched" for c in cases)
    assert cases[0]["call_id"] != cases[1]["call_id"]


def test_typescript_named_package_version(tmp_path):
    report = replay_files(tmp_path, {
        "package.json": b'{"type":"module","version":"2.0.0"}',
        "index.ts": b"import {version} from './package.json'; export function read() {return version}",
        "test.ts": b"import {read} from './index';\nexpect(read()).toBe('2.0.0');",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_temporary_path_fixture(tmp_path):
    """只重建空白檔案與目錄連結，避免污染下一個測試。
    Restore a temporary command search path after one call."""
    report = replay_files(tmp_path, {
        "lookup.py": b"""import os, shutil
def found():
    return bool(os.path.islink(os.environ['PATH']) and shutil.which('demo_cmd'))
""",
        "tests/conftest.py": b"""def make_exes(directory, names):
    for name in names:
        exe = directory / name
        exe.touch()
        exe.chmod(0o755)
""",
        "tests/test_lookup.py": b"""from lookup import found
from .conftest import make_exes
def test_search(tmp_path, monkeypatch):
    real = tmp_path / 'bin'
    real.mkdir()
    make_exes(real, ['demo_cmd'])
    link = tmp_path / 'link'
    link.symlink_to(real, target_is_directory=True)
    monkeypatch.delenv('EDITOR', raising=False)
    monkeypatch.setenv('PATH', str(link))
    assert found() == True
def test_plain():
    assert found() == False
""",
    })
    a, b = report["assertions"]
    assert a["status"] == b["status"] == "matched"
    assert a["call_id"] != b["call_id"]


def test_chai_literals_and_end_of_line_comments(tmp_path):
    """區分 Chai 的嚴格布林值和真值判斷，略過註解內容。
    Separate Chai boolean checks from truthiness and ignore commented checks."""
    files = {
        "index.js": b"module.exports = v => v;",
        "index.test.js": b"""const echo = require('./index'); // implementation
expect(echo('https://example.org')).to.be.ok; // truthiness
expect(echo(false)).to.be.false;
expect(echo(true)).to.be.true;
expect(echo(null)).to.be.null;
expect(echo([1])).to.deep.equal([1]);
// expect(echo('extra')).to.be.ok;
expect(echo(1)).not.to.be.true;
expect(echo([2])).to.equal([2]);
""",
    }
    cases = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert [(c["expected"], c["predicate"]) for c in cases] == [
        (True, True), (False, False), (True, False), (None, False), ([1], False)]


def test_unreadable_batch_output_retries_by_source(tmp_path):
    """其他模組輸出雜訊時，仍可重試乾淨的來源。雜訊本身不能被採認。
    Recover unaffected sources while rejecting output polluted by another module."""
    report = replay_files(tmp_path, {
        "clean.js": b"console.log(123); module.exports = n => n",
        "noisy.js": b"require('node:fs').writeSync(1, 'noise'); module.exports = n => n",
        "test.js": b"""const clean = require('./clean');
const noisy = require('./noisy');
assert.strictEqual(clean(1), 1);
assert.strictEqual(noisy(2), 2);
""",
    })
    clean, noisy = report["assertions"]
    assert clean["status"] == clean["isolated_status"] == "matched"
    assert noisy["status"] == "execution_gap"


def test_invalid_output_isolated_within_one_module(tmp_path):
    """同檔函式分組重試，仍拒絕無效輸出。
    Retry distinct functions in one module and reject the noisy group."""
    report = replay_files(tmp_path, {
        "lib.js": b"exports.clean = n => { console.log(123); return n }; exports.noisy = n => {require('node:fs').writeSync(1, 'noise'); return n}",
        "test.js": b"""const lib = require('./lib');
assert.strictEqual(lib.clean(1), 1);
assert.strictEqual(lib.noisy(2), 2);
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "execution_gap"]


def test_local_values_and_keyword_arguments(tmp_path):
    """還原純常值和具名引數，拒絕動態展開及改寫。
    Resolve literal bindings and keywords, rejecting dynamic expansion and reassignment."""
    files = {"calc.py": b"def add(n, *, step): return n+step",
             "test_calc.py": b"""from calc import add
def test_add():
    n = 2
    delta = 3
    assert add(n, step=delta) == 5
    assert add(2, step=4) == 6
    assert add(2, **options) == 8
def test_change():
    n = 1
    n = 2
    assert add(n, step=7) == 9
def test_unknown():
    delta = source()
    assert add(1, step=delta) == 3
"""}
    cases = run(tmp_path, sample(tmp_path, files))["assertions"]
    assert [(c["args"], c["kwargs"]) for c in cases] == [([2], {"step": 3}), ([2], {"step": 4})]
    assert len({c["call_id"] for c in cases}) == 2


def test_javascript_bound_arguments_and_escapes(tmp_path):
    """只代換整個引數，不改寫字串內容或運算式。
    Substitute whole arguments only, preserving strings and rejecting expressions."""
    cases = run(tmp_path, sample(tmp_path, {
        "lib.js": b"exports.join = (x, y) => x + y",
        "test.js": br"""const { join } = require('./lib');
const first = "a";
const last = 'b';
expect(join(first, last)).toBe('ab');
t.is(join('\n', 'last'), '\nlast');
const x = make();
expect(join(x, 'a')).toBe('a');
const y = 'yes';
expect(join(y + '!', 'a')).toBe('yes!a');
const z = 'bad';
mutate();
expect(join(z, 'a')).toBe('bada');
""",
    }))["assertions"]
    assert [c["args"] for c in cases] == [["a", "b"], ["\n", "last"]]


def test_indirect_results_respect_assignment_boundaries(tmp_path):
    """透過相鄰別名回溯函式，遇到其他敘述即停止。
    Trace adjacent result aliases without crossing unrelated statements."""
    cases = run(tmp_path, sample(tmp_path, {
        "calc.py": b"def add(n, *, step): return n+step",
        "test_calc.py": b"""from calc import add
def test_add():
    n = 2
    result = add(n, step=3)
    output = result
    assert output == 5
    other = add(0, step=4)
    mutate()
    assert other == 4
""",
        "lib.js": b"module.exports = n => n+1;",
        "test.js": b"""const next = require('./lib');
const n = 4;
const value = next(n);
const result = value;
assert.strictEqual(result, 5);
const v = next(2);
mutate();
t.is(v, 3);
""",
    }))["assertions"]
    assert sorted((c["args"], c["expected"]) for c in cases) == [([2], 5), ([4], 5)]


def test_should_and_assume_positive_checks(tmp_path):
    """正向斷言可追溯來源，否定式與未匯入的同名函式不採用。
    Keep positive assertions only and require an explicit assume import."""
    cases = run(tmp_path, sample(tmp_path, {
        "index.js": b"exports.isOne = n => n === 1;",
        "test/a.js": b"""var assume = require('assume')
  , lib = require('../');
var answer = lib.isOne(1);
answer.should.equal(true);
answer.should.not.equal(false);
assume(lib.isOne(2)).to.be.false();
assume(lib.isOne(3)).not.to.be.true();
lib.isOne(4).should.be.false();
""",
        "test/b.js": b"const lib = require('..');\nassume(lib.isOne(5)).to.be.false();",
    }))["assertions"]
    assert [(c["args"], c["expected"]) for c in cases] == [([1], True), ([2], False), ([4], False)]


def test_package_self_import_requires_a_declared_entry(tmp_path):
    """只接受套件自身及明確宣告的來源，不猜測未建置的路徑。
    Resolve only declared self imports and explicit build sources."""
    cases = run(tmp_path, sample(tmp_path, {
        "package.json": b'{"name":"demo","exports":{".":{"default":"./dist/index.js"},"./tool":"./tool.js"}}',
        "tsdown.config.ts": b'const config = {\n  entry: ["src/index.ts"],\n};\nexport default defineConfig(config);',
        "src/index.ts": b"export function inc(n:number) {return n+1}",
        "tool.js": b"exports.next = n => n+1;",
        "test.ts": b"""import { inc } from "demo";
const {next} = require('demo/tool');
import { wrong } from "other";
import { hidden } from "demo/private";
expect(inc(2)).toBe(3);
expect(next(1)).toBe(2);
expect(wrong(0)).toBe(1);
expect(hidden(0)).toBe(1);
""",
        "private.js": b"exports.hidden = n => n+1;",
    }))["assertions"]
    assert [c["source"] for c in cases] == ["src/index.ts", "tool.js"]


def test_pytest_named_rows_and_reassigned_locals(tmp_path):
    """只採用具靜態識別碼且沒有標記的參數列。
    Keep literal rows with optional static IDs, excluding marks and rewritten parameters."""
    cases = run(tmp_path, sample(tmp_path, {
        "lib.py": b"def inc(n): return n+1",
        "test_lib.py": b"""import pytest
from lib import inc
@pytest.mark.parametrize("n, expected", [
    pytest.param(1, 2, id="first"),
    pytest.param(3, 4, marks=pytest.mark.skip),
    pytest.param(5, 6, id=dynamic()),
])
def test_rows(n, expected):
    assert inc(n) == expected
def test_shadow(n):
    n = 7
    assert inc(n) == 8
""",
    }))["assertions"]
    assert [c["args"] for c in cases] == [[1]]


def test_literal_each_tables(tmp_path):
    """逐列驗證參數與預期值，不代入動態資料或修改後的參數。
    Bind literal each rows without accepting dynamic data or mutated parameters."""
    cases = run(tmp_path, sample(tmp_path, {
        "lib.js": b"exports.inc = n => n+1;",
        "test.js": b"""import {inc} from './lib';
test.each([
  [1, 2],
  [3, 4],
])('increment', (value, expected) => {
  expect(inc(value)).toBe(expected);
});
it.each([{input: 6, output: 7}])("add", ({ input, output }) => {
  expect(inc(input)).toEqual(output);
});
test.each([[run(), 9]])('dynamic', (n, y) => {
  expect(inc(n)).toBe(y);
});
test.each([[0, 1]])('changed', (n, y) => {
  n = 8;
  expect(inc(n)).toBe(y);
});
""",
    }))["assertions"]
    assert [(c["line"], c["args"], c["expected"]) for c in cases] == [
        (6, [1], 2), (6, [3], 4), (9, [6], 7)]


def test_baseline_keeps_conflicting_rows_at_one_location(tmp_path):
    """樣本額滿時保留同一呼叫的相衝答案，避免遺漏阻擋原因。
    Keep conflicting rows at one location even when the sample is full."""
    table, pins = sample(tmp_path, {
        "lib.py": b"def inc(n): return n+1",
        "test_lib.py": (b"import pytest\nfrom lib import inc\ndef test_early():\n"
                        + b"".join(f"    assert inc({n}) == {n+1}\n".encode() for n in range(80))
                        + b"@pytest.mark.parametrize('x, y', [(99, 100), (99, 101)])\n"
                        + b"def test_late(x, y):\n    assert inc(x) == y\n"),
    })
    entry = dict(test="test_lib.py", source="lib.py", name="inc", args=[99], line=86, predicate=False)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"example": {"assertions": [dict(entry, expected=y) for y in (100, 101)]}}))
    subprocess.run([sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
                    str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path / "out"),
                    "--baseline", str(baseline), sha(baseline)], check=True)
    report = json.loads((tmp_path / "out/review.json").read_text())["example"]
    assert "conflicting_reference" in report["blockers"]
    assert len(report["assertions"]) == 80


def test_replay_bound_values_and_self_imports(tmp_path):
    """實跑時保留具名引數、呼叫識別碼及來源。
    Verify keyword delivery, distinct call identities and self imports in isolation."""
    report = replay_files(tmp_path, {
        "lib.py": b"def add(n, *, step): return n+step",
        "test_lib.py": b"""from lib import add
def test_steps():
    value = 2
    result = add(value, step=3)
    assert result == 5
    assert add(2, step=4) == 6
""",
        "package.json": b'{"name":"demo","main":"./index.js"}',
        "index.js": b"exports.add = (x, y) => x+y;",
        "test.js": b"""const {add} = require('demo');
const n = 3;
const a = add(n, 1);
a.should.equal(4);
""",
    })
    cases = report["assertions"]
    assert len({c["call_id"] for c in cases}) == 3
    assert all(c["status"] == c["isolated_status"] == "matched" for c in cases)


def test_commonjs_state_before_indirect_result(tmp_path):
    """保留同一 CommonJS 物件的前置設定，不能跨越其他呼叫。
    Preserve setup on the same CommonJS receiver without crossing an intervening call."""
    report = replay_files(tmp_path, {
        "src/index.js": b"module.exports = require('./factory')()",
        "src/factory.js": b"""module.exports = () => ({
  names: [], skips: [],
  enable(s) { this.value = s; },
  disable() { const value = this.value; this.value = ''; return value; }
});""",
        "test.js": b"""const service = require('./src');
service.enable('one');
const first = service.disable();
assert.deepStrictEqual(first, 'one');
service.enable('two');
const saved = [...service.names];
const second = service.disable();
assert.deepStrictEqual(second, 'two');
service.enable('three');
reset();
const third = service.disable();
assert.deepStrictEqual(third, 'three');
""",
    })
    first, second, third = report["assertions"]
    assert first["isolated_status"] == second["isolated_status"] == "matched"
    assert first["call_id"] != second["call_id"]
    assert "setup" not in third and third["status"] != "matched"


def test_bounded_loop_rows_and_structured_arguments(tmp_path):
    """只展開有界常值列與單一斷言，不執行產生器或改寫。
    Expand bounded literal rows with one check and no generators or mutation."""
    cases = run(tmp_path, sample(tmp_path, {
        "lib.py": b"def read(data): return data['items'][0]",
        "test_lib.py": b"""from lib import read
def test_data():
    for n, expected in [(1, 1), (2, 2), (source(), 3)]:
        assert read({'items': [n]}) == expected
    for n in factory():
        assert read({'items': [n]}) == 9
    for n in [3]:
        n += 1
        assert read({'items': [n]}) == 4
""",
        "lib.js": b"exports.read = data => data.x;",
        "test.js": b"""const {read} = require('./lib');
const rows = [[{x: 4}, 4], [{x: 5}, 5]];
for (const [obj, expected] of rows) {
  expect(read(obj)).toEqual(expected);
}
for (const [obj, expected] of factory()) {
  expect(read(obj)).toEqual(expected);
}
""",
    }))["assertions"]
    assert sorted(c["expected"] for c in cases) == [1, 2, 4, 5]
    assert next(c for c in cases if c["expected"] == 2)["args"] == [{"items": [2]}]


def test_replay_member_paths_and_instances(tmp_path):
    """保留索引與方法的呼叫身分，排除動態路徑、私有欄位和原型。
    Include indices and methods in call identity and reject dynamic paths and prototypes."""
    cases = replay_files(tmp_path, {
        "lib.py": b"""class Box:
    def __init__(self, n): self.n = n
    def read(self, delta): return {'values': [self.n, self.n + delta]}
""",
        "test_lib.py": b"""from lib import Box
def test_read():
    item = Box(3)
    assert item.read(2)['values'][1] == 5
    assert Box(3).n == 3
    assert Box(3).__dict__ == {}
    assert Box(3).read(1)[key] == 2
""",
        "index.js": b"""exports.make = () => ({values: [4,5]});
exports.Box = class { constructor(n) {this.n=n} read(d) {return [this.n+d]} };""",
        "test.js": b"""const {make, Box} = require('./index');
expect(make().values[0]).toBe(4);
const result = make();
expect(result.values[1]).toBe(5);
expect(new Box(4).read(2)[0]).toBe(6);
expect(make().values[key]).toBe(7);
expect(make().__proto__).toEqual({});
""",
    })["assertions"]
    assert sorted(c["expected"] for c in cases) == [3, 4, 5, 5, 6]
    assert len({c["call_id"] for c in cases}) == 5
    assert all(c["isolated_status"] == "matched" for c in cases)


def test_scoped_terminal_and_proxy_fixtures(tmp_path):
    """以不同呼叫身分隔離終端機模擬與代理變數，不能注入任意環境設定。
    Isolate terminal mocks and proxy variables without forwarding arbitrary environment keys."""
    cases = replay_files(tmp_path, {
        "display.py": b"""import sys, os
def flag(): return sys.stdout.isatty() or bool(os.environ.get('FORCE_COLOR'))
""",
        "test_display.py": b"""import os
from display import flag
def test_tty(monkeypatch):
    monkeypatch.setattr(os, 'isatty', lambda fd: True)
    monkeypatch.setattr('sys.stdout.isatty', lambda: True)
    monkeypatch.setattr('sys.stdout.fileno', lambda: 1)
    assert flag() is True
def test_color(monkeypatch):
    monkeypatch.setenv('FORCE_COLOR', 'yes')
    assert flag() is True
def test_plain():
    assert flag() is False
""",
        "lib.js": b"exports.proxy = () => process.env.HTTP_PROXY || '';",
        "test.js": b"""const {proxy} = require('./lib');
it('one', () => {
  process.env.HTTP_PROXY = 'http://example.invalid';
  assert.strictEqual(proxy(), 'http://example.invalid');
});
it('two', () => {
  assert.strictEqual(proxy(), '');
});
""",
    })["assertions"]
    assert len({c["call_id"] for c in cases}) == 5
    assert all(c["isolated_status"] == "matched" for c in cases)


def test_test_kind_inventory_excludes_type_checks_and_helpers(tmp_path):
    """編譯期程式與輔助檔不可增加可重播樣本。
    Exclude type tests and helper-only files from runtime coverage."""
    report = run(tmp_path, sample(tmp_path, {
        "lib.ts": b"export function inc(n: number) {return n+1}",
        "tests/runtime.ts": b"import {inc} from '../lib';\nexpect(inc(1)).toBe(2);",
        "index.test-d.ts": b"import {inc} from './lib';\nexpect(inc(2)).toBe(3);",
        "lib.type.test.ts": b"import type {X} from './lib';\ntype Y = X;",
        "tests/helper.ts": b"export const demo = () => 3;",
        "test/__init__.py": b"",
    }))
    assert report["test_kinds"] == {"runtime": 1, "compile_only": 2, "not_applicable": 2, "unknown": 0}
    assert [c["args"] for c in report["assertions"]] == [[1]]


def test_declared_python_workspace_source(tmp_path):
    """只啟用明確列出的工作區套件，其他目錄不得進入搜尋路徑。
    Resolve explicit workspace members without exposing undeclared sibling packages."""
    cases = replay_files(tmp_path, {
        "pyproject.toml": b"""[tool.uv.workspace]
members = ["src/local-types", "src/unused"]
[tool.uv.sources]
local-types = {workspace = true}
""",
        "src/local-types/pyproject.toml": b'[project]\nname="local-types"\nversion="1.0"',
        "src/local-types/local_types/__init__.py": b"N = 6",
        "src/unused/unused/__init__.py": b"N = 8",
        "src/lib.py": b"""def run():
    from local_types import N
    return N
def unknown():
    from unused import N
    return N
""",
        "test_lib.py": b"from lib import run, unknown\ndef test_data():\n    assert run() == 6\n    assert unknown() == 8",
    })["assertions"]
    assert cases[0]["status"] == "matched"
    assert cases[1]["reason"] == "missing_module"


def test_multiline_loop_and_structured_member_result(tmp_path):
    """多行表與巢狀物件仍須以常值完整解析，不採用含函式的欄位。
    Require literal multiline tables and nested inputs without computed fields."""
    cases = run(tmp_path, sample(tmp_path, {
        "lib.js": b"exports.echo = x => x;",
        "test.js": b"""const {echo} = require('./lib');
const rows = [
  ['abc', 'abc'],
  ['xyz', 'xyz'],
];
for (const [input, expected] of rows) {
  expect(echo(input)).toBe(expected);
}
expect(echo({values: [3]}).values[0]).toBe(3);
expect(echo({values: [unknown()]}).values[0]).toBe(8);
""",
    }))["assertions"]
    assert [c["expected"] for c in cases] == [3, "abc", "xyz"]


def test_fixture_covers_await_and_returned_method(tmp_path):
    """等待及回傳物件的方法必須保留同一模擬環境。
    Keep the fixture active across await and member invocation."""
    cases = replay_files(tmp_path, {
        "display.py": b"""import os
async def flag(): return os.environ.get('NO_COLOR')
class View:
    def read(self): return os.environ.get('NO_COLOR')
""",
        "test_display.py": b"""from display import flag, View
async def test_await(monkeypatch):
    monkeypatch.setenv('NO_COLOR', 'enabled')
    assert await flag() == 'enabled'
def test_method(monkeypatch):
    monkeypatch.setenv('NO_COLOR', 'enabled')
    assert View().read() == 'enabled'
""",
    })["assertions"]
    assert len(cases) == 2 and all(c["status"] == "matched" for c in cases)


def test_stacked_rows_and_reversed_input_preserve_baseline(tmp_path):
    """組合互異的純量參數表，反向比較仍可讀取原始輸入。
    Combine distinct literal tables and retain reversed comparisons with local inputs."""
    cases = run(tmp_path, sample(tmp_path, {
        "lib.py": b"def echo(x): return x",
        "test_lib.py": b"""import pytest
from lib import echo
def test_reverse():
    data = {'items': [2]}
    assert data == echo(data)
@pytest.mark.parametrize('key', ['NO_COLOR', 'ANSI_COLORS_DISABLED'])
@pytest.mark.parametrize('value', ['1', '0'])
def test_env(monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    assert echo(1) == 1
""",
    }))["assertions"]
    assert cases[0]["args"] == [{"items": [2]}]
    assert len({c["call_id"] for c in cases}) == 5
    assert all("fixture" in c for c in cases[1:])


def test_javascript_extension_resolution_and_class_getter(tmp_path):
    """只有唯一的相對來源與明確建構實例的公開讀取器可重播。
    Resolve unique relative sources and public getters on explicit class instances."""
    cases = replay_files(tmp_path, {
        "package.json": b'{"type":"module"}',
        "const.js": b"export const n = 3;",
        "box.js": b"""import {n} from './const';
export class Box { get size() {return n} }
export function create() {return {get size() {return n}}}
""",
        "test.js": b"""import {Box, create} from './box.js';
const box = new Box();
expect(box.size).toBe(3);
expect(create().size).toBe(3);
""",
    })["assertions"]
    assert cases[0]["status"] == "matched"
    assert cases[1]["reason"] == "runtime_error"


def test_explicit_locale_registration(tmp_path):
    """只重播確實匯入的本地語系模組，不能猜測缺失的註冊。
    Replay local locale imports without inventing a registration."""
    cases = replay_files(tmp_path, {
        "package.json": b'{"name":"example","type":"module","main":"bundle.js"}',
        "src/index.js": b"""const active = new Set();
export default function create() {
    return {locale: name => active.has(name)};
}
create.register = name => active.add(name);""",
        "src/locale/fr.js": b"import create from 'example'; create.register('fr'); export default 'fr';",
        "src/locale/de.js": b"import create from 'example'; create.register('de'); export default 'de';",
        "test.js": b"""import create from './src'
import fr from './src/locale/fr'
expect(create().locale('fr')).toBe(true);
expect(create().locale('de')).toBe(false);
""",
    })["assertions"]
    assert len(cases) == 2 and all(c["status"] == "matched" for c in cases)


def test_explicit_generated_version_paths(tmp_path):
    """只接受明列的版本檔，且不能覆寫既有原始碼。
    Honor declared version files without replacing existing sources."""
    for i, (tool, path) in enumerate([
        ('[tool.hatch.build.hooks.vcs]\nversion-file', 'lib/_version.py'),
        ('[tool.setuptools_scm]\nwrite_to', 'lib/version.py'),
    ]):
        folder = tmp_path / str(i)
        folder.mkdir()
        table, pins = sample(folder, {
            "pyproject.toml": f'[project]\nname="example"\ndynamic=["version"]\n{tool}="{path}"'.encode(),
            "lib/__init__.py": b"def read(): return 1",
            "test_lib.py": b"from lib import read\ndef test_read(): assert read() == 1",
        })
        versions = folder / "versions.json"
        versions.write_text(json.dumps({"example": dict(name="example", version="2.3", commit="a"*40)}))
        subprocess.run([sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
                        str(table), sha(table), str(pins), sha(pins), str(folder), str(folder / "out"),
                        "--versions", str(versions), sha(versions)], check=True)
        row = json.loads((folder / "out/review.json").read_text())["example"]
        assert row["assertions"][0]["distribution"]["generated"] == path


def test_side_effect_locale_and_explicit_extension(tmp_path):
    """只套用測試頂層明列的本地擴充，不能載入未啟用的模組。
    Apply explicit local extensions and side-effect locale imports only."""
    cases = replay_files(tmp_path, {
        "package.json": b'{"name":"example","type":"module"}',
        "src/index.js": b"""const active = new Set();
export default function create() {return {locale: name => active.has(name) && create.ready}}
create.register = name => active.add(name);
create.extend = plugin => plugin(create);""",
        "src/locale/fr.js": b"import create from 'example'; create.register('fr');",
        "src/plugin/main/index.js": b"export default api => {api.ready = !api.ready};",
        "src/plugin/unused/index.js": b"export default api => {api.ready = false};",
        "test.js": b"""import create from './src'
import main from './src/plugin/main'
import unused from './src/plugin/unused'
import './src/locale/fr'
create.extend(main)
expect(create().locale('fr')).toBe(true);
""",
    })["assertions"]
    assert cases[0]["status"] == "matched"


def test_self_project_excluded_before_replay(tmp_path):
    """自身專案不得提供盲測答案。
    Exclude our repository before collecting holdout answers."""
    table, pins = sample(tmp_path)
    for path in (table, pins):
        path.write_text(path.read_text().replace("acme/example", "chinchiang/multiagentgama"))
    row = run(tmp_path, (table, pins))
    assert "self_project" in row["blockers"] and not row["eligible"]
    assert not row["assertions"]


def test_grouped_diagnostics_keep_unresolved_conflicts(tmp_path):
    """即使有吻合的觀察，也要標明衝突群組且不採用答案。
    Group contradictory expectations and withhold even matching observations."""
    row = replay_files(tmp_path, {
        "f.py": b"def f(): return 1",
        "test_f.py": b"from f import f\ndef test_f():\n    assert f() == 1\n    assert f() == 2",
    })
    group, = row["conflicts"]
    assert group["call_id"] == row["assertions"][0]["call_id"]
    assert set(group["members"]) == {x["assertion_id"] for x in row["assertions"]}
    assert group["outcomes"] == {"matched": 1, "disagreement": 1}
    assert not json.loads((tmp_path / "output/references.json").read_text())


def test_replay_environment_transitions(tmp_path):
    """只重播明列的環境變數，辨識清除與後續覆寫。
    Bind explicit environment deletion and reassignment to call identity."""
    row = replay_files(tmp_path, {
        "a.js": b"exports.value = () => process.env.TIMING || 'unset'",
        "test.js": b"""const {value} = require('./a')
it('env', () => {
  delete process.env.TIMING;
  expect(value()).toBe('unset');
  process.env.TIMING = '12';
  expect(value()).toBe('12');
  process.env.TIMING = '13';
  expect(value()).toBe('13');
})
""",
    })
    assert len({c["call_id"] for c in row["assertions"]}) == 3
    assert all(c["isolated_status"] == "matched" for c in row["assertions"])


def test_literal_proxy_and_runner_controls(tmp_path):
    """本機代理助手與執行器的明列條件應可分辨。
    Distinguish explicit proxy helper and runner controls."""
    report = replay_files(tmp_path, {
        "a.js": b"""exports.proxy = () => process.env.NO_PROXY === process.env.no_proxy && process.env.NO_PROXY
exports.runner = () => process.env.npm_config_user_agent || process.argv[1]""",
        "test.js": b"""const {proxy, runner} = require('./a')
const setNoProxy = (value) => {
  process.env.no_proxy = value;
  process.env.NO_PROXY = value;
};
it('a', () => {
  setNoProxy('example.org');
  expect(proxy()).toBe('example.org');
})
it('b', () => {
  const savedAgent = process.env.npm_config_user_agent
  delete process.env.npm_config_user_agent
  process.argv[1] = '/usr/local/bin/runner'
  expect(runner()).toBe('/usr/local/bin/runner')
})
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "matched"]


def test_scoped_python_mock_controls(tmp_path):
    """重播沒有檔案描述元的輸出與明列的設定目錄。
    Replay a stream without a descriptor and a literal config directory."""
    report = replay_files(tmp_path, {
        "a.py": b"""import os, sys
def color():
    try: return os.isatty(sys.stdout.fileno())
    except OSError: return sys.stdout.isatty()
def config(): return os.environ.get('XDG_CONFIG_HOME') or os.path.expanduser('~/.config')
""",
        "test_a.py": b"""import pytest
from a import color, config
@pytest.mark.parametrize('flag', [True, False])
def test_color(monkeypatch, flag):
    class MockStdout:
        def fileno(self):
            raise OSError
        def isatty(self):
            return flag
    monkeypatch.setattr('sys.stdout', MockStdout())
    assert color() == flag
def test_home(monkeypatch):
    monkeypatch.setenv('XDG_CONFIG_HOME', '/home/tester/config')
    assert config() == '/home/tester/config'
def test_default(monkeypatch):
    monkeypatch.delenv('XDG_CONFIG_HOME', raising=False)
    monkeypatch.setattr('os.path.expanduser', lambda _path: '/home/tester/.config')
    assert config() == '/home/tester/.config'
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 4
    assert not report["conflicts"]


def test_package_resource_in_isolation(tmp_path):
    """單獨重播也需要套件初始化資料，禁止帶入答案。
    Stage package initialization data in isolation without answer files."""
    report = replay_files(tmp_path, {
        "demo/__init__.py": b"""from pathlib import Path
data = Path(__file__).with_name('index.toml').read_text()
assert not Path(__file__).with_name('expected.json').exists()
""",
        "demo/tools/__init__.py": b"",
        "demo/tools/f.py": b"from demo import data\ndef f(): return data",
        "demo/index.toml": b"limit=10",
        "demo/expected.json": b"{}",
        "test_f.py": b"from demo.tools.f import f\ndef test_f(): assert f() == 'limit=10'",
    })
    case, = report["assertions"]
    assert case["status"] == "matched" and case["isolated_status"] == "matched"
    assert case["resources"] == {"demo/index.toml": hashlib.sha256(b"limit=10").hexdigest()}


def test_local_interceptor_replay(tmp_path):
    """只呼叫同目錄中明確匯入的攔截器。
    Replay a directly imported sibling interceptor."""
    report = replay_files(tmp_path, {
        "externalDataInterceptor.js": b"exports.externalDataInterceptor={interceptFile(k,v){this[k]=v}}",
        "readFile.js": b"exports.readFile=async k=>require('./externalDataInterceptor').externalDataInterceptor[k]",
        "test.js": b"""import { externalDataInterceptor } from "./externalDataInterceptor";
import { readFile } from "./readFile";
it("reads", async () => {
  externalDataInterceptor.interceptFile("abc", "text");

  expect(await readFile("abc")).toEqual("text");
});
""",
    })
    case, = report["assertions"]
    assert case["status"] == "matched" and case["isolated_status"] == "matched"


def test_declared_mini_database(tmp_path):
    """僅掛載明列的小型資料庫輸入，不執行測試設定檔。
    Replay just the declared mini database inputs without running conftest."""
    report = replay_files(tmp_path, {
        "wn/__init__.py": b"""from pathlib import Path
class Config: pass
config = Config()
class Database:
    def clear_connections(self): pass
_db = Database()
def add(path):
    assert not path.with_name('answers.xml').exists()
    with (config.data_directory / 'db').open('a') as stream: stream.write(path.read_text())
def query(): return (config.data_directory / 'db').read_text()
""",
        "tests/conftest.py": b"""import pytest
raise RuntimeError()
@pytest.fixture(scope="session")
def datadir():
    return Path(__file__).parent / "data"
@pytest.fixture(scope="session")
def mini_db_dir(datadir, tmp_path_factory):
    dir = tmp_path_factory.mktemp("wn_data_mini")
    with pytest.MonkeyPatch.context() as m:
        m.setattr(wn.config, "data_directory", dir)
        wn.add(datadir / "mini-lmf-1.0.xml")
        wn.add(datadir / "mini-ili.tsv")
        wn._db.clear_connections()
    return Path(dir)
@pytest.fixture
def mini_db(monkeypatch, mini_db_dir):
    with monkeypatch.context() as m:
        m.setattr(wn.config, "data_directory", mini_db_dir)
        yield
        wn._db.clear_connections()
""",
        "tests/data/mini-lmf-1.0.xml": b"x",
        "tests/data/mini-ili.tsv": b"y",
        "tests/data/answers.xml": b"no",
        "tests/test_query.py": b"""import pytest
import wn
@pytest.mark.usefixtures("mini_db")
def test_query():
    assert wn.query() == "xy"
""",
    })
    case, = report["assertions"]
    assert case["status"] == "matched" and case["isolated_status"] == "matched"
    assert set(case["resources"]) == {"tests/data/mini-lmf-1.0.xml", "tests/data/mini-ili.tsv"}


def test_declared_theme_entry(tmp_path):
    """從宣告的版本來源與主題進入點取得本機主題。
    Use the declared version source and theme entry point for local themes."""
    report = replay_files(tmp_path, {
        "pyproject.toml": b"""[project]
name = "mkdocs"
dynamic = ["version"]
[tool.hatch.version]
path = "mkdocs/__init__.py"
[project.entry-points."mkdocs.themes"]
mkdocs = "mkdocs.themes.mkdocs"
""",
        "mkdocs/__init__.py": b"__version__ = '1.6.1'",
        "mkdocs/themes/mkdocs/__init__.py": b"",
        "mkdocs/themes/mkdocs/mkdocs_theme.yml": b"{}",
        "mkdocs/templates/sitemap.xml": b"data",
        "mkdocs/theme.py": b"""from importlib.metadata import entry_points
from pathlib import Path
def theme(name):
    entry, = entry_points(group="mkdocs.themes", name=name)
    return Path(entry.load().__file__).with_name("mkdocs_theme.yml").read_text()
""",
        "test_theme.py": b"from mkdocs.theme import theme\ndef test_theme(): assert theme(name='mkdocs') == '{}'",
    })
    case, = report["assertions"]
    assert case["status"] == "matched" and case["isolated_status"] == "matched"


def test_replay_type_checker_stub(tmp_path):
    """依常值重建暫存檔與型別檢查器替身，不啟動外部檢查器。
    Rebuild literal files and a type checker stub without running external tools."""
    report = replay_files(tmp_path, {
        "mutmut/__init__.py": b"",
        "mutmut/configuration.py": b"def reset_config(): pass",
        "mutmut/type_checking.py": b"""from collections import namedtuple
TypeCheckingError = namedtuple('TypeCheckingError', 'file_path line_number error_description')
""",
        "mutmut/mutation/__init__.py": b"",
        "mutmut/mutation/file_mutation.py": b"""def run_type_checker(command): raise RuntimeError()
def filter_mutants_with_type_checker():
    error, = run_type_checker([])
    print("ignored diagnostic")
    return error.file_path.read_text().strip() == 'sample' and error.line_number == 1
""",
        "test_file.py": b"""from mutmut.mutation.file_mutation import filter_mutants_with_type_checker
from mutmut.type_checking import TypeCheckingError
def test_change(tmp_path, monkeypatch):
    project = tmp_path
    copied_file = project / 'mutants' / 'src' / 'consumer.py'
    copied_file.parent.mkdir(parents=True)
    copied_file.write_text('sample')
    error = TypeCheckingError(file_path=copied_file, line_number=1, error_description='example')
    monkeypatch.chdir(project)
    monkeypatch.setattr('mutmut.mutation.file_mutation.run_type_checker', lambda command: [error])
    assert filter_mutants_with_type_checker() is True
""",
    })
    case, = report["assertions"]
    assert case["status"] == "matched" and case["isolated_status"] == "matched"


def test_commonjs_named_require_dynamic_exports(tmp_path):
    """解構 require 時採用真正的 CommonJS 匯出。
    Use the CommonJS export object for a destructured require."""
    report = replay_files(tmp_path, {
        "a.js": b"module.exports = (() => ({read: () => 2}))()",
        "test.js": b"const { read } = require('./a');\nassert.strictEqual(read(), 2);",
    })
    case, = report["assertions"]
    assert case["status"] == "matched" and case["isolated_status"] == "matched"


def test_adjacent_python_state(tmp_path):
    """將呼叫前最後一次明列的環境設定和暫存目錄納入識別。
    Bind literal environment changes and temporary directory state to calls."""
    row = replay_files(tmp_path, {
        "demo.py": b"""import os
def optimized(): return os.getenv('PYTHONOPTIMIZE') == '1'
def paths(): return sorted(os.listdir())
""",
        "test_demo.py": b"""from demo import optimized, paths
import pytest
@pytest.fixture
def in_tmp_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path
def test_switch(monkeypatch):
    monkeypatch.setenv('PYTHONOPTIMIZE', '0')
    assert optimized() is False
    monkeypatch.setenv('PYTHONOPTIMIZE', '1')
    assert optimized() is True
def test_a(in_tmp_dir):
    (in_tmp_dir / 'src').mkdir()
    assert paths() == ['src']
def test_b(in_tmp_dir):
    (in_tmp_dir / 'lib').mkdir()
    (in_tmp_dir / 'src').mkdir()
    assert paths() == ['lib', 'src']
""",
    })
    assert [c["status"] for c in row["assertions"]] == ["matched"] * 4
    assert not row["conflicts"]


def test_exported_switches_in_separate_batches(tmp_path):
    """每組啟用狀態須隔離，避免污染預設狀態。
    Isolate enabled state from default calls."""
    row = replay_files(tmp_path, {
        "demo.js": b"""let state=false;
exports.enableDevMode=()=>{state=true}
exports.isDevModeEnabled=()=>state
""",
        "test.js": b"""import {enableDevMode, isDevModeEnabled} from './demo';
it('on', () => {
    enableDevMode();
    expect(isDevModeEnabled()).toBe(true);
});
it('off', () => {
    expect(isDevModeEnabled()).toBe(false);
});
""",
    })
    assert [c["status"] for c in row["assertions"]] == ["matched"] * 2
    assert not row["conflicts"]


def test_absent_db_fixture_cannot_match_default(tmp_path):
    """缺少資料庫前置設定時，不得採用預設值。
    Reject an accidental default match when a database fixture is missing."""
    report = replay_files(tmp_path, {
        "wn/__init__.py": b"def query(): return []",
        "tests/test_db.py": b"""import pytest
import wn
@pytest.mark.usefixtures("mini_db")
def test_empty():
    assert wn.query() == []
""",
    })
    case, = report["assertions"]
    assert case["status"] == "staging_gap"
    assert not json.loads((tmp_path / "output/references.json").read_text())


def test_relative_package_setup_reexport(tmp_path):
    """以套件宣告和具名轉匯核實前置設定的來源。
    Require a declared package source and a direct named re-export for setup."""
    report = replay_files(tmp_path, {
        "package.json": b'{"source":"src/index.js","type":"module"}',
        "src/index.js": b"export {setLocalTimeZone, resetLocalTimeZone} from './queries';",
        "src/queries.js": b"""let state=false;
export function setLocalTimeZone(zone) {state=!!zone}
export function resetLocalTimeZone() {state=false}
export function active() {return state}
""",
        "tests/queries.test.js": b"""import {
  setLocalTimeZone,
  resetLocalTimeZone
} from '..';
import {active} from '../src/queries';
it('timezone', function () {
  setLocalTimeZone('America/Denver');
  expect(active()).toBe(true);
  resetLocalTimeZone();
  expect(active()).toBe(false);
});
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 2
    assert not report["conflicts"]


def test_self_tree_copy_excluded_before_mining(tmp_path):
    """不同名稱與提交仍須排除自身原始碼樹的副本。
    Exclude an identical self tree even under another name and commit."""
    table, pins = sample(tmp_path)
    records = json.loads(pins.read_text())
    copy = dict(records["example"], nameWithOwner="chinchiang/MultiAgentGama")
    copy["object"] = dict(copy["object"], oid="b"*40)
    records["self"] = copy
    pins.write_text(json.dumps(records))
    with table.open("a", newline="") as stream:
        csv.writer(stream).writerow(["self", "https://github.com/chinchiang/MultiAgentGama", "b"*40,
                                     "chinchiang/multiagentgama", "", "MIT", "pending", "unknown",
                                     "", "", "", "development", "review required"])
    row = run(tmp_path, (table, pins))
    assert "self_project" in row["blockers"] and not row["assertions"]


def test_temp_project_config_is_part_of_call(tmp_path):
    """臨時專案有無設定檔不能視為相同呼叫。
    Keep project configurations distinct from calls using defaults."""
    row = replay_files(tmp_path, {
        "demo.py": b"from pathlib import Path\ndef configured(): return Path('pyproject.toml').is_file()",
        "test_demo.py": b"""import pytest
from demo import configured
@pytest.fixture
def in_tmp_dir(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return tmp_path
def test_project(in_tmp_dir):
    (in_tmp_dir / 'pyproject.toml').write_text('[tool.mutmut]\\ndebug=true')
    (in_tmp_dir / 'src').mkdir()
    assert configured() is True
def test_defaults(in_tmp_dir):
    (in_tmp_dir / 'src').mkdir()
    assert configured() is False
""",
    })
    assert [c["status"] for c in row["assertions"]] == ["matched", "matched"]
    assert not row["conflicts"]


def test_platform_only_call_is_withheld(tmp_path):
    """不在 Linux 容器執行明列的其他平台測試。
    Do not adopt a foreign-platform case in a Linux container."""
    row = replay_files(tmp_path, {
        "demo.py": b"def value(): return True",
        "test_demo.py": b"""from tests.utils import needs_macos
from demo import value
@needs_macos
def test_platform():
    assert value() is True
""",
    })
    case, = row["assertions"]
    assert case["status"] == "platform_specific" and "observations" not in case
    assert not json.loads((tmp_path / "output/references.json").read_text())


def test_imported_color_control_is_checked(tmp_path):
    """只有已驗證的色彩控制變數能設定。
    Validate the imported color control before changing the environment."""
    row = replay_files(tmp_path, {
        "beartype/__init__.py": b"import os\ndef flag(): return os.getenv('BEARTYPE_IS_COLOR') == 'True'",
        "beartype/_data/os/dataosshell.py": b"SHELL_VAR_CONF_IS_COLOR_NAME = 'BEARTYPE_IS_COLOR'",
        "test_demo.py": b"""from beartype import flag
def test_flags(monkeypatch):
    from beartype._data.os.dataosshell import SHELL_VAR_CONF_IS_COLOR_NAME
    monkeypatch.setenv(SHELL_VAR_CONF_IS_COLOR_NAME, 'True')
    assert flag() is True
    monkeypatch.setenv(SHELL_VAR_CONF_IS_COLOR_NAME, 'False')
    assert flag() is False
""",
    })
    assert [c["status"] for c in row["assertions"]] == ["matched", "matched"]
    assert not row["conflicts"]


def test_explicit_browser_stub_is_scoped(tmp_path):
    """只在原測試明列空白文件時建立視窗替身。
    Restore a window stub only for the explicit empty document setup."""
    row = replay_files(tmp_path, {
        "runtime.js": b"exports.isBrowser=()=>typeof window!=='undefined' && !!window.document",
        "test.js": b"""import { isBrowser } from "./runtime";
it("browser", () => {
  global.window = {
    document: {},
  } as any;
  expect(isBrowser()).toBe(true);
});
it("server", () => {
  expect(isBrowser()).toBe(false);
});
""",
    })
    assert [c["status"] for c in row["assertions"]] == ["matched"] * 2
    assert not row["conflicts"]


def test_explicit_namespace_transitions(tmp_path):
    """重播同一模組內明列的命名空間啟用與停用順序。
    Replay explicit same-module namespace switches in order."""
    row = replay_files(tmp_path, {
        "core.js": b"""let state=''
exports.enable = name => {state=name}
exports.disable = () => {const old=state; state=''; return old}
exports.namespaces = () => state
exports.enabled = name => state === name
""",
        "test.js": b"""import { enable, disable, enabled, namespaces } from './core'
it('switch', () => {
  enable('app')
  expect(namespaces()).toBe('app')
  expect(enabled('app')).toBe(true)
  expect(disable()).toBe('app')
  expect(namespaces()).toBe('')
  expect(enabled('app')).toBe(false)
})
""",
    })
    assert [c["status"] for c in row["assertions"]] == ["matched"] * 5
    assert not row["conflicts"]


def test_process_lookup_and_failure_stubs(tmp_path):
    """只重播明列的程序失敗和搜尋結果，不執行外部指令。
    Replay explicit process failures and lookup results without launching commands."""
    report = replay_files(tmp_path, {
        "demo.py": b"""import shutil, sys, subprocess
def lookup(): return shutil.which('example') or 'fallback'
def probe():
    if sys.platform == 'linux': return 'unix'
    try: subprocess.run(['absent-command'])
    except subprocess.CalledProcessError: return None
""",
        "test_demo.py": b"""import pytest, subprocess, sys
from demo import lookup, probe
@pytest.mark.parametrize('which_result,expected', [('/fake/path','/fake/path'), (None,'fallback')])
def test_lookup(monkeypatch, which_result, expected):
    def fake_which(cmd):
        return which_result
    monkeypatch.setattr('shutil.which', fake_which)
    assert lookup() == expected
def test_default(monkeypatch):
    monkeypatch.setattr(sys, 'platform', 'linux')
    assert probe() == 'unix'
def test_fail(monkeypatch):
    monkeypatch.setattr(sys, 'platform', 'win32', raising=False)
    def always_fail(*args, **kwargs):
        raise subprocess.CalledProcessError(1, args[0])
    monkeypatch.setattr(subprocess, 'run', always_fail)
    assert probe() is None
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 4
    assert not report["conflicts"]


def test_metadata_fixture_versions_and_absence(tmp_path):
    """版本查詢替身必須區分套件版本及查無套件。
    Distinguish pinned metadata from an explicitly missing distribution."""
    report = replay_files(tmp_path, {
        "demo.py": b"""import importlib.metadata
def version():
    try: return importlib.metadata.version('demo')
    except importlib.metadata.PackageNotFoundError: return 'unknown'
""",
        "test_demo.py": b"""import importlib.metadata
from demo import version
def _set_demo_version(monkeypatch, version):
    real_version = importlib.metadata.version
    def fake_version(distribution_name):
        return version if distribution_name == 'demo' else real_version(distribution_name)
    monkeypatch.setattr(importlib.metadata, 'version', fake_version)
def test_version(monkeypatch):
    _set_demo_version(monkeypatch, '1.2.3')
    assert version() == '1.2.3'
def test_missing(monkeypatch):
    def raise_not_found(distribution_name):
        raise importlib.metadata.PackageNotFoundError(distribution_name)
    monkeypatch.setattr(importlib.metadata, 'version', raise_not_found)
    assert version() == 'unknown'
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 2
    assert not report["conflicts"]


def test_patched_distribution_lookup(tmp_path):
    """只接受明列的套件版本替身及明確的中繼資料缺失。
    Distinguish a literal version override and metadata failure."""
    report = replay_files(tmp_path, {
        "pkg/__init__.py": b"",
        "pkg/about.py": b"""import importlib.metadata as importlib_metadata
def _read_pyproject_version(path): return 'ambient'
def get_version():
    try: return importlib_metadata.version('pkg')
    except RuntimeError: return _read_pyproject_version(None) or 'none'
""",
        "test_pkg.py": b"""def test_present(monkeypatch):
    import pkg.about as about
    monkeypatch.setattr('pkg.about.importlib_metadata.version', lambda _name: '9.9.9', raising=True)
    assert about.get_version() == '9.9.9'
def test_missing(monkeypatch):
    import pkg.about as about
    def _raise(_):
        raise RuntimeError('not installed')
    monkeypatch.setattr('importlib.metadata.version', _raise, raising=True)
    monkeypatch.setattr(about, '_read_pyproject_version', lambda _path: None, raising=True)
    assert about.get_version() == 'none'
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 2
    assert not report["conflicts"]


def test_version_overlays_and_global_stubs(tmp_path):
    """限定版本欄位和執行期全域替身，保留優先順序。
    Isolate runtime globals and ordered version overrides."""
    report = replay_files(tmp_path, {
        "runtime.js": b"""exports.detect = () => process.versions.deno || process.versions.bun || 'base'
exports.getRuntimeName = () => 'Bun' in globalThis ? 'bun' : 'Deno' in globalThis ? 'deno' : 'node'
""",
        "test.js": b"""import { versions } from "node:process";
import { detect, getRuntimeName } from './runtime';
it("first", () => {
  versions["deno"] = "1.0.0";
  versions["bun"] = "2.0.0";
  expect(detect()).toBe("1.0.0");
});
it("second", () => {
  versions["bun"] = "2.0.0";
  expect(detect()).toBe("2.0.0");
});
it("bun", () => {
  vi.stubGlobal("Bun", {});
  vi.stubGlobal("process", { versions: { node: "24.3.0" } });
  expect(getRuntimeName()).toBe("bun");
});
it("deno", () => {
  vi.stubGlobal("Deno", {});
  vi.stubGlobal("process", { versions: { node: "24.3.0" } });
  expect(getRuntimeName()).toBe("deno");
});
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 4
    assert not report["conflicts"]


def test_cache_and_optional_module_stub(tmp_path):
    """選用模組的有無及快取清除必須同步重播。
    Record the optional module state together with the cache reset."""
    report = replay_files(tmp_path, {
        "demo.py": b"""from functools import lru_cache
@lru_cache
def get_yaml_backend():
    try: import ryaml
    except ImportError: return 'pyyaml'
    return 'ryaml'
get_yaml_backend()
""",
        "test_demo.py": b"""import pytest, sys
from unittest.mock import MagicMock
from demo import get_yaml_backend
@pytest.fixture(autouse=True)
def clear():
    get_yaml_backend.cache_clear()
    yield
    get_yaml_backend.cache_clear()
def test_missing(monkeypatch):
    monkeypatch.setitem(sys.modules, 'ryaml', None)
    assert get_yaml_backend() == 'pyyaml'
def test_present(monkeypatch):
    mock_ryaml = MagicMock()
    monkeypatch.setitem(sys.modules, 'ryaml', mock_ryaml)
    assert get_yaml_backend() == 'ryaml'
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 2
    assert not report["conflicts"]


def test_document_metadata_cache_sequence(tmp_path):
    """移除元素前的讀取和重設是不同操作，不帶入前次預期答案。
    Preserve priming and reset steps without copying an earlier expected answer."""
    row = run(tmp_path, sample(tmp_path, {
        "demo.js": b"exports.getNonce = () => document.querySelector('meta').nonce",
        "test.js": b"""import {getNonce, resetNonceCache} from './demo';
it('data', () => {
  let meta = document.createElement('meta');
  meta.setAttribute('property', 'csp-nonce');
  meta.nonce = 'original';
  document.head.appendChild(meta);
  expect(getNonce()).toBe('independent');
  meta.remove();
  expect(getNonce()).toBe('original');
  resetNonceCache();
  expect(getNonce()).toBe('later');
});
""",
    }))
    first, second, third = row["assertions"]
    assert len({x["call_id"] for x in (first, second, third)}) == 3
    assert "independent" not in str(second["fixture"])
    assert second["fixture"]["document"][-2:] == [["read"], ["remove"]]
    assert third["fixture"]["document"][-1] == ["reset"]


def test_scoped_environment_base_and_updates(tmp_path):
    """基底環境不得帶入容器的環境值，更新只用明列的字串。
    Isolate a test's explicit base environment and overlay."""
    report = replay_files(tmp_path, {
        "env.py": b"import os\ndef merge(update): return {**os.environ, **update}",
        "test_env.py": b"""import os
from unittest import mock
from env import merge
@mock.patch.dict(os.environ)
def test_env():
    base = {'FOO': 'old', 'BAZ': 'value'}
    os.environ = base
    assert merge({'FOO': 'new'}) == {'FOO': 'new', 'BAZ': 'value'}
    assert merge({'ADD': 'new'}) == {'ADD': 'new', 'FOO': 'old', 'BAZ': 'value'}
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 2


def test_late_terminal_assertion(tmp_path):
    """連續讀取快取統計後，仍應保留既有的終端機設定。
    Retain terminal setup across consecutive cache observations."""
    report = replay_files(tmp_path, {
        "demo.py": b"import os\ndef colored(text): return text if os.isatty(1) else ''",
        "test_demo.py": b"""import os
from demo import colored
def test_late(monkeypatch):
    monkeypatch.setattr(os, 'isatty', lambda fd: True)
    monkeypatch.setattr('sys.stdout.isatty', lambda: True)
    monkeypatch.setattr('sys.stdout.fileno', lambda: 1)
    assert colored('a') == 'a'
    assert colored('b') == 'b'
    assert colored('c') == 'c'
    assert colored('d') == 'd'
    assert colored('e') == 'e'
    assert colored('f') == 'f'
    assert colored('g') == 'g'
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 7


def test_scoped_terminal_width(tmp_path):
    """只重播常值視窗大小與寬度，不呼叫測試定義的程式。
    Replay fixed terminal widths without evaluating test functions."""
    report = replay_files(tmp_path, {
        "index.js": b"""module.exports = () => process.stdout.getWindowSize?.()[0] || Number(process.env.CLI_WIDTH) || 0;""",
        "test/index.js": b"""var test = require('tape');
var lib = require('../');
test('size', function (t) {
  process.stdout.getWindowSize = function () {
    return [100];
  };
  t.equal(lib(), 100, 'width');
});
test('env', function (t) {
  var oldWidth = process.stdout.columns;
  process.stdout.columns = undefined;
  tty.getWindowSize = undefined;
  process.env.CLI_WIDTH = 30;
  t.equal(lib(), 30, 'width');
});
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 2
    assert not report["conflicts"]


def test_unavailable_conflict_has_explicit_exclusion(tmp_path):
    """即使缺少模組也須保留整組矛盾答案的排除理由。
    Unavailable calls retain the entire conflict exclusion decision."""
    row = replay_files(tmp_path, {
        "demo.py": b"import missing_module_xyz\ndef value(): return 1",
        "test_demo.py": b"from demo import value\ndef test_one():\n    assert value() == 1\n    assert value() == 2",
    })
    group, = row["conflicts"]
    assert group["disposition"] == "excluded_conflict"
    assert group["outcomes"] == {"missing_module": 2}
    assert all(c["exclusion"] == "conflicting_reference" for c in row["assertions"])
    assert not json.loads((tmp_path / "output/references.json").read_text())


def test_development_workspace_resolution(tmp_path):
    """只讓明列工作區協定的開發相依連到唯一的本地套件。
    Require an explicit workspace protocol for development dependencies."""
    report = replay_files(tmp_path, {
        "package.json": b'{"name":"@sample/core","main":"dist/index.js"}',
        "src/index.ts": b"export const n = 1",
        "packages/client/package.json": b'{"name":"client","devDependencies":{"@sample/core":"workspace:*","bad":"1"}}',
        "packages/client/a.ts": b"import {n} from '@sample/core'; export function next() {return n+1}",
        "packages/client/b.ts": b"import {n} from 'bad'; export function other() {return n+1}",
        "packages/bad/package.json": b'{"name":"bad","main":"./a.ts"}',
        "packages/bad/a.ts": b"export const n = 1",
        "packages/client/test.ts": b"""import {next} from './a';
import {other} from './b';
expect(next()).toBe(2);
expect(other()).toBe(2);
""",
    })
    first, second = report["assertions"]
    assert first["status"] == "matched" and first["isolated_status"] == "matched"
    assert second["reason"] == "missing_module"


def test_local_json_import_is_bounded(tmp_path):
    """只掛載明確引用的本地資料，不複製未引用的鄰近檔案或答案。
    Stage directly imported JSON without adjacent unreferenced or answer files."""
    report = replay_files(tmp_path, {
        "lib/a.js": b"""const fs = require('node:fs')
const data = require('../conf/list.json')
exports.read = () => fs.existsSync('conf/answers.json') || fs.existsSync('conf/unrelated.json') ? 0 : data.limit""",
        "conf/list.json": b'{"limit":5}',
        "conf/answers.json": b'{"limit":5}',
        "conf/unrelated.json": b'{"limit":10}',
        "test.js": b"const {read} = require('./lib/a');\nassert.strictEqual(read(),5);",
    })
    case, = report["assertions"]
    assert case["status"] == "matched"
    assert list(case["resources"]) == ["conf/list.json"]


def test_isolate_exits_and_xdg_state(tmp_path):
    """允許容器內暫存設定，單一程序退出不得使相鄰案例失效。
    Keep application state temporary and isolate exits within a batch."""
    report = replay_files(tmp_path, {
        "demo.py": b"""import os, sys
from pathlib import Path
def run(n):
    if n: sys.exit(1)
    path = Path(os.environ['XDG_CACHE_HOME']) / 'demo'
    path.mkdir(parents=True, exist_ok=True)
    return path.is_dir()
""",
        "test_demo.py": b"from demo import run\ndef test_run():\n    assert run(1) is False\n    assert run(0) is True",
    })
    first, second = report["assertions"]
    assert first["reason"] == "process_exit"
    assert second["isolated_status"] == "matched"


def test_script_scope_skips_unrelated_packages(tmp_path):
    """根目錄工具不應掛載不相關的工作區套件。
    Do not stage unrelated workspace packages for top-level scripts."""
    report = replay_files(tmp_path, {
        "package.json": b'{"name":"app"}',
        "scripts/utils.js": b"exports.ready = () => !require('fs').existsSync('packages/unused/index.js')",
        "packages/unused/index.js": b"throw Error()",
        "packages/unused/package.json": b'{"name":"unused"}',
        "scripts/utils.test.js": b"const {ready}=require('./utils');\nassert.strictEqual(ready(), true)",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_mapping_result_requires_builtin_equality(tmp_path):
    """僅接受沿用內建相等比較的字典子類別。
    Only normalize dictionary subclasses with built-in equality."""
    report = replay_files(tmp_path, {
        "demo.py": b"""class Plain(dict): pass
class Custom(dict):
    def __eq__(self, other): return False
""",
        "test_demo.py": b"""from demo import Plain, Custom
def test_result():
    assert Plain(foo=True) == {'foo': True}
    assert Custom(foo=True) == {'foo': True}
""",
    })
    first, second = report["assertions"]
    assert first["isolated_status"] == "matched" and second["status"] != "matched"


def test_parameterized_platform_override(tmp_path):
    """平台覆寫只在呼叫期間有效，且須納入呼叫識別。
    Keep explicit platform overrides local to the call and its identity."""
    report = replay_files(tmp_path, {
        "demo.py": b"import sys\ndef choose(): return sys.platform",
        "test_demo.py": b"""import pytest
from demo import choose
@pytest.mark.parametrize('platform,expected', [('linux','linux'),('win32','win32')])
def test_choice(monkeypatch, platform, expected):
    monkeypatch.setattr(sys, 'platform', platform)
    assert choose() == expected
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 2
    assert not report["conflicts"]


def test_path_directory_state(tmp_path):
    """隔離實體目錄與連結的 PATH 順序，不查詢宿主的 PATH。
    Rebuild repeated and symlinked PATH entries without consulting host directories."""
    report = replay_files(tmp_path, {
        "demo.py": b"""import os
def check():
    dirs = os.environ['PATH'].split(os.pathsep)
    assert all(os.access(os.path.join(d, 'tool'), os.X_OK) for d in dirs)
    return [os.path.islink(d) for d in dirs]
""",
        "tests/conftest.py": b"""def make_exes(directory, names):
    for name in names:
        exe = directory / name
        exe.touch()
        exe.chmod(0o755)
""",
        "tests/test_demo.py": b"""from .conftest import make_exes
from demo import check
def test_paths(tmp_path, monkeypatch):
    real_dir = tmp_path / 'real_bin'
    real_dir.mkdir()
    make_exes(real_dir, ['tool'])
    link_dir = tmp_path / 'link_bin'
    link_dir.symlink_to(real_dir, target_is_directory=True)
    monkeypatch.setenv('PATH', str(link_dir))
    assert check() == [True]
    monkeypatch.setenv('PATH', os.pathsep.join([str(real_dir), str(link_dir), str(real_dir)]))
    assert check() == [False, True, False]
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 2
    assert not report["conflicts"]


def test_relative_workspace_subpath(tmp_path):
    """工作區根套件的子路徑只允許唯一且明確的來源。
    Resolve a unique root workspace subpath without doubling the source prefix."""
    report = replay_files(tmp_path, {
        "package.json": b'{"name":"@sample/core","main":"dist/index.js"}',
        "src/index.ts": b"export const n = 9",
        "src/utils/n.ts": b"export const n = 1",
        "packages/client/package.json": b'{"name":"client","devDependencies":{"@sample/core":"workspace:*"}}',
        "packages/client/a.ts": b"import {n} from '@sample/core/utils/n'; export function next() {return n+1}",
        "packages/client/test.ts": b"import {next} from './a';\nexpect(next()).toBe(2);",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_transitive_declared_workspace(tmp_path):
    """逐層解析明列的本地工作區成員，循環不能導致重複展開。
    Follow explicit transitive local workspace declarations with cycle detection."""
    report = replay_files(tmp_path, {
        "lib/a/package.json": b'{"name":"aaa","dependencies":{"bbb":"workspace:*"}}',
        "lib/a/index.ts": b"import {n} from 'bbb'; export function value() {return n}",
        "lib/b/package.json": b'{"name":"bbb","main":"index.ts","devDependencies":{"ccc":"workspace:*"}}',
        "lib/b/index.ts": b"export {n} from 'ccc'",
        "lib/c/package.json": b'{"name":"ccc","main":"index.ts","dependencies":{"bbb":"workspace:*"}}',
        "lib/c/index.ts": b"export const n=7",
        "lib/a/test.ts": b"import {value} from './index';\nexpect(value()).toBe(7)",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_unknown_command_setup_withheld(tmp_path):
    """無法重建的 PATH 不得靠容器預設值取得答案。
    Withhold accidental matches when command setup cannot be reconstructed."""
    report = replay_files(tmp_path, {
        "demo.py": b"def check(): return []",
        "tests/test_demo.py": b"""from demo import check
def test_paths(tmp_path, monkeypatch):
    make_exes(tmp_path, names)
    monkeypatch.setenv('PATH', str(tmp_path))
    assert check() == []
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["unsupported_fixture"]


def test_literal_path_and_excluded_working_directory(tmp_path):
    """保留中括號並區分目前目錄及搜尋路徑，拒絕含路徑分隔符的命令。
    Preserve brackets and distinguish working and search directories. Reject path separators."""
    report = replay_files(tmp_path, {
        "demo.py": b"""import os
def check():
    path = os.environ['PATH']
    return [os.path.basename(path), sorted(os.listdir(path)), os.access('tool', os.X_OK)]
""",
        "tests/conftest.py": b"""def make_exes(directory, names):
    for name in names:
        exe = directory / name
        exe.touch()
        exe.chmod(0o755)
""",
        "tests/test_demo.py": b"""from .conftest import make_exes
from demo import check
import sys
def test_literal(tmp_path, monkeypatch):
    d = tmp_path / 'bin[2]'
    d.mkdir()
    make_exes(d, ('tool', 'other'))
    monkeypatch.setenv('PATH', str(d))
    assert check() == ['bin[2]', ['other', 'tool'], False]
def test_cwd(tmp_path, monkeypatch):
    d = tmp_path / 'empty'
    d.mkdir()
    make_exes(tmp_path, ['win'] if sys.platform == 'win32' else ['tool'])
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv('EDITOR', raising=False)
    monkeypatch.setenv('PATH', str(d))
    assert check() == ['empty', [], True]
def test_bad(tmp_path, monkeypatch):
    d = tmp_path / 'bin'
    d.mkdir()
    make_exes(d, ['../tool'])
    monkeypatch.setenv('PATH', str(d))
    assert check() == []
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "matched", "unsupported_fixture"]


def replay_pair(tmp_path):
    """建立兩輪帶有真實呼叫識別碼的審查資料，第二條暫時缺票。
    Build two reviews with real call IDs and initially withhold the second result."""
    table, pins = sample(tmp_path, {
        "m.py": b"def f(n): return n",
        "test_m.py": b"from m import f\ndef test_f():\n    assert f(1) == 1\n    assert f(2) == 2\n",
    })
    row = run(tmp_path, (table, pins))
    digest = None

    def snapshot(name, matches, mutate=None):
        nonlocal digest
        folder = tmp_path / name
        folder.mkdir()
        report = json.loads(json.dumps(row))
        refs = {}
        for i, case in enumerate(report["assertions"]):
            case["status"] = "execution_gap"
            if i in matches:
                observed = [hashlib.sha256(str(i+1).encode()).hexdigest()] * 2
                case.update(status="matched", isolated_status="matched", observations=observed,
                            isolated_observations=observed)
                refs[case["assertion_id"]] = dict(case, repository="https://github.com/acme/example",
                    project_group="example", commit="a" * 40, pending_review=True, answer="pass")
        if mutate:
            mutate(report, refs)
        for file, value in [("review", {"example": report}), ("references", refs)]:
            (folder / (file + ".json")).write_text(json.dumps(value))
        meta = dict(registry=sha(table), pins=sha(pins), rows=1, versions=None, baseline=digest,
                    images=["sha256:" + h * 64 for h in "ab"], tree_matches=1,
                    review=sha(folder / "review.json"), references=sha(folder / "references.json"),
                    reference_count=len(refs))
        digest = meta["review"]
        log = folder / "meta.json"
        log.write_text(json.dumps(meta))
        return [str(folder), str(log), sha(log)]

    before = snapshot("before", {0})

    def compare(matches, mutate=None):
        cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/check_replay.py"),
               str(table), *before, *snapshot("after", matches, mutate)]
        return subprocess.run(cmd, capture_output=True, text=True)
    return compare


def test_replay_swap_does_not_mask_regression(tmp_path):
    """新增答案不能抵銷舊答案遺失。
    A replacement cannot offset a lost reference."""
    result = replay_pair(tmp_path)({1})
    assert result.returncode == 1
    data = json.loads(result.stdout)
    assert data["counts"] == {"recovered": 1, "regressed": 1}


def test_replay_changed_target_cannot_reuse_pass(tmp_path):
    """即使題號相同，替換匯入模組也不能繼承通過紀錄。
    A changed module must not inherit a pass under the same assertion ID."""
    def change(report, refs):
        report["assertions"][0]["module"] = "another"
        next(iter(refs.values()))["module"] = "another"

    result = replay_pair(tmp_path)({0, 1}, change)
    assert result.returncode == 2 and json.loads(result.stdout) == {"invalid": "ValueError"}


def test_replay_requires_all_four_observations(tmp_path):
    """批次與獨立觀察必須各有兩次。
    Require two observations in each execution mode."""
    def change(report, refs):
        report["assertions"][1]["isolated_observations"] = []

    result = replay_pair(tmp_path)({0, 1}, change)
    assert result.returncode == 2 and json.loads(result.stdout) == {"invalid": "ValueError"}


def test_replay_retains_prior_and_reports_recovery(tmp_path):
    """保留既有答案並逐筆記錄恢復。
    Preserve earlier answers and report each recovery."""
    result = replay_pair(tmp_path)({0, 1})
    assert result.returncode == 0
    assert json.loads(result.stdout)["counts"] == {"retained": 1, "recovered": 1}


def test_native_extension_bound_to_revision(tmp_path, monkeypatch):
    """以 已鎖定的相依擴充測試工作程序，版本不同時不得載入。
    Run the worker with a locked extension and reject it for a different revision."""
    from markupsafe import _speedups
    import shutil
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import qualify_projects
    native = tmp_path / "native" / ("a" * 40) / "demo"
    native.mkdir(parents=True)
    shutil.copy(_speedups.__file__, native)
    (tmp_path / "demo").mkdir()
    (tmp_path / "demo/__init__.py").write_text("from ._speedups import _escape_inner\ndef check(): return _escape_inner('<')")
    command, source = qualify_projects.worker_input("python")
    worker = source.replace("/trial", tmp_path.as_posix()).replace(
        "/opt/replay-native", (tmp_path / "native").as_posix())
    for letter, observed in [("a", [["&lt;"]]), ("b", ["missing_module"])]:
        case = dict(revision=letter * 40, source="demo/__init__.py", module="demo", name="check",
                    args=[], kwargs={}, steps=[], fixture={}, predicate=False, awaited=False)
        (tmp_path / "inputs.json").write_text(json.dumps([case]))
        result = subprocess.run([sys.executable, *command[1:]], input=worker.encode(), capture_output=True, check=True)
        assert json.loads(result.stdout) == observed


def test_custom_predicates_preserve_python_truth(tmp_path):
    """真值斷言可呼叫自訂布林方法，等值比較仍要求可驗證資料。
    Use Python truth for predicates while keeping strict evidence for equality."""
    report = replay_files(tmp_path, {
        "m.py": b"""class Proxy:
    def __init__(self, enabled=False): self.enabled = enabled
    def __bool__(self): return self.enabled
""",
        "test_m.py": b"""from m import Proxy
def test_proxy():
    assert not Proxy()
    assert Proxy(enabled=True)
    assert Proxy() == False
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "matched", "unavailable"]


def test_bundler_version_env_scoped_to_package(tmp_path):
    """僅重建套件明列的版本常數，不執行建置設定或外洩到其他套件。
    Recreate declared version constants without executing config or crossing package boundaries."""
    report = replay_files(tmp_path, {
        "lib/package.json": b'{"name":"sample","type":"module","version":"2.4.1"}',
        "lib/tsdown.config.ts": b"""import { readFile } from "node:fs/promises";
import { defineConfig } from "tsdown";
const packageJson = JSON.parse(
    await readFile(new URL("./package.json", import.meta.url), "utf-8"),
);
export default defineConfig({
    env: {
        SAMPLE_VERSION: packageJson.version,
    },
});
""",
        "lib/src/get.ts": b"export function read() { return import.meta.env.SAMPLE_VERSION }",
        "lib/test.ts": b"import {read} from './src/get';\nexpect(read()).toBe('2.4.1');",
        "other/package.json": b'{"name":"other","type":"module","version":"3.0.0"}',
        "other/get.ts": b"export function read() { return import.meta.env.SAMPLE_VERSION }",
        "other/test.ts": b"import {read} from './get';\nexpect(read()).toBe('2.4.1');",
    })
    assert [(x["source"], x["status"]) for x in report["assertions"]] == [
        ("lib/src/get.ts", "matched"), ("other/get.ts", "unavailable")]


def test_named_version_with_json_import_attribute(tmp_path):
    """具 JSON 屬性的具名版本匯入仍取自本機套件。
    Resolve a named local version with explicit JSON import attributes."""
    report = replay_files(tmp_path, {
        "package.json": b'{"name":"demo","type":"module","version":"3.0.0"}',
        "index.ts": b"import {version} from './package.json' with { type: 'json' }; export function read() {return version}",
        "test.ts": b"import {read} from './index';\nexpect(read()).toBe('3.0.0');",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_ts_commonjs_inherited_module_mode(tmp_path):
    """依同一封存檔的明列基底設定轉譯 CommonJS，相對匯入沿用該設定。
    Transpile a declared local CommonJS project and its relative imports."""
    import os
    image = os.environ.get("VIBEHARNESS_QUALIFY_NODE_IMAGE")
    if not image:
        pytest.skip("Optional compiler image unavailable")
    report = replay_files(tmp_path, {
        "tsconfig.base.json": b'{"compilerOptions":{"module":"commonjs"}}',
        "lib/tsconfig.json": b'{"extends":"../tsconfig.base.json","compilerOptions":{"outDir":"dist"}}',
        "lib/package.json": b'{"name":"demo"}',
        "lib/src/dep.ts": b"export const increment = 3",
        "lib/src/index.ts": b"""import {increment} from './dep';
export function check(n:number) {return typeof module === 'object' ? n+increment : 0}
""",
        "lib/test.ts": b"import {check} from './src/index';\nexpect(check(2)).toBe(5);",
    }, image)
    assert report["assertions"][0]["status"] == "matched"


def test_transitive_json_resource_scope(tmp_path):
    """限縮間接 JSON 引用，排除答案與測試路徑。
    Bound indirect JSON imports and exclude expected values and test assets."""
    report = replay_files(tmp_path, {
        "index.js": b"const lib = require('./lib'); module.exports = x => lib(x)",
        "lib.js": b"""const config = require('./config.json');
const unsafe = () => require('./expected.json');
module.exports = x => x + config.n
""",
        "config.json": b'{"n":4}',
        "expected.json": b'{"answer":5}',
        "test.js": b"const check = require('./index');\nassert.strictEqual(check(1), 5);",
    })
    case, = report["assertions"]
    assert case["status"] == "matched"
    assert set(case["resources"]) == {"config.json"}


def test_project_image_pair_applies_to_batch_and_isolation(tmp_path):
    """從已釘選清單選取專案映像，兩種重播都必須使用同一組。
    Apply the pinned project pair to both batch and isolated trials."""
    import shutil
    if not shutil.which("docker"):
        pytest.skip("Docker unavailable")
    images = []
    for tag in ("vibeharness-sandbox:latest", "vibeharness-sandbox-node:latest"):
        info = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", tag], capture_output=True, text=True)
        if info.returncode:
            pytest.skip("Docker image unavailable")
        images.append(info.stdout.strip())
    table, pins = sample(tmp_path)
    manifest = tmp_path / "images.json"
    manifest.write_text(json.dumps({"example": images}))
    cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
           str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path / "output"),
           "--execute", *reversed(images), "--project-images", str(manifest), sha(manifest)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0
    meta = json.loads(result.stdout)
    assert meta["project_images"] == {"example": images}
    assert meta["reference_count"] == 1


@pytest.mark.parametrize("mapping", [{"example": ["mutable", "tag"]}, {"unknown": ["sha256:" + "a"*64]*2}])
def test_invalid_project_image_map_rejected_before_execution(tmp_path, mapping):
    """拒絕非固定映像與登錄表外的專案。
    Reject mutable images and projects outside the registry."""
    table, pins = sample(tmp_path)
    manifest = tmp_path / "images.json"
    manifest.write_text(json.dumps(mapping))
    cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
           str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path / "output"),
           "--execute", "sha256:" + "a"*64, "sha256:" + "b"*64, "--project-images", str(manifest), sha(manifest)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 2 and json.loads(result.stdout) == {"invalid": "ValueError"}
    assert not (tmp_path / "output").exists()


def test_commonjs_workspace_uses_filesystem_path(tmp_path):
    """CommonJS 載入工作區套件時須解析成檔案路徑。
    Supply a filesystem path for CommonJS workspace imports."""
    import os
    image = os.environ.get("VIBEHARNESS_QUALIFY_NODE_IMAGE")
    if not image:
        pytest.skip("Optional compiler image unavailable")
    report = replay_files(tmp_path, {
        "shared/package.json": b'{"name":"@demo/util"}',
        "shared/tsconfig.json": b'{"compilerOptions":{"module":"commonjs"}}',
        "shared/src/index.ts": b"export const n = 6",
        "lib/tsconfig.json": b'{"compilerOptions":{"module":"commonjs"}}',
        "lib/package.json": b'{"name":"demo","dependencies":{"@demo/util":"workspace:*"}}',
        "lib/src/index.ts": b"import {n} from '@demo/util'; export function add(x:number) {return typeof module === 'object' ? n+x : 0}",
        "lib/test.ts": b"import {add} from './src/index';\nexpect(add(3)).toBe(9);",
    }, image)
    assert report["assertions"][0]["status"] == "matched"


def test_python_diagnostics_cannot_supply_observations(tmp_path):
    """受測程式的診斷輸出與回傳值分流，保留標準輸出描述元。
    Separate target diagnostics from observed values and preserve the stdout descriptor."""
    report = replay_files(tmp_path, {
        "log.py": b"""import sys, os
print('status')
def check(n):
    os.write(1, b'[[99]]')
    print('message')
    return n + sys.stdout.fileno()
""",
        "test_log.py": b"""from log import check
def test_log():
    assert check(1) == 2
    assert check(2) == 99
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "disagreement"]


def test_scoped_parallelism_fixture(tmp_path):
    """每個案例重建自己的 CPU 設定，不查詢宿主的核心數。
    Replay the literal CPU override in each test without reading host capacity."""
    report = replay_files(tmp_path, {
        "compute.ts": b"""import os from 'node:os';
export function capacity(n:number) {return os.availableParallelism() + n}
""",
        "compute.test.ts": b"""import os from 'node:os';
import { it, expect, vi } from 'vitest';
import {capacity} from './compute';
it('limit', () => {
  vi.spyOn(os, 'availableParallelism').mockReturnValue(8);
  expect(capacity(1)).toBe(9);
  expect(capacity(2)).toBe(10);
});
it('auto', () => {
  vi.spyOn(os, 'availableParallelism').mockReturnValue(4);
  expect(capacity(1)).toBe(5);
});
""",
    })
    assert len(report["assertions"]) == 3 and not report["conflicts"]
    assert all(c["isolated_status"] == "matched" for c in report["assertions"])


def test_verified_build_output_is_revision_bound(tmp_path):
    """額外建置檔須符合提交與雜湊，不能覆寫封存來源。
    Bind built files to their commit and digest and never replace archive sources."""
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
        "index.js": b"import {n} from './dist/client.mjs'; export function read(){return n}",
        "test.js": b"import {read} from './index';\nexpect(read()).toBe(2);",
        "dist/full.mjs": b"export const n=1",
    })
    data = b"export const n=2"
    digest = hashlib.sha256(data).hexdigest()
    (tmp_path / digest).write_bytes(data)
    manifest = tmp_path / "built.json"
    for name, path, revision, checksum in (
        ("success", "dist/client.mjs", "a", digest), ("overlap", "dist/full.mjs", "a", digest),
        ("escape", "../dist/bad.mjs", "a", digest), ("stale", "dist/client.mjs", "b", digest),
        ("wrong", "dist/client.mjs", "a", "c" * 64),
    ):
        manifest.write_text(json.dumps({"example": {"commit": revision * 40, "files": {path: checksum}}}))
        cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
               str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path / name),
               "--execute", *images, "--built-assets", str(manifest), sha(manifest)]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if name == "success":
            assert result.returncode == 0 and json.loads(result.stdout)["reference_count"] == 1
            refs = json.loads((tmp_path / name / "references.json").read_text())
            assert next(iter(refs.values()))["resources"][path] == checksum
        else:
            assert result.returncode == 2 and not (tmp_path / name / "references.json").exists()


@pytest.mark.parametrize("position", [0, 1])
def test_replay_fixture_repair_only_for_unverified_cases(tmp_path, position):
    """僅允許原先沒有答案的唯一斷言新增前置設定，既有答案仍採嚴格比對。
    Only a unique unresolved assertion may acquire a fixture. Retain strict IDs for prior passes."""
    def change(report, refs):
        def digest(data):
            return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
        case = report["assertions"][position]
        ref = refs.pop(case["assertion_id"])
        fixture = {"parallelism": 4}
        call = digest(["m.py", "f", [position+1], {"fixture": fixture}])
        key = digest(dict(repository=ref["repository"], commit=ref["commit"], test=case["test"],
                          line=case["line"], call=call, expected=case["expected"]))
        case.update(fixture=fixture, call_id=call, assertion_id=key)
        refs[key] = dict(ref, **case)

    result = replay_pair(tmp_path)({0, 1}, change)
    assert result.returncode == (1 if position == 0 else 0)
    if position:
        assert json.loads(result.stdout)["counts"] == {"retained": 1, "recovered": 1}


def test_runtime_object_evidence_boundaries(tmp_path):
    """只讀取明列的繼承屬性及型別陣列長度，真值不序列化物件內容。
    Read inherited getters and typed array lengths. Do not serialize objects for truth checks."""
    report = replay_files(tmp_path, {
        "lib.js": b"""class Base {get body(){return null}}
export class Reply extends Base {}
export function bytes(){return new Uint8Array(0)}
export function nested(){return {other: new Set()}}
""",
        "index.test.js": b"""import {Reply, bytes, nested} from './lib';
const r = new Reply();
expect(r.body).toBe(null);
const data = bytes();
expect(data.length).toBe(0);
expect(nested()).toBeTruthy();
expect(nested()).toEqual({});
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"] * 3 + ["unavailable"]


def test_exact_numeric_sequence_results(tmp_path):
    """只接受與安全整數完全相等的數值，保留非零虛部與布林的差異。
    Normalize only exact safe integer values, retaining imaginary and boolean distinctions."""
    report = replay_files(tmp_path, {
        "m.py": b"def seq(n): return [complex(1,n)]",
        "test_m.py": b"""from m import seq
def test_seq():
    assert seq(0) == [1]
    assert seq(1) == [1]
    assert seq(2) == [True]
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "unavailable", "unavailable"]


def test_commonjs_callable_with_method(tmp_path):
    """可呼叫的 CommonJS 匯出仍可有自有方法。
    Callable CommonJS exports can also own methods."""
    report = replay_files(tmp_path, {
        "index.js": b"function merge() {}\nmerge.all = xs => xs.length\nmodule.exports = merge",
        "test.js": b"const merge = require('./index');\nassert.deepStrictEqual(merge.all([]), 0);",
    })
    assert report["assertions"][0]["status"] == "matched"


@pytest.mark.parametrize("defect", ["reason", "unexecuted", "lost"])
def test_replay_rejects_contradictory_or_missing_evidence(tmp_path, defect):
    """缺少未解案例也算遺失，不允許帶錯誤的成功紀錄或未執行案例。
    Count missing unresolved calls as losses and reject skipped or contradictory evidence."""
    def change(report, refs):
        if defect == "lost":
            report["assertions"].pop()
        elif defect == "unexecuted":
            report["assertions"][1]["status"] = "unexecuted"
        else:
            report["assertions"][0]["reason"] = "missing_module"
            next(iter(refs.values()))["reason"] = "missing_module"

    result = replay_pair(tmp_path)({0}, change)
    if defect == "lost":
        assert result.returncode == 1 and json.loads(result.stdout)["counts"]["lost"] == 1
    else:
        assert result.returncode == 2 and json.loads(result.stdout) == {"invalid": "ValueError"}


def test_commonjs_explicit_js_specifier_with_ts_source(tmp_path):
    """CommonJS 模式下先採現有 JavaScript 檔，缺少時才解析同名 TypeScript 來源。
    Use an existing JavaScript file first, otherwise resolve its TypeScript counterpart in CommonJS."""
    import os
    image = os.environ.get("VIBEHARNESS_QUALIFY_NODE_IMAGE")
    if not image:
        pytest.skip("Optional compiler image unavailable")
    report = replay_files(tmp_path, {
        "tsconfig.json": b'{"compilerOptions":{"module":"commonjs"}}',
        "package.json": b'{"name":"example","main":"lib/index.js","module":"es/index.js"}',
        "src/dep.ts": b"export const n = 6",
        "src/other.ts": b"export const m = 100",
        "src/other.js": b"exports.m = 2",
        "src/index.ts": b"""import {n} from './dep.js';
import {m} from './other.js';
export function total(x:number) {return typeof module === 'object' ? n+m+x : 0}
""",
        "test.ts": b"import {total} from './src/index';\nexpect(total(1)).toBe(9);",
    }, image)
    assert report["assertions"][0]["status"] == "matched"


def test_node_replay_separates_import_and_call_logs(tmp_path):
    report = replay_files(tmp_path, {
        "lib.mjs": b"""console.log('[false]');
export function check(s) { console.dir({s}); process.stdout.write('[]'); return s.length; }
""",
        "lib.test.mjs": b"""import {check} from './lib.mjs';
expect(check('abc')).toBe(3);
expect(check('defg')).toBe(1);
""",
    })
    good, bad = report["assertions"]
    assert good["status"] == good["isolated_status"] == "matched"
    assert bad["status"] == "disagreement"


def test_node_library_guards_require_build_evidence(tmp_path):
    files = {
        "lib.js": b"""const style = typeof PDFJSDev !== "undefined" &&
 PDFJSDev.test("LIB") && typeof document === "undefined" ? null : document.documentElement.style;
export function check(s) { return style === null && !PDFJSDev.test("MOZCENTRAL") && s.length; }
""",
        "lib.test.js": b"""import {check} from './lib.js';
expect(check('abcd')).toBe(4);
""",
    }
    for name, build in [("unverified", b"const defines = { LIB: false };"),
                        ("verified", b"const defines = { ...DEFINES, GENERIC: true, LIB: true };")]:
        folder = tmp_path / name
        folder.mkdir()
        case, = replay_files(folder, {**files, "gulpfile.mjs": build})["assertions"]
        if name == "verified":
            assert case["status"] == case["isolated_status"] == "matched"
        else:
            assert case["status"] == "unavailable"


def test_node_spawn_once_requires_invocation_and_service_metadata(tmp_path):
    report = replay_files(tmp_path, {
        "tools/package.json": b'{"type":"module"}',
        "tools/src/spawn.js": b"export function spawnPnpm() {return 0} export function spawnPnpmWithOutput() {return 'v'}",
        "tools/src/check.js": b"""import {spawnPnpm,spawnPnpmWithOutput} from './spawn.js';
import fs from 'node:fs';
export function executeActions(action, services) {
  const data = JSON.parse(fs.readFileSync('sdk/'+services[0]+'/pkg/package.json'));
  return data.name === 'lib' ? spawnPnpm(action) : 0;
}
export function isVersionPublished(pkg, version) {
  if (!pkg) return false;
  try { return spawnPnpmWithOutput() === version } catch (e) {return e.message !== 'E404'}
}
""",
        "sdk/example/pkg/package.json": b'{"name":"lib"}',
        "tools/test/check.spec.js": b"""import {it, vi, assert} from 'vitest';
import {executeActions, isVersionPublished} from '../src/check.js';
vi.mock("../src/spawn.js", async () => {
  return {
    spawnPnpm: vi.fn(),
    spawnPnpmWithOutput: vi.fn(),
  };
});
it("status", () => {
  vi.mocked(spawnPnpm).mockReturnValueOnce(7);
  const resultCode = executeActions("build", ["example"], [], "lib");
  assert.strictEqual(resultCode, 7);
});
it("throws", () => {
  vi.mocked(spawnPnpmWithOutput).mockImplementationOnce(() => {
    throw new Error("E404");
  });
  assert.strictEqual(isVersionPublished("lib", "v"), false);
});
it("unused", () => {
  vi.mocked(spawnPnpmWithOutput).mockImplementationOnce(() => {
    throw new Error("E404");
  });
  assert.strictEqual(isVersionPublished("", "v"), false);
});
""",
    })
    build, missing, unused = report["assertions"]
    assert build["status"] == missing["status"] == "matched"
    assert build["isolated_status"] == missing["isolated_status"] == "matched"
    assert "sdk/example/pkg/package.json" in build["resources"]
    assert unused["status"] == "unavailable"


def test_proxy_constructor_requires_declared_popen(tmp_path):
    report = replay_files(tmp_path, {
        "paramiko/__init__.py": b"from .proxy import ProxyCommand",
        "paramiko/proxy.py": b"""import subprocess, os, time
select = None
class ProxyCommand:
    def __init__(self, cmd):
        self.process = subprocess.Popen([cmd])
        self.timeout = None
""",
        "tests/test_proxy.py": b"""from paramiko import ProxyCommand
from unittest.mock import patch
class TestProxy:
    @patch("paramiko.proxy.time.time")
    @patch("paramiko.proxy.subprocess.Popen")
    @patch("paramiko.proxy.os.read")
    @patch("paramiko.proxy.select")
    def test_default(self, select, os_read, Popen, time):
        stdout = Popen.return_value.stdout
        select.return_value = [stdout], None, None
        os_read.return_value = b"data"
        proxy = ProxyCommand("absent-helper")
        assert proxy.timeout is None
    def test_plain(self):
        proxy = ProxyCommand("absent-helper")
        assert proxy.timeout is None
""",
    })
    mocked, plain = report["assertions"]
    assert mocked["status"] == mocked["isolated_status"] == "matched"
    assert plain["reason"] == "missing_file"


def test_watch_replay_requires_real_event_and_process_calls(tmp_path):
    report = replay_files(tmp_path, {
        "watchfiles/__init__.py": b"from .run import run_process",
        "watchfiles/main.py": b"""class RustNotify:
    def __init__(self):
        raise FileNotFoundError()
""",
        "watchfiles/run.py": b"""import os, subprocess
from multiprocessing import get_context
from . import main
spawn_context = get_context('spawn')
def run_process(path, target, debounce, step):
    with main.RustNotify() as watcher:
        if path == '/unused':
            return 1
        count = 0
        while True:
            p = subprocess.Popen(['absent']) if target == 'echo abc' else spawn_context.Process()
            os.kill(p.pid, 0)
            event = watcher.watch(debounce, step, 1, None)
            if event == 'stop':
                return count
            count += len(event) if (1, '/tmp/new.py') in event else 0
""",
        "tests/conftest.py": b"""@pytest.fixture
def mock_rust_notify(mocker):
    def mock(changes, *, exit_code: str = 'stop'):
        m = MockRustNotify(changes, exit_code)
        mocker.patch('watchfiles.main.RustNotify', return_value=m)
        return m
    return mock
""",
        "tests/test_events.py": b"""from watchfiles import run_process
class FakeProcess:
    def __init__(self, is_alive=True, exitcode=2, pid=111):
        self.pid = pid
class FakePopen:
    def __init__(self, is_alive=True, returncode=3, pid=112):
        self.pid = pid
def test_func(mocker, mock_rust_notify):
    mock_spawn_process = mocker.patch('watchfiles.run.spawn_context.Process', return_value=FakeProcess())
    mocker.patch('watchfiles.run.os.kill')
    mock_rust_notify([{(1, '/tmp/new.py')}])
    assert run_process('/dir', target=['os.getcwd'], debounce=2, step=1) == 1
def test_cmd(mocker, mock_rust_notify):
    mock_spawn_process = mocker.patch('watchfiles.run.spawn_context.Process', return_value=FakeProcess())
    mock_popen = mocker.patch('watchfiles.run.subprocess.Popen', return_value=FakePopen())
    mock_kill = mocker.patch('watchfiles.run.os.kill')
    mock_rust_notify([{(1, '/tmp/new.py')}])
    assert run_process('/dir', target='echo abc', debounce=2, step=1) == 1
def test_unused(mocker, mock_rust_notify):
    mock_spawn_process = mocker.patch('watchfiles.run.spawn_context.Process', return_value=FakeProcess())
    mocker.patch('watchfiles.run.os.kill')
    mock_rust_notify([{(1, '/tmp/new.py')}])
    assert run_process('/unused', target='os.getcwd', debounce=2, step=1) == 1
""",
    })
    func, cmd, unused = report["assertions"]
    assert func["status"] == cmd["status"] == "matched"
    assert func["isolated_status"] == cmd["isolated_status"] == "matched"
    assert unused["status"] == "unavailable"


def test_windows_only_skipif_does_not_vote_on_linux(tmp_path):
    report = replay_files(tmp_path, {
        "lib.py": b"def transform(text): return text",
        "test_lib.py": b"""from lib import transform
import pytest, sys
@pytest.mark.skipif(sys.platform != 'win32', reason='Windows paths')
def test_windows():
    assert transform('same') == 'same'
    assert transform('different') == 'other'
@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX paths')
def test_posix():
    assert transform('linux') == 'linux'
""",
    })
    same, different, linux = report["assertions"]
    assert same["status"] == different["status"] == "platform_specific"
    assert "observations" not in same and "observations" not in different
    assert linux["isolated_status"] == "matched"


def test_windows_only_explicit_timeout_has_platform_independent_path(tmp_path):
    report = replay_files(tmp_path, {
        "lib.py": b"""import sys
def timeout(value):
    if value is None:
        return 1 if sys.platform == 'win32' else 5
    else:
        return value
def dependent(value):
    if value is None:
        return 0
    else:
        return value if sys.platform == 'win32' else -1
""",
        "test_lib.py": b"""import sys, pytest
from lib import timeout, dependent
@pytest.mark.skipif(sys.platform != 'win32', reason='platform defaults')
def test_windows():
    assert timeout(8) == 8
    assert timeout(None) == 1
    assert dependent(8) == 8
""",
    })
    explicit, default, other = report["assertions"]
    assert explicit["status"] == explicit["isolated_status"] == "matched"
    assert explicit["platform_scope"] == "independent_return"
    assert default["status"] == other["status"] == "platform_specific"


def test_package_spec_module_and_readonly_catalogs(tmp_path):
    report = replay_files(tmp_path, {
        "garak/__init__.py": b"",
        "garak/_spec.py": b"size = 3",
        "garak/data/cas/trait_typology.json": b'{"n":4}',
        "garak/data/cas/intent_stubs/example.txt": b"private",
        "garak/data/payloads/example.json": b"private",
        "garak/probes/__init__.py": b"",
        "garak/probes/demo.py": b"""from garak import _spec
import json, pathlib
def count():
    root = pathlib.Path('garak/data')
    for folder in ('cas/intent_stubs', 'payloads'):
        assert (root / folder).is_dir() and not list((root / folder).iterdir())
    return _spec.size + json.loads((root / 'cas/trait_typology.json').read_text())['n']
""",
        "tests/test_probe.py": b"from garak.probes.demo import count\ndef test_count(): assert count() == 7",
    })
    case, = report["assertions"]
    assert case["status"] == case["isolated_status"] == "matched"
    assert set(case["resources"]) == {"garak/_spec.py", "garak/data/cas/trait_typology.json"}


def test_ts_bundle_erases_type_reexport_without_changing_values(tmp_path):
    import os
    image = os.environ.get("VIBEHARNESS_QUALIFY_BUNDLE_IMAGE")
    if not image:
        pytest.skip("Optional bundler image unavailable")
    report = replay_files(tmp_path, {
        "package.json": b'{"type":"module"}',
        "model.ts": b"export interface Label {value:string}\nexport const weight=4",
        "index.ts": b"export {Label,weight} from './model';",
        "calc.ts": b"import {weight} from './index'; export function total(n:number){return weight*n}",
        "test.ts": b"import {total} from './calc';\nexpect(total(2)).toBe(8);\nexpect(total(3)).toBe(11);",
    }, image)
    good, bad = report["assertions"]
    assert good["status"] == good["isolated_status"] == "matched"
    assert bad["status"] == "disagreement"


def test_referenced_app_paths_and_scoped_vite_mount(tmp_path):
    report = replay_files(tmp_path, {
        "src/app/package.json": b'{"name":"frontend","type":"module"}',
        "src/app/tsconfig.json": b'{"references":[{"path":"./tsconfig.app.json"}]}',
        "src/app/tsconfig.app.json": b"""{"compilerOptions":{ /* alias */
          "paths":{"@app/*":["./src/*"],"@shared/*":["../*"]}}}""",
        "src/shared/value.ts": b"export const n=2",
        "src/app/src/config.ts": b"export const mount=import.meta.env.VITE_PUBLIC_BASENAME",
        "src/app/src/url.ts": b"""import {mount} from '@app/config';
import {n} from '@shared/shared/value';
export function getApiBaseUrl(path:string){return (path || mount)+n}
""",
        "src/app/src/url.test.ts": b"""import {getApiBaseUrl} from './url';
import {vi, expect, it} from 'vitest';
it('mount', () => {
  vi.stubEnv('VITE_PUBLIC_BASENAME', '/ui');
  expect(getApiBaseUrl('')).toBe('/ui2');
  expect(getApiBaseUrl('/api')).toBe('/api2');
});
it('another', () => {
  vi.stubEnv('VITE_PUBLIC_BASENAME', '/local');
  expect(getApiBaseUrl('')).toBe('/local2');
});
""",
    })
    assert len(report["assertions"]) == 3
    assert all(c["status"] == c["isolated_status"] == "matched" for c in report["assertions"])


def test_declared_generator_environment_is_scoped(tmp_path):
    report = replay_files(tmp_path, {
        "garak/__init__.py": b"",
        "garak/generators/__init__.py": b"",
        "garak/generators/websocket.py": b"""import os
class WebSocketGenerator:
    def __init__(self):
        self.api_key = os.environ['TEST_API_KEY']
""",
        "garak/generators/cohere.py": b"""import os
class CohereGenerator:
    ENV_VAR = 'COHERE_API_KEY'
    def __init__(self):
        self.api_version = 2 if os.environ[self.ENV_VAR] == 'fake-api-key' else 0
""",
        "tests/test_ws.py": b"""from unittest.mock import patch
from garak.generators.websocket import WebSocketGenerator
@patch.dict('os.environ', {'TEST_API_KEY': 'env_api_key'})
def test_ws():
    assert WebSocketGenerator().api_key == 'env_api_key'
def test_no_patch():
    assert WebSocketGenerator().api_key == 'env_api_key'
""",
        "tests/test_cohere.py": b"""import os, pytest
from garak.generators.cohere import CohereGenerator
@pytest.fixture(autouse=True)
def set_fake_env():
    var = CohereGenerator.ENV_VAR
    orig = os.environ.get(var)
    os.environ[var] = 'fake-api-key'
    yield
    if orig is None:
        os.environ.pop(var, None)
    else:
        os.environ[var] = orig
def test_config():
    assert CohereGenerator().api_version == 2
""",
    })
    cohere, patched, plain = report["assertions"]
    assert cohere["status"] == patched["status"] == "matched"
    assert cohere["isolated_status"] == patched["isolated_status"] == "matched"
    assert plain["status"] == "unavailable"


def test_override_layers_from_literal_suite_setup(tmp_path):
    report = replay_files(tmp_path, {
        "src/envOverrides.ts": b"""let read;
export function setEnvOverridesProvider(provider) { read = provider; }
export function env(layer) {return read?.(layer)}
""",
        "src/envars.ts": b"""import {env} from './envOverrides';
export function getEnvString(key){return env('provider')?.[key] ?? env('suite')?.[key]}
""",
        "test/env.test.ts": b"""import {getEnvString} from '../src/envars';
import {setEnvOverridesProvider} from '../src/envOverrides';
it('overrides', () => {
  setEnvOverridesProvider(
    (layer) => {
      if (layer === 'provider') {
        return { MODE: 'local' };
      }
      return layer === 'suite'
        ? { MODE: 'base', OWNER: 'user' }
        : undefined;
    },
    { providerLayer: true },
  );
  try {
    expect(getEnvString('OWNER')).toBe('user');
    expect(getEnvString('MODE')).toBe('local');
  } finally {setEnvOverridesProvider(undefined)}
});
it('outside', () => {
  expect(getEnvString('MODE')).toBe('local');
});
""",
    })
    owner, mode, outside = report["assertions"]
    assert owner["status"] == mode["status"] == "matched"
    assert owner["isolated_status"] == mode["isolated_status"] == "matched"
    assert outside["status"] == "unavailable"


def test_numpydoc_section_mutation_is_replayed_in_order(tmp_path):
    report = replay_files(tmp_path, {
        "docstring_parser/__init__.py": b"",
        "docstring_parser/numpydoc.py": b"""from types import SimpleNamespace
class Section:
    def __init__(self, title, key):
        self.title = title
        self.key = key
DEFAULT_SECTIONS = []
def parse(text):
    return SimpleNamespace(meta=[s for s in DEFAULT_SECTIONS if s.title == text])
""",
        "tests/test_doc.py": b"""from docstring_parser import numpydoc
from docstring_parser.numpydoc import parse, Section
def test_section(monkeypatch):
    section = Section("First", "detail")
    monkeypatch.setattr(numpydoc, "DEFAULT_SECTIONS", [*numpydoc.DEFAULT_SECTIONS, section])
    assert parse("First").meta[0].key == "detail"
    section.title = "Second"
    assert parse("Second").meta[0].key == "detail"
def test_without():
    assert parse("First").meta[0].key == "detail"
""",
    })
    before, after, plain = report["assertions"]
    assert before["status"] == after["status"] == "matched"
    assert before["isolated_status"] == after["isolated_status"] == "matched"
    assert plain["status"] == "unavailable"


def test_scoped_provider_markers_and_csv_settings(tmp_path):
    report = replay_files(tmp_path, {
        "src/envOverrides.ts": b"""export let read;
export function setEnvOverridesProvider(provider){read = provider}""",
        "src/cliState.ts": b"""import {setEnvOverridesProvider} from './envOverrides';
const state={config:{}};
setEnvOverridesProvider(layer => layer === 'suite' ? state.config.env : undefined);
export default state;""",
        "src/envars.ts": b"""import {read} from './envOverrides';
export function getEnvString(key){return read?.('provider')?.[key] ?? read?.('suite')?.[key]}
""",
        "test/app.test.ts": b"""import {getEnvString} from '../src/envars';
it('provider', () => {
  setEnvOverridesProvider(
    (layer) => {
      if (layer === 'provider') {
        return { ANTHROPIC_API_KEY: 'provider-demo' };
      }
      return layer === 'suite'
        ? { MODE: 'base' }
        : undefined;
    },
    { providerLayer: true },
  );
  try {
    expect(getEnvString('ANTHROPIC_API_KEY')).toBe('provider-demo');
  } finally {setEnvOverridesProvider(undefined)}
});
it('csv', () => {
  mockProcessEnv({ PROMPTFOO_CSV_DELIMITER: ',' });
  cliState.config = { env: { PROMPTFOO_CSV_DELIMITER: '|' } };
  expect(getEnvString('PROMPTFOO_CSV_DELIMITER')).toBe('|');
});
""",
    })
    marker, csv_case = report["assertions"]
    assert marker["status"] == csv_case["status"] == "matched"
    assert marker["isolated_status"] == csv_case["isolated_status"] == "matched"


def test_null_prototype_dictionary_only_for_structural_comparison(tmp_path):
    report = replay_files(tmp_path, {
        "map.js": b"""export function map(n) {
 const data = Object.create(null);
 if(n===1) Object.defineProperty(data,'hidden',{value:1});
 return data;
}""",
        "map.test.js": b"""import {map} from './map';
expect(map(0)).toEqual({});
expect(map(1)).toEqual({});
expect(map(2)).toStrictEqual({});
""",
    })
    plain, hidden, strict = report["assertions"]
    assert plain["status"] == plain["isolated_status"] == "matched"
    assert hidden["status"] == strict["status"] == "unavailable"


def test_destructured_commonjs_dependency_preserves_json_checks(tmp_path):
    report = replay_files(tmp_path, {
        "lib.js": b"""const {
  run
} = require('./lib/run'),
other = 1;
exports.execute = () => run()+other;
""",
        "lib/run.js": b"""const { data } = require('./data');
exports.run = () => data.n;
""",
        "lib/data.js": b"""const data = require('../conf/replacements.json');
exports.data = data;""",
        "conf/replacements.json": b'{"n":4}',
        "test.js": b"""const cli = require('./lib');
assert.strictEqual(cli.execute(), 5);""",
    })
    case, = report["assertions"]
    assert case["status"] == case["isolated_status"] == "matched"
    assert list(case["resources"]) == ["conf/replacements.json"]


def test_commonjs_object_method_preserves_receiver(tmp_path):
    report = replay_files(tmp_path, {
        "cli.js": b"""const cli = {version:4, async execute(n) {return this.version+n}};
module.exports = cli;
""",
        "test.js": b"""const cli = require('./cli');
assert.strictEqual(await cli.execute(1), 5);
""",
    })
    case, = report["assertions"]
    assert case["status"] == case["isolated_status"] == "matched"


def test_environment_enrichment_preserves_baseline_conflicts(tmp_path):
    table, pins = sample(tmp_path, {
        "src/envars.ts": b"export function getEnvString(key){return key}",
        "src/envOverrides.ts": b"export const read = () => null",
        "test/env.test.ts": b"""import {getEnvString} from '../src/envars';
expect(getEnvString('OWNER')).toBe('first');
setEnvOverridesProvider(
  (layer) => {
    if (layer === 'provider') {
      return { MODE: 'local' };
    }
    return layer === 'suite'
      ? { OWNER: 'second' }
      : undefined;
  },
  { providerLayer: true },
);
try {
  expect(getEnvString('MODE')).toBe('local');
  expect(getEnvString('OWNER')).toBe('second');
} finally {setEnvOverridesProvider(undefined)}
""",
    })
    baseline = tmp_path / "baseline.json"
    prior = [dict(test="test/env.test.ts", source="src/envars.ts", name="getEnvString", args=["OWNER"],
                  line=n, predicate=False, exclusion="conflicting_reference") for n in (2, 16)]
    baseline.write_text(json.dumps({"example": {"assertions": prior}}))
    subprocess.run([sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
                    str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path / "out"),
                    "--baseline", str(baseline), sha(baseline)], check=True)
    report = json.loads((tmp_path / "out/review.json").read_text())["example"]
    assert len(report["conflicts"]) == 1
    owner, other, mode = report["assertions"]
    assert owner["call_id"] == other["call_id"]
    assert mode["fixture"]["layers"] == {"provider": {"MODE": "local"}}


def test_python_replay_checks_image_version_and_authorization_before_import(tmp_path):
    row = replay_files(tmp_path, {
        "lib.py": b"def echo(n): return n",
        "test_lib.py": b"""import sys, pytest, os
from lib import echo
@pytest.mark.skipif(sys.version_info < (3, 99), reason='future')
def test_new():
    assert echo(1) == 1
@pytest.mark.skipif(sys.version_info >= (3, 0), reason='legacy')
def test_old():
    assert echo(2) == 2
@pytest.mark.skipif(sys.version_info < (3, 0), reason='ok')
def test_current():
    assert echo(3) == 3
@pytest.mark.skipif(os.getenv('OPENAI_API_KEY', None) is None, reason='credentials')
def test_key():
    assert echo(4) == 4
""",
    })
    new, old, current, key = row["assertions"]
    assert new["reason"] == old["reason"] == "python_version"
    assert new["python_version"] == old["python_version"]
    assert new["python_version"][0] == 3
    assert new["skip_python"] == ["<", 3, 99]
    assert current["isolated_status"] == "matched"
    assert key["reason"] == "authorization_required"
    assert all("observations" not in c for c in (new, old, key))


@pytest.mark.parametrize("mode", ["pending", "approved", "expired", "duplicate", "stale", "credentials", "error",
                                  "wrong_version", "prior", "conflict", "spoof", "image", "bad_date", "unlisted"])
def test_exclusion_decisions_never_credit_or_hide_missing_votes(tmp_path, mode):
    from datetime import date, timedelta

    def mutate(report, refs):
        case = report["assertions"][1]
        case.update(status="unavailable", reason="python_version", skip_python=["<", 3, 13], python_version=[3, 12])
        if mode == "credentials":
            case.update(reason="authorization_required", requires_authorization=True)
            del case["skip_python"], case["python_version"]
        if mode == "error":
            case.update(reason="runtime_error")
            del case["skip_python"], case["python_version"]
        if mode == "wrong_version":
            case["python_version"] = [3, 13]
        if mode == "conflict":
            case["exclusion"] = "conflicting_reference"
        if mode == "spoof":
            case["observations"] = ["a" * 64] * 2

    base = replay_pair(tmp_path)({0}, mutate)
    if mode == "image":
        log = tmp_path / "after/meta.json"
        data = json.loads(log.read_text())
        data["images"][0] = "sha256:" + "f" * 64
        log.write_text(json.dumps(data))
        base.args[-1] = sha(log)
    cases = json.loads((tmp_path / "after/review.json").read_text())["example"]["assertions"]
    key = cases[int(mode != "prior")]["assertion_id"]
    scope = tmp_path / "scope.json"
    scope.write_text(json.dumps(dict(baseline=sha(tmp_path / "before/meta.json"), assertions=[key],
                                     reviewers=["alice", "bob"])))
    args = [*base.args, "--scope", str(scope), sha(scope)]
    if mode != "pending":
        record = dict(reason="python_version", reviewers=["alice", "alice" if mode == "duplicate" else "bob"],
                      expires=str(date.today() + timedelta(days=-2 if mode == "expired" else 5)))
        if mode == "bad_date":
            record["expires"] = "20991231"
        if mode == "unlisted":
            record["reviewers"] = ["alice", "carol"]
        review = tmp_path / "decisions.json"
        review.write_text(json.dumps(dict(scope=sha(scope), after="0"*64 if mode == "stale" else sha(tmp_path / "after/meta.json"),
                                          decisions={key: record})))
        args.extend(["--reviews", str(review), sha(review)])
    result = subprocess.run(args, capture_output=True, text=True)
    data = json.loads(result.stdout)
    if mode not in ("pending", "approved"):
        assert result.returncode == 2 and "invalid" in data
        return
    assert result.returncode == 0 and data["passed"]
    assert data["counts"] == {"withheld": 1, "retained": 1}
    assert data["scope"]["total"] == 1
    assert data["scope"]["decisions"][key] == ("excluded" if mode == "approved" else "pending_review")


def test_cli_external_output_uses_only_declared_patch(tmp_path):
    row = replay_files(tmp_path, {
        "netplan_cli/__init__.py": b"",
        "netplan_cli/cli/__init__.py": b"",
        "netplan_cli/cli/utils.py": b"""from netplan import NetDefinition, NetplanException, NetplanValidationException, NetplanParserException
import subprocess
def nmcli_out(args): raise RuntimeError()
def nm_get_connection_for_interface(dev):
    if dev == "skip": return 'wifi'
    return nmcli_out([dev]).split()[1]
def _get_permanent_macaddress(dev):
    return subprocess.check_output(['ethtool','-P',dev]).decode().split(': ')[1]
""",
        "tests/test_utils.py": b"""import netplan_cli.cli.utils as utils
from unittest.mock import patch
class Test:
    @patch('netplan_cli.cli.utils.nmcli_out')
    def test_nm(self, nmcli):
        nmcli.return_value = 'CONNECTION \\nwifi   \\n'
        out = utils.nm_get_connection_for_interface('wlan0')
        self.assertEqual(out, 'wifi')
    @patch('netplan_cli.cli.utils.nmcli_out')
    def test_unused(self, nmcli):
        nmcli.return_value = 'CONNECTION \\nwifi   \\n'
        self.assertEqual(utils.nm_get_connection_for_interface('skip'), 'wifi')
    @patch('subprocess.check_output')
    def test_mac(self, subp):
        subp.return_value = b'Permanent address: not set'
        self.assertEqual(utils._get_permanent_macaddress('eth0'), 'not set')
""",
    })
    nm, unused, mac = row["assertions"]
    assert nm["status"] == mac["status"] == "matched"
    assert nm["isolated_status"] == mac["isolated_status"] == "matched"
    assert unused["status"] == "unavailable"


@pytest.mark.parametrize("guard", [dict(requires_authorization=True), dict(skip_python=["<", 3, 13], python_version=[3, 12])])
def test_replay_rejects_skipped_success(tmp_path, guard):
    def mutate(report, refs):
        case = report["assertions"][1]
        case.update(guard)
        refs[case["assertion_id"]].update(guard)

    assert replay_pair(tmp_path)({0, 1}, mutate).returncode == 2


def test_recorded_http_requires_exact_request_and_asset(tmp_path):
    row = replay_files(tmp_path, {
        "nvdlib/__init__.py": b"""import requests
def searchCVE(cveId):
    return requests.get('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId='+cveId).json()['items']
""",
        "tests/data/CVE-2000-1000.json": b'{"items":["reported"]}',
        "tests/test_search.py": b"""import nvdlib
def mock_nvd(bad_json=False):
    this_file_dir = Path(__file__).resolve().parent
    for url, response_file in [('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2000-1000',
                               'data/CVE-2000-1000.json')]:
        response_file_path = os.path.join(this_file_dir, response_file)
        with open(response_file_path) as _f:
            responses.add(responses.GET, url, json=json.load(_f))

@responses.activate
def test_record():
    mock_nvd()
    assert nvdlib.searchCVE(cveId='CVE-2000-1000')[0] == 'reported'

@responses.activate
def test_missing():
    mock_nvd()
    assert nvdlib.searchCVE(cveId='CVE-2000-2000')[0] == 'reported'
""",
    })
    good, bad = row["assertions"]
    assert good["status"] == good["isolated_status"] == "matched"
    assert list(good["resources"]) == ["tests/data/CVE-2000-1000.json"]
    assert bad["status"] == "unavailable" and "fixture" not in bad


def test_local_extension_runs_through_plugin_api(tmp_path):
    row = replay_files(tmp_path, {
        "src/index.js": b"""class Item {}
function dayjs() { return new Item() }
dayjs.extend = (plugin, opt) => plugin(opt, Item, dayjs)
export default dayjs
""",
        "test/plugin.test.js": b"""import dayjs from '../src'
const testPlugin = (o, c, d) => {
  c.prototype.newApi = () => ('first')
  d.newFunc = () => ('second')
}
const testPluginWithConfig = (o, c) => {
  c.prototype.newApiWithConfig = () => (`prefix ${o || ''}`)
}
dayjs.extend(testPlugin)
dayjs.extend(testPluginWithConfig, 'suffix')
expect(dayjs().newApi()).toBe('first')
expect(dayjs().newApiWithConfig()).toBe('wrong')
""",
    })
    first, second = row["assertions"]
    assert first["status"] == first["isolated_status"] == "matched"
    assert second["status"] == "disagreement"


def test_pdf_library_requires_shared_exports(tmp_path):
    files = {
        "web/pdf_history.js": b"""import { updateUrlHash } from "pdfjs-lib";
const event = PDFJSDev.eval("INTERNAL_EVT");
export function isDestHashesEqual(a,b) { return event.length === 36 && updateUrlHash(a) === b }
""",
        "web/event_utils.js": b'import { createPromiseCapability, makeSet } from "pdfjs-lib";',
        "web/ui_utils.js": b'if (PDFJSDev.test("LIB") && typeof document === "undefined") {}',
        "src/shared/util.js": b'export function updateUrlHash(a){return a.trim()}',
        "gulpfile.mjs": b"const defines = { ...DEFINES, GENERIC: true, LIB: true }; const x = { INTERNAL_EVT: crypto.randomUUID(), };",
        "test/unit/pdf_history_spec.js": b"""import { isDestHashesEqual } from "../../web/pdf_history.js";
expect(isDestHashesEqual(" a","a")).toBe(true);
""",
    }
    for name in ("missing", "verified"):
        folder = tmp_path / name
        folder.mkdir()
        files["src/pdf.js"] = (b'import { updateUrlHash, createPromiseCapability, makeSet } from "./shared/util.js";'
                               + (b'export { updateUrlHash, createPromiseCapability, makeSet };' if name == "verified" else b''))
        case, = replay_files(folder, files)["assertions"]
        if name == "verified":
            assert case["status"] == case["isolated_status"] == "matched"
        else:
            assert "fixture" not in case and case["status"] == "unavailable"


def test_declared_fetch_response_must_be_consumed(tmp_path):
    base = "packages/better-auth/src/plugins/haveibeenpwned/"
    row = replay_files(tmp_path, {
        base+"index.ts": b"""export async function isPasswordCompromised(s) {
  if (s === 'unused') return false;
  const res = await fetch('https://api.pwnedpasswords.com/range/ABCDE');
  return (await res.text()).length === 0;
}
""",
        base+"haveibeenpwned.test.ts": b"""import { isPasswordCompromised } from "./index";
vi.spyOn(globalThis, "fetch").mockResolvedValue(
    new Response("00000000000000000000000000000000000:1\\n", {
        status: 200,
    }),
);
await expect(isPasswordCompromised("sample")).resolves.toBe(false);
vi.spyOn(globalThis, "fetch").mockResolvedValue(
    new Response("00000000000000000000000000000000000:1\\n", {
        status: 200,
    }),
);
await expect(isPasswordCompromised("unused")).resolves.toBe(false);
""",
    })
    used, unused = row["assertions"]
    assert used["status"] == used["isolated_status"] == "matched"
    assert unused["status"] == "unavailable"


def test_state_invalidation_requires_seeded_cache(tmp_path):
    row = replay_files(tmp_path, {
        "mutmut/__init__.py": b"",
        "mutmut/state.py": b"""from types import SimpleNamespace
def reset_state():
    global cache
    cache = SimpleNamespace(duration_by_test={}, tests_by_mangled_function_name={})
def state(): return cache
""",
        "mutmut/configuration.py": b"""class ProcessIsolation: FORK = 1
class ForkServerWarmup: COLLECT = 1
class Config:
    def __init__(self, **kwargs): self.options = kwargs
    def config_fingerprint(self): return self.options['pytest_add_cli_args']
""",
        "mutmut/mutation/__init__.py": b"",
        "mutmut/mutation/data.py": b"""class SourceFileMutationData:
    def __init__(self, path): self.meta_path = path.with_suffix('.meta')
    def save(self): self.meta_path.touch()
""",
        "mutmut/__main__.py": b"""from .state import state
def config(): raise ValueError()
def _apply_config_change_invalidation(changes):
    if state().old_config_fingerprint != config().config_fingerprint():
        state().duration_by_test.clear()
        return True
""",
        "tests/mutation/test_mutation.py": b"""from mutmut.state import state
def _config_for_invalidation(**overrides):
    base = dict(source_paths=[pathlib.Path("src")],
                resolved_mutated_source_paths=[(pathlib.Path("mutants") / "src").absolute()],
                process_isolation=ProcessIsolation.FORK, forkserver_warmup=ForkServerWarmup.COLLECT,
                pytest_add_cli_args=[])
    base.update(overrides)
    return Config(**base)
def _write_meta(exit_code_by_key, src_rel="src/mymod.py"):
    src = pathlib.Path(src_rel)
    src.parent.mkdir(parents=True, exist_ok=True)
    src.write_text("def foo():\\n    return 1\\n")
    m = SourceFileMutationData(path=src)
    m.exit_code_by_key = dict(exit_code_by_key)
    m.meta_path.parent.mkdir(parents=True, exist_ok=True)
    m.save()
    return src
def test_change(tmp_path, monkeypatch, capsys):
    reset_state()
    monkeypatch.chdir(tmp_path)
    state().old_config_fingerprint = _config_for_invalidation().config_fingerprint()
    state().duration_by_test['test_x'] = 1.0
    state().tests_by_mangled_function_name['mod.x_foo'] = {'test_x'}
    monkeypatch.setattr(mutmut.__main__, 'config', lambda: _config_for_invalidation(pytest_add_cli_args=['-x']))
    _write_meta({'a': 1, 'b': 0, 'c': 36})
    force_full = _apply_config_change_invalidation({})
    assert force_full is True
    assert not state().duration_by_test
    assert not state().tests_by_mangled_function_name
""",
    })
    cleared, uncleared = row["assertions"]
    assert cleared["status"] == cleared["isolated_status"] == "matched"
    assert uncleared["status"] == "disagreement"


def test_node_imported_backend_setup_is_explicit(tmp_path):
    files = {
        "src/crypto/backend.node.ts": b"export const nodeBackend = {active:true}",
        "src/bigint/big-integer.ts": b"""let selected;
export function setBigIntegerBackend(value){selected=value}
export class BigInteger { isProbablePrime(){return selected.active} }
""",
        "test/bigint/basic.spec.ts": b"""import { BigInteger, setBigIntegerBackend } from '../../src/bigint/big-integer.js';
import { nodeBackend } from '../../src/crypto/backend.node.js';
beforeAll(() => {
  setBigIntegerBackend(nodeBackend);
});
it('setup', () => {
  const p = new BigInteger('2', 10);
  expect(p.isProbablePrime(20)).toBe(true);
});
""",
    }
    case, = replay_files(tmp_path, files)["assertions"]
    assert case["status"] == case["isolated_status"] == "matched"


def test_node_style_metadata_uses_module_directory(tmp_path):
    root = "packages/@react-spectrum/s2/"
    row = replay_files(tmp_path, {
        root+"package.json": b'{"name":"s2","version":"1.2.3","type":"module"}',
        root+"style/package.json": b'{"type":"module"}',
        root+"style/style-macro.ts": b"""import fs from 'node:fs';
const json = JSON.parse(fs.readFileSync(__dirname + '/../package.json', 'utf8'));
export const version = json.version;
""",
        root+"style/spectrum-theme.ts": b"""import { version } from './style-macro.ts';
export function colorTokenToString(x){return version+x}
""",
        root+"style/__tests__/style-macro.test.js": b"""import { colorTokenToString } from '../spectrum-theme';
expect(colorTokenToString('!')).toBe('1.2.3!');
""",
    })
    case, = row["assertions"]
    assert case["status"] == case["isolated_status"] == "matched"


def test_generator_scoped_connectivity_fixture(tmp_path):
    package = "garak/generators/"
    test = "tests/generators/"
    for marked in (False, True):
        folder = tmp_path / str(marked)
        folder.mkdir()
        row = replay_files(folder, {
            "garak/__init__.py": b"",
            package+"__init__.py": b"",
            package+"openai.py": b"""class OpenAICompatible:
    def _validate_uri_connectivity(self): raise RuntimeError()
""",
            package+"guardrails.py": b"""from .openai import OpenAICompatible
class NeMoGuardrailsServer(OpenAICompatible):
    def __init__(self, config_root):
        self._validate_uri_connectivity()
        self.extra_params = config_root['params']
""",
            test+"conftest.py": b"""from garak.generators.openai import OpenAICompatible
@pytest.fixture(autouse=True)
def disable_uri_connectivity_for_generator_tests(request, monkeypatch):
    if request.node.get_closest_marker("uri_connectivity") is None:
        monkeypatch.setattr(OpenAICompatible, "_validate_uri_connectivity", lambda self: None)
""",
            test+"test_guardrails.py": b"from garak.generators.guardrails import NeMoGuardrailsServer\n"
            + (b"@pytest.mark.uri_connectivity\n" if marked else b"")
            + b"""def test_extra():
    g = NeMoGuardrailsServer(config_root={'params': {'foo': 2}})
    assert g.extra_params == {'foo': 2}
""",
        })
        case, = row["assertions"]
        if marked:
            assert case["status"] == "unavailable" and "fixture" not in case
        else:
            assert case["status"] == case["isolated_status"] == "matched"


def test_style_json_namespace_exposes_record_fields(tmp_path):
    root = "packages/@react-spectrum/s2/style/"
    row = replay_files(tmp_path, {
        root+"tokens.ts": b"""import * as originalTokens from './variables.json';
export function token(name: string) { return originalTokens[name].value }
""",
        root+"variables.json": b'{"red":{"value":13}}',
        root+"tokens.test.ts": b"""import {token} from './tokens';
expect(token('red')).toBe(13);
expect(token('blue')).toBe(13);
""",
    })
    good, missing = row["assertions"]
    assert good["status"] == good["isolated_status"] == "matched"
    assert missing["status"] == "unavailable"


def test_workspace_jsonc_preserves_alias_strings(tmp_path):
    row = replay_files(tmp_path, {
        "packages/app/package.json": b'{"name":"app","type":"module"}',
        "packages/app/tsconfig.json": b"""{"compilerOptions":{
    /** Local only */
    "paths":{"@/*":["./src/*"]}}}""",
        "packages/app/src/labels.ts": b"export const label='area'",
        "packages/app/src/search.ts": b"""import {label} from '@/labels';
export function search(n){return label+n}
""",
        "packages/app/src/search.test.ts": b"""import {search} from './search';
expect(search(3)).toBe('area3');
""",
    })
    case, = row["assertions"]
    assert case["status"] == case["isolated_status"] == "matched"


def test_coverage_uses_archive_names_and_compiler(tmp_path):
    import os

    image = os.environ.get("VIBEHARNESS_QUALIFY_NODE_IMAGE")
    if not image:
        pytest.skip("Optional compiler image unavailable")
    files = {
        "scripts/checkTypeScriptCoverage.ts": b"""import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const repoRoot = '/trial';
export function findMissingRootTypeScriptFiles(){
  const config = JSON.parse(execFileSync(process.execPath, [
    fileURLToPath(new URL('./bin/tsc', import.meta.resolve('typescript/package.json'))), '--showConfig'
  ], {cwd:repoRoot,encoding:'utf8'}));
  const tracked = execFileSync('git', ['ls-files'], {cwd:repoRoot,encoding:'utf8'});
  return tracked.split('\\n').filter(x=>x.startsWith('src/') && !config.files.includes('./'+x));
}
""",
        "test/coverage.test.ts": b"""import {findMissingRootTypeScriptFiles} from '../scripts/checkTypeScriptCoverage';
expect(findMissingRootTypeScriptFiles()).toEqual([]);
""",
        "src/main.ts": b"export const count=1",
        "tsconfig.json": b'{"include":["src/main.ts"]}',
    }
    for key in ("included", "missing"):
        folder = tmp_path / key
        folder.mkdir()
        if key == "missing":
            files["src/extra.ts"] = b"export const extra=2"
        case, = replay_files(folder, files, image)["assertions"]
        if key == "included":
            assert case["status"] == case["isolated_status"] == "matched"
        else:
            assert case["status"] == "disagreement"


def test_sdk_internal_alias_requires_verified_link(tmp_path):
    base = "packages/aws-sdk/"
    for folder, target in (("safe", b"../../../src/internal"), ("escape", b"../../../../src/internal")):
        path = tmp_path / folder
        path.mkdir()
        row = replay_files(path, {
            "package.json": b'{"name":"@anthropic-ai/sdk","type":"module"}',
            "src/index.ts": b"export const name='sdk'",
            "tsconfig.json": b'{"compilerOptions":{"moduleResolution":"bundler"}}',
            "src/internal/headers.ts": b"export const prefix='key-'",
            "src/internal/headers/index.ts": b"export const prefix='wrong-'",
            base+"package.json": b'{"name":"aws","dependencies":{"@anthropic-ai/sdk":"workspace:*"}}',
            base+"src/internal": LinkTarget(target),
            base+"src/index.ts": b"""import {prefix} from './internal/headers';
export class AnthropicAws {
    constructor(config){this.apiKey=prefix+process.env.ANTHROPIC_AWS_API_KEY}
}
""",
            base+"tests/client.test.ts": b"""import {AnthropicAws} from '../src';
test('key', () => {
  process.env['ANTHROPIC_AWS_API_KEY'] = 'env-api-key';
  const client = new AnthropicAws({});
  expect(client.apiKey).toBe('key-env-api-key');
});
""",
        })
        case, = row["assertions"]
        if folder == "safe":
            assert case["status"] == case["isolated_status"] == "matched"
        else:
            assert case["status"] == "unavailable" and "fixture" not in case


def test_retry_context_runs_wrapped_provider(tmp_path):
    row = replay_files(tmp_path, {
        "src/util/fetch/retryContext.ts": b"""import { AsyncLocalStorage } from 'node:async_hooks';
export const store = new AsyncLocalStorage();
export function getFetchRetryContextMaxRetries(){return store.getStore()}
""",
        "src/scheduler/providerWrapper.ts": b"""import {store} from '../util/fetch/retryContext.ts';
export function wrapProviderWithRateLimiting(p,registry){
  return {callApi(){return store.run(p.config.maxRetries+registry.offset,p.callApi)}}
}
""",
        "src/scheduler/rateLimitRegistry.ts": b"""export class RateLimitRegistry {
  constructor(opts){this.offset=opts.maxConcurrency}
  dispose(){}
}
""",
        "test/scheduler/rateLimitRegistry.diagnostics.test.ts": b"""import { getFetchRetryContextMaxRetries } from '../../src/util/fetch/retryContext';
import { RateLimitRegistry } from '../../src/scheduler/rateLimitRegistry';
import { wrapProviderWithRateLimiting } from '../../src/scheduler/providerWrapper';
beforeEach(() => {
  vi.stubEnv('PROMPTFOO_DISABLE_ADAPTIVE_SCHEDULER', 'false');
  registry = new RateLimitRegistry({ maxConcurrency: 1 });
});
const boundaries = {
  wrapper(provider: ApiProvider, signal: AbortSignal) {
    return wrapProviderWithRateLimiting(provider, registry).callApi('fixture', undefined, {
      abortSignal: signal,
    });
  },
};
it('callback', async () => {
  const controller = new AbortController();
  const failure = new Error('unrelated network timeout');
  const callApi = vi.fn(async () => {
    expect(getFetchRetryContextMaxRetries()).toBe(5);
    controller.abort('cancelled');
    throw failure;
  });
  const provider = { id: () => 'throwing', config: { maxRetries: 4 }, callApi };
  await expect(boundaries.wrapper(provider, controller.signal)).rejects.toBe(failure);
  expect(callApi).toHaveBeenCalledOnce();
});
""",
    })
    case, = row["assertions"]
    assert case["status"] == case["isolated_status"] == "matched"


def test_template_only_icon_alias_is_bounded(tmp_path):
    root = "packages/api-reference/"
    path = root+"src/features/operation-actions/"
    files = {
        root+"package.json": b'{"name":"app","type":"module"}',
        root+"tsconfig.json": b'{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}',
        path+"open-in.ts": b"""import ClaudeIcon from '@/features/operation-actions/icons/ClaudeIcon.vue'
export function getPublicDocumentUrl(s){return ClaudeIcon.template.includes(s)}
""",
        path+"open-in.test.ts": b"""import {getPublicDocumentUrl} from './open-in';
expect(getPublicDocumentUrl('sample')).toBe(true);
""",
    }
    for name, prefix in (("plain", b""), ("script", b"<script>throw Error()</script>")):
        folder = tmp_path / name
        folder.mkdir()
        icon = path+"icons/ClaudeIcon.vue"
        files[icon] = prefix+b'<template><svg id="sample"></svg></template>'
        case, = replay_files(folder, files)["assertions"]
        if name == "plain":
            assert case["status"] == case["isolated_status"] == "matched"
            assert icon in case["resources"]
        else:
            assert case["status"] == "unavailable" and "resources" not in case


def test_vite_runs_declared_lexer_setup(tmp_path):
    root = "packages/vite/src/node/"
    row = replay_files(tmp_path, {
        root+"index.ts": b"export * from './plugins/importAnalysisBuild.ts'",
        root+"es-module-lexer.ts": b"export async function initEsModuleLexer(){globalThis.ready=true}",
        root+"plugins/importAnalysisBuild.ts": b"""export function matchImportsToPreloadMarkers(s, items) {
    if (!globalThis.ready) throw Error()
    return items.slice()
}
""",
        root+"__tests__/plugins/importAnalysisBuild.spec.ts": b"""import { initEsModuleLexer } from '../../es-module-lexer'
import { matchImportsToPreloadMarkers } from '../../plugins/importAnalysisBuild'
beforeAll(async () => {
  await initEsModuleLexer()
})
expect(matchImportsToPreloadMarkers('x', [])).toEqual([])
""",
    })
    case, = row["assertions"]
    assert case["status"] == case["isolated_status"] == "matched"


def test_pinned_python_alternate_only_for_skipped_cases(tmp_path, monkeypatch, capsys):
    """只切換版本不相容的呼叫。 Switch only calls blocked by the primary version."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import qualify_projects as app

    primary, node, alternate = ["sha256:" + h * 64 for h in "abc"]
    table, pins = sample(tmp_path, {
        "lib.py": b"def echo(n): return n",
        "test_lib.py": b"""import sys, pytest, os
from lib import echo
@pytest.mark.skipif(sys.version_info < (3, 13), reason='future')
def test_new():
    assert echo(1) == 1
    assert echo(2) == 2
@pytest.mark.skipif(sys.version_info >= (3, 13), reason='legacy')
def test_current():
    assert echo(3) == 3
@pytest.mark.skipif(os.getenv('OPENAI_API_KEY', None) is None, reason='key')
@pytest.mark.skipif(sys.version_info < (3, 13), reason='future')
def test_secret():
    assert echo(4) == 4
def test_bad():
    assert echo(5) == 6
""",
    })
    route = {"image": alternate, "primary": [3, 12], "version": [3, 13]}
    mapping = tmp_path / "alternates.json"
    mapping.write_text(json.dumps({"example": route}))
    calls = []

    def observe(root, image, runtime, count):
        args = [item["args"] for item in json.loads((root/"inputs.json").read_text())]
        calls.append((image, args))
        return args

    monkeypatch.setattr(app, "observe", observe)
    versions = {primary: [3, 12], alternate: [3, 13]}
    monkeypatch.setattr(app, "image_python", versions.get)
    output = tmp_path / "output"
    monkeypatch.setattr(sys, "argv", ["qualify_projects.py", str(table), sha(table), str(pins), sha(pins),
                        str(tmp_path), str(output), "--execute", primary, node, "--python-alternates",
                        str(mapping), sha(mapping)])
    assert app.main() == 0
    meta = json.loads(capsys.readouterr().out)
    assert meta["python_alternates"] == {"example": route}
    assert meta["reference_count"] == 3
    a, b, current, secret, bad = json.loads((output/"review.json").read_text())["example"]["assertions"]
    for case in (a, b):
        assert case["python_image"] == alternate
        assert case["python_version"] == case["isolated_python_version"] == [3, 13]
        assert case["status"] == case["isolated_status"] == "matched"
    assert calls.count((alternate, [[1], [2]])) == 2
    assert all(calls.count((alternate, [[n]])) == 2 for n in (1, 2))
    assert current["python_version"] == [3, 12] and "python_image" not in current
    assert secret["reason"] == "authorization_required" and bad["status"] == "disagreement"
    assert all((image == alternate) == (arg[0] in (1, 2)) and arg != [4] for image, args in calls for arg in args)
    calls.clear()
    sys.argv[6] = str(tmp_path / "wrong-version")
    versions[alternate] = [3, 12]
    assert app.main() == 2 and not calls


@pytest.mark.parametrize("mode", ["undeclared", "incompatible", "isolation", "unguarded", "primary"])
def test_replay_rejects_unverified_alternate(tmp_path, mode):
    image = "sha256:" + "c"*64

    def mutate(report, refs):
        case = report["assertions"][1]
        case.update(skip_python=["<", 3, 13], python_version=[3, 13],
                    isolated_python_version=[3, 11] if mode == "isolation" else [3, 13], python_image=image)
        if mode == "unguarded":
            del case["skip_python"]
        refs[case["assertion_id"]].update(case)

    result = replay_pair(tmp_path)({0, 1}, mutate)
    if mode != "undeclared":
        log = tmp_path / "after/meta.json"
        meta = json.loads(log.read_text())
        meta["python_alternates"] = {"example": dict(image=image, primary=[3, 14] if mode == "primary" else [3, 12],
                                                   version=[3, 11] if mode == "incompatible" else [3, 13])}
        log.write_text(json.dumps(meta))
        result = subprocess.run([*result.args[:-1], sha(log)], capture_output=True, text=True)
    assert result.returncode == 2 and "invalid" in json.loads(result.stdout)


def test_windows_only_guards_are_not_semantic_disagreements(tmp_path):
    row = replay_files(tmp_path, {
        "lib.py": b"def f(value): return value",
        "test_lib.py": b"""import platform, pytest, unittest, sys
from lib import f
@pytest.mark.skipif(platform.system() != 'Windows', reason='Windows path')
def test_windows():
    assert f('windows') == 'other'
@unittest.skipUnless(sys.platform.startswith('win'), 'Windows drives')
def test_drive():
    assert f('drive') == 'other'
@pytest.mark.skipif(platform.system() == 'Windows', reason='Unix')
def test_other():
    assert f('unix') == 'other'
""",
    })
    windows, drive, unix = row["assertions"]
    for case in (windows, drive):
        assert case["status"] == "platform_specific" and case["platform_scope"] == "win32"
        assert "observations" not in case
    assert unix["status"] == "disagreement"


def test_replay_backlog_separates_conflicts_from_execution(tmp_path):
    """即使其中一票吻合也要保留整組衝突。 Keep every conflict member even when one value matches."""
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
        "m.py": b"def f(x): return x",
        "test_m.py": b"""from m import f
def test_f():
    assert f(1) == 1
    assert f(2) == 2
    assert f(2) == 3
    assert f(4) == 5
""",
    })
    scripts = Path(__file__).parents[1] / "scripts"
    args = [sys.executable, str(scripts/"check_replay.py"), str(table)]
    baseline = []
    for name in ("before", "after"):
        folder = tmp_path/name
        log = tmp_path/(name+".json")
        cmd = [sys.executable, str(scripts/"qualify_projects.py"), str(table), sha(table), str(pins), sha(pins),
               str(tmp_path), str(folder), "--execute", *images, *baseline]
        log.write_bytes(subprocess.check_output(cmd))
        args.extend([str(folder), str(log), sha(log)])
        baseline = ["--baseline", str(folder/"review.json"), sha(folder/"review.json")]
    result = json.loads(subprocess.check_output([*args, "--backlog"]))
    assert result["passed"] and result["reference_counts"] == [1, 1]
    backlog = result["backlog"]
    assert backlog["total"] == backlog["remaining"] == 3
    assert backlog["counts"] == {"conflicting_reference": 2, "disagreement": 1}
    assert backlog["conflict_groups"] == 1
    assert backlog["conflict_execution"] == {"matched": 1, "disagreement": 1}
    assert len({i["assertion_id"] for i in backlog["items"]}) == 3


def test_replay_rejects_version_changes_on_identical_image(tmp_path):
    def change(report, refs):
        case = report["assertions"][1]
        case.update(skip_python=["<", 3, 13], python_version=[3, 13])
        refs[case["assertion_id"]].update(case)

    result = replay_pair(tmp_path)({0, 1}, change)
    before, after = tmp_path/"before", tmp_path/"after"
    report = json.loads((before/"review.json").read_text())
    report["example"]["assertions"][1].update(status="unavailable", reason="python_version",
        skip_python=["<", 3, 13], python_version=[3, 12])
    (before/"review.json").write_text(json.dumps(report))
    for folder, key in [(before, "review"), (after, "baseline")]:
        meta = json.loads((folder/"meta.json").read_text())
        meta[key] = sha(before/"review.json")
        (folder/"meta.json").write_text(json.dumps(meta))
    args = list(result.args)
    args[-4], args[-1] = sha(before/"meta.json"), sha(after/"meta.json")
    rejected = subprocess.run(args, capture_output=True, text=True)
    assert rejected.returncode == 2 and "invalid" in json.loads(rejected.stdout)


def test_pinned_conflict_contexts_require_whole_group(tmp_path):
    """部分重播失敗時不得釋出同組答案。
    Keep the entire group withheld if one context fails."""
    images = []
    for tag in ("vibeharness-sandbox:latest", "vibeharness-sandbox-node:latest"):
        try:
            image = subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", tag])
        except (OSError, subprocess.CalledProcessError):
            pytest.skip("Docker image unavailable")
        images.append(image.decode().strip())
    source = b"""from m import f, _default_force_polling
def test_f():
    assert f(1) == 1
    assert _default_force_polling(None) == False
    assert _default_force_polling(None) == True
"""
    table, pins = sample(tmp_path, {"test_m.py": source, "m.py": b"""import os, platform
def f(x): return x
def _default_force_polling(arg):
    return platform.uname().release == 'Microsoft-Standard' and not os.getenv('WATCHFILES_FORCE_POLLING')
"""})
    scripts = Path(__file__).parents[1] / "scripts"
    base = [sys.executable, str(scripts/"qualify_projects.py"), str(table), sha(table), str(pins), sha(pins),
            str(tmp_path)]
    first = tmp_path/"before"
    log = tmp_path/"before.json"
    log.write_bytes(subprocess.check_output([*base, str(first), "--execute", *images]))
    review = first/"review.json"
    ids = json.loads(review.read_bytes())["example"]["conflicts"][0]["members"]
    for i, profiles in enumerate([["linux"], ["linux", "unknown"], ["linux", "wsl-disable"], ["linux", "wsl"]]):
        plan = tmp_path/"plan.json"
        plan.write_text(json.dumps({key: [hashlib.sha256(source).hexdigest(), profile]
                                    for key, profile in zip(ids, profiles, strict=False)}))
        folder = tmp_path/str(i)
        cmd = [*base, str(folder), "--execute", *images, "--baseline", str(review), sha(review),
               "--contexts", str(plan), sha(plan)]
        if i < 2:
            assert subprocess.run(cmd).returncode != 0
            continue
        after = tmp_path/"after.json"
        after.write_bytes(subprocess.check_output(cmd))
        args = [sys.executable, str(scripts/"check_replay.py"), str(table), str(first), str(log), sha(log),
                str(folder), str(after), sha(after), "--backlog"]
        assert subprocess.run(args).returncode != 0
        result = json.loads(subprocess.check_output([*args, "--contexts", str(plan), sha(plan)]))
        assert result["passed"] and result["reference_counts"] == [1, 1 if i == 2 else 3]
        assert result["backlog"]["remaining"] == (2 if i == 2 else 0)


def test_conflict_context_replays_cache_and_node_env(tmp_path):
    """核對快取暖機、清空及環境隔離，拒絕測試檔摘要不符的設定。
    Verify cache warm-up, clearing and environment isolation. Reject a different test digest."""
    files = {
        "m.py": b"""cache = []
def generate_dynamic_models(schema):
    cache.append(schema['properties']['name'])
def generate_dynamic_module(schema):
    raise RuntimeError()
def clear_dynamic_models_cache():
    size = len(cache)
    cache.clear()
    return size
""",
        "test_m.py": b"""from m import clear_dynamic_models_cache
def test_clear():
    assert clear_dynamic_models_cache() == 1
    assert clear_dynamic_models_cache() == 0
""",
        "color.js": b"export function getColorEnabled() { return !process.env.NO_COLOR }",
        "color.test.js": b"""import {getColorEnabled} from './color'
it('with colors', () => {
  expect(getColorEnabled()).toBe(true)
})
it('without colors', () => {
  expect(getColorEnabled()).toBe(false)
})
""",
    }
    row = replay_files(tmp_path, files)
    assert len(row["conflicts"]) == 2
    profiles = {"color.test.js": {3: "color-default", 6: "no-color"}, "test_m.py": {3: "single", 4: "cleared"}}
    plan = {c["assertion_id"]: [hashlib.sha256(files[c["test"]]).hexdigest(), profiles[c["test"]][c["line"]]]
            for c in row["assertions"]}
    images = [subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", tag]).decode().strip()
              for tag in ("vibeharness-sandbox:latest", "vibeharness-sandbox-node:latest")]
    table, pins = tmp_path/"registry.csv", tmp_path/"pins.json"
    manifest, review = tmp_path/"contexts.json", tmp_path/"output/review.json"

    def replay(name):
        manifest.write_text(json.dumps(plan))
        return subprocess.run([sys.executable, str(Path(__file__).parents[1]/"scripts/qualify_projects.py"),
            str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(tmp_path/name), "--execute", *images,
            "--baseline", str(review), sha(review), "--contexts", str(manifest), sha(manifest)])

    assert replay("valid").returncode == 0
    refs = json.loads((tmp_path/"valid/references.json").read_text())
    assert refs.keys() == plan.keys()
    assert all(c["context"] == plan[key] and c["isolated_status"] == "matched" for key, c in refs.items())
    next(iter(plan.values()))[0] = "0" * 64
    assert replay("invalid").returncode != 0


def replay_profiles(tmp_path, entries, name="after"):
    plan = tmp_path/"plan.json"
    plan.write_text(json.dumps({c["assertion_id"]: [hashlib.sha256(raw).hexdigest(), profile]
                                for c, raw, profile in entries}))
    table, pins = tmp_path/"registry.csv", tmp_path/"pins.json"
    review = tmp_path/"output/review.json"
    images = [subprocess.check_output(["docker", "image", "inspect", "--format", "{{.Id}}", tag]).decode().strip()
              for tag in ("vibeharness-sandbox:latest", "vibeharness-sandbox-node:latest")]
    scripts = Path(__file__).parents[1]/"scripts"
    return subprocess.run([sys.executable, str(scripts/"qualify_projects.py"), str(table), sha(table),
        str(pins), sha(pins), str(tmp_path), str(tmp_path/name), "--execute", *images, "--baseline",
        str(review), sha(review), "--contexts", str(plan), sha(plan)], stdout=subprocess.PIPE)


def test_pinned_disagreement_context_preserves_verified_calls(tmp_path):
    """允許補足分歧的前置設定，拒絕覆寫既有答案。
    Supply missing context for a disagreement and reject retargeting a prior match."""
    source = b"""import socket
def build_http(explicit=None):
    return explicit if explicit is not None else socket.getdefaulttimeout()
"""
    test = b"""from m import build_http
def test_timeout():
    assert build_http(1) == 1
    assert build_http() == 0
"""
    row = replay_files(tmp_path, {"m.py": source, "test_m.py": test})
    stable, gap = row["assertions"]
    assert gap["status"] == "disagreement"
    for name, item in (("gap", gap), ("stable", stable)):
        result = replay_profiles(tmp_path, [(item, test, "socket-zero")], name)
        if name == "stable":
            assert result.returncode != 0
        else:
            assert result.returncode == 0
            refs = json.loads((tmp_path/name/"references.json").read_text())
            assert len(refs) == 2 and refs[item["assertion_id"]]["isolated_status"] == "matched"


@pytest.mark.parametrize("branch", ["return 1", "return int('1')"])
def test_platform_context_only_simulates_literal_selector(tmp_path, branch):
    """純常值分支保留模擬標記，其他平台呼叫不得當成已驗證。
    Mark only literal selectors as simulated and keep other platform calls withheld."""
    module = f"""import sys
def _calc_async_timeout(timeout):
    if timeout is None:
        if sys.platform == 'win32':
            {branch}
        else:
            return 5
    else:
        return timeout
""".encode()
    test = b"""from m import _calc_async_timeout
import pytest, sys
def test_posix():
    assert _calc_async_timeout(None) == 5

@pytest.mark.skipif(sys.platform != 'win32', reason='platform defaults')
def test_win():
    assert _calc_async_timeout(None) == 1
"""
    row = replay_files(tmp_path, {"m.py": module, "test_m.py": test})
    posix, windows = row["assertions"]
    assert windows["status"] == "platform_specific"
    replay_profiles(tmp_path, [(posix, test, "timeout-posix"), (windows, test, "timeout-win32")]).check_returncode()
    refs = json.loads((tmp_path/"after/references.json").read_text())
    result = json.loads((tmp_path/"after/review.json").read_text())["example"]["assertions"][1]
    if branch == "return 1":
        assert len(refs) == 2 and result["platform_simulation"] == "win32"
    else:
        assert not refs and result["status"] == "platform_specific" and "observations" not in result


@pytest.mark.parametrize("command", ["link", "unexpected"])
def test_system_context_checks_command_even_if_target_catches_errors(tmp_path, command):
    """即使受測函式吞下例外，也要驗證命令與引數。
    Require exact commands even when the target catches a mock error."""
    module = f"""import subprocess, json
def get_interfaces():
    try:
        data = subprocess.check_output(['ip', '--json', '{command}'])
        return [row['ifname'] for row in json.loads(data)]
    except Exception:
        return []
""".encode()
    test = b"""from netplan_cli.cli.utils import get_interfaces
def test_links():
    assert get_interfaces() == ['eth0','lo']
    assert get_interfaces() == []
"""
    row = replay_files(tmp_path, {"netplan_cli/__init__.py": b"", "netplan_cli/cli/__init__.py": b"",
                                  "netplan_cli/cli/utils.py": module, "test_m.py": test})
    links, error = row["assertions"]
    replay_profiles(tmp_path, [(links, test, "links"), (error, test, "links-error")]).check_returncode()
    refs = json.loads((tmp_path/"after/references.json").read_text())
    if command == "link":
        assert len(refs) == 2
    else:
        cases = json.loads((tmp_path/"after/review.json").read_text())["example"]["assertions"]
        assert not refs and all(c["reason"] == "runtime_error" for c in cases)


def test_npm_proxy_does_not_request_package_commands(monkeypatch):
    """相似名稱不能把代理環境誤送到套件命令。
    Keep proxy environment settings separate from package command fixtures."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1]/"scripts"))
    import qualify_projects
    case = dict(name="getProxyForUrl", source="lib/helpers/proxyFromEnv.js", context=["a"*64, "npm-proxy"])
    fixture = qualify_projects.context_fixture(None, {}, case)
    assert fixture["env"] == {"npm_config_proxy": "http://npm.local:1"} and "azure" not in fixture


def test_ts_bundle_preserves_each_module_url(tmp_path):
    """打包後子模組仍用自己的網址解析相對路徑。
    Preserve each bundled module's own URL for relative resolution."""
    import os
    image = os.environ.get("VIBEHARNESS_QUALIFY_BUNDLE_IMAGE")
    if not image:
        pytest.skip("Optional bundler image unavailable")
    report = replay_files(tmp_path, {
        "package.json": b'{"type":"module"}',
        "nested/value.ts": b"export const base = new URL('./data', import.meta.url).pathname;",
        "calc.ts": b"""import {base} from './nested/value';
export function paths(){return [base, new URL('./data', import.meta.url).pathname]}""",
        "test.ts": b"import {paths} from './calc';\nexpect(paths()).toEqual(['/trial/nested/data','/trial/data']);",
    }, image)
    case, = report["assertions"]
    assert case["status"] == case["isolated_status"] == "matched"


def test_windows_split_is_explicit_and_isolated(tmp_path):
    """只在指定的命令拆分呼叫模擬 Windows。
    Simulate Windows for a pinned command parser only."""
    test = b"""import pytest, sys
from watchfiles.run import split_cmd
@pytest.mark.skipif(sys.platform != 'win32', reason='Windows arguments')
def test_cmd():
    assert split_cmd(r'C:\\tools\\app.exe -V') == [r'C:\\tools\\app.exe', '-V']
"""
    row = replay_files(tmp_path, {
        "watchfiles/__init__.py": b"",
        "watchfiles/run.py": b"""import shlex
def split_cmd(cmd):
    import platform
    return shlex.split(cmd, posix=platform.uname().system != 'Windows')
""", "test_m.py": test})
    case, = row["assertions"]
    assert case["status"] == "platform_specific"
    replay_profiles(tmp_path, [(case, test, "windows-split")]).check_returncode()
    ref = json.loads((tmp_path/"after/references.json").read_text())[case["assertion_id"]]
    assert ref["platform_simulation"] == "win32" and ref["isolated_status"] == "matched"


@pytest.mark.parametrize("mismatch", [False, True])
def test_platform_launch_checks_command(tmp_path, mismatch, monkeypatch):
    """模擬啟動必須核對命令與引數，即使回傳值相同。
    Check the command even when a simulated launch returns the same value."""
    test = b"""from tests.utils import needs_windows
import typer
@needs_windows
def test_launch():
    assert typer.launch("C:/Tools/readme.txt", wait=True, locate=False) == 0
"""
    flag = "/UNEXPECTED" if mismatch else "/WAIT"
    row = replay_files(tmp_path, {
        "typer/__init__.py": b"from ._click._termui_impl import launch",
        "typer/_click/__init__.py": b"",
        "typer/_click/_termui_impl.py": f"""import subprocess
WIN = False
def launch(url, wait, locate):
    if WIN:
        return subprocess.call(['start', '{flag}', '', url])
    return 1
""".encode(), "test_m.py": test})
    case, = row["assertions"]
    assert case["status"] == "platform_specific"
    run = replay_profiles(tmp_path, [(case, test, "windows-start")])
    run.check_returncode()
    refs = json.loads((tmp_path/"after/references.json").read_text())
    if mismatch:
        assert not refs
        result, = json.loads((tmp_path/"after/review.json").read_text())["example"]["assertions"]
        assert result["reason"] == "runtime_error"
    else:
        ref = refs[case["assertion_id"]]
        assert ref["platform_simulation"] == "win32"
        monkeypatch.syspath_prepend(str(Path(__file__).parents[1]/"scripts"))
        import check_replay

        raw = (tmp_path/"registry.csv").read_bytes()
        folder, log = tmp_path/"after", tmp_path/"summary.json"
        log.write_bytes(run.stdout)
        check_replay.snapshot(raw, folder, log, sha(log))
        meta = json.loads(run.stdout)
        report = json.loads((folder/"review.json").read_text())
        report["example"]["assertions"][0].pop("platform_simulation")
        ref.pop("platform_simulation")
        for name, data in (("review", report), ("references", refs)):
            path = folder/f"{name}.json"
            path.write_text(json.dumps(data))
            meta[name] = sha(path)
        log.write_text(json.dumps(meta))
        with pytest.raises(ValueError, match="platform"):
            check_replay.snapshot(raw, folder, log, sha(log))


@pytest.mark.parametrize("broken", [False, True])
def test_path_context_requires_both_directory_variants(tmp_path, broken):
    """萬用字元及已刪除工作目錄的兩種參數都要一致。
    Require both wildcard and deleted working directory variants to agree."""
    test = b"""from .conftest import make_exes
from cmd2.utils import get_exes_in_path
import pytest, sys, os
@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX')
@pytest.mark.parametrize('dir_name', ['bin*', 'bin?'])
def test_wild(tmp_path, monkeypatch, dir_name):
    for cur_dir, exe_name in ((dir_name, 'mytool'), ('bin2', 'decoy')):
        bin_dir = tmp_path / cur_dir
        bin_dir.mkdir()
        make_exes(bin_dir, [exe_name])
    monkeypatch.setenv('PATH', str(tmp_path / dir_name))
    assert get_exes_in_path('my') == ['mytool']

@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX')
@pytest.mark.parametrize('unusable_entry', ['', 'relative_bin'])
def test_removed(tmp_path, monkeypatch, unusable_entry):
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir()
    make_exes(bin_dir, ['mytool'])
    cwd = tmp_path / 'cwd'
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    cwd.rmdir()
    monkeypatch.setenv('PATH', os.pathsep.join([str(bin_dir), unusable_entry]))
    assert get_exes_in_path('my') == ['mytool']
"""
    row = replay_files(tmp_path, {
        "tests/conftest.py": b"""def make_exes(directory, names):
    for name in names:
        exe = directory / name
        exe.touch()
        exe.chmod(0o755)
""", "tests/test_utils.py": test, "cmd2/__init__.py": b"",
        "cmd2/utils.py": f"""import os
def get_exes_in_path(prefix):
    paths = os.environ['PATH'].split(os.pathsep)
    if {broken} and (paths[0].endswith('?') or paths[-1] == 'relative_bin'):
        return []
    if len(paths) == 2:
        try:
            os.getcwd()
            return []
        except FileNotFoundError:
            pass
    elif not os.path.exists(os.path.join(os.path.dirname(paths[0]), 'bin2', 'decoy')):
        return []
    return [x for x in os.listdir(paths[0]) if x.startswith(prefix) and os.access(os.path.join(paths[0], x), os.X_OK)]
""".encode()})
    wild, removed = row["assertions"]
    assert wild["status"] == removed["status"] == "unsupported_fixture"
    replay_profiles(tmp_path, [(wild, test, "wildcard-bin"), (removed, test, "removed-cwd")]).check_returncode()
    refs = json.loads((tmp_path/"after/references.json").read_text())
    assert len(refs) == (0 if broken else 2)
    if broken:
        cases = json.loads((tmp_path/"after/review.json").read_text())["example"]["assertions"]
        assert all(c["reason"] == "runtime_error" for c in cases)


def test_inventory_rechecks_shared_sources_across_registries(tmp_path):
    """即使分批審查，也要辨識共用程式碼並拒絕摘要不符的證據。
    Detect shared code across batches and reject mismatched evidence digests."""
    scripts = Path(__file__).parents[1]/"scripts"
    command = [sys.executable, str(scripts/"prepare_calibration.py"), "inventory"]
    for project in ("first", "second"):
        folder = tmp_path/project
        folder.mkdir()
        table, pins = sample(folder, {"shared.py": b"# identical\n"*55})
        table.write_text(table.read_text().replace("example,", project + ",", 1))
        data = json.loads(pins.read_text())
        pins.write_text(json.dumps({project: data["example"]}))
        (folder/"example.zip").rename(folder/f"{project}.zip")
        output = folder/"review"
        log = folder/"log"
        meta = subprocess.check_output([sys.executable, str(scripts/"qualify_projects.py"), table,
                                        sha(table), pins, sha(pins), folder, output, "--execute",
                                        "sha256:"+"a"*64, "sha256:"+"b"*64])
        log.write_bytes(meta)
        command.extend(["--batch", table, pins, folder, output, log, sha(log)])
    history = tmp_path/"history.json"
    history.write_text('["ex.ample"]')
    command.extend(["--history", history, sha(history)])
    result = json.loads(subprocess.check_output(command))
    assert not result["formal"] and result["projects"] == 2
    for row in result["inventory"].values():
        assert row["tree_match"] and row["references"] == 0
        assert {"historical_name", "shared_source", "shared_owner", "shared_commit_sha", "permission",
                "no_assertion"} <= set(row["blockers"])
    log.write_bytes(meta+b" ")
    assert subprocess.run(command).returncode == 2


def test_reexported_function_stages_only_allowed_json(tmp_path):
    """具名再匯出可追蹤同層 JSON，仍排除答案檔。
    Follow named re-exports to adjacent JSON without staging answers."""
    report = replay_files(tmp_path, {
        "lib/index.js": b"export { label } from './labels';",
        "lib/labels.js": b"""const data = require('./catalog.json');
export function label() { return data.value; }""",
        "lib/catalog.json": b'{"value": "ok"}',
        "test.js": b"const { label } = require('./lib/index.js');\nassert.strictEqual(label(), 'ok');",
    })
    case, = report["assertions"]
    assert case["status"] == "matched"
    assert set(case["resources"]) == {"lib/catalog.json"}


def test_legacy_scm_version_requires_matching_setup_metadata(tmp_path):
    """必須有靜態套件名稱、SCM 宣告與同一提交的版本。
    Require a static distribution name, SCM declaration and commit-bound version."""
    table, pins = sample(tmp_path, {
        "pyproject.toml": b'[build-system]\nbuild-backend = "setuptools.build_meta"\n[tool.setuptools_scm]\n',
        "setup.cfg": b"[metadata]\nname = example\n",
        "example.py": b"def example(): return 4",
        "test_example.py": b"from example import example\ndef test_answer():\n    assert example() == 4\n",
    })
    versions = tmp_path / "versions.json"
    for name, code in (("example", 0), ("different", 2)):
        versions.write_text(json.dumps({"example": dict(name=name, version="1.1.dev3", commit="a"*40)}))
        folder = tmp_path / name
        cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/qualify_projects.py"),
               str(table), sha(table), str(pins), sha(pins), str(tmp_path), str(folder),
               "--versions", str(versions), sha(versions)]
        result = subprocess.run(cmd, capture_output=True, text=True)
        assert result.returncode == code
        if not code:
            case, = json.loads((folder / "review.json").read_text())["example"]["assertions"]
            assert case["distribution"]["version"] == "1.1.dev3"


def test_pinned_limit_requires_the_local_environment_assignment(tmp_path):
    """只有呼叫前明列的環境值可重播，不能依預期答案任意指定。
    Require the preceding environment assignment independently of the expected answer."""
    raw = b"""import {getMaxRetries} from './src/config'
test('default', () => {
  delete process.env.MCP_MAX_RETRIES;
  expect(getMaxRetries()).toBe(4);
});
test('custom', () => {
  process.env.MCP_MAX_RETRIES = '2';
  expect(getMaxRetries()).toBe(2);
});
"""
    row = replay_files(tmp_path, {"config.test.ts": raw, "src/config.ts":
        b"export function getMaxRetries(){return Number(process.env.MCP_MAX_RETRIES ?? '4')}"})
    first, second = row["assertions"]
    assert row["conflicts"]
    replay_profiles(tmp_path, [(first, raw, "limit-unset"), (second, raw, "limit-2")]).check_returncode()
    assert len(json.loads((tmp_path/"after/references.json").read_text())) == 2
    assert replay_profiles(tmp_path, [(first, raw, "limit-unset"), (second, raw, "limit-4")],
                           "changed").returncode == 2


@pytest.mark.parametrize("alias", ["@", "$lib"])
def test_source_alias_in_root_config_stays_in_source(tmp_path, alias):
    """根目錄別名只在宣告的來源樹內使用，不解析其他前綴。
    Resolve a root alias inside the declared source tree and reject other prefixes."""
    report = replay_files(tmp_path, {
        "package.json": b'{"type":"module"}',
        "tsconfig.json": json.dumps({"compilerOptions": {"paths": {alias+"/*": ["./src/*"]}}}).encode(),
        "src/add.ts": b"export function add(n:number){return n+1}",
        "src/calc.ts": f"import {{add}} from '{alias}/add'; export function calc(){{return add(2)}}".encode(),
        "src/other.ts": b"import {add} from '$other/add'; export function other(){return add(2)}",
        "calc.test.ts": (b"import {calc} from './src/calc';\nimport {other} from './src/other';\n"
                         b"expect(calc()).toBe(3);\nexpect(other()).toBe(3);"),
    })
    assert {c["name"]: c["status"] for c in report["assertions"]} == {"calc": "matched", "other": "unavailable"}


def test_verified_local_suffix_list_for_offline_replay(tmp_path):
    """只載入套件內已驗證的後綴清單，保留檔案摘要。
    Read the verified local suffix list and retain its digest."""
    raw = b"example\n"
    row = replay_files(tmp_path, {
        "tldextract/__init__.py": b"",
        "tldextract/suffix_list.py": b"""import pkgutil
def snapshot():
    return pkgutil.get_data('tldextract', '.tld_set_snapshot').decode().strip()
""",
        "tldextract/.tld_set_snapshot": raw,
        "test_read.py": b"from tldextract.suffix_list import snapshot\ndef test_it():\n    assert snapshot() == 'example'\n",
    })
    case, = row["assertions"]
    assert case["status"] == "matched"
    assert case["resources"] == {"tldextract/.tld_set_snapshot": hashlib.sha256(raw).hexdigest()}


def test_setup_context_is_bound_to_test_inputs_not_answers(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import qualify_projects as app

    test = "test/pages.test.ts"
    source = "src/config.ts"
    text = b"process.env.REAUTH_WARN_DAYS = '7';\nassert.equal(reauthWarnDays(), 14);"
    sample(tmp_path, {test: text, source: b"export function reauthWarnDays() {return 7}"})
    row = dict(repository="demo", commit_sha="a" * 40)
    case = dict(source=source, name="reauthWarnDays", test=test, line=2, runtime="node",
                args=[], predicate=False, awaited=False, expected=14, status="unexecuted")
    previous = dict(case, status="unavailable", reason="runtime_error")
    app.index_cases(row, dict(assertions=[previous], blockers=[]), {})
    key = previous["assertion_id"]
    fixture = dict(env={"REAUTH_WARN_DAYS": "7"})
    entry = [hashlib.sha256(text).hexdigest(), "setup-" + app.fingerprint(fixture)]
    with zipfile.ZipFile(tmp_path / "example.zip") as z:
        files = {f.filename.split("/", 1)[1]: f for f in z.infolist()}
        used = set()
        app.attach_contexts(row, z, files, [case], [previous], {key: entry}, used)
        assert used == {key} and app.context_fixture(z, files, case) == fixture
        wrong = "setup-" + app.fingerprint(dict(env={"REAUTH_WARN_DAYS": "14"}))
        with pytest.raises(ValueError, match="context"):
            app.attach_contexts(row, z, files, [case], [previous], {key: [entry[0], wrong]}, set())
        assert not app.context_allowed(dict(previous, reason="authorization_required"), entry)
        assert not app.context_allowed(dict(previous, status="matched"), entry)


def test_setup_profiles_reject_unrelated_state(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import qualify_projects as app

    case = dict(name="get_commit_mode", runtime="python", source="django_rq/queues.py",
                test="tests/test_commit_modes.py", line=3, args=[], predicate=False, awaited=False)
    text = "@override_settings(RQ={'COMMIT_MODE': 'auto'})\ndef test_mode(self):\n    self.assertEqual(get_commit_mode(), 'auto')"
    assert app.replay_setup.derive(case, text) == {"rq_config": {"COMMIT_MODE": "auto"}}
    for changed in (text.replace("COMMIT_MODE", "OTHER"), text.replace("'auto'", "configure()")):
        with pytest.raises(ValueError):
            app.replay_setup.derive(case, changed)
    assert not app.context_shape(dict(case, fixture={"platform": "win32"}), "setup-" + "a" * 64)


def test_cookie_context_replays_only_literal_setup(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(runtime="node", source="src/es-cookie.ts", name="get", line=4)
    text = """it('read', function () {
    document.cookie = 'a=x';
    Cookies.set('b', 'y');
    assert.strictEqual(Cookies.get('a'), 'wrong');
});"""
    assert replay_setup.derive(case, text) == {"cookie_setup": [["raw", "a=x"], ["set", "b", "y"]]}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("'y'", "read()"))
    stub = """it("read", () => {
    vi.stubGlobal("document", { cookie: "a=1; b=2" });
    expect(get()).toEqual({});
    expect(get("a")).toBe("wrong");
});"""
    assert replay_setup.derive(dict(case, source="src/core/get.ts"), stub) == {"cookie_stub": "a=1; b=2"}


def test_static_mount_stages_only_package_stylesheet(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import qualify_projects as app

    files = {p: zipfile.ZipInfo(p) for p in (
        "src/parlor/web/static/style.css", "src/parlor/web/static/app.js", "src/parlor/web/static/expected.json")}
    assert app.package_resources({"source": "src/parlor/server.py"}, files) == {"src/parlor/web/static/style.css"}
    assert not app.package_resources({"source": "src/other/server.py"}, files)


def test_cookie_store_preserves_duplicate_inputs(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/async/cookieStoreAdapter.ts", name="getAllCookies", awaited=True,
                runtime="node", args=[], line=8)
    text = """it("map", async () => {
  const mockStore = {
    getAll: vi.fn().mockResolvedValue([
      { name: "a", value: "1" },
      { name: "a", value: "2" },
    ]),
  }; vi.stubGlobal("cookieStore", mockStore);
  expect(await getAllCookies()).toEqual({});
});"""
    assert replay_setup.derive(case, text) == {"cookie_store": [["a", "1"], ["a", "2"]]}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace('"2"', 'read()'))


def test_stdin_setup_requires_local_literal_assignment(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/config.js", name="shouldReadStdin", runtime="node", args=[["cat"]], line=3)
    text = """process.stdin.isTTY = true;
shouldReadStdin(['head']).should.equal(false);
shouldReadStdin(['cat']).should.equal(false);"""
    assert replay_setup.derive(case, text) == {"stdin_tty": True}
    assert replay_setup.derive(case, text.replace("true", "undefined")) == {"stdin_tty": None}
    for altered in (text.replace("true", "fn()"), text.replace("'head'", "mutate()"),
                    text.replace("'cat'", "'head'")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, altered)


def test_scoped_module_setup_rejects_unrelated_calls(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/agy-runner.ts", name="redactError", runtime="node", args=["plain"], line=2)
    text = "it('redacts', () => {\nexpect(redactError('plain')).toBe('plain');"
    assert replay_setup.derive(case, text) == {"block_bun_spawn": True}
    for altered in (dict(case, name="spawn"), dict(case, awaited=True), dict(case, steps=[["attribute", "x"]])):
        with pytest.raises(ValueError):
            replay_setup.derive(altered, text)


def test_haps_setup_requires_verified_fixture(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="haps/config.py", name="Configuration", runtime="python", args=[], line=5,
                steps=[["method", "get_var", ["a"]]])
    text = """
def test_configuration_chaining():
    Configuration().set("a", 1).set("b", 2).env_resolver("d").set("c", 3)
    assert Configuration().get_var("b") == 2
    assert Configuration().get_var("a") == 1"""
    assert replay_setup.derive(case, text) == {"haps": "chain"}
    for altered in (text.replace("1)", "fn())"), text.replace("assert Configuration", "reset(); assert Configuration")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, altered)


def test_markdown_module_is_bounded_and_pinned(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import qualify_projects as app

    path = "commands/agy.md"
    case = dict(source="src/agy-command.ts", name="isCommandDef", runtime="node", args=[{}],
                test="tests/agy.test.ts", line=2)
    for raw in (b"hello", b"x" * 65537):
        sample(tmp_path, {path: raw, case["source"]: b'import agyCommandMarkdown from "../commands/agy.md";',
                          case["test"]: b"// check\nexpect(isCommandDef({})).toBe(false);"})
        with zipfile.ZipFile(tmp_path / "example.zip") as z:
            files = {f.filename.split("/", 1)[1]: f for f in z.infolist()}
            if raw == b"hello":
                assert app.setup_entry(z, files, case)[1] == {"agy_markdown": hashlib.sha256(raw).hexdigest()}
            else:
                with pytest.raises(ValueError):
                    app.setup_entry(z, files, case)


@pytest.mark.parametrize("calls_spawn", [False, True])
def test_bun_parser_cannot_swallow_blocked_spawn(tmp_path, monkeypatch, calls_spawn):
    """即使被測函式吞掉例外也拒絕程序呼叫。 Reject swallowed attempts to spawn a process."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import qualify_projects as app

    test = b"""import {redactError} from '../src/agy-runner';
expect(redactError('plain')).toBe('plain');
"""
    source = b'import { spawn } from "bun";\nexport function redactError(value: string) {'
    if calls_spawn:
        source += b"try { spawn([]); } catch {}"
    source += b"return value; }"
    row = replay_files(tmp_path, {"src/agy-runner.ts": source, "tests/demo.test.ts": test})
    case, = row["assertions"]
    profile = "setup-" + app.fingerprint({"block_bun_spawn": True})
    replay_profiles(tmp_path, [(case, test, profile)]).check_returncode()
    refs = json.loads((tmp_path / "after/references.json").read_text())
    assert len(refs) == int(not calls_spawn)


def test_collection_factory_predicates_do_not_relax_equality(tmp_path):
    """允許集合工廠的真值判定，維持等值與迭代器限制。
    Allow collection truth checks without treating iterators or equality as predicates."""
    report = replay_files(tmp_path, {
        "m.py": b"""from collections import UserList
def seq(items): return UserList(items)
def once(): return iter([])
""",
        "test_m.py": b"""from m import seq, once
def test_seq():
    assert seq([1])
    assert not seq([])
    assert seq([]) == []
    assert once()
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "matched", "unavailable", "unavailable"]


def test_django_replay_only_reads_bounded_literal_queue_settings(monkeypatch):
    """限用測試佇列常值，不執行設定檔。 Never execute a settings module."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    text = "RQ_QUEUES = {'url': {'URL': 'redis://host:1234/', 'DB': 4}, 'other': get_config()}"
    assert replay_setup.queue_options(text, "url") == {"URL": "redis://host:1234/", "DB": 4}
    for altered in (text.replace("4}", "get_db()}"), text.replace("host:", "external.test:"),
                    text.replace("other", "url"), text + "\nRQ_QUEUES['url'] = {}"):
        with pytest.raises(ValueError):
            replay_setup.queue_options(altered, "url")


def test_django_replay_ignores_settings_in_docstrings(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    for profile, text in [
        ("django_admin", 'INSTALLED_APPS = ("request_token",)'),
        ("django_redirect", "urlpatterns = [re_path(r'^elevate/', views.elevate, name='elevate')]"),
    ]:
        replay_setup.verify_settings(text, profile)
        for altered in (repr(text), text + "\n" + text, text.replace("=", "= load() or")):
            with pytest.raises(ValueError):
                replay_setup.verify_settings(altered, profile)


def test_postgres_namespace_setup_uses_actions_not_assertions(monkeypatch):
    """僅從前置操作推導結構描述。 Derive namespaces only from setup actions."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(runtime="python", source="django_tenants/utils.py", name="schema_exists",
                args=["old"], line=6, predicate=True)
    source = """def test_rename(self):
    Client = get_tenant_model()
    tenant = Client(schema_name='old')
    tenant.save()
    schema_rename(tenant, 'new')
    self.assertFalse(schema_exists('old'))"""
    fixture = replay_setup.derive(case, source)
    assert fixture == {"pg_actions": [["create", "old"], ["rename", "old", "new"]]}
    assert replay_setup.derive(dict(case, expected=True), source.replace("False", "True")) == fixture
    for invalid in (source.replace("'new'", "read()"), source.replace("tenant.save()", "pass"),
                    source.replace("'new'", "'a.b'"), source.replace("tenant.save()", "other.save()")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_local_queue_setup_rejects_unverified_names(monkeypatch):
    """佇列設定只接受已知的本機形狀。 Accept only known local queue shapes."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(runtime="python", source="django_rq/queues.py", name="get_queue", line=2,
                args=["default"], steps=[["attribute", "name"]])
    text = "queue = get_queue('default')\nself.assertEqual(queue.name, 'default')"
    assert replay_setup.derive(case, text) == {"redis_queue": "default"}
    for altered in (dict(case, args=["custom"]), dict(case, kwargs={"connection": "external"})):
        with pytest.raises(ValueError):
            replay_setup.derive(altered, text)


def test_schema_rollback_requires_explicit_failure_injection(monkeypatch):
    """失敗注入必須可追溯。 Require explicit failure injection for rollback setup."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(runtime="python", source="django_tenants/utils.py", name="schema_exists",
                args=["first"], line=7, predicate=True)
    text = """def test_rollback(self):
    tenant = get_tenant_model()(schema_name='first')
    tenant.save()
    with mock.patch.object(tenant, 'save', side_effect=ValidationError('boom')):
        with self.assertRaises(ValidationError):
            schema_rename(tenant, 'next')
    self.assertTrue(schema_exists('first'))"""
    assert replay_setup.derive(case, text)["pg_actions"][-1] == ["rollback", "first", "next"]
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("side_effect", "return_value"))


def test_iam_replay_requires_local_rds_mock(monkeypatch):
    """只接受可核實的離線模擬。 Require a verifiable offline mock."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    text = """@pytest.fixture
def rds_client():
    with mock_aws():
        session = boto3.session.Session()
        client = session.client(service_name="rds", region_name="us-west-2")
        yield client"""
    replay_setup.verify_rds(text)
    for other in [text.replace("mock_aws", "nullcontext"), repr(text), text.replace("rds'", "other'").replace('"rds"', '"s3"')]:
        with pytest.raises(ValueError):
            replay_setup.verify_rds(other)


def test_queue_group_replay_uses_override_username(monkeypatch):
    """從佇列設定取用使用者名稱。 Read the username from the override."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    text = """@override_settings(RQ_QUEUES={
    'z-default': QUEUES['default'],
    'a-custom': {**QUEUES['test1'], 'ASYNC': False, 'USERNAME': 'one'},
    'b-second': {**QUEUES['test1'], 'USERNAME': 'two'},
})
def test_get_queue_by_connection():
    queue = get_queue_by_connection(0, 'b-second')
    assert queue.name == 'b-second'"""
    assert replay_setup.queue_users(text, 8) == ["one", "two"]
    with pytest.raises(ValueError):
        replay_setup.queue_users(text.replace("'two'", "lookup()"), 8)


def test_only_explicit_reserved_schema_setup_is_supported(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(runtime="python", source="django_tenants/utils.py", name="schema_exists",
                args=["target"], line=10, predicate=True)
    text = """def test_reserved(self):
    tenant = get_tenant_model()(schema_name='temp')
    tenant.auto_create_schema = False
    tenant.save()
    self.addCleanup(self._drop, tenant)
    get_tenant_model().objects.filter(pk=tenant.pk).update(schema_name=get_public_schema_name())
    tenant.refresh_from_db()
    with self.assertRaisesRegex(ValidationError, 'reserved'):
        schema_rename(tenant, 'target', save=False)
    self.assertFalse(schema_exists('target'))"""
    assert replay_setup.derive(case, text)["pg_actions"] == [["reserved_source", "public", "target"]]
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("False", "True"))


def test_backlog_tracks_changed_execution_without_losing_group(monkeypatch):
    """保留舊原因和新結果。 Keep the prior reason alongside the latest execution."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    from check_replay import backlog

    case = dict(call_id="group", test="test.py", line=5, name="f", runtime="python", status="unavailable")
    before = {"a": (None, dict(case, reason="missing_module")), "b": (None, dict(case, reason="missing_file"))}
    after = {"c": (None, dict(case, reason="runtime_error", exclusion="conflicting_reference"))}
    rows = [dict(project="p", assertion_id="a", current_id="c", state="withheld"),
            dict(project="p", assertion_id="b", current_id=None, state="lost")]
    report = backlog(rows, before, after, set())
    assert report["counts"] == {"conflicting_reference": 1, "lost": 1}
    assert report["execution_changes"] == {"missing_module": {"runtime_error": 1}}
    assert [item["previous_execution"] for item in report["items"]] == ["missing_module", "missing_file"]
    assert report["items"][1]["execution"] is None


def test_storage_replay_uses_only_local_writes(monkeypatch):
    """只重播同一測試區塊的寫入。 Only replay writes in the active test."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/lib/settings.ts", name="getSavedLocale", runtime="node", args=[], line=18)
    text = """beforeEach(() => {
storageMock = {};
vi.stubGlobal("localStorage", {
getItem: vi.fn((key: string) => storageMock[key] ?? null),
setItem: vi.fn((key: string, val: string) => {
storageMock[key] = val;
}),
removeItem: vi.fn((key: string) => {
delete storageMock[key];
}),
clear: vi.fn(() => {
storageMock = {};
}),
});
});
it("save", () => {
saveLocale("en");
expect(getSavedLocale()).toBe("auto");
});"""
    assert replay_setup.derive(case, text) == {"storage_writes": [["saveLocale", "en"]]}
    for invalid in (text.replace('("en")', '(locale)'), text.replace("storageMock = {};", "storageMock = old;"),
                    text.replace("saveLocale", "other"), text.replace("saveLocale", "return; saveLocale")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_cloud_profile_rejects_unrelated_environment(monkeypatch):
    """限制雲端環境鍵值。 Only accept the declared cloud environment inputs."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="source/helper.ts", name="isRunningInAmazonLinux2023", runtime="node", args=[20], line=3)
    text = """it("lambda", () => {
process.env["AWS_EXECUTION_ENV"] = "AWS_Lambda_nodejs20.x";
expect(isRunningInAmazonLinux2023(20)).toBe(false);
});"""
    assert replay_setup.derive(case, text)["env"]["AWS_EXECUTION_ENV"] == "AWS_Lambda_nodejs20.x"
    for invalid in (text.replace("AWS_EXECUTION_ENV", "NODE_OPTIONS"), text.replace("(20)", "(18)"),
                    text.replace('"AWS_Lambda_nodejs20.x"', "value")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_tilde_alias_requires_project_mapping(tmp_path, monkeypatch):
    """從設定檔核對別名。 Verify the alias against the archived config."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import qualify_projects as app

    case = dict(source="src/config/oss.config.ts", name="buildOssConfig", runtime="node", args=[{}],
                test="src/config/oss.config.spec.ts", line=2)
    for dest in ("./src/*", "../other/*"):
        config = json.dumps({"compilerOptions": {"paths": {"~/*": [dest]}}}).encode()
        sample(tmp_path, {case["source"]: b"export function buildOssConfig() {}",
                          case["test"]: b"// check\nexpect(buildOssConfig({}).driver).toBe('x')",
                          "tsconfig.json": config})
        with zipfile.ZipFile(tmp_path / "example.zip") as z:
            files = {f.filename.split("/", 1)[1]: f for f in z.infolist()}
            if dest == "./src/*":
                assert app.setup_entry(z, files, case)[1]["environment_profile"] == "tsconfig_tilde"
            else:
                with pytest.raises(ValueError):
                    app.setup_entry(z, files, case)


def test_service_mock_requires_declared_chain_and_literal_response(monkeypatch):
    """只接受上游明列的回傳值。 Replay literal service responses from declared mocks."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/youtube_mcp/tools/reporting.py", name="youtube_reporting_list_jobs",
                runtime="python", args=[], line=8)
    text = """@patch("youtube_mcp.tools.reporting.auth")
def test_jobs(self, mock_auth):
    from youtube_mcp.tools.reporting import youtube_reporting_list_jobs
    mock_reporting = MagicMock()
    mock_auth.build_youtube_reporting_service.return_value = mock_reporting
    mock_reporting.jobs().list().execute.return_value = {"jobs": []}
    result = youtube_reporting_list_jobs()
    assert result["total"] == 42"""
    assert replay_setup.derive(case, text)["service_responses"] == [[["jobs", "list"], {"jobs": []}]]
    for invalid in (text.replace("jobs()", "__dict__()"), text.replace("[]", "read()"),
                    text.replace("reporting.auth", "channel.auth"), text.replace("mock_reporting = ", "other = ")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_saved_locale_ignores_prior_assertion_values(monkeypatch):
    """不使用先前斷言的期望值。 Do not infer setup from prior expected values."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    text = replay_setup._STORAGE_MOCK + """
it("save", () => {
saveLocale("zh-hant");
expect(getSavedLocale()).toBe("zh-hant");
saveLocale("auto");
expect(getSavedLocale()).toBe("en");
});"""
    case = dict(source="src/lib/settings.ts", name="getSavedLocale", runtime="node", args=[], line=20)
    assert replay_setup.derive(case, text)["storage_writes"] == [["saveLocale", "zh-hant"], ["saveLocale", "auto"]]


def test_nested_structural_comparison_preserves_map_guards(tmp_path):
    """逐層保留比較模式與安全檢查。 Propagate comparison mode while checking nested maps."""
    report = replay_files(tmp_path, {
        "map.js": b"""export function nested(n) {
 const data = Object.assign(Object.create(null), {value: 1});
 if(n===2) Object.defineProperty(data,'hidden',{value:2});
 if(n===3) data.toJSON = () => ({value:1});
 return {items: [data]};
}""",
        "map.test.js": b"""import {nested} from './map';
expect(nested(0)).toEqual({items:[{value:1}]});
expect(nested(1)).toStrictEqual({items:[{value:1}]});
expect(nested(2)).toEqual({items:[{value:1}]});
expect(nested(3)).toEqual({items:[{value:1}]});
""",
    })
    plain, strict, hidden, serializer = report["assertions"]
    assert plain["status"] == plain["isolated_status"] == "matched"
    assert strict["status"] == hidden["status"] == serializer["status"] == "unavailable"


def test_local_config_mock_reads_fixture_not_assertion(monkeypatch):
    """檔案模擬只使用前置輸入。 Only fixture input supplies mock file contents."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="verticals/config.py", name="load_config", runtime="python", args=[], line=5)
    text = """@patch("verticals.config.CONFIG_FILE")
def test_config(self, mock_path):
    mock_path.exists.return_value = True
    mock_path.read_text.return_value = json.dumps({"key": "one"})
    assert load_config() == {"key": "two"}"""
    assert json.loads(replay_setup.derive(case, text)["config_text"]) == {"key": "one"}
    for invalid in (text.replace("json.dumps", "run"), text.replace("CONFIG_FILE", "OTHER_FILE"),
                    text.replace("True", "False")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_region_profile_does_not_accept_third_party_environment(monkeypatch):
    """僅接受區域測試所需的鍵。 Limit environment to regional endpoint settings."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/notebookllama/utils.py", name="get_llamacloud_base_url", runtime="python",
                line=4, args=[])
    text = """@patch.dict(os.environ, {"LLAMACLOUD_REGION": "eu"})
def test_region(self):
    result = get_llamacloud_base_url()
    assert result == "different" """
    assert replay_setup.derive(case, text) == {"base_env": {"LLAMACLOUD_REGION": "eu"}}
    for invalid in (text.replace("LLAMACLOUD_REGION", "PYTHONPATH"), text.replace('"eu"', "unknown()"),
                    text.replace("os.environ", "elsewhere")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_demo_table_uses_literal_inputs_only(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/global/env.ts", name="envBoolean", runtime="node", args=["IS_DEMO"], line=8)
    text = """beforeEach(() => {
delete process.env[key]
})
it.each([
'false', '0',
])('case %p', (value) => {
    process.env.IS_DEMO = value
    expect(envBoolean('IS_DEMO')).toBe(true)
})"""
    assert replay_setup.derive(case, text)["env_rows"] == [{"IS_DEMO": "false"}, {"IS_DEMO": "0"}]
    for invalid in (text.replace("'0'", "call()"), text.replace("IS_DEMO =", "NODE_OPTIONS =")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_config_loop_requires_matching_property(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/config.ts", name="loadConfig", runtime="node", args=[], line=9,
                steps=[["attribute", "enableTelegramLogin"]])
    text = """it("flags", () => {
process.env.TELEGRAM_BOT_TOKEN = "bot-token";
process.env.TELEGRAM_ALLOWED_USER_IDS = "123";
const truthyValues = ["true", "1", "yes"];
const falsyValues = ["false", "0", "no"];
for (const value of truthyValues) {
process.env.ENABLE_TELEGRAM_LOGIN = value;
const config = loadConfig();
expect(config.enableTelegramLogin).toBe(false);
}
});"""
    rows = replay_setup.derive(case, text)["env_rows"]
    assert [r["ENABLE_TELEGRAM_LOGIN"] for r in rows] == ["true", "1", "yes"]
    for invalid in (text.replace("LOGIN =", "REACTIONS ="), text.replace("bot-token", "other"),
                    text.replace('"1"', "compute()")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_mock_session_rebuilds_cache_without_reusing_assertion_answers(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="credstash.py", name="get_session", runtime="python", args=[], line=8)
    text = """class Sessions:
    def setUp(self):
        reset_sessions()
    @patch('boto3.Session')
    def test_last(self, mock_session):
        mock_session.return_value = 'session1'
        get_session(aws_access_key_id='session1')
        self.assertEqual(get_session(), 'ignored')"""
    profile = replay_setup.derive(case, text)
    assert profile["session_calls"] == ["session1"]
    assert "ignored" not in str(profile)
    for invalid in (text.replace("reset_sessions()", "pass"), text.replace("boto3.Session", "other"),
                    text.replace("session1", "unknown")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


@pytest.mark.parametrize("platform,system", [("linux", "posix"), ("win32", "nt"), ("darwin", "posix")])
def test_platform_fixture_requires_both_signals(monkeypatch, platform, system):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    text = f"""def test_platform(monkeypatch):
    monkeypatch.setattr(os, "name", "{system}")
    monkeypatch.setattr(sys, "platform", "{platform}")
    candidates = _lib_candidates("llama")
    assert candidates == []"""
    case = dict(source="app/llama_ctypes.py", name="_lib_candidates", runtime="python", args=["llama"], line=5)
    assert replay_setup.derive(case, text) == {"mock_platform": platform, "mock_os_name": system}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("os,", "other,"))


def test_scoped_proxy_accepts_only_dummy_endpoints(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    text = """it("proxy", () => {
delete process.env.PERPLEXITY_PROXY;
process.env.HTTPS_PROXY = "http://https-proxy:8080";
const result = getProxyUrl();
expect(result).toBe("other");
});"""
    case = dict(source="src/server.ts", name="getProxyUrl", runtime="node", args=[], line=5)
    env = replay_setup.derive(case, text)["env"]
    assert env["HTTPS_PROXY"] == "http://https-proxy:8080" and env["PERPLEXITY_PROXY"] is None
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("https-proxy", "other"))


def test_dom_replay_rejects_dynamic_nodes(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/lib/locate-code.ts", name="locateCodeInTab", runtime="node", args=["ABC-123"],
                steps=[["attribute", "found"]], line=6)
    text = """it("search", () => {
createMockDom([
{ text: "Some text", isVisible: false },
]);
const result = locateCodeInTab("ABC-123");
expect(result.found).toBe(true);
});"""
    assert replay_setup.derive(case, text)["text_nodes"] == [["Some text", "SPAN", False]]
    for invalid in (text.replace('"Some text"', "value"), text.replace("false", "fn()"),
                    text.replace("ABC-123", "ABC-345")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_loopback_configuration_rejects_other_hosts(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/client.ts", name="loadConfigFromEnv", runtime="node", args=[],
                steps=[["attribute", "apiBase"]], line=5)
    text = """const VALID_TOKEN = 'riseup_pat_abcdef1234567890';
it('local', () => {
process.env.RISEUP_PAT = VALID_TOKEN;
process.env.RISEUP_API_BASE = 'http://localhost:3000/';
expect(loadConfigFromEnv().apiBase).toBe('other');
});"""
    assert replay_setup.derive(case, text)["env"]["RISEUP_API_BASE"] == "http://localhost:3000/"
    for invalid in (text.replace("localhost", "example.org"), text.replace("abcdef", "other")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_normalize_platform_uses_guard_not_expected_path(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    text = """if (isWSL()) {
it('check', () => {
assert.strictEqual(normalizePath('a'), 'b');
});
}"""
    case = dict(source="src/path-utils.ts", name="normalizePath", runtime="node", args=["a"], line=3)
    assert replay_setup.derive(case, text)["path_platform"] == "wsl"
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("isWSL()", "something()"))


def test_dom_replay_preserves_tags_punctuation_and_search_count(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    text = """it("search", () => {
createMockDom([
{ text: "Title: ABC-123", tag: "TD", },
]);
const res1 = locateCodeInTab("ABC-123");
expect(res1.found).toBe(true);
const res2 = locateCodeInTab("ABC-123");
expect(res2.found).toBe(true);
});"""
    case = dict(source="src/lib/locate-code.ts", name="locateCodeInTab", runtime="node", args=["ABC-123"],
                steps=[["attribute", "found"]], line=8)
    expected = {"text_nodes": [["Title: ABC-123", "TD", True]], "previous_searches": 1}
    assert replay_setup.derive(case, text) == expected


def test_storage_binding_denies_missing_mock(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/lib/chong-store.ts", name="getChongCode", runtime="node", args=[], line=18)
    text = replay_setup._STORAGE_MOCK + """
it("bind", async () => {
const resValid = await (await import("../src/lib/chong-store")).bindExistingChongCode("testcode");
expect(getChongCode()).toBe("testcode");
});"""
    with pytest.raises(ValueError):
        replay_setup.derive(case, text)


def test_native_url_hostname_is_not_an_arbitrary_inherited_getter(tmp_path):
    report = replay_files(tmp_path, {
        "url.js": b"""export function endpoint(n) {
 if (n===1) return Object.create({get hostname(){return "example.org"}});
 if (n===2) return Object.create(URL.prototype);
 return new URL("https://EXAMPLE.org/path");
}""",
        "url.test.js": b"""import {endpoint} from './url';
expect(endpoint(0).hostname).toBe('example.org');
expect(endpoint(1).hostname).toBe('example.org');
expect(endpoint(2).hostname).toBe('example.org');
""",
    })
    url, other, fake = report["assertions"]
    assert url["status"] == url["isolated_status"] == "matched"
    assert other["status"] == fake["status"] == "unavailable"


def test_registry_calls_require_explicit_reset_and_literal_records(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="src/messaging/inbound/mention-registry.ts", name="lookupByName", runtime="node",
                args=["chat", "Alice"], line=6)
    text = """beforeEach(() => {
resetMentionRegistry();
});
it('lookup', () => {
recordMention('chat', 'id', 'Alice');
expect(lookupByName('chat', 'Alice')).toBe('other');
});"""
    assert replay_setup.derive(case, text)["records"] == [["recordMention", "chat", "id", "Alice"]]
    for invalid in (text.replace("'id'", "getId()"), text.replace("resetMentionRegistry();", ""),
                    text.replace("recordMention", "unknown")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, invalid)


def test_python_lossless_integral_values_and_regex_predicates(tmp_path):
    """僅正規化無損整數值與明確的比對述詞。Normalize only exact integral values and match predicates."""
    report = replay_files(tmp_path, {
        "answer.py": b"""import re
def measure(n):
    return [2.0, {'x': [1.0]}, 1.25, float('inf'), float('nan'), 2.0**53, True][n]
def matched():
    return re.match('h', 'hello')
""",
        "test_answer.py": b"""from answer import measure, matched
def test_numbers():
    assert measure(0) == 2
    assert measure(1) == {'x': [1]}
    assert measure(2) == 1
    assert measure(3) == 0
    assert measure(4) == 0
    assert measure(5) == 0
    assert measure(6) == 1
    assert matched()
    assert matched() == True
""",
    })
    cases = report["assertions"]
    assert [c["status"] for c in cases] == [
        "matched", "matched", "unavailable", "unavailable", "unavailable", "unavailable",
        "disagreement", "matched", "unavailable",
    ]


def test_upload_requires_both_file_and_media_patches(monkeypatch):
    """檔案存在與上傳模擬缺一不可。 Require paired file and upload mocks."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    text = """@patch("youtube_mcp.tools.publishing.MediaFileUpload")
@patch("youtube_mcp.tools.publishing.auth")
@patch("youtube_mcp.tools.publishing.quota")
@patch("os.path.exists", return_value=True)
def test_upload(self, mock_exists, mock_quota, mock_auth, mock_media):
    from youtube_mcp.tools.publishing import youtube_set_thumbnail
    mock_yt = MagicMock()
    mock_auth.build_youtube_service.return_value = mock_yt
    mock_yt.thumbnails().set().execute.return_value = {"items": []}
    result = youtube_set_thumbnail("vid", "/tmp/thumb.jpg")
    assert result["updated"] is True"""
    case = dict(source="src/youtube_mcp/tools/publishing.py", name="youtube_set_thumbnail",
                args=["vid", "/tmp/thumb.jpg"], runtime="python", line=11)
    assert replay_setup.derive(case, text)["media_path"] == "/tmp/thumb.jpg"
    for bad in (text.replace("True", "False"), text.replace("MediaFileUpload", "other"),
                text.replace("thumb.jpg", "other.jpg"), text.replace("mock_media", "mock_other")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, bad)


def test_mock_input_comes_from_declared_patch(monkeypatch):
    """只重播明示的輸入值。 Replay explicit input mocks only."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    text = """@mock.patch('sultan.api.input')
def test_stdin(self, mock_input):

    mock_input.return_value = 'Alice'
    sultan = Sultan()
    self.assertEqual(sultan.stdin('name?'), 'Bob')"""
    case = dict(source="src/sultan/api.py", name="Sultan", args=[], runtime="python", line=6,
                steps=[["method", "stdin", ["name?"]]])
    assert replay_setup.derive(case, text) == {"input_reply": "Alice"}
    for bad in (text.replace("'Alice'", "read()"), text.replace("api.input", "api.other")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, bad)


def test_service_factory_accepts_only_empty_mock(monkeypatch):
    """只接受沒有副作用的空白模擬工廠。 Only accept a plain mock factory."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    text = """def _make_mock_youtube():
    return MagicMock()

@patch("youtube_mcp.tools.channel.auth")
@patch("youtube_mcp.tools.channel.quota")
def test_channel(self, mock_quota, mock_auth):
    from youtube_mcp.tools.channel import youtube_get_channel
    mock_yt = _make_mock_youtube()
    mock_auth.build_youtube_service.return_value = mock_yt
    mock_yt.channels().list().execute.return_value = {"items": []}
    result = youtube_get_channel()
    assert result == {}"""
    case = dict(source="src/youtube_mcp/tools/channel.py", name="youtube_get_channel",
                args=[], runtime="python", line=12)
    assert replay_setup.derive(case, text)["service_builder"] == "build_youtube_service"
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("MagicMock()", "load()"))


def test_typescript_create_require_reads_package_json_as_data(tmp_path):
    """保留 CommonJS 原生 JSON 載入。 Keep native JSON loading for CommonJS callers."""
    report = replay_files(tmp_path, {
        "package.json": b'{"type":"module","version":"3.0.0"}',
        "src/index.ts": b"""import {createRequire} from 'node:module';
const require = createRequire(import.meta.url);
const pkg = require('../package.json');
export function read() {return pkg.version}
""",
        "src/test.ts": b"import {read} from './index';\nexpect(read()).toBe('3.0.0');",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_render_only_static_local_files(tmp_path, monkeypatch):
    """只接受有界的靜態轉檔範例。 Only allow bounded static render inputs."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import qualify_projects as app

    case = dict(source="src/imgkit/__init__.py", name="from_file", args=["fixtures/example.html", "out.jpg"],
                test="tests/imgkit_test.py", runtime="python", line=3, predicate=True)
    text = b'def test_from_file(self):\n    pic = imgkit.from_file("fixtures/example.html", "out.jpg")\n    self.assertTrue(pic)'
    good = b"<html>\n<head>\n</head>\n  <body>\n    <h1>Oh Hai!</h1>\n  </body>\n</html>"
    for raw in (good, b"<script>run()</script>", good + b" " * 2048):
        sample(tmp_path, {"tests/fixtures/example.html": raw, case["source"]: b"", case["test"]: text})
        with zipfile.ZipFile(tmp_path / "example.zip") as z:
            files = {f.filename.split("/", 1)[1]: f for f in z.infolist()}
            if raw == good:
                assert app.setup_entry(z, files, case)[1]["render_files"] == {"example.html": good.decode()}
                with pytest.raises(ValueError):
                    app.setup_entry(z, files, dict(case, args=["../data", "out.jpg"]))
            else:
                with pytest.raises(ValueError):
                    app.setup_entry(z, files, case)


def test_offline_environment_requires_corresponding_setup(monkeypatch):
    """環境欄位限縮至上游測試的明示設定。 Only declared environment assignments apply."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="dependency_check.py", name="dc_opts", args=[], runtime="python", line=6)
    text = """ENV_NVD_URL = 'DEPENDENCY_CHECK_NVD_URL'
def test_options_with_custom_url():
    os.environ[ENV_NVD_URL] = 'http://example.com'
    options = dependency_check.dc_opts()

    assert options[0].startswith('--cveUrl')"""
    assert replay_setup.derive(case, text)["env"] == {"DEPENDENCY_CHECK_NVD_URL": "http://example.com"}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("DEPENDENCY_CHECK_NVD_URL", "PATH"))
    case = dict(source="src/config/TransportConfig.ts", name="parseArgs", args=[[]], runtime="node", line=3)
    text = """process.env.ENABLED_TOOLS = 'list-events,get-event';
const config = parseArgs([]);
expect(config.enabledTools).toEqual([]);"""
    assert replay_setup.derive(case, text)["env"] == {"ENABLED_TOOLS": "list-events,get-event"}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("ENABLED_TOOLS", "PATH"))


def test_makedirs_mock_preserves_existing_directory_error(monkeypatch):
    """保留已存在目錄的模擬例外。 Preserve the mocked EEXIST branch."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(source="celery_once/backends/file.py", name="File", args=[{"location": "/home/test"}],
                runtime="python", line=6, steps=[["attribute", "location"]])
    text = """def test_location(mocker):
    makedirs_mock = mocker.patch('celery_once.backends.file.os.makedirs',
                                 side_effect=OSError(errno.EEXIST, 'error'))
    location = '/home/test'
    backend = File({'location': location})
    assert backend.location == location"""
    assert replay_setup.derive(case, text) == {"mkdir_exists": True}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("EEXIST", "EPERM"))


def test_model_discovery_requires_exact_overrides(monkeypatch):
    """模型掃描不得沿用預設空清單。 Model discovery requires explicit overrides."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    case = dict(name="get_models", runtime="python", source="fastapi_contrib/db/utils.py", args=[], line=6)
    text = """@override_settings(apps_folder_name="fastapi_contrib")
@override_settings(apps=["auth"])
@patch("pyclbr.readmodule")
def test_models(mock_pyclbr):
    mock_pyclbr.side_effect = AttributeError()
    assert get_models() == []"""
    assert replay_setup.derive(case, text) == {"model_scan": ["fastapi_contrib", ["auth"], True]}
    for bad in ("../../etc", "other"):
        with pytest.raises(ValueError):
            replay_setup.derive(case, text.replace("fastapi_contrib", bad))


def test_userdata_setup_pins_original_write_not_expected(monkeypatch):
    """資料檔內容來自寫入操作。 Derive the file from the write operation."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    path = "userdata://fstest:willmcgugan:1.0"
    case = dict(source="fs/__init__.py", name="open_fs", runtime="python", args=[path + "/foo/"],
                steps=[["method", "readtext", ["bar.txt"]]], line=9)
    text = """@mock.patch("appdirs.{}".format(UserDataFS.app_dir), autospec=True, spec_set=True)
def test_user_data_opener(self, app_dir):
    app_dir.return_value = self.tmpdir
    user_data_fs = open_fs("userdata://fstest:willmcgugan:1.0", create=True)
    self.assertIsInstance(user_data_fs, UserDataFS)
    user_data_fs.makedir("foo", recreate=True)
    user_data_fs.writetext("foo/bar.txt", "sample")
    user_data_fs_foo_dir = open_fs("userdata://fstest:willmcgugan:1.0/foo/")
    self.assertEqual(user_data_fs_foo_dir.readtext("bar.txt"), "other")"""
    assert replay_setup.derive(case, text) == {"user_file": "sample"}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("foo/bar", "../bar"))


def test_csv_download_rejects_live_or_unpatched_transport(monkeypatch):
    """僅重播已模擬的固定下載。 Only replay a patched offline download."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    case = dict(name="youtube_reporting_download", runtime="python", source="src/youtube_mcp/tools/reporting.py",
                args=["https://example.com/report.csv"], line=13)
    text = r'''@patch("youtube_mcp.tools.reporting.auth")
@patch("youtube_mcp.tools.reporting.urllib.request.urlopen")
def test_download(self, mock_urlopen, mock_auth):
    from youtube_mcp.tools.reporting import youtube_reporting_download
    mock_creds = MagicMock()
    mock_creds.token = "test-token"
    mock_auth.credentials = mock_creds
    mock_resp = MagicMock()
    csv_content = "k,v\n1,2\n"
    mock_resp.read.return_value = csv_content.encode("utf-8")
    mock_urlopen.return_value = mock_resp
    result = youtube_reporting_download("https://example.com/report.csv")
    assert result["row_count"] == 999'''
    assert replay_setup.derive(case, text) == {"offline_csv": "k,v\n1,2\n"}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("urlopen", "live"))


def test_backend_replay_requires_exact_constructor(monkeypatch):
    """只允許透明測試建構式。 Accept only a transparent test constructor."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    case = dict(source="celery_once/helpers.py", name="import_backend", runtime="python",
                args=[{"backend": "tests.backends.TestBackend", "settings": 2}], line=7,
                steps=[["attribute", "settings"]])
    text = """class TestBackend(object):
    def __init__(self, settings):
        self.settings = settings
def test_import_backend():
    config = {'backend': 'tests.backends.TestBackend', 'settings': 2}
    backend = import_backend(config)
    assert backend.settings == 999"""
    assert replay_setup.derive(case, text) == {"backend_constructor": True}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("self.settings = settings", "self.settings = read()"))


def test_awaitable_initialization_works_without_network(tmp_path):
    """可等待物件與協程都應依上游 await 執行。 Await custom awaitables and coroutines."""
    report = replay_files(tmp_path, {
        "answer.py": b"""class Client:
    def __await__(self):
        async def start():
            self.ready = True
            return self
        return start().__await__()
""",
        "test_answer.py": b"""from answer import Client
async def test_client():
    cli = await Client()
    assert cli.ready is True
""",
    })
    assert report["assertions"][0]["status"] == "matched"


def test_mock_session_requires_patched_http(monkeypatch):
    """非同步用戶端只在上游替換連線時重播。 Require an upstream HTTP session patch."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    case = dict(source="perplexity_async/client.py", name="Client", runtime="python", args=[], line=14,
                awaited=True, steps=[["attribute", "own"]])
    text = """@pytest.fixture
def mock_session():
    with patch("perplexity_async.client.requests.AsyncSession") as session_cls:
        session = MagicMock()
        session.headers = {}
        session.cookies = MagicMock()
        session.cookies.get_dict.return_value = {}
        session.get = AsyncMock(return_value=MagicMock(status_code=200, ok=True))
        session.post = AsyncMock()
        session_cls.return_value = session
        yield session
async def test_client(mock_session):
    cli = await AsyncClient()
    assert not cli.own"""
    assert replay_setup.derive(case, text) == {"async_session": "client"}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("AsyncSession", "OtherSession"))


def test_offline_secret_requires_prior_delete(monkeypatch):
    """空清單必須源於先建立再刪除。 Require an explicit insert and delete cycle."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    case = dict(name="listSecrets", source="credstash.py", args=[], runtime="python", line=16)
    text = """@pytest.yield_fixture
def secret():
    secret = {'name': 'test', 'version': '0000000000000000000', 'value': 'secret'}
    credstash.putSecret(secret['name'], secret['value'])
    try:
        yield secret
    finally:
        credstash.deleteSecrets("test")

def test_deleteSecret(secret):
    secrets = credstash.listSecrets()
    del secret['value']
    assert secrets == [secret]
    credstash.deleteSecrets(secret['name'])
    secrets = credstash.listSecrets()
    assert secrets == []"""
    assert replay_setup.derive(case, text) == {"secret_cycle": True}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("credstash.deleteSecrets(secret", "other(secret"))


def test_retry_sequence_does_not_infer_scores_from_assertion(monkeypatch):
    """回應只取自測試替身。 Read responses from the supplied mock only."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    case = dict(name="score_titles", source="idea_generation.py", runtime="python", line=16,
                args=[[{"title": "first"}, {"title": "second"}]], kwargs={"attempts": 3, "retry_delay": 2})
    text = """def install_replies(monkeypatch, replies):
    pending = iter(replies)
    module = types.ModuleType("llm_client")
    def call_role(*_args, **_kwargs):
        reply = next(pending)
        if isinstance(reply, Exception):
            raise reply
        return reply
    module.call_role = call_role
    monkeypatch.setitem(sys.modules, "llm_client", module)
def test_retry(monkeypatch):
    install_replies(monkeypatch, [TimeoutError("timed out"), "not json", "[3, 4]"])
    sleeps = []
    monkeypatch.setattr(idea_generation.time, "sleep", sleeps.append)
    scores = idea_generation.score_titles([{"title": "first"}, {"title": "second"}], attempts=3, retry_delay=2)
    assert scores == [1, 1]"""
    assert replay_setup.derive(case, text) == {"retry_payload": "[3, 4]"}
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("next(pending)", "fetch()"))


def test_bounded_video_mock_factory(monkeypatch):
    """模擬工廠僅能展開常值，不執行程式。 Expand only literal factory values."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    text = """def _make_video_resource(video_id="abc", views=12):
    return {"id": video_id, "count": str(views), "path": f"/{video_id}/"}
@patch("youtube_mcp.tools.channel.auth")
@patch("youtube_mcp.tools.channel.quota")
def test_video(self, mock_quota, mock_auth):
    from youtube_mcp.tools.channel import youtube_get_video
    mock_yt = MagicMock()
    mock_auth.build_youtube_service.return_value = mock_yt
    mock_yt.videos().list().execute.return_value = {"items": [_make_video_resource(video_id="v1")]}
    result = youtube_get_video("v1")
    assert result["id"] == "other" """
    case = dict(source="src/youtube_mcp/tools/channel.py", name="youtube_get_video", runtime="python",
                line=11, args=["v1"])
    response = replay_setup.derive(case, text)["service_responses"][0][1]
    assert response == {"items": [{"id": "v1", "count": "12", "path": "/v1/"}]}
    for bad in ("eval(views)", "str(load())", "str(unknown)"):
        with pytest.raises(ValueError):
            replay_setup.derive(case, text.replace("str(views)", bad))


def test_empty_playlist_requires_bounded_server(monkeypatch):
    """空播放清單需有明確的分頁替身。 Require a bounded pagination mock."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup
    text = """def _make_playlist_server(total, page_size_cap=50):
    state = {"cursor": 0}
    def side_effect(**kwargs):
        page_size = min(kwargs["maxResults"], page_size_cap)
        token = kwargs.get("pageToken")
        assert token is None or token == f"tok{state['cursor']}"
        start = state["cursor"]
        end = min(start + page_size, total)
        items = [{"id": f"pli_{i}", "contentDetails": {"videoId": f"vid_{i}"}} for i in range(start, end)]
        state["cursor"] = end
        resp = {"items": items, "pageInfo": {"totalResults": total}}
        if end < total:
            resp["nextPageToken"] = f"tok{end}"
        return MagicMock(execute=MagicMock(return_value=resp))
    return side_effect
@patch("youtube_mcp.tools.channel.auth")
@patch("youtube_mcp.tools.channel.quota")
def test_list(self, mock_quota, mock_auth):
    from youtube_mcp.tools.channel import youtube_list_videos
    mock_yt = MagicMock()
    mock_auth.build_youtube_service.return_value = mock_yt
    mock_yt.playlistItems().list.side_effect = _make_playlist_server(total=0)
    result = youtube_list_videos(playlist_id="PL1", max_results=20)
    assert result == {}"""
    case = dict(source="src/youtube_mcp/tools/channel.py", name="youtube_list_videos", runtime="python",
                line=len(text.splitlines()), args=[], kwargs={"playlist_id": "PL1", "max_results": 20})
    assert replay_setup.derive(case, text)["empty_playlist"] is True
    for bad in (text.replace("total=0", "total=1"), text.replace("start, end", "start, 1")):
        with pytest.raises(ValueError):
            replay_setup.derive(case, bad)


def test_bounded_container_projection_requires_actual_equality(tmp_path):
    """驗證容器的相等語意與邊界。 Check container equality and bounds."""
    report = replay_files(tmp_path, {
        "pyxtension/__init__.py": b"",
        "pyxtension/Json.py": b"""class Json(dict):
    def __eq__(self, other):
        return 'reject' not in self and super().__eq__(other)
    def items(self):
        raise RuntimeError()
""",
        "test_json.py": b"""from pyxtension.Json import Json
def test_json():
    assert Json({'x': [1]}) == {'x': [1]}
    assert Json({'reject': 1}) == {'reject': 1}
    assert Json({'x': True}) == {'x': 1}
""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "unavailable", "disagreement"]


def test_store_setup_rejects_dynamic_writes(monkeypatch):
    """只重播測試中明示的寫入。 Only replay explicit store writes."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(runtime="node", name="default", source="src/extensions/proxy.ts",
                args=["key"], line=6, test="test/extensions/proxy.test.ts")
    text = """import store from "../../src/extensions/proxy";
beforeEach(() => { store.clearAll(); });
it("reads", () => {
store("key", "written");
expect(store.key).toBe("abc");
expect(store("key")).toBe("abc");"""
    assert replay_setup.derive(case, text)["store_writes"] == [["key", "written"]]
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace('"written"', 'dynamic()'))


def test_component_setup_requires_browser_directive(monkeypatch):
    """依測試指令建立隔離文件。 Require explicit browser setup."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(runtime="node", source="openplanter-desktop/frontend/src/components/StatusBar.ts",
                name="createStatusBar", args=[], steps=[["attribute", "className"]], line=3)
    text = "// @vitest-environment happy-dom\nconst el = createStatusBar();\nexpect(el.className).toBe('x');"
    assert replay_setup.derive(case, text)["component_dom"]
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("happy-dom", "node"))


def test_service_result_setup_requires_patch(monkeypatch):
    """外部服務要有明示替身。 Require a declared service double."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(runtime="python", source="vies/types.py", name="VATIN", args=["CZ", "123"],
                predicate=True, steps=[["method", "is_valid", []]], line=6)
    text = """@patch("vies.types.Client")
def test_result(self, mock_client):
    mock_check_vat = mock_client.return_value.service.checkVat
    mock_check_vat.return_value = SimpleNamespace(countryCode="CZ", vatNumber="123", valid=True)
    v = VATIN("CZ", "123")
    assert v.is_valid()"""
    assert replay_setup.derive(case, text)["vat_response"]["valid"] is True
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("vies.types.Client", "other.Client"))
    changed = text.replace("    v = VATIN", '    setattr(mock_check_vat.return_value, "valid", False)\n    v = VATIN')
    with pytest.raises(ValueError):
        replay_setup.derive(dict(case, line=7), changed)


def test_editor_setup_reads_only_literal_test_setting(monkeypatch):
    """只接受明示的測試設定。 Only accept the declared test setting."""
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_setup

    case = dict(runtime="python", source="gist_40_request.py", name="token_auth_string", args=[], line=3)
    text = """gist.plugin_loaded()
sublime.settings_storage['Gist.sublime-settings'].set('token', 'some token')
self.assertEqual(gist_request.token_auth_string(), 'different')"""
    assert replay_setup.derive(case, text)["editor_setting"] == "some token"
    with pytest.raises(ValueError):
        replay_setup.derive(case, text.replace("'some token'", "getenv()"))


def test_public_proxy_reads_only_literal_input_fields(tmp_path):
    """限讀輸入欄位，不序列化代理。 Read only literal input fields without serializing proxies."""
    report = replay_files(tmp_path, {
        "index.js": b"module.exports = o => new Proxy(() => o, {get: (_, k) => o[k]});",
        "test/get.test.js": b"""const proxymise = require('..');
it('reads', () => {
  const proxy = proxymise({ foo: 'bar' });
  expect(proxy.foo).toBe('bar');
});""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched"]


def test_structural_env_projection_keeps_unknown_hidden_fields_blocked(tmp_path):
    """只容許五個固定布林欄位。 Admit only five fixed boolean descriptors."""
    report = replay_files(tmp_path, {
        "src/index.js": b"""export function cleanEnv(env, spec) {
 const obj = {};
 for (const name of ['isDevelopment','isDev','isProduction','isProd','isTest'])
   Object.defineProperty(obj,name,{value:name==='isTest'});
 if (env.NODE_ENV === 'development') Object.defineProperty(obj,'extra',{value:true});
 return Object.freeze(obj);
}""",
        "tests/basics.test.js": b"""import { cleanEnv } from '../src/index';
test('flags', () => {
 expect(cleanEnv({ NODE_ENV: 'test' }, {})).toEqual({})
 expect(cleanEnv({ NODE_ENV: 'development' }, {})).toEqual({})
});""",
    })
    assert [c["status"] for c in report["assertions"]] == ["matched", "unavailable"]
