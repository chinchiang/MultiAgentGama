"""補充重播的證據與隔離規則。 Supplemental replay evidence and isolation rules."""
import hashlib
import json
from pathlib import Path

import pytest


@pytest.fixture
def sample(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import replay_evidence as gate
    cases, scope, runs = {}, {}, {}
    for i, answer in enumerate((True, False)):
        key = str(i) * 64
        cases[key] = ("p", dict(call_id="a"*64, expected=answer, status="disagreement"))
        scope[key] = dict(image="sha256:"+"1"*64, context=str(i+2)*64, source="a"*64, test="b"*64)
        runs[key] = []
        for n, mode in enumerate(("batch", "isolated", "batch", "isolated")):
            raw = json.dumps(dict(mode=mode, image=scope[key]["image"], run=str(n+4*i)*64,
                                  observations={key: dict(context=scope[key]["context"],
                                                          value=gate.fingerprint(answer))})).encode()
            digest = hashlib.sha256(raw).hexdigest()
            (tmp_path/digest).write_bytes(raw)
            runs[key].append(dict(mode=mode, context=scope[key]["context"], image=scope[key]["image"],
                                  value=gate.fingerprint(answer), evidence=digest))
    return gate, cases, scope, runs, tmp_path


def test_only_complete_distinct_contexts_are_reviewable(sample):
    gate, cases, scope, runs, folder = sample
    assert set(gate.verify(cases, scope, runs, folder)) == set(scope)


@pytest.mark.parametrize("fault", ["partial", "missing", "reuse", "image", "expected", "same", "guard",
                                   "wrong_mode", "changed_file", "path", "substitution", "wrong_context"])
def test_invalid_supplement_is_rejected(sample, fault):
    gate, cases, scope, runs, folder = sample
    a, b = scope
    if fault == "partial":
        del scope[b], runs[b]
    elif fault == "missing":
        runs[a].pop()
    elif fault == "reuse":
        runs[a][2] = runs[a][0]
    elif fault == "image":
        runs[a][0]["image"] = "sha256:" + "2"*64
    elif fault == "expected":
        runs[a][0]["value"] = gate.fingerprint(1)
    elif fault == "same":
        scope[b]["context"] = scope[a]["context"]
        for row in runs[b]:
            row["context"] = scope[a]["context"]
    elif fault == "guard":
        cases[a][1]["requires_authorization"] = True
    elif fault == "wrong_mode":
        runs[a][0]["mode"] = "isolated"
    elif fault == "changed_file":
        (folder/runs[a][0]["evidence"]).write_bytes(b"altered")
    elif fault == "path":
        runs[a][0]["evidence"] = "../outside"
    elif fault == "substitution":
        runs[a][0]["expected"] = False
    else:
        runs[a][0]["context"] = "f"*64
    with pytest.raises(ValueError):
        gate.verify(cases, scope, runs, folder)


def test_isolation_uses_clean_inputs_even_after_failed_batch(sample, monkeypatch):
    gate = sample[0]
    cases = [{"name": "one"}, {"name": "two"}]
    seen = []

    def replay(archive, files, selected, images):
        assert not any("status" in c for c in selected)
        seen.append([c["name"] for c in selected])
        for c in selected:
            c.update(status="execution_gap" if len(selected) == 2 else "matched")

    monkeypatch.setattr(gate, "replay_batch", replay)
    result = gate.collect(None, {}, cases, [])
    assert seen == [["one", "two"], ["one"], ["two"]]
    assert all(c["status"] == "execution_gap" and c["isolated_status"] == "matched" for c in result)
    assert cases == [{"name": "one"}, {"name": "two"}]


def test_raw_batch_needs_matching_typed_isolation(sample):
    gate, cases, scope, _, _ = sample
    key = next(iter(cases))
    value = gate.fingerprint(True)
    case = dict(assertion_id=key, status="matched", isolated_status="matched",
                observations=[value]*2, isolated_observations=[value]*2)
    log = dict(inputs="a"*64, count=1, image=scope[key]["image"], values=[gate.fingerprint([True])])
    data = dict(cases=[case], logs=[log.copy() for _ in range(4)])
    assert gate.batch_values(data, key, scope[key]["image"], True) == (value, value)
    data["logs"][-1]["values"] = [gate.fingerprint([1])]
    with pytest.raises(ValueError):
        gate.batch_values(data, key, scope[key]["image"], True)


def test_tenant_requires_native_success_and_matching_schema(sample):
    gate = sample[0]
    state = [["replay", False, False, True], ["information_schema", "public"]]
    data = dict(success=True, count=1, skips=0, start=state, end=state,
                plan={"create": [15]}, observed=[["create", 15, "demo", True]])
    assert gate.tenant_value(data, 15, "demo", False) == gate.fingerprint(True)
    with pytest.raises(ValueError):
        gate.tenant_value(data, 15, "unknown", False)
    data["skips"] = 1
    with pytest.raises(ValueError):
        gate.tenant_value(data, 15, "demo", False)


def test_legacy_bytes_preserve_encoding_and_shape(sample):
    gate = sample[0]
    assert gate.legacy_bytes(["c3a9", "ff"]) == ["Ã©", "ÿ"]
    with pytest.raises(ValueError):
        gate.legacy_bytes("ff 00")


@pytest.mark.parametrize("field,value", [("exclusion", "incomplete_context"), ("status", "platform_specific")])
def test_unresolved_constraints_remain_withheld(sample, field, value):
    gate, cases, scope, runs, folder = sample
    cases[next(iter(scope))][1][field] = value
    with pytest.raises(ValueError):
        gate.verify(cases, scope, runs, folder)


def test_collection_rejects_skipped_or_stale_input_before_launch(sample, monkeypatch):
    gate = sample[0]
    monkeypatch.setattr(gate, "replay_batch", lambda *args: pytest.fail("unexpected launch"))
    for case in ({"skip_python": ["<", 3, 12]}, {"isolated_status": "matched"}, {"requires_authorization": True}):
        with pytest.raises(ValueError):
            gate.collect(None, {}, [case], [])


def test_cli_binds_archive_to_registry_revision(sample, monkeypatch, tmp_path):
    import sys
    import zipfile
    gate = sample[0]
    pin = tmp_path / "pins.json"
    pin.write_text(json.dumps({"p": {"object": {"oid": "a"*40, "tree": {}}}}))
    registry = tmp_path / "registry.csv"
    registry.write_text("project_group,commit_sha\np," + "b"*40 + "\n")
    plan = tmp_path / "plan.json"
    key = "c"*64
    plan.write_text(json.dumps(dict(scope={key: {}}, snapshots=["d"*64], withheld=[])))
    runs = tmp_path / "runs.json"

    def digest(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    runs.write_text(json.dumps(dict(plan=digest(plan), runs={})))
    with zipfile.ZipFile(tmp_path / "p.zip", "w"):
        pass
    monkeypatch.setattr(gate, "snapshot", lambda *a: ({"pins": digest(pin)}, {"p"}, {key: ("p", {})}, {}))
    monkeypatch.setattr(gate, "inspect_tree", lambda *a: pytest.fail("unexpected archive inspection"))
    monkeypatch.setattr(sys, "argv", ["verify", str(plan), digest(plan), str(runs), digest(runs),
                                     "--batch", str(registry), str(pin), str(tmp_path), "folder", "log"])
    assert gate.main() == 2


def test_isolated_run_cannot_cover_another_assertion(sample):
    gate, cases, scope, runs, folder = sample
    a, b = scope
    record = runs[b][1]
    obj = json.loads((folder / record["evidence"]).read_bytes())
    obj["run"] = json.loads((folder / runs[a][1]["evidence"]).read_bytes())["run"]
    raw = json.dumps(obj).encode()
    record["evidence"] = hashlib.sha256(raw).hexdigest()
    (folder / record["evidence"]).write_bytes(raw)
    with pytest.raises(ValueError):
        gate.verify(cases, scope, runs, folder)


@pytest.mark.parametrize("marker", [{"platform_simulation": "win32"}, {"fixture": {"platform": "darwin"}},
                                    {"fixture": {"mock_platform": "win32"}}])
def test_simulations_cannot_be_submitted_as_native(sample, marker):
    gate, cases, scope, runs, folder = sample
    cases[next(iter(scope))][1].update(marker)
    with pytest.raises(ValueError):
        gate.verify(cases, scope, runs, folder)


def test_shared_batch_requires_consistent_overlapping_observations(sample):
    gate, cases, scope, runs, folder = sample
    a, b = scope
    first = json.loads((folder / runs[a][0]["evidence"]).read_bytes())
    record = runs[b][0]
    second = json.loads((folder / record["evidence"]).read_bytes())
    second["run"] = first["run"]
    second["observations"].update(first["observations"])

    def verify():
        raw = json.dumps(second).encode()
        record["evidence"] = hashlib.sha256(raw).hexdigest()
        (folder / record["evidence"]).write_bytes(raw)
        return gate.verify(cases, scope, runs, folder)

    assert verify() == sorted(scope)
    second["observations"][a]["value"] = gate.fingerprint(False)
    with pytest.raises(ValueError):
        verify()
