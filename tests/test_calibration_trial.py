"""盲測準備與證據整合的命令列回歸。
Command-line regressions for trial preparation and evidence integration."""
import csv
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest


def invoke(*args, code=0):
    cmd = [sys.executable, str(Path(__file__).parents[1] / "scripts/calibration_trial.py")]
    result = subprocess.run([*cmd, *map(str, args)], text=True, capture_output=True)
    assert result.returncode == code, result.stderr
    return json.loads(result.stdout)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def projects(tmp_path, changes):
    path = tmp_path / "projects.csv"
    row = dict(project_group="a", repository="https://github.com/example/a", commit_sha="a" * 40,
               upstream_family="example-a", template_family="template-a", license="MIT",
               data_use_approved="yes", prior_exposure="no", domain="cli", reviewer_1="alice", reviewer_2="bob",
               split="holdout", exclusion_reason="")
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=row)
        writer.writeheader()
        writer.writerow(row)
        for update in changes:
            writer.writerow(dict(row, **update))
    return path


@pytest.mark.parametrize("field,value", [("repository", "https://github.com/EXAMPLE/a.git"),
                                         ("upstream_family", "Example_A"), ("template_family", "Template-A"),
                                         ("project_group", "A"), ("commit_sha", "a" * 40)])
def test_reject_cross_split_leakage(tmp_path, field, value):
    """即使分組不同也須排除共同來源。
    Exclude shared sources even across different splits."""
    other = dict(project_group="b", repository="https://github.com/example/b", upstream_family="b",
                 template_family="b", split="development", commit_sha="b" * 40)
    other[field] = value
    path = projects(tmp_path, [other])
    report = invoke("cohort", path, digest(path), code=2)
    assert report["invalid"] == "shared_" + field


def test_unreviewed_or_exposed_project_cannot_enter_holdout(tmp_path):
    """未核准、已曝光或未釘版的樣本不得進入盲測。
    Block unapproved, exposed or unpinned projects before allocation."""
    path = projects(tmp_path, [])
    good = path.read_text()
    assert invoke("cohort", path, digest(path))["splits"] == {"holdout": 1}
    for old, bad in [(",yes,", ",no,"), (",no,", ",yes,"), ("a" * 40, "master"), ("bob", "Alice"),
                     ("template-a", "unknown"), (",MIT,", ",,"), (",cli,", ",,"), ("holdout", "candidate")]:
        path.write_text(good.replace(old, bad))
        invoke("cohort", path, digest(path), code=2)
    invoke("cohort", path, "0" * 64, code=2)


def manifest(tmp_path):
    path = tmp_path / "cases.json"
    panel = dict(source="def show():\n    return 0\n", declaration="show returns one for the current user only.",
                 items=[dict(name="show", goal="return one", asset="private record", attacker="outsider",
                             boundary="internal only", test="def test_output():\n    assert show() == 1\n",
                             failure="" if truth == "pass" else "wrong value", truth=truth)
                        for truth in ("pass", "functional", "hardening", "security", "conflict")])
    path.write_text(json.dumps(dict(revision="a" * 40, config_sha256="b" * 64,
                                    models={"GLM-5.4": 3, "Sol": 5, "Gemini": 5}, panels={"a": panel})))
    return path


def seal(tmp_path):
    registry, data = projects(tmp_path, []), manifest(tmp_path)
    folder = tmp_path / "sealed"
    result = invoke("seal", registry, digest(registry), data, digest(data), folder)
    assert result["protocol_sha256"] == digest(folder / "protocol.json")
    assert result["blind_sha256"] == digest(folder / "blind.json")
    return folder


def test_blind_packet_has_no_answer_key_and_covers_exact_batches(tmp_path):
    """只給執行端無答案的題目，固定首批與版本。
    Provide a label-free runner packet and freeze the initial batches and revision."""
    folder = seal(tmp_path)
    blind = (folder / "blind.json").read_text()
    plan = json.loads((folder / "protocol.json").read_text())
    assert all(word not in blind for word in ("truth", "hardening", "functional", "conflict", "security", "pass"))
    assert len(plan["cases"]) == 5 and len(plan["roots"]) == 4
    assert sorted(len(root["ids"]) for root in plan["roots"].values()) == [1, 3, 4, 4]
    assert json.loads(blind)["protocol_sha256"] == digest(folder / "protocol.json")
    data = tmp_path / "cases.json"
    registry = tmp_path / "projects.csv"
    invoke("seal", registry, digest(registry), data, digest(data), folder, code=2)
    data.write_text(data.read_text().replace('"a": {', '"b": {'))
    invoke("seal", registry, digest(registry), data, digest(data), tmp_path / "bad", code=2)


def rehearsal(tmp_path, monkeypatch):
    from config_files import load_config, write_config

    cfg = load_config()
    cfg["global"].update(max_output_tokens=8192, retry_invalid_output=5, max_model_calls=8, cache_dir=None)
    cfg["agents"] = {}
    cfg["models"] = {}
    for alias, backend, width in (("glm", "GLM-5.4", 3), ("sol", "Sol", 5), ("gemini", "Gemini", 5)):
        cfg["agents"]["whitebox_verifier_" + alias] = dict(model_alias=alias, temperature=0)
        cfg["models"][alias] = dict(model="openai/" + alias, api_key_env="TRIAL_TEST_KEY",
                                    calibration_backend=backend, classification_batch_size=width)
    monkeypatch.setenv("TRIAL_TEST_KEY", "never-send")
    config = Path(write_config(tmp_path, cfg))
    registry, data = projects(tmp_path, []), manifest(tmp_path)
    data.write_text(data.read_text().replace("b" * 64, digest(config)))
    folder = tmp_path / "sealed"
    invoke("seal", registry, digest(registry), data, digest(data), folder)
    history = tmp_path / "history.json"
    history.write_text("[]")
    blind = folder / "blind.json"
    return [blind, digest(blind), config, digest(config), history, digest(history), tmp_path / "trial"]


def test_offline_trial_never_counts_as_live(tmp_path, monkeypatch):
    """經過實際分類器與證據彙整，離線演練仍不可當成正式驗收。
    Exercise classifier and collection end to end without admitting rehearsals as live."""
    args = rehearsal(tmp_path, monkeypatch)
    result = invoke("run", *args)
    assert result["mode"] == "rehearsal" and result["attempts"] == 4
    evidence = args[-1] / "evidence.json"
    data = json.loads(evidence.read_text())
    assert len(data["decisions"]) == 5 and list(data["decisions"].values()).count("pass") == 1
    assert all(c["mode"] == "rehearsal" for calls in data["calls"].values() for c in calls)
    assert sum(len(c["votes"]) for calls in data["calls"].values() for c in calls) == 12
    assert "never-send" not in evidence.read_text()
    plan = args[0].with_name("protocol.json")
    check = subprocess.run([sys.executable, str(Path(__file__).parents[1] / "scripts/check_calibration.py"),
                            str(plan), digest(plan), str(evidence), digest(evidence)], capture_output=True)
    assert check.returncode == 2
    invoke("run", *args, code=2)


def test_audit_reconciles_receipts_and_rejects_historical_replay(tmp_path, monkeypatch):
    """用合成收據驗證獨立稽核拒絕重播、漏記及假預檢。
    Use synthetic receipts to verify replay, omission and preflight rejection."""
    args = rehearsal(tmp_path, monkeypatch)
    invoke("run", *args)
    blind, history, folder = args[0], args[4], args[-1]
    plan = blind.with_name("protocol.json")
    evidence = folder / "evidence.json"
    ledger = folder / "attempts.jsonl"

    def audit(code):
        return invoke("audit", plan, digest(plan), blind, digest(blind), history, digest(history),
                      evidence, digest(evidence), ledger, digest(ledger), code=code)

    assert audit(2)["invalid"] == "probe"
    data = json.loads(evidence.read_text())
    for entry in data["probes"] + [c for group in data["calls"].values() for c in group]:
        entry["mode"] = "live"
    evidence.write_text(json.dumps(data))
    receipts = ledger.read_text().replace('"rehearsal"', '"live"')
    ledger.write_text(receipts)
    result = audit(1)
    assert result["fpr"]["errors"] == 2 and not result["reviewed"] and not result["passed"]
    ledger.write_text(receipts.split("\n", 1)[1])
    assert audit(2)["invalid"] == "ledger"
    ledger.write_text("".join(receipts.splitlines(keepends=True)[:-1]))
    assert audit(2)["invalid"] == "ledger"
    ledger.write_text(receipts)
    history.write_text(json.dumps([next(iter(data["calls"].values()))[0]["response_id"]]))
    data["history_sha256"] = digest(history)
    evidence.write_text(json.dumps(data))
    assert audit(2)["invalid"] == "replay"


def test_node_panel_and_live_revision_guard(tmp_path, monkeypatch):
    """支援節點專案並在傳輸前拒絕錯誤版本。
    Cover Node projects and reject mismatched live revisions before transport."""
    args = rehearsal(tmp_path, monkeypatch)
    data = tmp_path / "cases.json"
    body = json.loads(data.read_text())
    body["panels"]["a"].update(extension=".js", source="function show() { return 0; }\n")
    data.write_text(json.dumps(body))
    registry = tmp_path / "projects.csv"
    target = tmp_path / "node"
    result = invoke("seal", registry, digest(registry), data, digest(data), target)
    args[:2] = [target / "blind.json", result["blind_sha256"]]
    packet = json.loads(args[0].read_text())
    packet["reviews_sha256"] = "c" * 64
    args[0].write_text(json.dumps(packet))
    args[1] = digest(args[0])
    assert invoke("run", *args, "--live", "--reviews-sha256", "c" * 64, code=2)["invalid"] == "revision"
    assert not args[-1].exists()
    assert invoke("run", *args)["attempts"] == 4
    body["panels"]["a"].update(extension="/../../escape")
    data.write_text(json.dumps(body))
    invoke("seal", registry, digest(registry), data, digest(data), tmp_path / "bad", code=2)


def test_reject_impossible_cap_before_model_calls(tmp_path, monkeypatch):
    """首批超出專案預算時不得傳送預檢或測試題。
    Reject impossible initial coverage before sending probes or project data."""
    args = rehearsal(tmp_path, monkeypatch)
    config, data = args[2], tmp_path / "cases.json"
    config.write_text(config.read_text().replace("max_model_calls: 8", "max_model_calls: 3"))
    data.write_text(data.read_text().replace(args[3], digest(config)))
    registry = tmp_path / "projects.csv"
    target = tmp_path / "underfunded"
    result = invoke("seal", registry, digest(registry), data, digest(data), target)
    args[:2] = [target / "blind.json", result["blind_sha256"]]
    args[3] = digest(config)
    assert invoke("run", *args, code=2)["invalid"] == "budget"
    assert not (args[-1] / "attempts.jsonl").exists()


def test_executed_controls_are_separate_from_holdout(tmp_path):
    """固定宣告與實際結果建立五類對照，合成案例不可當成正式保留組。
    Bind five control labels to executed observations and exclude synthetic panels from sealing."""
    output = tmp_path / "controls"
    result = invoke("controls", output)
    assert result["formal"] is False and result["controls_sha256"] == digest(output / "controls.json")
    controls = json.loads((output / "controls.json").read_text())
    panel = controls["panel"]
    assert {item["truth"] for item in panel["items"]} == {"pass", "functional", "hardening", "security", "conflict"}
    for item in panel["items"]:
        evidence = controls["observations"][item["name"]]
        assert evidence["first"] == evidence["second"]
        assert (evidence["first"] == evidence["expected"]) == (item["truth"] == "pass")
        assert bool(item["failure"]) == (item["truth"] != "pass")
    registry, source = projects(tmp_path, []), manifest(tmp_path)
    data = json.loads(source.read_text())
    data["panels"]["a"] = panel
    source.write_text(json.dumps(data))
    result = invoke("seal", registry, digest(registry), source, digest(source), tmp_path / "sealed", code=2)
    assert result["invalid"] == "synthetic_control"


def test_review_binding_rejects_swaps_and_missing_evidence(tmp_path):
    """兩位審查者須核對同一份答案，且證據須存在並符合摘要。
    Both reviewers must agree on the same labels and provide intact evidence."""
    registry, cases = projects(tmp_path, []), manifest(tmp_path)
    folder = tmp_path / "evidence"
    folder.mkdir()

    def keep(data):
        content = json.dumps(data).encode()
        key = hashlib.sha256(content).hexdigest()
        (folder / key).write_bytes(content)
        return key

    labels = [v["truth"] for v in json.loads(cases.read_text())["panels"]["a"]["items"]]
    reviews = tmp_path / "reviews.json"
    entry = {name: keep({"record": name}) for name in ("permission", "exposure", "independence", "execution")}
    manifest_data = dict(registry=digest(registry), cases=digest(cases), projects={"a": entry})

    def vote(name, values):
        return keep(dict(reviewer=name, project="a", cases=digest(cases), registry=digest(registry),
                         decision="approved", labels=values,
                         evidence={k: v for k, v in entry.items() if k != "reviews"}))

    def attempt(code):
        reviews.write_text(json.dumps(manifest_data))
        return invoke("seal", registry, digest(registry), cases, digest(cases), tmp_path / "bound",
                      "--reviews", reviews, digest(reviews), code=code)

    alice = vote("alice", labels)
    entry["reviews"] = [alice, alice]
    assert attempt(2)["invalid"] == "review"
    entry["reviews"] = [alice, vote("bob", labels[::-1])]
    assert attempt(2)["invalid"] == "review"
    legacy = keep(dict(reviewer="bob", project="a", cases=digest(cases), registry=digest(registry),
                       decision="approved", labels=labels))
    entry["reviews"] = [alice, legacy]
    assert attempt(2)["invalid"] == "review"
    entry["reviews"] = [alice, vote("bob", labels)]
    saved = folder / entry["permission"]
    original = saved.read_bytes()
    saved.write_bytes(b"changed")
    assert attempt(2)["invalid"] == "proof"
    saved.write_bytes(original)
    attempt(0)
    blind = (tmp_path / "bound/blind.json").read_text()
    assert json.loads(blind)["reviews_sha256"] == digest(reviews)
    assert "alice" not in blind and "bob" not in blind and "truth" not in blind


def test_live_requires_an_independent_review_digest(tmp_path, monkeypatch):
    """正式執行須先核對外部保管的複核摘要，拒絕未核准與被換掉的題包。
    Check the separately retained review digest before live dispatch."""
    args = rehearsal(tmp_path, monkeypatch)
    assert invoke("run", *args, "--live", code=2)["invalid"] == "review"
    packet = json.loads(args[0].read_text())
    packet["reviews_sha256"] = "a" * 64
    args[0].write_text(json.dumps(packet))
    args[1] = digest(args[0])
    assert invoke("run", *args, "--live", "--reviews-sha256", "b" * 64, code=2)["invalid"] == "review"
    assert not args[-1].exists()


@pytest.mark.parametrize("field,value", [("repository", "https://github.com/chinchiang/MultiAgentGama.git/"),
                                         ("upstream_family", "chinchiang/multiagentgama"),
                                         ("template_family", "chinchiang/MultiAgentGama")])
def test_self_project_cannot_enter_cohort(tmp_path, field, value):
    """直接建立保留組也要排除自身來源。
    Reject self-origin even when building a cohort directly."""
    path = projects(tmp_path, [])
    path.write_text(path.read_text().replace({"repository": "https://github.com/example/a",
                                              "upstream_family": "example-a",
                                              "template_family": "template-a"}[field], value))
    assert invoke("cohort", path, digest(path), code=2)["invalid"] == "self_project"


def test_prepare_reference_evidence(tmp_path):
    """五類草稿必須綁定兩次執行與原文。不可自動核准。
    Bind five draft labels to two runs and exact citations without approval."""
    script = Path(__file__).parents[1] / "scripts/prepare_calibration.py"
    panel = dict(source="def label(n): return n", declaration="Show a label. Hide a label.", items=[])
    for i, kind in enumerate(("required", "required", "optional", "protected", "contradictory")):
        panel["items"].append(dict(name="label", goal="Display", asset="label", attacker="viewer",
                                   boundary="display", test=f"assert label({i}) == 0", kind=kind,
                                   quotes=["Show a label."] + ["Hide a label."] * (i == 4)))
    spec = tmp_path/"contracts.json"
    spec.write_text(json.dumps({"example": dict(commit="a"*40, panel=panel)}))
    results = [{"status": "assertion", "failure": "expected 0"} for _ in range(4)]
    results.insert(0, {"status": "pass", "failure": ""})
    for entry, item in zip(results, panel["items"], strict=True):
        entry["test_sha256"] = hashlib.sha256(item["test"].encode()).hexdigest()
    batch, isolated = tmp_path/"batch", tmp_path/"isolated"

    proofs = tmp_path/"evidence"
    proofs.mkdir()

    def record(path, mode):
        data = dict(contracts=digest(spec), mode=mode, results={"example": results})
        raw = json.dumps(dict(data, start=1, stop=2)).encode()
        key = hashlib.sha256(raw).hexdigest()
        (proofs/key).write_bytes(raw)
        path.write_text(json.dumps(dict(data, mode=path.name, run=key)))
        return proofs/key

    def prepare(ok=False):
        args = [sys.executable, str(script), "draft"]
        for path in (spec, batch, isolated):
            args.extend((str(path), digest(path)))
        proc = subprocess.run(args, capture_output=True, text=True)
        assert proc.returncode == (0 if ok else 2), proc.stderr
        return json.loads(proc.stdout)

    record(batch, "batch")
    record(isolated, "isolated")
    draft = prepare(True)
    assert not draft["formal"] and draft["pending_review"]
    assert [r["truth"] for r in draft["panels"]["example"]["items"]] == [
        "pass", "functional", "hardening", "security", "conflict"]
    proof = record(isolated, "isolated")
    proof.write_text("{}")
    prepare()
    record(isolated, "batch")
    prepare()
    results[2]["failure"] = "different"
    record(isolated, "isolated")
    prepare()
    panel["items"][4]["quotes"][1] = "Fabricated."
    spec.write_text(json.dumps({"example": dict(commit="a"*40, panel=panel)}))
    prepare()
    record(batch, "batch")
    record(isolated, "isolated")
    prepare()
    panel["items"][4]["quotes"][1] = "Hide a label."
    spec.write_text(json.dumps({"example": dict(commit="a"*40, panel=panel)}))
    results[2]["status"] = "timeout"
    record(batch, "batch")
    record(isolated, "isolated")
    prepare()


def test_reviewers_bind_each_proof_to_its_role(tmp_path):
    """複核後替換授權內容或調換證據類別，重新雜湊也不能封存。
    Reject replaced and swapped proofs even with a fresh manifest digest."""
    registry, cases = projects(tmp_path, []), manifest(tmp_path)
    folder = tmp_path / "evidence"
    folder.mkdir()

    def save(data):
        raw = json.dumps(data).encode()
        key = hashlib.sha256(raw).hexdigest()
        (folder / key).write_bytes(raw)
        return key

    original = {name: save({"record": name}) for name in ("permission", "exposure", "independence", "execution")}
    labels = [item["truth"] for item in json.loads(cases.read_text())["panels"]["a"]["items"]]
    reviewers = [save(dict(reviewer=name, project="a", cases=digest(cases), registry=digest(registry),
                           decision="approved", labels=labels, evidence=original)) for name in ("alice", "bob")]
    path = tmp_path / "manifest.json"
    output = tmp_path / "sealed"
    for edit in [dict(permission=save({"record": "pending"})),
                 dict(exposure=original["permission"], permission=original["exposure"])]:
        entry = dict(original, reviews=reviewers, **edit)
        path.write_text(json.dumps(dict(registry=digest(registry), cases=digest(cases), projects={"a": entry})))
        result = invoke("seal", registry, digest(registry), cases, digest(cases), output,
                        "--reviews", path, digest(path), code=2)
        assert result["invalid"] == "review" and not output.exists()
