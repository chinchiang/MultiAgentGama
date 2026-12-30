"""補充重播的交接與雙人審核。 Supplemental replay handoff and dual review."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def review(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    import review_replays
    return review_replays


def test_merge_preserves_protected_decisions_and_snapshots(review):
    scope = {}
    held = set()
    plan = dict(snapshots=["a"*64], scope={"b"*64: {}}, withheld=["c"*64])
    review.merge(scope, held, plan, plan["snapshots"])
    assert scope == plan["scope"] and held == set(plan["withheld"])
    for change in (dict(scope={"c"*64: {}}), dict(scope={"d"*64: {}}, withheld=["b"*64]),
                   dict(scope={"e"*64: {}}, snapshots=[]), {}):
        with pytest.raises(ValueError):
            review.merge(scope, held, dict(plan, **change), plan["snapshots"])


@pytest.mark.parametrize("fault", ["none", "other_execution", "duplicate", "split", "commit", "role", "label", "reuse", "reuse_runs"])
def test_votes_bind_to_exact_project_packet(review, tmp_path, fault):
    folder = tmp_path / "evidence"
    folder.mkdir()

    def proof(data):
        raw = json.dumps(data, sort_keys=True).encode()
        key = hashlib.sha256(raw).hexdigest()
        (folder / key).write_bytes(raw)
        return key

    origin = dict(repository="https://github.com/example/pkg", commit_sha="1"*40, split="development")
    rows = {"pkg": dict(origin, reviewer_1="alice", reviewer_2="bob")}
    project = dict(origin, items=[dict(truth="pass", assertion="b"*64, runs=proof("runs"))])
    packet = dict(projects={"pkg": project})
    evidence = {role: proof(role) for role in ("permission", "exposure", "independence")}
    evidence["execution"] = proof({} if fault == "other_execution" else project)
    if fault == "reuse":
        evidence["permission"] = evidence["execution"]
    if fault == "reuse_runs":
        evidence["permission"] = project["items"][0]["runs"]
    pins = dict(registry="c"*64, cases=proof(packet))
    votes = []
    for name in ["alice", "alice" if fault == "duplicate" else "bob"]:
        votes.append(proof(dict(pins, project="pkg", reviewer=name, decision="approved",
                                evidence={} if fault == "role" else evidence,
                                labels=["functional" if fault == "label" else "pass"])))
    bundle = dict(pins, projects={"pkg": dict(evidence, reviews=votes)})
    path = tmp_path / "reviews.json"
    path.write_text(json.dumps(bundle))
    key = hashlib.sha256(path.read_bytes()).hexdigest()
    args = SimpleNamespace(reviews=(path, key), digest=pins["registry"], cases_digest=pins["cases"])
    if fault == "commit":
        rows["pkg"]["commit_sha"] = "2"*40
    if fault == "split":
        rows["pkg"]["split"] = "holdout"
    if fault == "none":
        assert review.confirm(args, rows, packet) == key
    else:
        with pytest.raises(ValueError):
            review.confirm(args, rows, packet)


def test_review_templates_leave_votes_empty_and_bind_inputs(review, tmp_path):
    item = {"assertion": "a"*64, "truth": "pass"}
    group = dict(items=[item], split="development", repository="https://github.com/test/demo",
                 commit_sha="f"*40)
    packet = dict(projects={"demo": group}, formal=False)
    folder = tmp_path / "draft"
    review.prepare(folder, packet)
    for n in [1, 2]:
        draft = json.loads((folder / f"reviewer-{n}" / "demo.json").read_bytes())
        assert draft["decision"] is draft["reviewer"] is draft["labels"] is None
        assert draft["cases"] == hashlib.sha256((folder / "packet.json").read_bytes()).hexdigest()
        assert json.loads((folder / "evidence" / draft["execution"]).read_bytes()) == group
    with pytest.raises(FileExistsError):
        review.prepare(folder, packet)
