"""彙整已釘選的補充重播，核對雙人複核證據。用法見 docs/checks.md。
Combine pinned supplemental replays and check dual reviews. See docs/checks.en.md."""
import argparse
import csv
import io
import json
from pathlib import Path
from types import SimpleNamespace
import zipfile

from calibration_trial import cohort, reviewed
from check_calibration import load, require
from check_replay import snapshot
from qualify_projects import fingerprint
from replay_evidence import audit


def merge(scope, held, plan, snapshots):
    """各輪不得覆蓋保留判定。 Reject overlaps and cross-round overrides."""
    require(plan["snapshots"] == snapshots and not scope.keys() & set(plan["withheld"])
            and not plan["scope"].keys() & (scope.keys() | held | set(plan["withheld"])), "overlap")
    scope.update(plan["scope"])
    held.update(plan["withheld"])


def packet(args, execution_pins):
    """重新核對每輪的執行結果，保留測試情境和來源。 Recheck each round and retain context and origin."""
    scope, held, proofs = {}, set(), {}
    executions = {}
    snapshots = None
    for plan, pin, runs, run_pin in args.replay:
        result = audit(SimpleNamespace(plan=plan, plan_sha=pin, runs=runs, runs_sha=run_pin, batch=args.batch), executions)
        records = load(runs, run_pin)["runs"]
        execution_pins.update(r["evidence"] for group in records.values() for r in group)
        manifest = load(plan, pin)
        if snapshots is None:
            snapshots = manifest["snapshots"]
        merge(scope, held, manifest, snapshots)
        for key in result["assertions"]:
            proofs[key] = dict(plan=pin, runs=run_pin)
    execution_pins.update(executions)
    projects = {}
    for (registry, _, _, folder, log), pin in zip(args.batch, snapshots, strict=True):
        raw = Path(registry).read_bytes()
        _, _, cases, _ = snapshot(raw, folder, log, pin)
        rows = {r["project_group"]: r for r in csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""))}
        for key in sorted(scope.keys() & cases.keys()):
            project, case = cases[key]
            row = rows[project]
            origin = {k: row[k] for k in ("repository", "commit_sha", "split")}
            group = projects.setdefault(project, dict(**origin, snapshot=pin, items=[], license=row["license"],
                                                      project=project, exclusion=row["exclusion_reason"]))
            group["items"].append(dict(assertion=key, call=case["call_id"], line=case["line"],
                                       truth="pass", observed=fingerprint(case["expected"]),
                                       test_path=case["test"], source_path=case["source"], function=case["name"],
                                       **scope[key], **proofs[key]))
    require(sum(len(p["items"]) for p in projects.values()) == len(scope) > 0, "coverage")
    return dict(projects=projects, withheld=sorted(held), formal=False)


def prepare(folder, data):
    """分開產生空白審查表，禁止覆寫。 Create separate blank review forms without overwriting."""
    folder.mkdir(mode=0o700)
    evidence = folder / "evidence"
    evidence.mkdir(mode=0o700)
    for n in (1, 2):
        (folder / f"reviewer-{n}").mkdir(mode=0o700)
    pin = fingerprint(data)
    for key, project in data["projects"].items():
        execution = fingerprint(project)
        (evidence / execution).write_bytes(json.dumps(project, sort_keys=True).encode())
        form = dict(project=key, execution=execution, cases=pin, reviewer=None, decision=None,
                    labels=None, registry=None, permission=None, exposure=None, independence=None)
        for n in (1, 2):
            (folder / f"reviewer-{n}" / (key + ".json")).write_bytes(json.dumps(form, indent=2).encode())
    (folder / "packet.json").write_bytes(json.dumps(data, sort_keys=True).encode())


def confirm(args, rows, data, execution_pins=()):
    """兩票須指向同一份專案證據。 Bind both approvals to the exact execution packet."""
    require(fingerprint(data) == args.cases_digest and rows.keys() == data["projects"].keys(), "packet")
    bundle = load(*args.reviews)
    executions = {fingerprint(project) for project in data["projects"].values()}
    executions.update(execution_pins)
    executions.add(args.cases_digest)
    executions.update(item["runs"] for project in data["projects"].values() for item in project["items"])
    for key, project in data["projects"].items():
        require(all(project[k] == rows[key][k] for k in ("repository", "commit_sha", "split")), "origin")
        require(bundle["projects"][key]["execution"] == fingerprint(project), "execution")
        require(all(bundle["projects"][key][role] not in executions
                    for role in ("permission", "exposure", "independence")), "execution_reuse")
    return reviewed(args, rows, data["projects"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", action="append", required=True, nargs=4,
                        metavar=("PLAN", "PLAN_SHA", "RUNS", "RUNS_SHA"))
    parser.add_argument("--batch", action="append", required=True, nargs=5,
                        metavar=("REGISTRY", "PINS", "ARCHIVES", "REPLAY", "LOG"))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", type=Path, metavar="DIR")
    mode.add_argument("--confirm", nargs=5, metavar=("PACKET_SHA", "REGISTRY", "SHA", "REVIEWS", "SHA"))
    try:
        args = parser.parse_args()
        execution_pins = set()
        data = packet(args, execution_pins)
        result = dict(formal=False, projects=len(data["projects"]), packet=fingerprint(data),
                      assertions=sum(len(p["items"]) for p in data["projects"].values()))
        if args.prepare:
            prepare(args.prepare, data)
            result["pending_review"] = True
        else:
            pin, registry, digest, reviews, sha = args.confirm
            check = SimpleNamespace(cases_digest=pin, digest=digest, reviews=(reviews, sha))
            result["reviews"] = confirm(check, cohort(registry, digest), data, execution_pins)
            result["pending_review"] = False
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, RecursionError,
            csv.Error, zipfile.BadZipFile, EOFError) as exc:
        print(json.dumps({"invalid": type(exc).__name__}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
