"""離線核對補充重播證據，只產出待複核候選。用法見 docs/checks.md。
Verify supplemental replay evidence for review only. See docs/checks.en.md."""
import argparse
from collections import defaultdict
from copy import deepcopy
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import zipfile

from check_calibration import load, require
from check_replay import snapshot
from qualify_projects import fingerprint, inspect_tree, replay_batch


def eligible(case):
    """保留授權、平台與版本限制。 Keep authorization, platform and version constraints."""
    return (case.get("status") not in ("platform_specific", "unsupported_fixture")
            and case.get("reason") != "authorization_required"
            and not case.get("platform_simulation")
            and not any(k in case.get("fixture", {}) for k in ("platform", "mock_platform"))
            and case.get("exclusion") in (None, "conflicting_reference")
            and not any(case.get(k) for k in ("requires_authorization", "multiple_versions",
                                               "skip_python", "platform_scope", "unresolved_path")))


def collect(archive, files, cases, images):
    """批次失敗也逐條獨立重播。 Replay every case in isolation even after batch failures."""
    require(all(eligible(case) and not case.get("exclusion")
                and not any(k in case for k in ("observations", "isolated_observations", "isolated_status",
                                                "reason", "isolated_reason")) for case in cases), "guard")
    batch = deepcopy(cases)
    replay_batch(archive, files, batch, images)
    for original, result in zip(cases, batch, strict=True):
        detached = deepcopy(original)
        replay_batch(archive, files, [detached], images)
        for field in ("status", "observations", "reason"):
            if field in detached:
                result["isolated_" + field] = detached[field]
    return batch


def digest(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def batch_values(data, key, image, expected):
    """核對批次和單題的成對紀錄。 Check both raw pairs against the typed response."""
    cases, logs = data["cases"], data["logs"]
    require(len(logs) == 2 * (len(cases) + 1), "log_count")
    index, = [i for i, case in enumerate(cases) if case["assertion_id"] == key]
    case = cases[index]
    value = fingerprint(expected)
    require(case["status"] == case["isolated_status"] == "matched"
            and case["observations"] == case["isolated_observations"] == [value, value], "case")
    for offset, count, position in ((0, len(cases), index), (2 + 2 * index, 1, 0)):
        first, second = logs[offset:offset + 2]
        require(digest(first["inputs"]) and first["inputs"] == second["inputs"], "inputs")
        for log in (first, second):
            require(log["count"] == count and log["image"] == image and isinstance(log["values"], list)
                    and len(log["values"]) == count and log["values"][position] == fingerprint([expected]), "raw")
    return case["observations"][0], case["isolated_observations"][0]


def tenant_value(data, line, schema, privileged):
    """核對租戶生命週期及實際查詢。 Verify tenant lifecycle and observed schema lookup."""
    plan = data["plan"]
    state = [["replay", False, privileged, True], ["information_schema", "public"]]
    require(data["success"] is True and data["count"] == len(plan) and data["skips"] == 0
            and fingerprint(data["start"]) == fingerprint(state) and (not privileged or len(plan) == 1)
            and fingerprint(data["end"][0]) == fingerprint(state[0]) and "public" in data["end"][1], "tenant")
    require([row[:2] for row in data["observed"]] == [[name, n] for name in plan for n in plan[name]], "steps")
    row, = [r for r in data["observed"] if r[1] == line]
    require(len(row) == 4 and row[2] == schema and isinstance(row[3], bool), "schema")
    return fingerprint(row[3])


def legacy_bytes(value):
    """逐位元組保留 Python 2 字串。 Map Python 2 bytes one-to-one to code points."""
    if isinstance(value, list):
        return [legacy_bytes(v) for v in value]
    require(isinstance(value, str) and re.fullmatch("(?:[0-9a-f]{2})*", value), "hex")
    return bytes.fromhex(value).decode("latin1")


def verify(cases, scope, runs, folder, executions=None):
    """整組核對身分與四次獨立執行。 Verify whole groups and four distinct executions."""
    require(isinstance(scope, dict) and scope and isinstance(runs, dict)
            and runs.keys() == scope.keys() <= cases.keys(), "scope")
    require(not folder.is_symlink() and folder.is_dir(), "evidence")
    groups = {(cases[key][0], cases[key][1]["call_id"]) for key in scope}
    require(all(key in scope for key, (project, case) in cases.items()
                if (project, case["call_id"]) in groups), "partial")
    answers = {}
    if executions is None:
        executions = {}
    for key, spec in scope.items():
        project, case = cases[key]
        require(digest(key) and eligible(case), "guard")
        require(set(spec) == {"image", "context", "source", "test"}
                and re.fullmatch("sha256:[0-9a-f]{64}", spec["image"])
                and all(digest(spec[k]) for k in ("context", "source", "test")), "profile")
        expected = fingerprint(case["expected"])
        group = project, case["call_id"], spec["context"]
        require(answers.setdefault(group, expected) == expected, "conflict")
        seen = set()
        require(isinstance(runs[key], list) and len(runs[key]) == 4, "count")
        for mode, record in zip(("batch", "isolated") * 2, runs[key], strict=True):
            binding = dict(context=spec["context"], value=expected)
            require(set(record) == {"image", "context", "value", "mode", "evidence"}
                    and record["image"] == spec["image"] and record["mode"] == mode
                    and all(record[k] == v for k, v in binding.items()), "observation")
            pin = record["evidence"]
            require(digest(pin), "digest")
            path = folder / pin
            require(path.is_file() and not path.is_symlink(), "proof")
            proof = load(path, pin)
            require(set(proof) == {"image", "mode", "run", "observations"}
                    and proof["image"] == spec["image"] and proof["mode"] == mode
                    and digest(proof["run"]) and proof["run"] not in seen, "execution")
            values = proof["observations"]
            require(isinstance(values, dict) and values.get(key) == binding
                    and (mode == "batch" or len(values) == 1), "binding")
            identity = (project, mode, spec["image"], key if mode == "isolated" else None)
            owner, observed = executions.setdefault(proof["run"], (identity, {}))
            require(owner == identity, "execution_reuse")
            for assertion, observation in values.items():
                require(observed.setdefault(assertion, observation) == observation, "inconsistent_batch")
            seen.add(proof["run"])
    return sorted(scope)


def audit(args, executions=None):
    """以原始登錄表及封存樹驗證來源。 Check original registries and archive trees."""
    plan = load(args.plan, args.plan_sha)
    runs = load(args.runs, args.runs_sha)
    require(set(plan) == {"snapshots", "scope", "withheld"} and isinstance(plan["scope"], dict)
            and isinstance(plan["withheld"], list) and all(map(digest, plan["withheld"]))
            and not plan["scope"].keys() & set(plan["withheld"]), "plan")
    require(set(runs) == {"plan", "runs"} and runs["plan"] == args.plan_sha, "plan_digest")
    cases, projects = {}, set()
    for (registry, pins, archives, folder, log), pin in zip(args.batch, plan["snapshots"], strict=True):
        raw = Path(registry).read_bytes()
        meta, trees, batch, prior = snapshot(raw, folder, log, pin)
        rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
        commits = {row["project_group"]: row["commit_sha"] for row in rows}
        require(not cases.keys() & batch.keys() and not projects & commits.keys() and not plan["scope"].keys() & prior.keys(),
                "overlap")
        cases.update(batch)
        projects.update(commits)
        objects = load(pins, meta["pins"])
        require(objects.keys() == commits.keys(), "pins")
        targets = defaultdict(list)
        for key in batch.keys() & plan["scope"].keys():
            project, case = batch[key]
            require(project in trees and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]*", project), "project")
            targets[project].append((case, plan["scope"][key]))
        for project, checks in targets.items():
            obj = objects[project]["object"]
            require(obj["oid"] == commits[project], "revision")
            file = Path(archives) / (project + ".zip")
            require(file.is_file() and not file.is_symlink() and file.stat().st_size <= 660 << 20, "archive")
            with zipfile.ZipFile(file) as archive:
                ok, files, _ = inspect_tree(archive, obj["oid"], obj["tree"])
                require(ok, "tree")
                for case, spec in checks:
                    for field in ("source", "test"):
                        require(hashlib.sha256(archive.read(files[case[field]])).hexdigest() == spec[field], field)
    keys = verify(cases, plan["scope"], runs["runs"], Path(args.runs).parent / "evidence", executions)
    return dict(formal=False, pending_review=True, assertions=keys, count=len(keys),
                plan=args.plan_sha, runs=args.runs_sha)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", metavar="PLAN")
    parser.add_argument("plan_sha", metavar="PLAN_SHA")
    parser.add_argument("runs", metavar="RUNS")
    parser.add_argument("runs_sha", metavar="RUNS_SHA")
    parser.add_argument("--batch", action="append", nargs=5, required=True,
                        metavar=("REGISTRY", "PINS", "ARCHIVES", "REPLAY", "LOG"))
    try:
        result = audit(parser.parse_args())
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OSError, RecursionError,
            csv.Error, zipfile.BadZipFile, EOFError) as exc:
        print(json.dumps({"invalid": type(exc).__name__}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
