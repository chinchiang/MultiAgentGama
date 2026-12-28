"""逐條比對兩輪候選重播，驗證已釘選的證據。用法見 docs/checks.md。
Compare pinned candidate replay evidence per assertion. See docs/checks.en.md."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
from pathlib import Path

from calibration_trial import COLUMNS
from check_calibration import load, require
from qualify_projects import fingerprint, image_pair, index_cases


def snapshot(raw, folder, log, digest):
    meta = load(log, digest)
    require(hashlib.sha256(raw).hexdigest() == meta["registry"], "registry")
    records = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    require(records.fieldnames == COLUMNS, "columns")
    rows = list(records)
    review = load(Path(folder) / "review.json", meta["review"])
    refs = load(Path(folder) / "references.json", meta["references"])
    require(len(rows) == len(review) == meta["rows"] and rows
            and review.keys() == {row["project_group"] for row in rows}, "projects")
    overrides = meta.get("project_images", {})
    require(image_pair(meta["images"]) and isinstance(overrides, dict) and overrides.keys() <= review.keys()
            and all(map(image_pair, overrides.values())), "images")
    cases = {}
    expected = {}
    trees = set()
    for row in rows:
        project = row["project_group"]
        report = review[project]
        if report["tree_match"] is True:
            trees.add(project)
        original = report["assertions"]
        require(not original or (project in trees and "self_project" not in report["blockers"]), "tree")
        rebuilt = dict(assertions=[dict(c) for c in original], blockers=[])
        index_cases(row, rebuilt, expected)
        require(fingerprint(rebuilt["conflicts"]) == fingerprint(report["conflicts"]), "conflicts")
        for case, computed in zip(original, rebuilt["assertions"], strict=True):
            key = case["assertion_id"]
            require(key not in cases and fingerprint(case) == fingerprint(computed), "identity")
            require(case["status"] in {"matched", "unavailable", "unstable", "disagreement", "isolation_gap",
                                       "unsupported_fixture", "platform_specific", "execution_gap", "staging_gap"},
                    "status")
            if case["status"] == "matched":
                require("reason" not in case and "isolated_reason" not in case, "reason")
                observations = [fingerprint(case["expected"])] * 2
                require(case["isolated_status"] == "matched"
                        and case["observations"] == case["isolated_observations"] == observations, "observations")
                require(("exclusion" not in case) == (key in expected), "exclusion")
            cases[key] = (project, case)
    require(len(trees) == meta["tree_matches"], "trees")
    require(len(refs) == meta["reference_count"] and fingerprint(refs) == fingerprint(expected), "references")
    return meta, trees, cases, refs


def repaired(before, after, prior):
    """僅在原本未驗證且唯一配對時允許補入前置設定，保留具名引數順序。
    Only pair unique unresolved calls with newly supplied fixtures. Preserve keyword order."""
    def candidates(cases, keys, added):
        groups = defaultdict(list)
        ignored = {"call_id", "assertion_id", "fixture", "observations", "isolated_observations",
                   "reason", "status", "isolated_reason", "isolated_status", "resources"}
        for key in keys:
            project, case = cases[key]
            if key in prior or "exclusion" in case or ("fixture" in case) != added:
                continue
            core = {k: v for k, v in case.items() if k not in ignored}
            groups[fingerprint([project, core, list(case.get("kwargs", {}).items())])].append(key)
        return groups

    missing = candidates(before, before.keys() - after.keys(), False)
    added = candidates(after, after.keys() - before.keys(), True)
    return {keys[0]: added[k][0] for k, keys in missing.items() if len(keys) == len(added[k]) == 1}


def compare(args):
    raw = Path(args.registry).read_bytes()
    old, trees, before, prior = snapshot(raw, *args.before)
    new, current, after, refs = snapshot(raw, *args.after)
    require(prior and new["baseline"] == old["review"] and old["pins"] == new["pins"]
            and old["versions"] == new["versions"], "baseline")
    results = []
    linked = repaired(before, after, prior)
    for key in sorted((before.keys() | after.keys()) - set(linked.values())):
        new_key = linked.get(key, key)
        project, _ = before[key] if key in before else after[key]
        if new_key not in after:
            state = "lost"
        elif key not in before:
            state = "added"
        elif key in prior:
            state = "retained" if key in refs else "regressed"
        else:
            state = "recovered" if new_key in refs else "withheld"
        if key in prior and key in refs:
            resources = prior[key].get("resources", {})
            require(resources.items() <= refs[key].get("resources", {}).items(), "resources")
        if key in before and key in after:
            require(after[key][0] == project, "project")
            fields = ("runtime", "module", "root", "required", "distribution", "construct")
            require(all(fingerprint(before[key][1].get(field)) == fingerprint(after[key][1].get(field))
                        for field in fields), "target")
        results.append(dict(project=project, assertion_id=key, current_id=new_key if new_key in after else None, state=state,
                            before=reason(before, key), after=reason(after, new_key)))
    counts = Counter(x["state"] for x in results)
    return dict(passed=not (counts["lost"] or counts["regressed"] or trees - current),
                counts=counts, reference_counts=[len(prior), len(refs)], lost_trees=sorted(trees - current), before=args.before[-1], after=args.after[-1],
                images=[old["images"], new["images"]],
                built_assets=[old.get("built_assets"), new.get("built_assets")],
                project_images=[old.get("project_images", {}), new.get("project_images", {})], results=results)


def reason(cases, key):
    if key in cases:
        case = cases[key][1]
        return case.get("exclusion", case.get("reason", case["status"]))
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry")
    parser.add_argument("before", nargs=3)
    parser.add_argument("after", nargs=3)
    try:
        result = compare(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, csv.Error, RecursionError) as exc:
        print(json.dumps({"invalid": type(exc).__name__}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
