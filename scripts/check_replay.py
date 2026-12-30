"""逐條比對兩輪候選重播，驗證已釘選的證據。用法見 docs/checks.md。
Compare pinned candidate replay evidence per assertion. See docs/checks.en.md."""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import date, datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re

from calibration_trial import COLUMNS
from check_calibration import load, require
from qualify_projects import (
    context_allowed, context_plan, fingerprint, image_pair, index_cases, simulation_platform,
    uses_alternate, validate_alternates, version_skipped,
)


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
    routes = meta.get("python_alternates", {})
    validate_alternates(routes, review.keys(), meta["images"], overrides)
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
            if "platform_simulation" in case or (case["status"] == "matched" and (
                    case.get("platform_scope") == "win32" or case.get("fixture", {}).get("platform"))):
                platform = simulation_platform(case)
                require(platform is not None and case.get("platform_simulation") == platform, "platform")
            route = routes.get(project)
            if uses_alternate(case, route):
                require(case["python_image"] == route["image"] and case["python_version"] == route["version"],
                        "python_image")
                if case["status"] == "matched":
                    require(fingerprint(case["isolated_python_version"]) == fingerprint(route["version"]), "isolation")
            else:
                require("python_image" not in case and "isolated_python_version" not in case, "python_image")
                if route and "skip_python" in case and case["status"] == "matched":
                    require(case["python_version"] == route["primary"], "primary")
            if case["status"] == "matched":
                require(not case.get("unresolved_path") or "context" in case, "path")
                require("reason" not in case and "isolated_reason" not in case, "reason")
                require(not case.get("requires_authorization") and not case.get("multiple_versions")
                        and ("skip_python" not in case or not version_skipped(case)), "guard")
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


def dispositions(args, results, before, after, prior):
    """僅將經雙人複核的版本限制列為本次環境排除，不改變原始分母或票數。
    Record reviewed version exclusions for this environment without changing the denominator or votes."""
    scope = load(*args.scope)
    require(set(scope) == {"baseline", "assertions", "reviewers"} and scope["baseline"] == args.before[-1], "scope")
    ids = scope["assertions"]
    require(isinstance(ids, list) and ids and len(set(ids)) == len(ids) and set(ids) <= before.keys() - prior.keys()
            and all("exclusion" not in before[key][1] for key in ids), "scope")
    roster = scope["reviewers"]
    require(isinstance(roster, list) and all(re.fullmatch("[a-z0-9][a-z0-9-]{0,63}", name) for name in roster)
            and len(set(roster)) == len(roster), "roster")
    approvals = {}
    if args.reviews:
        review = load(*args.reviews)
        require(set(review) == {"scope", "after", "decisions"} and review["scope"] == args.scope[-1]
                and review["after"] == args.after[-1], "binding")
        approvals = review["decisions"]
        require(isinstance(approvals, dict) and approvals.keys() <= set(ids), "decisions")
    today = datetime.now(timezone.utc).date()
    decisions = {}
    indexed = {r["assertion_id"]: r for r in results}
    for key in ids:
        row = indexed[key]
        status = row["state"]
        if status == "withheld":
            case = after[row["current_id"]][1]
            status = "repair"
            if "exclusion" in case:
                status = "conflict"
            elif case.get("reason") == "python_version":
                require(case["runtime"] == "python" and case["status"] == "unavailable"
                        and not case.get("multiple_versions") and not case.get("requires_authorization")
                        and not any(k in case for k in ("observations", "isolated_observations", "isolated_status",
                                                       "isolated_reason")) and version_skipped(case), "version")
                status = "pending_review"
            elif case.get("reason") == "authorization_required":
                require(case["status"] == "unavailable" and case.get("requires_authorization") is True, "authorization")
                status = "pending_access"
        if key in approvals:
            decision = approvals[key]
            require(status == "pending_review" and key == row["current_id"] and set(decision) == {"reason", "reviewers", "expires"}
                    and decision["reason"] == "python_version"
                    and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", decision["expires"])
                    and date.fromisoformat(decision["expires"]) > today, "decision")
            reviewers = decision["reviewers"]
            require(isinstance(reviewers, list) and len(reviewers) == len(set(reviewers)) == 2
                    and set(reviewers) <= set(roster), "reviewers")
            status = "excluded"
        decisions[key] = status
    return dict(total=len(ids), counts=Counter(decisions.values()), decisions=decisions,
                digest=args.scope[-1], reviews=args.reviews[-1] if args.reviews else None)


def backlog(results, before, after, prior):
    """逐筆追蹤原始缺口。衝突只計一次，另列執行結果。
    Follow each original gap once and report execution within conflict groups separately."""
    items = []
    groups = set()
    execution = Counter()
    changes = defaultdict(Counter)
    for row in results:
        key = row["assertion_id"]
        if key not in before or key in prior:
            continue
        current = row["current_id"]
        case = after[current][1] if current is not None else before[key][1]
        outcome = case.get("reason", case["status"]) if current is not None else None
        previous = before[key][1]
        original = previous.get("reason", previous["status"])
        if outcome is not None and outcome != original:
            changes[original][outcome] += 1
        category = row["state"]
        if category == "withheld":
            if case.get("exclusion") == "incomplete_context":
                category = "incomplete_context"
            elif case.get("exclusion") == "conflicting_reference":
                category = "conflicting_reference"
                groups.add((row["project"], case["call_id"]))
                execution[outcome] += 1
            else:
                category = outcome
        items.append(dict(**row, category=category, execution=outcome, previous_execution=original,
                          call_id=case["call_id"],
                          test=case["test"], line=case["line"], function=case["name"], runtime=case["runtime"]))
    require(len(items) == len(before) - len(prior), "backlog")
    return dict(total=len(items), remaining=sum(item["state"] != "recovered" for item in items),
                counts=Counter(item["category"] for item in items), conflict_groups=len(groups),
                conflict_execution=execution, execution_changes=dict(changes), items=items)


def check_image_versions(snapshots):
    """同一個映像摘要只能對應一個實測 Python 版本。
    Bind each Python image digest to one measured version across both snapshots."""
    seen = {}

    def bind(image, version):
        require(fingerprint(seen.setdefault(image, version)) == fingerprint(version), "python_version")

    for meta, cases in snapshots:
        overrides = meta.get("project_images", {})
        for project, route in meta.get("python_alternates", {}).items():
            bind(overrides.get(project, meta["images"])[0], route["primary"])
            bind(route["image"], route["version"])
        for project, case in cases.values():
            if "python_version" in case:
                require(case["runtime"] == "python" and "skip_python" in case, "python_version")
                bind(case.get("python_image", overrides.get(project, meta["images"])[0]), case["python_version"])


def compare(args):
    raw = Path(args.registry).read_bytes()
    old, trees, before, prior = snapshot(raw, *args.before)
    new, current, after, refs = snapshot(raw, *args.after)
    require(prior and new["baseline"] == old["review"] and old["pins"] == new["pins"]
            and old["versions"] == new["versions"], "baseline")
    plan = context_plan(args.contexts)
    require(new.get("contexts") == (args.contexts[1] if plan else None)
            and plan == {key: c["context"] for key, (_, c) in after.items() if "context" in c}, "contexts")
    for key in plan:
        require(key in before and context_allowed(before[key][1], plan[key])
                and before[key][1].get("platform_scope") == after[key][1].get("platform_scope"),
                "contexts")
    for key in prior:
        if key in refs:
            require(prior[key].get("context") == refs[key].get("context"), "contexts")
    check_image_versions(((old, before), (new, after)))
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
            previous = before[key][1]
            for guard in ("skip_python", "multiple_versions", "requires_authorization"):
                if guard in previous:
                    require(previous[guard] == after[key][1].get(guard), "guard")
            fields = ("runtime", "module", "root", "required", "distribution", "construct")
            require(all(fingerprint(before[key][1].get(field)) == fingerprint(after[key][1].get(field))
                        for field in fields), "target")
        results.append(dict(project=project, assertion_id=key, current_id=new_key if new_key in after else None, state=state,
                            before=reason(before, key), after=reason(after, new_key)))
    counts = Counter(x["state"] for x in results)
    require(args.scope or not args.reviews, "scope")
    if args.reviews:
        require(all(old.get(k) == new.get(k) for k in ("images", "project_images", "built_assets", "python_alternates")), "environment")
        require(not (counts["lost"] or counts["regressed"] or trees - current), "regression")
    extra = {"scope": dispositions(args, results, before, after, prior)} if args.scope else {}
    if args.backlog:
        extra["backlog"] = backlog(results, before, after, prior)
    if old.get("python_alternates") or new.get("python_alternates"):
        extra["python_alternates"] = [old.get("python_alternates", {}), new.get("python_alternates", {})]
    return dict(**extra, passed=not (counts["lost"] or counts["regressed"] or trees - current),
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
    parser.add_argument("--backlog", action="store_true")
    parser.add_argument("--contexts", nargs=2, metavar=("JSON", "SHA256"))
    parser.add_argument("--scope", nargs=2, metavar=("JSON", "SHA256"))
    parser.add_argument("--reviews", nargs=2, metavar=("JSON", "SHA256"))
    try:
        result = compare(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, csv.Error, RecursionError) as exc:
        print(json.dumps({"invalid": type(exc).__name__}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
