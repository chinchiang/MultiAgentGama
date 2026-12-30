"""產生待複核的契約答案與專案清單，不核准正式樣本。用法見 docs/checks.md。
Prepare contract labels and project inventories for review only. See docs/checks.en.md."""
import argparse
from collections import Counter, defaultdict
import csv
import io
import json
from pathlib import Path
import re
import zipfile

from calibration_trial import canonical, extension, sha
from check_replay import snapshot
from qualify_projects import inspect_tree, reasons, source_fingerprints
from check_calibration import load, require


KINDS = {"required": "functional", "optional": "hardening", "protected": "security",
         "contradictory": "conflict"}


def label(item, observation, declaration):
    fields = {"name", "goal", "test", "asset", "attacker", "boundary"}
    require(set(item) == fields | {"kind", "quotes"}
            and all(isinstance(item[k], str) and item[k].strip() for k in fields), "item")
    quotes, kind = item["quotes"], item["kind"]
    require(kind in KINDS and isinstance(quotes, list)
            and all(isinstance(q, str) and q.strip() and q in declaration for q in quotes)
            and len(quotes) == len({" ".join(q.casefold().split()) for q in quotes})
            == (2 if kind == "contradictory" else 1), "citation")
    require(set(observation) == {"test_sha256", "status", "failure"}
            and observation["test_sha256"] == sha(item["test"]), "binding")
    status, failure = observation["status"], observation["failure"]
    require(isinstance(failure, str) and ((status == "pass" and not failure)
            or (status == "assertion" and failure.strip())), "observation")
    truth = "pass" if status == "pass" else KINDS[kind]
    return dict({k: item[k] for k in sorted(fields)}, truth=truth, failure=failure)


def draft(args):
    """契約與兩次執行分開釘選。只讀資料，不執行輸入的程式碼。
    Pin contracts and runs separately. Never execute supplied code."""
    contracts = load(*args.contracts)
    require(isinstance(contracts, dict) and contracts, "contracts")
    runs = []
    for mode in ("batch", "isolated"):
        data = load(*getattr(args, mode))
        require(set(data) == {"contracts", "mode", "run", "results"}
                and data["contracts"] == args.contracts[1] and data["mode"] == mode
                and re.fullmatch("[a-f0-9]{64}", data["run"])
                and data["results"].keys() == contracts.keys(), "run")
        root = Path(getattr(args, mode)[0]).parent/"evidence"
        path = root/data["run"]
        require(not root.is_symlink() and path.is_file() and not path.is_symlink(), "evidence")
        proof = load(path, data["run"])
        start, stop = proof.pop("start"), proof.pop("stop")
        require(type(start) is type(stop) is int and 0 <= start < stop
                and proof == {k: v for k, v in data.items() if k != "run"}, "evidence")
        runs.append(data)
    batch, isolated = runs
    require(batch["run"] != isolated["run"] and batch["results"] == isolated["results"], "unstable")
    panels, counts, evidence = {}, Counter(), {}
    for key, record in contracts.items():
        require(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]*", key) and set(record) == {"commit", "panel"}
                and re.fullmatch("[a-f0-9]{40}", record["commit"]), "project")
        panel = record["panel"]
        extension(panel)
        require(set(panel) - {"extension"} == {"source", "declaration", "items"}
                and all(isinstance(panel[k], str) and panel[k].strip() for k in ("source", "declaration"))
                and isinstance(panel["items"], list) and panel["items"], "panel")
        observations = batch["results"][key]
        require(isinstance(observations, list), "results")
        items = [label(item, obs, panel["declaration"])
                 for item, obs in zip(panel["items"], observations, strict=True)]
        require(len({i["test"].strip() for i in items}) == len(items), "duplicate")
        counts.update(i["truth"] for i in items)
        panels[key] = dict(panel, items=items)
        evidence[key] = dict(commit=record["commit"], citations=[i["quotes"] for i in panel["items"]])
    return dict(formal=False, pending_review=True, panels=panels, counts=counts, evidence=evidence,
                inputs={name: getattr(args, name)[1] for name in ("contracts", "batch", "isolated")})


def package_name(value):
    return re.sub("[^a-z0-9]", "", value.casefold())


def reason(case):
    return case.get("exclusion", case.get("reason", case["status"]))


def inventory(args):
    """合併已釘選的重播，重新檢查跨批次來源。清單不授予資格。
    Recheck provenance across pinned replays. Inventory never grants approval."""
    names = load(*args.history) if args.history else []
    require(isinstance(names, list) and all(isinstance(n, str) and package_name(n) for n in names), "history")
    history = {package_name(n) for n in names}
    projects, groups = {}, defaultdict(set)
    for index, (table, pins, archives, folder, log, digest) in enumerate(args.batch):
        raw = Path(table).read_bytes()
        meta, trees, cases, references = snapshot(raw, folder, log, digest)
        records = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True))
        data = load(pins, meta["pins"])
        require(data.keys() == {r["project_group"] for r in records}, "pins")
        report = load(Path(folder)/"review.json", meta["review"])
        by_project = defaultdict(list)
        for assertion, (project, _) in cases.items():
            by_project[project].append(assertion)
        for row in records:
            key = row["project_group"]
            require(key not in projects and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]*", key), "project")
            pin = data[key]
            blockers = set(report[key]["blockers"]) | set(reasons(row, pin, Counter()))
            repo = row["repository"].casefold().rstrip("/").removesuffix(".git")
            require(re.fullmatch(r"https://github\.com/[a-z0-9-]+/[a-z0-9_.-]+", repo), "repository")
            package = package_name(repo.split("/")[-1])
            if package in history:
                blockers.add("historical_name")
            for name, value in (("package", package), ("repository", repo), ("owner", repo.split("/")[-2]),
                                ("commit_sha", row["commit_sha"]), ("tree", pin["object"]["tree"]["oid"]),
                                ("upstream_family", canonical(row["upstream_family"])),
                                ("template_family", canonical(row["template_family"]))):
                if value and value not in {"unknown", "pending", "none", "n/a", "na", "tbd", "-"}:
                    groups[name, value].add(key)
            files = {}
            if key in trees:
                path = Path(archives)/(key + ".zip")
                require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 660 << 20, "archive")
                with zipfile.ZipFile(path) as archive:
                    exact, files, _ = inspect_tree(archive, row["commit_sha"], pin["object"]["tree"])
                    require(exact and len(files) == report[key]["verified_files"], "tree")
                    for code in source_fingerprints(archive, files):
                        groups["source", code].add(key)
            else:
                blockers.add("tree")
            ids = by_project[key]
            refs = [references[i] for i in ids if i in references]
            require(all(c["source"] in files and c["test"] in files for c in refs), "paths")
            if not ids:
                blockers.add("no_assertion")
            elif len(ids) != len(refs):
                blockers.add("reference")
            simulation = Counter(c["platform_simulation"] for c in refs if "platform_simulation" in c)
            if simulation:
                blockers.add("native_verification")
            if row["split"] != "holdout":
                blockers.add("not_holdout")
            projects[key] = dict(batch=index, repository=repo, commit=row["commit_sha"], license=row["license"],
                                 tree_match=key in trees, assertions=len(ids), references=len(refs),
                                 simulations=simulation, blockers=blockers, overlaps=set(),
                                 answers=Counter(c["answer"] for c in refs),
                                 unresolved=Counter(reason(cases[i][1]) for i in ids if i not in references),
                                 test_kinds=report[key].get("test_kinds", {}))
    for (name, _), keys in groups.items():
        if len(keys) > 1:
            for key in keys:
                projects[key]["blockers"].add("shared_" + name)
                projects[key]["overlaps"].update(keys - {key})
    for project in projects.values():
        blockers = project["blockers"]
        if blockers.intersection({"self_project", "repository", "revision", "origin", "license", "tree"}):
            action = "verify_origin"
        elif "historical_name" in blockers:
            action = "verify_exposure"
        elif project["overlaps"] or any(b.startswith("shared_") for b in blockers):
            action = "review_overlap"
        elif "no_assertion" in blockers:
            action = "inspect_tests"
        elif "reference" in blockers:
            action = "resolve_replay"
        elif "native_verification" in blockers:
            action = "verify_native"
        else:
            action = "review_contracts"
        project.update(action=action, blockers=sorted(blockers), overlaps=sorted(project["overlaps"]))
    return dict(formal=False, projects=len(projects), history=args.history[1] if args.history else None,
                inputs=[a[-1] for a in args.batch],
                actions=Counter(p["action"] for p in projects.values()), inventory=projects)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    build = commands.add_parser("draft")
    for name in ("contracts", "batch", "isolated"):
        build.add_argument(name, nargs=2, metavar=("JSON", "SHA256"))
    build.set_defaults(action=draft)
    review = commands.add_parser("inventory")
    review.add_argument("--batch", action="append", nargs=6, required=True,
                        metavar=("REGISTRY", "PINS", "ARCHIVES", "REPLAY", "LOG", "SHA256"))
    review.add_argument("--history", nargs=2, metavar=("JSON", "SHA256"))
    review.set_defaults(action=inventory)
    args = parser.parse_args()
    try:
        result = json.dumps(args.action(args), sort_keys=True, allow_nan=False)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, csv.Error, RecursionError, zipfile.BadZipFile, EOFError) as exc:
        print(json.dumps({"invalid": type(exc).__name__}))
        return 2
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
