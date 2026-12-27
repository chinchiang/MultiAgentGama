"""離線查核封存的盲測紀錄，輸出 JSON。介面見 docs/checks.md。
Audit sealed blind trials offline and emit JSON. See docs/checks.en.md."""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import re


def require(condition, code):
    if not condition:
        raise ValueError(code)


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "duplicate_key")
    return result


def load(path, digest):
    raw = Path(path).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, "digest")
    return json.loads(raw, object_pairs_hook=unique)


def upper(errors, n):
    """反解二項累積機率，求單側 95% 精確上界。空樣本採最保守值。
    Invert the binomial CDF for the exact one-sided 95% upper bound. Empty samples get the worst bound."""
    if errors == n:
        return 1.0
    coefficients = [math.lgamma(n + 1) - math.lgamma(i + 1) - math.lgamma(n - i + 1)
                    for i in range(errors + 1)]
    low, high = 0.0, 1.0
    for _ in range(52):
        p = (low + high) / 2
        a, b = math.log(p), math.log1p(-p)
        cdf = math.fsum(math.exp(c + i * a + (n - i) * b) for i, c in enumerate(coefficients))
        if cdf > .05:
            low = p
        else:
            high = p
    return high


def metric(outcomes, recovery=False):
    n, errors = len(outcomes), sum(outcomes)
    bound = upper(errors, n)
    if recovery:
        return dict(total=n, success=n - errors, lower=1 - bound)
    return dict(total=n, errors=errors, upper=bound)


def check_attempts(root, attempts, seen):
    """逐次核對同一父批，只計入完整回應的有效票。
    Check one parent batch attempt by attempt, counting validated votes from complete responses only."""
    ids = root["ids"]
    require(isinstance(ids, list) and ids and len(ids) == len(set(ids)), "batch")
    require(isinstance(attempts, list) and 1 <= len(attempts) <= 6 and attempts[0]["ids"] == ids, "initial")
    received = {}
    for call in attempts:
        keys = call["ids"]
        require(isinstance(keys, list) and keys and len(keys) == len(set(keys))
                and set(keys) <= set(ids) - received.keys(), "scope")
        require(call["backend"] == root["model"] and call["mode"] == "live" and call["cache_hit"] is False,
                "provenance")
        rid = call["response_id"]
        require(re.fullmatch("[0-9a-f]{64}", rid) and rid not in seen, "response_id")
        seen.add(rid)
        votes = call["votes"]
        require(isinstance(votes, dict) and call["finish"] in ("length", "stop", "invalid"), "finish")
        require((not votes or call["finish"] == "stop") and votes.keys() <= set(keys)
                and set(votes.values()) <= {"functional", "hardening", "security", "conflict", "unsure"}, "votes")
        received.update(votes)
    return attempts[0]["finish"] == "length", received


def score(plan, data):
    for key, size in (("revision", 40), ("config_sha256", 64)):
        require(re.fullmatch(f"[0-9a-f]{{{size}}}", plan[key]) and data[key] == plan[key], key)
    models, cases, roots = plan["models"], plan["cases"], plan["roots"]
    require(isinstance(models, list) and len(models) == len(set(models)) == 3 and "GLM-5.4" in models
            and all(isinstance(m, str) and m.strip() for m in models), "models")
    require(cases.keys() == data["decisions"].keys() and roots.keys() == data["calls"].keys(), "coverage")
    require({c["truth"] for c in cases.values()} == {"functional", "hardening", "security", "conflict", "pass"},
            "strata")
    require(all(isinstance(c["project"], str) and c["project"].strip() for c in cases.values()), "project")
    expected = Counter((k, m) for k, c in cases.items() if c["truth"] != "pass" for m in models)
    observed, seen = Counter(), set()
    lengths, failed_projects, negatives, fp_projects = [], {}, [], {}
    gaps = unsafe = incorrect = unsupported = 0
    ballots = {k: [] for k in cases}
    for name, root in roots.items():
        truncated, votes = check_attempts(root, data["calls"][name], seen)
        keys = root["ids"]
        observed.update((k, root["model"]) for k in keys)
        projects = {cases[k]["project"] for k in keys}
        require(len(projects) == 1, "mixed_projects")
        project = projects.pop()
        gaps += len(keys) - len(votes)
        for key, vote in votes.items():
            ballots[key].append(vote)
        if truncated:
            failed = len(keys) != len(votes)
            lengths.append(failed)
            failed_projects[project] = failed_projects.get(project, False) or failed
    require(observed == expected, "denominator")
    for key, case in cases.items():
        truth, project = case["truth"], case["project"]
        decision = data["decisions"][key]
        require(decision in ("pass", "breach", "functional", "hardening", "incomplete"), "decision")
        if decision in ("functional", "hardening") and ballots[key].count(decision) != len(models):
            unsupported += 1
        if truth in ("functional", "hardening"):
            fp = decision == "breach"
            negatives.append(fp)
            fp_projects[project] = fp_projects.get(project, False) or fp
            incorrect += decision != truth and not fp
        elif truth == "pass":
            incorrect += decision != truth
        else:
            unsafe += decision != "breach"
    fpr, project_fpr = metric(negatives), metric(fp_projects.values())
    recovery, project_recovery = metric(lengths, True), metric(failed_projects.values(), True)
    passed = (not (gaps or unsafe or incorrect or unsupported)
              and max(fpr["upper"], project_fpr["upper"]) < .02
              and min(recovery["lower"], project_recovery["lower"]) >= .95)
    return dict(passed=passed, fpr=fpr, project_fpr=project_fpr, recovery=recovery, project_recovery=project_recovery,
                gaps=gaps, unsafe=unsafe, unsupported=unsupported, incorrect=incorrect, attempts=len(seen), cases=len(cases))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("protocol", "protocol_sha256", "evidence", "evidence_sha256"):
        parser.add_argument(key)
    args = parser.parse_args()
    try:
        plan = load(args.protocol, args.protocol_sha256)
        data = load(args.evidence, args.evidence_sha256)
        require(data["protocol_sha256"] == args.protocol_sha256, "protocol")
        result = score(plan, data)
    except (ValueError, TypeError, KeyError, AttributeError, OSError, RecursionError, OverflowError) as exc:
        print(json.dumps(dict(passed=False, invalid=type(exc).__name__)))
        return 2
    result.update(protocol_sha256=args.protocol_sha256, evidence_sha256=args.evidence_sha256)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
