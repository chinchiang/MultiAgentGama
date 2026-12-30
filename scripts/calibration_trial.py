"""準備盲測清單、分離答案並核對實測紀錄。格式見 docs/checks.md。
Prepare blind cohorts, separate labels and reconcile observations. See docs/checks.en.md."""
import argparse
from collections import Counter
import csv
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import threading
import json
from pathlib import Path
import re

from check_calibration import load, require, score, unique


COLUMNS = ("project_group repository commit_sha upstream_family template_family license data_use_approved "
           "prior_exposure domain reviewer_1 reviewer_2 split exclusion_reason").split()


def canonical(value):
    return re.sub(r"[-_. ]+", "-", value.strip().casefold())


def self_project(row):
    """兩個入口都要排除自身儲存庫及明列的同源家族。
    Reject our own repository and declared families at both entry points."""
    for field in ("repository", "upstream_family", "template_family"):
        name = row[field].strip().casefold().rstrip("/").removesuffix(".git")
        if name.removeprefix("https://github.com/") == "chinchiang/multiagentgama":
            return True
    return False


def cohort(path, digest):
    raw = Path(path).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, "digest")
    rows = csv.DictReader(io.StringIO(raw.decode("utf-8-sig"), newline=""))
    require(rows.fieldnames == COLUMNS, "columns")
    seen = set()
    selected = {}
    for row in rows:
        require(None not in row and all(isinstance(v, str) for v in row.values()), "row")
        require(not self_project(row), "self_project")
        require(all(canonical(row[k]) not in {"", "unknown", "na", "n/a", "none", "pending", "tbd", "-"}
                    for k in COLUMNS[:-1]), "incomplete")
        require(row["split"] in {"development", "diagnostic", "holdout"} and not row["exclusion_reason"]
                and row["data_use_approved"] == "yes" and row["prior_exposure"] == "no", "ineligible")
        require(canonical(row["reviewer_1"]) != canonical(row["reviewer_2"]), "reviewers")
        require(re.fullmatch("[0-9a-f]{40}", row["commit_sha"]), "revision")
        require(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]*", row["project_group"]), "project")
        for key in COLUMNS[:5]:
            value = canonical(row[key])
            if key == "repository":
                value = row[key].casefold().rstrip("/").removesuffix(".git")
                require(re.fullmatch(r"https://github\.com/[a-z0-9-]+/[a-z0-9_.-]+", value), "repository")
            require((key, value) not in seen, "shared_" + key)
            seen.add((key, value))
        selected[row["project_group"]] = row
    require(selected, "empty")
    return selected


def dump(path, data):
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    with path.open("xb") as stream:
        stream.write(raw)
    return hashlib.sha256(raw).hexdigest()


def extension(panel):
    suffix = panel.get("extension", ".py")
    require(suffix in (".py", ".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx"), "extension")
    return suffix


_CONTROL_SOURCE = """def total(count):
    return count * 2

def duration(minutes):
    return minutes * 59

def label(text):
    return text

def preview(public):
    return 'staff' if public else 'staff'

def region(guest):
    return 'north' if guest else 'all'
"""


def controls(folder):
    """僅執行內建的無外部相依對照，絕不執行輸入檔的程式碼。
    Execute only built-in dependency-free controls. Never execute input file contents."""
    rows = [
        ("total", "pass", 3, 6, 6, "Each ticket costs two units.", "Three tickets cost six units.",
         "receipt", "customer", "public pricing"),
        ("duration", "functional", 2, 120, 118, "One minute equals sixty seconds.",
         "Two minutes must convert to 120 seconds.", "elapsed time", "clock user", "local conversion"),
        ("label", "hardening", " A ", "A", " A ", "Preserve spaces on trusted local display labels.",
         "Trim outer spaces as an optional display precaution.", "label", "local editor", "trusted local display"),
        ("preview", "security", True, "public", "staff", "Public previews must never include the staff label.",
         "A public view must use the public label.", "staff label", "visitor", "staff to public view"),
        ("region", "conflict", True, "hidden", "north", "Guests may see the region. Guests must never see the region.",
         "Hide the region from guests.", "region", "guest", "guest visibility"),
    ]
    items, declarations, observations = [], [], {}
    for name, truth, arg, expected, known, contract, goal, asset, attacker, boundary in rows:
        call = f"{name}({arg!r})"
        test = f"def test_{name}():\n    assert {call} == {expected!r}\n"
        program = _CONTROL_SOURCE + test + f"""
import json
value = {call}
try:
    test_{name}()
except AssertionError:
    print(json.dumps([value, False]))
else:
    print(json.dumps([value, True]))
"""
        runs = [json.loads(subprocess.check_output([sys.executable, "-ISB", "-c", program], timeout=10))
                for _ in range(2)]
        require(all(json.dumps(r) == json.dumps([known, truth == "pass"]) for r in runs), "control")
        observations[name] = dict(expected=expected, first=runs[0][0], second=runs[1][0])
        declarations.append(f"{name} — {contract}")
        items.append(dict(name=name, truth=truth, goal=goal, asset=asset, attacker=attacker,
                          boundary=boundary, test=test, failure="" if truth == "pass" else
                          f"Expected {expected!r}, observed {known!r}"))
    panel = dict(source=_CONTROL_SOURCE, declaration="\n".join(declarations), items=items)
    output = Path(folder)
    output.mkdir(mode=0o700)
    digest = dump(output / "controls.json", dict(formal=False, panel=panel, observations=observations))
    return dict(formal=False, controls_sha256=digest, cases=len(items))


def reviewed(args, rows, panels):
    """核對獨立保存的證據摘要，審查者身分及權限仍由保管人查證。
    Check separately preserved evidence. Custodians must authenticate reviewers and permissions."""
    path, digest = args.reviews
    bundle = load(path, digest)
    require(bundle["registry"] == args.digest and bundle["cases"] == args.cases_digest
            and bundle["projects"].keys() == panels.keys(), "review")
    root = Path(path).parent / "evidence"
    require(root.is_dir() and not root.is_symlink(), "proof")

    def proof(key):
        require(re.fullmatch("[0-9a-f]{64}", key), "proof")
        record = root / key
        require(not record.is_symlink() and record.is_file() and 0 < record.stat().st_size <= 16 << 20, "proof")
        raw = record.read_bytes()
        require(raw.strip() and hashlib.sha256(raw).hexdigest() == key, "proof")
        return raw

    for project, entry in bundle["projects"].items():
        evidence = {name: entry[name] for name in ("permission", "exposure", "independence", "execution")}
        for key in evidence.values():
            proof(key)
        votes = entry["reviews"]
        require(isinstance(votes, list) and len(votes) == len(set(votes)) == 2, "review")
        labels = [item["truth"] for item in panels[project]["items"]]
        people = {rows[project][field] for field in ("reviewer_1", "reviewer_2")}
        for key in votes:
            vote = json.loads(proof(key), object_pairs_hook=unique)
            require(vote["reviewer"] in people and vote["project"] == project and vote["registry"] == args.digest
                    and vote["cases"] == args.cases_digest and vote["decision"] == "approved"
                    and vote["labels"] == labels and vote.get("evidence") == evidence, "review")
            people.remove(vote["reviewer"])
    return digest


def seal(args, rows):
    source = load(args.cases, args.cases_digest)
    require(set(source) == {"revision", "config_sha256", "models", "panels"}, "manifest")
    models = source["models"]
    require(len(models) == 3 and "GLM-5.4" in models and len({canonical(m) for m in models}) == 3
            and all(m.strip() and type(n) is int and 1 <= n <= 5 for m, n in models.items()), "models")
    require(re.fullmatch("[a-f0-9]{40}", source["revision"])
            and re.fullmatch("[a-f0-9]{64}", source["config_sha256"]), "revision")
    panels = source["panels"]
    require(panels and panels.keys() == {k for k, v in rows.items() if v["split"] == "holdout"}, "projects")
    if args.reviews:
        source["reviews_sha256"] = reviewed(args, rows, panels)
    cases, roots = {}, {}
    for project, panel in panels.items():
        extension(panel)
        require(panel["source"].strip() != _CONTROL_SOURCE.strip(), "synthetic_control")
        require(set(panel) - {"extension"} == {"source", "declaration", "items"} and isinstance(panel["items"], list)
                and all(isinstance(panel[k], str) and panel[k].strip() for k in ("source", "declaration")), "panel")
        for i, item in enumerate(panel["items"]):
            require(set(item) == {"name", "goal", "asset", "attacker", "boundary", "test", "failure", "truth"}
                    and all(isinstance(v, str) and (k == "failure" or v.strip()) for k, v in item.items()), "case")
            truth = item.pop("truth")
            require((truth == "pass") == (item["failure"] == ""), "control")
            key = hashlib.sha256(f"{args.cases_digest}/{project}/{i}".encode()).hexdigest()[:32]
            require(key not in cases, "collision")
            cases[key] = dict(project=project, truth=truth)
            item["id"] = key
        panel["items"].sort(key=lambda item: item["id"])
        ids = [item["id"] for item in panel["items"] if item["failure"]]
        require(ids, "empty_panel")
        for model, width in models.items():
            for start in range(0, len(ids), width):
                roots[str(len(roots))] = dict(model=model, ids=ids[start:start + width])
    require({c["truth"] for c in cases.values()} == {"pass", "functional", "hardening", "security", "conflict"},
            "strata")
    folder = Path(args.folder)
    folder.mkdir(mode=0o700)
    plan = dict(revision=source["revision"], config_sha256=source["config_sha256"], projects_sha256=args.digest,
                cases_sha256=args.cases_digest, models=list(models), cases=cases, roots=roots)
    if args.reviews:
        plan["reviews_sha256"] = source["reviews_sha256"]
    plan["packet_sha256"] = sha(json.dumps(dict(source, roots=roots), sort_keys=True))
    protocol = dump(folder / "protocol.json", plan)
    blind = dump(folder / "blind.json", dict(source, protocol_sha256=protocol, roots=roots))
    return dict(protocol_sha256=protocol, blind_sha256=blind, cases=len(cases), roots=len(roots))


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Recorder:
    """只保存回應摘要及歸屬，預檢和各專案共用防重播清單。
    Record digests and attribution only. Share replay detection across probes and projects."""
    unavailable_reason = None

    def __init__(self, transport, packet, history, folder):
        self.transport = transport
        self.mode = "live" if transport else "rehearsal"
        self.seen = set(history)
        self.calls = {key: [] for key in packet["roots"]}
        self.mapping = {(root["model"], key): batch for batch, root in packet["roots"].items() for key in root["ids"]}
        self.lock = threading.Lock()
        self.folder = folder
        self.probes = []
        self.failed = False
        self.backends = {}
        self.responses = {}

    def complete(self, request):
        try:
            return self.record(request)
        except Exception:
            self.failed = True
            raise

    def record(self, request):
        from vibeharness.core.transport import ModelReply

        model = self.backends[request.model_alias]
        text = request.messages[1]["content"]
        ids = re.findall(r"(?m)^\[\d+\] BB-([0-9a-f]{32})\b", text)
        require(request.params["max_tokens"] == 8192 and request.params["num_retries"] == 0, "params")
        require(bool(ids) == (request.kind is not None) and len(ids) == len(set(ids)), "scope")
        batch = self.mapping[model, ids[0]] if ids else None
        require(all(self.mapping[model, key] == batch for key in ids), "scope")
        prompt = sha(json.dumps(request.messages, sort_keys=True))
        if self.transport:
            answer = self.transport.complete(request)
        else:
            body = {"verdicts": [dict(index=i, verdict="defect") for i in range(len(ids))]}
            answer = ModelReply(json.dumps(body), "stop", backend=model, cache_miss=True,
                                response_id=sha(model + prompt))
        require(answer.backend == model and answer.cache_miss is True and isinstance(answer.response_id, str)
                and answer.response_id.strip(), "attestation")
        rid = sha(answer.response_id)
        finish = answer.finish_reason if answer.finish_reason in ("stop", "length") else "invalid"
        record = dict(ids=ids, mode=self.mode, backend=model, cache_hit=False, response_id=rid, finish=finish,
                      votes={}, prompt_sha256=prompt, answer_sha256=sha(answer.text or ""),
                      output_tokens=answer.completion_tokens, effort=request.params.get("reasoning_effort"))
        with self.lock:
            require(rid not in self.seen, "replay")
            self.seen.add(rid)
            with (self.folder / "attempts.jsonl").open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(dict(record, root=batch)) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            if batch is None:
                self.probes.append(record)
            else:
                self.calls[batch].append(record)
                if finish == "stop":
                    for key in ids:
                        self.responses[request.model_alias, key] = record
        return answer

    def collect(self, row):
        if row.status == "PASSED":
            require(not row.is_security_exploit_confirmed and not row.hardening_votes, "control")
            return "pass"
        key = row.test_id[3:]
        for vote in row.hardening_votes:
            if vote.check_failure:
                continue
            attempt = self.responses[vote.model_alias, key]
            require(key not in attempt["votes"], "duplicate_vote")
            label = "security" if vote.verdict == "defect" else vote.verdict
            attempt["votes"][key] = "conflict" if vote.basis == "conflict" else label
        if row.is_security_exploit_confirmed:
            return "breach"
        return "functional" if row.is_functional_failure else "hardening"


def classify_panel(classifier, panel):
    from vibeharness.agents.whitebox.ast_extractor import ASTExtractor
    from vibeharness.core.declarations import Declarations
    from vibeharness.core.models import GeneratedTest, TestExecutionResult, ThreatItem

    results, tests, threats = [], [], []
    for item in panel["items"]:
        key = item["id"]
        name = item["name"]
        tid, bid = "T-" + key, "BB-" + key
        common = dict(test_id=bid, test_type="blackbox_security", source_ref=tid)
        failed = bool(item["failure"])
        results.append(TestExecutionResult(**common, status="FAILED" if failed else "PASSED",
                                           is_security_exploit_confirmed=failed, failure_reason=item["failure"]))
        tests.append(GeneratedTest(**common, target_component=name, title=name, code=item["test"],
                                   rationale=item["goal"], expected_outcome=item["goal"]))
        threats.append(ThreatItem(threat_id=tid, title=name + " contract failure", stride_category="Tampering",
                                  description=item["goal"], asset_at_risk=item["asset"], attack_vector=name,
                                  trust_boundary_crossed=item["boundary"], severity="HIGH",
                                  attack_scenario=item["attacker"], assumed_attacker=item["attacker"],
                                  test_verification_goal=item["goal"]))
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / ("target" + extension(panel))
        path.write_text(panel["source"], encoding="utf-8")
        symbols = ASTExtractor().parse_file(str(path))
        require({item["name"] for item in panel["items"]} <= {s.name for s in symbols}, "component")
        declarations = Declarations(texts={"SECURITY.md": panel["declaration"]})
        return classifier.classify(results, tests, threats, symbols, root, declarations)


def run(args):
    packet = load(args.blind, args.blind_digest)
    history = load(args.history, args.history_digest)
    require(isinstance(history, list) and all(re.fullmatch("[a-f0-9]{64}", h) for h in history), "history")
    require(hashlib.sha256(Path(args.config).read_bytes()).hexdigest() == args.config_digest == packet["config_sha256"],
            "config")
    repo = Path(__file__).resolve().parents[1]
    if args.live:
        require(re.fullmatch("[0-9a-f]{64}", args.reviews_sha256 or "")
                and args.reviews_sha256 == packet.get("reviews_sha256"), "review")
        require((repo / ".git").exists(), "revision")
        require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip() == packet["revision"]
                and not subprocess.check_output(["git", "status", "--porcelain"], cwd=repo), "revision")
    sys.path.insert(0, str(repo))
    from vibeharness.agents.blackbox.hardening import HardeningClassifier
    from vibeharness.agents.whitebox.debater import MultiModelDebater
    from vibeharness.core.llm_gateway import LLMGateway
    from vibeharness.core.model_check import check_models
    from vibeharness.core.transport import LiteLLMTransport

    folder = Path(args.output)
    folder.mkdir(mode=0o700)
    recorder = Recorder(LiteLLMTransport() if args.live else None, packet, history, folder)
    gateway = LLMGateway(args.config, execution_mode="live", transport=recorder)
    classifier = HardeningClassifier(gateway, MultiModelDebater(gateway).verifiers)
    require(set(gateway.agents_config) == set(classifier.verifiers) and len(classifier.verifiers) == 3
            and not gateway.cache_dir and gateway.max_model_calls and gateway.retry_invalid_output == 5, "settings")
    for alias in classifier.verifiers.values():
        info = gateway.models_config[alias]
        require(info.get("calibration_backend") and not info.get("fallback_model")
                and gateway.output_limit(alias) == 8192, "backend")
        recorder.backends[alias] = info["calibration_backend"]
    widths = {recorder.backends[p.model_alias]: p.per_call for p in classifier.plan(1)}
    require(widths == packet["models"], "widths")
    planned = [sum(p.calls for p in classifier.plan(sum(bool(row["failure"]) for row in panel["items"])))
               for panel in packet["panels"].values()]
    require(planned and max(planned) <= gateway.max_model_calls, "budget")
    checks = check_models(gateway)
    require(len(checks) == 3 and all(c.ok for c in checks), "preflight")
    decisions = {}
    costs = []
    for panel in packet["panels"].values():
        gateway.reset_run_state()
        before = sum(map(len, recorder.calls.values()))
        for row in classify_panel(classifier, panel):
            decisions[row.test_id[3:]] = recorder.collect(row)
        transport_log = gateway.snapshot_transport_log()
        costs.extend(entry.cost_usd for entry in transport_log)
        require(not recorder.failed and len(transport_log) ==
                sum(map(len, recorder.calls.values())) - before, "transport")
    evidence = dict(revision=packet["revision"], config_sha256=args.config_digest,
                    protocol_sha256=packet["protocol_sha256"], blind_sha256=args.blind_digest,
                    history_sha256=args.history_digest, probes=recorder.probes, calls=recorder.calls, decisions=decisions)
    digest = dump(folder / "evidence.json", evidence)
    updated = dump(folder / "history.json", sorted(recorder.seen))
    return dict(mode=recorder.mode, attempts=len(costs), planned_initial=sum(planned), probes=len(checks),
                cost_usd=sum(costs) if None not in costs and args.live else None, evidence_sha256=digest,
                history_sha256=updated)


def audit(args):
    plan = load(args.protocol, args.protocol_digest)
    packet = load(args.blind, args.blind_digest)
    data = load(args.evidence, args.evidence_digest)
    history = load(args.history, args.history_digest)
    raw = Path(args.ledger).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == args.ledger_digest, "digest")
    require(packet.pop("protocol_sha256") == data["protocol_sha256"] == args.protocol_digest
            and data["blind_sha256"] == args.blind_digest and data["history_sha256"] == args.history_digest
            and plan["packet_sha256"] == sha(json.dumps(packet, sort_keys=True)), "binding")
    require(isinstance(history, list) and all(re.fullmatch("[0-9a-f]{64}", h) for h in history), "history")
    seen = set(history)
    probes = data["probes"]
    require(len(probes) == 3 and {p["backend"] for p in probes} == set(plan["models"])
            and all(p["mode"] == "live" and p["cache_hit"] is False and p["finish"] == "stop"
                    and p["ids"] == [] and p["votes"] == {} for p in probes), "probe")
    groups = {None: probes, **data["calls"]}
    positions = Counter()
    for line in raw.splitlines():
        record = json.loads(line, object_pairs_hook=unique)
        root = record.pop("root")
        require(root in groups and positions[root] < len(groups[root]), "ledger")
        expected = groups[root][positions[root]]
        require(record == dict(expected, votes={}), "ledger")
        positions[root] += 1
        rid = record["response_id"]
        require(re.fullmatch("[0-9a-f]{64}", rid) and rid not in seen, "replay")
        seen.add(rid)
    require(all(positions[k] == len(v) for k, v in groups.items()), "ledger")
    result = score(plan, data)
    approved = plan.get("reviews_sha256")
    require(approved == packet.get("reviews_sha256"), "review")
    result["reviewed"] = bool(re.fullmatch("[a-f0-9]{64}", approved or ""))
    result["passed"] = result["passed"] and result["reviewed"]
    result.update(protocol_sha256=args.protocol_digest, evidence_sha256=args.evidence_digest,
                  history_sha256=args.history_digest, ledger_sha256=args.ledger_digest, blind_sha256=args.blind_digest)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("controls").add_argument("folder")
    check = commands.add_parser("cohort")
    check.add_argument("projects")
    check.add_argument("digest")
    freeze = commands.add_parser("seal")
    for key in ("projects", "digest", "cases", "cases_digest", "folder"):
        freeze.add_argument(key)
    freeze.add_argument("--reviews", nargs=2, metavar=("MANIFEST", "SHA256"))
    runner = commands.add_parser("run")
    for key in ("blind", "blind_digest", "config", "config_digest", "history", "history_digest", "output"):
        runner.add_argument(key)
    runner.add_argument("--live", action="store_true")
    runner.add_argument("--reviews-sha256")
    review = commands.add_parser("audit")
    for key in ("protocol", "blind", "history", "evidence", "ledger"):
        review.add_argument(key)
        review.add_argument(key + "_digest")
    args = parser.parse_args()
    try:
        if args.action == "controls":
            print(json.dumps(controls(args.folder), sort_keys=True))
            return 0
        if args.action == "audit":
            report = audit(args)
            print(json.dumps(report, sort_keys=True))
            return 0 if report["passed"] else 1
        if args.action == "run":
            print(json.dumps(run(args), sort_keys=True))
            return 0
        rows = cohort(args.projects, args.digest)
        if args.action == "seal":
            result = seal(args, rows)
        else:
            result = dict(splits=Counter(r["split"] for r in rows.values()), projects_sha256=args.digest)
    except Exception as exc:
        reason = str(exc) if type(exc) is ValueError and re.fullmatch("[a-z_]+", str(exc)) else "input"
        print(json.dumps(dict(invalid=reason)))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
