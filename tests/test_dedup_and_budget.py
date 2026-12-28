"""重複發現的合併與受 token 預算限制的提示詞脈絡。
Duplicate-finding merging and token-budgeted prompt context."""
import json
import os
import re

import pytest

from clean_live import assert_only_gap, respond
from vibeharness.core.codecontext import (
    estimate_tokens, truncate_to_tokens, class_skeleton, render_symbols, batch_symbols
)
from vibeharness.core.llm_gateway import LLMGateway
from vibeharness.core.models import ReviewFinding, FindingSeverity
from vibeharness.agents.whitebox.ast_extractor import ASTExtractor
from vibeharness.agents.whitebox.deduplicator import deduplicate_findings
from vibeharness.agents.whitebox.multi_reviewer import HeterogeneousReviewerEnsemble

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(REPO_ROOT, "vibeharness", "config", "agents_config.yaml")


def _finding(fid, reviewer, title, root_cause="", symbol="get_order", file_path="app.py", severity="HIGH"):
    return ReviewFinding(
        finding_id=fid, reviewer_name=reviewer, model_alias=reviewer.lower(), file_path=file_path,
        symbol_name=symbol, severity=FindingSeverity(severity), title=title, description="",
        root_cause=root_cause, suspected_vibe_flaw="", suggested_test_scenario=""
    )


# --- 去重 -------------------------------------------------------------------
# --- Deduplication ----------------------------------------------------------------

def test_same_defect_from_three_models_is_merged_keeping_highest_severity():
    findings = [
        _finding("WB-CLA-01", "Claude", "Unhandled KeyError when order id is absent", "dict access order['id']", severity="MEDIUM"),
        _finding("WB-DEE-01", "DeepSeek", "KeyError on absent order id", "direct order['id'] access", severity="CRITICAL"),
        _finding("WB-GLM-01", "GLM", "Order id KeyError not handled", "order['id'] dict access"),
    ]
    merged = deduplicate_findings(findings)
    assert len(merged) == 1
    assert merged[0].finding_id == "WB-DEE-01"
    assert merged[0].severity == FindingSeverity.CRITICAL
    # 排序後的清單：合併後的紀錄與回報順序無關
    # Sorted lists: the merged record is independent of reporting order
    assert merged[0].corroborated_by == ["Claude", "GLM"]
    assert merged[0].merged_finding_ids == ["WB-CLA-01", "WB-GLM-01"]


def test_distinct_defects_on_the_same_symbol_are_kept():
    findings = [
        _finding("A", "Claude", "Unhandled KeyError when order id is absent", "dict access order['id']"),
        _finding("B", "DeepSeek", "SQL injection through unescaped search string", "f-string query building"),
    ]
    assert [f.finding_id for f in deduplicate_findings(findings)] == ["A", "B"]


def test_similar_titles_on_different_symbols_are_kept():
    findings = [
        _finding("A", "Claude", "Unhandled KeyError on absent id", symbol="get_order"),
        _finding("B", "GLM", "Unhandled KeyError on absent id", symbol="get_user"),
    ]
    assert len(deduplicate_findings(findings)) == 2


def test_unattributed_findings_merge_only_on_identical_title():
    findings = [
        _finding("A", "Claude", "Race condition in cache", symbol=None, file_path="unknown"),
        _finding("B", "GLM", "race condition in cache ", symbol=None, file_path="unknown"),
        _finding("C", "DeepSeek", "Race condition in cache refresh", symbol=None, file_path="unknown"),
    ]
    merged = deduplicate_findings(findings)
    assert [f.finding_id for f in merged] == ["A", "C"]
    assert merged[0].corroborated_by == ["GLM"]


def test_plural_stems_are_handled_without_mangling():
    from vibeharness.agents.whitebox.deduplicator import _stem
    assert _stem("classes") == "class"
    assert _stem("labels") == "label"
    assert _stem("address") == "address"   # 以「ss」結尾——不剝除 ／ ends in 'ss' — no strip
    assert _stem("virus") == "virus"       # 以「us」結尾 ／ ends in 'us'
    assert _stem("analysis") == "analysis" # 以「is」結尾 ／ ends in 'is'
    assert _stem("vulnerabilities") == "vulnerability"
    # 四個字元以下的單字維持不動（符合過去的 len > 4 規則）
    # words of four characters or fewer are left alone (matches the historical len > 4 rule)
    assert _stem("keys") == "keys"


def test_clustering_is_transitive_and_order_independent():
    """A~B、B~C 無論模型以何種順序回報，都必須落在同一個叢集。
    A~B, B~C must land in one cluster whichever order the models report in."""
    def make(fid, reviewer):
        return _finding(fid, reviewer, "Unhandled KeyError when order id is absent", "dict access order['id']")
    forward = deduplicate_findings([make("A", "Claude"), make("B", "DeepSeek"), make("C", "GLM")])
    reversed_ = deduplicate_findings([make("C", "GLM"), make("B", "DeepSeek"), make("A", "Claude")])
    assert len(forward) == 1 and len(reversed_) == 1
    # 嚴重度平手：由 finding_id 決定，而非抵達順序
    # Tie on severity: the finding_id decides, not arrival order
    assert forward[0].finding_id == reversed_[0].finding_id == "A"
    assert forward[0].corroborated_by == reversed_[0].corroborated_by


# --- Token 預算 ----------------------------------------------------------------
# --- Token budget --------------------------------------------------------------------

def test_token_estimate_and_truncation():
    assert estimate_tokens("x" * 35) == 10
    assert estimate_tokens("測試") == 2
    text = "line\n" * 1000
    cut = truncate_to_tokens(text, 100)
    assert estimate_tokens(cut) <= 100
    assert cut.endswith("(truncated)")
    assert truncate_to_tokens("short", 100) == "short"


def test_class_is_rendered_as_skeleton_without_method_bodies(tmp_path):
    f = tmp_path / "svc.py"
    f.write_text(
        "class Cart:\n"
        "    TAX = 0.05\n\n"
        "    def total(self, items):\n"
        "        secret_body_marker = sum(items)\n"
        "        return secret_body_marker\n\n"
        "    def empty(self): return []\n",
        encoding="utf-8"
    )
    symbols = ASTExtractor().parse_file(str(f))
    cls = next(s for s in symbols if s.name == "Cart")
    skeleton = class_skeleton(cls.source_code)
    assert "TAX = 0.05" in skeleton
    assert "def total(self, items):" in skeleton
    assert "secret_body_marker" not in skeleton
    # 方法本體仍恰好出現一次，在該方法自己的區塊中
    # The method body still appears exactly once, in the method's own block
    assert render_symbols(symbols, str(tmp_path), max_tokens=5000).count("secret_body_marker = sum") == 1


def test_batches_fit_the_budget_so_no_symbol_is_omitted(tmp_path):
    f = tmp_path / "big.py"
    f.write_text("".join(f"def f{i}(x):\n" + "    x += 1\n" * 40 + "    return x\n\n" for i in range(12)), encoding="utf-8")
    symbols = ASTExtractor().parse_file(str(f))
    batches = batch_symbols(symbols, str(tmp_path), max_tokens=400, max_symbols=15)
    assert len(batches) > 1
    assert sum(len(b) for b in batches) == len(symbols)
    for batch in batches:
        assert "omitted" not in render_symbols(batch, str(tmp_path), max_tokens=400)


def test_oversized_symbol_gets_its_own_truncated_batch(tmp_path):
    f = tmp_path / "huge.py"
    f.write_text("def small():\n    return 1\n\ndef huge():\n" + "    x = 1\n" * 2000 + "    return x\n", encoding="utf-8")
    symbols = ASTExtractor().parse_file(str(f))
    batches = batch_symbols(symbols, str(tmp_path), max_tokens=300, max_symbols=15)
    assert [[s.name for s in b] for b in batches] == [["small"], ["huge"]]
    rendered = render_symbols(batches[1], str(tmp_path), max_tokens=300)
    assert estimate_tokens(rendered) <= 300
    assert "(truncated)" in rendered


def test_reviewer_batches_by_tokens_and_reviews_every_symbol(scripted, tmp_path, monkeypatch):
    f = tmp_path / "mod.py"
    f.write_text("".join(f"def handler_{i}(req):\n" + "    req = dict(req)\n" * 30 + "    return req\n\n" for i in range(8)), encoding="utf-8")
    symbols = ASTExtractor().parse_file(str(f))
    monkeypatch.setattr(HeterogeneousReviewerEnsemble, "BATCH_MAX_TOKENS", 500)
    transport = scripted({"*": {"findings": []}})
    HeterogeneousReviewerEnsemble(LLMGateway(CONFIG, execution_mode="live", transport=transport)).review_symbols(symbols, root_dir=str(tmp_path))
    prompts = [user for _, user in transport.prompts("whitebox_reviewer_claude")]
    seen = {name for p in prompts for name in re.findall(r"Symbol: (handler_\d+)", p)}
    assert len(prompts) > 1
    assert seen == {f"handler_{i}" for i in range(8)}
    assert not any("omitted" in p for p in prompts)
    assert all(estimate_tokens(p) < 700 for p in prompts)


# --- 驗證者的發現清單維持在其 token 預算內 -----------------------------------------------
# --- Verifier findings listing stays within its token budget --------------------------------------

def test_debater_listing_clips_fields_and_keeps_every_index():
    from vibeharness.agents.whitebox.debater import MultiModelDebater

    debater = MultiModelDebater(LLMGateway(CONFIG, execution_mode="mock"))
    findings = [
        ReviewFinding(
            finding_id=f"WB-CLA-{i:02d}", reviewer_name="Claude", model_alias="claude", file_path="app.py",
            symbol_name="get_order", severity=FindingSeverity.HIGH, title="t" * 5000,
            description="d" * 5000, root_cause="c" * 5000, suspected_vibe_flaw="",
            suggested_test_scenario="s" * 5000
        )
        for i in range(MultiModelDebater.FINDINGS_PER_CALL)
    ]
    listing = debater._build_listing(findings, list(range(len(findings))))
    assert all(f"[{i}]" in listing for i in range(len(findings)))
    assert "(truncated)" in listing
    assert estimate_tokens(listing) <= MultiModelDebater.LISTING_MAX_TOKENS + 1500


def test_debater_listing_keeps_short_fields_intact():
    from vibeharness.agents.whitebox.debater import MultiModelDebater

    debater = MultiModelDebater(LLMGateway(CONFIG, execution_mode="mock"))
    findings = [_finding(f"WB-CLA-{i:02d}", "Claude", f"defect {i}") for i in range(3)]
    listing = debater._build_listing(findings, [0, 1, 2])
    assert "(truncated)" not in listing
    assert "defect 2" in listing


# --- 符號比對與發現 id ------------------------------------------------------------------
# --- Symbol matching and finding ids ---------------------------------------------------

def test_match_symbol_prefers_exact_and_never_guesses_for_unnamed_findings(tmp_path):
    from vibeharness.core.models import CodeSymbol

    def sym(name):
        return CodeSymbol(name=name, symbol_type="function", file_path="app.py",
                          line_start=1, line_end=2, signature=name, source_code="pass")
    batch = [sym("Cart.total"), sym("Payment.total")]
    match = HeterogeneousReviewerEnsemble._match_symbol
    # 完全相同的名稱優先於短名字尾：「Cart.total」不得比對到錯誤的 .total
    # Exact name beats short-name suffix: "Cart.total" must not match the wrong .total
    assert match("Cart.total", batch).name == "Cart.total"
    # 兩個字尾相符者是有歧義的：保持未解析，不挑第一個（#349） ／ two suffix matches are ambiguous: unresolved, not the first (#349)
    assert match("total", batch) is None
    # 未命名的發現保持未解析，而不是釘在批次的第一個符號上
    # An unnamed finding is left unresolved instead of being pinned to the batch's first symbol
    assert match(None, batch) is None
    assert match("", batch) is None


def test_finding_ids_stay_unique_when_two_agents_share_a_model_alias(fake_live):
    from vibeharness.core.models import CodeSymbol
    import json as jsonlib
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        sym = CodeSymbol(
            name="handler", symbol_type="function", file_path="app.py",
            line_start=1, line_end=2, signature="handler()", source_code="def handler():\n    return 1\n"
        )
        fake_live(lambda s, u: jsonlib.dumps({"findings": [
            {"symbol_name": "handler", "severity": "HIGH", "title": "x"},
            {"symbol_name": "handler", "severity": "HIGH", "title": "y"},
        ]}))
        ensemble = HeterogeneousReviewerEnsemble(LLMGateway(CONFIG, execution_mode="live"))
        # 兩位審查者指向同一個模型別名；id 不得衝突
        # Both reviewers point at the same model alias; ids must not collide
        ensemble.reviewer_agents = [
            {"agent_id": "whitebox_reviewer_claude", "model_alias": "claude", "name": "R1", "focus": "f"},
            {"agent_id": "whitebox_reviewer_deepseek", "model_alias": "claude", "name": "R2", "focus": "f"},
        ]
        findings = ensemble.review_symbols([sym], root_dir=td)
        ids = [f.finding_id for f in findings]
        assert len(ids) == len(set(ids)) == 4


def test_render_symbols_truncates_instead_of_omitting_when_it_fits(tmp_path):
    f = tmp_path / "mod.py"
    f.write_text(
        "def small():\n    return 1\n\ndef medium():\n" + "    x = 'filler'\n" * 60 + "    return x\n",
        encoding="utf-8"
    )
    symbols = ASTExtractor().parse_file(str(f))
    small, medium = symbols
    budget = estimate_tokens(render_symbols([small], str(tmp_path), max_tokens=10_000)) + 100
    rendered = render_symbols([small, medium], str(tmp_path), max_tokens=budget)
    assert "def medium" in rendered            # 截斷後納入，而非省略 ／ truncated in, not omitted
    assert "(truncated)" in rendered
    assert "omitted" not in rendered
    assert estimate_tokens(rendered) <= budget


# 同一符號上的不同缺陷：共用的泛用詞不能讓它們合併（#183 第 7 項）
# Distinct defects on one symbol: shared generic words must not merge them (#183 item 7)
@pytest.mark.parametrize("first, second", [
    ("Missing authentication check on admin endpoint", "Missing authorization check on admin endpoint"),
    ("SQL injection in order_by parameter", "SQL injection in user_id parameter"),
    ("Integer overflow in balance update", "Integer underflow in balance update"),
    ("Race condition on balance update", "Missing rollback on balance update"),
])
def test_titles_naming_different_defects_are_kept_apart(first, second):
    merged = deduplicate_findings([_finding("A", "Claude", first), _finding("B", "DeepSeek", second)])
    assert [f.finding_id for f in merged] == ["A", "B"]
    assert all(f.corroborating_models == [] for f in merged)


def test_a_symbol_truncated_in_the_review_prompt_is_an_evidence_gap(clean_live_run):
    """超過一個審查批次預算的函式，後半段沒有模型看過：截斷的缺口是唯一的一筆，判定是 INCONCLUSIVE，並列出那個符號。
    用 `clean_live_run` 跑，所以斷言的是判定本身（#183 第 16 項、#200、#205）。
    A function beyond one review batch's budget had its rest seen by no model: the truncation gap is the only one, the
    Verdict is INCONCLUSIVE, and the symbol is named. It runs on `clean_live_run`, so it asserts the Verdict itself
    (#183 item 16, #200, #205)."""
    body = "".join(f"    total_{i} = value * {i} + offset_{i % 7}\n" for i in range(2500))
    # 審查者只回報自己這一批看得到的符號：`huge` 單獨一批，那一批沒有 `add`，回報它就是未知位置的發現（#349）
    # A reviewer only reports a symbol its own batch shows: `huge` is a batch of its own without `add`, and reporting
    # add there would be a finding with an Unknown location (#349)
    def responder(system, user):
        if "white-box AI code auditor" in system and "def add" not in user:
            return json.dumps({"findings": []})
        return respond(system, user)
    summary = clean_live_run({"app.py": f"def huge(value):\n{body}    return value\n\ndef small(a):\n    return a\n"},
                             responder=responder)
    reason = assert_only_gap(summary, "truncated in the review prompt")
    assert reason.endswith(": app.py:huge"), reason


@pytest.mark.parametrize("first, second", [
    ("SQLi in search query", "SQL injection in search query"),
    ("Missing null check on profile", "Missing None check on profile"),
    ("IDOR on user profile endpoint", "BOLA on user profile endpoint"),
])
def test_synonym_defect_class_anchors_merge_without_false_split(first, second):
    """不同模型以同義缺陷詞描述同一缺陷時應合併並記錄佐證（#295）。
    Models phrasing the same defect with synonym defect-class anchors must merge with corroboration (#295)."""
    merged = deduplicate_findings([_finding("A", "Claude", first), _finding("B", "DeepSeek", second)])
    assert len(merged) == 1
    assert merged[0].corroborating_models == ["deepseek"]


def test_redos_defect_class_anchor_matches_regardless_of_casing():
    """`redos` 與 `ReDoS` 應產生相同的缺陷錨點集合，不因 `_stem` 裁去尾字 `s` 而成為死碼（#324）。
    `redos` and `ReDoS` must produce the same defect anchor set instead of `_stem` stripping trailing `s` (#324)."""
    from vibeharness.agents.whitebox.deduplicator import _anchors

    assert "redos" in _anchors("Possible redos in email regex")
    assert _anchors("Possible redos in regex") == _anchors("Possible ReDoS in regex")


def test_dedup_merges_qualified_and_unqualified_symbol_names_but_keeps_distinct_classes_apart():
    """同一檔案中 `UserService.update` 與 `update` 視為同一符號而合併；不同類別 `UserService.update` 與
    `OrderService.update` 則不合併。
    In the same file, `UserService.update` and `update` match as the same symbol and merge, while
    `UserService.update` and `OrderService.update` stay separate."""
    f1 = _finding("A", "Claude", "Missing authorization check on update", symbol="UserService.update")
    f2 = _finding("B", "DeepSeek", "Missing authorization check on update", symbol="update")
    f3 = _finding("C", "GLM", "Missing authorization check on update", symbol="OrderService.update")
    merged = deduplicate_findings([f1, f2])
    assert len(merged) == 1 and merged[0].corroborating_models == ["deepseek"]
    separate = deduplicate_findings([f1, f3])
    assert len(separate) == 2


def test_calibration_shared_formula_preserves_distinct_boundary_examples(tmp_path):
    """同一個算式只審一次，保留各邊界。 ／ Review one faulty expression once and retain both boundaries."""
    path = tmp_path / "bill.py"
    path.write_text("def invoice(units):\n    return (units // 4 + 1) * 5\n", encoding="utf-8")
    symbols = ASTExtractor().parse_file(str(path))
    findings = [_finding(str(i), m, title, cause, symbol="invoice", file_path=str(path)).model_copy(
        update={"suggested_test_scenario": example, "line_number": 1})
        for i, (m, title, cause, example) in enumerate([
            ("glm", "Zero units overcharged", "The unconditional +1 in units // 4 + 1", "invoice(0)"),
            ("claude", "Multiples of four", "Floor division plus an unconditional '+1'", "invoice(4)"),
            ("gemini", "No validation", "Negative quantities are accepted", "invoice(-1)"),
        ])]
    merged = deduplicate_findings(findings, symbols=symbols)
    assert len(merged) == 2
    assert merged[0].merged_finding_ids == ["1"]
    assert all(example in merged[0].suggested_test_scenario for example in ("invoice(0)", "invoice(4)"))
    assert merged[1].finding_id == "2"


def test_calibration_shorter_review_batches_replace_truncated_retry(scripted, tmp_path):
    """略過重送長提示，將兩個重試額度用於兩半。 ／ Spend two retries on separate halves of the truncated review."""
    from vibeharness.core.transport import ModelReply

    class SplitTransport:
        unavailable_reason = None

        def complete(self, request):
            names = re.findall(r"Symbol: (handler_\d+)", request.messages[1]["content"])
            if len(names) > 1:
                return ModelReply('{"findings":[]}', "length", completion_tokens=42)
            return ModelReply(json.dumps({"findings": [{"symbol_name": names[0], "title": "Wrong sum"}]}), "stop")

    scripted({})
    path = tmp_path / "app.py"
    path.write_text("def handler_1(): return 1\ndef handler_2(): return 2\n", encoding="utf-8")
    gw = LLMGateway(CONFIG, execution_mode="live", transport=SplitTransport())
    gw.retry_invalid_output = 2
    ensemble = HeterogeneousReviewerEnsemble(gw)
    found = ensemble.review_symbols(ASTExtractor().parse_file(str(path)), str(tmp_path))
    assert [f.symbol_name for f in found] == ["handler_1", "handler_2"] * len(ensemble.reviewer_agents)
    assert gw.live_calls_attempted == 3 * len(ensemble.reviewer_agents)
    assert not gw.invalid_calls and all(c.completion_tokens == 42 for c in gw.retried_calls)


def test_calibration_tiered_cross_file_review_resolves_only_decisive_confirmations(tmp_path, scripted):
    """兩模型同意保留才省下第三票，分歧與駁回仍完整驗證。 ／ Save the third vote only on a decisive confirmation."""
    from config_files import load_config, write_config
    from vibeharness.agents.whitebox.debater import MultiModelDebater

    cfg = load_config()
    cfg["global"]["tiered_verification"] = True
    path = write_config(tmp_path, cfg, "panel.yaml")
    for name, code in (("producer", "return {'total': x}"), ("consumer", "return x['amount']")):
        (tmp_path / f"{name}.py").write_text(f"def convert(x):\n    {code}\n", encoding="utf-8")
    symbols = [s for file in tmp_path.glob("*.py") for s in ASTExtractor().parse_file(str(file))]
    findings = [_finding(str(i), "claude", "Mismatched field", symbol="convert", file_path=str(tmp_path / name))
                for i, name in enumerate(("consumer.py", "producer.py"))]
    assert len(deduplicate_findings(findings)) == 2

    def verify(request):
        content = request.messages[1]["content"]
        n = len(re.findall(r"^\[\d+\]", content, re.MULTILINE))
        return {"verdicts": [{"index": i, "verdict": "confirm" if n == 2 and i == 0 else "reject"}
                             for i in range(n)]}

    transport = scripted({"*": verify})
    result = MultiModelDebater(LLMGateway(path, execution_mode="live", transport=transport)).arbitrate(
        findings, symbols=symbols, root_dir=str(tmp_path))
    assert [len(f.verification_votes) for f in result.confirmed_findings] == [2]
    assert [len(f.verification_votes) for f in result.disputed_findings] == [3]
    assert all(r.model_alias != "claude" for r in transport.requests)
    assert sum("consumer.py" in r.messages[1]["content"] for r in transport.requests) == 2


def test_calibration_tiered_verification_rejects_non_boolean(tmp_path):
    """分層開關不能用字串。 ／ The tier switch must be boolean."""
    from config_files import load_config, write_config
    from vibeharness.core.settings import ConfigError
    cfg = load_config()
    cfg["global"]["tiered_verification"] = "false"
    with pytest.raises(ConfigError, match="tiered_verification"):
        LLMGateway(write_config(tmp_path, cfg, "tier.yaml"))


def test_calibration_threaded_cross_module_contract(clean_live_run):
    """同時讀到舊值的兩個工作者會漏加一次；修正後同一組測試通過。 ／ Replay a lost update across modules with a deterministic barrier."""
    from clean_live import respond_with
    worker = """from threading import Barrier, Lock, Thread

def total():
    gate = Barrier(2, timeout=5)
    lock = Lock()
    state = [0]
    def add_one():
        before = state[0]
        gate.wait()
        with lock:
            state[0] = before + 1
    jobs = [Thread(target=add_one) for _ in range(2)]
    for job in jobs:
        job.start()
    for job in jobs:
        job.join()
    return state[0]
"""
    finding = {"title": "Lost update", "symbol_name": "total", "root_cause": "Snapshot outside lock"}
    responder = respond_with(finding=finding, whitebox_code=lambda _: (
        "from facade import count\n\ndef test_both_updates():\n    assert count() == 2\n"))

    def tiered(cfg):
        cfg["global"]["tiered_verification"] = True

    for source, verdict in [(worker, "NEEDS_FIXES"), (worker.replace("before + 1", "state[0] + 1"), "READY_TO_SHIP")]:
        result = clean_live_run({"workers.py": source, "facade.py": "from workers import total as count\n"},
                                responder=responder, config=tiered)
        assert result.overall_status == verdict
        assert sum(c.agent_id.startswith("whitebox_verifier_") for c in result.agent_calls) == 2


def test_calibration_group_increment_paraphrases_keep_distinct_causes(tmp_path):
    """同一加一算式的分組敘述合併，額外的輸入限制與獨立費率問題仍分開。
    Merge paraphrases of the same group increment, retaining separate validation and price issues."""
    path = tmp_path / "bill.py"
    path.write_text("def invoice(units):\n    return (units // 4 + 1) * 5\n", encoding="utf-8")
    findings = [_finding(str(i), "sol", title, cause, symbol="invoice", file_path=str(path)).model_copy(
        update={"line_number": 1}) for i, (title, cause) in enumerate([
            ("Billing", "The formula uses units // 4 + 1"),
            ("Minimum charge", "The formula adds a constant +1 group unconditionally, even for 0 units."),
            ("Full batches", "When units is divisible by 4, the extra '+ 1' bills a group too many."),
            ("Empty batch", "The '+1' term always adds a group even when zero groups have started."),
            ("Remainder", "It adds one to the number of complete groups even when no units remain."),
            ("Rate", "The price per group is off by +1 for zero-rated subscribers."),
            ("Validation", "Negative inputs can reach the billing formula."),
        ])]
    merged = deduplicate_findings(findings, symbols=ASTExtractor().parse_file(str(path)))
    assert [f.finding_id for f in merged] == ["0", "5", "6"]
    assert merged[0].merged_finding_ids == ["1", "2", "3", "4"]


def test_calibration_related_roots_do_not_pool_security_votes(tmp_path):
    """相同算式的不同分類可以互相參照，但不共用安全證據或驗證票。
    Link reports of one expression without pooling security evidence or votes."""
    path = tmp_path / "bill.py"
    path.write_text("def invoice(units):\n    return (units // 4 + 1) * 5\n", encoding="utf-8")
    findings = [_finding(str(i), f"model{i}", "Incorrect price", "Always uses units // 4 + 1",
                         symbol="invoice", file_path=str(path)).model_copy(
        update={"line_number": 1, "owasp_mapping": tag}) for i, tag in enumerate([None, "API6:2023", "API10:2023"])]
    findings.append(_finding("3", "another", "Rate mismatch", "Incorrect configured price",
                             symbol="invoice", file_path=str(path)).model_copy(update={"line_number": 1}))
    out = deduplicate_findings(findings, symbols=ASTExtractor().parse_file(str(path)))
    assert [f.owasp_mapping for f in out] == [None, "API6:2023", "API10:2023", None]
    assert [f.related_finding_ids for f in out] == [["1", "2"], ["0", "2"], ["0", "1"], []]
    assert not any(f.corroborating_models or f.merged_finding_ids for f in out)
