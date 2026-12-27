"""--estimate：不呼叫模型即可得知預期的模型呼叫次數與 token 數。
--estimate: expected model calls and tokens without calling a model."""
import json
import math
import os
import sys

import pytest

from config_files import load_config, write_config
from vibeharness.core.estimate import estimate_lines, estimate_run
from vibeharness.core.models import CallKind
from vibeharness.core.harness import VibeHarnessCommander
from vibeharness.core.llm_gateway import ConfigError, LLMGateway

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(REPO_ROOT, "vibeharness", "config", "agents_config.yaml")
EXAMPLES = os.path.join(REPO_ROOT, "examples")


def _config(tmp_path, global_overrides=None, model_overrides=None):
    cfg = load_config()
    cfg["global"].update(global_overrides or {})
    for alias, extra in (model_overrides or {}).items():
        cfg["models"][alias] = dict(cfg["models"][alias], **extra)
    return write_config(tmp_path, cfg)


def test_a_mock_run_makes_exactly_the_exact_figures(tmp_path):
    """審查者與威脅建模器的呼叫次數在執行前就已知：mock 執行必須恰好呼叫這麼多次。
    Reviewer and threat-modeler calls are known before the run: the mock run must make exactly that many."""
    commander = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    est = estimate_run(commander, EXAMPLES)
    assert est.symbols == 3 and est.files_analyzed == 1 and est.whitebox_batches == 1 and est.threat_batches == 1
    reviewers = [c for c in est.by_agent if c.agent.startswith("whitebox_reviewer_")]
    assert len(reviewers) == 4 and all(c.calls_exact == 1 for c in reviewers)
    modeler = next(c for c in est.by_agent if c.agent == "blackbox_threat_modeler")
    assert modeler.calls_exact == 1 and est.calls_exact == 5
    assert not commander.gateway.call_log  # 沒有任何呼叫 ／ nothing was called

    run = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    run.run_full_pipeline(target_dir=EXAMPLES, output_report_path=str(tmp_path / "r.md"))
    actual = {}
    for rec in run.gateway.call_log:
        actual[rec.agent_id] = actual.get(rec.agent_id, 0) + 1
    for c in reviewers + [modeler]:
        assert actual.get(c.agent, 0) == c.calls_exact, c.agent


def test_a_re_ask_spends_a_call_above_the_exact_figure_and_within_the_maximum(scripted, tmp_path):
    """精確值不含重問（#271）：威脅建模的第一個回答無法使用而被重問時，live 執行花的呼叫比精確值多一次，仍在最大值之內。
    Exact figures leave re-asks out (#271): when the threat modeler's first answer is unusable and is re-asked, a live
    run spends one call more than the exact figure, still within the maximum."""
    from vibeharness.agents.blackbox import threat_modeler
    threat = {"threat_id": "T1", "stride_category": "Tampering", "title": "t"}
    answers = [{"threats": "not a list", "entrypoints": []}, {"threats": [threat], "entrypoints": []}]
    transport = scripted({threat_modeler.AGENT_ID: lambda request: answers.pop(0)})
    commander = VibeHarnessCommander(config_path=_config(tmp_path, {"retry_invalid_output": 1}), execution_mode="live",
                                     transport=transport)
    est = estimate_run(commander, EXAMPLES)
    row = next(c for c in est.by_agent if c.agent == threat_modeler.AGENT_ID)
    assert (row.calls_exact, row.calls_max) == (1, 2), row  # 前提：一批，允許重問一次 ／ premise: one batch, one re-ask allowed
    symbols, _ = commander.select_symbols(EXAMPLES)
    commander.threat_modeler.model_system("desc", ["/api"], symbols=symbols, root_dir=commander.work_dir_for(EXAMPLES))
    modes = [r.mode for r in commander.gateway.call_log if r.agent_id == threat_modeler.AGENT_ID]
    # 前提：第一次真的被判定無法使用並重問，第二次是可用的輸出 ／ premise: the first was really re-asked, the second usable
    assert modes == ["retried", "live"] and not answers, modes
    assert len(modes) == row.calls_exact + 1 <= row.calls_max


def test_the_closing_line_says_exact_figures_leave_re_asks_out():
    """結尾那一行不說精確值等於實際花費（#271）：精確值是重問之前的呼叫數，回應快取與 max_model_calls 只會讓它變少。
    The closing line no longer says exact figures equal what the run spends (#271): they are the calls before any
    re-ask, which the response cache and max_model_calls can only lower."""
    commander = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    last = estimate_lines(estimate_run(commander, EXAMPLES))[-1]
    assert last.endswith(" ／ No model was called. Typical/max figures are scenarios; exact figures are Phase 2 and "
                         "Phase 4's model calls before any re-ask, which the response cache and max_model_calls can "
                         "only lower."), last


def test_scenario_figures_scale_with_assumptions_and_retries(tmp_path):
    commander = VibeHarnessCommander(config_path=_config(tmp_path, {"retry_invalid_output": 0}), execution_mode="mock")
    base = estimate_run(commander, EXAMPLES, findings_per_batch=3)
    more = estimate_run(commander, EXAMPLES, findings_per_batch=30)
    assert more.calls_typical > base.calls_typical and more.calls_exact == base.calls_exact
    gen = next(c for c in base.by_agent if c.agent == "whitebox_test_generator")
    assert gen.calls_exact is None and gen.calls_typical > 0  # 只有情境估算的代理 ／ scenario-only agent
    synth = next(c for c in base.by_agent if c.agent == "blackbox_test_synthesizer")
    assert synth.calls_exact is None and synth.calls_typical == 6  # 4 個威脅 + ceil(4 * 0.3) = 2 次修復 ／ 4 threats + 2 heals
    assert "+ heals (typical 2, max 1 per test)" in synth.basis
    retried = VibeHarnessCommander(config_path=_config(tmp_path, {"retry_invalid_output": 2}), execution_mode="mock")
    assert estimate_run(retried, EXAMPLES).calls_max > base.calls_max
    capped = VibeHarnessCommander(config_path=_config(tmp_path, {"max_model_calls": 3}), execution_mode="mock")
    est = estimate_run(capped, EXAMPLES)
    assert any("max_model_calls=3 is below" in w for w in est.warnings)
    assert est.calls_typical >= est.calls_exact and est.calls_max >= est.calls_typical


def test_verifier_calls_have_no_float_error(tmp_path):
    """3 個審查者 × 25 批 × 3 個發現 × 0.8 = 180 筆發現；驗證者只裁決其他兩個模型的 120 筆，每次 15 筆 = 8 次呼叫。
    以 distinct × (1 - 自家份額) 計算時浮點誤差得到 120.00000000000001，多算成 9 次。
    3 reviewers × 25 batches × 3 findings × 0.8 = 180 findings; a verifier rules on the other two models' 120 only,
    15 per call = 8 calls. Computed as distinct × (1 - own share), float error gave 120.00000000000001 and so 9."""
    cfg = load_config()
    del cfg["agents"]["whitebox_reviewer_gemini"]
    config = write_config(tmp_path, cfg)
    target = tmp_path / "target"
    target.mkdir()
    (target / "w.py").write_text("".join(f"def w_{i}(x):\n    return x + {i}\n\n" for i in range(15 * 25)), encoding="utf-8")
    est = estimate_run(VibeHarnessCommander(config_path=config, execution_mode="mock"), str(target))
    assert est.whitebox_batches == 25
    # 同一批驗證者也有強化建議分類的列（#234），以列的呼叫種類分開（#246） ／ The same verifiers also have Hardening
    # classification rows (#234), told apart by the row's call kinds (#246)
    verifiers = {c.model_alias: c.calls_typical for c in est.by_agent if c.kinds == {CallKind.VERIFIER}}
    assert verifiers == {"claude": 8, "deepseek": 8, "glm": 8, "gemini": 12}


def test_prices_turn_tokens_into_cost_and_are_validated(tmp_path):
    cfg = _config(tmp_path, model_overrides={
        "claude": {"price_per_million_input": 3.0, "price_per_million_output": 15.0},
        "deepseek": {"price_per_million_input": 0.5, "price_per_million_output": 1.5},
    })
    est = estimate_run(VibeHarnessCommander(config_path=cfg, execution_mode="mock"), EXAMPLES)
    assert est.estimated_cost_usd is not None and est.estimated_cost_usd > 0
    assert "cost_usd" in est.by_model["claude"] and "cost_usd" not in est.by_model["glm"]
    assert any("No price configured for model alias 'glm'" in w for w in est.warnings)
    lines = estimate_lines(est)
    assert any("Estimated cost" in line for line in lines) and any("No model was called" in line for line in lines)
    with pytest.raises(ConfigError, match="price_per_million_input"):
        LLMGateway(_config(tmp_path, model_overrides={"glm": {"price_per_million_input": "cheap"}}), execution_mode="mock")


def test_estimate_honours_file_selection(tmp_path):
    for name in ("a.py", "b.py"):
        (tmp_path / name).write_text("def f(x):\n    return x\n")
    commander = VibeHarnessCommander(config_path=_config(tmp_path, global_overrides={"exclude": ["b.py"]}),
                                     execution_mode="mock")
    est = estimate_run(commander, str(tmp_path))
    assert est.files_analyzed == 1 and est.symbols == 1
    assert any("File selection applied: exclude=b.py" in w for w in est.warnings)
    empty = tmp_path / "empty"
    empty.mkdir()
    est = estimate_run(VibeHarnessCommander(config_path=CONFIG, execution_mode="mock"), str(empty))
    assert est.calls_exact == 1  # 一個沒有程式碼的威脅建模批次 ／ one code-less threat-model batch
    assert any("No analyzable symbols" in w for w in est.warnings)


def test_cli_estimate_calls_no_model_and_exits_zero(monkeypatch, tmp_path, capsys):
    from vibeharness import cli
    called = []
    monkeypatch.setattr(cli.VibeHarnessCommander, "run_full_pipeline", lambda self, **kw: called.append(1))
    monkeypatch.setattr(sys, "argv", ["vibeharness", "-t", EXAMPLES, "-m", "live", "--estimate", "-o", str(tmp_path / "r.md")])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 0 and not called
    out = capsys.readouterr().out
    assert "Model calls: " in out and "exact 5 + scenario" in out and "No model was called" in out
    monkeypatch.setattr(sys, "argv", ["vibeharness", "-t", EXAMPLES, "-m", "mock", "--estimate", "--format", "json", "-o", str(tmp_path / "e.json")])
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 0
    payload = json.loads((tmp_path / "e.json").read_text(encoding="utf-8"))
    assert payload["calls_exact"] == 5 and payload["by_agent"][0]["agent"] == "whitebox_reviewer_claude"
    # 列的呼叫種類只在內部使用（#246），不寫進 JSON ／ A row's call kinds are internal (#246), not written to the JSON
    assert all("kinds" not in row for row in payload["by_agent"]), payload["by_agent"][0]


def test_the_estimate_lists_the_hardening_classification_calls():
    """--estimate（#234）：每位強化建議分類的驗證者一列情境呼叫；內建設定有 2 位可問的驗證者，所以失敗數算進底線上的
    （#431），依據欄寫出這件事；`estimate_lines` 印出這幾列。
    --estimate (#234): one scenario row per Hardening classification verifier; the bundled config has 2 verifiers to
    ask, so the failures include those on the floor (#431), as the basis says; `estimate_lines` prints the rows."""
    from vibeharness.agents.blackbox.hardening import HardeningClassifier

    commander = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    est = estimate_run(commander, EXAMPLES)
    assert (est.assumptions.get("failed_share"), est.assumptions.get("off_floor_share")) == (0.3, 0.5), est.assumptions
    rows = [c for c in est.by_agent if c.kinds == {CallKind.HARDENING}]
    verifiers = HardeningClassifier(commander.gateway, commander.debater.verifiers).verifiers
    assert sorted((c.agent, c.model_alias) for c in rows) == sorted(verifiers.items()), [c.agent for c in est.by_agent]
    assert all(c.calls_exact is None and c.calls_typical == 1 and "the floor included" in c.basis for c in rows), rows
    printed = "\n".join(estimate_lines(est))
    assert printed.count("Hardening classification") == len(rows)


def test_the_classified_failures_include_the_floor_with_two_verifiers_and_leave_it_out_with_one(tmp_path):
    """--estimate（#234、#431）：可問的驗證者至少 2 位時，底線上的失敗也送去分類，失敗數是威脅數 × failed_share，
    off_floor_share 不影響它；只剩 1 位時底線上的不送，失敗數是威脅數 × failed_share × off_floor_share。
    --estimate (#234, #431): with at least 2 verifiers to ask, failures on the floor are classified too, so the count
    is threats × failed_share and off_floor_share does not change it; with only 1 the floor is left out, and the
    count is threats × failed_share × off_floor_share."""
    from config_files import load_config, write_config

    commander = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")
    cfg = load_config()
    del cfg["agents"]["whitebox_verifier_gemini"]
    one = VibeHarnessCommander(config_path=write_config(tmp_path, cfg), execution_mode="mock")

    def stated(commander=commander, **shares):
        est = estimate_run(commander, EXAMPLES, **shares)
        threats = math.ceil(est.assumptions["threats_per_batch"] * est.threat_batches)
        bases = {c.basis for c in est.by_agent if c.kinds == {CallKind.HARDENING}}
        assert len(bases) == 1, bases
        return threats, bases.pop()

    threats, basis = stated()
    assert f"~{threats * 0.3:.1f} failure(s), the floor included" in basis, f"the floor is left out: {basis}"
    _, same = stated(off_floor_share=0.1)
    assert same == basis
    _, everything = stated(failed_share=1.0)
    assert f"~{threats:.1f} failure(s), the floor included" in everything, everything
    _, alone = stated(one)
    assert f"~{threats * 0.3 * 0.5:.1f} failure(s) off the floor" in alone, f"the floor is not left out: {alone}"


def test_threat_modeling_and_classification_calls_count_the_declaration_document_tokens(tmp_path):
    """--estimate（#437 決定 11）：威脅建模與強化建議分類的每次呼叫，提示 token 加上每份宣告文件的
    `min(文件的 token 數, 4,000)`；其他代理不變。
    --estimate (#437 decision 11): each threat-modeling and Hardening classification call's prompt tokens add
    `min(the document's tokens, 4,000)` per declaration document; other agents stay the same."""
    from vibeharness.core.codecontext import estimate_tokens

    target = tmp_path / "target"
    target.mkdir()
    (target / "calc.py").write_text('def add(a, b):\n    """Return the sum."""\n    return a + b\n', encoding="utf-8")
    commander = VibeHarnessCommander(config_path=CONFIG, execution_mode="mock")

    def rows():
        return {(c.agent, c.kinds): c for c in estimate_run(commander, str(target)).by_agent}

    base = rows()
    for text, added in (("# Security\n\nThe local user is trusted.\n", None), ("Trusted operator. " * 2000, 4000)):
        (target / "SECURITY.md").write_text(text, encoding="utf-8")
        added = added or estimate_tokens(text)
        now = rows()
        assert now.keys() == base.keys()
        for key, row in now.items():
            extra = row.prompt_tokens_typical - base[key].prompt_tokens_typical
            counted = key[1] & {CallKind.THREAT_MODELER, CallKind.HARDENING}
            assert extra == (row.calls_typical * added if counted else 0), (key, extra, row.calls_typical)
        assert any(row.calls_typical and key[1] == {CallKind.HARDENING} for key, row in now.items())


def test_small_classifier_batches_price_repeated_context_and_warn_on_retry_budget(tmp_path):
    """估算重複的分類上下文、模型輸出與共用預算不足的重試。
    Price repeated classification context and capped outputs, warning when retries could exceed the shared budget."""
    cfg = _config(tmp_path, {"max_output_tokens": 2048, "retry_invalid_output": 4, "max_model_calls": 200},
                  {"glm": {"price_per_million_input": 1, "price_per_million_output": 2}})
    commander = VibeHarnessCommander(config_path=cfg, execution_mode="mock")
    est = estimate_run(commander, EXAMPLES, threats_per_batch=15, failed_share=1)
    row, = [r for r in est.by_agent if r.model_alias == "glm" and r.kinds == {CallKind.HARDENING}]
    assert (row.calls_typical, row.calls_max) == (3, 15)
    assert row.output_tokens_typical == 3 * 2048
    assert row.prompt_tokens_typical >= 3 * (8000 + 5 * 1800)
    model = est.by_model["glm"]
    assert model["cost_usd"] == round((model["prompt_tokens"] + 2 * model["output_tokens"]) / 1e6, 4)
    assert est.calls_typical <= 200 < est.calls_max
    assert any("max_model_calls=200" in w for w in est.warnings)


@pytest.mark.parametrize(("per_test", "expected"), [(100, 1500), (4000, 40960)])
def test_calibrated_classification_output_respects_per_model_cap(tmp_path, per_test, expected):
    """依三題批次及每題預測計價，每次仍以模型輸出上限封頂。
    Price three-item batches by calibrated output per test, bounded by each request's model cap."""
    cfg = _config(tmp_path, {"max_output_tokens": 8192, "retry_invalid_output": 5},
                  {"glm": {"classification_batch_size": 3, "classification_tokens_per_test": per_test}})
    est = estimate_run(VibeHarnessCommander(config_path=cfg, execution_mode="mock"), EXAMPLES,
                       threats_per_batch=15, failed_share=1)
    row, = [r for r in est.by_agent if r.model_alias == "glm" and r.kinds == {CallKind.HARDENING}]
    assert (row.calls_typical, row.calls_max, row.output_tokens_typical) == (5, 30, expected)


def test_classification_forecast_rejects_fractional_tokens(tmp_path):
    cfg = _config(tmp_path, model_overrides={"glm": {"classification_tokens_per_test": 0.25}})
    with pytest.raises(ConfigError, match="classification_tokens_per_test"):
        LLMGateway(cfg, execution_mode="mock")


def test_tail_budget_changes_classification_cost_and_repeated_context(tmp_path):
    """高分位決定題數，平均值決定預估花費。
    Tail usage sets the width while typical usage determines the cost."""
    cfg = _config(tmp_path, {"max_output_tokens": 8192, "retry_invalid_output": 5},
                  {"glm": {"classification_batch_size": 3, "classification_tokens_per_test": 1700,
                           "classification_p95_tokens_per_test": 3100}})
    est = estimate_run(VibeHarnessCommander(config_path=cfg, execution_mode="mock"), EXAMPLES,
                       threats_per_batch=15, failed_share=1)
    row, = [r for r in est.by_agent if r.model_alias == "glm" and r.kinds == {CallKind.HARDENING}]
    assert (row.calls_typical, row.calls_max, row.output_tokens_typical) == (8, 48, 27200)
    assert row.prompt_tokens_typical >= 8 * (8000 + 2 * 1800)
