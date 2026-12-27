"""`--estimate`：一次執行大約需要多少模型呼叫與 token，而不實際發出任何呼叫。

執行前只有兩個數字是精確的：審查者呼叫數（審查者 × 白箱批次）與
威脅建模呼叫數（批次）。下游的一切都取決於審查者回報多少發現以及
建模者產出多少威脅，因此那些部分是依所述假設（每批次發現數、每批次威脅數）
計算出的情境數字，並如實標示。無法使用的回答重新詢問（`retry_invalid_output`）
在最壞情況下會使每次 JSON 呼叫成倍（--cache-only 絕不重新詢問，因此不乘）；回應快取命中會讓重新執行更便宜，
但不在預測之內。
`--estimate`: how many model calls and roughly how many tokens a run would need, without making any.

Only two numbers are exact before the run: reviewer calls (reviewers × white-box batches) and
threat-modeling calls (batches). Everything downstream depends on how many findings the reviewers
report and how many threats the modeler produces, so those parts are scenario figures computed from
stated assumptions (findings per batch, threats per batch) and shown as such. Re-asks of unusable
answers (`retry_invalid_output`) multiply every JSON call in the worst case (not under --cache-only,
which never re-asks); response-cache hits
would make a re-run cheaper and are not predicted.
"""
import math
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

from pydantic import BaseModel, Field

from vibeharness.core.agent_call import CallKind, PlannedCalls
from vibeharness.core.declarations import load_declarations
from vibeharness.core.i18n import bi
from vibeharness.core.settings import UNCONFIGURED_ALIAS

# 程式碼清單以外的提示額外負擔（系統提示、結構描述、指引）與典型回答大小，
# 以估計的 token 計。回答大小是線上執行的平均產出；真正的上限是
# max_output_tokens，它是天花板而非花費。修復的回答大小和代理呼叫模組的
# HEAL_CODE_TOKENS 數字相同只是巧合：一個是觀察到的輸出，一個是假設的輸入，各自調整。
# Prompt overhead beyond the code listing (system prompt, schema, guidance) and typical answer sizes,
# in estimated tokens. Answer sizes are what live runs produced on average; the real cap is
# max_output_tokens, which is a ceiling, not a spend. The repair answer size matching the agent-call
# module's HEAL_CODE_TOKENS is a coincidence: one is an observed output, the other an assumed input,
# and each is tuned on its own.
_OVERHEAD = {CallKind.REVIEWER: 450, CallKind.VERIFIER: 350, CallKind.TEST_GENERATOR: 700, CallKind.HEAL: 300,
             CallKind.THREAT_MODELER: 2200, CallKind.SYNTHESIZER: 900, CallKind.HARDENING: 1000}
_TYPICAL_OUTPUT = {CallKind.REVIEWER: 1500, CallKind.VERIFIER: 600, CallKind.TEST_GENERATOR: 1500, CallKind.HEAL: 1200,
                   CallKind.THREAT_MODELER: 2500, CallKind.SYNTHESIZER: 1500, CallKind.HARDENING: 4000}


class CallEstimate(BaseModel):
    """一種代理在本次執行中所佔的份額。
    One agent kind's share of the run."""
    agent: str
    model_alias: str
    calls_exact: Optional[int] = None  # 執行前已知（審查者、威脅建模） ／ known before the run (reviewers, threat modeling)
    calls_typical: int = 0  # 在所述假設之下 ／ under the stated assumptions
    calls_max: int = 0  # 假設之下的最壞情況（修復、重新詢問） ／ worst case under the assumptions (heals, re-asks)
    prompt_tokens_typical: int = 0
    output_tokens_typical: int = 0
    basis: str = ""  # 數字是如何推導出來的 ／ how the number was derived
    # 這一列各計畫的呼叫種類（#246）：同一位驗證者的驗證與強化建議分類各是一列，測試靠它分開，不讀依據文字。
    # 只在內部使用：不寫進 --format json，文字輸出也不印
    # The call kinds of this row's plans (#246): one verifier's verification and its Hardening classification are two
    # rows, which tests tell apart by this, not by the basis text. Internal only: not written by
    # --format json and not printed
    kinds: FrozenSet[CallKind] = Field(default_factory=frozenset, exclude=True)


class RunEstimate(BaseModel):
    target_path: str
    files_analyzed: int
    symbols: int
    whitebox_batches: int
    threat_batches: int
    assumptions: Dict[str, float] = Field(default_factory=dict)
    retry_invalid_output: int = 0
    max_model_calls: Optional[int] = None
    # --cache-only：呼叫數照樣估算（快取命中與否要等執行時才知道），但不會有任何供應商呼叫或花費
    # --cache-only: the calls are still estimated (hits are only known at run time), but no provider call or spend happens
    cache_only: bool = False
    by_agent: List[CallEstimate] = Field(default_factory=list)
    calls_exact: int = 0
    calls_typical: int = 0
    calls_max: int = 0
    prompt_tokens_typical: int = 0
    output_tokens_typical: int = 0
    # 逐模型別名：呼叫數／token／成本（只有別名具備價格欄位時才有成本）
    # Per model alias: calls / tokens / cost (cost only when the alias has price fields)
    by_model: Dict[str, Dict[str, float]] = Field(default_factory=dict)
    estimated_cost_usd: Optional[float] = None
    # 突變測試（只有開啟時）：每個變異體一個沙盒批次，加上未變異複本上的一批，不呼叫模型；上限 = mutation_max_mutants + 1
    # Mutation testing (only when on): one sandbox batch per mutant plus one on the unmutated copy, no model call;
    # the ceiling is mutation_max_mutants + 1
    mutation_sandbox_runs_max: Optional[int] = None
    warnings: List[str] = Field(default_factory=list)


def _typical_calls(plan: PlannedCalls, heal_rate: float) -> int:
    """一個計畫的典型呼叫數：有條件的呼叫（修復）取機會數的 heal_rate，其餘就是呼叫數。
    A plan's typical number of calls: conditional calls (repairs) take heal_rate of their opportunities, the rest are
    the number of calls."""
    return math.ceil(plan.calls * heal_rate) if plan.conditional else plan.calls


def _row(agent_id: str, model_alias: str, plans: Sequence[PlannedCalls], reask: int, heal_rate: float,
         basis: str) -> CallEstimate:
    """一個代理的計畫加總成一列：有條件的呼叫（修復）典型值乘上 heal_rate，JSON 呼叫的最大值乘上重新詢問次數，
    每次呼叫的 token 是程式碼清單加上提示額外負擔，輸出是典型回答大小。沒有計畫（例如沒有符號）就是一列零。
    One agent's plans summed into one row: conditional calls (repairs) take heal_rate of their opportunities as the
    typical figure, JSON calls are multiplied by the re-asks in the worst case, and each call's tokens are its code
    listing plus the prompt overhead, with the typical answer size as output. No plans (e.g. no symbols) is a row of
    zeros."""
    typical = [_typical_calls(p, heal_rate) for p in plans]
    return CallEstimate(
        agent=agent_id, model_alias=model_alias,
        calls_exact=sum(p.calls for p in plans) if all(p.exact for p in plans) else None,
        calls_typical=sum(typical),
        calls_max=sum(p.calls * p.max_per_call * (reask if p.json_output else 1) for p in plans),
        prompt_tokens_typical=sum(n * (p.code_tokens + _OVERHEAD[p.kind])
                                  for p, n in zip(plans, typical, strict=True)),
        output_tokens_typical=sum(n * _TYPICAL_OUTPUT[p.kind] for p, n in zip(plans, typical, strict=True)),
        basis=basis, kinds=frozenset(p.kind for p in plans),
    )


def _one_agent(plans: Sequence[PlannedCalls]) -> Tuple[str, str]:
    """一組計畫所屬的代理與模型別名；這組計畫必須全都屬於同一個代理，否則大聲地失敗。
    The agent and model alias a set of plans belongs to; every plan in the set must belong to the same agent, or this
    fails loudly."""
    (owner,) = {(p.agent_id, p.model_alias) for p in plans}
    return owner


def _of_kind(plans: Sequence[PlannedCalls], kind: CallKind) -> PlannedCalls:
    """一組計畫中種類為 `kind` 的那一個；不是恰好一個時大聲地失敗。
    The one plan of kind `kind` in a set of plans; fails loudly unless there is exactly one."""
    (plan,) = [p for p in plans if p.kind is kind]
    return plan


def estimate_run(
    commander, target_dir: str, findings_per_batch: float = 3.0, threats_per_batch: float = 4.0,
    failed_share: float = 0.3, off_floor_share: float = 0.5,
) -> RunEstimate:
    """第 1 階段（符號擷取，不涉及模型）加上各代理的呼叫計畫：精確的部分來自符號，其餘依所述假設推出。
    Phase 1 (symbol extraction, no model) plus the agents' call plans: exact where the symbols decide, from the stated
    assumptions elsewhere."""
    symbols, scope = commander.select_symbols(target_dir)
    gateway = commander.gateway
    work_dir = commander.work_dir_for(target_dir)
    reviewers = commander.multi_reviewer.reviewer_agents
    retry = int(gateway.retry_invalid_output)
    # --cache-only 絕不重新詢問（重新詢問是網路呼叫），所以最壞情況不乘上 retry_invalid_output
    # --cache-only never re-asks (a re-ask is a network call), so the worst case is not multiplied by retry_invalid_output
    reask = 1 if gateway.cache_only else 1 + retry

    reviewer_plans = commander.multi_reviewer.plan(symbols, work_dir)
    wb_batches = commander.multi_reviewer.batch_count(symbols, work_dir)
    # 宣告文件每次威脅建模與分類呼叫最多佔的 token（#437；#431 的計畫沒有算進去）
    # The tokens the declaration documents take per threat-modeling and classification call at most (#437; #431's
    # plans left them out)
    declared = load_declarations(work_dir, commander.settings.scope.trust_boundary_docs,
                                 commander.settings.scope.max_file_bytes).prompt_tokens()
    tm_plans = commander.threat_modeler.plan(symbols, work_dir, declared)
    heal_rate = 0.3

    est = RunEstimate(
        target_path=target_dir, files_analyzed=len(scope.analyzed_files), symbols=len(symbols),
        whitebox_batches=wb_batches, threat_batches=len(tm_plans),
        assumptions={"findings_per_reviewer_batch": findings_per_batch, "threats_per_batch": threats_per_batch,
                     "confirmed_share": 0.7, "tests_per_finding": 1.0, "heal_rate": heal_rate,
                     "failed_share": failed_share, "off_floor_share": off_floor_share},
        retry_invalid_output=retry, max_model_calls=gateway.max_model_calls, cache_only=gateway.cache_only,
        # 變異體各一批，再加上先在未變異複本上確認測試通過的那一批
        # One batch per mutant, plus the batch that first confirms the tests pass on the unmutated copy
        mutation_sandbox_runs_max=commander.settings.mutation.max_mutants + 1 if commander.mutation_testing else None,
    )
    if scope.filters:
        est.warnings.append(bi("已套用檔案篩選", "File selection applied") + ": " + "; ".join(scope.filters))
    if not symbols:
        est.warnings.append(bi("沒有可分析的符號：審查者與測試產生器不會發出任何呼叫",
                               "No analyzable symbols: the reviewers and the test generator would make no calls"))

    # 1. 審查者：精確值
    # 1. Reviewers: exact
    for reviewer in reviewers:
        own = [p for p in reviewer_plans if p.agent_id == reviewer["agent_id"]]
        est.by_agent.append(_row(reviewer["agent_id"], reviewer["model_alias"], own, reask, heal_rate, bi(
            f"{wb_batches} 個白箱批次 × 1 次呼叫", f"{wb_batches} white-box batch(es) × 1 call")))

    # 2. 發現情境 -> 驗證者
    # 2. Findings scenario -> verifiers
    raw_findings = findings_per_batch * wb_batches * len(reviewers)
    distinct = raw_findings * 0.8  # 部分重複項會合併 ／ some duplicates merge
    # 各模型回報的發現數，依審查者的模型別名平均分配
    # Findings per reporting model, split evenly over the reviewers' model aliases
    by_alias: Dict[str, float] = {}
    for reviewer in reviewers:
        by_alias[reviewer["model_alias"]] = by_alias.get(reviewer["model_alias"], 0) + distinct / len(reviewers)
    for plan in commander.debater.plan(by_alias):
        # 說明裡的發現數：其他模型回報的（驗證者絕不裁決自家模型的發現），由驗證者的計畫提供
        # The finding count in the basis: those other models reported (a verifier never rules on its own model's), as
        # the verifier's plan states it
        est.by_agent.append(_row(plan.agent_id, plan.model_alias, [plan], reask, heal_rate, bi(
            f"來自其他模型的 ~{plan.assigned:.0f} 筆發現 / 每次呼叫 {plan.per_call} 筆",
            f"~{plan.assigned:.0f} finding(s) from other models / {plan.per_call} per call")))

    # 3. 每筆已確認發現的測試產生（+ 修復）
    # 3. Test generation per confirmed finding (+ heals)
    confirmed = distinct * est.assumptions["confirmed_share"]
    tg_plans = commander.whitebox_test_gen.plan(confirmed, tests_per_finding=est.assumptions["tests_per_finding"])
    heal = _of_kind(tg_plans, CallKind.HEAL)
    heal_typical = _typical_calls(heal, heal_rate)
    est.by_agent.append(_row(*_one_agent(tg_plans), tg_plans, reask, heal_rate, bi(
        f"~{confirmed:.0f} 筆已確認的發現 × 1 次呼叫，+ 修復（典型 {heal_typical}，每個測試最多 {heal.max_per_call}）",
        f"~{confirmed:.0f} confirmed finding(s) × 1 call, + heals (typical {heal_typical}, max {heal.max_per_call} per test)")))

    # 4. 威脅建模：精確值
    # 4. Threat modeling: exact
    est.by_agent.append(_row(*_one_agent(tm_plans), tm_plans, reask, heal_rate, bi(
        f"{len(tm_plans)} 個威脅模型批次 × 1 次呼叫", f"{len(tm_plans)} threat-model batch(es) × 1 call")))

    # 5. 每個威脅的攻擊合成（+ 修復）
    # 5. Attack synthesis per threat (+ heals)
    threats = math.ceil(threats_per_batch * len(tm_plans))
    synthesis = commander.scenario_builder.plan(threats)
    bb_heal = _of_kind(synthesis, CallKind.HEAL)
    bb_heal_typical = _typical_calls(bb_heal, heal_rate)
    est.by_agent.append(_row(*_one_agent(synthesis), synthesis, reask, heal_rate, bi(
        f"~{threats} 個威脅 × 1 次呼叫，+ 修復（典型 {bb_heal_typical}，每個測試最多 {bb_heal.max_per_call}）",
        f"~{threats} threat(s) × 1 call, + heals (typical {bb_heal_typical}, max {bb_heal.max_per_call} per test)")))

    # 6. 強化建議分類（#234）：攻擊測試以自己的斷言失敗的比例；底線上的威脅不送去分類時（可問的驗證者不夠，#431）
    # 再扣掉它們
    # 6. Hardening classification (#234): the share of attack tests failing on their own assertion, less those on the
    # floor when floor threats are not classified (too few verifiers to ask, #431)
    classifier = commander.hardening_classifier()
    if classifier.classifies_the_floor():
        failures = threats * failed_share
        zh_count = f"~{failures:.1f} 支失敗，含底線上的（{threats} 個威脅 × failed_share {failed_share:g}）"
        en_count = f"~{failures:.1f} failure(s), the floor included ({threats} threat(s) × failed_share {failed_share:g})"
    else:
        failures = threats * failed_share * off_floor_share
        zh_count = (f"~{failures:.1f} 支底線以外的失敗（{threats} 個威脅 × failed_share {failed_share:g} × "
                    f"off_floor_share {off_floor_share:g}）")
        en_count = (f"~{failures:.1f} failure(s) off the floor ({threats} threat(s) × failed_share {failed_share:g} × "
                    f"off_floor_share {off_floor_share:g})")
    for plan in classifier.plan(failures, declared):
        classification = _row(plan.agent_id, plan.model_alias, [plan], reask, heal_rate, bi(
            f"強化建議分類：{zh_count} / 每次呼叫 {plan.per_call} 支",
            f"Hardening classification: {en_count} / {plan.per_call} per call"))
        # 五題混合契約首答平均約四千 token，包含推理，單次不得超過模型上限。
        # Five-item mixed contracts averaged about 4k output tokens including reasoning, bounded by the model cap.
        per_test = gateway.models_config[plan.model_alias].get("classification_tokens_per_test")
        if per_test is not None and plan.per_call is not None:
            classification.output_tokens_typical = classification.calls_typical * plan.per_call * per_test
        output_cap = classification.calls_typical * gateway.output_limit(plan.model_alias)
        classification.output_tokens_typical = min(classification.output_tokens_typical, output_cap)
        est.by_agent.append(classification)

    est.calls_exact = sum(c.calls_exact or 0 for c in est.by_agent)
    est.calls_typical = sum(c.calls_typical for c in est.by_agent)
    est.calls_max = sum(c.calls_max for c in est.by_agent)
    est.prompt_tokens_typical = sum(c.prompt_tokens_typical for c in est.by_agent)
    est.output_tokens_typical = sum(c.output_tokens_typical for c in est.by_agent)

    # 逐模型，設定了價格時附成本
    # Per model, with cost when prices are configured
    total_cost = 0.0
    priced = False
    for c in est.by_agent:
        row = est.by_model.setdefault(c.model_alias, {"calls_typical": 0, "calls_max": 0, "prompt_tokens": 0, "output_tokens": 0})
        row["calls_typical"] += c.calls_typical
        row["calls_max"] += c.calls_max
        row["prompt_tokens"] += c.prompt_tokens_typical
        row["output_tokens"] += c.output_tokens_typical
    for alias, row in est.by_model.items():
        info = gateway.models_config.get(alias) or {}
        p_in, p_out = info.get("price_per_million_input"), info.get("price_per_million_output")
        if isinstance(p_in, (int, float)) and isinstance(p_out, (int, float)):
            row["cost_usd"] = round(row["prompt_tokens"] / 1e6 * p_in + row["output_tokens"] / 1e6 * p_out, 4)
            total_cost += row["cost_usd"]
            priced = True
        elif alias != UNCONFIGURED_ALIAS:
            est.warnings.append(bi(
                f"模型別名 '{alias}' 沒有設定價格（models.{alias}.price_per_million_input/_output）：只列 token",
                f"No price configured for model alias '{alias}' (models.{alias}.price_per_million_input/_output): tokens only"
            ))
    if priced:
        est.estimated_cost_usd = round(total_cost, 4)
    if est.cache_only:
        # 只讀快取：預算與費用都不適用，因此不提出預算警告
        # Cache only: neither the budget nor the cost applies, so no budget warning is raised
        est.warnings.append(bi(
            "--cache-only：不會呼叫任何供應商，也沒有花費；上列呼叫都只從回應快取取用，快取沒有的會改用模擬（hybrid）或失敗（live），"
            "費用與 token 只代表當初建立快取的花費",
            "--cache-only: no provider is called and nothing is spent; the calls above are served from the response cache "
            "only, and those it cannot answer are simulated (hybrid) or fail (live). Cost and tokens only describe what "
            "filling the cache cost"
        ))
    elif est.max_model_calls is not None and est.calls_typical > est.max_model_calls:
        est.warnings.append(bi(
            f"max_model_calls={est.max_model_calls} 低於典型呼叫數（{est.calls_typical}）：之後的代理會退回模擬（hybrid）或失敗（live）",
            f"max_model_calls={est.max_model_calls} is below the typical call count ({est.calls_typical}): later agents "
            "would fall back to simulation (hybrid) or fail (live)"
        ))
    elif est.max_model_calls is not None and est.calls_max > est.max_model_calls:
        est.warnings.append(bi(
            f"max_model_calls={est.max_model_calls} 可容納典型呼叫，但含修復與重試可能需要 {est.calls_max} 次",
            f"max_model_calls={est.max_model_calls} covers typical calls, but repairs and retries may need {est.calls_max}"
        ))
    return est


# `estimate_lines` 表格的雙語欄位標題 ／ Bilingual column headers of the `estimate_lines` table
ESTIMATE_COLUMNS = (
    bi("代理", "agent"), bi("模型", "model"), bi("精確", "exact"), bi("典型", "typical"), bi("最大", "max"),
    bi("提示 token", "prompt tok"), bi("輸出 token", "output tok"), bi("依據", "basis"),
)
# 每欄寬度：原本的寬度或雙語標題的長度，取較大者 ／ Column widths: the original width or the bilingual header, whichever is wider
_COLUMN_WIDTHS = tuple(max(w, len(h)) for w, h in zip((28, 12, 6, 8, 6, 11, 11), ESTIMATE_COLUMNS[:-1], strict=True))


def estimate_lines(est: RunEstimate) -> List[str]:
    """純文字呈現（CLI 會印出它；JSON 輸出直接使用模型）。
    Plain-text rendering (the CLI prints it; JSON output uses the model directly)."""
    w_agent, w_model, w_exact, w_typ, w_max, w_prompt, w_output = _COLUMN_WIDTHS
    h_agent, h_model, h_exact, h_typ, h_max, h_prompt, h_output, h_basis = ESTIMATE_COLUMNS
    assumptions = ', '.join(f'{k}={v:g}' for k, v in est.assumptions.items())
    lines = [
        f"{bi('目標', 'Target')}: {est.target_path}",
        f"{bi('分析的檔案', 'Files analyzed')}: {est.files_analyzed} | {bi('符號', 'symbols')}: {est.symbols} | "
        f"{bi('白箱批次', 'white-box batches')}: {est.whitebox_batches} | {bi('威脅批次', 'threat batches')}: {est.threat_batches}",
        f"{bi('假設', 'Assumptions')}: {assumptions}; retry_invalid_output={est.retry_invalid_output}",
        "",
        f"{h_agent:<{w_agent}} {h_model:<{w_model}} {h_exact:>{w_exact}} {h_typ:>{w_typ}} {h_max:>{w_max}} "
        f"{h_prompt:>{w_prompt}} {h_output:>{w_output}}  {h_basis}",
    ]
    for c in est.by_agent:
        exact = str(c.calls_exact) if c.calls_exact is not None else "-"
        lines.append(f"{c.agent:<{w_agent}} {c.model_alias:<{w_model}} {exact:>{w_exact}} {c.calls_typical:>{w_typ}} {c.calls_max:>{w_max}} "
                     f"{c.prompt_tokens_typical:>{w_prompt},} {c.output_tokens_typical:>{w_output},}  {c.basis}")
    lines.append("")
    if est.max_model_calls is not None:
        cap = f" (max_model_calls={est.max_model_calls})"
    else:
        cap = f" ({bi('沒有 max_model_calls', 'no max_model_calls')})"
    lines.append(f"{bi('模型呼叫', 'Model calls')}: "
                 + bi(f"精確 {est.calls_exact} + 情境 → 典型 {est.calls_typical}，最大 {est.calls_max}",
                      f"exact {est.calls_exact} + scenario → typical {est.calls_typical}, max {est.calls_max}") + cap)
    lines.append(f"{bi('Token（典型）', 'Tokens (typical)')}: "
                 + bi(f"提示 {est.prompt_tokens_typical:,}，輸出 {est.output_tokens_typical:,}",
                      f"prompt {est.prompt_tokens_typical:,}, output {est.output_tokens_typical:,}"))
    for alias, row in est.by_model.items():
        cost = f", ~${row['cost_usd']:.4f}" if "cost_usd" in row else ""
        calls_t, calls_m = int(row['calls_typical']), int(row['calls_max'])
        prompt_t, output_t = int(row['prompt_tokens']), int(row['output_tokens'])
        lines.append(f"  {alias:<12} "
                     + bi(f"呼叫 {calls_t}（最大 {calls_m}），提示 {prompt_t:,}，輸出 {output_t:,}",
                          f"calls {calls_t} (max {calls_m}), prompt {prompt_t:,}, output {output_t:,}") + cost)
    if est.estimated_cost_usd is not None:
        lines.append(f"{bi('預估費用（僅計有定價的模型）', 'Estimated cost (priced models only)')}: ~${est.estimated_cost_usd:.4f}")
    if est.mutation_sandbox_runs_max is not None:
        lines.append(f"{bi('突變測試', 'Mutation testing')}: "
                     + bi(f"最多 {est.mutation_sandbox_runs_max - 1} 個變異體，每個一次沙盒批次，另加未變異複本上的一批，"
                          f"共最多 {est.mutation_sandbox_runs_max} 批（不呼叫模型）；實際數量要等第 3 階段有通過的測試才知道",
                          f"up to {est.mutation_sandbox_runs_max - 1} mutant(s), one sandbox batch each, plus one on the unmutated "
                          f"copy: up to {est.mutation_sandbox_runs_max} sandbox batch(es) (no model call); the real number is known "
                          "only after Phase 3 has passing tests"))
    for w in est.warnings:
        lines.append(f"[!] {w}")
    lines.append(bi("沒有呼叫任何模型。典型／最大數字是情境推估；精確值是第 2 與第 4 階段在重問之前的模型呼叫數，"
                    "回應快取與 max_model_calls 只會讓它變少。",
                    "No model was called. Typical/max figures are scenarios; exact figures are Phase 2 and Phase 4's model "
                    "calls before any re-ask, which the response cache and max_model_calls can only lower."))
    return lines
