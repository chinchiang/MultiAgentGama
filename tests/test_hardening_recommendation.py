"""強化建議（GLOSSARY：Hardening recommendation；docs/adr/0001）：黑箱測試以自己的斷言失敗，跨模型驗證多數認為它
要求的是目標沒有承諾的防禦時，它不算資安突破，判定結果是 NEEDS_FIXES（#230）。在 `clean_live_run` 上跑整個 pipeline。
Hardening recommendations (GLOSSARY; docs/adr/0001): when a black-box test fails on its own assertion and a
cross-model majority finds it demands a defence the target never promised, it is not a Breach and the Verdict is
NEEDS_FIXES (#230). Runs the whole pipeline on `clean_live_run`."""
import json
import re

import pytest

from clean_live import respond

# 失敗在自己斷言上的攻擊測試：在 master 上它是資安突破 ／ An attack test failing on its own assertion: a Breach on master
_FAILING_ATTACK = "from calc import add\n\n\ndef test_the_sum_is_audited():\n    assert add(2, 3) == 6, 'no audit trail'\n"


def _responder(votes, attacks=None, threat=None, reason=None):
    """乾淨的回答，只換掉攻擊測試（讓它們失敗）與分類呼叫的回答。`votes(alias, test_id)` 回傳那個驗證者模型對那支
    測試的票；`attacks` 是威脅 id -> 攻擊測試的程式碼（預設只有 THREAT-01，以自己的斷言失敗）。
    The clean answers with the attack tests replaced (so they fail) and the classification calls answered.
    `votes(alias, test_id)` returns that verifier model's vote on that test; `attacks` maps threat id to attack test
    code (by default only THREAT-01, failing on its own assertion); `threat` overrides fields of every modeled threat
    (e.g. its `stride_category` or `owasp_mapping`); `reason(alias)` is each vote's reason (`r` by default)."""
    attacks = attacks or {"THREAT-01": _FAILING_ATTACK}

    def answer(system, user):
        if "Threat Modeling Specialist" in system and (len(attacks) > 1 or threat):
            base = json.loads(respond(system, user))
            first = dict(base["threats"][0], **(threat or {}))
            base["threats"] = [dict(first, threat_id=tid, title=f"{first['title']} ({tid})") for tid in attacks]
            return json.dumps(base)
        if "Offensive Security" in system:
            tid = next(t for t in attacks if t in user)
            return json.dumps({"test_id": f"BB-TEST-{tid}", "title": f"Attack {tid}", "rationale": "r",
                               "expected_outcome": "e", "code": attacks[tid]})
        if "independent black-box failure classifier" in system:
            alias = re.search(r"\(model: ([^)]+)\)", system).group(1)
            listed = re.findall(r"^\[(\d+)\] (\S+)", user, re.MULTILINE)
            return json.dumps({"verdicts": [{"index": int(i), "verdict": votes(alias, test_id),
                                             "reason": reason(alias) if reason else "r"}
                                            for i, test_id in listed]})
        return respond(system, user)
    return answer


def _hardening_calls(summary):
    """呼叫紀錄裡的分類呼叫（不含重問的中間紀錄）。 ／ The classification calls in the call log (re-asks excluded)."""
    return [c for c in summary.agent_calls if c.kind == "hardening" and c.mode != "retried"]


def _classified(summary):
    """分類呼叫被問到的模型別名（照呼叫紀錄）。 ／ The model aliases the classification calls asked (from the call log)."""
    return sorted(c.model_alias for c in _hardening_calls(summary))


def test_a_majority_of_hardening_votes_makes_the_failure_a_hardening_recommendation_and_the_verdict_needs_fixes(
        clean_live_run):
    """每位被問到的驗證者都投 hardening：那個失敗是強化建議，不是資安突破，判定結果是 NEEDS_FIXES。
    Every verifier asked votes hardening: the failure is a Hardening recommendation, not a Breach, and the Verdict
    is NEEDS_FIXES."""
    summary = clean_live_run(responder=_responder(lambda alias, test_id: "hardening"))
    assert summary.overall_status == "NEEDS_FIXES", (summary.overall_status, summary.inconclusive_reasons)
    assert summary.blackbox_security_breaches == 0
    assert summary.blackbox_hardening_recommendations == 1
    # 建議要說出 NEEDS_FIXES 的原因，不能寫「沒有暴露缺陷」 ／ The recommendations name why it is NEEDS_FIXES, never "no
    # defects were exposed"
    hardening = [r for r in summary.key_recommendations if "BB-TEST-THREAT-01" in r]
    assert hardening and all("never promised" in r for r in hardening), summary.key_recommendations


def test_a_majority_of_defect_votes_keeps_the_breach(clean_live_run):
    """被問到的驗證者都投 defect：那個失敗仍是資安突破，判定結果是 BLOCKED_CRITICAL_RISK。
    Every verifier asked votes defect: the failure stays a Breach and the Verdict is BLOCKED_CRITICAL_RISK."""
    summary = clean_live_run(responder=_responder(lambda alias, test_id: "defect"))
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 0)


def test_hardening_short_of_a_strict_majority_keeps_the_breach(clean_live_run):
    """兩位被問到的驗證者投 hardening、defect（一票 hardening 不過半），以及多數投 unsure：都維持資安突破。
    Two verifiers asked vote hardening and defect (one hardening vote is no strict majority), and a
    majority of unsure: both keep the Breach."""
    split = {"glm": "hardening", "gemini": "defect"}
    for votes in (lambda alias, test_id: split[alias], lambda alias, test_id: "unsure"):
        summary = clean_live_run(responder=_responder(votes))
        assert _classified(summary) == ["gemini", "glm"]
        assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
        assert summary.blackbox_hardening_recommendations == 0


def test_a_hardening_recommendation_beside_a_new_breach_still_blocks(clean_live_run):
    """兩支攻擊測試都以自己的斷言失敗，一支被投 hardening、另一支被投 defect：判定結果仍是 BLOCKED_CRITICAL_RISK。
    Two attack tests fail on their own assertions, one voted hardening and the other defect: the Verdict is still
    BLOCKED_CRITICAL_RISK."""
    attacks = {"THREAT-01": _FAILING_ATTACK, "THREAT-02": _FAILING_ATTACK.replace("audited", "checked")}
    votes = {"BB-TEST-THREAT-01": "hardening", "BB-TEST-THREAT-02": "defect"}
    summary = clean_live_run(responder=_responder(lambda alias, test_id: votes[test_id], attacks))
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 1)


def test_the_attack_synthesizers_model_never_votes_on_its_own_tests(clean_live_run):
    """內建設定裡攻擊合成用 deepseek、威脅建模用 claude：分類只問其他兩位驗證者（照呼叫紀錄），兩者都不判斷自己
    建出的威脅或寫出的測試（#284）。
    The bundled config has attack synthesis on deepseek and threat modeling on claude: classification asks only the
    other two verifiers (from the call log), so neither judges its own threats or tests (#284)."""
    summary = clean_live_run(responder=_responder(lambda alias, test_id: "hardening"))
    assert _classified(summary) == ["gemini", "glm"]


def test_the_summary_json_carries_the_hardening_recommendation_count(clean_live_run):
    """--summary-json 讀得回強化建議的數量。 ／ --summary-json reads back the number of Hardening recommendations."""
    from vibeharness.cli import _summary_json

    summary = clean_live_run(responder=_responder(lambda alias, test_id: "hardening"))
    assert json.loads(_summary_json(summary, "live"))["hardening_recommendations"] == 1


def test_a_tie_of_hardening_and_defect_votes_keeps_the_breach(clean_live_run):
    """排除攻擊合成（deepseek）與威脅建模（claude）之後剩 gemini 與 glm 被問到，一票 hardening、一票 defect 是平手，
    平手不過半，維持資安突破。
    Once the attack synthesizer (deepseek) and threat modeler (claude) are left out, gemini and glm are asked;
    one hardening and one defect vote is a tie, a tie is no strict majority, and the Breach stays."""
    votes = {"gemini": "hardening", "glm": "defect"}
    summary = clean_live_run(responder=_responder(lambda alias, test_id: votes[alias]))
    assert _classified(summary) == ["gemini", "glm"]
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert summary.blackbox_hardening_recommendations == 0


@pytest.mark.parametrize("threat", [
    {"stride_category": "Elevation of Privilege"},
    {"stride_category": "Information Disclosure"},
    {"stride_category": "Spoofing"},
    {"owasp_mapping": "A03:2021 - Injection"},
    {"owasp_mapping": "API1:2023 - BOLA"},
    {"owasp_mapping": "LLM01:2025 Prompt Injection"},
    {"owasp_mapping": "A01:2021 - Broken Access Control"},
    {"owasp_mapping": "Broken Function Level Authorization"},
    {"owasp_mapping": "API2:2023 - Broken Authentication"},
    {"owasp_mapping": "API5:2023 - BFLA"},
    {"owasp_mapping": "API3:2023 - BOPLA"},
    {"owasp_mapping": "API7:2023 - SSRF"},
    {"owasp_mapping": "IDOR on user records"},
], ids=["elevation-of-privilege", "information-disclosure", "spoofing", "injection", "bola", "prompt-injection",
        "broken-access-control", "authorization", "authentication", "bfla", "bopla", "ssrf", "idor"])
def test_a_threat_on_the_floor_stays_a_breach_whatever_the_votes(clean_live_run, threat):
    """確定性的底線（#231）：STRIDE 分類是權限提升或資訊外洩，或 owasp_mapping 指向注入或存取控制失效（關鍵字、
    不分大小寫）的威脅不送去分類；每位驗證者都會投 hardening 也一樣，維持資安突破。
    The deterministic floor (#231): a threat whose STRIDE category is Elevation of Privilege or Information
    Disclosure, or whose owasp_mapping names injection or broken access control (keywords, any case), is not sent to
    classification, so even with every verifier ready to vote hardening it stays a Breach."""
    summary = clean_live_run(responder=_responder(lambda alias, test_id: "hardening", threat=threat))
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 0)
    assert _classified(summary) == []


def test_a_threat_off_the_floor_is_still_classified(clean_live_run):
    """底線的關鍵字不會誤中其他類別：Denial of Service／API4 資源耗用的威脅照樣送去分類，多數 hardening 就是強化建議。
    The floor's keywords do not catch other categories: a Denial of Service / API4 resource-consumption threat is still
    classified, and a majority of hardening makes it a Hardening recommendation."""
    summary = clean_live_run(responder=_responder(lambda alias, test_id: "hardening", threat={
        "stride_category": "Denial of Service", "owasp_mapping": "API4:2023 - Unrestricted Resource Consumption"}))
    assert summary.overall_status == "NEEDS_FIXES", summary.overall_status
    assert _classified(summary) == ["gemini", "glm"]


def _hardening_modes(summary):
    """分類呼叫的模式（live／simulated／invalid），照呼叫紀錄。 ／ The classification calls' modes, from the call log."""
    return sorted(c.mode for c in _hardening_calls(summary))


def test_unusable_classification_answers_keep_the_breach(clean_live_run):
    """fail closed（#231）：每位驗證者的分類回答形狀都不對，重問後記成無效呼叫；沒有可用的票，維持資安突破，
    不另外產生強化建議。
    Fail closed (#231): every verifier's classification answer has the wrong shape and is booked invalid after the
    re-ask; with no usable vote the Breach stays and no Hardening recommendation appears."""
    def answer(system, user):
        if "independent black-box failure classifier" in system:
            return '{"unrelated": true}'
        return _responder(lambda alias, test_id: "hardening")(system, user)

    summary = clean_live_run(responder=answer)
    assert _hardening_modes(summary) == ["invalid", "invalid"]
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 0)


def test_only_the_synthesizers_own_model_as_verifier_keeps_the_breach(clean_live_run):
    """fail closed（#231）：只留 deepseek 的驗證者，而攻擊合成也用 deepseek：沒有驗證者能判斷，不發分類呼叫，
    維持資安突破。
    Fail closed (#231): only deepseek's verifier is left, and attack synthesis runs on deepseek too: no verifier may
    judge, no classification call is made, and the Breach stays."""
    def only_deepseek(config):
        for alias in ("claude", "glm", "gemini"):
            del config["agents"][f"whitebox_verifier_{alias}"]

    summary = clean_live_run(config=only_deepseek, responder=_responder(lambda alias, test_id: "hardening"))
    assert _classified(summary) == []
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 0)


def test_no_verifier_configured_keeps_the_breach(clean_live_run):
    """fail closed（#231）：四個 whitebox_verifier_* 都拿掉，沒有人能分類，不發分類呼叫，維持資安突破。
    Fail closed (#231): with all four whitebox_verifier_* agents removed nobody can classify, no classification call
    is made, and the Breach stays."""
    def no_verifiers(config):
        for alias in ("claude", "deepseek", "glm", "gemini"):
            del config["agents"][f"whitebox_verifier_{alias}"]

    summary = clean_live_run(config=no_verifiers, responder=_responder(lambda alias, test_id: "hardening"))
    assert _classified(summary) == []
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 0)


def test_a_crashing_classification_call_keeps_the_breach(clean_live_run):
    """fail closed（#231）：分類呼叫在供應商那邊每次都拋出例外；hybrid 模式下重試用完就改用模擬，模擬票不算，
    維持資安突破。
    Fail closed (#231): the classification call raises at the provider on every attempt; in hybrid mode it falls
    back to the simulation once the retries are spent, simulated votes never count, and the Breach stays."""
    def answer(system, user):
        if "independent black-box failure classifier" in system:
            raise RuntimeError("provider exploded")
        return _responder(lambda alias, test_id: "hardening")(system, user)

    summary = clean_live_run(responder=answer, mode="hybrid")
    assert _hardening_modes(summary) == ["simulated", "simulated"]
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 0)


def test_an_exhausted_budget_keeps_the_breach(clean_live_run):
    """fail closed（#231）：hybrid 模式下 max_model_calls 剛好在分類之前用完，分類呼叫改用模擬，模擬票不算，維持資安
    突破。上限從一次不設上限的執行算出（分類之外的呼叫數），不寫死內建設定的呼叫數。
    Fail closed (#231): in hybrid mode max_model_calls runs out just before classification, the classification calls
    are simulated, simulated votes never count, and the Breach stays. The cap is counted from a run without one (the
    calls other than classification), not hard-coded from the bundled config."""
    votes = _responder(lambda alias, test_id: "hardening")
    uncapped = clean_live_run(responder=votes, mode="hybrid")
    before = sum(1 for c in uncapped.agent_calls if c.mode != "retried") - len(_hardening_calls(uncapped))
    assert _hardening_modes(uncapped) == ["live", "live"], "the uncapped run must classify live"

    def cap(config):
        config["global"]["max_model_calls"] = before

    summary = clean_live_run(config=cap, responder=votes, mode="hybrid")
    assert _hardening_modes(summary) == ["simulated", "simulated"]
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 0)


def test_simulated_classification_votes_keep_the_breach(clean_live_run):
    """fail closed（#231）：驗證者都改用一個沒設金鑰的模型，hybrid 模式下分類呼叫改用模擬；模擬票不算，維持資安突破。
    這也代表 mock 模式：mock 的每一票都是模擬的，而 mock 的攻擊合成不寫程式碼，pipeline 上造不出可分類的失敗。
    Fail closed (#231): the verifiers all route to a model whose key is unset, so in hybrid mode the classification
    call is simulated; simulated votes never count and the Breach stays. It stands for mock mode too: every mock
    vote is simulated, and mock attack synthesis writes no code, so the pipeline cannot produce a failure to
    classify there."""
    def keyless_verifiers(config):
        config["models"]["keyless"] = {"model": "openai/keyless-test-model", "api_key_env": "VH_TEST_UNSET_KEY",
                                       "provider": "openai"}
        for alias in ("claude", "deepseek", "glm", "gemini"):
            config["agents"][f"whitebox_verifier_{alias}"]["model_alias"] = "keyless"

    summary = clean_live_run(config=keyless_verifiers, responder=_responder(lambda alias, test_id: "hardening"),
                             mode="hybrid")
    assert _hardening_modes(summary) == ["simulated"]
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert summary.blackbox_hardening_recommendations == 0


def test_a_failure_whose_threat_is_unknown_is_on_the_floor():
    """fail closed（#231）：找不到對應威脅的失敗也落在底線上，不送去分類。pipeline 上造不出這種情況（`source_ref`
    一定對得上同一份威脅清單），所以直接問 `on_the_floor`。
    Fail closed (#231): a failure whose threat cannot be found is on the floor too and is never classified. The
    pipeline cannot produce it (`source_ref` always matches the same threat list), so this asks `on_the_floor`
    directly."""
    from vibeharness.agents.blackbox.hardening import on_the_floor

    assert on_the_floor(None) is True


def test_one_hardening_vote_beside_two_unusable_answers_keeps_the_breach(clean_live_run):
    """fail closed（#231、#284）：兩位被問到的驗證者裡，gemini 投 hardening，glm 的回答形狀不對、記成無效；缺票仍算
    在分母裡，一票 hardening 對兩位不過半，維持資安突破。
    Fail closed (#231, #284): of the two verifiers asked, gemini votes hardening and glm's answer has the
    wrong shape and is booked invalid; missing votes still count in the denominator, so one hardening vote out of
    two is no strict majority and the Breach stays."""
    votes = _responder(lambda alias, test_id: "hardening")

    def answer(system, user):
        if "independent black-box failure classifier" in system and "(model: gemini)" not in system:
            return '{"unrelated": true}'
        return votes(system, user)

    summary = clean_live_run(responder=answer)
    assert _hardening_modes(summary) == ["invalid", "live"]
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK", summary.overall_status
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 0)


def _rerun_against(clean_live_run, tmp_path, first_vote, second_vote):
    """先用 `first_vote` 的票跑一次並寫出 JSON 報告，讀回來當基準，再用 `second_vote` 的票帶著 `--baseline` 重跑；
    回傳兩次的摘要。
    Runs once with `first_vote` as every vote and writes a JSON report, loads it as the Baseline, then reruns with
    `second_vote` under `--baseline`; returns both summaries."""
    from vibeharness.core.baseline import load_baseline

    first = clean_live_run(responder=_responder(lambda alias, test_id: first_vote), report="base.json",
                           output_format="json")
    baseline = load_baseline(str(tmp_path / "base.json"))
    second = clean_live_run(responder=_responder(lambda alias, test_id: second_vote), baseline=baseline,
                            report="again.md")
    return first, second


def _known(summary):
    """已知問題的 (kind, id) ／ The Known problems as (kind, id)."""
    return [(s.kind, s.id) for s in summary.baseline_suppressed]


def _kind(vote):
    """這次回來的那一種在已知問題裡的 kind ／ The Known problem kind of what came back this time."""
    return "hardening_recommendation" if vote == "hardening" else "breach"


@pytest.mark.parametrize("first_vote, second_vote", [
    pytest.param("hardening", "hardening", id="hardening-again"),
    pytest.param("defect", "hardening", id="breach-then-hardening"),
])
def test_a_problem_in_the_baseline_is_known_across_a_move_between_breach_and_hardening(
        clean_live_run, tmp_path, first_vote, second_vote):
    """基準（#232、#285）：基準報告裡的強化建議再次出現為強化建議，或基準報告裡的資安突破這次降級為強化建議，都是
    已知問題：不算進判定，乾淨目標的判定回到 READY_TO_SHIP。
    Baseline (#232, #285): a Hardening recommendation in the baseline coming back as Hardening, or a Baseline Breach
    coming back demoted to Hardening, is a Known problem: it does not count toward the Verdict, so the clean target's
    Verdict is READY_TO_SHIP again."""
    first, second = _rerun_against(clean_live_run, tmp_path, first_vote, second_vote)
    # 前提：第一次真的留下了那一種 ／ Premise: the first run really left that kind behind
    assert first.overall_status == ("NEEDS_FIXES" if first_vote == "hardening" else "BLOCKED_CRITICAL_RISK")
    assert (second.overall_status, _known(second)) == ("READY_TO_SHIP", [(_kind(second_vote), "BB-TEST-THREAT-01")])


def test_a_baseline_hardening_recommendation_escalating_to_breach_blocks(clean_live_run, tmp_path):
    """基準（#285）：基準報告裡只是強化建議（NEEDS_FIXES），這次惡化成資安突破時絕不能被壓下，判定必須為
    BLOCKED_CRITICAL_RISK。
    Baseline (#285): when a Baseline Hardening recommendation (NEEDS_FIXES) escalates into a Breach, it must never be
    suppressed as known, and the Verdict must be BLOCKED_CRITICAL_RISK."""
    first, second = _rerun_against(clean_live_run, tmp_path, "hardening", "defect")
    assert first.overall_status == "NEEDS_FIXES"
    assert (second.overall_status, _known(second)) == ("BLOCKED_CRITICAL_RISK", [])


def _blackbox_fingerprint(clean_live_run, tmp_path, vote, report):
    """用 `vote` 的票跑一次、寫出 JSON 報告，回傳 BB-TEST-THREAT-01 那一筆的 `fingerprint`（沒有時是 None）。
    Runs once with `vote` as every vote, writes a JSON report and returns the `fingerprint` of BB-TEST-THREAT-01
    (None when it has none)."""
    clean_live_run(responder=_responder(lambda alias, test_id: vote), report=report, output_format="json")
    payload = json.loads((tmp_path / report).read_text(encoding="utf-8"))
    item = next(i for i in payload["blackbox_test_results"] if i["test_id"] == "BB-TEST-THREAT-01")
    return item.get("fingerprint")


def test_the_json_report_writes_the_breachs_fingerprint_on_a_hardening_recommendation(clean_live_run, tmp_path):
    """基準（#232）：JSON 報告裡的強化建議帶 `fingerprint`，而且和同一個威脅記成資安突破時的指紋相同；讀基準時不必
    重算，報告的使用者也能直接比對。
    Baseline (#232): a Hardening recommendation in the JSON report carries a `fingerprint`, the same one the threat
    has when it is booked as a Breach; a Baseline need not recompute it, and readers of the report can compare it
    directly."""
    breach = _blackbox_fingerprint(clean_live_run, tmp_path, "defect", "breach.json")
    assert breach, "premise: the Breach in the JSON report carries a fingerprint"
    hardening = _blackbox_fingerprint(clean_live_run, tmp_path, "hardening", "hardening.json")
    assert hardening == breach, f"the Hardening recommendation's fingerprint is {hardening!r}, not the Breach's"


_HARDENING_HEADING = "Hardening Recommendations (not Breaches)"


def _section(markdown, heading):
    """Markdown 報告裡從 `heading` 那一行到下一個標題之前的內容（找不到時是空字串）。
    The Markdown report's lines from the one holding `heading` up to the next heading (empty when it is missing)."""
    lines = markdown.splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("#") and heading in line), None)
    if start is None:
        return ""
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("#")), len(lines))
    return "\n".join(lines[start:end])


def test_the_reports_show_a_hardening_recommendation_its_votes_and_a_sarif_warning(clean_live_run, tmp_path):
    """報告（#233）：Markdown 報告有自己的強化建議段落，列出威脅、測試、失敗訊息與每一票的理由；`report.json` 帶著
    每一票；SARIF 以 `vibeharness/blackbox-hardening` 規則、`level: warning` 回報它，指紋沿用資安突破的。
    Reports (#233): the Markdown report has its own Hardening recommendations section with the threat, the test, the
    failure message and every vote's reason; `report.json` carries every vote; SARIF reports it under the
    `vibeharness/blackbox-hardening` rule at `level: warning`, with the Breach's fingerprint."""
    responder = _responder(lambda alias, test_id: "hardening", reason=lambda alias: f"{alias}: nothing promised an audit trail")
    clean_live_run(responder=responder, report="r.md", sarif="r.sarif")
    section = _section((tmp_path / "r.md").read_text(encoding="utf-8"), _HARDENING_HEADING)
    assert section, f"the Markdown report has no {_HARDENING_HEADING!r} section"
    for expected in ("BB-TEST-THREAT-01", "THREAT-01", "no audit trail",
                     "gemini: nothing promised an audit trail", "glm: nothing promised an audit trail"):
        assert expected in section, f"{expected!r} is missing from the section:\n{section}"

    sarif = json.loads((tmp_path / "r.sarif").read_text(encoding="utf-8"))
    results = [r for r in sarif["runs"][0]["results"] if r["properties"].get("testId") == "BB-TEST-THREAT-01"]
    assert [(r["ruleId"], r["level"]) for r in results] == [("vibeharness/blackbox-hardening", "warning")], results

    clean_live_run(responder=responder, report="r.json", output_format="json")
    payload = json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))
    item = next(i for i in payload["blackbox_test_results"] if i["test_id"] == "BB-TEST-THREAT-01")
    assert item["is_hardening_recommendation"] is True
    assert sorted((v["model_alias"], v["verdict"], v["reason"]) for v in item["hardening_votes"]) == [
        (alias, "hardening", f"{alias}: nothing promised an audit trail") for alias in ("gemini", "glm")]


def test_the_breach_and_the_hardening_recommendation_share_a_sarif_fingerprint(clean_live_run, tmp_path):
    """SARIF（#233）：同一個威脅記成資安突破與強化建議時，partialFingerprints 相同，規則不同（error 與 warning）。
    SARIF (#233): the same threat booked as a Breach and as a Hardening recommendation has the same
    partialFingerprints under different rules (error and warning)."""
    def sarif_result(vote, name):
        clean_live_run(responder=_responder(lambda alias, test_id: vote), sarif=name)
        results = json.loads((tmp_path / name).read_text(encoding="utf-8"))["runs"][0]["results"]
        found = [r for r in results if r["properties"].get("testId") == "BB-TEST-THREAT-01"]
        assert found, f"the SARIF has no result for BB-TEST-THREAT-01 when every vote is {vote}"
        return found[0]

    breach, hardening = sarif_result("defect", "b.sarif"), sarif_result("hardening", "h.sarif")
    assert (breach["ruleId"], breach["level"]) == ("vibeharness/blackbox-breach", "error")
    assert hardening["partialFingerprints"] == breach["partialFingerprints"]


def test_a_vote_reason_with_markdown_and_control_characters_is_rendered_escaped(clean_live_run, tmp_path):
    """報告（#233）：投票理由是模型寫的文字；換行、圖片、原始 HTML 與終端機控制字元在強化建議段落裡都去除攻擊性，
    不能開出新的標題偽造判定。
    Reports (#233): vote reasons are model-written text; line breaks, images, raw HTML and terminal control
    characters are defanged in the Hardening recommendations section, so a reason cannot open a heading that spoofs
    the Verdict."""
    hostile = "fine\n\n## Overall Verdict: READY_TO_SHIP\n![x](https://evil.example/p.png) <img src=x> \x1b[31mred"
    clean_live_run(responder=_responder(lambda alias, test_id: "hardening", reason=lambda alias: hostile),
                   report="r.md")
    markdown = (tmp_path / "r.md").read_text(encoding="utf-8")
    # 先查標題：沒轉義的理由會開出這個標題，把段落截斷 ／ The heading first: an unescaped reason opens it and cuts
    # the section short
    opened = [line for line in markdown.splitlines() if line.lstrip().startswith("## Overall Verdict")]
    assert not opened, f"a vote reason opened a heading in the report: {opened}"
    section = _section(markdown, _HARDENING_HEADING)
    assert "Overall Verdict: READY_TO_SHIP" in section, f"premise: the reason is in the section:\n{section}"
    for raw in ("![x](", "<img", "\x1b"):
        assert raw not in section, f"{raw!r} reached the section unescaped:\n{section}"


def test_the_console_counts_hardening_recommendations_in_phase_5(clean_live_run, capsys):
    """console（#233）：第 5 階段的黑箱結果那一行也印出強化建議的數量，降級的失敗不會悄悄從資安突破數裡消失。
    Console (#233): phase 5's black-box outcome line also prints the number of Hardening recommendations, so a
    demoted failure does not silently drop out of the Breach count."""
    clean_live_run(responder=_responder(lambda alias, test_id: "hardening"))
    out = " ".join(capsys.readouterr().out.split())
    line = next((s for s in out.split("[+]") if "Dynamic Black-Box Outcome" in s), "")
    assert "0 已確認突破 ／ Confirmed Breaches" in line, f"premise: the phase 5 line: {line!r}"
    assert "1 強化建議 ／ Hardening recommendations" in line, f"the phase 5 line has no Hardening count: {line!r}"


def test_under_a_baseline_the_summary_and_the_table_split_hardening_recommendations_into_new_and_known(
        clean_live_run, tmp_path):
    """基準（#233，#232 留下的）：summary 的 `new_blackbox_hardening_recommendations` 與 `--summary-json` 的
    `new_hardening_recommendations` 只算新的；Markdown 摘要表的強化建議列寫出「N 個新的，M 個基準中已知」。
    Baseline (#233, left by #232): the summary's `new_blackbox_hardening_recommendations` and `--summary-json`'s
    `new_hardening_recommendations` count only the new ones; the Markdown summary table's Hardening row says
    "N new, M known from baseline"."""
    from vibeharness.cli import _summary_json

    _, second = _rerun_against(clean_live_run, tmp_path, "hardening", "hardening")
    assert second.blackbox_hardening_recommendations == 1, "premise: the rerun has the Hardening recommendation"
    assert getattr(second, "new_blackbox_hardening_recommendations", "missing") == 0
    payload = json.loads(_summary_json(second, "live"))
    assert (payload["hardening_recommendations"], payload.get("new_hardening_recommendations", "missing")) == (1, 0)
    table = (tmp_path / "again.md").read_text(encoding="utf-8")
    row = next((line for line in table.splitlines() if line.startswith("| **") and "Hardening Recommendations" in line), "")
    assert "0 new, 1 known from baseline" in row, f"the summary table's Hardening row: {row!r}"


def test_the_black_box_table_labels_a_hardening_recommendation_hardening_not_failed(clean_live_run, tmp_path):
    """報告（#233）：黑箱結果表裡，強化建議那一列的狀態是「強化建議 ／ HARDENING」，不是一般的 FAILED，也不是
    資安突破的 VULNERABLE。
    Reports (#233): in the black-box result table, a Hardening recommendation's row has the status
    "強化建議 ／ HARDENING", not a plain FAILED and not a Breach's VULNERABLE."""
    clean_live_run(responder=_responder(lambda alias, test_id: "hardening"), report="r.md")
    rows = [line for line in (tmp_path / "r.md").read_text(encoding="utf-8").splitlines()
            if line.startswith("| `BB-TEST-THREAT-01`")]
    assert len(rows) == 1, f"premise: one black-box table row for BB-TEST-THREAT-01: {rows}"
    status = rows[0].split(" | ")[2]
    assert "強化建議 ／ HARDENING" in status, f"the row's status is {status!r}"


def test_hardening_floor_covers_owasp_ids_and_rce_csrf_xxe_ssti():
    """確定性底線涵蓋裸 OWASP／ATLAS 編號與 RCE／CSRF／XXE／SSTI（#322）。
    The deterministic floor covers bare OWASP/ATLAS IDs and RCE/CSRF/XXE/SSTI (#322)."""
    from vibeharness.agents.blackbox.hardening import on_the_floor
    from vibeharness.core.models import STRIDECategory, ThreatItem

    for mapping in ("API1:2023", "A03:2021", "LLM10:2026 - Improper Output Handling", "RCE via eval", "CSRF", "XXE", "SSTI"):
        t = ThreatItem(threat_id="T1", title="x", stride_category=STRIDECategory.TAMPERING, description="d",
                       asset_at_risk="a", trust_boundary_crossed="b", attack_vector="v", attack_scenario="s",
                       owasp_mapping=mapping, test_verification_goal="g", severity="HIGH")
        assert on_the_floor(t) is True, mapping


def test_duplicate_threat_floor_blocks_in_both_batch_orders(clean_live_run, monkeypatch):
    """兩批回報同一個威脅，任一批的分類觸及底線，兩種順序都應維持阻擋判定。
    Two batches report one threat: a protected mapping in either batch keeps both orders blocked."""
    from vibeharness.agents.blackbox import threat_modeler

    monkeypatch.setattr(threat_modeler, "BATCH_MAX_SYMBOLS", 1)
    files = {"calc.py": "def add(a, b):\n    return a + b\n\ndef subtract(a, b):\n    return a - b\n"}
    base_answer = _responder(lambda alias, test_id: "hardening")

    def responder_for(tagged_symbol):
        def answer(system, user):
            if "Threat Modeling Specialist" not in system:
                return base_answer(system, user)
            payload = json.loads(respond(system, user))
            if f"def {tagged_symbol}(" in user:
                payload["threats"][0]["owasp_mapping"] = "Broken Access Control"
            return json.dumps(payload)
        return answer

    decisions = []
    for tagged_symbol in ("add", "subtract"):
        summary = clean_live_run(files=files, responder=responder_for(tagged_symbol))
        assert sum(c.agent_id == "blackbox_threat_modeler" and c.mode == "live" for c in summary.agent_calls) == 2
        assert summary.total_threats_modeled == 1
        decisions.append((summary.overall_status, summary.blackbox_security_breaches,
                          summary.blackbox_hardening_recommendations))
    assert decisions == [("BLOCKED_CRITICAL_RISK", 1, 0)] * 2


@pytest.mark.parametrize("fallback_authored_threat", [False, True], ids=["shared-verifier", "threat-author"])
def test_hardening_majority_counts_independent_fallback_votes_among_all_asked(
        clean_live_run, tmp_path, fallback_authored_threat):
    from threading import Lock

    fallback = "shared-test-model"
    routed = {"glm", "gemini"}
    if fallback_authored_threat:
        routed.add("claude")
    failed_primaries = set()
    lock = Lock()
    vote_hardening = _responder(lambda alias, test_id: "hardening")

    def configure(cfg):
        for alias in routed:
            cfg["models"][alias]["fallback_model"] = fallback

    def answer(system, user):
        alias = None
        if "independent black-box failure classifier" in system:
            alias = re.search(r"\(model: ([^)]+)\)", system).group(1)
        elif "Threat Modeling Specialist" in system and fallback_authored_threat:
            alias = "claude"
        with lock:
            if alias in routed and alias not in failed_primaries:
                failed_primaries.add(alias)
                raise RuntimeError("primary unavailable")
        return vote_hardening(system, user)

    summary = clean_live_run(config=configure, responder=answer, report="votes.json", output_format="json")
    assert failed_primaries == routed
    assert sorted((c.model_alias, c.model_name, c.mode) for c in _hardening_calls(summary)) == [
        ("gemini", fallback, "live"), ("glm", fallback, "live")]
    if fallback_authored_threat:
        assert any(c.agent_id == "blackbox_threat_modeler" and c.mode == "live" and c.model_name == fallback
                   for c in summary.agent_calls)
    payload = json.loads((tmp_path / "votes.json").read_text(encoding="utf-8"))
    result, = payload["blackbox_test_results"]
    votes = [(v["model_name"], v["verdict"]) for v in result["hardening_votes"]]
    assert votes == ([] if fallback_authored_threat else [(fallback, "hardening")])
    assert summary.overall_status == "BLOCKED_CRITICAL_RISK"
    assert (summary.blackbox_security_breaches, summary.blackbox_hardening_recommendations) == (1, 0)
