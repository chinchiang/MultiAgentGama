"""宣告段落（GLOSSARY：Declaration passage；#437，docs/adr/0004）：超過 4,000 token 的宣告文件，每次呼叫依它的威脅或程式碼
挑出相關的段落送進提示，而不是截取開頭。在 `clean_live_run` 上跑整個 pipeline，也直接測挑選。
Declaration passages (GLOSSARY: Declaration passage; #437, docs/adr/0004): a declaration document over 4,000 tokens
reaches each call's prompt as the passages its threats or code need, not as its opening. Runs the whole pipeline on
`clean_live_run` and tests the selection directly."""
import json
import re

from test_hardening_recommendation import _responder

from vibeharness.core.codecontext import estimate_tokens

# 與乾淨目標的威脅、符號都沒有共同詞的填充段落 ／ Filler sections sharing no term with the clean target's threat or symbols
_FILLER = "Packaging rules for release artefacts number {n} are listed here in their published order. " * 6

# 只有這段條文與威脅（"A sum could be wrong"、calc.py 的 add）有共同的詞
# Only this clause shares terms with the threat ("A sum could be wrong", add in calc.py)
_CLAUSE = ("The add function in calc.py may return a wrong sum to its caller; CALC-SUM-007 says the caller "
           "checks every sum itself.")


def _spec(before=40, after=20):
    """一份大於 4,000 token 的規格：`before` 個填充段落、條文、再 `after` 個填充段落。
    A specification over 4,000 tokens: `before` filler sections, the clause, then `after` more."""
    sections = [f"## Release rule {n}\n\n{_FILLER.format(n=n)}\n" for n in range(before)]
    sections.append(f"## CALC-SUM-007 Sums\n\n{_CLAUSE}\n")
    sections += [f"## Release rule {n}\n\n{_FILLER.format(n=n)}\n" for n in range(before, before + after)]
    return "# Toolkit specification\n\n" + "\n".join(sections)


def _declaration_block(prompt, path):
    """提示裡 `path` 這份宣告文件的不可信內容（找不到時是 None）。
    The untrusted block of the declaration document `path` in a prompt (None when it is missing)."""
    head = prompt.find(f"Declaration document {path} ")
    if head < 0:
        return None
    start = re.compile(r'<untrusted_target_code nonce="[0-9a-f]{32}">').search(prompt, head).end()
    return prompt[start:prompt.index('</untrusted_target_code nonce="', start)]


def _recording(prompts, **kwargs):
    """乾淨的回答（攻擊測試失敗、分類票 defect），記下威脅建模與分類提示。
    The clean answers (the attack test fails, classification votes defect), recording the modeler and classifier
    prompts."""
    from threading import Lock

    base = _responder(lambda alias, test_id: "defect", **kwargs)
    # 呼叫在 fan_out 的執行緒上跑 ／ Calls run on fan_out threads
    lock = Lock()

    def answer(system, user):
        kind = ("modeler" if "Threat Modeling Specialist" in system
                else "classifier" if "independent black-box failure classifier" in system else None)
        if kind:
            with lock:
                prompts.append((kind, user))
        return base(system, user)
    return answer


def _docs(cfg):
    cfg["global"]["trust_boundary_docs"] = ["docs/spec.md"]


def test_a_clause_past_the_first_4000_tokens_reaches_the_modeler_and_the_classifier(clean_live_run):
    """#437 Acceptance：條文在 4,000 token 之後、和威脅與程式碼有共同的詞，它仍進到威脅建模與分類的提示，以不可信內容送出，
    每份文件的內容不超過 4,000 token。
    #437 Acceptance: a clause past the first 4,000 tokens that shares terms with the threat and the code still reaches
    the threat modeler's and the classifier's prompts, as untrusted content, each document's block within 4,000
    tokens."""
    spec = _spec()
    assert estimate_tokens(spec[:spec.index(_CLAUSE)]) > 4000
    prompts = []
    clean_live_run(config=_docs, files={"docs/spec.md": spec}, responder=_recording(prompts))
    assert {kind for kind, _ in prompts} == {"modeler", "classifier"}
    for kind, user in prompts:
        block = _declaration_block(user, "docs/spec.md")
        assert block is not None and _CLAUSE in block, f"{kind}: the clause is missing"
        assert estimate_tokens(block) <= 4000, f"{kind}: {estimate_tokens(block)} tokens"


# --- 切段與挑選（直接測） ／ Splitting and selection (tested directly) ------------------------------------------

def _split(text, **kwargs):
    from vibeharness.core.declarations import split_passages
    return split_passages(text, **kwargs)


def _pick(passages, queries, budget=4000):
    from vibeharness.core.declarations import select_passages
    return [p.heading for p in select_passages(passages, queries, budget)]


def test_a_document_splits_at_headings_named_by_their_path_with_line_ranges():
    """#437 決定 1：一個標題到下一個標題是一段，名稱是標題路徑，行號從 1 起算；第一個標題之前的文字自成一段，程式碼區塊裡
    的 `#` 不是標題。
    #437 decision 1: a heading up to the next heading is a passage named by its heading path, with 1-based line
    numbers; text before the first heading is a passage of its own, and a `#` inside a code fence is no heading."""
    # 第 n 行是 lines[n - 1] ／ Line n is lines[n - 1]
    lines = ["Preamble line.", "# Spec", "Intro.", "## Data", "```sh", "# not a heading", "```", "### Files",
             "Files are local.", "", "## Network", "No network."]
    text = "\n".join(lines) + "\n"
    got = [(p.heading, p.line_start, p.line_end) for p in _split(text)]
    assert got == [("", 1, 1), ("Spec", 2, 3), ("Spec > Data", 4, 7), ("Spec > Data > Files", 8, 9),
                   ("Spec > Network", 11, 12)]


def test_a_document_without_headings_splits_at_blank_lines():
    """#437 決定 1：沒有標題的文件依空行切。 ／ #437 decision 1: a document without headings splits at blank lines."""
    got = [(p.heading, p.line_start, p.line_end, p.text) for p in _split("one\ntwo\n\n\nthree\n")]
    assert got == [("", 1, 2, "one\ntwo"), ("", 5, 5, "three")]


def test_a_passage_over_the_cap_splits_at_blank_lines_and_every_piece_fits():
    """#437 決定 12：單一段落最多 1,000 token，更長的在段內依空行再切，每一塊都在上限內、保留標題路徑，涵蓋原本的每一行。
    #437 decision 12: a passage takes at most 1,000 tokens; a longer one splits at its blank lines, each piece within
    the cap, keeping the heading path and covering every original line."""
    paragraphs = [f"Paragraph {n}: " + "word " * 300 for n in range(10)]
    text = "## Long\n\n" + "\n\n".join(paragraphs) + "\n"
    pieces = _split(text)
    assert len(pieces) > 1
    assert all(p.heading == "Long" and p.tokens <= 1000 for p in pieces)
    joined = "\n".join(p.text for p in pieces)
    assert all(para.strip() in joined for para in paragraphs)
    assert pieces[0].line_start == 1 and pieces[-1].line_end == 3 + 2 * (len(paragraphs) - 1)


def test_trust_model_passages_go_in_first_whatever_their_score_up_to_half_the_budget():
    """#437 決定 7：標題含 8 個詞之一的段落（例如 "Security"、「信任邊界」）不論分數先放入，最多用掉一半預算；其他段落沒有
    分數就不放。
    #437 decision 7: passages whose heading holds one of the 8 terms ("Security", 信任邊界, ...) go in first whatever
    their score, using at most half the budget; other passages with no score stay out."""
    body = "filler " * 150
    text = "\n".join(f"## {title}\n\n{body}\n" for title in
                     ("Overview", "Security model", "信任邊界", "Attackers", "Threat Model notes", "Usage"))
    passages = _split(text)
    budget = 2 * (passages[1].tokens + passages[2].tokens)  # 一半的預算剛好放得下兩段 ／ half the budget fits exactly two
    assert _pick(passages, ["unrelated query"], budget) == ["Security model", "信任邊界"]


def test_queries_take_turns_and_the_first_listed_gets_its_best_passage_when_the_budget_runs_short():
    """#437 決定 8、9：每個查詢依列出的順序輪流拿自己分數最高的段落；預算不夠時列在前面的先拿到。
    #437 decisions 8 and 9: queries take turns, in listed order, each taking its best-scoring passage; when the
    budget runs short the one listed first gets its passage."""
    text = ("## Alpha\n\nThe manifest loader reads manifest files.\n\n"
            "## Beta\n\nThe manifest is signed.\n\n"
            "## Gamma\n\nThe token cache expires tokens.\n\n"
            "## Delta\n\nNothing here.\n")
    passages = _split(text)
    queries = ["manifest loader", "token cache"]
    assert _pick(passages, queries) == ["Alpha", "Beta", "Gamma"]
    one = passages[0].tokens
    assert _pick(passages, queries, budget=one + passages[2].tokens) == ["Alpha", "Gamma"]
    assert _pick(passages, queries, budget=one) == ["Alpha"]


def test_a_tie_goes_to_the_earlier_passage():
    """#437 決定 8：同分時文件裡較前面的段落優先。 ／ #437 decision 8: a tie goes to the earlier passage."""
    passages = _split("## First\n\nThe ledger.\n\n## Second\n\nThe ledger.\n")
    assert _pick(passages, ["ledger"], budget=passages[0].tokens) == ["First"]


def test_identifiers_match_across_languages_and_cjk_bigrams_only_for_a_cjk_query():
    """#437 決定 6：識別字（`MAZ_SUPABASE_BIN`、`TK-SUP-002`）讓英文查詢挑到中文條文；中文二字組只在查詢含中文時比對。
    #437 decision 6: identifiers (`MAZ_SUPABASE_BIN`, `TK-SUP-002`) let an English query pick a Chinese clause; CJK
    bigrams match only for a query holding CJK text."""
    text = ("## TK-SUP-002\n\n`MAZ_SUPABASE_BIN` 由本機使用者設定。\n\n"
            "## 本機\n\n本機使用者是受信任的。\n\n"
            "## Other\n\nUnrelated English text.\n")
    passages = _split(text)
    assert _pick(passages, ["The MAZ_SUPABASE_BIN override"]) == ["TK-SUP-002"]
    assert _pick(passages, ["TK-SUP-002 binary"]) == ["TK-SUP-002"]
    assert _pick(passages, ["本機使用者"]) == ["TK-SUP-002", "本機"]
    assert _pick(passages, ["local user"]) == []


def test_an_english_query_ranks_as_if_the_cjk_text_were_not_there():
    """#437 決定 6：查詢不含中文時不加二字組，所以中文內容不會把段落拉長、壓低它的 BM25 分數：較短（英文詞較少）的段落
    排前面。
    #437 decision 6: without CJK in the query no bigrams are added, so CJK text does not lengthen a passage and lower
    its BM25 score: the passage with fewer English terms ranks first."""
    passages = _split("## A\n\nledger " + "本機使用者設定" * 30 + "\n\n## B\n\nledger alpha beta gamma\n")
    assert _pick(passages, ["ledger"], budget=max(p.tokens for p in passages)) == ["A"]


def test_a_document_that_fits_goes_in_whole_and_the_report_says_so(clean_live_run, tmp_path):
    """#437 決定 13：放得下 4,000 token 的文件整份照原順序放入，不挑選（提示裡沒有段落標頭）；report.json 每次呼叫都記成
    整份放入。
    #437 decision 13: a document within 4,000 tokens goes in whole, in order, with no selection (no passage headers in
    the prompt); report.json records every call as carrying it whole."""
    short = "# Notes\n\nPackaging rules come first.\n\n## Later\n\nThe add function trusts its caller.\n"
    prompts = []
    clean_live_run(config=_docs, files={"docs/spec.md": short}, responder=_recording(prompts),
                   report="whole.json", output_format="json")
    # Windows 上 write_text 把 \n 寫成 \r\n，整份放入時原文照樣保留 ／ On Windows write_text writes \n as \r\n, which a
    # whole document keeps as it is
    assert prompts and all(_declaration_block(user, "docs/spec.md").replace("\r\n", "\n").strip() == short.strip()
                           for _, user in prompts)
    declared = json.loads((tmp_path / "whole.json").read_text(encoding="utf-8"))["summary"]["run"]["declarations"]
    assert [(d["path"], d["whole"], d["included"]) for d in declared["documents"]] == [("docs/spec.md", True, [])]
    assert declared["calls"] and all(c["whole"] and c["passages"] == [] for c in declared["calls"])


def test_the_report_records_which_passages_each_call_carried(clean_live_run, tmp_path):
    """#437 決定 10：report.json 記下每次呼叫（威脅建模批次、每位驗證者的分類批次）帶了哪些段落；report.md 依文件寫出至少
    放入過一次的段落（標題路徑與行號範圍）。
    #437 decision 10: report.json records which passages each call (each threat-modeling batch, each verifier's
    classification batch) carried; report.md lists, per document, the passages included at least once (heading path
    and line range)."""
    spec = _spec()
    line = spec[:spec.index("## CALC-SUM-007")].count("\n") + 1
    clean_live_run(config=_docs, files={"docs/spec.md": spec}, responder=_recording([]),
                   report="calls.json", output_format="json")
    declared = json.loads((tmp_path / "calls.json").read_text(encoding="utf-8"))["summary"]["run"]["declarations"]
    calls = {c["call"]: c for c in declared["calls"]}
    assert set(calls) == {"threat modeling batch 1", "hardening classification whitebox_verifier_gemini batch 1",
                          "hardening classification whitebox_verifier_glm batch 1"}, sorted(calls)
    for name, call in calls.items():
        assert not call["whole"] and call["path"] == "docs/spec.md"
        assert ("Toolkit specification > CALC-SUM-007 Sums", line, line + 2) in [
            (p["heading"], p["line_start"], p["line_end"]) for p in call["passages"]], name
    clean_live_run(config=_docs, responder=_recording([]), report="calls.md")
    markdown = (tmp_path / "calls.md").read_text(encoding="utf-8")
    listed = [row for row in markdown.splitlines() if "Toolkit specification > CALC-SUM-007 Sums" in row]
    assert len(listed) == 1 and f"(lines {line}-{line + 2})" in listed[0], listed


def test_only_a_passages_own_heading_makes_it_a_trust_model_passage():
    """#440（撤回 #439 審查時的標題路徑規則）：只看段落自己的標題：`## Security` 本身是信任模型段落，它底下標題不含詞表
    的 `####` 子條文不是，沒有分數就不放。
    #440 (reverting #439's heading-path rule from review): only the passage's own heading counts: `## Security`
    itself is a trust-model passage, while a `####` clause under it whose heading holds no listed term is not, and
    with no score it stays out."""
    body = "filler " * 40
    passages = _split(f"# Spec\n\n## Security\n\n{body}\n\n#### TK-ARC-002\n\n{body}\n\n## Usage\n\n{body}\n")
    assert _pick(passages, ["unrelated query"]) == ["Spec > Security"]


def test_the_block_stays_within_the_budget_with_many_short_passages():
    """#437 決定 3：每份文件每次呼叫最多 4,000 token，段落之間的分隔也算在內：數百個短段落（每段長度剛好讓 token 數
    無條件進位不留餘裕）挑滿之後，整段仍在上限內。
    #437 decision 3: at most 4,000 tokens per document per call, the separators between passages included: with
    hundreds of short passages (each sized so its rounded-up tokens leave no slack) picked to the full, the block
    stays within the cap."""
    from vibeharness.core.agent_call import Untrusted
    from vibeharness.core.declarations import Declarations

    sections, line = [], 1
    for n in range(1600):
        header = f"[R{n}, lines {line}-{line + 2}]\n## R{n}\n\nledger"
        # rendered() 的長度是 7 的倍數，估計的 token 數（3.5 個字元一個）無條件進位不留餘裕
        # rendered() is a multiple of 7 long, so its estimated tokens (3.5 characters each) round up with no slack
        pad = "x" * (-(len(header) + 1) % 7)
        sections.append(f"## R{n}\n\nledger{pad}\n")
        line += 4
    declarations = Declarations(texts={"d.md": "\n".join(sections)})
    parts = declarations.prompt_parts("call", ["ledger"])
    (block,) = [p.text for p in parts if isinstance(p, Untrusted)]
    assert block.count("ledger") > 300
    assert estimate_tokens(block) <= 4000, estimate_tokens(block)


def _zeta_shaped_spec():
    """仿 MultiAgentZeta 規格（#440）：先是一整章「安全需求取得」，底下的小節合計超過一半的預算，信任邊界的條文在後面。
    Shaped like MultiAgentZeta's specification (#440): a whole "安全需求取得" (security requirements) chapter first,
    whose sections together pass half the budget, and the trust-boundary clause after it."""
    requirement = "需求內容與確認流程說明。" * 60
    return ("# 規格\n\n"
            "## 2. 安全需求取得（`REQ`）\n\n"
            + "".join(f"### 定義：需求{n}\n\n{requirement}\n\n" for n in range(3))
            + "## 3. 架構、信任邊界與元件權限（`ARC`）\n\n"
            "#### TK-ARC-002 五個信任邊界\n\n操作者與本機使用者在信任的一側。\n")


def test_a_trust_boundary_clause_after_a_security_requirements_chapter_is_picked():
    """#440：信任模型段落只比對段落自己的標題：「安全需求取得」一章底下的小節不因父標題含「安全」而算進來，
    所以後面的 `TK-ARC-002 五個信任邊界` 仍放得進一半的預算。
    #440: a trust-model passage matches on its own heading only, so the sections under a "安全需求取得" chapter do not
    count because their parent holds 安全, and `TK-ARC-002 五個信任邊界` after them still fits half the budget."""
    passages = _split(_zeta_shaped_spec())
    assert sum(p.tokens for p in passages if p.heading.endswith(("需求0", "需求1", "需求2"))) > 2000
    picked = _pick(passages, ["unrelated query"])
    assert "規格 > 3. 架構、信任邊界與元件權限（`ARC`） > TK-ARC-002 五個信任邊界" in picked, picked
    assert not any(h.endswith(("需求0", "需求1", "需求2")) for h in picked), picked


def test_a_term_inside_a_backtick_span_of_a_heading_does_not_make_a_trust_model_passage():
    """#440 決定 4：比對前去掉標題中的反引號片段，所以 `security_invoker`、`SECURITY DEFINER` 這類識別字不算詞表的詞；
    反引號以外的 "Security" 照樣算。
    #440 decision 4: backtick spans are removed from a heading before matching, so identifiers such as
    `security_invoker` and `SECURITY DEFINER` are no listed term; "Security" outside backticks still is."""
    body = "filler " * 40
    passages = _split(f"## TK-DYN-005 `security_invoker` views\n\n{body}\n\n"
                      f"## TK-DYN-006 no `SECURITY DEFINER` functions\n\n{body}\n\n"
                      f"## Security model\n\n{body}\n")
    assert _pick(passages, ["unrelated query"]) == ["Security model"]


def test_a_trust_model_passage_too_large_for_what_is_left_is_skipped_and_a_later_one_goes_in():
    """#440 決定 5：信任模型段落依原文順序放入；放不下剩下的一半預算的那段跳過，後面放得下的照樣放入（不再整個停下）。
    #440 decision 5: trust-model passages go in in document order; one too large for what is left of the half budget
    is skipped and a later one that fits still goes in (selection no longer stops there)."""
    text = "".join(f"## Security {name}\n\n{'filler ' * size}\n\n"
                   for name, size in (("A", 40), ("B", 40), ("C", 120), ("D", 10)))
    a, b, c, d = _split(text)
    assert c.tokens > d.tokens
    budget = 2 * (a.tokens + b.tokens + d.tokens)  # 一半的預算剛好放得下 A、B、D ／ half the budget fits A, B and D exactly
    assert _pick([a, b, c, d], ["unrelated query"], budget) == ["Security A", "Security B", "Security D"]


def test_the_bm25_turns_stop_at_the_first_passage_that_does_not_fit():
    """#437 決定 8、#440 決定 5：BM25 輪流挑時，輪到的段落放不下就停，不跳過去找較小的（跳過只用在信任模型段落）：
    第二個查詢分數最高的段落放不下時，它分數較低、放得下的段落也不放。
    #437 decision 8, #440 decision 5: in the BM25 turns, selection stops at the first passage that does not fit and
    does not skip to a smaller one (skipping is for trust-model passages only): when the second query's best passage
    does not fit, its lower-scoring one that would fit stays out too."""
    passages = _split("## One\n\nalpha.\n\n## Two\n\n" + "beta " * 200 + "\n\n## Three\n\nbeta.\n")
    one, two, three = passages
    assert two.tokens > three.tokens
    budget = one.tokens + three.tokens  # 放得下 One 與 Three，放不下 Two ／ fits One and Three, not Two
    assert _pick(passages, ["alpha"], budget) == ["One"]
    assert _pick(passages, ["beta"], 1000) == ["Two", "Three"]  # 預算夠時 Two 分數較高 ／ with room, Two scores higher
    assert _pick(passages, ["alpha", "beta"], budget) == ["One"]


def test_an_english_threat_picks_a_chinese_clause_through_the_term_map():
    """#441 決定 2、7：英文威脅與中文條文沒有共同的識別字時，內建的中英資安詞對照表把查詢裡的 credential、environment
    variable 補上「憑證」、「環境變數」，中文二字組因此比對得到那段條文；無關的段落仍不放。
    #441 decisions 2 and 7: when an English threat and a Chinese clause share no identifier, the built-in term map
    appends 憑證 and 環境變數 for the query's credential and environment variable, so CJK bigrams reach that clause; an
    unrelated passage stays out."""
    passages = _split("## 條文甲\n\n觀測者的憑證不得出現在環境變數。\n\n## 條文乙\n\n報表格式與欄位順序。\n")
    assert _pick(passages, ["The credential is passed to the child process in an environment variable"]) == ["條文甲"]


def test_a_clause_id_the_query_names_goes_in_first_though_its_bm25_rank_is_low():
    """#441 決定 1、5、11：段落自己標題的第一個詞是查詢裡也有的條文編號時，它在 BM25 輪流挑之前先放入（上限是預算的
    1/4）；這裡 8 段內文提到同一個編號又多次比對到 "ledger"，BM25 會先用它們把預算填滿。
    #441 decisions 1, 5 and 11: a passage whose own heading starts with a clause id the query also holds goes in before
    the BM25 turns (capped at 1/4 of the budget); here 8 passages mention the same id in their body and match
    "ledger" many times, so BM25 alone fills the budget with them."""
    ledgers = "".join(f"## TK-LED-{n:03d} Ledger\n\nledger ledger ledger, see TK-IDN-005.\n\n" for n in range(8))
    passages = _split(ledgers + "## TK-IDN-005 觀測者憑證只留在控制區\n\n憑證不得交給子程序。\n")
    named = passages[-1]
    budget = 4 * named.tokens  # 1/4 的上限剛好放得下它 ／ the 1/4 cap fits it exactly
    assert sum(p.tokens for p in passages[:-1]) > budget - named.tokens
    assert "TK-IDN-005 觀測者憑證只留在控制區" in _pick(passages, ["The ledger writes skip TK-IDN-005"], budget)


def test_a_threat_modeling_batch_takes_clause_ids_from_the_targets_code():
    """#441 決定 6：威脅建模批次的查詢也取這批符號原始碼裡、等於某段標題開頭條文編號的識別字（只取這些），所以程式碼
    註解引用的 `TK-SUP-002` 讓那段條文放入；原始碼裡其他的字不進查詢。
    #441 decision 6: a threat-modeling batch's query also takes the identifiers in its symbols' source that equal the
    clause id opening some passage's heading (those only), so `TK-SUP-002` cited in a code comment brings that
    clause in; nothing else from the source enters the query."""
    from vibeharness.core.declarations import batch_query, clause_id
    from vibeharness.core.models import CodeSymbol

    passages = _split("## TK-SUP-002 工具包自身的供應鏈\n\n容器映像須固定版本與摘要。\n\n"
                      "## TK-OPS-001 營運\n\n每日備份。\n")
    source = "def pull():\n    # TK-SUP-002: pin by digest; see TK-XYZ-999 and run_backup_job\n    return 1\n"
    symbol = CodeSymbol(name="pull", symbol_type="function", file_path="pull.py", line_start=1, line_end=3,
                        signature="def pull()", source_code=source)
    query = batch_query([symbol], None, {clause_id(p) for p in passages} - {""})
    assert "TK-SUP-002" in query and "TK-XYZ-999" not in query and "run_backup_job" not in query
    assert "TK-SUP-002 工具包自身的供應鏈" in _pick(passages, [query])


def test_named_clauses_stop_at_their_cap_and_skip_one_that_does_not_fit():
    """#441 決定 11、12：點名的條文段落依查詢裡編號的順序放入，最多預算的 1/4；放不下的（B）跳過，後面放得下的（C）照樣
    放入。附錄段落重複提到三個編號，BM25 排它在最前面，但它放不下剩下的預算，所以 BM25 輪流挑一開始就停了。
    #441 decisions 11 and 12: named passages go in in the order the query names them, up to 1/4 of the budget; one
    that does not fit (B) is skipped and a later one that fits (C) still goes in. The appendix repeats all three ids,
    so BM25 ranks it first, and it does not fit what is left, so the BM25 turns stop at once."""
    text = ("## TK-A-001 甲\n\n" + "甲" * 150 + "\n\n## TK-B-002 乙\n\n" + "乙" * 120 + "\n\n"
            "## TK-C-003 丙\n\n" + "丙" * 100 + "\n\n## 附錄\n\n" + "TK-A-001 TK-B-002 TK-C-003 " * 3 + "附" * 900 + "\n")
    a, b, c, appendix = _split(text)
    budget = 4 * (a.tokens + c.tokens)  # 1/4 的上限剛好放得下 A 與 C ／ the 1/4 cap fits A and C exactly
    assert b.tokens > c.tokens and appendix.tokens > budget - a.tokens - c.tokens
    assert _pick([a, b, c, appendix], ["Names TK-A-001, then TK-B-002, then TK-C-003"], budget) == [
        "TK-A-001 甲", "TK-C-003 丙"]


_OPS_CLAUSE = "## TK-OPS-042 營運規則\n\n每日備份並保存三十天。\n"
_CALC_CITING = ('def add(a, b):\n    """Return the sum of a and b."""\n    # TK-OPS-042: keep the backup rule\n'
                "    return a + b\n")


def _threat_modeling_passages(declared, path):
    """report.json 裡每個威脅建模批次放了 `path` 的哪些段落（標題路徑）。
    The heading paths of `path`'s passages that each threat-modeling batch carried, from report.json."""
    return [[p["heading"] for p in c["passages"]] for c in declared["calls"]
            if c["call"].startswith("threat modeling") and c["path"] == path]


def test_a_clause_id_cited_in_the_targets_code_reaches_the_threat_modeling_prompt(clean_live_run, tmp_path):
    """#441 決定 6：目標程式碼的註解引用條文編號時，威脅建模批次放入那段條文（`prompt_parts` 依文件把條文編號交給
    `batch_query`）；那段條文是中文，與程式碼沒有其他共同的詞。
    #441 decision 6: when the target's code cites a clause id in a comment, the threat-modeling batch carries that
    clause (`prompt_parts` hands each document's clause ids to `batch_query`); the clause is Chinese and shares no other term with
    the code."""
    clean_live_run(config=_docs, files={"docs/spec.md": _spec() + "\n" + _OPS_CLAUSE, "calc.py": _CALC_CITING},
                   responder=_recording([]), report="cited.json", output_format="json")
    declared = json.loads((tmp_path / "cited.json").read_text(encoding="utf-8"))["summary"]["run"]["declarations"]
    batches = _threat_modeling_passages(declared, "docs/spec.md")
    assert batches and all(any(h.endswith("TK-OPS-042 營運規則") for h in headings) for headings in batches), batches


def test_a_clause_id_cited_in_code_only_reaches_the_document_whose_heading_it_opens(clean_live_run, tmp_path):
    """#441 決定 6（審查後依文件過濾）：程式碼引用的條文編號只進到「標題以它開頭」的那份文件的查詢；另一份只在內文
    提到同一個編號的文件，不因此放入那一段。
    #441 decision 6 (filtered per document after review): a clause id the code cites enters the query of the document
    whose heading it opens only; another document that merely mentions the same id in a body does not take that
    passage because of it."""
    def two_docs(cfg):
        cfg["global"]["trust_boundary_docs"] = ["docs/a.md", "docs/b.md"]

    other = _spec().replace("Toolkit specification", "Operations notes") + "\n## Cross references\n\n參見 TK-OPS-042。\n"
    clean_live_run(config=two_docs, files={"docs/a.md": _spec() + "\n" + _OPS_CLAUSE, "docs/b.md": other,
                                           "calc.py": _CALC_CITING},
                   responder=_recording([]), report="two.json", output_format="json")
    declared = json.loads((tmp_path / "two.json").read_text(encoding="utf-8"))["summary"]["run"]["declarations"]
    a = _threat_modeling_passages(declared, "docs/a.md")
    assert a and all(any(h.endswith("TK-OPS-042 營運規則") for h in headings) for headings in a), a
    b = _threat_modeling_passages(declared, "docs/b.md")
    assert b and not any("Operations notes > Cross references" in headings for headings in b), b


def test_a_term_map_phrase_matches_across_line_breaks_and_repeated_spaces():
    """#441 決定 14（審查後）：比對對照表前，查詢裡連續的空白與換行收成一個空格，所以跨行的 "supply\\nchain" 也補上
    「供應鏈」。
    #441 decision 14 (after review): before the term map is matched, runs of whitespace in the query become one
    space, so "supply\\nchain" split across lines also gets 供應鏈."""
    passages = _split("## 條文甲\n\n工具包自身的供應鏈須固定版本。\n\n## 條文乙\n\n報表格式。\n")
    assert _pick(passages, ["Pins in the supply\nchain are never checked"]) == ["條文甲"]
    assert _pick(passages, ["Pins in the supply   chain are never checked"]) == ["條文甲"]


def test_a_clause_id_followed_by_punctuation_still_names_its_passage():
    """#441 決定 5（審查後）：標題第一個詞結尾的標點（例如全形冒號）先去掉再比對，所以「TK-IDN-005：觀測者憑證」仍是
    條文編號 TK-IDN-005 的段落。
    #441 decision 5 (after review): punctuation ending the heading's first word (a full-width colon, say) is dropped
    before matching, so "TK-IDN-005：觀測者憑證" is still the passage of clause id TK-IDN-005."""
    from vibeharness.core.declarations import clause_id

    passages = _split("## TK-IDN-005：觀測者憑證\n\n憑證只留在控制區。\n\n## TK-IDN-006. 其他\n\n其他。\n")
    assert [clause_id(p) for p in passages] == ["TK-IDN-005", "TK-IDN-006"]


def test_a_clause_id_ends_at_any_non_identifier_character_and_holds_a_digit_and_a_hyphen():
    """#441 決定 5（第二次審查後）：條文編號是標題第一個詞開頭、最長的一段識別字（去掉結尾的 `.`、`/`、`-`），後面接
    任何非識別字字元都算結束（括號、驚嘆號、引號、中文字）；抓出來的那一段本身要含數字與 `-`，否則不是條文編號。
    #441 decision 5 (after the second review): a clause id is the longest identifier run opening the heading's first
    word (trailing `.`, `/`, `-` dropped), ended by any non-identifier character (brackets, an exclamation mark, quotes,
    CJK text); the run itself must hold a digit and a `-`, else it is no clause id."""
    from vibeharness.core.declarations import clause_id

    cases = {
        "TK-IDN-005（觀測者）": "TK-IDN-005", "TK-IDN-005(x)": "TK-IDN-005", "TK-IDN-005! 標題": "TK-IDN-005",
        "TK-IDN-005」": "TK-IDN-005", "TK-IDN-005—說明": "TK-IDN-005", "v1.2-beta! 標題": "v1.2-beta",
        "Rule.A-1? 標題": "Rule.A-1", "abc.d-x 標題": "", "v0.1 驗收": "", "`TK-IDN-005` 標題": "",
        "定義：TK-IDN-005": "",
    }
    got = {h: clause_id(_split(f"## {h}\n\nx\n")[0]) for h in cases}
    assert got == cases


def test_only_the_original_heading_can_name_a_clause():
    from vibeharness.core.declarations import clause_id

    sections = _split("# Parent\n## TK-A-001 Foo > Bar\n## Other > TK-A-001 Foo\n## ./TK-B-002. Title")
    assert [clause_id(p) for p in sections] == ["", "TK-A-001", "", "TK-B-002"]


def test_long_heading_runs_finish_within_the_parsing_budget():
    import time

    start = time.monotonic()
    headings = _split("# x" + " " * 9000 + "y\n## " + "`" * 4400 + " Security ###\n")
    elapsed = time.monotonic() - start
    assert elapsed < 0.45, elapsed
    assert len(headings) == 2
    assert headings[1].trust_model and headings[1].heading.endswith("Security")
