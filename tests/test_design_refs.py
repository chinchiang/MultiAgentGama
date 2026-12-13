"""設計文件 `path:line` 引用的檢查（`scripts/recite_design_refs.py`）。
程式碼移動了行號而文件沒有跟著重新對應時，這裡會失敗；修法是先 commit 程式碼，再跑
`python scripts/recite_design_refs.py`。
Checks of the `path:line` references in the design documents (`scripts/recite_design_refs.py`). These fail when
code moved lines and the documents were not remapped; the fix is to commit the code, then run
`python scripts/recite_design_refs.py`."""

import importlib.util
import os
import sys
from collections import defaultdict

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("recite_design_refs",
                                               os.path.join(REPO_ROOT, "scripts", "recite_design_refs.py"))
assert _spec and _spec.loader
refs_tool = importlib.util.module_from_spec(_spec)
# dataclass 需要模組已登記在 sys.modules
# dataclass needs the module registered in sys.modules
sys.modules[_spec.name] = refs_tool
_spec.loader.exec_module(refs_tool)

FIX_HINT = "commit the code, then run `python scripts/recite_design_refs.py` and check what it lists"


def _doc(path):
    with open(os.path.join(REPO_ROOT, path), encoding="utf-8") as f:
        return f.read()


@pytest.mark.parametrize("doc", refs_tool.DOCS)
def test_every_design_reference_lands_on_the_code_it_names(doc):
    """每個引用都在檔案範圍內；緊跟在名稱後面的引用落在那個名稱的定義或使用處，索引項目正好是定義那一行。
    Every reference is inside its file; one right after a name lands on that name's definition or a use of it,
    and an index entry is exactly the definition line."""
    issues = refs_tool.check(_doc(doc))
    assert issues == [], f"{doc}: {FIX_HINT}\n" + "\n".join(issues)


def test_the_check_covers_most_references():
    """大部分引用都有名稱可以核對（防止解析器改壞後變成什麼都不檢查）；下限略低於目前的比例：#417 的括號綁定把它從
    約 80% 提高到約 85%，新引用就不會悄悄落回只檢查範圍。
    Most references have a name to verify against (so a broken parser cannot quietly check nothing); the floor sits
    just under the current share: #417's parenthesis binding raised it from about 80% to about 85%, so new
    references do not quietly fall back to a range-only check."""
    refs = refs_tool.parse_refs(_doc("docs/design.md"))
    assert len(refs) > 1000
    assert sum(1 for r in refs if r.names) > 0.85 * len(refs)
    assert sum(1 for r in refs if r.exact) > 350


def test_zh_and_en_design_documents_cite_the_same_lines_line_for_line():
    """中英設計文件逐行對應，每一行引用的檔案與行號也必須相同（只重新對應其中一份會失敗）。
    The zh / en design documents correspond line for line, and so must the files and lines each line cites
    (remapping only one of them fails)."""
    def by_line(doc):
        cited = defaultdict(list)
        for ref in refs_tool.parse_refs(_doc(doc)):
            cited[ref.line].append((ref.path, ref.start, ref.end))
        return {line: sorted(refs) for line, refs in cited.items()}
    assert by_line("docs/design.md") == by_line("docs/design.en.md")


def test_both_design_documents_cite_one_revision():
    """兩份文件的第 5 行與附錄 18 引用同一個 commit 或 tag。
    Line 5 and appendix 18 of both documents cite the same commit or tag."""
    revisions = set().union(*(refs_tool.cited_revision(_doc(d)) for d in refs_tool.DOCS))
    assert len(revisions) == 1, revisions
    for doc in refs_tool.DOCS:
        assert len(refs_tool.cited_revision(_doc(doc))) == 1


# --- 解析與重新對應 ------------------------------------------------------------------------------------------
# --- Parsing and remapping -----------------------------------------------------------------------------------

OLD_CODE = """\
LIMIT = 3


def alpha():
    return LIMIT


def beta():
    return alpha()
"""

# 檔頭多兩行，alpha 的本體多一行
# Two more lines at the top, one more line in alpha's body
NEW_CODE = """\
import os

LIMIT = 3


def alpha():
    value = LIMIT
    return value


def beta():
    return alpha()
"""

DOC = """\
# Design

`alpha`（`pkg/mod.py:4-5`）returns `LIMIT`，`:1`；`beta`，`:8-9` calls it (`:9`).
A bare file name such as `notes.py` does not switch files: `beta` (`:8-9`).

### 18.2 Index

- `pkg/mod.py`：`alpha` 4、`beta` 8、`LIMIT`／`alpha`（both）1-5
"""


def _reader(files):
    return lambda path: files.get(path)


def test_bare_references_resolve_to_the_last_full_path_and_names_anchor_adjacent_references():
    """`:N` 指向最近一次出現的完整路徑；只有緊跟在名稱後面的引用才指向那個名稱；索引的單一名稱項目要求精確。
    `:N` resolves to the full path named last; only a reference right after a name points at it; an index entry
    with one name is exact."""
    refs = refs_tool.parse_refs(DOC)
    assert [(r.path, r.span, r.names, r.exact) for r in refs] == [
        ("pkg/mod.py", "4-5", ("alpha",), False),
        ("pkg/mod.py", "1", ("LIMIT",), False),
        ("pkg/mod.py", "8-9", ("beta",), False),
        ("pkg/mod.py", "9", (), False),
        ("pkg/mod.py", "8-9", ("beta",), False),
        ("pkg/mod.py", "4", ("alpha",), True),
        ("pkg/mod.py", "8", ("beta",), True),
        ("pkg/mod.py", "1-5", ("LIMIT", "alpha"), False),
    ]


def test_check_reports_references_left_behind_by_moved_code():
    """程式碼移動後沒有重新對應的引用會被列出；對應前的程式碼則全部通過。
    References not remapped after the code moved are listed; against the code they were written for, all pass."""
    assert refs_tool.check(DOC, _reader({"pkg/mod.py": OLD_CODE})) == []
    issues = refs_tool.check(DOC, _reader({"pkg/mod.py": NEW_CODE}))
    assert issues[0] == "3: alpha pkg/mod.py:4-5: does not land on alpha 6-8"
    assert any(issue.startswith("8: alpha pkg/mod.py:4:") for issue in issues)
    assert refs_tool.check(DOC, _reader({})) == [f"{line}: {label}pkg/mod.py:{span}: file not found" for line, label, span in [
        (3, "alpha ", "4-5"), (3, "LIMIT ", "1"), (3, "beta ", "8-9"), (3, "", "9"), (4, "beta ", "8-9"),
        (8, "alpha ", "4"), (8, "beta ", "8"), (8, "LIMIT/alpha ", "1-5")]]


def test_recite_maps_every_reference_form_to_the_new_code():
    """重新對應後三種寫法都指向新版的程式碼，而且通過檢查；改動區塊裡的行以名稱的定義為錨點。
    After remapping all three forms point at the new code and pass the check; a line inside a changed block is
    anchored on the name's definition."""
    new_doc, unresolved = refs_tool.recite(DOC, _reader({"pkg/mod.py": OLD_CODE}),
                                           _reader({"pkg/mod.py": NEW_CODE}))
    assert unresolved == []
    assert "`alpha`（`pkg/mod.py:6-8`）returns `LIMIT`，`:3`；`beta`，`:11-12` calls it (`:12`)." in new_doc
    assert "- `pkg/mod.py`：`alpha` 6、`beta` 11、`LIMIT`／`alpha`（both）3-8" in new_doc
    assert refs_tool.check(new_doc, _reader({"pkg/mod.py": NEW_CODE})) == []


def test_recite_leaves_unmappable_references_alone_and_lists_them():
    """對應不到的引用（行被改掉、沒有可用的名稱）保留原值並列出，交給人核對。
    A reference that cannot be mapped (its line changed and no usable name) keeps its value and is listed for
    a human to check."""
    doc = "`pkg/mod.py:5` is the return.\n"
    new_doc, unresolved = refs_tool.recite(doc, _reader({"pkg/mod.py": OLD_CODE}), _reader({"pkg/mod.py": NEW_CODE}))
    assert new_doc == doc
    assert unresolved == ["1: pkg/mod.py:5"]


def test_recite_keeps_references_already_written_against_the_new_code():
    """已經照新版程式碼寫的引用（在新版落在名稱上、在舊版沒有）保留原值，也不列入人工核對；不會被再位移一次。
    A reference already written against the new code (it lands on its name in the new code but not in the old)
    keeps its value and is not listed for a hand check; it is not shifted a second time."""
    doc = ("`alpha`（`pkg/mod.py:6-8`）is the new function.\n"
           "\n### 18.2 Index\n\n- `pkg/mod.py`：`alpha` 6\n")
    new_doc, unresolved = refs_tool.recite(doc, _reader({"pkg/mod.py": OLD_CODE}), _reader({"pkg/mod.py": NEW_CODE}))
    assert new_doc == doc
    assert unresolved == []


def test_recite_keeps_a_reference_to_a_name_the_old_code_does_not_define():
    """跟程式碼同一個 commit 新增的名稱（舊版根本沒有定義）的引用，算沒有落在舊版上而保留；舊版的那幾行
    剛好對應得到新版，照 diff 位移會把它推離名稱（#136 的 `_INNERMOST_LOCATION_RE` 就是這樣）。
    A reference to a name added in the same commit as the code (the old code does not define it at all) counts
    as not landing in the old code and is kept; the old lines happen to map to the new code, and moving it
    through the diff would push it off its name (as with #136's `_INNERMOST_LOCATION_RE`)."""
    old = "def alpha():\n    return 1\n\n\ndef beta():\n    return 2\n"
    new = "LIMIT = 3\n\n\ndef gamma():\n    return LIMIT\n\n\n" + old
    doc = "`gamma`（`pkg/mod.py:4-5`）is new.\n"
    new_doc, unresolved = refs_tool.recite(doc, _reader({"pkg/mod.py": old}), _reader({"pkg/mod.py": new}))
    assert new_doc == doc
    assert unresolved == []


def test_with_revision_switches_between_a_commit_and_the_release_tag():
    """引用 commit 時附上「發布時改為 release tag」，引用 tag 時拿掉；中英兩種句型都改。
    Citing a commit adds "the release tag will replace it", citing a tag drops it; both the zh and en wordings
    are rewritten."""
    zh = "文中的 `path:line` 引用以 tag `v0.15.0` 的檔案為準。\n行號對應 tag `v0.15.0` 的程式碼；核對\n"
    en = ("Every `path:line` reference is to the files at tag `v0.15.0`.\n"
          "Line numbers refer to the code at tag `v0.15.0`; verify\n")
    zh_commit = refs_tool.with_revision(zh, "abc1234", tag=False)
    assert zh_commit == ("文中的 `path:line` 引用以 commit `abc1234` 的檔案為準（發布時改為 release tag）。\n"
                         "行號對應 commit `abc1234` 的程式碼（發布時改為 release tag）；核對\n")
    en_commit = refs_tool.with_revision(en, "abc1234", tag=False)
    assert en_commit == ("Every `path:line` reference is to the files at commit `abc1234` (the release tag will replace it).\n"
                         "Line numbers refer to the code at commit `abc1234` (the release tag will replace it); verify\n")
    assert refs_tool.with_revision(zh_commit, "v0.16.0", tag=True) == zh.replace("v0.15.0", "v0.16.0")
    assert refs_tool.with_revision(en_commit, "v0.16.0", tag=True) == en.replace("v0.15.0", "v0.16.0")
    assert refs_tool.cited_revision(zh_commit + en_commit) == {"abc1234"}


# --- 一般數字的表格：§4 資料模型、§10.2 證據缺口（#115） ----------------------------------------------------
# --- Plain-number tables: §4 data models, §10.2 evidence gaps (#115) ------------------------------------------

MODELS = "vibeharness/core/models.py"
GATE = "vibeharness/core/gate.py"

OLD_MODELS = """\
class Alpha:
    a: int


class Beta:
    b: int
    c: int
"""

# Alpha 多一個欄位：Alpha 的結尾與 Beta 整個往後移
# Alpha gains a field: Alpha's end and all of Beta move down
NEW_MODELS = """\
class Alpha:
    a: int
    z: int


class Beta:
    b: int
    c: int
"""

OLD_GATE = """\
class GapCode:
    FIRST = "first"
    SECOND = "second"


def gaps(x):
    out = []
    if x:
        out.append(GapCode.FIRST)
    if not x:
        out.append(GapCode.SECOND)
    return out
"""

# 函式開頭多兩行，兩個缺口都往後移兩行
# Two more lines at the top of the function: both gaps move down two lines
NEW_GATE = OLD_GATE.replace("    out = []\n", "    out = []\n    # normalised first\n    x = bool(x)\n")

TABLE_DOC = """\
# Design

## 4. Data models

| Type | Lines | Purpose |
| :--- | :--- | :--- |
| `Alpha` | 1-2 | the first |
| `Alpha`／`Beta` | 1-7 | both |

## 10. The quality gate

### 10.2 The complete evidence-gap list

| # | Lines (`gate.py`) | Condition | `GapCode` · `GateEvidence` field |
| :--- | :--- | :--- | :--- |
| 1 | 8-9 | x is set | `FIRST` · `call_log` |
| 2 | 10-11 | x is not set | `SECOND` · `scope.symbols_found` |
"""

OLD_FILES = {MODELS: OLD_MODELS, GATE: OLD_GATE}
NEW_FILES = {MODELS: NEW_MODELS, GATE: NEW_GATE}


def test_the_data_model_and_evidence_gap_tables_are_references():
    """§4 的列指向 models.py 的 class（範圍必須正好是定義範圍），§10.2 的列指向 gate.py、以最後一欄的 GapCode 為名稱。
    A §4 row points at classes in models.py (its range must be exactly their span), a §10.2 row at gate.py, named
    by the GapCode in its last cell."""
    refs = refs_tool.parse_refs(TABLE_DOC)
    assert [(r.line, r.path, r.span, r.names, r.whole) for r in refs] == [
        (7, MODELS, "1-2", ("Alpha",), True),
        (8, MODELS, "1-7", ("Alpha", "Beta"), True),
        (16, GATE, "8-9", ("FIRST",), False),
        (17, GATE, "10-11", ("SECOND",), False),
    ]
    assert refs_tool.check(TABLE_DOC, _reader(OLD_FILES)) == []


def test_check_reports_table_rows_left_behind_by_moved_code():
    """程式碼移動後：§4 只剩部分重疊的列（過去會被當成落在定義上）與 §10.2 範圍裡已經沒有 GapCode 的列都會被列出。
    After the code moved: a §4 row that still overlaps only part of its class (it used to count as landing on the
    definition) and a §10.2 row whose range no longer holds its GapCode are both listed."""
    assert refs_tool.check(TABLE_DOC, _reader(NEW_FILES)) == [
        f"7: Alpha {MODELS}:1-2: is not the span of Alpha 1-3",
        f"8: Alpha/Beta {MODELS}:1-7: is not the span of Alpha/Beta 1-8",
        f"16: FIRST {GATE}:8-9: does not land on FIRST 2",
        f"17: SECOND {GATE}:10-11: does not land on SECOND 3",
    ]


def test_recite_moves_the_table_rows_with_the_code():
    """重新對應後兩張表的列都指向新的程式碼，而且通過檢查。
    After remapping the rows of both tables point at the new code and pass the check."""
    new_doc, unresolved = refs_tool.recite(TABLE_DOC, _reader(OLD_FILES), _reader(NEW_FILES))
    assert unresolved == []
    assert "| `Alpha` | 1-3 | the first |" in new_doc and "| `Alpha`／`Beta` | 1-8 | both |" in new_doc
    assert "| 1 | 10-11 | x is set |" in new_doc and "| 2 | 12-13 | x is not set |" in new_doc
    assert refs_tool.check(new_doc, _reader(NEW_FILES)) == []


# #417：括號裡的行號綁定同一對括號內、排在它前面的反引號名稱，括號裡沒有時綁定緊接在括號前的名稱
# #417: a line number in a parenthesis binds to the backticked name before it in that parenthesis, or, when the
# parenthesis holds none, to the name right before it
PAREN_DOC = """\
`alpha` ("a quoted note", `pkg/mod.py:1`) cites the wrong line.
`alpha` ("a quoted note", `:4-5`) cites the right one.
The call (made from `beta`, see `:8-9`) is bound inside the parenthesis.
`alpha` returns early; see the note (`:1`), a reference no rule binds.
"""


def test_a_reference_in_a_parenthesis_binds_to_the_name_before_it():
    """`NAME` ("…", `:N`) 與括號裡排在前面的名稱都會綁定，行號錯了就列出來；#413 的
    `REASON_CALL_CRASHED`（「…」，`:255`）指到 docstring 卻一直通過（#417）。
    `NAME` ("…", `:N`) and a name earlier in the parenthesis both bind, so a wrong number is listed; #413's
    `REASON_CALL_CRASHED` ("…", `:255`) pointed at a docstring and kept passing (#417)."""
    refs = refs_tool.parse_refs(PAREN_DOC)
    assert [(r.line, r.span, r.names) for r in refs] == [
        (1, "1", ("alpha",)), (2, "4-5", ("alpha",)), (3, "8-9", ("beta",)), (4, "1", ())]
    assert refs_tool.check(PAREN_DOC, _reader({"pkg/mod.py": OLD_CODE})) == [
        "1: alpha pkg/mod.py:1: does not land on alpha 4-5"]


def test_a_parenthesized_reference_with_no_name_to_bind_stays_range_only():
    """括號裡沒有名稱、括號前也不是緊接著名稱的引用，仍然只檢查行號範圍：規則不比決定的寬（#417）。
    A parenthesized reference with no name in the parenthesis and none right before it is still checked by line
    range only: the rule is no wider than decided (#417)."""
    refs = refs_tool.parse_refs(PAREN_DOC)
    assert refs[3].names == () and refs[3].span == "1"
    assert refs_tool.check(PAREN_DOC.splitlines()[3] + "\n", _reader({"pkg/mod.py": OLD_CODE})) == []


def test_the_success_line_states_named_and_range_only_counts():
    """`--check` 通過時分開說出對照名稱檢查與只檢查範圍的引用數，不再說全部都落在名稱上（#417）。
    `--check`'s success line gives the named and the range-only counts apart, instead of saying all land on a name
    (#417)."""
    success_line = getattr(refs_tool, "success_line", None)
    assert success_line is not None, "recite_design_refs.success_line is missing"
    read = _reader({"pkg/mod.py": OLD_CODE})
    assert success_line([PAREN_DOC], read) == (
        "3 references land on the code they name; 1 is checked by line range only.")
    assert success_line([DOC, PAREN_DOC], read) == (
        "10 references land on the code they name; 2 are checked by line range only.")


def test_a_backticked_name_with_its_value_binds_like_the_name():
    """反引號裡的 `NAME = 值` 算作名稱 NAME：#417 前它不算名稱，括號規則因此會退回綁到括號前別的名稱（例如
    `HEAL_SPEC` (`:39-51`, `HEAL_ATTEMPTS = 1`, `:38`) 的 `:38`）。
    A backticked `NAME = value` counts as the name NAME: before #417 it was no name, so the parenthesis rule fell back
    to another name before the parenthesis (the `:38` of `HEAL_SPEC` (`:39-51`, `HEAL_ATTEMPTS = 1`, `:38`), say)."""
    doc = "`alpha` (`pkg/mod.py:4-5`, `LIMIT = 3`, `:1`) and `beta` (`:8-9`, `LIMIT = 3`, `:4`).\n"
    refs = refs_tool.parse_refs(doc)
    assert [(r.span, r.names) for r in refs] == [
        ("4-5", ("alpha",)), ("1", ("LIMIT",)), ("8-9", ("beta",)), ("4", ("LIMIT",))]
    assert refs_tool.check(doc, _reader({"pkg/mod.py": OLD_CODE})) == ["1: LIMIT pkg/mod.py:4: does not land on LIMIT 1"]


def test_the_success_line_counts_a_name_the_file_does_not_define_as_range_only():
    """綁定了名稱、可是那個檔案沒有定義它的引用，`problem` 只檢查範圍，成功訊息也算在只檢查範圍那邊：第一版把有名稱的
    引用都算成對照名稱，master 的文件因此多算了 130 個（#417 的兩軸審查）。
    A reference bound to a name its file does not define is checked by range only by `problem`, so the success line
    counts it there too: the first version counted every named reference as checked against its name, 130 too many
    on master's docs (#417, two-axis review)."""
    success_line = getattr(refs_tool, "success_line", None)
    assert success_line is not None, "recite_design_refs.success_line is missing"
    doc = "`gamma` (`pkg/mod.py:1`) is not defined there; `alpha` (`:4-5`) is.\n"
    assert success_line([doc], _reader({"pkg/mod.py": OLD_CODE})) == (
        "1 references land on the code they name; 1 is checked by line range only.")


def test_a_name_inside_a_closed_inner_parenthesis_does_not_bind_a_later_reference():
    """外層括號裡、排在已關閉的內層括號之後的引用，不綁內層括號裡的名稱：(`a` (`b`) `:N`) 的 `:N` 綁 a，不是 b；
    內層括號之前、同在外層的名稱照樣綁定（#417 的兩軸審查）。
    A reference in the outer parenthesis after a closed inner one does not bind a name inside that inner one: the
    `:N` of (`a` (`b`) `:N`) binds a, not b; a name in the outer parenthesis before the inner one still binds
    (#417, two-axis review)."""
    refs = refs_tool.parse_refs("Both (`alpha` (`beta`) `pkg/mod.py:4-5`) and `alpha` (`beta` (`:8-9`), `:4`).\n")
    assert [(r.span, r.names) for r in refs] == [("4-5", ("alpha",)), ("8-9", ("beta",)), ("4", ("beta",))]
