import ast
import re
from typing import Dict, Iterator, List, NamedTuple, Optional, Set, Tuple

from vibeharness.core.js_lex import mask_js_source, match_delim

# 任何 ```<lang> 標籤（python、python3、Python、js、...）接著換行即開啟區塊；
# 語言標籤本身絕不能滲入擷取出的程式碼
# Any ```<lang> tag (python, python3, Python, js, ...) followed by a newline opens the block;
# the language tag itself must never leak into the extracted code
_FENCE_RE = re.compile(r"```[\w-]*[ \t]*\r?\n([\s\S]*?)```")

# 呼叫到就讓測試失敗、因此算斷言的名稱：照舊不論是哪個物件的方法（pytest.fail，也包括 unittest 的 self.fail）
# Names whose call fails the test and so counts as an assertion: as before, on whatever object (pytest.fail, and
# unittest's self.fail too)
_ASSERTING_CALLS = frozenset({"fail"})
# 只在指向 pytest、而且當成 `with` 的 context，或交給它一個要執行的 callable 時才檢查任何東西的 pytest 輔助函式（#403）。
# approx 不在其中：它只建出比較用的物件，要有東西拿它來比較才檢查；閘門只把 assert 的比較算進去
# pytest helpers that check anything only when they refer to pytest and are a `with` context or are given a callable
# to run (#403). approx is not one: it only builds an object to compare against, which checks something only when
# something compares it; of those comparisons the gate counts only an assert
_CONTEXT_CALLS = frozenset({"raises", "warns", "deprecated_call"})

# 指向 pytest 的名稱：模組別名（`import pytest as pt` 的 `pt`），以及從 pytest 匯入的名稱 -> 原名
# Names that refer to pytest: module aliases (`pt` of `import pytest as pt`) and names imported from pytest -> original
_PytestRefs = Tuple[frozenset, Dict[str, str]]


def _pytest_refs(tree: ast.Module) -> _PytestRefs:
    """模組裡（任何一層）指向 pytest 的名稱。沒有 `as` 的 `import pytest.mark` 也綁定 `pytest` 這個名稱。
    The names in the module (at any level) that refer to pytest. `import pytest.mark` without `as` binds the name
    `pytest` too."""
    modules: set = set()
    names: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.asname or a.name for a in node.names if a.name == "pytest")
            modules.update("pytest" for a in node.names if a.name.startswith("pytest.") and not a.asname)
        elif isinstance(node, ast.ImportFrom) and node.module == "pytest" and not node.level:
            names.update({a.asname or a.name: a.name for a in node.names})
    return frozenset(modules), names


def _pytest_helper(func: ast.AST, refs: _PytestRefs) -> Optional[str]:
    """呼叫對象是 pytest 的輔助函式時回傳它在 pytest 裡的名稱（`pytest.raises`、`from pytest import raises as r`
    的 `r` 都是 `raises`），否則 None。
    The pytest name of the helper a call refers to (`pytest.raises`, and `r` of `from pytest import raises as r`, are
    both `raises`), else None."""
    modules, names = refs
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in modules:
        return func.attr
    if isinstance(func, ast.Name):
        return names.get(func.id)
    return None


def strip_code_fences(text: str) -> str:
    """若有圍欄程式碼區塊則回傳第一個的內容，否則回傳去除前後空白的文字。
    Returns the first fenced code block's body if present, otherwise the stripped text."""
    if not text:
        return ""
    match = _FENCE_RE.search(text)
    return (match.group(1) if match else text).strip()


# 綁到這些值的名稱絕不會是函式或類別，pytest 不會收集（`test_cases = [...]`、`test_url = "..."`）
# A name bound to one of these is never a function or a class, so pytest does not collect it
# (`test_cases = [...]`, `test_url = "..."`)
_LITERAL_NODES = (ast.Constant, ast.JoinedStr, ast.List, ast.Tuple, ast.Set, ast.Dict,
                  ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
# 只由常數組成的運算（`-5`、`2 * 50`、`"a" + "b"`）裡可以出現的節點
# The nodes an operation made only of constants (`-5`, `2 * 50`, `"a" + "b"`) may hold
_CONSTANT_OPERATION = (ast.Constant, ast.UnaryOp, ast.BinOp, ast.unaryop, ast.operator)
_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)

class _CollectedTest(NamedTuple):
    """一支被收集的測試：回報用的名稱、要檢查的函式（或 lambda），以及它的 `self.<名稱>()` 能呼叫到的方法。
    One collected test: the name to report, the function (or lambda) to check, and the methods its `self.<name>()`
    calls can reach."""
    name: str
    fn: ast.AST
    methods: Dict[str, ast.AST]


def _is_literal(value: ast.AST) -> bool:
    """值絕不會是函式或類別時為 True：字面值、容器、推導式，以及只由常數組成的運算。
    True when the value can never be a function or a class: a literal, a container, a comprehension, or an operation
    made only of constants."""
    if isinstance(value, _LITERAL_NODES):
        return True
    return isinstance(value, (ast.UnaryOp, ast.BinOp)) and all(
        isinstance(n, _CONSTANT_OPERATION) for n in ast.walk(value))


class _ModuleNames(NamedTuple):
    """基底類別解析需要的模組名稱：`classes` 是只綁定一次、而且綁的是最上層 class 的名稱；`imported` 是只由 import
    綁定的名稱；`bound` 是模組最上層或類別本體裡以其他方式綁定的所有名稱（函式本體裡的區域名稱不算）。
    The module names base-class resolution needs: `classes`, the names bound once, to a top-level class; `imported`,
    the names bound only by imports; `bound`, every name bound some other way at module level or in a class body
    (local names in function bodies do not count)."""
    classes: Dict[str, ast.ClassDef]
    imported: Set[str]
    bound: Set[str]


def _module_names(tree: ast.Module) -> _ModuleNames:
    """走訪整個模組，只是不進函式與 lambda 的本體（模組最上層、類別本體，以及其中的 `if`／`try` 等區塊與運算式都算），
    記下每個名稱的綁定：def、class、import，以及指派或刪除的目標名稱。函式裡的 `global` 指派與 `match` 的捕捉不算
    （已知限制）。
    Walks the whole module except function and lambda bodies (the top level, class bodies, and the `if` / `try` and
    other blocks and expressions in them all count) and records each name's bindings: defs, classes, imports, and
    names that are assigned or deleted. A `global` assignment inside a function and a `match` capture do not count (a
    known limitation)."""
    bindings: Dict[str, List[ast.AST]] = {}
    stack: List[ast.AST] = [tree]
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bindings.setdefault(node.name, []).append(node)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                bindings.setdefault(alias.asname or alias.name.split(".")[0], []).append(node)
        elif isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            bindings.setdefault(node.id, []).append(node)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(node))
    top = {id(n) for n in tree.body}
    classes = {name: nodes[0] for name, nodes in bindings.items()
               if len(nodes) == 1 and isinstance(nodes[0], ast.ClassDef) and id(nodes[0]) in top}
    imported = {name for name, nodes in bindings.items()
                if all(isinstance(n, (ast.Import, ast.ImportFrom)) for n in nodes)}
    return _ModuleNames(classes, imported, set(bindings) - imported - set(classes))


def _namespace(body: List[ast.stmt]) -> Dict[str, ast.AST]:
    """一段模組或類別本體結束時的名稱 -> 值：def、class、匯入，以及指派的值本身。綁到另一個名稱（`test_a = _h`）時
    值就是那個 `ast.Name`，不解析，所以會被當成讀不出來（三輪審查都在模擬 Python 的名稱解析時找到放行缺口）。拆解指派
    （`test_a, test_b = f, g`）的名稱指向那個指派敘述本身，同樣讀不出來。`if`／`try` 等區塊裡的綁定不讀（已知限制）。
    Names -> values at the end of a module or class body: defs, classes, imports, and the assigned value itself. A
    name bound to another name (`test_a = _h`) has that `ast.Name` as its value, unresolved, so it counts as unreadable
    (three review rounds each found a bypass in modelling Python's name resolution). A name bound by unpacking
    (`test_a, test_b = f, g`) refers to the assignment statement itself, unreadable too. Bindings inside `if` / `try`
    and other blocks are not read (a known limitation)."""
    env: Dict[str, ast.AST] = {}
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            env[node.name] = node
        elif isinstance(node, ast.Import):
            env.update({(a.asname or a.name.split(".")[0]): node for a in node.names})
        elif isinstance(node, ast.ImportFrom):
            env.update({(a.asname or a.name): node for a in node.names})
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name):
                    env[target.id] = node.value
                elif isinstance(target, (ast.Tuple, ast.List, ast.Starred)):
                    env.update({n.id: node for n in ast.walk(target) if isinstance(n, ast.Name)})
    return env


def _bindings_with_replaced_defs(body: List[ast.stmt], env: Dict[str, ast.AST]) -> List[Tuple[str, ast.AST]]:
    """要看的 (名稱, 值)：本體結束時的每個綁定，再加上之後被重新綁定蓋掉的 def 與 class。pytest 不收集被蓋掉的，但 master
    檢查過，所以照舊檢查，這個形式上閘門不比 master 寬鬆（CODING_STANDARDS 第 5 條）。
    The (name, value) pairs to look at: every binding at the end of the body, plus the defs and classes a later
    rebinding replaced. pytest does not collect a replaced one, but master checked it, so it is still checked and the
    gate is no looser than master in this form (CODING_STANDARDS rule 5)."""
    replaced = [(n.name, n) for n in body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and env.get(n.name) is not n]
    return list(env.items()) + replaced


def _member_kind(name: str, value: ast.AST, test_prefix: str, checked_prefixes: Tuple[str, ...]) -> Optional[str]:
    """模組屬性與類別成員共用的分類（不含綁到 class 敘述的名稱，那由呼叫端處理）：`"test"` 是要檢查的測試，
    `"unreadable"` 是讀不出是不是測試、要拒絕的名稱，None 是不是測試。名稱不以 `checked_prefixes` 開頭、或是
    `import <模組>` 綁定的，都不是測試；def 或 lambda 在名稱以 `test_prefix` 開頭時是測試；`from ... import` 匯入的值
    在名稱以 `test_prefix` 開頭時讀不出來（原始碼看不到；`from unittest import TestCase` 這類匯入的 `Test*` 類別不讀）；
    字面值不是測試；其餘的值（包括另一個名稱）都讀不出來。
    The classification module attributes and class members share (names bound by a class statement are left to the
    caller): `"test"` is a test to check, `"unreadable"` a name the gate cannot tell is a test or not and refuses, None
    not a test. A name not starting with one of `checked_prefixes`, or bound by `import <module>`, is not a test; a def
    or lambda is a test when the name starts with `test_prefix`; a value imported with `from ... import` is unreadable
    when the name starts with `test_prefix` (its source is not visible; an imported `Test*` class such as
    `from unittest import TestCase` is not read); a literal is not a test; any other value (another name included) is
    unreadable."""
    if not name.startswith(checked_prefixes) or isinstance(value, ast.Import):
        return None
    if isinstance(value, (_FUNCTION, ast.ImportFrom)):
        if not name.startswith(test_prefix):
            return None
        return "test" if isinstance(value, _FUNCTION) else "unreadable"
    return None if _is_literal(value) else "unreadable"


def _root_name(expr: ast.AST) -> Optional[str]:
    """`a.b.c` 這種屬性鏈的根名稱（`a`），不是屬性鏈時為 None。
    The root name (`a`) of an attribute chain such as `a.b.c`, or None when it is not one."""
    while isinstance(expr, ast.Attribute):
        expr = expr.value
    return expr.id if isinstance(expr, ast.Name) else None


def _base_classes(cls: ast.ClassDef, names: _ModuleNames) -> Optional[List[Optional[ast.ClassDef]]]:
    """類別的基底：模組最上層只綁定一次的 class 是它的 ClassDef；外部基底（只由 import 綁定的名稱、根是這種名稱的屬性鏈
    如 `unittest.TestCase`、模組裡沒綁定的內建名稱）是 None；沒被重新綁定的 `object` 不列出。有任何同模組的基底被重新
    綁定、定義在類別本體裡或是運算出來的（`make()`、`Outer.Inner`）時回傳 None：閘門讀不出繼承了什麼（#404）。
    A class's bases: a top-level class bound once is its ClassDef; an external base (a name bound only by imports, an
    attribute chain rooted at one such as `unittest.TestCase`, a builtin the module does not bind) is None; `object`,
    when not rebound, is left out. Returns None when any same-module base is rebound, defined in a class body or
    computed (`make()`, `Outer.Inner`): the gate cannot tell what is inherited (#404)."""
    bases: List[Optional[ast.ClassDef]] = []
    for base in cls.bases:
        if isinstance(base, ast.Name) and base.id in names.classes:
            bases.append(names.classes[base.id])
            continue
        root = _root_name(base)
        if root is None or root in names.classes or root in names.bound:
            return None
        if not (isinstance(base, ast.Name) and base.id == "object" and root not in names.imported):
            bases.append(None)
    return bases


def _class_namespace(cls: ast.ClassDef, names: _ModuleNames, seen: set) -> Dict[str, ast.AST]:
    """類別的成員，加上同一模組中定義的基底類別（遞移地）繼承來的成員（方法、lambda 屬性、巢狀類別）；子類別的定義覆蓋
    基底類別的同名成員。讀不出來的基底在這裡當成沒有成員；每個類別的基底讀不讀得出來，由 `_collect_class` 各自檢查並拒絕。
    A class's members plus those inherited (transitively) from base classes defined in the same module (methods,
    lambda attributes, nested classes); the subclass's definition overrides a base member of the same name. Bases
    that cannot be read count as having no members here; `_collect_class` checks each class's own bases and refuses
    the class."""
    members: Dict[str, ast.AST] = {}
    for base in reversed(_base_classes(cls, names) or []):  # 第一個基底類別優先，與 MRO 的大方向一致 ／ the first base wins, in line with the MRO
        if base is not None and id(base) not in seen:
            seen.add(id(base))
            members.update(_class_namespace(base, names, seen))
    members.update(_namespace(cls.body))
    return members


def _may_be_testcase(cls: ast.ClassDef, names: _ModuleNames) -> bool:
    """類別可能是 unittest.TestCase 子類別時為 True（pytest 不論名稱都收集它）。只有在每個基底都是 `object`，或是同模組裡
    （遞移地）不是 TestCase 的類別時才是 False；外部基底一律當成可能是，讓閘門照樣檢查（失敗時拒絕）。
    True when the class may be a unittest.TestCase subclass (pytest collects one whatever its name). False only when
    every base is `object` or a same-module class that (transitively) is not one; an external base counts as possibly
    one, so the gate checks it anyway (fails closed)."""
    stack, seen = [cls], {id(cls)}
    while stack:
        bases = _base_classes(stack.pop(), names)
        for base in [None] if bases is None else bases:
            if base is None:
                return True
            if id(base) not in seen:
                seen.add(id(base))
                stack.append(base)
    return False


class _Collected(NamedTuple):
    """收集的結果：要檢查的測試、讀不出是不是測試的名稱，以及基底讀不出來、整個拒絕的類別名稱。
    What collection found: the tests to check, the names the gate cannot tell are tests or not, and the classes
    refused as a whole because their bases cannot be read."""
    tests: List[_CollectedTest]
    unreadable: List[str]
    unreadable_bases: List[str]


def _collect_class(cls: ast.ClassDef, name: str, names: _ModuleNames, found: _Collected) -> None:
    """把一個以 `name` 綁定的類別裡要檢查的測試、讀不出來的成員與基底記進 `found`。pytest 收集沒有
    `__init__`／`__new__` 的 `Test*` 類別（以及其中的巢狀類別，繼承來的也算）與任何 unittest.TestCase 子類別，裡面以
    `test` 開頭的方法與 lambda 屬性都是測試；其他 `Test*` 類別照舊檢查以 `test_` 開頭的成員。
    Records in `found` the tests to check, the unreadable members and the unreadable bases of a class bound to
    `name`. pytest collects `Test*` classes without `__init__` / `__new__` (and the classes nested in them, inherited
    ones included) and any unittest.TestCase subclass, and every method or lambda attribute in them that starts with
    `test` is a test; other `Test*` classes keep having their members starting with `test_` checked."""
    stack = [(cls, name)]
    while stack:
        current, prefix = stack.pop()
        if _base_classes(current, names) is None:
            found.unreadable_bases.append(prefix)
            continue
        members = _class_namespace(current, names, {id(current)})
        methods: Dict[str, ast.AST] = {m: v for m, v in members.items() if isinstance(v, _FUNCTION)}
        pytest_class = current.name.startswith("Test") and not {"__init__", "__new__"} & members.keys()
        if pytest_class or _may_be_testcase(current, names):
            member_prefix = "test"
        elif current.name.startswith("Test"):
            member_prefix = "test_"
        else:
            continue
        for member, value in _bindings_with_replaced_defs(current.body, members):
            if isinstance(value, ast.ClassDef):
                if pytest_class:
                    stack.append((value, f"{prefix}.{member}"))
                continue
            # 巢狀的 `Test*` 名稱 pytest 也收集（`TestInner = _Hidden`），所以也要讀得出來
            # pytest collects a nested `Test*` name too (`TestInner = _Hidden`), so it must be readable as well
            kind = _member_kind(member, value, member_prefix, (member_prefix, "Test"))
            if kind == "test":
                found.tests.append(_CollectedTest(f"{prefix}.{member}", value, methods))
            elif kind == "unreadable":
                found.unreadable.append(f"{prefix}.{member}")


def _collected_tests(tree: ast.Module) -> _Collected:
    """閘門讀得到的、pytest 預設收集（`-c /dev/null`）會從模組拿到的測試：前綴 `test` 的 def 與 lambda 屬性、`Test*`
    類別與任何 unittest.TestCase 子類別裡的測試；再加上 pytest 不收集、但 master 檢查過的兩種形式（有 `__init__` 的
    `Test*` 類別裡的 `test_` 成員、被重新綁定蓋掉的 def 或 class），以及閘門讀不出來的 `test*`／`Test*` 名稱與基底
    （#404）。閘門防的是模型不小心寫出的空洞測試，不是刻意規避閘門的程式碼。只讀模組與類別本體最上層的敘述，別名
    不解析。已知限制（不讀）：`if`／`try` 區塊裡的綁定、`__test__ = True`、`globals()`／`setattr`、海象運算子、擴增指派、
    模組層級的屬性指派（`TestA.test_v = ...`）、metaclass／`__init_subclass__`／類別裝飾器、函式裡的 `global` 與
    `match` 捕捉重新綁定的基底、由不帶 test 前綴名稱的呼叫產生的 TestCase、外部基底帶進來的測試方法、匯入的 `Test*`
    類別，以及回傳別的函式的裝飾器。
    The tests pytest's default collection (`-c /dev/null`) takes from the module, as far as the gate reads them:
    defs and lambda attributes under the `test` prefix, the tests in `Test*` classes and in any unittest.TestCase
    subclass; plus two forms pytest does not collect but master checked (`test_` members of a `Test*` class with
    `__init__`, a def or class a later binding replaced), and the `test*` / `Test*` names and the bases the gate cannot
    read (#404). The gate guards against vacuous tests a model writes by accident, not code written to dodge it. Only
    the top-level statements of the module and class bodies are read and aliases are not resolved. Known limitations
    (not read): bindings inside `if` / `try` blocks, `__test__ = True`, `globals()` / `setattr`, the walrus operator,
    augmented assignment, attribute assignment at module level (`TestA.test_v = ...`), metaclasses /
    `__init_subclass__` / class decorators, a base rebound by `global` in a function or by a `match` capture, a
    TestCase produced by a call under a name without the test prefix, test methods an external base brings in,
    imported `Test*` classes, and decorators that return another function."""
    names = _module_names(tree)
    found = _Collected([], [], [])
    for name, value in _bindings_with_replaced_defs(tree.body, _namespace(tree.body)):
        if isinstance(value, ast.ClassDef):
            _collect_class(value, name, names, found)
            continue
        kind = _member_kind(name, value, "test", ("test", "Test"))
        if kind == "test":
            found.tests.append(_CollectedTest(name, value, {}))
        elif kind == "unreadable":
            found.unreadable.append(name)
    return found


def _swallows_assertion(handler: ast.ExceptHandler) -> bool:
    if isinstance(handler.body[-1], ast.Raise) and handler.body[-1].exc is None:
        return False
    if handler.type is None:
        return True
    types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
    return any((exc.id if isinstance(exc, ast.Name) else getattr(exc, "attr", ""))
               in {"AssertionError", "Exception", "BaseException"} for exc in types)


def _evidence_children(node: ast.AST, refs: _PytestRefs) -> Iterator[ast.AST]:
    """只為斷言證據略過不可達的敘述。安全檢查仍讀整棵樹。
    Skip unreachable statements only for assertion evidence. Safety checks still read the entire tree."""
    for field, value in ast.iter_fields(node):
        if isinstance(value, ast.AST):
            yield value
        if not isinstance(value, list):
            continue
        if field == "body" and isinstance(node, (ast.Try, ast.TryStar)) and any(
            _swallows_assertion(handler) for handler in node.handlers
        ):
            continue
        if isinstance(node, ast.If) and isinstance(node.test, ast.Constant):
            if field == ("orelse" if node.test.value else "body"):
                continue
        if isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and not node.test.value:
            if field == "body":
                continue
        for child in value:
            if not isinstance(child, ast.AST):
                continue
            yield child
            if isinstance(child, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                break
            if isinstance(child, ast.Expr) and isinstance(child.value, ast.Call):
                if _pytest_helper(child.value.func, refs) == "skip":
                    break


def _evidence_nodes(fn: ast.AST, refs: _PytestRefs) -> Iterator[ast.AST]:
    stack = list(_evidence_children(fn, refs))
    while stack:
        node = stack.pop()
        yield node
        stack.extend(_evidence_children(node, refs))


def _has_assertion(fn: ast.AST, pytest_refs: _PytestRefs) -> bool:
    """
    函式本體含有 assert、raise AssertionError，或使用 pytest.raises／fail／... 時為 True。
    巢狀函式裡的 assert 只有在該輔助函式確實從測試本體被呼叫時才算數，
    否則一個從未被呼叫的輔助函式就能在什麼都沒檢查的情況下通過閘門。
    pytest 的 raises／warns／deprecated_call（改名匯入也算）只有在指向 pytest、而且當成 `with` 的 context 或交給它
    callable 時才算（#403）。
    True if the function body contains an assert, raises AssertionError, or uses pytest.raises/fail/...
    An assert inside a nested function counts only when that helper is actually called from the
    test body, otherwise an uncalled helper would satisfy the gate without checking anything.
    pytest's raises / warns / deprecated_call (renamed imports included) count only when they refer to pytest and are
    a `with` context or are given a callable (#403).
    """
    called_helpers = {
        node.func.id for node in _evidence_nodes(fn, pytest_refs)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    with_contexts = {
        id(item.context_expr) for node in _evidence_nodes(fn, pytest_refs) if isinstance(node, (ast.With, ast.AsyncWith))
        for item in node.items
    }
    stack = list(_evidence_children(fn, pytest_refs))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            if isinstance(node, ast.Lambda) or node.name not in called_helpers:
                continue  # 從未被呼叫的巢狀函式：它的 assert 什麼都證明不了 ／ never-called nested function: its assert proves nothing
        if isinstance(node, ast.Assert) and not isinstance(node.test, (ast.Constant, ast.Tuple)):
            return True
        if isinstance(node, ast.Raise) and node.exc is not None:
            exc = node.exc.func if isinstance(node.exc, ast.Call) else node.exc
            if isinstance(exc, ast.Name) and exc.id == "AssertionError":
                return True
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            # 只有已知的斷言輔助函式才算數。不採用單純的 startswith("assert") 規則：
            # 否則 mock.assert_called_once() 之類的記帳方法也會在沒有檢查任何
            # 目標行為的情況下通過閘門。
            # Only known asserting helpers count. A bare startswith("assert") rule is not used:
            # mock.assert_called_once() and similar bookkeeping methods would otherwise satisfy
            # the gate without checking any target behaviour.
            helper = _pytest_helper(func, pytest_refs)
            if helper in _CONTEXT_CALLS:
                # 單獨的 pytest.raises(X) 只建出一個從未進入的 context manager；第二個位置參數是要執行的 callable
                # A bare pytest.raises(X) only builds a context manager that is never entered; a second positional
                # argument is the callable to run
                if id(node) in with_contexts or len(node.args) > 1:
                    return True
            elif name in _ASSERTING_CALLS or helper in _ASSERTING_CALLS:
                return True
        stack.extend(_evidence_children(node, pytest_refs))
    return False


def _parse_and_check_python(code: str) -> Tuple[Optional[ast.Module], Optional[str]]:
    """單次解析並驗證產生的 pytest 程式碼：有效時回傳 `(tree, None)`，無效時回傳 `(None, problem_description)`。
    Parses and validates generated pytest code in one pass: returns `(tree, None)` when valid, `(None, problem)` when
    invalid."""
    if not code or not code.strip():
        return None, "empty test code"
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError) as e:
        # ValueError：原始碼含有 null 位元組；RecursionError：巢狀深得離譜
        # ValueError: source with null bytes; RecursionError: absurdly deep nesting
        return None, f"syntax error: {e}"
    installer = _package_install_call(tree)
    if installer:
        return None, f"test installs packages at run time ({installer}); refused (slopsquatting / OWASP LLM04:2026)"
    unreadable = _unreadable_call(tree)
    if unreadable:
        return None, (f"could not check whether the test installs packages: {unreadable}; refused "
                      "(slopsquatting / OWASP LLM04:2026)")
    session_ending = _session_ending_call(tree)
    if session_ending:
        return None, (f"test ends the pytest session ({session_ending}), which would void the results of the other "
                      "modules in the batch; refused")
    try:
        found = _collected_tests(tree)
        if not found.tests and not found.unreadable and not found.unreadable_bases:
            return None, "no top-level test_ function defined"
        vacuous = _vacuous_tests(found.tests, tree)
    except RecursionError:
        # 走訪本身是迭代的；這只是保險：保守地視為找不到斷言證據，絕不讓整次執行崩潰
        # The walk itself is iterative; this is only a safety net: conservatively treated as no assertion evidence
        # found, never crashing the whole run
        return None, "test function(s) without any assertion: analysis too deep"
    if vacuous:
        return None, f"test function(s) without any assertion: {', '.join(vacuous)}"
    if found.unreadable_bases:
        return None, (f"could not check the base class(es) of {', '.join(found.unreadable_bases)} "
                      "(a same-module base that is rebound, defined in a class body or computed)")
    if found.unreadable:
        return None, (f"could not check whether attribute(s) {', '.join(found.unreadable)} are tests "
                      "(bound to something other than a def, a class statement, a lambda or a literal)")
    return tree, None


def check_test_code(code: str) -> Tuple[bool, Optional[str]]:
    """驗證產生的 pytest 片段。
    回傳 (is_valid, problem_description)。有效代表：能解析、閘門收集到至少一支測試（`_collected_tests`），沒有讀不出
    是不是測試的 `test*`／`Test*` 名稱，而且每支收集到的測試都含有斷言（否則空洞的測試會被算成已防禦的邊界）。
    Validates a generated pytest snippet.
    Returns (is_valid, problem_description). Valid means: parses, the gate collects at least one test
    (`_collected_tests`), no `test*` / `Test*` name is one the gate cannot tell is a test or not, and every collected
    test contains an assertion (a vacuous test would otherwise count as a defended boundary)."""
    tree, problem = _parse_and_check_python(code)
    return tree is not None, problem


_INSTALLER_RE = re.compile(r"\b(?:pip3?|uv|poetry|conda|mamba|npm|pnpm|yarn|bun|ensurepip)\b")
_INSTALL_VERB_RE = re.compile(r"\b(?:install|add)\b")


def _call_name(node: ast.Call) -> Optional[str]:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


# 粗規則（CODING_STANDARDS 第 8 條）：檢查只接受它完整讀得懂的形式。啟動行程、動態執行、把模組物件當值傳遞，
# 一律算「無法檢查」而拒絕，不論命令是不是字面值：逐一比對已知拼法的做法連兩輪審查都被繞過
# The coarse rule (CODING_STANDARDS rule 8): the check accepts only forms it fully reads. Starting a process, dynamic
# execution and passing a module object around as a value are all refused as "could not check", whether or not the
# command is a literal: matching known spellings was bypassed in two review rounds in a row
#
# 匯入就拒絕的模組：啟動行程、動態執行，或直接取得行程與直譯器能力 ／ Modules refused on import: they start
# processes, execute code dynamically, or reach process and interpreter capabilities directly
_REFUSED_MODULES = frozenset({
    "subprocess", "pty", "multiprocessing", "concurrent", "runpy", "ctypes", "cffi", "builtins", "code", "codeop",
    "pip", "ensurepip", "_posixsubprocess", "posix", "nt", "signal", "pdb", "imp", "zipimport", "pkgutil",
    "timeit", "cProfile", "bdb", "doctest", "webbrowser",
})
# 屬於「能力模組」的名稱：它們的模組物件不能當值傳遞，也不能從其他物件的屬性取得（`app.os.system`）
# "Capability modules": their module objects may not be passed around as values, nor reached as an attribute of
# another object (`app.os.system`)
_CAPABILITY_MODULES = frozenset({"os", "sys", "importlib", "asyncio", "shutil", "io", "socket", *_REFUSED_MODULES})
# 從其他物件的屬性取得就拒絕的模組名稱：只收不會和常見屬性撞名的（`.code`、`.io`、`.signal` 是常見的屬性名稱）
# Module names refused when reached as another object's attribute: only those that do not collide with common
# attribute names (`.code`, `.io`, `.signal` are common attributes)
_REACHABLE_MODULE_ATTRS = frozenset({"os", "sys", "subprocess", "importlib", "builtins", "ctypes", "pty", "runpy",
                                     "shutil", "multiprocessing", "__builtins__"})
# os 與 asyncio 中啟動行程的屬性（不只呼叫：`r = os.system` 也算） ／ Process-starting attributes of os and asyncio
# (not only calls: `r = os.system` counts too)
_PROCESS_ATTRS = frozenset({
    "system", "popen", "fork", "forkpty", "startfile", "posix_spawn", "posix_spawnp", "execl", "execle", "execlp",
    "execlpe", "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv",
    "spawnve", "spawnvp", "spawnvpe", "create_subprocess_exec", "create_subprocess_shell", "modules",
    "__globals__", "f_builtins", "f_globals", "__subclasses__", "_getframe",
    "currentframe", "getouterframes", "getinnerframes",
})
# 出現就拒絕的內建名稱（呼叫或當值都算） ／ Builtins refused on any reference (a call or a value)
_DYNAMIC_BUILTINS = frozenset({"eval", "exec", "compile", "__import__", "globals", "locals", "vars", "breakpoint",
                               "__builtins__", "open_code"})
_ATTR_BUILTINS = frozenset({"getattr", "setattr", "delattr", "hasattr"})
# importlib 唯一接受的用法：以字面值載入目標模組（提示詞與探針都這樣寫）
# The only importlib uses accepted: loading the target module from literals (as the prompts and probes write it)
_IMPORTLIB_LITERAL_CALLS = frozenset({"import_module", "spec_from_file_location"})
_IMPORTLIB_ALLOWED_ATTRS = frozenset({"util", "import_module", "spec_from_file_location", "module_from_spec",
                                      "loader", "exec_module"})


def _session_ending_call(tree: ast.Module) -> Optional[str]:
    """結束整個 pytest session 的呼叫（`os._exit`、`pytest.exit`），否則為 None。這樣的測試會讓同一批其他模組的結果
    全部作廢：`pytest.exit` 之後的模組不會出現在 JUnit 報告裡，`os._exit` 則讓 pytest 根本不寫報告（#405）。指向 os 的
    `._exit`（`import os`、`import os as o`、`import os.path`）、`from os import _exit`、指向 pytest 的 `.exit` 與
    `from pytest import exit`（改名也算）都算，不只呼叫；其他物件上同名的方法（`R()._exit()`）不算。
    A call that ends the whole pytest session (`os._exit`, `pytest.exit`), or None. Such a test voids the results of
    every other module in the batch: the modules after `pytest.exit` are missing from the JUnit report, and `os._exit`
    makes pytest write no report at all (#405). An `._exit` that refers to os (`import os`, `import os as o`,
    `import os.path`), `from os import _exit`, an `.exit` that refers to pytest and `from pytest import exit` (renamed
    too) all count, not only calls; a same-named method on another object (`R()._exit()`) does not."""
    modules, names = _pytest_refs(tree)
    os_names = {a.asname or "os" for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
                if a.name == "os" or (a.name.startswith("os.") and not a.asname)}
    if "exit" in names.values():
        return "pytest.exit"
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "os" and not node.level \
                and any(a.name == "_exit" for a in node.names):
            return "os._exit"
        if isinstance(node, ast.Attribute):
            if node.attr == "_exit" and isinstance(node.value, ast.Name) and node.value.id in os_names:
                return "os._exit"
            if node.attr == "exit" and isinstance(node.value, ast.Name) and node.value.id in modules:
                return "pytest.exit"
    return None


def _literal_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _unreadable_call(tree: ast.Module) -> Optional[str]:
    """檢查讀不懂、因此無法確認不會安裝套件的寫法，否則為 None。依粗規則拒絕：匯入 `_REFUSED_MODULES`、
    `from X import *`、取用 os／asyncio 啟動行程的屬性、參考 `_DYNAMIC_BUILTINS`、屬性名稱不是字面值（或是能力模組名稱）
    的 getattr 一類、字面值以外的 importlib 用法、把能力模組物件當值使用（`x = os`、`f(os)`），以及呼叫的對象是查表
    結果（`handlers[k]()`）。這是品質閘門（擋下模型幻想出來的套件），不是隔離：隔離是沙盒的事。
    A form the check cannot read, so cannot confirm installs nothing, or None. Refused by the coarse rule: importing
    `_REFUSED_MODULES`, `from X import *`, using a process-starting attribute of os / asyncio, referencing
    `_DYNAMIC_BUILTINS`, getattr and friends with a non-literal attribute name (or the name of a capability module),
    importlib beyond loading from literals, using a capability module object as a value (`x = os`, `f(os)`), and a
    call whose callee is a lookup (`handlers[k]()`). This is a quality gate (it stops packages a model hallucinated),
    not isolation: isolation is the sandbox's job."""
    modules: Dict[str, str] = {}
    inspect_names: set[str] = set()
    importlib_calls: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".")[0]
                if root in _REFUSED_MODULES:
                    return f"import of {root}"
                if root == "inspect":
                    inspect_names.add(a.asname or root)
                if root in _CAPABILITY_MODULES:
                    modules[a.asname or root] = root
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if any(a.name == "*" for a in node.names):
                return f"from {node.module} import *"
            if root in _REFUSED_MODULES:
                return f"import from {root}"
            if root == "inspect":
                for a in node.names:
                    if a.name in _PROCESS_ATTRS or a.name in ("stack", "trace"):
                        return f"from inspect import {a.name}"
            if root in _CAPABILITY_MODULES:
                for a in node.names:
                    if a.name in _PROCESS_ATTRS or a.name in _CAPABILITY_MODULES or (
                            root == "importlib" and a.name not in _IMPORTLIB_ALLOWED_ATTRS):
                        return f"from {root} import {a.name}"
                    if root == "importlib" and a.name in _IMPORTLIB_LITERAL_CALLS:
                        importlib_calls[a.asname or a.name] = a.name
    parents: Dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[id(child)] = node
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in _DYNAMIC_BUILTINS:
            return f"{node.id} (dynamic execution)"
        if isinstance(node, ast.Name) and node.id in modules and isinstance(node.ctx, ast.Load):
            parent = parents.get(id(node))
            if not (isinstance(parent, ast.Attribute) and parent.value is node):
                return f"the module {node.id} used as a value"
        if isinstance(node, ast.Name) and node.id in importlib_calls and isinstance(node.ctx, ast.Load):
            parent = parents.get(id(node))
            if not (isinstance(parent, ast.Call) and parent.func is node):
                return f"{importlib_calls[node.id]} used as a value"
        if isinstance(node, ast.Attribute):
            base = node.value.id if isinstance(node.value, ast.Name) else None
            base_module = modules.get(base or "")
            if node.attr in _PROCESS_ATTRS and base_module in ("os", "sys", "asyncio", None):
                return f".{node.attr} (starts a process or reaches loaded modules)"
            if base in inspect_names and node.attr in ("stack", "trace"):
                return f"inspect.{node.attr} (reaches execution frames)"
            if node.attr in _REACHABLE_MODULE_ATTRS and base_module is None:
                return f".{node.attr} (a module reached as an attribute)"
            if base_module == "importlib" and node.attr not in _IMPORTLIB_ALLOWED_ATTRS:
                return f"importlib.{node.attr}"
        if not isinstance(node, ast.Call):
            continue
        func, name = node.func, _call_name(node)
        if isinstance(func, ast.Name) and name in _ATTR_BUILTINS:
            attr = node.args[1] if len(node.args) >= 2 else None
            if not (isinstance(attr, ast.Constant) and isinstance(attr.value, str)) \
                    or attr.value in _REACHABLE_MODULE_ATTRS or attr.value in _PROCESS_ATTRS:
                return f"{name}() with an attribute name the check cannot read"
        importlib_fn: Optional[str] = None
        if isinstance(func, ast.Attribute) and name in _IMPORTLIB_LITERAL_CALLS:
            importlib_fn = name
        elif isinstance(func, ast.Name) and (func.id in importlib_calls or name in _IMPORTLIB_LITERAL_CALLS):
            importlib_fn = importlib_calls.get(func.id, name)
        if importlib_fn is not None:
            if (
                not node.args
                or not all(_literal_str(a) for a in node.args)
                or any(kw.arg is None or not _literal_str(kw.value) for kw in node.keywords)
            ):
                return f"{importlib_fn}() of a name the check cannot read"
            if importlib_fn == "import_module":
                for arg_node in (node.args[0], *(kw.value for kw in node.keywords if kw.arg == "package")):
                    assert isinstance(arg_node, ast.Constant) and isinstance(arg_node.value, str)
                    target_root = arg_node.value.lstrip(".").split(".")[0]
                    if target_root in _CAPABILITY_MODULES:
                        return f"import_module({arg_node.value!r})"
        if isinstance(func, (ast.Subscript, ast.Call)):
            return "a call through a lookup the check cannot read"
    return None


def _package_install_call(tree: ast.Module) -> Optional[str]:
    """會安裝套件的呼叫（`pip install`、`subprocess.run([sys.executable, '-m', 'pip', 'install', ...])`、
    `pip.main(['install', ...])`），否則為 None。產生的程式碼不得拉取模型可能幻想出來的套件
    （而攻擊者可能已用該名稱註冊：MITRE ATLAS AML.T0060）。
    A call that installs packages (`pip install`, `subprocess.run([sys.executable, '-m', 'pip', 'install', ...])`,
    `pip.main(['install', ...])`), or None. Generated code must not pull packages a model may have hallucinated
    (and an attacker may have registered under that name: MITRE ATLAS AML.T0060)."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name.split(".")[0] in ("pip", "ensurepip") for a in node.names):
            return f"import {node.names[0].name}"
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in ("pip", "ensurepip"):
            return f"from {node.module} import ..."
        if not isinstance(node, ast.Call):
            continue
        if _call_name(node) in ("__import__", "import_module") and node.args and isinstance(node.args[0], ast.Constant) \
                and str(node.args[0].value).split(".")[0] in ("pip", "ensurepip"):
            return f"{_call_name(node)}({node.args[0].value!r})"
        words = " ".join(
            c.value for c in ast.walk(node) if isinstance(c, ast.Constant) and isinstance(c.value, str)
        ).lower()
        if _INSTALLER_RE.search(words) and _INSTALL_VERB_RE.search(words):
            return words[:60]
    return None


def _vacuous_tests(tests: List[_CollectedTest], tree: ast.Module) -> List[str]:
    """被收集的測試中沒有任何斷言的名稱。每支測試函式與每個測試方法都必須各自含斷言，
    或（遞移地）呼叫到同一模組裡含斷言的程式：模組層級的輔助函式（`check(resp)`），以及 `self.<名稱>()`
    呼叫到的類別方法——包括定義在同一模組中的基底類別的方法。一個有斷言的方法不能替同類別裡空洞的方法背書，
    否則空洞的方法會被算成已防禦的邊界；呼叫模組外（看不到原始碼）的函式仍不算斷言證據。
    Names of the collected tests that contain no assertion. Every test function and every test method must assert
    on its own or (transitively) call same-module code that does: a module-level helper (`check(resp)`), or a class
    method called as `self.<name>()` — including methods of base classes defined in the same module. One asserting
    method must not vouch for a vacuous sibling, which would otherwise count as a defended boundary; a call to a
    function outside the module (source not visible) is still no assertion evidence."""
    functions = {n.name: n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    refs = _pytest_refs(tree)
    return [name for name, fn, methods in tests if not _asserts(fn, functions, methods, set(), refs)]


def _asserts(fn: ast.AST, functions: dict, methods: dict, seen: set, pytest_refs: _PytestRefs) -> bool:
    """函式本身含斷言，或它（遞移地）呼叫的同模組輔助函式（`name(...)`）或類別方法（`self.<名稱>()`）含斷言時為 True。
    以明確的堆疊走訪呼叫圖（不遞迴），數千層的輔助函式鏈也不會拋出 RecursionError；`seen` 讓每個函式只看一次。
    True when the function asserts itself, or a same-module helper (`name(...)`) or class method (`self.<name>()`) it
    calls does (transitively). The call graph is walked with an explicit stack (no recursion), so a helper chain
    thousands deep cannot raise RecursionError; `seen` visits every function once."""
    stack: List[Tuple[ast.AST, dict]] = [(fn, methods)]
    while stack:
        current, current_methods = stack.pop()
        if _has_assertion(current, pytest_refs):
            return True
        for node in _evidence_nodes(current, pytest_refs):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in functions and ("f", func.id) not in seen:
                seen.add(("f", func.id))
                # 模組層級的函式沒有 self：在它裡面不解析 self.<名稱>() ／ a module-level function has no self: no self.<name>() in it
                stack.append((functions[func.id], {}))
            elif (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "self"
                    and func.attr in current_methods and ("m", func.attr) not in seen):
                seen.add(("m", func.attr))
                stack.append((current_methods[func.attr], current_methods))
    return False


# --- JavaScript／TypeScript（node:test 模組）-----------------------------------------------
# --- JavaScript / TypeScript (node:test modules) -----------------------------------------------

_JS_TEST_CALL_RE = re.compile(r"(?<![\w.$])(?:test|it)\s*\(")
_JS_ASSERT_RE = re.compile(r"\bassert\b\s*[.(]|\bexpect\s*\(|\bthrow\b|\.(?:throws|rejects|doesNotThrow|doesNotReject)\s*\(")
_JS_INSTALL_RE = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:install|add|i|exec|dlx|x)\b|\bnpx\b|\bpip3?\s+install\b", re.I)
_JS_SHELL_RE = re.compile(r"child_process|\bexecSync\s*\(|\bspawnSync\s*\(|\bexecFileSync\s*\(")
_JS_OPEN, _JS_CLOSE = "([{", ")]}"
# 粗規則（見 _unreadable_call）：啟動行程、動態執行與動態取得模組物件一律拒絕。
# child_process、worker_threads 與帶 `node:` 的危險內建模組在原文任何字串皆拒絕；
# `data:` URL、未帶 `node:` 的短模組名（vm、module 等）與含 `\x`/`\u` 跳脫的模組名稱，則只在遮罩後的
# 語法匯入位置（require(、import(、from、無繫結靜態 import）檢查，避免一般斷言字串如 `"data:text/plain,abc"` 誤判
# The coarse rule (see _unreadable_call): starting a process, dynamic execution and fetching module objects
# dynamically are all refused. child_process, worker_threads and `node:`-prefixed dangerous builtins are refused
# anywhere; `data:` URLs, unprefixed short names (vm, module, ...) and `\x`/`\u`-escaped specifiers are checked at
# syntactic import positions on the masked source (require(, import(, from, bare static import) so plain assertion
# strings such as `"data:text/plain,abc"` are unaffected
_JS_REFUSED_SPECIFIER_RE = re.compile(
    r"""["'`](?:node:)?(?:child_process|worker_threads)["'`]"""
    r"""|["'`]node:(?:vm|cluster|module|inspector|repl|wasi)["'`]""")
_JS_IMPORT_SPEC_POS_RE = re.compile(
    r"""(?<![\w$.])(?:require\s*\(\s*|import\s*\(\s*|import\s*|from\s*)["'`]""")
_JS_REFUSED_BARE_MODULES = frozenset({
    "child_process", "worker_threads", "vm", "cluster", "module", "inspector", "repl", "wasi",
})
_JS_SPEC_ESCAPE_RE = re.compile(r"\\(?:x[0-9a-fA-F]{2}|u[0-9a-fA-F{])")
_JS_DYNAMIC_EXEC_RE = re.compile(
    r"(?<![\w$.])(?:eval|Function)\b|\bnew\s+Function\b|\.constructor\s*\(|\.getBuiltinModule\b|\bprocess\s*\.\s*(?:binding|dlopen|"
    r"mainModule|_linkedBinding)\b|\b(?:process|globalThis)\s*\[|\bcreateRequire\b|\bmodule\s*\.\s*require\b|\bsetTimeout\s*\(\s*[\"'`]")
# 動態載入模組：第一個參數必須是單一的字串字面值，否則檢查讀不懂 ／ Dynamic module loads: the first argument must be a
# single string literal, or the check cannot read it
_JS_DYNAMIC_LOAD_RE = re.compile(r"(?<![\w$.])(?:require|import)\s*\(")


def _js_string_literal_end(code: str, quote_pos: int) -> Optional[int]:
    """從 `quote_pos` 的開頭引號找出 JS 字串字面值的結尾引號位置（含），找不到時回傳 None。
    Return the index of the closing quote for the JS string literal starting at `quote_pos`, or None."""
    quote = code[quote_pos]
    i = quote_pos + 1
    n = len(code)
    while i < n:
        ch = code[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i
        i += 1
    return None


def _js_refused_import_specifier(code: str, masked: str) -> Optional[str]:
    """檢查遮罩後原始碼中所有語法匯入位置（`require(`、`import(`、`from`、無繫結 `import`）的模組字串字面值，
    拒絕 `data:` URL、危險內建模組、含 `\\x`/`\\u` 跳脫或無法判讀的字面值；合法則回傳 None。
    Check every syntactic import specifier position (`require(`, `import(`, `from`, bare `import`) on the masked
    source, refusing `data:` URLs, dangerous builtins, `\\x`/`\\u`-escaped specifiers or unreadable literals; else None."""
    for m in _JS_IMPORT_SPEC_POS_RE.finditer(masked):
        quote_pos = m.end() - 1
        end = _js_string_literal_end(code, quote_pos)
        if end is None:
            return "an unterminated import specifier"
        literal = code[quote_pos : end + 1]
        spec = code[quote_pos + 1 : end]
        if _JS_SPEC_ESCAPE_RE.search(spec):
            return f"the module {literal} (starts processes or executes code)"
        normalized = spec.lstrip().lower()
        if normalized.startswith("data:"):
            return f"the module {literal} (starts processes or executes code)"
        bare = spec[5:] if spec.startswith("node:") else spec
        if bare in _JS_REFUSED_BARE_MODULES:
            return f"the module {literal} (starts processes or executes code)"
    return None


def _js_literal_argument(code: str, masked: str, open_paren: int) -> bool:
    """`open_paren` 之後的第一個參數是單一字串字面值（沒有 `+` 串接、沒有 `${}` 插值）。遮罩把字面值內容（含結尾引號）
    換成空白，所以字面值在遮罩後是「引號 + 空白」，接著必須是 `,` 或 `)`。
    The first argument after `open_paren` is a single string literal (no `+` concatenation, no `${}` interpolation).
    Masking blanks a literal's content (closing quote included), so a literal reads "quote + spaces" in the masked
    source and must be followed by `,` or `)`."""
    i = open_paren + 1
    while i < len(masked) and masked[i].isspace():
        i += 1
    if i >= len(masked) or masked[i] not in "'\"`":
        return False
    start = i
    i += 1
    while i < len(masked) and masked[i] == " ":
        i += 1
    if i >= len(masked) or masked[i] not in ",)":
        return False
    return not (masked[start] == "`" and "${" in code[start:i])


def _js_unreadable_call(code: str, masked: str) -> Optional[str]:
    """檢查讀不懂的 JS/TS 寫法（CODING_STANDARDS 第 8 條的粗規則）：匯入 child_process、vm、worker_threads 一類模組、
    eval／Function／getBuiltinModule／createRequire／process.binding 一類動態執行或取得模組，以及模組名稱不是字面值的
    require／import()；否則為 None。
    A JS/TS form the check cannot read (the coarse rule of CODING_STANDARDS rule 8): importing child_process, vm,
    worker_threads and the like, dynamic execution or module fetching such as eval / Function / getBuiltinModule /
    createRequire / process.binding, and require / import() of a non-literal module name; else None."""
    specifier = _JS_REFUSED_SPECIFIER_RE.search(code)
    if specifier:
        return f"the module {specifier.group(0)} (starts processes or executes code)"
    import_spec = _js_refused_import_specifier(code, masked)
    if import_spec:
        return import_spec
    dynamic = _JS_DYNAMIC_EXEC_RE.search(masked)
    if dynamic:
        return f"{dynamic.group(0).strip(' (')} (dynamic execution)"
    for m in _JS_DYNAMIC_LOAD_RE.finditer(masked):
        if not _js_literal_argument(code, masked, m.end() - 1):
            return f"{m.group(0).strip(' (.')}() of a module name the check cannot read"
    return None


def _js_balanced(masked: str) -> bool:
    stack: List[str] = []
    for ch in masked:
        if ch in _JS_OPEN:
            stack.append(ch)
        elif ch in _JS_CLOSE:
            if not stack or _JS_OPEN.index(stack.pop()) != _JS_CLOSE.index(ch):
                return False
    return not stack


def _js_call_span(masked: str, open_paren: int) -> int:
    close = match_delim(masked, open_paren, "(", ")")
    return close if close is not None else len(masked) - 1


_JS_FALSE_IF = re.compile(r"\bif\s*\(\s*false\s*\)\s*(?=\{|throw\b)")
_JS_TRUE_ASSERT = re.compile(r"assert\s*\.\s*ok\s*\(\s*true\s*[,)]")


def _js_has_assertion(body: str) -> bool:
    start = 0
    for branch in _JS_FALSE_IF.finditer(body):
        if branch.start() < start:
            continue
        if any(not _JS_TRUE_ASSERT.match(body, m.start()) for m in _JS_ASSERT_RE.finditer(body, start, branch.start())):
            return True
        if body[branch.end()] == "{":
            end = match_delim(body, branch.end(), "{", "}")
            if end is None:
                return False
            start = end + 1
        else:
            start = branch.end() + len("throw")
    return any(not _JS_TRUE_ASSERT.match(body, m.start()) for m in _JS_ASSERT_RE.finditer(body, start))


def check_js_test_code(code: str) -> Tuple[bool, Optional[str]]:
    """check_test_code 的 JS/TS 對應版，用於 `node:test` 模組：解析得夠好（遮罩後的原始碼
    分隔符平衡）、不安裝任何東西、至少定義一個 test()／it() 呼叫，且每個
    測試都有斷言。這裡沒有 JS 解析器，所以閘門只是詞法層級的近似；
    無法解析的部分由 Node 在執行期回報（歸類為 harness 錯誤，而非缺陷）。
    The JS/TS counterpart of check_test_code for `node:test` modules: parses well enough (balanced
    delimiters on masked source), installs nothing, defines at least one test()/it() call, and every
    test asserts on something. There is no JS parser here, so the gate is a lexer-level approximation;
    Node itself reports what it cannot parse at run time (classified as a harness error, not a defect)."""
    if not code or not code.strip():
        return False, "empty test code"
    if "\x00" in code:
        return False, "syntax error: source contains a NUL byte"
    if _JS_INSTALL_RE.search(code) or (_JS_SHELL_RE.search(code) and _INSTALLER_RE.search(code)):
        m = _JS_INSTALL_RE.search(code) or _INSTALLER_RE.search(code)
        return False, (f"test installs packages at run time ({m.group(0) if m else 'installer call'}); "
                       "refused (slopsquatting / OWASP LLM04:2026)")
    masked = mask_js_source(code)
    if not _js_balanced(masked):
        return False, "syntax error: unbalanced delimiters"
    unreadable = _js_unreadable_call(code, masked)
    if unreadable:
        return False, (f"could not check whether the test installs packages: {unreadable}; refused "
                       "(slopsquatting / OWASP LLM04:2026)")
    tests = list(_JS_TEST_CALL_RE.finditer(masked))
    if not tests:
        return False, "no test()/it() call defined"
    vacuous: List[str] = []
    for m in tests:
        open_paren = m.end() - 1
        close = _js_call_span(masked, open_paren)
        if not _js_has_assertion(masked[open_paren:close + 1]):
            literal = re.search(r"""["'`]([^"'`\n]{0,60})["'`]""", code[open_paren:close + 1])
            vacuous.append(literal.group(1) if literal else f"test at offset {m.start()}")
    if vacuous:
        return False, f"test(s) without any assertion: {', '.join(vacuous)}"
    return True, None


def check_test_code_for(code: str, language: str) -> Tuple[bool, Optional[str]]:
    """依測試的語言分派到對應的閘門。
    Dispatches to the gate for the test's language."""
    if language in ("javascript", "typescript"):
        return check_js_test_code(code)
    return check_test_code(code)


def split_future_imports(code: str, tree: Optional[ast.Module] = None) -> Tuple[str, str]:
    """拆出必須留在檔案最頂端的開頭 docstring 與 `from __future__` 匯入。
    Splits off the leading docstring and `from __future__` imports, which must stay at the very top."""
    if tree is None:
        tree = ast.parse(code)
    last_line = 0
    for i, node in enumerate(tree.body):
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            last_line = node.end_lineno or node.lineno
        elif i == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str):
            continue  # 模組 docstring 可以出現在 future 匯入之前 ／ module docstring may precede future imports
        else:
            break
    if not last_line:
        return "", code
    lines = code.splitlines(keepends=True)
    preamble = "".join(lines[:last_line])
    return (preamble if preamble.endswith("\n") else preamble + "\n"), "".join(lines[last_line:])


def has_syntax_error(code: str, language: str = "python") -> bool:
    """以結構化方式判斷程式碼是否有語法錯誤，不依賴錯誤訊息文字的子字串比對（#391）。
    Structurally checks whether code has a syntax error without matching substrings in error prose (#391)."""
    if "\x00" in code:
        return True
    if language in ("javascript", "typescript"):
        return not _js_balanced(mask_js_source(code))
    try:
        ast.parse(code)
    except (SyntaxError, ValueError):
        return True
    return False


def prepare_test_code(code: str, language: str = "python") -> Tuple[str, Optional[str], str, str]:
    """剝除程式碼圍欄，以單次解析依語言做靜態檢查，並拆出 Python 的前導 docstring 與 `from __future__` 匯入。
    回傳 `(cleaned_code, problem, preamble, body)`；`problem` 為 `None` 代表有效。
    Strips code fences, runs language-specific static validation in a single parse, and splits off Python's leading
    docstring and `from __future__` imports. Returns `(cleaned_code, problem, preamble, body)`, where `problem` is
    `None` when valid."""
    cleaned = strip_code_fences(code)
    if language in ("javascript", "typescript"):
        _, problem = check_js_test_code(cleaned)
        return cleaned, problem, "", cleaned
    tree, problem = _parse_and_check_python(cleaned)
    if tree is None:
        return cleaned, problem, "", cleaned
    preamble, body = split_future_imports(cleaned, tree=tree)
    return cleaned, None, preamble, body
