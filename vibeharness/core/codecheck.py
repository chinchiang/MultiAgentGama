import ast
import re
from typing import Dict, List, NamedTuple, Optional, Tuple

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

# 每個 class 敘述執行那一刻看得到的名稱（以 id(ClassDef) 為鍵）：類別本體的名稱與基底類別都用它解析
# The names visible at the moment each class statement runs (keyed by id(ClassDef)): the class body's names and its
# base classes are resolved against them
_Scopes = Dict[int, Dict[str, ast.AST]]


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


def _namespace(body: List[ast.stmt], outer: Dict[str, ast.AST], scopes: _Scopes) -> Dict[str, ast.AST]:
    """一段模組或類別本體結束時的名稱 -> 值：def、class、匯入，以及指派的值——在指派的當下解析（`test_a = _h` 指向
    當時的 `_h`，之後重新定義 `_h` 不影響它）；先看本體裡已綁定的名稱，再看 `outer`（類別本體看得到的模組名稱）。
    每個 class 敘述那一刻看得到的名稱記進 `scopes`。拆解指派（`test_a, test_b = f, g`）的名稱指向那個指派敘述本身，表示
    讀不出來。`if`／`try` 等區塊裡的綁定不讀（已知限制）。
    Names -> values at the end of a module or class body: defs, classes, imports, and assigned values, resolved at
    the moment of the assignment (`test_a = _h` refers to the `_h` of that moment; redefining `_h` later does not
    change it), first among the names the body has bound so far, then in `outer` (the module names a class body sees).
    The names visible at each class statement are recorded in `scopes`. A name bound by unpacking
    (`test_a, test_b = f, g`) refers to the assignment statement itself, meaning unreadable. Bindings inside `if` /
    `try` and other blocks are not read (a known limitation)."""
    env: Dict[str, ast.AST] = {}
    for node in body:
        if isinstance(node, ast.ClassDef):
            scopes[id(node)] = {**outer, **env}
            env[node.name] = node
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            env[node.name] = node
        elif isinstance(node, ast.Import):
            env.update({(a.asname or a.name.split(".")[0]): node for a in node.names})
        elif isinstance(node, ast.ImportFrom):
            env.update({(a.asname or a.name): node for a in node.names})
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            value: ast.AST = node.value
            if isinstance(value, ast.Name):
                value = env.get(value.id, outer.get(value.id, value))
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name):
                    env[target.id] = value
                elif isinstance(target, (ast.Tuple, ast.List, ast.Starred)):
                    env.update({n.id: node for n in ast.walk(target) if isinstance(n, ast.Name)})
    return env


def _bindings_with_replaced_defs(body: List[ast.stmt], env: Dict[str, ast.AST]) -> List[Tuple[str, ast.AST]]:
    """要看的 (名稱, 值)：本體結束時的每個綁定，再加上之後被重新綁定蓋掉的 def 與 class。pytest 不收集被蓋掉的，但 master
    檢查過，所以照舊檢查，閘門不會變寬鬆（CODING_STANDARDS 第 5 條）。
    The (name, value) pairs to look at: every binding at the end of the body, plus the defs and classes a later
    rebinding replaced. pytest does not collect a replaced one, but master checked it, so it is still checked and the
    gate never gets looser (CODING_STANDARDS rule 5)."""
    replaced = [(n.name, n) for n in body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and env.get(n.name) is not n]
    return list(env.items()) + replaced


def _member_kind(name: str, value: ast.AST, test_prefix: str, checked_prefixes: Tuple[str, ...]) -> Optional[str]:
    """模組屬性與類別成員共用的分類（不含綁到類別的名稱，那由呼叫端處理）：`"test"` 是要檢查的測試，`"unreadable"`
    是讀不出是不是測試、要拒絕的名稱，None 是不是測試。名稱不以 `checked_prefixes` 開頭、或是 `import <模組>` 綁定的，
    都不是測試；函式或 lambda 在名稱以 `test_prefix` 開頭時是測試；`from ... import` 匯入的值在名稱以 `test_prefix`
    開頭時讀不出來（原始碼看不到；`from unittest import TestCase` 這類匯入的 `Test*` 類別不讀）；字面值不是測試；
    其餘的值都讀不出來。
    The classification module attributes and class members share (names bound to a class are left to the caller):
    `"test"` is a test to check, `"unreadable"` a name the gate cannot tell is a test or not and refuses, None not a
    test. A name not starting with one of `checked_prefixes`, or bound by `import <module>`, is not a test; a function
    or lambda is a test when the name starts with `test_prefix`; a value imported with `from ... import` is unreadable
    when the name starts with `test_prefix` (its source is not visible; an imported `Test*` class such as
    `from unittest import TestCase` is not read); a literal is not a test; any other value is unreadable."""
    if not name.startswith(checked_prefixes) or isinstance(value, ast.Import):
        return None
    if isinstance(value, (_FUNCTION, ast.ImportFrom)):
        if not name.startswith(test_prefix):
            return None
        return "test" if isinstance(value, _FUNCTION) else "unreadable"
    return None if _is_literal(value) else "unreadable"


def _base_classes(cls: ast.ClassDef, scopes: _Scopes) -> List[Optional[ast.ClassDef]]:
    """類別的基底，在 class 敘述那一刻解析：同模組的類別是它的 ClassDef，沒被重新綁定的 `object` 不列出，其餘（看不到
    原始碼的基底）是 None。
    A class's bases, resolved at the moment of its class statement: a same-module class is its ClassDef, an `object`
    not rebound is left out, and anything else (a base whose source is not visible) is None."""
    scope = scopes.get(id(cls), {})
    bases: List[Optional[ast.ClassDef]] = []
    for base in cls.bases:
        resolved = scope.get(base.id) if isinstance(base, ast.Name) else None
        if isinstance(resolved, ast.ClassDef):
            bases.append(resolved)
        elif not (isinstance(base, ast.Name) and base.id == "object" and resolved is None):
            bases.append(None)
    return bases


def _class_namespace(cls: ast.ClassDef, scopes: _Scopes, seen: set) -> Dict[str, ast.AST]:
    """類別的成員，加上同一模組中定義的基底類別（遞移地）繼承來的成員（方法、lambda 屬性、巢狀類別）；子類別的定義覆蓋
    基底類別的同名成員。
    A class's members plus those inherited (transitively) from base classes defined in the same module (methods,
    lambda attributes, nested classes); the subclass's definition overrides a base member of the same name."""
    members: Dict[str, ast.AST] = {}
    for base in reversed(_base_classes(cls, scopes)):  # 第一個基底類別優先，與 MRO 的大方向一致 ／ the first base wins, in line with the MRO
        if base is not None and id(base) not in seen:
            seen.add(id(base))
            members.update(_class_namespace(base, scopes, seen))
    members.update(_namespace(cls.body, scopes.get(id(cls), {}), scopes))
    return members


def _may_be_testcase(cls: ast.ClassDef, scopes: _Scopes) -> bool:
    """類別可能是 unittest.TestCase 子類別時為 True（pytest 不論名稱都收集它）。只有在每個基底都是 `object`，或是同模組裡
    （遞移地）不是 TestCase 的類別時才是 False；看不到原始碼的基底一律當成可能是，讓閘門照樣檢查（失敗時拒絕）。
    True when the class may be a unittest.TestCase subclass (pytest collects one whatever its name). False only when
    every base is `object` or a same-module class that (transitively) is not one; a base whose source is not visible
    counts as possibly one, so the gate checks it anyway (fails closed)."""
    stack, seen = [cls], {id(cls)}
    while stack:
        for base in _base_classes(stack.pop(), scopes):
            if base is None:
                return True
            if id(base) not in seen:
                seen.add(id(base))
                stack.append(base)
    return False


def _collected_class_tests(cls: ast.ClassDef, name: str, scopes: _Scopes) -> Tuple[List[_CollectedTest], List[str]]:
    """一個以 `name` 綁定的類別裡要檢查的測試，以及讀不出是不是測試的成員名稱。pytest 收集沒有 `__init__`／`__new__` 的
    `Test*` 類別（以及其中的巢狀類別，繼承來的也算）與任何 unittest.TestCase 子類別，裡面以 `test` 開頭的方法與 lambda
    屬性都是測試；其他 `Test*` 類別照舊檢查 `test_` 開頭的。
    The tests to check in a class bound to `name`, and the names of members the gate cannot tell are tests or not.
    pytest collects `Test*` classes without `__init__` / `__new__` (and the classes nested in them, inherited ones
    included) and any unittest.TestCase subclass, and every method or lambda attribute in them that starts with `test`
    is a test; other `Test*` classes keep having the ones starting with `test_` checked."""
    tests: List[_CollectedTest] = []
    unreadable: List[str] = []
    stack = [(cls, name)]
    while stack:
        current, prefix = stack.pop()
        # pytest 看的是類別綁定的名稱（`TestAlias = _Hidden` 的 `TestAlias`），不是 class 敘述裡的名稱
        # pytest goes by the name the class is bound to (`TestAlias` of `TestAlias = _Hidden`), not the class statement's
        bound = prefix.rsplit(".", 1)[-1]
        members = _class_namespace(current, scopes, {id(current)})
        methods: Dict[str, ast.AST] = {m: v for m, v in members.items() if isinstance(v, _FUNCTION)}
        pytest_class = bound.startswith("Test") and not {"__init__", "__new__"} & members.keys()
        if pytest_class or _may_be_testcase(current, scopes):
            member_prefix = "test"
        elif bound.startswith("Test"):
            member_prefix = "test_"
        else:
            continue
        for member, value in _bindings_with_replaced_defs(current.body, members):
            if isinstance(value, ast.ClassDef):
                if pytest_class:
                    stack.append((value, f"{prefix}.{member}"))
                continue
            kind = _member_kind(member, value, member_prefix, (member_prefix,))
            if kind == "test":
                tests.append(_CollectedTest(f"{prefix}.{member}", value, methods))
            elif kind == "unreadable":
                unreadable.append(f"{prefix}.{member}")
    return tests, unreadable


def _collected_tests(tree: ast.Module) -> Tuple[List[_CollectedTest], List[str]]:
    """閘門讀得到的、pytest 預設收集（`-c /dev/null`）會從模組拿到的測試：前綴 `test` 的函式與綁到函式的屬性、前綴 `Test`
    的類別與任何 unittest.TestCase 子類別裡的測試，以及閘門讀不出是不是測試的 `test*`／`Test*` 名稱（#404）。只讀模組與
    類別本體最上層的敘述；`if`／`try` 區塊、`__test__ = True`、`globals()`／`setattr` 綁定的名稱不讀（已知限制）。
    The tests pytest's default collection (`-c /dev/null`) takes from the module, as far as the gate reads them:
    functions and attributes bound to a function under the `test` prefix, the tests in classes under the `Test` prefix
    and in any unittest.TestCase subclass, and the `test*` / `Test*` names the gate cannot tell are tests or not
    (#404). Only the top-level statements of the module and class bodies are read; names bound inside `if` / `try`
    blocks, by `__test__ = True` or by `globals()` / `setattr` are not (known limitations)."""
    scopes: _Scopes = {}
    module = _namespace(tree.body, {}, scopes)
    tests: List[_CollectedTest] = []
    unreadable: List[str] = []
    for name, value in _bindings_with_replaced_defs(tree.body, module):
        if isinstance(value, ast.ClassDef):
            class_tests, class_unreadable = _collected_class_tests(value, name, scopes)
            tests.extend(class_tests)
            unreadable.extend(class_unreadable)
            continue
        kind = _member_kind(name, value, "test", ("test", "Test"))
        if kind == "test":
            tests.append(_CollectedTest(name, value, {}))
        elif kind == "unreadable":
            unreadable.append(name)
    return tests, unreadable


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
        node.func.id for node in ast.walk(fn)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    with_contexts = {
        id(item.context_expr) for node in ast.walk(fn) if isinstance(node, (ast.With, ast.AsyncWith))
        for item in node.items
    }
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            if isinstance(node, ast.Lambda) or node.name not in called_helpers:
                continue  # 從未被呼叫的巢狀函式：它的 assert 什麼都證明不了 ／ never-called nested function: its assert proves nothing
        if isinstance(node, ast.Assert):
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
        stack.extend(ast.iter_child_nodes(node))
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
    try:
        tests, unreadable_names = _collected_tests(tree)
        if not tests and not unreadable_names:
            return None, "no top-level test_ function defined"
        vacuous = _vacuous_tests(tests, tree)
    except RecursionError:
        # 走訪本身是迭代的；這只是保險：保守地視為找不到斷言證據，絕不讓整次執行崩潰
        # The walk itself is iterative; this is only a safety net: conservatively treated as no assertion evidence
        # found, never crashing the whole run
        return None, "test function(s) without any assertion: analysis too deep"
    if vacuous:
        return None, f"test function(s) without any assertion: {', '.join(vacuous)}"
    if unreadable_names:
        return None, (f"could not check whether attribute(s) {', '.join(unreadable_names)} are tests "
                      "(bound to a value other than a function, a class or a literal)")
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
    importlib_calls: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".")[0]
                if root in _REFUSED_MODULES:
                    return f"import of {root}"
                if root in _CAPABILITY_MODULES:
                    modules[a.asname or root] = root
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if any(a.name == "*" for a in node.names):
                return f"from {node.module} import *"
            if root in _REFUSED_MODULES:
                return f"import from {root}"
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
        for node in ast.walk(current):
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
# 粗規則（見 _unreadable_call）：啟動行程、動態執行與動態取得模組物件一律拒絕。模組名稱是遮罩後的字串，所以在原文上比對
# The coarse rule (see _unreadable_call): starting a process, dynamic execution and fetching module objects
# dynamically are all refused. Module specifiers are masked strings, so they are matched on the original text
# child_process 與 worker_threads 不論寫法；vm、module 一類的短名稱只在帶 `node:` 或出現在 require(／from 之後時才算，
# 斷言裡的普通字串（`'module'`）不受影響
# child_process and worker_threads in any spelling; short names such as vm and module only with `node:` or after
# require( / from, so a plain string in an assertion (`'module'`) is unaffected
_JS_REFUSED_SPECIFIER_RE = re.compile(
    r"""["'`](?:node:)?(?:child_process|worker_threads)["'`]"""
    r"""|["'`]node:(?:vm|cluster|module|inspector|repl|wasi)["'`]"""
    r"""|(?:\brequire\s*\(\s*|\bfrom\s+|\bimport\s*\(\s*)["'`](?:vm|cluster|module|inspector|repl|wasi)["'`]""")
_JS_DYNAMIC_EXEC_RE = re.compile(
    r"(?<![\w$.])(?:eval|Function)\s*\(|\bnew\s+Function\b|\.getBuiltinModule\b|\bprocess\s*\.\s*(?:binding|dlopen|"
    r"mainModule|_linkedBinding)\b|\bcreateRequire\b|\bmodule\s*\.\s*require\b|\bsetTimeout\s*\(\s*[\"'`]")
# 動態載入模組：第一個參數必須是單一的字串字面值，否則檢查讀不懂 ／ Dynamic module loads: the first argument must be a
# single string literal, or the check cannot read it
_JS_DYNAMIC_LOAD_RE = re.compile(r"(?<![\w$.])(?:require|import)\s*\(")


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
        if not _JS_ASSERT_RE.search(masked[open_paren:close + 1]):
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
