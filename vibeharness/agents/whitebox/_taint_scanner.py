"""VH-AI-006 模型輸出流入程式碼／shell／SQL 執行點的污點與引數清單分析（供 `ai_static_scanner` 使用）。
VH-AI-006 taint and argv-list verdict engine for model output reaching code / shell / SQL sinks (used by `ai_static_scanner`).
"""
import ast
import re
import time
from typing import TYPE_CHECKING, Any, Dict, Iterable, List, Optional, Set, Tuple

from vibeharness.agents.whitebox._cli_taint_tables import (
    _ASSIGNMENT_RE,
    _FIND_EXEC,
    _GIT_COMMAND_OPTIONS,
    _GIT_GLOBAL_VALUES,
    _INTERPRETERS,
    _NUMERIC_OPTION_RE,
    _RUNNERS,
    _WRAPPERS,
    _Options,
)
from vibeharness.core.models import StaticFinding

if TYPE_CHECKING:
    from vibeharness.agents.whitebox.ai_static_scanner import _ScanContext

_EXEC_SINKS = {"eval": "CWE-94", "exec": "CWE-94", "compile": "CWE-94", "os.system": "CWE-78",
               "os.popen": "CWE-78", "subprocess.run": "CWE-78", "subprocess.call": "CWE-78",
               "subprocess.Popen": "CWE-78", "subprocess.check_output": "CWE-78",
               "subprocess.check_call": "CWE-78", "subprocess.getoutput": "CWE-78",
               "subprocess.getstatusoutput": "CWE-78", "asyncio.create_subprocess_shell": "CWE-78",
               "asyncio.create_subprocess_exec": "CWE-78", "pty.spawn": "CWE-78",
               "os.posix_spawn": "CWE-78", "os.posix_spawnp": "CWE-78"}
# os.exec*／os.spawn*：(程式引數的位置, argv 的形式)；"v" 是一個 argv 序列，"l" 是可變位置引數（argv[0] 起），
# 名稱以 e 結尾的最後一個位置引數是環境變數
# os.exec* / os.spawn*: (position of the program argument, argv form); "v" is one argv sequence, "l" is variadic
# positionals (from argv[0]); for names ending in e the last positional is the environment
_SPAWN_SINKS: Dict[str, tuple] = {}
for _suffix in ("v", "ve", "vp", "vpe", "l", "le", "lp", "lpe"):
    _SPAWN_SINKS[f"os.exec{_suffix}"] = (0, _suffix[0], _suffix.endswith("e"))
    _SPAWN_SINKS[f"os.spawn{_suffix}"] = (1, _suffix[0], _suffix.endswith("e"))
_SPAWN_SINKS["os.posix_spawn"] = _SPAWN_SINKS["os.posix_spawnp"] = (0, "v", False)
_EXEC_SINKS.update({name: "CWE-78" for name in _SPAWN_SINKS})
# 接受引數清單的執行點：不經 shell 的清單只有在程式本身（argv[0]）被污染、或 argv[0] 是直譯器／shell 時才危險
# Sinks that take an argument list: a list without a shell is only dangerous when the program itself (argv[0])
# is tainted, or argv[0] is an interpreter / shell
_ARGV_SINKS = {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call",
               "pty.spawn"}
# 以可變位置引數接收 argv 的執行點（`create_subprocess_exec("bash", "-c", cmd)`）：位置引數本身就是引數清單
# Sinks that take argv as variadic positionals (`create_subprocess_exec("bash", "-c", cmd)`): the positionals are the argument list
_VARARGS_ARGV_SINKS = {"asyncio.create_subprocess_exec"}
# 標準輸入可以餵給子程序的執行點（`input=`、`.communicate(x)`、`.stdin.write(x)`）
# Sinks whose child can be fed standard input (`input=`, `.communicate(x)`, `.stdin.write(x)`)
_STDIN_SINKS = {"subprocess.run", "subprocess.Popen", "subprocess.check_output", "asyncio.create_subprocess_exec"}
# 沒有位置引數時，執行點的命令／程式碼可能以這些關鍵字傳入（`subprocess.run(args=cmd, shell=True)`、
# `create_subprocess_exec(program=x)`）
# Without positionals, a sink's command / code may come in through these keywords (`subprocess.run(args=cmd, shell=True)`,
# `create_subprocess_exec(program=x)`)
_SINK_ARG_KEYWORDS = ("args", "cmd", "command", "source", "sql", "statement", "query", "operation", "program")
_SQL_SINK_ATTRS = {"execute": "CWE-89", "executemany": "CWE-89", "executescript": "CWE-89"}
# argv 判斷的嚴重度：HIGH 是確定會被當成程式碼或命令執行；MEDIUM 是程式無法確定（非字面值、也不是只綁定到字串常數的
# 名稱，例如 `TOOL = os.environ.get(...)`）而後面的引數或標準輸入帶有模型輸出
# Severities of an argv verdict: HIGH means it is certainly run as code or a command; MEDIUM means the program cannot
# be determined (a non-literal that is no name bound only to string constants, e.g. `TOOL = os.environ.get(...)`)
# while a later argument or the standard input carries model output
_HIGH, _MEDIUM = "HIGH", "MEDIUM"
# 被污染的標準輸入（xargs 會把它附加成引數）在 argv 中的代表名稱；不是合法的識別字，不會與程式中的名稱衝突
# Stand-in name for tainted standard input in an argv (xargs appends it as arguments); not a valid identifier, so it
# cannot collide with a name in the program
_TAINT_MARK = "<model output>"
# 程式名稱無法確定時，緊接在這些選項後面的被污染元素代表它像直譯器（`[exe, "-c", answer]`）：HIGH
# With a program that cannot be determined, a tainted element right after one of these options makes it look like an
# interpreter (`[exe, "-c", answer]`): HIGH
_GENERIC_CODE_FLAGS = {"-c", "-e", "--eval", "/c", "/k", "-command", "--command", "eval"}

# asyncio 事件迴圈的子程序方法（第一個引數是協定工廠）-> 對應的 asyncio 函式
# asyncio event-loop subprocess methods (the first argument is the protocol factory) -> the matching asyncio function
_LOOP_SINKS = {"subprocess_shell": "asyncio.create_subprocess_shell", "subprocess_exec": "asyncio.create_subprocess_exec"}


def _max_severity(verdicts: Iterable[Optional[str]]) -> Optional[str]:
    """一組判斷中最嚴重的一個（HIGH > MEDIUM > None）／ The most severe of a set of verdicts (HIGH > MEDIUM > None)."""
    worst: Optional[str] = None
    for v in verdicts:
        if v == _HIGH:
            return _HIGH
        if v == _MEDIUM:
            worst = _MEDIUM
    return worst


class _ScanBudgetExceeded(RuntimeError):
    """單一檔案的 Python 規則分析超過時間上限 ／ The Python rule analysis of one file exceeded its time cap."""


class _ScopeIndex:
    """一個範疇的綁定／修改索引，每個範疇只走訪一次：每個名稱的字面值清單指派（或「無法確定」）、`append`／`extend`／
    `insert`／`+=` 修改、呼叫結果被綁定到的名稱，以及標準輸入被餵入模型輸出的執行點呼叫。
    The binding / mutation index of a scope, walked once per scope: each name's literal list assignments (or
    "unknowable"), its `append` / `extend` / `insert` / `+=` mutations, the names call results are bound to, and the
    sink calls whose standard input is fed model output.

    `literals(name)`：範疇中 `name` 的所有字面值清單／tuple 指派；若它也有別的綁定方式就回傳 None（保守：照一般污染判斷）。
    非字面值的重新指派、拆包、下標指派、迴圈／with／海象目標、`global`／`nonlocal`，以及任何 `insert`（可能換掉 argv[0]）
    都讓清單內容無法確定；以未污染資料 `append`／`extend`／`+=` 附加元素不改變判斷（被污染的修改由
    `mutated_with_taint` 先行標記）。
    `literals(name)`: every literal list/tuple assignment of `name` in the scope; None when it is also bound some other
    way (conservative: fall back to plain taint). A non-literal reassignment, unpacking, subscript assignment, loop /
    with / walrus target, `global` / `nonlocal`, or any `insert` (it may replace argv[0]) makes the list contents
    unknowable; appending untainted data with `append` / `extend` / `+=` does not change the verdict (a tainted
    mutation is flagged first by `mutated_with_taint`)."""

    def __init__(self, scanner: "_TaintScannerMixin", body: List[ast.AST], tainted: Set[str],
                 aliases: Dict[str, str]) -> None:
        self._scanner, self._tainted, self._aliases = scanner, tainted, aliases
        self._literals: Dict[str, Optional[List[ast.expr]]] = {}
        self._mutations: Dict[str, List[ast.AST]] = {}
        self._mutated: Dict[str, bool] = {}
        # `_literal_argv_verdict` 的快取 ／ `_literal_argv_verdict`'s cache
        self.verdicts: Dict[tuple, Optional[str]] = {}
        # 標準輸入被餵入模型輸出的執行點呼叫（id） ／ ids of sink calls whose standard input is fed model output
        self.stdin_fed: Set[int] = set()
        bound_to: Dict[int, Set[str]] = {}
        fed_names: Set[str] = set()
        for n in body:
            scanner._tick()
            if isinstance(n, (ast.Global, ast.Nonlocal)):
                for name in n.names:
                    self._unknowable(name)
            elif isinstance(n, (ast.Assign, ast.AnnAssign)):
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for t in targets:
                    if isinstance(t, ast.Name):
                        if n.value is None:
                            continue  # 只有註記沒有值 ／ an annotation without a value
                        if isinstance(n.value, (ast.List, ast.Tuple)):
                            if self._literals.get(t.id, []) is not None:
                                self._literals.setdefault(t.id, []).append(n.value)  # type: ignore[union-attr]
                        else:
                            self._unknowable(t.id)
                    else:
                        for key in scanner._target_keys(t):
                            self._unknowable(key)
                    call = self._call_of(n.value)
                    if call is not None:
                        bound_to.setdefault(id(call), set()).update(scanner._target_keys(t))
            elif isinstance(n, ast.AugAssign):
                if isinstance(n.target, ast.Name):
                    self._mutations.setdefault(n.target.id, []).append(n)
                else:
                    for key in scanner._target_keys(n.target):
                        self._unknowable(key)
            elif isinstance(n, ast.Call):
                func = n.func
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) \
                        and func.attr in ("append", "extend", "insert"):
                    self._mutations.setdefault(func.value.id, []).append(n)
                    if func.attr == "insert":
                        self._unknowable(func.value.id)
                fed = isinstance(func, ast.Attribute) and (
                    func.attr == "communicate"
                    or (func.attr == "write" and isinstance(func.value, ast.Attribute) and func.value.attr == "stdin"))
                if fed and any(scanner._expr_tainted(a, tainted, aliases)
                               for a in list(n.args) + [k.value for k in n.keywords]):
                    receiver = func.value.value if func.attr == "write" else func.value  # type: ignore[attr-defined]
                    receiver_call = self._call_of(receiver)
                    if receiver_call is not None:
                        self.stdin_fed.add(id(receiver_call))  # 鏈式呼叫 ／ chained: `Popen([...]).communicate(x)`
                    elif isinstance(receiver, ast.Name):
                        fed_names.add(receiver.id)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension, ast.With, ast.AsyncWith, ast.NamedExpr)):
                for value, t in scanner._bindings([n]):
                    for key in scanner._target_keys(t):
                        self._unknowable(key)
                    call = self._call_of(value)
                    if call is not None and isinstance(n, (ast.With, ast.AsyncWith)):
                        bound_to.setdefault(id(call), set()).update(scanner._target_keys(t))
        self.stdin_fed |= {cid for cid, names in bound_to.items() if names & fed_names}

    @staticmethod
    def _call_of(value: Optional[ast.AST]) -> Optional[ast.Call]:
        """`Popen(...)` 或 `await create_subprocess_exec(...)` 的呼叫節點 ／ The call node of `Popen(...)` or
        `await create_subprocess_exec(...)`."""
        if isinstance(value, ast.Await):
            value = value.value
        return value if isinstance(value, ast.Call) else None

    def _unknowable(self, name: str) -> None:
        self._literals[name] = None

    def literals(self, name: str) -> Optional[List[ast.expr]]:
        return self._literals.get(name, [])

    def mutated_with_taint(self, name: str) -> bool:
        """範疇中是否以被污染的資料 `append`／`extend`／`insert`／`+=` 修改 `name`（每個名稱只算一次）。
        Whether the scope mutates `name` with tainted data via `append` / `extend` / `insert` / `+=` (computed once
        per name)."""
        if name not in self._mutated:
            scanner, tainted, aliases = self._scanner, self._tainted, self._aliases
            result = False
            for n in self._mutations.get(name, []):
                parts = [n.value] if isinstance(n, ast.AugAssign) else \
                    list(n.args) + [k.value for k in n.keywords]  # type: ignore[attr-defined]
                if any(scanner._expr_tainted(p, tainted, aliases) for p in parts):
                    result = True
                    break
            self._mutated[name] = result
        return self._mutated[name]


class _TaintScannerMixin:
    """VH-AI-006 污點追蹤與命令列引數清單判斷方法（由 `AISecurityStaticScanner` 繼承）。
    VH-AI-006 taint-tracking and CLI argv-verdict methods (inherited by `AISecurityStaticScanner`)."""

    if TYPE_CHECKING:
        @property
        def _ctx(self) -> "_ScanContext": ...
        def _finding(self, rule_id: str, rel_path: str, line: int, evidence: str,
                     *, cwe: Optional[str] = None, severity: Optional[str] = None) -> StaticFinding: ...
        def _dotted(self, node: ast.AST, aliases: Dict[str, str]) -> str: ...
        def _raw_dotted(self, node: ast.AST) -> str: ...
        def _key_ref(self, node: ast.Attribute) -> Optional[str]: ...
        def _file_bindings(self, tree: ast.AST) -> List[Tuple[Any, ...]]: ...
        def _const_str(self, node: Optional[ast.AST]) -> Optional[str]: ...
        def _kw(self, call: ast.Call, name: str) -> Optional[ast.expr]: ...
        def _is_llm_source(self, node: ast.AST, aliases: Dict[str, str]) -> bool: ...

    def _taint_rule(self, path: str, scope: ast.AST, aliases: Dict[str, str]) -> List[StaticFinding]:
        """VH-AI-006：由 LLM 呼叫指派的名稱（以及由它們衍生的名稱）流到 exec/SQL 執行點。

        刻意只在範疇內且不考慮流程：便宜、確定，並偏向 vibe coding 會產生的
        直接 `answer = llm(...); eval(answer)` 形態。綁定包括指派、`for` 目標、`with ... as` 目標、推導式目標與海象運算子目標；
        屬性目標以點號名稱（`self.last`）追蹤，絕不追蹤其基底物件。範疇的綁定／修改索引只建一次（`_ScopeIndex`），
        所以每個執行點不必重掃整個範疇（否則同一函式裡許多執行點是平方時間）。
        VH-AI-006: names assigned from an LLM call (and names derived from them) reaching an exec/SQL sink.

        Intra-scope and flow-insensitive on purpose: cheap, deterministic, and biased toward the
        direct `answer = llm(...); eval(answer)` shape vibe coding produces. Bindings are assignments,
        `for` targets, `with ... as` targets, comprehension targets and walrus targets; attribute
        targets are tracked by their dotted name (`self.last`), never by their base object. The scope's
        binding / mutation index is built once (`_ScopeIndex`), so no sink rescans the whole scope (many sinks in
        one function would otherwise take quadratic time).
        """
        body = self._own_nodes(scope)
        tainted: Set[str] = {_TAINT_MARK}
        # 每個綁定值只走訪一次（是否含模型輸出來源、引用的名稱）；定點迭代只做集合運算
        # Each bound value is walked once (whether it holds a model-output source, the names it references); the
        # fixpoint iterations only do set operations
        infos = [(self._expr_refs(value, aliases), target) for value, target in self._bindings(body)]
        for _ in range(4):  # 對衍生指派取定點 ／ fixpoint over derived assignments
            before = len(tainted)
            for (source, refs), target in infos:
                if source or not refs.isdisjoint(tainted):
                    tainted |= self._target_keys(target)
            if len(tainted) == before:
                break
        index = _ScopeIndex(self, body, tainted, aliases)
        out: List[StaticFinding] = []
        for node in body:
            if not isinstance(node, ast.Call):
                continue
            self._tick()
            resolved = self._resolve_sink(node.func, aliases)
            call = node
            if resolved is None and isinstance(node.func, ast.Attribute) and node.func.attr in _LOOP_SINKS:
                # `loop.subprocess_shell(factory, cmd)`／`loop.subprocess_exec(factory, prog, *args)`：去掉協定工廠後
                # 與對應的 asyncio 函式相同 ／ without the protocol factory they match the corresponding asyncio function
                resolved = (_LOOP_SINKS[node.func.attr], [], [])
                call = ast.copy_location(ast.Call(func=node.func, args=list(node.args[1:]), keywords=list(node.keywords)),
                                         node)
            if resolved is not None:
                dotted, pre_args, pre_keywords = resolved
                sink, cwe = dotted, _EXEC_SINKS[dotted]
                if pre_args or pre_keywords:
                    # `functools.partial(subprocess.run, shell=True)(cmd)`：把綁定的引數併入呼叫
                    # `functools.partial(subprocess.run, shell=True)(cmd)`: merge the bound arguments into the call
                    call = ast.copy_location(ast.Call(func=node.func, args=pre_args + list(call.args),
                                                      keywords=pre_keywords + list(call.keywords)), node)
            else:
                dotted = self._dotted(node.func, aliases)
                if not isinstance(node.func, ast.Attribute) or node.func.attr not in _SQL_SINK_ATTRS:
                    continue
                sink, cwe = dotted or node.func.attr, _SQL_SINK_ATTRS[node.func.attr]
            if self._sink_first_arg(call) is None:
                continue
            verdict = self._sink_verdict(call, dotted, tainted, aliases, index, node)
            if verdict is not None:
                why = "" if verdict == _HIGH else " (the program run cannot be determined)"
                out.append(self._finding("VH-AI-006", path, node.lineno, f"model output reaches {sink}(){why}",
                                         severity=verdict, cwe=cwe))
        return out

    def _resolve_sink(self, func: ast.AST, aliases: Dict[str, str], depth: int = 0):
        """呼叫目標解析成的執行點：(點號名稱, partial 綁定的位置引數, partial 綁定的關鍵字)；不是執行點時回傳 None。
        涵蓋直接名稱、本檔案中綁定到執行點的別名（`r = subprocess.run`）、`getattr(subprocess, "run")` 與
        `functools.partial(subprocess.run, ...)`。
        The sink a call target resolves to: (dotted name, positionals bound by a partial, keywords bound by a partial);
        None when it is no sink. Covers direct names, aliases this file binds to a sink (`r = subprocess.run`),
        `getattr(subprocess, "run")` and `functools.partial(subprocess.run, ...)`."""
        if depth > 8:
            return None
        dotted = self._dotted(func, aliases)
        if dotted in _EXEC_SINKS:
            return dotted, [], []
        if isinstance(func, ast.Name) and func.id in self._ctx.sink_aliases:
            return self._ctx.sink_aliases[func.id]
        if isinstance(func, ast.Call):
            inner = self._dotted(func.func, aliases)
            if inner in ("getattr", "builtins.getattr") and len(func.args) >= 2:
                attr = self._const_str(func.args[1])
                base = self._dotted(func.args[0], aliases)
                if attr is not None and base and f"{base}.{attr}" in _EXEC_SINKS:
                    return f"{base}.{attr}", [], []
            if inner in ("functools.partial", "partial") and func.args:
                target = self._resolve_sink(func.args[0], aliases, depth + 1)
                if target is not None:
                    return target[0], target[1] + list(func.args[1:]), target[2] + list(func.keywords)
        return None

    def _find_sink_aliases(self, tree: ast.Module, aliases: Dict[str, str]) -> Dict[str, tuple]:
        """本檔案中被綁定到執行點的名稱（`r = subprocess.run`、`run_sh = functools.partial(subprocess.run, shell=True)`）。
        Names this file binds to a sink (`r = subprocess.run`, `run_sh = functools.partial(subprocess.run, shell=True)`)."""
        self._ctx.sink_aliases = {}
        bindings = [(v, t) for v, t in self._file_bindings(tree) if isinstance(t, ast.Name)]
        for _ in range(3):  # 別名的別名 ／ aliases of aliases
            before = len(self._ctx.sink_aliases)
            for value, target in bindings:
                self._tick()
                if target.id not in self._ctx.sink_aliases and isinstance(value, (ast.Name, ast.Attribute, ast.Call)):
                    resolved = self._resolve_sink(value, aliases)
                    if resolved is not None:
                        self._ctx.sink_aliases[target.id] = resolved
            if len(self._ctx.sink_aliases) == before:
                break
        return self._ctx.sink_aliases

    def _sink_verdict(self, node: ast.Call, dotted: str, tainted: Set[str], aliases: Dict[str, str],
                      index: Optional["_ScopeIndex"] = None, origin: Optional[ast.Call] = None) -> Optional[str]:
        """執行點是否帶有模型輸出，以及嚴重度（HIGH／MEDIUM；None 表示沒有）。不經 shell 的字面值引數清單（建議的安全形式
        `subprocess.run(["git", "checkout", "--", branch])`）由 `_argv_verdict` 判斷；同一範疇裡只被指派為字面值清單的名稱
        （`cmd = ["git", "checkout", branch]; subprocess.run(cmd)`）套用相同規則。`shell=` 是非常數時，清單判斷為安全
        但引數被污染者記為 MEDIUM。
        Whether the sink carries model output, and how severely (HIGH / MEDIUM; None for no). A literal argument list
        without a shell (the recommended safe form `subprocess.run(["git", "checkout", "--", branch])`) is judged by
        `_argv_verdict`; a name the same scope only ever binds to a literal list (`cmd = ["git", "checkout", branch];
        subprocess.run(cmd)`) gets the same rule. With a non-constant `shell=`, a list judged safe whose arguments are
        tainted is MEDIUM."""
        first = self._sink_first_arg(node)
        if first is None:
            return None
        stdin = self._stdin_tainted(node, dotted, tainted, aliases, index, origin or node)
        executable = self._kw(node, "executable")
        if dotted in _SPAWN_SINKS:
            return self._spawn_verdict(node, dotted, tainted, aliases, index)
        if dotted in _VARARGS_ARGV_SINKS:
            # 位置引數就是 argv；`*cmd` 展開時改看被展開的名稱（與 `subprocess.run(cmd)` 相同的規則）
            # The positionals are argv; with a `*cmd` spread the spread name is analyzed instead (the same rule as `subprocess.run(cmd)`)
            if not node.args:
                return self._argv_verdict([first], tainted, aliases, stdin)
            if not any(isinstance(a, ast.Starred) for a in node.args):
                return self._argv_verdict(self._with_executable(list(node.args), executable), tainted, aliases, stdin)
            if len(node.args) == 1:
                spread = node.args[0]
                assert isinstance(spread, ast.Starred)
                return self._argv_expr_verdict(spread.value, executable, tainted, aliases, index, stdin)
            return _HIGH if any(self._expr_tainted(a, tainted, aliases) for a in node.args) else None
        if dotted not in _ARGV_SINKS:
            return _HIGH if self._expr_tainted(first, tainted, aliases) else None
        mode = self._shell_mode(node)
        if mode == "yes":
            return _HIGH if self._expr_tainted(first, tainted, aliases) else None
        verdict = self._argv_expr_verdict(first, executable, tainted, aliases, index, stdin)
        if verdict is None and mode == "maybe" and self._expr_tainted(first, tainted, aliases):
            return _MEDIUM
        return verdict

    def _argv_expr_verdict(self, argv: ast.expr, executable: Optional[ast.expr], tainted: Set[str],
                           aliases: Dict[str, str], index: Optional["_ScopeIndex"], stdin: bool) -> Optional[str]:
        """不經 shell 的 argv 運算式：字面值清單、字串（程式名稱本身），或同一範疇只綁定到字面值清單的名稱；其他運算式照一般污染判斷。
        用被污染的資料修改清單（`cmd.append(branch)`）不是綁定，一般污染追不到：保守地標記。
        An argv expression without a shell: a literal list, a string (the program name itself), or a name the scope
        only binds to literal lists; any other expression falls back to plain taint. Mutating the list with tainted
        data (`cmd.append(branch)`) is no binding plain taint can see: it is flagged conservatively."""
        if isinstance(argv, (ast.List, ast.Tuple)):
            return self._literal_argv_verdict(argv, executable, tainted, aliases, index, stdin)
        if self._const_str(argv) is not None:
            return self._argv_verdict(self._with_executable([argv], executable), tainted, aliases, stdin)
        if isinstance(argv, ast.Name) and index is not None:
            if index.mutated_with_taint(argv.id):
                return _HIGH
            literals = index.literals(argv.id)
            if literals:
                # 依（名稱, executable, 標準輸入）快取：同一名稱被重新指派 N 次又被 N 個執行點使用時不是平方時間
                # Cached by (name, executable, stdin): a name reassigned N times and used by N sinks is not quadratic
                key = (argv.id, id(executable) if executable is not None else None, stdin)
                if key not in index.verdicts:
                    index.verdicts[key] = _max_severity(
                        self._literal_argv_verdict(lit, executable, tainted, aliases, index, stdin) for lit in literals)
                return index.verdicts[key]
        return _HIGH if self._expr_tainted(argv, tainted, aliases) else None

    def _literal_argv_verdict(self, argv, executable, tainted, aliases, index, stdin) -> Optional[str]:
        """`_argv_verdict` 對字面值清單的結果，在範疇索引中依（清單, executable, 標準輸入）快取：同一個清單被許多執行點使用時
        不重算（否則長清單乘上許多執行點是平方時間）。
        `_argv_verdict` of a literal list, cached in the scope index by (list, executable, stdin): a list used by many
        sinks is not re-evaluated (a long list times many sinks would otherwise be quadratic)."""
        key = (id(argv), id(executable) if executable is not None else None, stdin)
        cache = index.verdicts if index is not None else {}
        if key not in cache:
            cache[key] = self._argv_verdict(self._with_executable(list(argv.elts), executable), tainted, aliases, stdin)
        return cache[key]

    @staticmethod
    def _with_executable(elts: List[ast.expr], executable: Optional[ast.expr]) -> List[ast.expr]:
        """`executable=` 會取代 argv[0] 成為真正執行的程式 ／ `executable=` replaces argv[0] as the program actually run."""
        if executable is not None and not (isinstance(executable, ast.Constant) and executable.value is None):
            return [executable] + elts[1:]
        return elts

    def _shell_mode(self, node: ast.Call) -> str:
        """`shell=` 的值："yes"（真值常數，含 `shell=1` 與 `**{"shell": True}`）、"no"（缺少或假值常數）或 "maybe"（非常數）。
        非字面值的 `**kwargs` 給予善意推定（"no"）。
        The value of `shell=`: "yes" (a truthy constant, `shell=1` and `**{"shell": True}` included), "no" (missing or a
        falsy constant) or "maybe" (non-constant). A non-literal `**kwargs` gets the benefit of the doubt ("no")."""
        def truth(value: ast.expr) -> str:
            if isinstance(value, ast.Constant):
                return "yes" if value.value else "no"
            return "maybe"

        for k in node.keywords:
            if k.arg == "shell":
                return truth(k.value)
            if k.arg is None and isinstance(k.value, ast.Dict):
                for key, value in zip(k.value.keys, k.value.values, strict=False):
                    if key is not None and self._const_str(key) == "shell":
                        return truth(value)
        return "no"

    def _stdin_tainted(self, node: ast.Call, dotted: str, tainted: Set[str], aliases: Dict[str, str],
                       index: Optional["_ScopeIndex"], origin: ast.Call) -> bool:
        """子程序的標準輸入是否帶有模型輸出：`input=` 被污染，或同一範疇以被污染的資料呼叫結果的 `.communicate(x)`／`.stdin.write(x)`
        （`p = Popen(["sh"], stdin=PIPE); p.communicate(answer)`）。
        Whether the child's standard input carries model output: a tainted `input=`, or the same scope calling
        `.communicate(x)` / `.stdin.write(x)` on the result with tainted data
        (`p = Popen(["sh"], stdin=PIPE); p.communicate(answer)`)."""
        if dotted not in _STDIN_SINKS:
            return False
        fed = self._kw(node, "input")
        if fed is not None and self._expr_tainted(fed, tainted, aliases):
            return True
        return index is not None and id(origin) in index.stdin_fed

    def _spawn_verdict(self, node: ast.Call, dotted: str, tainted: Set[str], aliases: Dict[str, str],
                       index: Optional["_ScopeIndex"]) -> Optional[str]:
        """`os.exec*`、`os.spawn*`、`os.posix_spawn[p]`：程式是獨立的引數，argv[0] 只是顯示名稱。程式被污染，或程式是 shell／直譯器
        而後面的引數被污染時才算（與引數清單相同的規則）。
        `os.exec*`, `os.spawn*`, `os.posix_spawn[p]`: the program is a separate argument and argv[0] is only a display
        name. It counts when the program is tainted, or the program is a shell / interpreter with a tainted later
        argument (the same rule as an argument list)."""
        prog_pos, form, has_env = _SPAWN_SINKS[dotted]
        args = list(node.args)
        if len(args) <= prog_pos:
            return None
        program = args[prog_pos]
        if self._expr_tainted(program, tainted, aliases):
            return _HIGH
        if form == "l":
            rest = args[prog_pos + 1:len(args) - 1 if has_env else len(args)]
            if any(isinstance(a, ast.Starred) for a in rest):
                return self._opaque_args_verdict(program, rest, tainted, aliases)
            return self._argv_verdict([program] + rest[1:], tainted, aliases)
        argv = args[prog_pos + 1] if len(args) > prog_pos + 1 else None
        lists: Optional[List[ast.expr]] = None
        if argv is None:
            return self._argv_verdict([program], tainted, aliases)
        if isinstance(argv, (ast.List, ast.Tuple)):
            lists = [argv]
        elif isinstance(argv, ast.Name) and index is not None and not index.mutated_with_taint(argv.id):
            lists = index.literals(argv.id) or None
        if lists is None:
            return self._opaque_args_verdict(program, [argv], tainted, aliases)
        return _max_severity(self._argv_verdict([program] + list(lst.elts[1:]), tainted, aliases)  # type: ignore[attr-defined]
                             for lst in lists)

    def _opaque_args_verdict(self, program: ast.expr, args: List[ast.expr], tainted: Set[str],
                             aliases: Dict[str, str]) -> Optional[str]:
        """argv 內容無法確定（非字面值）但被污染：程式是 shell／直譯器／包裝程式時 HIGH，無法確定的程式 MEDIUM，其他已知程式不算。
        The argv contents cannot be determined (non-literal) but are tainted: HIGH when the program is a shell /
        interpreter / wrapper, MEDIUM for a program that cannot be determined, nothing for any other known program."""
        if not any(self._expr_tainted(a, tainted, aliases) for a in args):
            return None
        names = self._program_names(program, aliases)
        if names is None:
            return _MEDIUM
        risky = any(n in _WRAPPERS or n in _RUNNERS or n == "find" or self._interpreter_spec(n) is not None for n in names)
        return _HIGH if risky else None

    # --- VH-AI-006：argv 的程式解析 ---
    # --- VH-AI-006: resolving the argv program ---------------------------------------------------------------------

    def _argv_verdict(self, elts: List[ast.expr], tainted: Set[str], aliases: Dict[str, str], stdin: bool = False,
                      depth: int = 0) -> Optional[str]:
        """字面值引數清單（不經 shell）的判斷：程式（argv[0]）被污染是 HIGH；程式是 shell／直譯器時依其命令列語意判斷
        （`_interpreter_verdict`）；包裝前綴與執行器（`sudo -u bob --`、`timeout -s KILL 5`、`env -S`、`xargs -I{}`、
        `uv run`、`docker exec ctr`、`kubectl exec pod --`、`find -exec`）依各自的選項表跳過，改看被包住的程式；
        `command -v` 只是查詢，不是執行點；其他已知程式不算（`["git", "checkout", "--", branch]`）。
        程式的解析：基底檔名比對去掉路徑與 `.exe`；`sys.executable` 是 Python；只綁定到字串常數的名稱（`SHELL = "bash"`、
        `GIT = shutil.which("git")`）以那些字串判斷；其他非字面值的程式無法確定（`_unknown_program_verdict`）。
        The verdict on a literal argument list (no shell): a tainted program (argv[0]) is HIGH; a shell / interpreter
        is judged by its command-line semantics (`_interpreter_verdict`); wrapper prefixes and runners (`sudo -u bob --`,
        `timeout -s KILL 5`, `env -S`, `xargs -I{}`, `uv run`, `docker exec ctr`, `kubectl exec pod --`, `find -exec`)
        are skipped by their option tables in favor of the wrapped program; `command -v` only looks a program up and is
        no sink; any other known program does not count (`["git", "checkout", "--", branch]`).
        Resolving the program: basenames are matched without the path and `.exe`; `sys.executable` is Python; a name
        only ever bound to string constants (`SHELL = "bash"`, `GIT = shutil.which("git")`) is judged by those strings;
        any other non-literal program cannot be determined (`_unknown_program_verdict`)."""
        if not elts:
            return None
        if depth > 8:
            return _HIGH if stdin or any(self._expr_tainted(e, tainted, aliases) for e in elts) else None
        program = elts[0]
        if self._expr_tainted(program, tainted, aliases):
            return _HIGH
        names = self._program_names(program, aliases)
        if names is None:
            return self._unknown_program_verdict(elts[1:], tainted, aliases, stdin)
        return _max_severity(self._named_program_verdict(name, elts, tainted, aliases, stdin, depth) for name in names)

    def _named_program_verdict(self, name: str, elts: List[ast.expr], tainted: Set[str], aliases: Dict[str, str],
                               stdin: bool, depth: int) -> Optional[str]:
        if name in _WRAPPERS:
            return self._wrapper_verdict(_WRAPPERS[name], elts, 1, tainted, aliases, stdin, depth)
        if name in _RUNNERS:
            return self._runner_verdict(_RUNNERS[name], elts, 1, tainted, aliases, stdin, depth)
        if name == "find":
            return self._find_verdict(elts, tainted, aliases, depth)
        if name == "git":
            return self._git_verdict(elts, tainted, aliases)
        spec = self._interpreter_spec(name)
        if spec is not None:
            return self._interpreter_verdict(spec, elts, 1, tainted, aliases, stdin, depth)
        return None

    @staticmethod
    def _interpreter_spec(name: str) -> Optional[_Options]:
        return next((spec for pattern, spec in _INTERPRETERS if pattern.fullmatch(name)), None)

    def _program_names(self, program: ast.expr, aliases: Dict[str, str]) -> Optional[List[str]]:
        """argv 程式元素可能的基底檔名（小寫、去掉 `.exe`／`.cmd`／`.bat`）；無法確定時回傳 None。
        The possible basenames of an argv program element (lower-case, `.exe` / `.cmd` / `.bat` removed); None when it
        cannot be determined."""
        text = self._const_str(program)
        if text is not None:
            return [self._program_basename(text)]
        if isinstance(program, ast.Name) and program.id in self._ctx.str_consts:
            return sorted({self._program_basename(v) for v in self._ctx.str_consts[program.id]})
        if isinstance(program, (ast.Name, ast.Attribute)) and self._dotted(program, aliases) == "sys.executable":
            return ["python"]
        return None

    @staticmethod
    def _program_basename(text: str) -> str:
        base = re.split(r"[\\/]", text.strip())[-1].lower()
        for suffix in (".exe", ".cmd", ".bat", ".com"):
            if base.endswith(suffix):
                return base[:-len(suffix)]
        return base

    def _unknown_program_verdict(self, rest: List[ast.expr], tainted: Set[str], aliases: Dict[str, str],
                                 stdin: bool) -> Optional[str]:
        """無法確定的程式（參數、屬性、呼叫結果、`TOOL = os.environ.get(...)`）：後面的引數或標準輸入被污染時記為 MEDIUM；
        被污染的元素緊接在程式碼選項（`-c`、`-e`、`--eval`、`/c`、`-Command`）之後時看起來像直譯器，記為 HIGH。
        A program that cannot be determined (a parameter, an attribute, a call result, `TOOL = os.environ.get(...)`):
        MEDIUM when a later argument or the standard input is tainted; HIGH when a tainted element follows right after
        a code option (`-c`, `-e`, `--eval`, `/c`, `-Command`), since it then looks like an interpreter."""
        hits = [k for k, e in enumerate(rest) if self._expr_tainted(e, tainted, aliases)]
        if not hits and not stdin:
            return None
        if any(k > 0 and (self._const_str(rest[k - 1]) or "").lower() in _GENERIC_CODE_FLAGS for k in hits):
            return _HIGH
        return _MEDIUM

    @staticmethod
    def _classify_option(text: str, spec: _Options) -> Tuple[str, Optional[str]]:
        """一個選項元素的種類與附帶的值：("end", None) 是 `--`；"code"／"module"／"script"／"stdin"／"split"／"lookup"／
        "replace"／"entrypoint"／"value"／"flag"。支援 `--opt=value`、`-uvalue` 與 getopt 風格的短選項串（`-ec`、`-ne`）。
        The kind of an option element and its attached value: ("end", None) is `--`; "code" / "module" / "script" /
        "stdin" / "split" / "lookup" / "replace" / "entrypoint" / "value" / "flag". `--opt=value`, `-uvalue` and
        getopt-style short clusters (`-ec`, `-ne`) are supported."""
        key = text.lower() if spec.ci else text
        if key == "--":
            return "end", None
        kinds = (("code", spec.code), ("module", spec.module), ("script", spec.script), ("stdin", spec.stdin),
                 ("split", spec.split), ("lookup", spec.lookup), ("replace", spec.replace),
                 ("entrypoint", spec.entrypoint), ("value", spec.value))
        attached: Optional[str] = None
        if key.startswith("--") and "=" in key:
            key, attached = key.split("=", 1)
            attached = text.split("=", 1)[1]
        for kind, options in kinds:
            if key in options:
                return kind, attached
        if key.startswith("--"):
            return ("value" if spec.long_values and key not in spec.flags and attached is None else "flag"), attached
        if spec.numeric and _NUMERIC_OPTION_RE.fullmatch(key):
            return "flag", None
        if not spec.ci and key.startswith("-") and len(key) > 2:
            # getopt 短選項串：第一個帶值（或是程式碼）的字母之後的部分就是它的值 ／ a getopt short cluster: what
            # follows the first letter taking a value (or code) is that value
            for pos in range(1, min(len(key), 32)):  # 短選項串很短 ／ short clusters are short
                option = "-" + key[pos]
                rest = text[pos + 1:] or None
                for kind, options in kinds:
                    if option in options:
                        if kind == "stdin":
                            return kind, None
                        return kind, rest
        return "flag", None

    def _wrapper_verdict(self, spec: _Options, elts: List[ast.expr], j: int, tainted: Set[str],
                         aliases: Dict[str, str], stdin: bool, depth: int) -> Optional[str]:
        """包裝前綴（或執行器子命令）：依選項表跳過它的選項、選項值與固定的位置引數（`timeout` 的時限、`docker exec` 的容器），
        `--` 結束選項，然後判斷被包住的程式。被污染的選項值記為 MEDIUM；被污染的元素出現在可能是程式或選項的位置時是 HIGH。
        A wrapper prefix (or runner subcommand): its options, option values and fixed positionals (`timeout`'s
        duration, `docker exec`'s container) are skipped by the option table, `--` ends the options, and then the
        wrapped program is judged. A tainted option value is MEDIUM; a tainted element where a program or an option
        may stand is HIGH."""
        worst: Optional[str] = None
        positionals = spec.positionals
        ended = False
        replace: Optional[str] = None
        splits = 0
        entrypoint: Optional[ast.expr] = None
        elts = list(elts)
        while j < len(elts):
            e = elts[j]
            text = self._const_str(e)
            is_option = not ended and text is not None and len(text) > 1 and text.startswith("-")
            if self._expr_tainted(e, tainted, aliases):
                if positionals and not is_option:
                    worst = _max_severity([worst, _HIGH if spec.positional_high else _MEDIUM])
                    positionals -= 1
                    j += 1
                    continue
                return _HIGH  # 被污染的元素可能就是被包住的程式 ／ a tainted element may be the wrapped program itself
            if is_option:
                kind, attached = self._classify_option(text, spec)  # type: ignore[arg-type]
                value = elts[j + 1] if attached is None and j + 1 < len(elts) else None
                step = 1 if attached is not None or kind in ("flag", "end", "stdin") else 2
                if kind == "end":
                    ended = True
                elif kind == "lookup":
                    return worst  # `command -v x` 只是查詢 ／ `command -v x` only looks the program up
                elif kind == "code":
                    # 包裝程式自己以 shell 執行的命令字串（`flock -c`、`runuser -c`、`npx -c`、`script -c`）
                    # A command string the wrapper itself runs through a shell (`flock -c`, `runuser -c`, `npx -c`, `script -c`)
                    if value is not None and self._expr_tainted(value, tainted, aliases):
                        return _HIGH
                    return worst
                elif kind == "split":
                    # `env -S "bash -c ..."`：以空白切開的字串取代這個選項，再繼續解析 ／ the whitespace-split string
                    # replaces the option and parsing continues
                    words = attached if attached is not None else self._const_str(value) if value is not None else None
                    if words is None:
                        if value is not None and self._expr_tainted(value, tainted, aliases):
                            return _HIGH
                        return worst
                    splits += 1
                    if splits > 8:  # 病態的巢狀 `-S` ／ pathologically nested `-S`
                        return _HIGH if any(self._expr_tainted(x, tainted, aliases) for x in elts[j:]) else worst
                    elts[j:j + step] = [ast.Constant(value=w) for w in words.split()]
                    continue
                elif kind == "entrypoint":
                    entrypoint = ast.Constant(value=attached) if attached is not None else value
                    if entrypoint is not None and self._expr_tainted(entrypoint, tainted, aliases):
                        return _HIGH
                elif kind == "replace":
                    if attached is not None:
                        replace = attached
                    elif text == "-I":
                        replace = self._const_str(value) if value is not None else None
                    else:
                        replace, step = "{}", 1
                elif kind == "value" and value is not None and self._expr_tainted(value, tainted, aliases):
                    worst = _max_severity([worst, _MEDIUM])
                j += step
                continue
            if spec.assign and not ended and text is not None and _ASSIGNMENT_RE.fullmatch(text):
                j += 1
                continue
            if positionals:
                positionals -= 1
                j += 1
                continue
            break
        child = elts[j:]
        if entrypoint is not None:
            child = [entrypoint] + child
        if spec.first == "none" or not child:
            return worst
        child_stdin = stdin
        if spec.replace:
            # xargs：子程序的標準輸入不是我們的；被污染的輸入項目附加成引數，有 `-I` 時代入含替換字串的元素
            # xargs: the child's stdin is not ours; tainted input items are appended as arguments, or with `-I`
            # substituted into the elements containing the replace string
            child_stdin = False
            if stdin:
                mark = ast.Name(id=_TAINT_MARK, ctx=ast.Load())
                if replace:
                    child = [mark if replace in (self._const_str(c) or "") else c for c in child]
                else:
                    child = child + [mark]
        return _max_severity([worst, self._argv_verdict(child, tainted, aliases, child_stdin, depth + 1)])

    def _runner_verdict(self, spec: _Options, elts: List[ast.expr], j: int, tainted: Set[str],
                        aliases: Dict[str, str], stdin: bool, depth: int) -> Optional[str]:
        """以子命令執行另一個程式的工具（`uv run`、`docker exec`、`kubectl exec`）：跳過全域選項，比對子命令；
        其他子命令（`docker build`、`uv pip`）不執行 argv 中的程式。
        A tool that runs another program through a subcommand (`uv run`, `docker exec`, `kubectl exec`): global
        options are skipped and the subcommand matched; other subcommands (`docker build`, `uv pip`) run no program
        from the argv."""
        worst: Optional[str] = None
        while j < len(elts):
            e = elts[j]
            text = self._const_str(e)
            if self._expr_tainted(e, tainted, aliases):
                return _HIGH
            if text is None:
                return worst
            if text.startswith("-") and len(text) > 1:
                kind, attached = self._classify_option(text, spec)
                if kind == "value" and attached is None:
                    if j + 1 < len(elts) and self._expr_tainted(elts[j + 1], tainted, aliases):
                        worst = _max_severity([worst, _MEDIUM])
                    j += 2
                else:
                    j += 1
                continue
            sub = spec.subcommands.get(text)
            if sub is None:
                return worst
            if sub.subcommands:
                return _max_severity([worst, self._runner_verdict(sub, elts, j + 1, tainted, aliases, stdin, depth)])
            return _max_severity([worst, self._wrapper_verdict(sub, elts, j + 1, tainted, aliases, stdin, depth)])
        return worst

    def _expr_prefix(self, expr: ast.expr) -> str:
        """取字串串接或 f-string 開頭的常數字串前綴（用於 `-c`、`--upload-pack=` 等黏連選項判斷；#340）。
        Leading constant string prefix of an f-string or `+` concatenation (for attached option checks; #340)."""
        if isinstance(expr, ast.JoinedStr) and expr.values:
            return self._const_str(expr.values[0]) or ""
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            return self._const_str(expr.left) or self._expr_prefix(expr.left)
        return ""

    def _git_verdict(self, elts: List[ast.expr], tainted: Set[str], aliases: Dict[str, str]) -> Optional[str]:
        """git：子命令之前被污染的全域選項值（`git -c core.sshCommand=<x> fetch` 或黏連的 `-c...`／`--exec-path=...`）
        是 HIGH，`--upload-pack`／`--receive-pack`／`--exec` 的值被污染也是；其他引數不算（#340）。
        git: a tainted global option value before the subcommand (`git -c core.sshCommand=<x> fetch` or attached
        `-c...` / `--exec-path=...`) is HIGH, and so is a tainted value of `--upload-pack` / `--receive-pack` /
        `--exec`; other arguments do not count (#340)."""
        global_prefixes = tuple(
            o + ("=" if o.startswith("--") else "") for o in _GIT_GLOBAL_VALUES
        )
        j = 1
        while j < len(elts):  # 全域選項 ／ global options
            text = self._const_str(elts[j])
            if text is None:
                prefix = self._expr_prefix(elts[j])
                if prefix.startswith(global_prefixes) and self._expr_tainted(elts[j], tainted, aliases):
                    return _HIGH
                break
            if not text.startswith("-") or text == "--":
                break
            if text in _GIT_GLOBAL_VALUES:
                if j + 1 < len(elts) and self._expr_tainted(elts[j + 1], tainted, aliases):
                    return _HIGH
                j += 2
            else:
                j += 1
        cmd_prefixes = tuple(o + "=" for o in _GIT_COMMAND_OPTIONS)
        for k in range(j + 1, len(elts)):
            e = elts[k]
            if not self._expr_tainted(e, tainted, aliases):
                continue
            before = self._const_str(elts[k - 1]) or ""
            prefix = self._expr_prefix(e)
            if before in _GIT_COMMAND_OPTIONS or prefix.startswith(cmd_prefixes):
                return _HIGH
        return None

    def _find_verdict(self, elts: List[ast.expr], tainted: Set[str], aliases: Dict[str, str],
                      depth: int) -> Optional[str]:
        """`find ... -exec prog args ;`：`-exec`／`-execdir`／`-ok`／`-okdir` 之後到 `;`／`+` 為止是被執行的 argv。
        `find ... -exec prog args ;`: after `-exec` / `-execdir` / `-ok` / `-okdir`, up to `;` / `+`, is the argv run."""
        worst: Optional[str] = None
        k = 1
        while k < len(elts):
            if self._const_str(elts[k]) in _FIND_EXEC:
                end = k + 1
                while end < len(elts) and self._const_str(elts[end]) not in (";", "+"):
                    end += 1
                worst = _max_severity([worst, self._argv_verdict(elts[k + 1:end], tainted, aliases, False, depth + 1)])
                k = end
            k += 1
        return worst

    def _interpreter_verdict(self, spec: _Options, elts: List[ast.expr], j: int, tainted: Set[str],
                             aliases: Dict[str, str], stdin: bool, depth: int) -> Optional[str]:
        """shell／直譯器後面的元素：程式碼選項（`-c`、`-e`、`--eval`、`/c`、`-Command`）的值被污染是 HIGH（`cmd /c` 與
        `pwsh -Command` 之後的所有元素都併入命令）；腳本路徑或 `-m 模組` 只有本身被污染才算，其後的引數只是腳本的 argv；
        沒有腳本也沒有程式碼時（或 `-`、`bash -s`）程式從標準輸入讀取，標準輸入被污染就是 HIGH。
        The elements after a shell / interpreter: a tainted value of a code option (`-c`, `-e`, `--eval`, `/c`,
        `-Command`) is HIGH (with `cmd /c` and `pwsh -Command` every later element joins the command); a script path or
        `-m module` counts only when it is tainted itself, the arguments after it being just the script's argv; with
        neither a script nor code (or with `-`, `bash -s`) the program is read from standard input, so tainted standard
        input is HIGH."""
        first = spec.first
        ended = False
        while j < len(elts):
            e = elts[j]
            if self._expr_tainted(e, tainted, aliases):
                return _HIGH  # 被污染的選項、腳本路徑或程式碼 ／ a tainted option, script path or code
            text = self._const_str(e)
            is_option = not ended and text is not None and len(text) > 1 \
                and (text.startswith("-") or (spec.ci and text.startswith("/")))
            if is_option:
                kind, attached = self._classify_option(text, spec)  # type: ignore[arg-type]
                value = elts[j + 1] if attached is None and j + 1 < len(elts) else None
                value_tainted = value is not None and self._expr_tainted(value, tainted, aliases)
                if kind == "end":
                    ended = True
                    j += 1
                    continue
                if kind == "code":
                    rest = elts[j + (1 if attached is not None else 2):]
                    if value_tainted or (spec.rest_code and any(self._expr_tainted(x, tainted, aliases) for x in rest)):
                        return _HIGH
                    return None
                if kind in ("module", "script"):
                    return _HIGH if value_tainted else None
                if kind == "stdin":
                    return _HIGH if stdin else None
                if kind in ("value", "split", "entrypoint", "replace", "lookup") and attached is None:
                    if value_tainted:
                        return _HIGH  # 例如 `node -r <模組>` 會載入程式碼 ／ e.g. `node -r <module>` loads code
                    j += 2
                    continue
                j += 1
                continue
            # 第一個位置引數 ／ the first positional
            if first == "subcommand":
                sub = spec.subcommands.get(text or "")
                if sub is None:
                    return None
                if sub.runner:
                    return self._wrapper_verdict(sub, elts, j + 1, tainted, aliases, stdin, depth)
                return self._interpreter_verdict(sub, elts, j + 1, tainted, aliases, stdin, depth)
            if first == "user":
                first = "script"
                j += 1
                continue
            if first == "skip":  # 資料庫名稱、使用者等位置引數 ／ positionals such as a database or user name
                j += 1
                continue
            rest = elts[j + 1:]
            if first == "command":
                return _HIGH if any(self._expr_tainted(x, tainted, aliases) for x in rest) else None
            if first == "host":
                if not rest:
                    return _HIGH if stdin else None
                return _HIGH if any(self._expr_tainted(x, tainted, aliases) for x in rest) else None
            if first == "code" and spec.rest_code:
                return _HIGH if any(self._expr_tainted(x, tainted, aliases) for x in rest) else None
            return None  # 未被污染的腳本路徑或程式碼 ／ an untainted script path or code
        # 沒有腳本也沒有程式碼：程式從標準輸入讀取 ／ neither a script nor code: the program is read from stdin
        return _HIGH if stdin else None
    @staticmethod
    def _sink_first_arg(node: ast.Call) -> Optional[ast.expr]:
        """執行點的命令／程式碼引數：第一個位置引數，沒有位置引數時是 `args=`／`command=`／`sql=` 等關鍵字。
        The sink's command / code argument: the first positional, or without positionals an `args=` /
        `command=` / `sql=`-style keyword."""
        if node.args:
            return node.args[0]
        return next((k.value for name in _SINK_ARG_KEYWORDS for k in node.keywords if k.arg == name), None)


    @staticmethod
    def _bindings(body: List[ast.AST]) -> List[tuple]:
        """一個範疇中（值運算式, 綁定目標）的配對。
        (value expression, bound target) pairs of a scope."""
        pairs: List[tuple] = []
        for n in body:
            if isinstance(n, ast.Assign):
                pairs += [(n.value, t) for t in n.targets]
            elif isinstance(n, (ast.AnnAssign, ast.AugAssign)) and n.value is not None:
                pairs.append((n.value, n.target))
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                pairs.append((n.iter, n.target))
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                pairs += [(item.context_expr, item.optional_vars) for item in n.items if item.optional_vars]
            elif isinstance(n, ast.NamedExpr):
                pairs.append((n.value, n.target))
        return pairs

    def _target_keys(self, target: ast.AST) -> Set[str]:
        """指派目標綁定的污染鍵：名稱、拆包元素、點號屬性，以及下標的容器（`cache[key] = ...` 污染 `cache`，而不是 `key`）。
        Taint keys bound by an assignment target: names, unpacked elements, dotted attributes, and
        the container of a subscript (`cache[key] = ...` taints `cache`, not `key`)."""
        if isinstance(target, ast.Name):
            return {target.id}
        if isinstance(target, (ast.Tuple, ast.List)):
            return set().union(*(self._target_keys(e) for e in target.elts)) if target.elts else set()
        if isinstance(target, ast.Starred):
            return self._target_keys(target.value)
        if isinstance(target, ast.Attribute):
            raw = self._raw_dotted(target)
            return {raw} if raw else set()
        if isinstance(target, ast.Subscript):
            return self._target_keys(target.value)
        return set()

    @staticmethod
    def _own_nodes(scope: ast.AST) -> List[ast.AST]:
        """此範疇的節點，不深入巢狀的函式／類別（它們會各自被掃描）。
        Nodes of this scope, not descending into nested functions/classes (they are scanned on their own)."""
        nodes: List[ast.AST] = []
        stack = list(ast.iter_child_nodes(scope))
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            nodes.append(n)
            stack.extend(ast.iter_child_nodes(n))
        return nodes

    def _tick(self) -> None:
        """計一單位工作；每 1024 單位檢查一次目前檔案的分析期限，超過時拋出 `_ScanBudgetExceeded`。
        Counts one unit of work; every 1024 units the current file's analysis deadline is checked, raising
        `_ScanBudgetExceeded` once it has passed."""
        self._ctx.ticks += 1
        if not self._ctx.ticks & 1023 and self._ctx.deadline is not None and time.monotonic() > self._ctx.deadline:
            raise _ScanBudgetExceeded("analysis time cap exceeded")

    def _expr_tainted(self, expr: ast.AST, tainted: Set[str], aliases: Dict[str, str]) -> bool:
        self._tick()
        for n in ast.walk(expr):
            if isinstance(n, ast.Name):
                if n.id in tainted:
                    return True
            elif isinstance(n, ast.Attribute):
                if self._key_ref(n) in tainted:
                    return True
            elif isinstance(n, ast.Call) and self._is_llm_source(n, aliases):
                return True
        return False

    def _expr_refs(self, expr: ast.AST, aliases: Dict[str, str]) -> Tuple[bool, Set[str]]:
        """運算式是否含模型輸出來源，以及它引用的名稱／點號屬性（`_expr_tainted` 的定點用版本）。
        Whether the expression holds a model-output source, and the names / dotted attributes it references (the
        fixpoint form of `_expr_tainted`)."""
        refs, calls = self._value_info(expr)
        return any(self._is_llm_source(c, aliases) for c in calls), refs

    def _value_info(self, expr: ast.AST) -> Tuple[Set[str], List[ast.Call]]:
        """運算式引用的名稱／點號屬性與其中的呼叫節點；檔案掃描期間依節點備忘，讓用戶端尋找與污染定點共用同一次走訪。
        The names / dotted attributes an expression references and the call nodes in it; memoized per node during a
        file scan, so the client finder and the taint fixpoint share one walk."""
        memo = self._ctx.info_memo if self._ctx.deadline is not None else None
        if memo is not None and id(expr) in memo:
            return memo[id(expr)]
        self._tick()
        refs: Set[str] = set()
        calls: List[ast.Call] = []
        for n in ast.walk(expr):
            if isinstance(n, ast.Name):
                refs.add(n.id)
            elif isinstance(n, ast.Attribute):
                ref = self._key_ref(n)
                if ref:
                    refs.add(ref)
            elif isinstance(n, ast.Call):
                calls.append(n)
        if memo is not None:
            memo[id(expr)] = (refs, calls)
        return refs, calls
