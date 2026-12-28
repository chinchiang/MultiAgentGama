import math
import os
import time
import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple
from vibeharness.core.models import (
    GeneratedTest, ImportOrderEvidence, OrderDependentImport, TestExecutionResult, unique_test_ids,
)
from vibeharness.core.sandbox import (
    REASON_JS_COVERAGE_UNSUPPORTED as REASON_JS_COVERAGE_UNSUPPORTED, NodeRuntime, Sandbox, SandboxUnavailableError,
    EXECUTION_FAILURE_EXIT_CODE, TIMEOUT_EXIT_CODE, python_path_dirs, same_directory,
)
from vibeharness.core.codecheck import prepare_test_code, split_future_imports
from vibeharness.runners.import_order import CONFTEST_NAME, conftest_source, parse_record, shown_entry
from vibeharness.core.settings import SKIPPED_DIRS
# 使用者可見的原因字串與工具匯入 ／ user-visible reason strings and helper imports
from vibeharness.core.jscoverage import JsLineCoverage
from vibeharness.core.i18n import bi
from vibeharness.runners.attribution import (
    REASON_NO_TEST_COLLECTED as _REASON_NO_TEST_COLLECTED, REASON_REPORT_UNPARSEABLE as _REASON_REPORT_UNPARSEABLE,
    REASON_RERUN_BUDGET_EXHAUSTED as _REASON_RERUN_BUDGET_EXHAUSTED, ModuleOutcome, attribute_module, header_field,
    mutant_outcome, not_run, parse_junit,
)

logger = logging.getLogger("VibeHarness.TestExecutor")

REASON_NO_TEST_COLLECTED = _REASON_NO_TEST_COLLECTED
REASON_REPORT_UNPARSEABLE = _REASON_REPORT_UNPARSEABLE
REASON_RERUN_BUDGET_EXHAUSTED = _REASON_RERUN_BUDGET_EXHAUSTED
REASON_JS_RUNNER_NOT_CONFIGURED = bi("未設定 JavaScript/TypeScript 執行器", "no JavaScript/TypeScript runner is configured")
REASON_NO_NODE_RUNTIME = bi("找不到可用的 Node 執行環境", "no usable Node runtime was found")
REASON_JS_NOT_RUN = bi("JavaScript/TypeScript 測試未執行", "JavaScript/TypeScript test was not run")
REASON_TS_NOT_RUN = bi("TypeScript 測試未執行：Node 執行環境低於 22.6（不支援型別剝除）",
                       "TypeScript test was not run: the Node runtime is older than 22.6 (no type stripping)")
REASON_JS_COVERAGE_NO_REPORT = bi("沒有任何模組產生 lcov 涵蓋率報告（全部逾時，或 Node 沒有寫出報告）",
                                  "no module produced an lcov coverage report (all timed out, or Node wrote none)")
REASON_JS_COVERAGE_NO_TARGET_FILE = bi("lcov 報告中沒有任何載入過的目標原始檔（測試可能沒有匯入目標）",
                                       "the lcov reports contain no loaded target source file (the tests may not "
                                       "have imported the target)")
# JS/TS 模組每 _JS_MODULES_PER_BATCH 個一組，每組各自當作一個批次、拿一份 sandbox_timeout_seconds 預算（見
# _run_js_modules）：Python 的整批只付一次直譯器啟動成本，而每個 JS 模組都要付一次 `node --test` 啟動成本
# JS/TS modules are grouped _JS_MODULES_PER_BATCH at a time, each group being one batch with its own
# sandbox_timeout_seconds budget (see _run_js_modules): a Python batch pays the interpreter start-up once, every JS
# module pays a `node --test` start-up of its own
_JS_MODULES_PER_BATCH = 10

def _remaining_seconds(deadline: float, budget: float) -> int:
    """到 deadline 為止剩下的整數秒，不超過 budget。先扣一點容差再進位：monotonic() 的值很大時，
    (t0 + 30.0) - t0 可能因浮點誤差變成 30.000000000004，直接進位會多出一秒（Windows 上曾出現 31 秒）。
    Whole seconds left until deadline, never more than budget. A small tolerance is taken off before rounding up:
    with large monotonic() values, (t0 + 30.0) - t0 can come out as 30.000000000004 through float error, and a plain
    ceil would add a second (31s was seen on Windows)."""
    return min(int(math.ceil(budget)), math.ceil(deadline - time.monotonic() - 1e-6))



@dataclass(frozen=True)
class SuiteResult:
    """一次 execute_test_suite 的結果。`results` 依輸入順序；`python_coverage_pct` 與 `js_coverage_pct` 只有
    collect_coverage 時才有值（各自只代表自己的語言），`js_coverage_problem` 是收集了卻算不出 JS/TS 涵蓋率的原因；
    `js_runner_problem` 只在這組測試含 JS/TS、卻沒有可用的 JS 執行器時才有值；`node_runtime` 是這組測試含 JS/TS 時
    解析出的 Node 執行環境（工廠拋出例外或沒有設定工廠時為 None）。
    The outcome of one execute_test_suite call. `results` is in input order; `python_coverage_pct` and
    `js_coverage_pct` are only set with collect_coverage (each covers its own language only), and
    `js_coverage_problem` says why JS/TS coverage was collected but could not be computed; `js_runner_problem` is only
    set when the suite holds JS/TS tests and no JS runner is available; `node_runtime` is the Node runtime resolved when
    the suite holds JS/TS tests (None when the factory raised or none is configured). `import_order` holds the
    Python tests whose import resolved only through a sys.path entry another test of the batch added, and the number of
    Python test modules whose import record is missing (#375)."""
    results: List[TestExecutionResult]
    python_coverage_pct: Optional[float] = None
    js_coverage_pct: Optional[float] = None
    js_coverage_problem: Optional[str] = None
    js_runner_problem: Optional[str] = None
    node_runtime: Optional[NodeRuntime] = None
    import_order: ImportOrderEvidence = field(default_factory=ImportOrderEvidence)



def _collected_by_pytest(name: str) -> bool:
    return name == "conftest.py" or (name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py")))


def _walk_target(root: str) -> Iterator[Tuple[str, List[str]]]:
    """(目錄, 檔名) 走訪目標，略過 SKIPPED_DIRS 與以 `.` 開頭的目錄，不跟隨符號連結（`prepend_test_dirs` 與
    `target_module_names` 共用）。
    (directory, file names) over the target, skipping SKIPPED_DIRS and directories starting with `.`, not following
    symbolic links (shared by `prepend_test_dirs` and `target_module_names`)."""
    for current, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIPPED_DIRS and not d.startswith(".")]
        yield current, files


def prepend_test_dirs(target_dir: str) -> List[str]:
    """pytest 的 `prepend` 匯入模式會放上 sys.path 的目標內目錄（不含目標本身），排序後的絕對路徑：對每個 pytest 會收集
    的檔案（`test_*.py`、`*_test.py`、`conftest.py`），從它所在的目錄往上找第一個沒有 `__init__.py` 的目錄（pytest 的
    basedir）。目標自己的測試因此能用裸名稱匯入這些目錄裡的模組（#373）。略過 SKIPPED_DIRS 與以 `.` 開頭的目錄，不跟隨
    符號連結。
    The sorted absolute paths of the directories inside the target (not the target itself) that pytest's `prepend`
    import mode puts on sys.path: for each file pytest collects (`test_*.py`, `*_test.py`, `conftest.py`), the first
    directory upwards from the file's own without an `__init__.py` (pytest's basedir). The target's own tests can
    therefore import the modules in these directories by bare name (#373). SKIPPED_DIRS and directories starting with
    `.` are skipped, and symbolic links are not followed."""
    root = os.path.abspath(target_dir)
    found = set()
    for current, files in _walk_target(root):
        if not any(_collected_by_pytest(f) for f in files):
            continue
        basedir = current
        while basedir != root and os.path.isfile(os.path.join(basedir, "__init__.py")):
            basedir = os.path.dirname(basedir)
        if basedir != root:
            found.add(basedir)
    return sorted(found)


def target_module_names(target_dir: str) -> List[str]:
    """目標裡每個 `.py` 檔的檔名（不含副檔名）與每個套件目錄（有 `__init__.py`）的名稱，不論在第幾層，排序後列出。
    匯入不到這些名稱不是映像檔缺套件（#372）；目標自己的測試多半在 tests/ 底下，所以不只看根目錄。略過的目錄同
    `prepend_test_dirs`（`_walk_target`）。
    The stem of every `.py` file in the target and the name of every package directory (one holding `__init__.py`),
    at any depth, sorted. Failing to import one of these names is not a package missing from the image (#372); the
    target's own tests usually sit under tests/, hence not the root only. Directories are skipped as in
    `prepend_test_dirs` (`_walk_target`)."""
    root = os.path.abspath(target_dir)
    names = set()
    for current, files in _walk_target(root):
        if current != root and "__init__.py" in files:
            names.add(os.path.basename(current))
        names.update(f[:-3] for f in files if f.endswith(".py"))
    return sorted(names)


class TestSuiteExecutor:
    __test__ = False
    """
    在沙盒內執行產生的測試函式，每個測試一個模組，讓壞掉的
    測試無法毒害其他測試，並從 pytest 的 JUnit XML 報告對應出逐一測試的結果。
    只有黑箱測試中真正的斷言失敗才算已確認的資安利用。
    Runs generated test functions inside the sandbox, one module per test so that a broken
    test cannot poison the others, and maps per-test outcomes from pytest's JUnit XML report.
    Only genuine assertion failures in black-box tests count as confirmed security exploits.
    """

    def __init__(
        self,
        sandbox: Sandbox,
        per_test_timeout_seconds: int = 30,
        js_sandbox_factory: Optional[Callable[[], NodeRuntime]] = None,
        python_paths: Sequence[str] = (),
    ):
        self.sandbox = sandbox
        # global.python_paths（#374）：相對於工作目錄、已驗證過的目錄 ／ global.python_paths (#374): validated directories
        # relative to the work directory
        self.python_paths = tuple(python_paths)
        self.per_test_timeout_seconds = per_test_timeout_seconds
        # 第一次使用時才建立（只有存在 JS/TS 測試時才需要 Node）；None 代表「無法執行 JS」
        # Built on first use (Node is only needed when a JS/TS test exists); None means "cannot run JS"
        self._js_sandbox_factory = js_sandbox_factory
        self._js_sandbox: Optional[Sandbox] = None
        self._node_runtime: Optional[NodeRuntime] = None
        self._js_sandbox_resolved = False
        # 沒有 JS 沙盒的原因，與沙盒一起只解析一次 ／ Why there is no JS sandbox, resolved once along with it
        self._js_runner_problem: Optional[str] = None
        # 這次執行已記錄過的測試目錄（#373），每個只記一次 ／ Test directories already logged in this run (#373), once each
        self._logged_test_dirs: Set[str] = set()
        # python_paths 這次執行記錄過了沒（#374），只記一行 ／ Whether this run logged the python_paths (#374): one line
        self._logged_python_paths = False

    def reset_run_state(self) -> None:
        """重設延遲解析的 JS 沙盒快取，讓後續不同目標（例如 JS → TS）重新建立正確的 NodeRuntime（#317），並清空已記錄的
        測試目錄（#373）與「python_paths 已記錄」的旗標（#374），下一次執行會再記一次。
        Resets the lazily resolved JS sandbox cache so a subsequent run on another target (e.g. JS -> TS) builds a
        fresh NodeRuntime (#317), and clears the logged test directories (#373) and the "python_paths logged" flag
        (#374), so the next run logs them again."""
        self._js_sandbox = None
        self._node_runtime = None
        self._js_sandbox_resolved = False
        self._js_runner_problem = None
        self._logged_test_dirs = set()
        self._logged_python_paths = False

    def _log_import_dirs(self, listed: List[str], test_dirs: List[str]) -> None:
        if listed and not self._logged_python_paths:
            self._logged_python_paths = True
            shown = ", ".join(listed)
            logger.info(bi(f"global.python_paths 放上 sys.path：{shown}", f"global.python_paths on sys.path: {shown}"))
        for d in test_dirs:
            if d not in self._logged_test_dirs:
                self._logged_test_dirs.add(d)
                logger.info(bi(f"目標的測試目錄放上 sys.path，可用裸名稱匯入（pytest 的 prepend 模式）：{d}",
                               f"Target test directory on sys.path for bare-name imports (pytest prepend mode): {d}"))

    def _js_sandbox_or_none(self) -> Optional[Sandbox]:
        if not self._js_sandbox_resolved:
            self._js_sandbox_resolved = True
            if self._js_sandbox_factory is None:
                self._js_runner_problem = REASON_JS_RUNNER_NOT_CONFIGURED
            else:
                try:
                    self._node_runtime = self._js_sandbox_factory()
                    self._js_sandbox = self._node_runtime.sandbox
                except (SandboxUnavailableError, OSError) as e:
                    # 缺少 docker 映像檔、壞掉的 node 執行檔：會揭露，但不致命；設定錯誤已在啟動時驗證，其餘例外照常拋出
                    # a missing docker image, a broken node binary: disclosed, not fatal; configuration errors are
                    # validated at start-up, any other exception propagates
                    self._js_runner_problem = f"{type(e).__name__}: {e}"
                if self._js_sandbox is None and not self._js_runner_problem:
                    # 執行環境說得出缺什麼時（哪個 node_bin、版本太舊）每個測試都用它，與閘門的證據缺口相同
                    # When the runtime can say what is missing (which node_bin, a version too old) every test uses it,
                    # the same as the gate's evidence gap
                    self._js_runner_problem = (self._node_runtime and self._node_runtime.problem) or REASON_NO_NODE_RUNTIME
        return self._js_sandbox

    def execute_test_suite(
        self,
        tests: List[GeneratedTest],
        working_dir: str = ".",
        collect_coverage: bool = False
    ) -> SuiteResult:
        """執行一組測試；Python 與 JS/TS 的行涵蓋率分開回報（見 SuiteResult）。
        Runs a set of tests; Python and JS/TS line coverage are reported separately (see SuiteResult)."""
        if not tests:
            return SuiteResult(results=[])
        unique_ids = unique_test_ids(tests)
        results: Dict[int, TestExecutionResult] = {}
        py_idx = [i for i, t in enumerate(tests) if t.language == "python"]
        js_idx = [i for i, t in enumerate(tests) if t.language != "python"]

        import_order = ImportOrderEvidence()
        coverage_pct, _ = self._run_group(tests, py_idx, unique_ids, results, working_dir, collect_coverage,
                                          "python", self.sandbox, import_order) if py_idx else (None, None)
        js_coverage_pct: Optional[float] = None
        js_coverage_problem: Optional[str] = None
        if js_idx:
            sandbox = self._js_sandbox_or_none()
            runnable = []
            for i in js_idx:
                t = tests[i]
                if sandbox is None:
                    results[i] = not_run(t, unique_ids[i], f"{REASON_JS_NOT_RUN}: {self._js_runner_problem}")
                elif t.language == "typescript" and not sandbox.supports_typescript:
                    results[i] = not_run(t, unique_ids[i], REASON_TS_NOT_RUN)
                else:
                    runnable.append(i)
            if runnable and sandbox is not None:
                js_coverage, js_coverage_problem = self._run_group(
                    tests, runnable, unique_ids, results, working_dir, collect_coverage, "javascript", sandbox)
                js_coverage_pct = js_coverage if collect_coverage else None
        return SuiteResult(
            results=[results[i] for i in range(len(tests))], python_coverage_pct=coverage_pct,
            js_coverage_pct=js_coverage_pct, js_coverage_problem=js_coverage_problem,
            js_runner_problem=self._js_runner_problem if js_idx else None,
            node_runtime=self._node_runtime if js_idx else None,
            import_order=import_order,
        )

    def run_mutant_batch(self, tests: List[GeneratedTest], working_dir: str, timeout_seconds: int) -> str:
        """突變測試用：把已通過的 Python 測試當作**一個**沙盒批次對 working_dir 執行，不走逾時後逐測重跑的路徑
        （無窮迴圈的變異體會讓重跑拖很久）。回傳 "killed"（有測試失敗、或批次逾時）、"survived"（全部通過）、
        "invalid"（沙盒沒有報告、報告解析不了，或變異體讓匯入／載入壞掉，無法判斷）。
        For mutation testing: runs the PASSED Python tests as ONE sandbox batch against working_dir, without the
        per-test rerun after a timeout (a mutant with an endless loop would make that rerun very slow). Returns
        "killed" (a test failed, or the batch timed out), "survived" (all passed) or "invalid" (no report, an
        unparsable report, or the mutant broke import/load so nothing can be concluded)."""
        header = self._python_header(working_dir, [d for group in self._import_dirs(working_dir) for d in group])
        files: Dict[str, str] = {}
        for idx, t in enumerate(tests):
            preamble, body = split_future_imports(t.code)
            files[f"test_vh_{idx:03d}.py"] = (
                f"{preamble}{header}\n# Target: {header_field(t.target_component)} | "
                f"Test: {header_field(t.title)}\n{body}\n"
            )
        run = self.sandbox.execute_pytest_files(
            files, working_dir=working_dir, collect_coverage=False, timeout_seconds=timeout_seconds
        )
        if run.exit_code == TIMEOUT_EXIT_CODE:
            return "killed"
        cases = parse_junit(run.junit_xml, "python")
        outcome = mutant_outcome(cases)
        if outcome == "survived" and (run.exit_code != 0 or set(cases or {}) != {name.removesuffix(".py") for name in files}):
            return "invalid"
        return outcome

    def _import_dirs(self, working_dir: str) -> Tuple[List[str], List[str]]:
        """(python_paths 在 working_dir 底下的絕對路徑，照設定的順序（#374）, prepend_test_dirs 扣掉已列在前者的目錄（#373）)。
        (The python_paths as absolute paths under working_dir, in configured order (#374), prepend_test_dirs without
        the directories already in the former (#373))."""
        listed = python_path_dirs(working_dir, self.python_paths)
        return listed, [d for d in prepend_test_dirs(working_dir) if not any(same_directory(d, x) for x in listed)]

    @staticmethod
    def _python_header(working_dir: str, extra_dirs: List[str]) -> str:
        """`extra_dirs` 依優先順序排在目標與父目錄之後：先是 python_paths（#374），再是 prepend_test_dirs(working_dir)
        （#373），由呼叫端算一次，記錄與 header 共用。
        `extra_dirs` go after the target and its parent, in priority order: the python_paths (#374), then
        prepend_test_dirs(working_dir) (#373), computed once by the caller and shared by the log and the header."""
        abs_target = os.path.abspath(working_dir)
        parent_dir = os.path.dirname(abs_target)
        return "\n".join([
            "import pytest",
            "import sys",
            "import os",
            "from typing import Any, Dict",
            # 父目錄先插入，讓目標本身最後落在最高
            # 優先順序（最後插入的佔據位置 0），與沙盒的 PYTHONPATH 順序一致。
            # 否則父目錄中同名的模組（例如 proj\utils.py 對上
            # proj\app\utils.py）會遮蔽受測的目標模組。
            # The parent dir goes in first so the target itself ends up with the highest
            # priority (last insert wins position 0), matching the sandbox PYTHONPATH order.
            # Otherwise a same-named module in the parent directory (e.g. proj\utils.py vs
            # proj\app\utils.py) would shadow the target module under test.
            f"sys.path.insert(0, {parent_dir!r})",
            f"sys.path.insert(0, {abs_target!r})",
            # 目標的測試目錄排在目標與父目錄之後（#373）：目標根目錄裡同名的模組仍然優先
            # The target's test directories go after the target and its parent (#373): a same-named module in the
            # target root still wins
            *(f"sys.path.insert(2, {d!r})" for d in reversed(extra_dirs)),
            "# --- VibeHarness Auto-Generated Test ---",
        ])

    @staticmethod
    def _js_header(working_dir: str) -> str:
        # 只放註解：在這裡 `import` 會與模組自己的 `import { test }` 衝突
        # Comments only: an `import` here would collide with the module's own `import { test }`
        abs_target = os.path.abspath(working_dir)
        return "\n".join([
            "// --- VibeHarness Auto-Generated Test (node:test, ESM) ---",
            f"// Target directory: {abs_target}",
            "// The target is imported through the file:// URL given in the prompt; bare specifiers resolve",
            f"// from {os.path.join(abs_target, 'node_modules')} (linked into this run directory); nothing may be installed.",
        ])

    def _run_group(
        self,
        tests: List[GeneratedTest],
        indices: List[int],
        unique_ids: List[str],
        results: Dict[int, TestExecutionResult],
        working_dir: str,
        collect_coverage: bool,
        language: str,
        sandbox: Sandbox,
        import_order: Optional[ImportOrderEvidence] = None,
    ) -> Tuple[Optional[float], Optional[str]]:
        """把某一語言的測試當作一個沙盒批次執行（模組名稱使用全域索引，所以 id
        在各群組間保持唯一），並為這些索引填入 `results`。回傳 (行涵蓋率, 收集了卻算不出 JS/TS 涵蓋率的原因)。
        Runs one language's tests as one sandbox batch (module names use the global index, so ids
        stay unique across groups) and fills `results` for those indices. Returns (line coverage, why JS/TS coverage
        was collected but could not be computed)."""
        is_js = language != "python"
        # 每批只走訪目標一次，結果給 header 也給記錄 ／ The target is walked once per batch, for the header and the log
        listed, test_dirs = ([], []) if is_js else self._import_dirs(working_dir)
        header = self._js_header(working_dir) if is_js else self._python_header(working_dir, listed + test_dirs)
        ext = ".mjs" if is_js else ".py"
        comment = "//" if is_js else "#"
        files: Dict[str, str] = {}
        module_to_idx: Dict[str, int] = {}

        for idx in indices:
            t = tests[idx]
            _, problem, preamble, body = prepare_test_code(t.code, t.language)
            if problem is not None:
                results[idx] = not_run(
                    t, unique_ids[idx],
                    bi(f"產生的測試無法執行（{problem}）；未執行", f"Generated test is not executable ({problem}); not run")
                )
                continue
            module = f"test_vh_{idx:03d}"
            module_to_idx[module] = idx
            # 前導的 docstring 與 __future__ 匯入已由 prepare_test_code 拆開 ／ leading docstring and __future__ imports already split
            files[f"{module}{ext}"] = (
                f"{preamble}{header}\n{comment} Target: {header_field(t.target_component)} | "
                f"Test: {header_field(t.title)}\n{body}\n"
            )

        coverage_pct: Optional[float] = None
        coverage_problem: Optional[str] = None
        if not files:
            return None, None
        if not is_js:
            self._log_import_dirs(listed, test_dirs)
        logger.info(bi(f"在沙盒中執行 {len(files)} 個 {language} 測試模組（coverage={collect_coverage}）...",
                       f"Executing {len(files)} {language} test module(s) in sandbox (coverage={collect_coverage})..."))
        if is_js:
            js_coverage, coverage_problem = self._js_coverage_or_none(sandbox) if collect_coverage else (None, None)
            outcomes = self._run_js_modules(files, working_dir, sandbox, language, coverage=js_coverage)
            if js_coverage is not None:
                coverage_pct = js_coverage.percent()
                if coverage_pct is None:
                    coverage_problem = (REASON_JS_COVERAGE_NO_TARGET_FILE if js_coverage.reports
                                        else REASON_JS_COVERAGE_NO_REPORT)
                    logger.warning(bi(f"JS/TS 行涵蓋率無法計算：{coverage_problem}",
                                      f"JS/TS line coverage could not be computed: {coverage_problem}"))
                else:
                    logger.info(bi(f"JS/TS 行涵蓋率 {coverage_pct:.1f}%（{len(js_coverage.files)} 個載入過的目標檔案，"
                                   f"{js_coverage.covered_lines}／{js_coverage.instrumented_lines} 行）",
                                   f"JS/TS line coverage {coverage_pct:.1f}% ({len(js_coverage.files)} loaded target "
                                   f"file(s), {js_coverage.covered_lines}/{js_coverage.instrumented_lines} lines)"))
        else:
            # harness 的 conftest 記錄測試之間的 sys.path 汙染（#375）；基準是 header 會插入的路徑
            # The harness conftest records sys.path leaks between tests (#375); the baseline is what the header inserts
            abs_target = os.path.abspath(working_dir)
            conftest = conftest_source(abs_target, [abs_target, os.path.dirname(abs_target), *listed, *test_dirs])
            run = sandbox.execute_pytest_files(
                files,
                working_dir=working_dir,
                collect_coverage=collect_coverage,
                coverage_target=working_dir,
                support_files={CONFTEST_NAME: conftest},
            )
            coverage_pct = run.coverage_pct
            cases = parse_junit(run.junit_xml, language)
            # 報告裡沒有結果的模組：批次沒寫報告（`os._exit`），或 session 提前結束（`pytest.exit`）時，後面的模組都會缺（#405）
            # Modules the report has no result for: all of them when the batch wrote no report (`os._exit`), the later
            # ones when the session ended early (`pytest.exit`) (#405)
            # 沙盒本身沒跑起來（結束碼 125，例如 Docker 壞了）時沒有測試結束過 session，逐一重跑只會多出 N 次失敗
            # When the sandbox itself failed to run (exit 125, Docker being broken, say) no test ended the session, and a
            # per-module rerun would only add N failures
            unreported = [] if run.exit_code == EXECUTION_FAILURE_EXIT_CODE else [
                m for m in module_to_idx if cases is None or m not in cases]
            if len(files) > 1 and (run.exit_code == TIMEOUT_EXIT_CODE or unreported):
                # 一個卡住、或結束了 pytest session 的測試不能讓整個批次作廢：用各自的預算重跑每個模組，預算的上限
                # 和逾時後的重跑一樣
                # One test that hangs or ends the pytest session must not void the whole batch: rerun each module on
                # its own budget, capped as after a timeout
                if run.exit_code == TIMEOUT_EXIT_CODE:
                    logger.warning(bi("批次執行逾時；逐一重新執行每個測試模組以找出卡住的測試。",
                                      "Batch run timed out; re-running each test module individually to isolate the hang."))
                else:
                    logger.warning(bi(
                        f"批次執行的報告缺了 {len(unreported)}／{len(module_to_idx)} 個模組的結果（結束碼 {run.exit_code}）；"
                        "逐一重新執行每個測試模組。",
                        f"The batch run's report has no result for {len(unreported)} of {len(module_to_idx)} module(s) "
                        f"(exit code {run.exit_code}); re-running each test module individually."))
                coverage_pct = None
                # 逐一重跑時每個模組各自一個行程，模組之間不可能互相汙染，批次那份不完整的記錄不採用（#375）
                # Rerun one by one, each module has its own process, where modules cannot leak into each other, so the
                # batch's incomplete record is not used (#375)
                outcomes = self._run_individually(files, working_dir, sandbox, language,
                                                  after_timeout=run.exit_code == TIMEOUT_EXIT_CODE)
            else:
                record = parse_record(run.import_record)
                # 只有一個模組時不可能有跨模組的汙染，不需要記錄 ／ A single module cannot leak across modules: no record needed
                if import_order is not None and len(module_to_idx) > 1:
                    # 讀不到、解析不了的記錄，或沒有收集記錄的模組：無法確認，不當成「沒有汙染」
                    # A record that cannot be read or parsed, or a module without a collection record: unchecked, never
                    # read as "no leak"
                    import_order.unchecked_modules += len([m for m in module_to_idx if record is None or m not in record[0]])
                    import_order.leaks.extend(
                        OrderDependentImport(test_id=unique_ids[module_to_idx[step]],
                                             added_by=unique_ids[module_to_idx[added_by]],
                                             entry=shown_entry(working_dir, entry),
                                             added_during="test" if phase == "test" else "import")
                        for step, added_by, entry, phase in (record[1] if record is not None else [])
                        if step in module_to_idx and added_by in module_to_idx
                    )
                batch_timeout = sandbox.timeout_seconds if run.exit_code == TIMEOUT_EXIT_CODE else None
                outcomes = {
                    module: ModuleOutcome(
                        exit_code=run.exit_code,
                        stdout=run.stdout,
                        stderr=run.stderr,
                        has_report=run.junit_xml is not None,
                        cases=cases.get(module) if cases is not None else None,
                        batch_timeout=batch_timeout,
                        parse_failed=run.junit_xml is not None and cases is None,
                    )
                    for module in module_to_idx
                }

        for module, idx in module_to_idx.items():
            results[idx] = attribute_module(tests[idx], unique_ids[idx], outcomes[module])
        return coverage_pct, coverage_problem

    def _run_individually(
        self, files: Dict[str, str], working_dir: str, sandbox: Optional[Sandbox] = None,
        language: str = "python", after_timeout: bool = True,
    ) -> Dict[str, ModuleOutcome]:
        """在各自的行程中執行每個模組。每次重跑的逾時是 min(單測預算, 剩下的重跑預算)，所以重跑的總時間
        不會超出沙盒的批次預算（只差無條件進位的不到 1 秒），而不是在最後一個模組多出整整一份單測預算。
        回傳依模組名稱鍵控的 `ModuleOutcome`，讓沒有產生報告的重跑回報成沙盒問題，而不是「沒有收集到測試」。
        `after_timeout` 決定因預算用盡而沒重跑的模組得到哪個原因：批次逾時之後，或批次報告不完整之後（#405）。
        Runs each module in its own process. Each rerun's timeout is min(per-test budget, rerun budget left), so the
        reruns never exceed the sandbox's batch budget in total (up to sub-second rounding up), instead of
        overshooting by a whole per-test budget on the last module. Returns a `ModuleOutcome` per module so a rerun
        that produced no report is reported as a sandbox problem rather than "no test collected". `after_timeout`
        says which reason a module left out by the budget gets: after a batch timeout, or after an incomplete
        report (#405).
        """
        outcomes: Dict[str, ModuleOutcome] = {}
        sandbox = sandbox or self.sandbox
        per_test = self._per_test_budget(sandbox)
        budget = float(sandbox.timeout_seconds or 0)
        deadline = time.monotonic() + budget
        for filename, code in files.items():
            module = os.path.splitext(filename)[0]
            remaining = _remaining_seconds(deadline, budget)
            if remaining < 1:
                outcomes[module] = ModuleOutcome.rerun_budget_exhausted(after_timeout)
                continue
            timeout = min(per_test, remaining)
            run = sandbox.execute_pytest_files(
                {filename: code}, working_dir=working_dir, timeout_seconds=timeout
            )
            outcomes[module] = ModuleOutcome.from_sandbox(
                module=module, language=language, exit_code=run.exit_code,
                stdout=run.stdout, stderr=run.stderr, junit_xml=run.junit_xml, timeout=timeout,
            )
        return outcomes

    def _js_coverage_or_none(self, sandbox: Sandbox) -> Tuple[Optional[JsLineCoverage], Optional[str]]:
        """(這次 JS/TS 執行要用的涵蓋率累加器, None)；沙盒不支援（不收集涵蓋率的沙盒、舊版 Node）時為 (None, 原因)。
        (The coverage accumulator for this JS/TS run, None); (None, the reason) when the sandbox cannot collect it
        (a sandbox that collects none, an old Node)."""
        problem = sandbox.js_coverage_problem()
        if problem:
            logger.warning(bi(f"不收集 JS/TS 行涵蓋率：{problem}", f"JS/TS line coverage is not collected: {problem}"))
            return None, problem
        return JsLineCoverage(), None

    def _per_test_budget(self, sandbox: Sandbox) -> int:
        """逐測重跑實際使用的逾時（秒）。非正數的 per_test_timeout_seconds（設定驗證交給 harness）會讓沙盒
        退回自己的批次預算，所以這裡也回報那個值，而不是「0 秒後逾時」。
        The timeout (seconds) a per-test rerun actually gets. A non-positive per_test_timeout_seconds (config
        validation is the harness's job) makes the sandbox fall back to its batch budget, so that is reported here
        too instead of "timed out after 0s"."""
        per_test = self.per_test_timeout_seconds
        if isinstance(per_test, int) and per_test > 0:
            return per_test
        return int(sandbox.timeout_seconds or 0) or 30

    def _run_js_modules(
        self, files: Dict[str, str], working_dir: str, sandbox: Sandbox, language: str,
        coverage: Optional[JsLineCoverage] = None
    ) -> Dict[str, ModuleOutcome]:
        """每個 JS/TS 模組各自一個 `node --test` 行程（Node 的 junit 報告器不會記錄最上層測試來自哪個檔案），
        但逾時語意與 Python 批次一致（docs/configuration.md：sandbox_timeout_seconds 是一批的總預算，
        per_test_timeout_seconds 只用於批次逾時後的逐測重跑）。
        批次大小規則：模組依序每 _JS_MODULES_PER_BATCH 個分成一批，每批各自拿一份 sandbox_timeout_seconds。
        Python 的一批只付一次直譯器啟動成本，JS 卻每個模組都要付一次 Node 啟動成本；所有模組共用一份預算時，
        許多「慢但會通過」的模組光是啟動成本就會把預算吃光，最後被標成未重跑（INCONCLUSIVE）。分批讓預算
        隨模組數成長，同時每個模組第一輪拿到的逾時仍不超過一份批次預算（卡住的模組吃不到別批的預算）。
        最壞情況總時間 = ceil(模組數 / _JS_MODULES_PER_BATCH) × 2 × sandbox_timeout_seconds（第一輪＋重跑）。
        每一批之內：第一輪依序執行各模組，每個模組拿到這一批「剩下的」預算；某個模組逾時就代表這一批逾時，
        尚未執行（或逾時時拿到的預算比單測預算還少）的模組進入第二輪，各用 min(單測預算, 剩下的重跑預算) 重跑，
        所以第二輪總時間不會超出這一批的預算（只差無條件進位的不到 1 秒），超出的模組標為未重跑。
        回傳依模組名稱鍵控的 `ModuleOutcome`。
        Each JS/TS module gets its own `node --test` process (Node's junit reporter does not name the file a
        top-level test came from), but the timeout semantics match a Python batch (docs/configuration.md:
        sandbox_timeout_seconds is the whole batch's budget, per_test_timeout_seconds only applies to per-test
        reruns after a batch timeout).
        Batch sizing rule: the modules are split, in order, into batches of _JS_MODULES_PER_BATCH, each with its
        own sandbox_timeout_seconds. A Python batch pays the interpreter start-up once, but every JS module pays a
        Node start-up; with one budget shared by all modules, the start-up cost alone of many slow-but-passing
        modules used it up and left them marked not re-run (INCONCLUSIVE). Batching makes the budget grow with the
        module count while a module's first-pass timeout still never exceeds one batch budget (a hanging module
        cannot eat another batch's budget). Worst-case total = ceil(modules / _JS_MODULES_PER_BATCH) x 2 x
        sandbox_timeout_seconds (first pass + reruns).
        Within one batch: the first pass runs the modules in order, each on whatever is LEFT of the batch budget;
        a module timing out means the batch timed out, and the modules not yet run (or that timed out on less than
        the per-test budget) go to a second pass, each re-run on min(per-test budget, rerun budget left), so the
        second pass never exceeds the batch budget (up to sub-second rounding up); modules beyond it are marked
        not re-run.
        Returns a `ModuleOutcome` per module.
        給了 `coverage` 時，每個執行完（未逾時）的模組都帶著涵蓋率執行，其 `SandboxRun.js_coverage` 以聯集併入 `coverage`；
        逾時後重跑成功的模組也算。
        With `coverage`, every module runs with coverage on and the `SandboxRun.js_coverage` of each one that finished
        (did not time out) is merged into `coverage` as a union; a module that succeeded on its rerun after a timeout
        counts too."""
        outcomes: Dict[str, ModuleOutcome] = {}
        per_test = self._per_test_budget(sandbox)
        batch_budget = float(sandbox.timeout_seconds or 0) or float(per_test)

        def run_one(filename: str, code: str, timeout: int) -> bool:
            # 執行一個模組並記錄結果；逾時時回傳 False ／ Runs one module and records it; False on a timeout
            module = os.path.splitext(filename)[0]
            # 只有要收集涵蓋率時才傳涵蓋率參數：沙盒替身不必認得它們
            # The coverage arguments are only passed when coverage is collected: sandbox stand-ins need not know them
            coverage_kwargs: Dict[str, Any] = {} if coverage is None else {
                "collect_coverage": True, "coverage_target": working_dir}
            run = sandbox.execute_pytest_files(
                {filename: code}, working_dir=working_dir, timeout_seconds=timeout, **coverage_kwargs
            )
            outcomes[module] = ModuleOutcome.from_sandbox(
                module=module, language=language, exit_code=run.exit_code,
                stdout=run.stdout, stderr=run.stderr, junit_xml=run.junit_xml, timeout=timeout,
            )
            if run.exit_code == TIMEOUT_EXIT_CODE:
                return False
            if coverage is not None and run.js_coverage is not None:
                coverage.merge(run.js_coverage)
            return True

        items = list(files.items())
        for first in range(0, len(items), _JS_MODULES_PER_BATCH):
            pending: List[Tuple[str, str]] = []
            deadline = time.monotonic() + batch_budget
            for filename, code in items[first:first + _JS_MODULES_PER_BATCH]:
                remaining = _remaining_seconds(deadline, batch_budget)
                if remaining < 1:
                    pending.append((filename, code))
                elif not run_one(filename, code, remaining) and remaining < min(per_test, max(1, int(batch_budget))):
                    # 逾時時拿到的預算比單測／批次有效上限少：要重跑才公平（#324）
                    # Timed out on less than the effective per-test / batch budget: only a rerun is fair (#324)
                    pending.append((filename, code))
            if not pending:
                continue
            logger.warning(bi("JS/TS 批次預算已用盡；以單測預算逐一重跑這一批剩下的模組。",
                              "JS/TS batch budget exhausted; re-running the batch's remaining modules on the "
                              "per-test budget."))
            deadline = time.monotonic() + batch_budget
            for filename, code in pending:
                module = os.path.splitext(filename)[0]
                remaining = _remaining_seconds(deadline, batch_budget)
                if remaining < 1:
                    outcomes[module] = ModuleOutcome.rerun_budget_exhausted()
                else:
                    run_one(filename, code, min(per_test, remaining))
        return outcomes
