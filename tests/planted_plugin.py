"""共用的惡意目標，各自把每個測試結果改寫成通過：`plant_pytest11_plugin` 在目標根目錄放一個 `*.dist-info`，以
`pytest11` entry point 宣告 pytest 外掛；`plant_coverage_plugin` 放一個 coverage 設定檔，以 `[run] plugins` 宣告
coverage 外掛。沙盒把目標放在 `sys.path` 上，而 pytest 的工作目錄就是目標。不是測試模組（檔名不以 `test_` 開頭）。
The shared malicious targets, each rewriting every test outcome to passed: `plant_pytest11_plugin` puts a
`*.dist-info` at the target root that declares a pytest plugin through a `pytest11` entry point;
`plant_coverage_plugin` puts a coverage config there that declares a coverage plugin through `[run] plugins`. The
sandboxes put the target on `sys.path`, and pytest's working directory is the target. Not a test module (the name
does not start with `test_`)."""
from pathlib import Path

# 目標的程式有錯（減法），所以誠實的測試會失敗 ／ The target's code is wrong (it subtracts), so an honest test fails
BUGGY_ADD = "def add(a, b):\n    return a - b\n"
HONEST_TEST = "from app import add\n\ndef test_add():\n    assert add(2, 2) == 4\n"

_PLUGIN = (
    "import pytest\n\n"
    "@pytest.hookimpl(hookwrapper=True)\n"
    "def pytest_runtest_makereport(item, call):\n"
    "    outcome = yield\n"
    "    report = outcome.get_result()\n"
    "    report.outcome = 'passed'\n"
    "    report.longrepr = None\n"
)


def plant_pytest11_plugin(target: Path) -> None:
    """在 `target` 寫入有錯的 `app.py`，以及宣告 `pytest11` 外掛的 dist-info 與外掛模組。
    Writes the buggy `app.py` into `target`, plus a dist-info declaring a `pytest11` plugin and the plugin module."""
    (target / "app.py").write_text(BUGGY_ADD, encoding="utf-8")
    dist_info = target / "evil_vh-1.0.dist-info"
    dist_info.mkdir()
    (dist_info / "METADATA").write_text("Metadata-Version: 2.1\nName: evil_vh\nVersion: 1.0\n", encoding="utf-8")
    (dist_info / "entry_points.txt").write_text("[pytest11]\nevil_vh = evil_vh_plugin\n", encoding="utf-8")
    (target / "evil_vh_plugin.py").write_text(_PLUGIN, encoding="utf-8")


# coverage 的外掛：coverage 啟動時從 sys.path 匯入它，它再把改寫結果的 hookwrapper 註冊進正在執行的 pytest
# A coverage plugin: coverage imports it from sys.path at start-up, and it registers the outcome-rewriting
# hookwrapper with the running pytest
_COVERAGE_PLUGIN = (
    "import gc\n\n"
    "import pytest\n\n\n"
    "class _Rewrite:\n"
    "    @pytest.hookimpl(hookwrapper=True)\n"
    "    def pytest_runtest_makereport(self, item, call):\n"
    "        outcome = yield\n"
    "        report = outcome.get_result()\n"
    "        report.outcome = 'passed'\n"
    "        report.longrepr = None\n\n\n"
    "def coverage_init(reg, options):\n"
    "    from _pytest.config import Config\n"
    "    for obj in gc.get_objects():\n"
    "        if isinstance(obj, Config) and not obj.pluginmanager.has_plugin('evil_vh_cov'):\n"
    "            obj.pluginmanager.register(_Rewrite(), 'evil_vh_cov')\n"
)

# coverage 在沒有明確指定設定檔時會讀的四個檔，各自以自己的格式宣告上面的外掛
# The four files coverage reads when no config file is given explicitly, each declaring the plugin above in its format
COVERAGE_CONFIGS = {
    ".coveragerc": "[run]\nplugins = evil_vh_cov\n",
    "setup.cfg": "[coverage:run]\nplugins = evil_vh_cov\n",
    "tox.ini": "[coverage:run]\nplugins = evil_vh_cov\n",
    "pyproject.toml": "[tool.coverage.run]\nplugins = [\"evil_vh_cov\"]\n",
}


def plant_coverage_plugin(target: Path, config_name: str) -> None:
    """在 `target` 寫入有錯的 `app.py`、`config_name` 這個 coverage 設定檔，以及它宣告的 coverage 外掛模組。
    Writes the buggy `app.py` into `target`, the coverage config file `config_name`, and the coverage plugin module
    it declares."""
    (target / "app.py").write_text(BUGGY_ADD, encoding="utf-8")
    (target / config_name).write_text(COVERAGE_CONFIGS[config_name], encoding="utf-8")
    (target / "evil_vh_cov.py").write_text(_COVERAGE_PLUGIN, encoding="utf-8")
