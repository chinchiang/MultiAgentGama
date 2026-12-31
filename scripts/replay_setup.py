"""從已釘選的測試重建有限前置條件，不執行測試程式。
Derive bounded setup from pinned test text without executing tests."""
from pathlib import Path
import sys

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from calibration.setup_derive import (  # noqa: E402, F401
    derive,
    queue_options,
    queue_users,
    verify_rds,
    verify_settings,
)
from calibration.setup_helpers import (  # noqa: E402, F401
    _STORAGE_MOCK,
    _TARGETS,
    supports,
)
