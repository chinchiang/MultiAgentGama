"""依封存的登錄表與 GitHub Git tree 核實候選專案。詳見 docs/checks.md。
Verify candidate archives against a frozen registry and GitHub trees. See docs/checks.en.md."""
from pathlib import Path
import sys

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

import replay_setup  # noqa: E402, F401
from calibration import replay as _replay  # noqa: E402
from calibration.common import (  # noqa: E402, F401
    fingerprint,
    inspect_tree,
    literal,
    object_id,
    tree_id,
)
from calibration.mining import (  # noqa: E402, F401
    _TEST_PATH,
    command_fixture,
    location,
    mine,
    override_layers,
    reasons,
    stage_path_variants,
    vite_mount,
)
from calibration.mining_node import (  # noqa: E402, F401
    _JS,
    js_data,
    js_lines,
    node_cases,
    proxy_fixture,
)
from calibration.mining_python import (  # noqa: E402, F401
    bindings,
    database_inputs,
    function_statements,
    invalidation_defaults,
    python_cases,
)
from calibration.replay import (  # noqa: E402, F401
    _CONTEXTS,
    app_paths,
    attach_contexts,
    build_versions,
    built_assets,
    commonjs_packages,
    context_allowed,
    context_fixture,
    context_plan,
    context_shape,
    direct_resources,
    distribution,
    icon_resources,
    image_pair,
    image_python,
    index_cases,
    limit_profile,
    node_resources,
    observe,
    package_resources,
    python_workspace,
    replay,
    replay_batch,
    replay_project,
    review,
    setup_entry,
    simulated_selector,
    simulation_platform,
    source_fingerprints,
    stage_distribution,
    uses_alternate,
    validate_alternates,
    verify_isolated,
    version_skipped,
    worker_input,
    workspaces,
)
from calibration.worker_node import _NODE  # noqa: E402, F401
from calibration.worker_python import _PYTHON  # noqa: E402, F401


def main():
    prev_observe, prev_image_python = _replay.observe, _replay.image_python
    _replay.observe = observe
    _replay.image_python = image_python
    try:
        return _replay.main()
    finally:
        _replay.observe = prev_observe
        _replay.image_python = prev_image_python


if __name__ == "__main__":
    raise SystemExit(main())
