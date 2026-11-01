"""Run the conformance kit against the refunds plugin and print the report.

Usage: uv run python examples/refunds/scripts/conformance.py
Uses a throwaway store in a temporary directory; nothing is kept.
"""

import json
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT.parents[1] / "src")]

from eitl import conformance  # noqa: E402
from eitl.execution import ExecutionConfig, LocalExecutor  # noqa: E402
from eitl.identity import LocalIdentities  # noqa: E402
from refunds.harness import RefundsHarness  # noqa: E402
from refunds.plugin import RefundsPlugin  # noqa: E402

IDENTITIES = LocalIdentities({
    "ana": {"refunds": ["expert"]},
    "ben": {"refunds": ["expert"]},
    "eng": {"refunds": ["engineer"]},
})

with tempfile.TemporaryDirectory() as tmp:
    plugin = RefundsPlugin(ROOT, Path(tmp) / "plugin.sqlite3", identities=IDENTITIES,
                           executor=LocalExecutor(),
                           # The local executor runs attempts with this host's interpreter.
                           execution=ExecutionConfig(interpreter=(sys.executable,)))
    report = conformance.run(plugin, RefundsHarness(plugin))
print(json.dumps(asdict(report) | {"passed": report.passed}, indent=2))
sys.exit(0 if report.passed else 1)
