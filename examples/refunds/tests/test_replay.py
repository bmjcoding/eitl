"""The committed history corpus replays through the current workflow code.

A replay failure means a change is incompatible with runs already in flight
(use workflow.patched). It covers the paths in the corpus: success, a refusal,
a chained exception, an activity error, a cancellation, the noise floor, the
effect path's failures and timeout, a release candidate fired by its cutoff, an
expedite, a deploy and an engineering patch's full run; not every future branch.
Re-record with: EITL_RECORD_HISTORIES=1 uv run --group temporal pytest -m temporal \\
    examples/refunds/tests/test_history_canary.py examples/refunds/tests/test_durable.py -k "canary or noise"
and, for the shipping workflows: EITL_RECORD_HISTORIES=1 uv run --group temporal pytest -m temporal \\
    examples/refunds/tests/test_shipping_durable.py
"""

import asyncio
import json
from pathlib import Path

import pytest

pytest.importorskip("temporalio")

from temporalio.client import WorkflowHistory  # noqa: E402
from temporalio.worker import Replayer  # noqa: E402

from durable_probe import EffectProbe  # noqa: E402
from eitl.durable import DATA_CONVERTER  # noqa: E402
from eitl.durable.worker import WORKFLOWS  # noqa: E402

pytestmark = pytest.mark.temporal
CORPUS = sorted((Path(__file__).parent / "histories").glob("*.json"))


def test_the_corpus_covers_every_workflow_and_failure_path():
    names = {p.stem for p in CORPUS}
    assert {"approval-succeeded", "approval-refused", "approval-cancelled", "approval-chained",
            "noise-deterministic", "probe-during", "probe-timeout", "release-succeeded",
            "expedite-merged", "deploy-switched", "engineering-succeeded"} <= names


@pytest.mark.parametrize("path", CORPUS, ids=[p.stem for p in CORPUS])
def test_a_recorded_history_replays_without_nondeterminism(path):
    data = json.loads(path.read_text())
    history = WorkflowHistory.from_json(data["workflow_id"], data["history"])
    replayer = Replayer(workflows=[*WORKFLOWS, EffectProbe], data_converter=DATA_CONVERTER)
    asyncio.run(replayer.replay_workflow(history, raise_on_replay_failure=True))
