"""Worker kills: SIGKILL the worker process mid-activity, and after the receiver
committed but before the ledger recorded it; restart; check each key executed
exactly once, or that a recorded unknown blocks everything that depends on it."""

import asyncio
import json
import os
import signal
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest

pytest.importorskip("temporalio")

from temporalio.client import WorkflowFailureError  # noqa: E402

from durable_probe import Probe, Step  # noqa: E402
from durable_support import ROOT, Receiver, local_env, start_probe  # noqa: E402
from eitl.effects import effect_key  # noqa: E402
from eitl.evidence import EvidenceGate  # noqa: E402
from eitl.gates import NoEvidence  # noqa: E402
from eitl.identity import LocalIdentities  # noqa: E402
from eitl.ledger import LedgerRefused  # noqa: E402
from eitl.register import Register  # noqa: E402

pytestmark = pytest.mark.deep
HERE = Path(__file__).resolve().parent


def start_worker(tmp_path, address, queue, register, receiver, *, receipts, kill, n):
    config = {"address": address, "queue": queue, "register": str(register), "receiver": str(receiver),
              "receipts": receipts, "kill": kill, "marker": str(tmp_path / f"marker-{n}"),
              "ready": str(tmp_path / f"ready-{n}")}
    path = tmp_path / f"worker-{n}.json"
    path.write_text(json.dumps(config))
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(
        [str(ROOT / "src"), str(ROOT / "examples/refunds"), str(HERE)])}
    proc = subprocess.Popen([sys.executable, "-B", str(HERE / "durable_worker_main.py"), str(path)], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return proc, Path(config["marker"]), Path(config["ready"])


async def wait_for(path: Path, proc, seconds=60):
    deadline = time.monotonic() + seconds
    while not path.exists():
        assert proc.poll() is None, "the worker exited early"
        assert time.monotonic() < deadline, f"{path.name} never appeared"
        await asyncio.sleep(0.05)


@pytest.mark.parametrize("kill", ["mid", "after_commit"])
@pytest.mark.parametrize("receipts", [True, False], ids=["receipts", "no_receipts"])
def test_a_killed_worker_never_executes_a_key_twice(tmp_path, kill, receipts):
    register = tmp_path / "register.sqlite3"
    Register(register, identities=LocalIdentities({}), gates=NoEvidence()).close()
    receiver_path = tmp_path / "payments.sqlite3"
    receiver = Receiver(receiver_path, receipts=receipts)
    queue, workflow_id = f"q-{uuid.uuid4()}", f"probe-{uuid.uuid4()}"
    workers = []

    async def main():
        async with await local_env() as env:
            address = env.client.service_client.config.target_host
            first, marker, ready = start_worker(tmp_path, address, queue, register, receiver_path,
                                                receipts=receipts, kill=kill, n=1)
            workers.append(first)
            await wait_for(ready, first)
            handle = await start_probe(
                env.client, register, Probe("probe/scope", [Step("pay/1", receiver.name,
                                                          {"amount": 5, "account": "a1"},
                                                          start_to_close_s=3, attempts=3)]),
                workflow_id=workflow_id, queue=queue)
            await wait_for(marker, first)
            first.send_signal(signal.SIGKILL)
            first.wait()
            second, _, ready = start_worker(tmp_path, address, queue, register, receiver_path,
                                            receipts=receipts, kill=None, n=2)
            workers.append(second)
            try:
                return await asyncio.wait_for(handle.result(), 60)
            except WorkflowFailureError as failure:
                return failure.cause.message

    try:
        result = asyncio.run(main())
    finally:
        for proc in workers:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    key = effect_key("default", workflow_id, "pay/1")
    reg = Register(register, identities=LocalIdentities({}), gates=EvidenceGate())
    effect = reg.ledger.effect(key)
    executed = receiver.executions(key)
    if receipts:  # the receiver remembers the key: exactly once
        assert executed == 1 and effect.state == "succeeded"
        assert result == [{"ref": receiver.read_back(key)[1]["ref"]}]
    else:  # at most once, and a lost answer is unknown and blocks
        assert executed == (1 if kill == "after_commit" else 0)
        assert result == "unknown" and effect.state == "unknown"
        assert reg.unsettled_effects(workflow_id) == [key]
        with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
            reg.ledger.admit("probe/scope", "a-successor")
    reg.close()
