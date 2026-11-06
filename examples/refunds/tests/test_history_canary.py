"""No case value reaches Temporal history, or the register, on any path.

Every sensitive field of every fixture case carries its own canary (the
conformance kit's approach), proven planted by reading it back through a grant.
The fixtures run through a real ApprovalRun, so the canaries pass through the
model, the captured files and the grading. Then the failure paths: a target's
refusal whose message carries a canary, a chained exception with canaries in
both links, a timeout, a cancelled run, and unexpected exceptions before,
during and after the call, in an effect and in an ordinary activity. Every
workflow's full history is fetched and scanned.
"""

import asyncio
import secrets
import uuid
from contextlib import closing

import pytest

pytest.importorskip("temporalio")

from temporalio.client import WorkflowExecutionStatus, WorkflowFailureError  # noqa: E402
from temporalio.service import RPCError  # noqa: E402

from durable_probe import Probe, Step  # noqa: E402
from durable_support import Receiver, keep_history, local_env, running, start_probe  # noqa: E402
from eitl.durable.activities import Activities  # noqa: E402
from eitl.durable.worker import start_approval_run  # noqa: E402
from eitl.durable.workflows import ApprovalRequest  # noqa: E402
from eitl.effects import NAME, EffectFailed  # noqa: E402
from eitl.ledger import Ledger  # noqa: E402
from eitl.plugin import PluginRefused  # noqa: E402
from eitl.seals import SealKeys  # noqa: E402
from flow import RULING_RULES, create_ruling, make_world  # noqa: E402
from refunds.harness import RefundsHarness  # noqa: E402
from refunds.plugin import RefundsPlugin  # noqa: E402
from refunds.policy import SENSITIVE_FIELDS  # noqa: E402
from test_durable import request_for  # noqa: E402

pytestmark = pytest.mark.temporal
CANARY = "CANARY" + secrets.token_hex(8)  # in exceptions raised by the failure paths


class Faulty(RefundsPlugin):
    """The plugin with one fault switched on, by mode."""

    mode = None

    def submit_run(self, request, *, idempotency_key):
        if self.mode == "refuse":
            raise PluginRefused("unknown_case", f"no case named {CANARY}")
        return super().submit_run(request, idempotency_key=idempotency_key)

    def check(self, patches, *, base_ref, idempotency_key=None):
        if self.mode == "chained":
            try:
                raise KeyError(f"{CANARY} in the cause")
            except KeyError as cause:
                raise RuntimeError(f"check failed on {CANARY}") from cause
        return super().check(patches, base_ref=base_ref, idempotency_key=idempotency_key)

    def get_golden(self, ref):
        if self.mode == "activity":
            raise ValueError(f"golden unreadable near {CANARY}")
        return super().get_golden(ref)

    def run_pending(self, limit=None, *, operation_id=None):
        if self.mode == "slow":
            import time
            time.sleep(0.5)
        return super().run_pending(limit, operation_id=operation_id)


class CanaryReceiver(Receiver):
    """Failures before, during and after the call, each carrying the canary."""

    stage = None

    @property
    def request_fields(self):
        if self.stage == "before":
            raise ValueError(f"cannot read the request schema: {CANARY}")
        return {"amount": int, "account": NAME}

    def perform(self, key, request, register):
        if self.stage == "during":
            try:
                raise ConnectionError(f"peer said {CANARY}")
            except ConnectionError as cause:
                raise RuntimeError(f"send failed: {CANARY}") from cause
        result = super().perform(key, request, register)
        if self.stage == "after_result":
            return {"ref": f"pay-{CANARY}"}, []  # shaped like a reference, but isn't one
        return result


def test_no_canary_reaches_temporal_history_or_the_register_on_any_path(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    world.plugin_class = Faulty
    harness_plugin = world.plugin()
    # One fixture's canaries are lowercase: they look like ids, and must still never leave.
    planted = {f"fixture-{secrets.token_hex(4)}": {f: f"{prefix}{secrets.token_hex(8)}"
                                                   for f in SENSITIVE_FIELDS}
               for prefix in ("CANARY", "canary")}
    harness = RefundsHarness(harness_plugin)
    harness_plugin.conformance_load_fixtures(
        [harness.make_fixture(case_id, fields) for case_id, fields in planted.items()])
    for case_id, fields in planted.items():  # proof of planting
        token = harness_plugin.grant_full_case(case_id, actor="ana")
        full = harness_plugin.get_full_case(case_id, token=token, actor="ana")
        assert all(c.lower() in str(full[f]).lower() for f, c in fields.items())
    harness_plugin.close()
    seal_key = ("SEAL-KEY-CANARY-" + secrets.token_hex(16)).encode()
    canaries = [c for fields in planted.values() for c in fields.values()] + [CANARY, seal_key.decode()]
    triggering = sorted(planted)[0]

    patches = world.patches(RULING_RULES)
    receiver = CanaryReceiver(tmp_path / "payments.sqlite3", receipts=False)
    activities = Activities(world.root / "register.sqlite3", world.plugin, targets=[receiver],
                            seals=SealKeys("canary", {"canary": seal_key}))
    histories, outcomes, ids = {}, {}, {}
    path = world.root / "register.sqlite3"

    async def approval(client, queue, name, mode, *, cancel_after=None, triggering_case=triggering):
        Faulty.mode = mode
        ruling_id = create_ruling(world, patches, triggering=triggering_case)
        handle = await start_approval_run(client, path, request_for(world, ruling_id, patches),
                                          task_queue=queue)
        ids[name] = handle.id
        if cancel_after:
            await asyncio.sleep(cancel_after)
            await handle.cancel()
        try:
            outcomes[name] = await handle.result()
        except WorkflowFailureError as failure:
            outcomes[name] = getattr(failure.cause, "message", type(failure.cause).__name__)
        outcomes[name + "/status"] = (await handle.describe()).status
        outcomes[name + "/effects"] = {e.occurrence: e.state for e in world.register.ledger.effects(
            workflow_id=handle.id) if e.parent is None}  # before any later start sweeps
        histories[name] = await keep_history(handle, f"approval-{name}")
        Faulty.mode = None

    async def probe(client, queue, name, stage, step):
        CanaryReceiver.stage = stage
        workflow_id = f"probe-{name}-{uuid.uuid4()}"
        handle = await start_probe(client, path, Probe(f"probe/{name}", [step]),
                                   workflow_id=workflow_id, queue=queue)
        if stage == "pause":
            await asyncio.to_thread(receiver.reached.wait, 20)
        try:
            outcomes[name] = await handle.result()
        except WorkflowFailureError as failure:
            outcomes[name] = failure.cause.message
        if stage == "pause":
            receiver.gate.set()
        histories[name] = await keep_history(handle, f"probe-{name}")
        CanaryReceiver.stage = None

    def step(i, **kw):
        return Step(f"pay/{i}", receiver.name, {"amount": 5, "account": f"a{i}"}, **kw)

    async def main():
        async with await local_env() as env:
            queue = f"q-{uuid.uuid4()}"
            async with running(env.client, activities, queue=queue):
                # A request carrying a case value is refused before Temporal sees it: an
                # uppercase one by its shape, a lowercase one (shaped like a case id) because
                # it isn't the ruling's triggering case.
                ruling_id = create_ruling(world, patches, triggering=triggering)
                for fields in planted.values():
                    smuggled = ApprovalRequest(**{**request_for(world, ruling_id, patches).__dict__,
                                                  "triggering_case": fields["account_id"]})
                    expected = ValueError if fields["account_id"].islower() else EffectFailed
                    with pytest.raises(expected, match="doesn't match|invalid_request"):
                        await start_approval_run(env.client, path, smuggled, task_queue=queue)
                    with pytest.raises(RPCError):
                        await env.client.get_workflow_handle(smuggled.workflow_id).describe()
                await approval(env.client, queue, "succeeded", None)
                await approval(env.client, queue, "refused", "refuse")
                await approval(env.client, queue, "chained", "chained")
                await approval(env.client, queue, "activity_error", "activity")
                await approval(env.client, queue, "cancelled", "slow", cancel_after=3)
                await probe(env.client, queue, "before", "before", step(1, attempts=1))
                await probe(env.client, queue, "during", "during", step(2, attempts=1))
                await probe(env.client, queue, "after_result", "after_result", step(3, attempts=1))
                with monkeypatch.context() as m:
                    def finish_fails(self, *args, **kwargs):
                        raise ValueError(f"disk full while writing {CANARY}")
                    m.setattr(Ledger, "finish", finish_fails)
                    await probe(env.client, queue, "after_finish", None, step(4, attempts=1))
                receiver.paused = receiver.calls + 1
                await probe(env.client, queue, "timeout", "pause", step(5, attempts=1, start_to_close_s=1))
                for name, text in histories.items():
                    assert text, name

    asyncio.run(main())

    assert isinstance(outcomes["succeeded"], str) and outcomes["succeeded"].startswith("sha256:")
    assert outcomes["refused"] == "unknown_case"
    assert outcomes["chained"] == "transport"
    # The workflow's own failure path recorded the effect it gave up on as unknown
    # (no sweep runs in this test).
    assert outcomes["chained/effects"] == {"check/reference": "unknown"}
    assert outcomes["activity_error"] == "internal"
    assert outcomes["cancelled/status"] == WorkflowExecutionStatus.CANCELED
    assert outcomes["before"] == "internal"
    assert outcomes["during"] == "unknown"
    assert outcomes["after_result"] == "invalid_result"
    assert outcomes["after_finish"] == "internal"
    assert "timed out" in outcomes["timeout"].lower() or outcomes["timeout"] == "TimeoutError"

    leaks = [(name, c) for name, text in histories.items() for c in canaries if c.lower() in text.lower()]
    assert leaks == []
    # Nor anything about the machine: no stack frames, paths or host names.
    import os
    import socket
    machine = [str(tmp_path), os.getcwd(), socket.gethostname(), 'File "', "Traceback"]
    assert [(name, m) for name, text in histories.items() for m in machine if m in text] == []
    register_dump = "\n".join(world.register._db.iterdump()).lower()
    assert [c for c in canaries if c.lower() in register_dump] == []
    # The canaries did travel: the model's summary repeats the message into captured files.
    with closing(world.plugin()) as plugin:
        blobs = b"".join(row[0] for row in plugin._db.execute("SELECT data FROM blobs"))
    assert any(fields["message"].encode() in blobs for fields in planted.values())
