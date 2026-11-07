"""The reconcile sweep and request checks, without a server: what it settles,
what it never infers, and that it can't silently stop."""

import asyncio
from contextlib import asynccontextmanager, closing
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

import pytest

pytest.importorskip("temporalio")

from temporalio.client import WorkflowExecutionStatus  # noqa: E402

import eitl.durable.worker as worker_module  # noqa: E402
from eitl.durable.worker import SweepFailed, check_request, reconcile, run_worker  # noqa: E402
from eitl.durable.workflows import ApprovalRequest  # noqa: E402
from eitl.effects import EffectFailed, child_key, issue_grant, perform  # noqa: E402
from eitl.evaluation import PluginCheck, PluginSubmit, store_patches  # noqa: E402
from eitl.ids import utc_now  # noqa: E402
from eitl.ledger import LedgerRefused  # noqa: E402
from flow import RULING_RULES, create_ruling, make_world  # noqa: E402
from refunds.plugin import RefundsPlugin  # noqa: E402


class Closed:
    """A Temporal client that reports every workflow terminated."""

    def __init__(self):
        self.queries = []

    def get_workflow_handle(self, workflow_id):
        self.queries.append(workflow_id)

        async def describe():
            return SimpleNamespace(status=WorkflowExecutionStatus.TERMINATED)
        return SimpleNamespace(describe=describe)


@pytest.fixture
def world(tmp_path):
    w = make_world(tmp_path)
    yield w
    w.register.close()


def submitted(world, repeats=1):
    reg = world.register
    reg.ledger.reserve("scope", "wf-gone")
    check = perform(reg, PluginCheck(world.plugin), "eitl-check", scope="scope", workflow_id="wf-gone",
                    occurrence="check", kind="check", deadline=None,
                    request={"base_ref": world.base, "patch_set_id": store_patches(reg, [])})
    op = perform(reg, PluginSubmit(world.plugin), "eitl-parent", scope="scope", workflow_id="wf-gone",
                 occurrence="submit/0", kind="submit", deadline=None,
                 request={"kind": "baseline", "check_id": check["check_id"],
                          "case_ids": ["case_048", "case_049"], "repeats": repeats, "tier": "full"})
    return op["operation_id"]


def children(world):
    return {e.occurrence: e.state for e in world.register.ledger.effects() if e.parent}


def test_the_sweep_settles_planned_attempts_from_receipts_with_nothing_driving_them(world):
    op = submitted(world)
    with closing(world.plugin()) as plugin:  # the plugin's own worker ran them; no drive did
        plugin.run_pending(operation_id=op)
    assert set(children(world).values()) == {None}
    client = Closed()
    asyncio.run(reconcile(client, world.root / "register.sqlite3", world.plugin))
    assert children(world) == {"attempt/case_048/0": "succeeded", "attempt/case_049/0": "succeeded"}
    assert client.queries  # and it asked about the workflow
    world.register.ledger.reserve("scope", "a-successor")  # released: closed and settled


class Claimed(BaseException):  # a process death, not an error the code handles
    pass


def test_a_claimed_attempt_of_a_closed_workflow_becomes_unknown_never_not_performed(world):
    op = submitted(world)
    with closing(world.plugin()) as plugin:
        plugin.run_pending(limit=1, operation_id=op)
        plugin._db.execute("UPDATE attempts SET status = 'started', owner = 'gone', record = NULL, "
                           "lease_until = '9999' WHERE operation_id = ? AND case_id = 'case_049'", (op,))
    asyncio.run(reconcile(Closed(), world.root / "register.sqlite3", world.plugin))
    assert children(world) == {"attempt/case_048/0": "succeeded", "attempt/case_049/0": "unknown"}
    # Without the plugin, a started child of a closed workflow is still unknown, not left behind.
    world.register.ledger.claim("eitl-p2", scope="s2", workflow_id="wf-2", occurrence="submit/0",
                                kind="k", target="plugin.submit_run", request_digest="d", receipts=True,
                                deadline=None)
    world.register.ledger.intend("eitl-p2", {"eitl-c2": "attempt/x/0", "eitl-c3": "attempt/y/0"},
                                 kind="attempt", target="plugin.attempt")
    world.register.ledger.finish("eitl-p2", "succeeded", result_ref='{"operation_id": "op"}')
    world.register.ledger.reconcile_child("eitl-c2", "started")
    asyncio.run(reconcile(Closed(), world.root / "register.sqlite3", now=utc_now() + timedelta(days=365)))
    assert world.register.ledger.effect("eitl-c2").state == "unknown"
    assert world.register.ledger.effect("eitl-c3").state is None  # could still run: blocking
    assert child_key("eitl-parent", "attempt/case_048/0") in {e.key for e in world.register.ledger.effects()}


def test_an_orphaned_grant_becomes_unknown_after_its_deadline_and_stays_so(world):
    ledger = world.register.ledger

    def dies(*_):
        raise Claimed()  # the process dies mid-issuance: no outcome is written
    with pytest.raises(Claimed):
        issue_grant(ledger, dies, case_id="case_001", actor="ana", request_id="grant-1")
    (grant,) = ledger.effects(scope="grant/case_001")
    asyncio.run(reconcile(Closed(), world.root / "register.sqlite3"))
    assert ledger.effect(grant.key).state == "started"  # before the deadline: still its sender's
    asyncio.run(reconcile(Closed(), world.root / "register.sqlite3", now=utc_now() + timedelta(hours=1)))
    assert ledger.effect(grant.key).state == "unknown"
    assert ledger.effect(grant.key).events[-1][1] == "past its deadline"


def test_the_periodic_sweep_survives_a_transient_failure_and_stops_the_worker_if_it_persists():
    calls, fail = [], {2}

    async def flaky(*args, **kwargs):
        calls.append(len(calls) + 1)
        if len(calls) in fail:
            raise ConnectionError("a transient outage")
        return []

    @asynccontextmanager
    async def serving(*args, **kwargs):
        yield

    async def main():
        with patch.object(worker_module, "reconcile", flaky), patch.object(worker_module, "worker", serving):
            task = asyncio.create_task(run_worker(None, None, None, sweep_every=0.01))
            await asyncio.sleep(0.15)
            assert len(calls) > 3 and not task.done()  # it kept sweeping after the failure
            fail.update(range(len(calls) + 1, len(calls) + 100))  # from here on every sweep fails
            with pytest.raises(SweepFailed):
                await asyncio.wait_for(task, 2)
    asyncio.run(main())


def test_a_request_is_checked_against_its_shapes_and_its_ruling_before_anything_starts(world):
    patches = world.patches(RULING_RULES)
    ruling_id = create_ruling(world, patches)
    ruling = world.register.get(ruling_id)
    good = ApprovalRequest("refunds", 1, ruling_id, ruling.version, world.base,
                           store_patches(world.register, patches), world.base, "case_048", "refunds-eval-1")
    check_request(good, world.root / "register.sqlite3")
    with pytest.raises(EffectFailed, match="invalid_request"):
        check_request(replace(good, triggering_case="CANARY-secret-PrivateAccount-0123"),
                      world.root / "register.sqlite3")
    for wrong in (replace(good, triggering_case="case_049"), replace(good, ruling_version=9),
                  replace(good, patch_set_id="sha256:" + "0" * 64)):
        with pytest.raises(ValueError, match="doesn't match"):
            check_request(wrong, world.root / "register.sqlite3")


class LostAfterRunning(RefundsPlugin):
    """The plugin accepts the submission and runs every attempt; the answer is lost."""

    def submit_run(self, request, *, idempotency_key):
        op = super().submit_run(request, idempotency_key=idempotency_key)
        self.run_pending(operation_id=op)
        raise ConnectionResetError("the response was lost after every attempt finished")


def test_a_lost_submission_is_recovered_by_its_own_key_and_its_attempts_settle(world):
    reg = world.register
    reg.ledger.reserve("scope", "wf-gone")
    check = perform(reg, PluginCheck(world.plugin), "eitl-check", scope="scope", workflow_id="wf-gone",
                    occurrence="check", kind="check", deadline=None,
                    request={"base_ref": world.base, "patch_set_id": store_patches(reg, [])})
    world.plugin_class = LostAfterRunning
    for _ in range(3):  # every retry under the same key: the plugin's receipt holds one operation
        with pytest.raises(EffectFailed, match="transport"):
            perform(reg, PluginSubmit(world.plugin), "eitl-parent", scope="scope", workflow_id="wf-gone",
                    occurrence="submit/0", kind="submit", deadline=None,
                    request={"kind": "baseline", "check_id": check["check_id"], "case_ids": ["case_048"],
                             "repeats": 1, "tier": "full"})
    reg.ledger.mark_unknown("eitl-parent", "the workflow gave up")
    world.plugin_class = RefundsPlugin
    with closing(world.plugin()) as plugin:
        assert plugin._db.execute("SELECT count(*) FROM operations").fetchone() == (1,)
    asyncio.run(reconcile(Closed(), world.root / "register.sqlite3", world.plugin))
    parent = reg.ledger.effect("eitl-parent")
    assert [e[0] for e in parent.events] == ["started", "unknown", "resolved"]
    assert parent.events[-1][1] == "performed"
    assert children(world) == {"attempt/case_048/0": "succeeded"}
    with closing(world.plugin()) as plugin:  # recovered, not submitted again
        assert plugin._db.execute("SELECT count(*) FROM operations").fetchone() == (1,)


class Missing:
    """A Temporal client that can't find any workflow, and records starts."""

    def __init__(self):
        self.started = []

    def get_workflow_handle(self, workflow_id):
        async def describe():
            from temporalio.service import RPCError, RPCStatusCode
            raise RPCError("not found", RPCStatusCode.NOT_FOUND, b"")
        return SimpleNamespace(describe=describe)

    async def start_workflow(self, workflow, request, *, id, task_queue, **kwargs):
        self.started.append((workflow, id, task_queue, request))


def test_a_reservation_whose_workflow_cant_be_found_is_started_again_never_released(world):
    ledger = world.register.ledger
    intent = {"workflow": "ApprovalRun", "task_queue": "q", "request": {"ruling_id": "r"}}
    ledger.reserve("scope", "wf-1", intent)
    client = Missing()
    for _ in range(2):
        asyncio.run(reconcile(client, world.root / "register.sqlite3"))
    assert client.started == [("ApprovalRun", "wf-1", "q", {"ruling_id": "r"})] * 2  # same id each time
    assert ledger.reserved() == [("scope", "wf-1")]
    with pytest.raises(LedgerRefused, match="scope_reserved"):
        ledger.reserve("scope", "wf-2")
    ledger.reserve("scope", "wf-1", {"workflow": "ApprovalRun", "task_queue": "other", "request": {}})
    assert ledger.start_intent("wf-1") == intent  # a duplicate attaches to the first intent
    asyncio.run(reconcile(Closed(), world.root / "register.sqlite3"))  # seen closed, nothing unsettled
    assert ledger.reserved() == []


def test_the_periodic_sweep_runs_once_per_interval():
    """The timer itself, without wall-clock time: each sleep is one interval and
    each is followed by exactly one sweep."""
    events = []

    async def sleep(seconds):
        events.append(("sleep", seconds))
        if len(events) >= 8:
            raise asyncio.CancelledError()

    async def sweep(*args):
        events.append(("sweep",))
        return []

    async def main():
        with patch.object(worker_module, "reconcile", sweep), \
                patch.object(worker_module.asyncio, "sleep", sleep):
            with pytest.raises(asyncio.CancelledError):
                await worker_module.sweep_forever(None, None, every=60.0)
    asyncio.run(main())
    assert events == [("sleep", 60.0), ("sweep",)] * 4 + [("sleep", 60.0)]
