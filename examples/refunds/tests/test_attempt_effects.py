"""Durable attempt claims in the plugin store, and the register seeing every
planned attempt as an effect: intents before dispatch, outcomes from receipts."""

import threading
from contextlib import closing
from datetime import timedelta

import pytest

from eitl.canonical import digest
from eitl.effects import attempt_occurrence, child_key, issue_grant, reconcile_attempts, register_attempts
from eitl.evaluation import drive
from eitl.execution import LocalExecutor
from eitl.ids import utc_now
from eitl.ledger import LedgerRefused
from eitl.plugin import PluginRefused
from refunds.plugin import RefundsPlugin, attempt_lease
from flow import make_world

CASES = ["case_048", "case_049"]


class Counting(LocalExecutor):
    def __init__(self):
        super().__init__()
        self.lock, self.launches = threading.Lock(), []

    def run(self, request):
        if not request.run_key.startswith("check"):
            with self.lock:
                self.launches.append(request.run_key)
        return super().run(request)


class Crash(BaseException):
    """The worker process dies: nothing after this line runs."""


class CrashAfterLaunch(RefundsPlugin):
    def _store_attempt(self, *args):
        raise Crash()


@pytest.fixture
def world(tmp_path):
    w = make_world(tmp_path)
    w.executor = Counting()
    yield w
    w.register.close()


def submit(world, key="eitl-parent", repeats=2):
    reg = world.register
    reg.ledger.claim(key, scope="approval/refunds/r1", workflow_id="wf-1", occurrence="submit/0",
                     kind="submit", target="plugin.submit_run", request_digest="d", receipts=True,
                     deadline=None)
    with closing(world.plugin()) as plugin:
        check = plugin.check([], base_ref=plugin.describe()["source_ref"])
        op = plugin.submit_run({"kind": "baseline", "check_evidence_id": check["id"],
                                "case_ids": CASES, "repeats": repeats}, idempotency_key=key)
    reg.ledger.finish(key, "succeeded", result_ref=op)
    return key, op


def states(world):
    return sorted((e.occurrence, e.state) for e in world.register.ledger.effects(workflow_id="wf-1")
                  if e.parent)


def test_every_planned_attempt_is_an_intent_in_the_register_before_any_dispatch(world):
    key, op = submit(world)
    children = register_attempts(world.register.ledger, key, CASES, 2)
    assert len(children) == 4 and world.executor.launches == []
    assert states(world) == [(attempt_occurrence(c, r), None) for c in CASES for r in range(2)]
    with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
        world.register.ledger.admit("approval/refunds/r1", "wf-successor")
    with closing(world.plugin()) as plugin:
        drive(world.register, plugin, parent_key=key, operation_id=op)
    assert states(world) == [(attempt_occurrence(c, r), "succeeded") for c in CASES for r in range(2)]
    assert len(world.executor.launches) == 4
    world.register.ledger.admit("approval/refunds/r1", "wf-successor")


def test_a_crash_after_dispatch_is_visible_and_the_attempt_never_runs_again(world):
    key, op = submit(world, repeats=1)
    register_attempts(world.register.ledger, key, CASES, 1)
    world.plugin_class = CrashAfterLaunch
    with closing(world.plugin()) as plugin, pytest.raises(Crash):
        plugin.run_pending(operation_id=op)
    assert len(world.executor.launches) == 1

    # Restarted: a new worker. Within the old claim's lease it leaves it alone, so the
    # register shows the intent started with no outcome; nothing was retried.
    world.plugin_class = RefundsPlugin
    with closing(world.plugin()) as plugin:
        plugin.run_pending(limit=1, operation_id=op)  # runs the other case only
        reconcile_attempts(world.register.ledger, key, plugin.get_operation(op))
    assert states(world) == [("attempt/case_048/0", "started"), ("attempt/case_049/0", "succeeded")]
    assert len(world.executor.launches) == 2
    with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
        world.register.ledger.admit("approval/refunds/r1", "wf-successor")

    # After the lease, the claim without a receipt is unknown: still never rerun.
    world.clock = lambda: utc_now() + attempt_lease(world.executor) + timedelta(seconds=1)
    with closing(world.plugin()) as plugin:
        plugin.run_pending(operation_id=op)
        view = plugin.get_operation(op)
        reconcile_attempts(world.register.ledger, key, view)
    assert view["status"] == "failed" and len(world.executor.launches) == 2
    lost = next(a for a in view["attempts"] if a["case_id"] == "case_048")
    assert (lost["status"], lost["counts_for_approval"]) == ("unknown", False)
    assert states(world) == [("attempt/case_048/0", "unknown"), ("attempt/case_049/0", "succeeded")]
    child = world.register.ledger.effect(child_key(key, "attempt/case_048/0"))
    assert child.parent == key and child.guarantee == "exactly_once"


def test_two_workers_on_one_operation_run_each_attempt_once(world):
    _, op = submit(world, repeats=3)
    plugins = [world.plugin() for _ in range(3)]
    barrier = threading.Barrier(3)

    def work(plugin):
        barrier.wait()
        while plugin.get_operation(op)["status"] not in ("succeeded", "failed"):
            plugin.run_pending(limit=1, operation_id=op)

    threads = [threading.Thread(target=work, args=(p,)) for p in plugins]
    [t.start() for t in threads]
    [t.join() for t in threads]
    view = plugins[0].get_operation(op)
    assert view["status"] == "succeeded"
    assert sorted(world.executor.launches) == sorted({k for k in world.executor.launches})
    assert len(world.executor.launches) == 6
    for p in plugins:
        p.close()


def test_a_check_with_a_key_runs_once_and_a_lost_one_is_unknown(world):
    with closing(world.plugin()) as plugin:
        base = plugin.describe()["source_ref"]
        first = plugin.check([], base_ref=base, idempotency_key="eitl-check")
        assert plugin.check([], base_ref=base, idempotency_key="eitl-check") == first
        with pytest.raises(PluginRefused, match="idempotency_key_reused"):
            plugin.check([{"kind": "rules"}], base_ref=base, idempotency_key="eitl-check")
        # A check whose process ran but whose receipt was never written:
        plugin._db.execute("INSERT INTO check_receipts "
                           "(idempotency_key, request_digest, context, owner, lease_until, status, next_at) "
                           "VALUES ('eitl-lost', ?, '{}', 'dead', '2000', 'unknown', '2000')",
                           (digest({"patches": [], "base_ref": base}),))
        with pytest.raises(PluginRefused, match="unknown_result"):
            plugin.check([], base_ref=base, idempotency_key="eitl-lost")


class LostGrant(RefundsPlugin):
    def grant_full_case(self, case_id, *, actor):
        super().grant_full_case(case_id, actor=actor)
        raise ConnectionResetError("the response never arrived")


def test_a_lost_grant_response_is_unknown_in_the_register_and_not_retried(world):
    ledger = world.register.ledger
    world.plugin_class = LostGrant
    with closing(world.plugin()) as plugin:
        with pytest.raises(LedgerRefused, match="unknown"):
            issue_grant(ledger, lambda: plugin.grant_full_case("case_048", actor="ana"),
                        case_id="case_048", actor="ana", request_id="grant-1")
        with pytest.raises(LedgerRefused, match="already_requested"):
            issue_grant(ledger, lambda: plugin.grant_full_case("case_048", actor="ana"),
                        case_id="case_048", actor="ana", request_id="grant-1")
        assert plugin._db.execute("SELECT count(*) FROM grants").fetchone() == (1,)
    (grant,) = ledger.effects(scope="grant/case_048")
    assert (grant.state, grant.guarantee) == ("unknown", "at_most_once")
    with closing(world.plugin()) as plugin:
        token_hashes = [r[0] for r in plugin._db.execute("SELECT token_hash FROM grants")]
    dump = "\n".join(world.register._db.iterdump())
    assert not any(h in dump for h in token_hashes)
