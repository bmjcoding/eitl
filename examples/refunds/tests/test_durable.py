"""ApprovalRun and NoiseFloor on Temporal, and the effect path's guarantees under
retries, overlapping attempts, duplicate starts, closures and lost answers."""

import asyncio
import random
import uuid
from contextlib import closing

import pytest

pytest.importorskip("temporalio")

from temporalio.client import WorkflowFailureError  # noqa: E402

from durable_support import keep_history, local_env, running  # noqa: E402
from eitl.durable.activities import Activities  # noqa: E402
from eitl.durable.worker import start_approval_run  # noqa: E402
from eitl.durable.workflows import ApprovalRequest  # noqa: E402
from eitl.effects import effect_key  # noqa: E402
from eitl.evaluation import store_patches  # noqa: E402
from flow import GOLDEN, RULING_RULES, create_ruling, make_world, pin  # noqa: E402
from refunds.fake_model import NoisyKeywordModel  # noqa: E402

pytestmark = pytest.mark.temporal


def request_for(world, ruling_id, patches, **over):
    ruling = world.register.get(ruling_id)
    return ApprovalRequest(**{
        "profile": "refunds", "profile_version": 1, "ruling_id": ruling_id,
        "ruling_version": ruling.version, "base_ref": world.base,
        "patch_set_id": store_patches(world.register, patches), "golden_ref": world.base,
        "triggering_case": ruling.content["triggering_case"], "policy_version": "refunds-eval-1",
        **over})


def test_an_approval_run_produces_evidence_the_gate_accepts(tmp_path):
    world = make_world(tmp_path)
    patches = world.patches(RULING_RULES)
    ruling_id = create_ruling(world, patches)
    req = request_for(world, ruling_id, patches)
    activities = Activities(world.root / "register.sqlite3", world.plugin)

    async def main():
        async with await local_env() as env:
            queue = f"q-{uuid.uuid4()}"
            async with running(env.client, activities, queue=queue):
                handle = await start_approval_run(env.client, world.root / "register.sqlite3", req,
                                                  task_queue=queue)
                return await handle.result()

    evaluation = asyncio.run(main())
    reg = world.register
    pin(world, ruling_id, evaluation)
    assert reg.ledger.unsettled(workflow_id=req.workflow_id) == []
    effects = reg.ledger.effects(workflow_id=req.workflow_id)
    assert sorted(e.occurrence for e in effects if e.parent is None) == [
        "check/candidate", "check/reference", "submit/baseline/0", "submit/candidate/0"]
    # Baseline: 4 cases x 3 repeats, proving determinism; candidate: k = 1.
    assert len([e for e in effects if e.parent]) == 4 * 3 + 4
    from test_evidence import clear, sign
    sign(reg, ruling_id, "ana", "author")
    clear(reg, ruling_id)
    sign(reg, ruling_id, "ben", "validator")
    assert reg.get(ruling_id).state == "validated"


def run_with_worker(world, body, *, targets=(), sweep_every=None, env=local_env, plugin=None):
    """Run `body(client, queue)` with a worker for this world on a fresh task queue."""
    activities = Activities(world.root / "register.sqlite3", plugin or world.plugin, targets=targets)

    async def main():
        async with await env() as environment:
            queue = f"q-{uuid.uuid4()}"
            async with running(environment.client, activities, queue=queue,
                               register_path=world.root / "register.sqlite3", sweep_every=sweep_every):
                return await body(environment.client, queue)
    return asyncio.run(main())


def operations(world, kind=None):
    import sqlite3
    db = sqlite3.connect(world.root / "plugin.sqlite3")
    sql = "SELECT count(*) FROM operations" + (" WHERE request LIKE ?" if kind else "")
    return db.execute(sql, (f'%"kind":"{kind}"%',) if kind else ()).fetchone()[0]


def test_duplicate_starts_attach_to_the_open_run_and_a_closed_run_refuses_a_restart(tmp_path):
    from eitl.ledger import LedgerRefused
    world = make_world(tmp_path)
    patches = world.patches(RULING_RULES)
    req = request_for(world, create_ruling(world, patches), patches)
    path = world.root / "register.sqlite3"

    async def body(client, queue):
        handles = await asyncio.gather(*(start_approval_run(client, path, req, task_queue=queue)
                                         for _ in range(4)))
        assert len({h.first_execution_run_id or h.result_run_id for h in handles}) == 1
        result = await handles[0].result()
        with pytest.raises(LedgerRefused, match="already_ran"):  # the register remembers
            await start_approval_run(client, path, req, task_queue=queue)
        from temporalio.exceptions import WorkflowAlreadyStartedError
        from eitl.durable.worker import _start_by_id
        with pytest.raises(WorkflowAlreadyStartedError):  # and so does Temporal, under the same id
            await _start_by_id(client, req.workflow_id, {"workflow": "ApprovalRun", "task_queue": queue,
                                                         "request": req.__dict__})
        return result

    run_with_worker(world, body)
    assert operations(world) == 2  # one baseline, one dry run


class LossySubmit:
    """submit_run whose first response is lost after the plugin accepted it."""

    def __init__(self, plugin):
        from eitl.evaluation import PluginSubmit
        self._inner, self.calls = PluginSubmit(plugin), 0
        self.name, self.receipts = self._inner.name, self._inner.receipts
        self.request_fields, self.result_fields = self._inner.request_fields, self._inner.result_fields

    def perform(self, key, request, register):
        self.calls += 1
        result = self._inner.perform(key, request, register)
        if self.calls == 1:
            raise ConnectionResetError("the completion report was lost")
        return result


def test_a_lost_submission_response_is_retried_under_the_same_key_into_one_operation(tmp_path):
    """EITL-28: lost response plus retry."""
    world = make_world(tmp_path)
    patches = world.patches(RULING_RULES)
    req = request_for(world, create_ruling(world, patches), patches)
    lossy = LossySubmit(world.plugin)

    async def body(client, queue):
        handle = await start_approval_run(client, world.root / "register.sqlite3", req, task_queue=queue)
        return await handle.result()

    run_with_worker(world, body, targets=[lossy])
    assert lossy.calls == 3  # baseline: lost, retried; candidate: once
    assert operations(world, "baseline") == 1 and operations(world, "dry_run") == 1


def probe_run(world, receiver, steps, *, workflow_id=None, sweep_every=None, during=None,
              env=local_env, scope="probe/scope"):
    """Run EffectProbe; returns (result or failure code, workflow id)."""
    from durable_probe import Probe
    from durable_support import start_probe
    workflow_id = workflow_id or f"probe-{uuid.uuid4()}"

    async def body(client, queue):
        handle = await start_probe(client, world.root / "register.sqlite3", Probe(scope, steps),
                                   workflow_id=workflow_id, queue=queue)
        if during:
            await during(client, handle)
        try:
            return await handle.result()
        except WorkflowFailureError as failure:
            return getattr(failure.cause, "message", type(failure.cause).__name__)

    return run_with_worker(world, body, targets=[receiver], sweep_every=sweep_every, env=env), workflow_id


def key_of(workflow_id, activity_id):
    from eitl.effects import effect_key
    return effect_key("default", workflow_id, activity_id)


@pytest.mark.parametrize("receipts", [True, False])
def test_overlapping_attempts_of_one_activity_execute_at_most_once(tmp_path, receipts):
    """EITL-28: the first attempt stalls inside the receiver past its timeout;
    Temporal starts a second while the first is still there (observed, not
    assumed); only then does the first wake up."""
    from durable_probe import Step
    from durable_support import Receiver
    world = make_world(tmp_path)
    receiver = Receiver(tmp_path / "payments.sqlite3", receipts=receipts)
    receiver.paused = 1
    ledger = world.register.ledger
    seen = {}

    async def overlap(client, handle):
        loop = asyncio.get_running_loop()
        seen["first_paused"] = await asyncio.to_thread(receiver.reached.wait, 30)
        assert seen["first_paused"], "the first sender never reached the receiver"
        key, deadline = key_of(handle.id, "pay/1"), loop.time() + 30
        while not (receiver.calls >= 2 if receipts else ledger.effect(key).state == "unknown"):
            assert loop.time() < deadline, "no retry was observed"  # a cleanup bound only
            await asyncio.sleep(0.05)
        seen["first_still_paused_at_retry"] = receiver.waiting == 1
        receiver.gate.set()

    result, wid = probe_run(world, receiver, [Step("pay/1", receiver.name, {"amount": 5, "account": "a1"},
                                                   start_to_close_s=1, attempts=3)], during=overlap)
    assert seen == {"first_paused": True, "first_still_paused_at_retry": True}
    effect = ledger.effect(key_of(wid, "pay/1"))
    if receipts:  # the retry asked the receiver, which remembered: one execution
        assert receiver.calls >= 2 and receiver.executions() == 1
        assert result == [{"ref": receiver.read_back(effect.key)[1]["ref"]}]
        assert effect.state == "succeeded"
        return
    # Without receipts the retry found the key started and never dispatched. The
    # stalled first attempt either acted when released or was cancelled first
    # (whichever won the race): at most one execution, and never a second call.
    assert result == "unknown" and receiver.calls == 1 and receiver.executions() <= 1
    import time
    for _ in range(30):
        if ledger.effect(effect.key).state == "resolved":
            break
        time.sleep(0.1)
    if ledger.effect(effect.key).state == "unknown":
        from eitl.effects import resolve
        if receiver.executions():
            assert resolve(ledger, receiver, effect.key) == "performed"
        else:
            from eitl.ledger import LedgerRefused
            with pytest.raises(LedgerRefused, match="sender_live"):
                resolve(ledger, receiver, effect.key)
    assert [e[0] for e in ledger.effect(effect.key).events][:2] == ["started", "unknown"]


def test_a_changed_request_under_the_same_key_fails_loudly(tmp_path):
    from durable_probe import Step
    from durable_support import Receiver
    world = make_world(tmp_path)
    receiver = Receiver(tmp_path / "payments.sqlite3", receipts=True)
    result, wid = probe_run(world, receiver, [
        Step("pay/1", receiver.name, {"amount": 5, "account": "a1"}),
        Step("pay/1", receiver.name, {"amount": 500, "account": "a1"})])
    assert result == "changed_request"
    assert receiver.executions() == 1
    assert world.register.ledger.effect(key_of(wid, "pay/1")).state == "succeeded"


SWEEP_ALLOWANCE_S = 15  # the sweep runs every 0.5 s here; the rest is scheduling headroom


def test_a_closed_workflow_with_a_lost_completion_becomes_unknown_without_any_restart(tmp_path):
    """R1: the worker stays up; the workflow is terminated while its activity's
    answer is lost. The periodic sweep marks it unknown, and successors block.
    (The sweep's cadence is unit-tested in test_sweep.py.)"""
    from durable_probe import Step
    from durable_support import Receiver
    from eitl.effects import resolve
    from eitl.ledger import LedgerRefused
    world = make_world(tmp_path)
    ledger = world.register.ledger
    receiver = Receiver(tmp_path / "payments.sqlite3", receipts=False)
    receiver.hang_after_commit = True
    seen = {}

    async def terminate_then_watch(client, handle):
        loop = asyncio.get_running_loop()
        seen["ready"] = await asyncio.to_thread(receiver.reached.wait, 30)
        assert seen["ready"], "the activity never reached the receiver"
        await handle.terminate("operator stopped it")
        key, started = key_of(handle.id, "pay/1"), loop.time()
        while ledger.effect(key).state == "started" and loop.time() - started < SWEEP_ALLOWANCE_S:
            await asyncio.sleep(0.1)
        seen["state"], seen["after_s"] = ledger.effect(key).state, loop.time() - started
        with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
            ledger.admit("probe/scope", "a-successor")
        receiver.hang_after_commit = False  # the lost answer may now arrive

    result, wid = probe_run(world, receiver, [Step("pay/1", receiver.name, {"amount": 5, "account": "a1"},
                                                   start_to_close_s=60, attempts=1)],
                            sweep_every=0.5, during=terminate_then_watch)
    assert "terminated" in result and seen["ready"]
    assert seen["state"] == "unknown", f"still {seen['state']} after {seen['after_s']:.1f} s"
    effect = ledger.effect(key_of(wid, "pay/1"))
    assert receiver.executions() == 1
    events = [e[:2] for e in effect.events]
    assert events[:2] == [("started", ""), ("unknown", "its workflow is closed or missing")]
    if len(events) == 2:  # the stalled call was cancelled: the original key's read-back settles it
        assert resolve(ledger, receiver, effect.key) == "performed"
    assert ledger.effect(effect.key).events[-1][:2] == ("resolved", "performed")  # late or read back
    assert len(ledger.effect(effect.key).events) == 3


def test_absence_is_not_proof_while_the_old_sender_may_still_act(tmp_path):
    """R2: the sender pauses before its outbound call and times out. Nobody can
    resolve it as not performed while its credential is live, nothing new can
    dispatch, and when the sender resumes, its original key reconciles."""
    from durable_probe import Step
    from durable_support import Receiver
    from eitl.effects import resolve
    from eitl.ledger import LedgerRefused
    world = make_world(tmp_path)
    receiver = Receiver(tmp_path / "payments.sqlite3", receipts=False)
    receiver.paused = 1
    ledger = world.register.ledger
    seen = {}

    async def while_paused(client, handle):
        key = key_of(handle.id, "pay/1")
        try:
            await handle.result()
        except WorkflowFailureError as failure:
            seen["result"] = failure.cause.message
        assert ledger.effect(key).state == "unknown" and receiver.executions() == 0
        assert receiver.read_back(key) == ("absent", None)  # nothing has happened, yet
        with pytest.raises(LedgerRefused, match="sender_live"):
            resolve(ledger, receiver, key)
        with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
            ledger.admit("probe/scope", "a-successor")
        receiver.gate.set()  # the paused sender wakes and acts on its original key
        for _ in range(100):
            if ledger.effect(key).state == "resolved":
                break
            await asyncio.sleep(0.1)

    _, wid = probe_run(world, receiver, [Step("pay/1", receiver.name, {"amount": 5, "account": "a1"},
                                              start_to_close_s=1, attempts=1)], during=while_paused)
    key = key_of(wid, "pay/1")
    assert seen["result"] == "TimeoutError" or "timed out" in seen["result"].lower()
    assert receiver.executions() == 1 and receiver.calls == 1
    assert [e[0] for e in ledger.effect(key).events] == ["started", "unknown", "resolved"]
    assert ledger.effect(key).events[-1][1] == "performed"
    ledger.admit("probe/scope", "a-successor")


def test_the_noise_floor_flags_the_seeded_nondeterministic_model_and_not_the_deterministic_one(tmp_path):
    from eitl.canonical import digest
    from eitl.durable.worker import start_noise_floor
    from eitl.durable.workflows import NoiseFloorRequest
    # Draws are named by the run's keys, so whether a given seed flips depends on
    # the tree; the first seed (of a few) that flags the criterion is used.
    floors = {}
    for name, seed in (("deterministic", None), *((f"noisy-{n}", n) for n in range(7, 15))):
        if name.startswith("noisy") and "noisy" in floors:
            break
        world = make_world(tmp_path / name, seed=seed)
        with closing(world.plugin()) as plugin:
            described = plugin.describe()
        req = NoiseFloorRequest("refunds", 1, world.base, world.base,
                                digest({"model": described["model"],
                                        "runtime": described["executor"]["runtime"]}), 5)

        async def body(client, queue, world=world, req=req, name=name):
            handle = await start_noise_floor(client, world.root / "register.sqlite3", req, task_queue=queue)
            result = await handle.result()
            await keep_history(handle, f"noise-{name.split('-')[0]}")
            return result
        floor = world.register.record(run_with_worker(world, body), "noise_floor")
        if name == "deterministic" or floor["criteria"]["decision"]["unstable"]:
            floors[name.split("-")[0]] = floor
    assert not any(c["unstable"] for c in floors["deterministic"]["criteria"].values())
    assert floors["noisy"]["criteria"]["decision"]["unstable"] is True
    assert floors["noisy"]["k"] == 5

    # An approval run on the noisy target: three repeats can't prove determinism, so
    # undecided cases are extended to k = 5 and then 10, and the floor is pinned.
    # Each attempt's draw is named by its submission's key, so the draws are
    # arranged, not left to chance: the ruling is one whose baseline flips some
    # golden case in some but not all of its three repeats (each flip changes that
    # case's decision), so no pair can classify at k = 3 and the run must extend.
    def mixed(key):
        return any(len({random.Random(f"{key}/{case}/{n}").randrange(100) < NoisyKeywordModel.FLIP_PERCENT
                        for n in range(3)}) > 1 for case in GOLDEN)
    patches = world.patches(RULING_RULES)
    for _ in range(20):
        ruling_id = create_ruling(world, patches)
        req = request_for(world, ruling_id, patches)
        if mixed(key := effect_key("default", req.workflow_id, "submit/baseline/0")):
            break
    else:
        raise AssertionError("no ruling with mixed baseline draws among 20")

    async def approve(client, queue):
        handle = await start_approval_run(client, world.root / "register.sqlite3", req, task_queue=queue)
        return await handle.result()
    evaluation = world.register.record(run_with_worker(world, approve), "evaluation")
    assert evaluation["noise_floor_id"] == floors["noisy"]["id"]
    assert key in world.register.record(evaluation["baseline_id"], "baseline")["source_effects"]  # as arranged
    candidate = world.register.record(evaluation["candidate_evidence_id"], "candidate")
    per_case = {}
    for attempt in candidate["attempts"]:
        per_case[attempt["case_id"]] = per_case.get(attempt["case_id"], 0) + 1
    assert len(candidate["operation_record_ids"]) >= 2 and max(per_case.values()) >= 5
    assert all(n in (3, 5, 10) for n in per_case.values())
    pin(world, ruling_id, evaluation["id"])
    from eitl.evidence import EvidenceGate
    result = EvidenceGate().evaluate("validate", world.register.subject(ruling_id).manifest, world.register)
    assert not result.passed
    assert any("unstable at the noise floor" in r or "regresses" in r or "undecided" in r
               for r in result.reasons)


def test_a_long_retry_backoff_under_time_skipping_still_executes_once(tmp_path):
    from durable_probe import Step
    from durable_support import Receiver, time_skipping_env
    world = make_world(tmp_path)
    receiver = Receiver(tmp_path / "payments.sqlite3", receipts=True)
    receiver.lost = 1
    result, wid = probe_run(world, receiver, [Step("pay/1", receiver.name, {"amount": 5, "account": "a1"},
                                                   attempts=2, backoff_s=3600)], env=time_skipping_env)
    assert receiver.executions() == 1 and receiver.calls == 2
    assert result == [{"ref": receiver.read_back(key_of(wid, "pay/1"))[1]["ref"]}]


def test_a_second_request_for_a_scope_waits_for_the_first_to_close_and_settle(tmp_path):
    """Two different requests for one ruling, queued before any worker runs: the
    second is refused while the first holds the scope. After the first closes with
    an unknown effect, the second is still refused."""
    from eitl.ledger import LedgerRefused
    from refunds.plugin import RefundsPlugin
    world = make_world(tmp_path)
    patches = world.patches(RULING_RULES)
    first = request_for(world, create_ruling(world, patches), patches)
    second = ApprovalRequest(**{**first.__dict__, "tier": "cached"})
    path = world.root / "register.sqlite3"

    class TransportFault(RefundsPlugin):
        def check(self, *args, **kwargs):
            raise ConnectionResetError("ambiguous check transport")

    async def body(client, queue):
        handle = await start_approval_run(client, path, first, task_queue="nobody-" + queue)
        with pytest.raises(LedgerRefused, match="scope_reserved"):
            await start_approval_run(client, path, second, task_queue=queue)
        world.plugin_class = TransportFault
        async with running(client, Activities(path, world.plugin), queue="nobody-" + queue):
            with pytest.raises(WorkflowFailureError):
                await handle.result()
        world.plugin_class = RefundsPlugin
        assert [e.state for e in world.register.ledger.unsettled(workflow_id=first.workflow_id)] == ["unknown"]
        with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
            await start_approval_run(client, path, second, task_queue=queue)
        assert world.register.ledger.effects(workflow_id=second.workflow_id) == []

    run_with_worker(world, body)


def test_a_start_delayed_after_its_reservation_is_attached_to_never_lost(tmp_path):
    """The first start reserves the scope, then its start call stalls. A duplicate
    start (which sweeps first) finds no workflow; it starts or attaches to the one
    execution under the same id, never releases the reservation as if it had run.
    The stalled start then attaches too, and the request runs once, normally."""
    from eitl.ledger import LedgerRefused
    world = make_world(tmp_path)
    patches = world.patches(RULING_RULES)
    req = request_for(world, create_ruling(world, patches), patches)
    path = world.root / "register.sqlite3"

    async def body(client, queue):
        entered, release = asyncio.Event(), asyncio.Event()

        class Stalled:
            def get_workflow_handle(self, *args, **kwargs):
                return client.get_workflow_handle(*args, **kwargs)

            async def start_workflow(self, *args, **kwargs):
                entered.set()
                await release.wait()
                return await client.start_workflow(*args, **kwargs)

        first = asyncio.create_task(start_approval_run(Stalled(), path, req, task_queue=queue))
        await entered.wait()
        duplicate = await start_approval_run(client, path, req, task_queue=queue)
        assert world.register.ledger.reserved() == [(req.scope, req.workflow_id)]
        release.set()
        handle = await first
        assert handle.id == duplicate.id == req.workflow_id
        evaluation = await handle.result()
        assert await duplicate.result() == evaluation
        with pytest.raises(LedgerRefused, match="already_ran"):  # released only once seen closed
            await start_approval_run(client, path, req, task_queue=queue)
        return evaluation

    assert run_with_worker(world, body).startswith("sha256:")
    assert world.register.ledger.unsettled(workflow_id=req.workflow_id) == []
