"""Shipping on Temporal: the cutoff Schedule firing on the full dev server, the
release candidate it starts, an engineering patch's full run, the Expedite and
Deploy workflows, and an unknown deploy blocking the next."""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest

pytest.importorskip("temporalio")

from temporalio.client import (  # noqa: E402
    ScheduleCalendarSpec,
    ScheduleRange,
    ScheduleSpec,
    WorkflowExecutionStatus,
)
from temporalio.service import RPCError  # noqa: E402

import threading  # noqa: E402

from temporalio import activity  # noqa: E402

from durable_support import keep_history, local_env, running  # noqa: E402
from eitl.seals import DEVELOPMENT_SEAL

from eitl.deploy import CoordinatorDeploy  # noqa: E402
from eitl.durable.activities import Activities  # noqa: E402
from eitl.durable.worker import (  # noqa: E402
    reconcile,
    schedule_cutoff,
    schedule_staleness,
    start_deploy,
    start_engineering_run,
    start_expedite,
    start_release_candidate,
)
from eitl.durable.workflows import (  # noqa: E402
    CutoffRequest,
    DeployRequest,
    EngineeringRequest,
    ExpediteRequest,
    ReleaseRequest,
    StalenessRequest,
)
from eitl.evaluation import store_patches  # noqa: E402
from eitl.evidence import EvidenceGate  # noqa: E402
from eitl.identity import DEVELOPMENT_SIGNING  # noqa: E402
from eitl.ledger import LedgerRefused  # noqa: E402
from eitl.release import MAIN, branch, pull, settle  # noqa: E402
from flow import IDENTITIES, RULING_RULES, make_world  # noqa: E402
from shipping import Shop  # noqa: E402
from test_engineering import opened, swap  # noqa: E402
from test_evidence import clear, evaluated, sign  # noqa: E402
from test_expedite import LOOSE, expedited  # noqa: E402

pytestmark = pytest.mark.temporal


def boring(history: str, world) -> list[str]:
    """What a history must never hold: machine paths, the host, stack frames, case
    values, or a ruling's statement (it lives in the register and the commits)."""
    import os
    import socket
    from flow import STATEMENT
    markers = [str(world.root), os.getcwd(), socket.gethostname(), 'File "', "Traceback", "Test Customer",
               "example.test", "acct_", STATEMENT]
    return [m for m in markers if m in history]


def activities(shop, client, queue):
    return Activities(shop.world.root / "register.sqlite3", shop.world.plugin, identities=IDENTITIES,
                      gates=EvidenceGate(), repo=shop.repo, coordinator=shop.coordinator, client=client,
                      task_queue=queue, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True)  # as the world's register signs


async def finished(client, workflow_id, seconds=60, *, only_prefix=False):
    """The result of a workflow some other workflow (or a Schedule, which suffixes
    the id with its time) starts, once it exists."""
    deadline = asyncio.get_running_loop().time() + seconds
    while True:
        if only_prefix:
            async for found in client.list_workflows(f"WorkflowId STARTS_WITH '{workflow_id}'"):
                return await client.get_workflow_handle(found.id).result()
        else:
            try:
                return await client.get_workflow_handle(workflow_id).result()
            except RPCError:
                pass
        assert asyncio.get_running_loop().time() < deadline, f"{workflow_id} never started"
        await asyncio.sleep(0.2)


def test_the_cutoff_schedule_fires_and_builds_the_weeks_release_candidate(tmp_path):
    world = make_world(tmp_path)
    shop, reg = Shop(world, workers=()), world.register
    ruling_id, _ = evaluated(world, RULING_RULES)
    sign(reg, ruling_id, "ana", "author")
    clear(reg, ruling_id)
    sign(reg, ruling_id, "ben", "validator")

    async def main():
        async with await local_env() as env:
            client, queue = env.client, f"q-{uuid.uuid4()}"
            async with running(client, activities(shop, client, queue), queue=queue):
                at = datetime.now(UTC) + timedelta(seconds=3)  # the cutoff, a moment from now
                year, week, _ = at.isocalendar()
                period = f"{year}-W{week:02d}"
                schedule = await schedule_cutoff(client, CutoffRequest("refunds", 1), ScheduleSpec(calendars=[
                    ScheduleCalendarSpec(second=[ScheduleRange(at.second)], minute=[ScheduleRange(at.minute)],
                                         hour=[ScheduleRange(at.hour)])]), task_queue=queue)
                try:
                    run_id = await finished(client, f"eitl/release/refunds/{period}")
                    await schedule.trigger()  # a second firing in the same week attaches, never rebuilds
                    await asyncio.sleep(2)
                    described = await schedule.describe()
                    assert described.info.num_actions >= 2
                    history = await keep_history(client.get_workflow_handle(f"eitl/release/refunds/{period}"),
                                                 "release-succeeded")
                    return period, run_id, history
                finally:
                    await schedule.delete()

    period, run_id, history = asyncio.run(main())
    assert boring(history, world) == []
    rc = reg.release_candidate("refunds", period)
    assert rc.included == (ruling_id,) and len(reg._events("refunds", period)) == 1
    assert shop.repo.ref(branch("refunds", period)) == rc.head["commit"]
    pr = shop.repo.ref(pull("refunds", period))
    assert shop.repo.parent(pr) == rc.head["commit"] and ruling_id in shop.repo.message(pr)
    run = reg.latest_release_run("refunds", period)
    assert run["id"] == run_id and run["head"] == {k: rc.head[k] for k in ("commit", "ref")}
    shop.review(period)
    shop.merge(period)
    assert reg.get(ruling_id).state == "merged" and shop.repo.ref(MAIN) == rc.head["commit"]


def test_an_engineering_patchs_full_run_is_an_engineering_run_workflow(tmp_path):
    world = make_world(tmp_path)
    shop, reg = Shop(world, workers=()), world.register
    patch_id = opened(shop, swap(world))
    patch = reg.record(patch_id, "engineering_patch")
    request = EngineeringRequest("refunds", 1, patch_id, reg.release_base("refunds")["ref"],
                                 store_patches(reg, patch["patches"]))

    async def main():
        async with await local_env() as env:
            client, queue = env.client, f"q-{uuid.uuid4()}"
            async with running(client, activities(shop, client, queue), queue=queue):
                with pytest.raises(ValueError, match="engineering patch"):  # a patch set that isn't the patch's
                    await start_engineering_run(client, world.root / "register.sqlite3", EngineeringRequest(
                        "refunds", 1, patch_id, request.base_ref, store_patches(reg, [])), task_queue=queue)
                handle = await start_engineering_run(client, world.root / "register.sqlite3", request,
                                                     task_queue=queue)
                return await handle.result(), await keep_history(handle, "engineering-succeeded")

    run_id, history = asyncio.run(main())
    assert boring(history, world) == [] and patch["summary"] not in history
    assert "not as described" not in history  # the patch's code stays in the register
    moved = reg.engineering_moves(run_id)
    assert [m["case_id"] for m in moved] == ["case_048", "case_049"]
    for move in moved:
        reg.sign_off_move(run_id, move["case_id"], move_id=move["id"], actor="lee", request_id=str(uuid.uuid4()))
    assert reg.queue_engineering_patch(patch_id, run_id=run_id, actor="eng",
                                       request_id=str(uuid.uuid4()))["status"] == "queued"


def test_an_expedited_ruling_ships_alone_through_the_expedite_workflow(tmp_path):
    world = make_world(tmp_path, tripwire_pct=LOOSE)
    shop, reg = Shop(world, workers=()), world.register
    ruling_id, _ = evaluated(world, RULING_RULES)
    expedited(reg, ruling_id)
    request = ExpediteRequest("refunds", ruling_id, reg.get(ruling_id).subject_id)

    async def main():
        async with await local_env() as env:
            client, queue = env.client, f"q-{uuid.uuid4()}"
            async with running(client, activities(shop, client, queue), queue=queue):
                handle = await start_expedite(client, world.root / "register.sqlite3", request, task_queue=queue)
                return await handle.result(), await keep_history(handle, "expedite-merged")

    outcome, history = asyncio.run(main())
    assert outcome == "merged" and boring(history, world) == []
    head = reg.main_head("refunds")
    assert reg.get(ruling_id).state == "merged" and shop.repo.ref(MAIN) == head["commit"]
    assert shop.coordinator.active("refunds")["build"] == head["commit"]


def test_an_unknown_deploy_blocks_the_next_until_the_coordinators_receipt_is_read_back(tmp_path):
    world = make_world(tmp_path)
    shop, reg = Shop(world, workers=()), world.register
    coordinator, path = shop.coordinator, world.root / "register.sqlite3"
    coordinator.add_worker("refunds", "w1")
    held = coordinator.begin_run("refunds", "w1")  # work in flight: the drain waits
    main = shop.repo.ref(MAIN)
    first = DeployRequest("refunds", main, "1" * 40, world.base, "first")
    second = DeployRequest("refunds", main, "2" * 40, world.base, "second")

    async def main_():
        async with await local_env() as env:
            client, queue = env.client, f"q-{uuid.uuid4()}"
            async with running(client, activities(shop, client, queue), queue=queue):
                handle = await start_deploy(client, path, first, task_queue=queue)
                while coordinator.active("refunds")["held_by"] is None:
                    await asyncio.sleep(0.05)
                await handle.terminate("the caller is gone")  # mid-drain
                assert (await handle.describe()).status == WorkflowExecutionStatus.TERMINATED
                await reconcile(client, path)  # the sweep: started, workflow closed: unknown
                with pytest.raises(LedgerRefused):  # the next deploy waits on it
                    await start_deploy(client, path, second, task_queue=queue)
                with pytest.raises(LedgerRefused):  # and so does an expedited one
                    await start_expedite(client, path, ExpediteRequest(
                        "refunds", "rul_" + "0" * 26, "sha256:" + "0" * 64), task_queue=queue)
                (effect,) = [e for e in reg.ledger.effects() if e.target == CoordinatorDeploy.name]
                assert effect.state == "unknown"
                with pytest.raises(LedgerRefused):  # still draining at the coordinator: it can't tell
                    settle(reg, CoordinatorDeploy(coordinator), effect.key)
                # The work in flight finishes on its own build. The same command, run to
                # completion (by the old sender, still alive, or by an operator), switches
                # once; its late answer or its receipt reconciles the unknown.
                coordinator.end_run(held["run"])
                coordinator.deploy(effect.key, effect.request, heartbeat=lambda: coordinator.report("w1"))
                if reg.ledger.effect(effect.key).state == "unknown":
                    assert settle(reg, CoordinatorDeploy(coordinator), effect.key) == "performed"
                assert reg.ledger.effect(effect.key).events[-1][:2] == ("resolved", "performed")
                assert coordinator.active("refunds")["build"] == "1" * 40
                await reconcile(client, path)  # releases the closed, settled request
                coordinator.report("w1")
                nxt = DeployRequest("refunds", "1" * 40, "2" * 40, world.base, "second")
                handle = await start_deploy(client, path, nxt, task_queue=queue)
                return await handle.result(), await keep_history(handle, "deploy-switched")

    outcome, history = asyncio.run(main_())
    assert outcome["status"] in ("switched", "blocked") and boring(history, world) == []



def soon() -> tuple[datetime, ScheduleSpec]:
    at = datetime.now(UTC) + timedelta(seconds=3)
    return at, ScheduleSpec(calendars=[ScheduleCalendarSpec(
        second=[ScheduleRange(at.second)], minute=[ScheduleRange(at.minute)], hour=[ScheduleRange(at.hour)])])


class PausedMove(Activities):
    """Holds the release's branch move at the activity's entry until released."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.entered, self.go = threading.Event(), threading.Event()

    @activity.defn(name="move_ref")
    def move_ref(self, a):
        if a["ref"] == "branch":
            self.entered.set()
            assert self.go.wait(20)
        return super().move_ref(a)


def test_a_delayed_branch_move_never_restores_a_dropped_commit(tmp_path):
    """The move carries the register's decision as it is when the move is
    reserved, not as it was when the workflow built the candidate."""
    from test_release import validated_ruling
    world = make_world(tmp_path)
    shop = Shop(world, workers=())
    ruling_id = validated_ruling(shop)

    async def main():
        async with await local_env() as env:
            client, queue = env.client, f"q-{uuid.uuid4()}"
            acts = PausedMove(world.root / "register.sqlite3", world.plugin, identities=IDENTITIES,
                              gates=EvidenceGate(), repo=shop.repo, coordinator=shop.coordinator,
                              signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True)
            async with running(client, acts, queue=queue):
                handle = await start_release_candidate(client, world.root / "register.sqlite3",
                                                       ReleaseRequest("refunds", 1, "2026-W45"), task_queue=queue)
                assert await asyncio.to_thread(acts.entered.wait, 20)
                built = shop.reg.release_candidate("refunds", "2026-W45")
                dropped = shop.drop(ruling_id)
                acts.go.set()
                await handle.result()
                return built, dropped

    built, dropped = asyncio.run(main())
    assert shop.reg.get(ruling_id).state == "draft"
    assert shop.repo.ref(branch("refunds", "2026-W45")) == dropped.head["commit"] != built.head["commit"]


class LostComplete(Activities):
    """The completion commits; only its answer is lost, once."""

    calls = 0

    @activity.defn(name="expedite_complete")
    def expedite_complete(self, a):
        result = super().expedite_complete(a)
        LostComplete.calls += 1
        if LostComplete.calls == 1:
            raise ConnectionResetError("the completion's answer was lost")
        return result


def test_a_lost_expedite_completion_is_retried_from_its_receipt(tmp_path):
    world = make_world(tmp_path, tripwire_pct=LOOSE)
    shop = Shop(world, workers=())
    ruling_id, _ = evaluated(world, RULING_RULES)
    expedited(shop.reg, ruling_id)
    request = ExpediteRequest("refunds", ruling_id, shop.reg.get(ruling_id).subject_id)

    async def main():
        async with await local_env() as env:
            client, queue = env.client, f"q-{uuid.uuid4()}"
            acts = LostComplete(world.root / "register.sqlite3", world.plugin, identities=IDENTITIES,
                                gates=EvidenceGate(), repo=shop.repo, coordinator=shop.coordinator,
                                signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True)
            async with running(client, acts, queue=queue):
                handle = await start_expedite(client, world.root / "register.sqlite3", request, task_queue=queue)
                return await handle.result()

    assert asyncio.run(main()) == "merged" and LostComplete.calls == 2
    head = shop.reg.main_head("refunds")
    assert shop.repo.ref(MAIN) == head["commit"] == shop.coordinator.active("refunds")["build"]


def test_the_monthly_staleness_queue_is_delivered_by_a_schedule(tmp_path):
    world = make_world(tmp_path, old_stamps=("case_049",))
    shop = Shop(world, workers=())

    async def main():
        async with await local_env() as env:
            client, queue = env.client, f"q-{uuid.uuid4()}"
            async with running(client, activities(shop, client, queue), queue=queue):
                _, spec = soon()
                schedule = await schedule_staleness(client, StalenessRequest("refunds"), spec, task_queue=queue)
                try:
                    delivered = await finished(client, "eitl/staleness/refunds", only_prefix=True)
                    await schedule.trigger()  # a second firing in the same month delivers nothing new
                    await asyncio.sleep(2)
                    return delivered
                finally:
                    await schedule.delete()

    assert asyncio.run(main()) == 1
    queue = shop.reg.staleness_queue("refunds")
    assert queue["cases"] == ["case_049"] and queue["month"] == datetime.now(UTC).strftime("%Y-%m")
    assert len(shop.reg._db.execute("SELECT id FROM records WHERE kind = 'staleness_queue'").fetchall()) == 1


def test_the_sweep_reconciles_ref_moves_through_their_effects_never_by_starting_them(tmp_path):
    """A ref move's reservation isn't Temporal work: the sweep never tries to start
    it. An abandoned reservation is released after a move's deadline; a sender
    killed after its claim and before git becomes unknown, settles not_performed
    once its move lock is free, and its scope is released."""
    import multiprocessing
    from eitl.release import GitRef, settle
    from shipping import paused_sender
    world = make_world(tmp_path)
    shop = Shop(world, workers=())
    reg, path = shop.reg, world.root / "register.sqlite3"
    ref = branch("refunds", "2026-W45")
    reg.build_release_candidate("refunds", "2026-W45", actor="bot")  # empty: the branch goes to main

    async def main():
        async with await local_env() as env:
            plan = reg.ref_move("refunds", ref)  # its sender died before claiming anything
            assert await reconcile(env.client, path) == []  # no start, no error
            assert ("git/refunds/" + ref, plan["workflow_id"]) in reg.ledger.reserved()  # still fresh
            await reconcile(env.client, path, now=datetime.now(UTC) + timedelta(minutes=2))
            assert not reg.ledger.reserved()

            spawn = multiprocessing.get_context("spawn")
            reached, go = spawn.Event(), spawn.Event()
            sender = spawn.Process(target=paused_sender, args=(path, shop.repo.path, ref, reached, go))
            sender.start()
            assert await asyncio.to_thread(reached.wait, 60)
            sender.kill()
            sender.join(10)
            marked = await reconcile(env.client, path, now=datetime.now(UTC) + timedelta(minutes=2))
            (effect,) = [e for e in reg.ledger.effects() if e.target == GitRef.name]
            assert marked == [effect.key] and reg.ledger.effect(effect.key).state == "unknown"
            assert settle(reg, GitRef(shop.repo, reg.ledger), effect.key) == "not_performed"
            await reconcile(env.client, path)
            assert not reg.ledger.reserved()
            shop.move(ref)  # a new attempt lands
            assert shop.repo.ref(ref) == shop.repo.ref(MAIN)
    asyncio.run(main())
