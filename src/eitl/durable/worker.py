"""The worker, the reconcile sweep, and starting workflows.

The sweep marks `unknown` every started effect nobody alive can still finish:
its deadline has passed, its workflow is closed or missing, or its activity is
no longer pending. Missing or expired history never proves an effect didn't
happen. Planned attempts are brought up to date from the plugin's durable
receipts, whether or not anything is driving them, and an attempt still
started when its workflow has closed is unknown too. After all of that is
committed, the periodic sweep reads back a bounded number of lost attempts'
executor receipts (a late result resolves an unknown; a contained one stops
blocking successors). A grant's issuance past
its deadline is unknown. A closed request whose effects have all settled
releases its scope. The sweep runs at worker start, every SWEEP_EVERY seconds
under supervision (a worker whose sweep keeps failing stops, so whatever
supervises it restarts it), and before every start.

Starting a workflow: the request is checked field by field (ids, digests,
enums) and against the register before anything reaches Temporal. The scope is
then reserved for this logical request in the register, with what it takes to
start it, so a different request in the same scope is refused until this one
was seen closed with everything settled; the same request attaches. A start
that never arrived is retried under the same id by the next sweep or duplicate,
never released as if it had run. Every dispatch checks the reservation again.
"""

import asyncio
import json
import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict
from functools import partial
from datetime import datetime

from temporalio.client import (
    Client,
    Schedule,
    ScheduleActionStartWorkflow,
    ScheduleCalendarSpec,
    ScheduleRange,
    ScheduleHandle,
    ScheduleSpec,
    WorkflowExecutionStatus,
    WorkflowHandle,
)
from temporalio.common import WorkflowIDConflictPolicy, WorkflowIDReusePolicy
from temporalio.service import RPCError, RPCStatusCode
from temporalio.worker import Worker

from eitl.effects import DIGEST, ID, NAME, OUTSIDE_TEMPORAL, dto, reconcile_attempts
from eitl.evaluation import PluginCheck, PluginSubmit
from eitl.evidence import record
from eitl.gates import NoEvidence
from eitl.identity import LocalIdentities
from eitl.ids import timestamp, utc_now
from eitl.register import Register, open_ledger
from eitl.release import MOVE_DEADLINE

from . import IDENTITY
from .activities import Activities
from .workflows import (
    TASK_QUEUE,
    ApprovalRequest,
    ApprovalRun,
    Cutoff,
    CutoffRequest,
    Deploy,
    DeployRequest,
    EngineeringRequest,
    EngineeringRun,
    Expedite,
    ExpediteRequest,
    NoiseFloor,
    NoiseFloorRequest,
    ReleaseCandidate,
    ReleaseRequest,
    StalenessQueue,
    StalenessRequest,
)

log = logging.getLogger("eitl.durable")
SWEEP_EVERY = 60.0
SWEEP_FAILURES = 3  # consecutive failed sweeps before the worker stops
# Per sweep, at most this many lost attempts have their receipts read back, and
# none is begun after this many seconds (each read has its own short deadline).
RECOVER_PER_SWEEP, RECOVER_BUDGET_S = 8, 30.0
VERSION = r"[a-z0-9][a-z0-9._-]{0,63}"
PERIOD = r"\d{4}-W(0[1-9]|[1-4]\d|5[0-3])"
SHA = r"[0-9a-f]{40}"
SHAPES = {
    ApprovalRequest: {"profile": NAME, "profile_version": int, "ruling_id": ID, "ruling_version": int,
                      "base_ref": DIGEST, "patch_set_id": DIGEST, "golden_ref": DIGEST,
                      "triggering_case": NAME, "policy_version": VERSION, "tier": "full|cached"},
    NoiseFloorRequest: {"profile": NAME, "profile_version": int, "base_ref": DIGEST,
                        "golden_ref": DIGEST, "reference": DIGEST, "k": int},
    ReleaseRequest: {"profile": NAME, "profile_version": int, "period": PERIOD, "head": f"({SHA})?"},
    EngineeringRequest: {"profile": NAME, "profile_version": int, "patch_id": DIGEST, "base_ref": DIGEST,
                         "patch_set_id": DIGEST},
    DeployRequest: {"profile": NAME, "from_build": SHA, "to_build": SHA, "ruleset": DIGEST, "command": NAME},
    ExpediteRequest: {"profile": NAME, "ruling_id": ID, "subject_id": DIGEST},
}
WORKFLOWS = [ApprovalRun, NoiseFloor, ReleaseCandidate, EngineeringRun, Deploy, Expedite, Cutoff, StalenessQueue]


class SweepFailed(Exception):
    pass


async def _status(client: Client, workflow_id: str) -> str:
    """'running', 'closed' (seen closed), or 'missing' (not found: maybe not
    started yet, maybe gone; it proves nothing either way)."""
    try:
        described = await client.get_workflow_handle(workflow_id).describe()
    except RPCError as err:
        if err.status != RPCStatusCode.NOT_FOUND:
            raise
        return "missing"
    return "running" if described.status == WorkflowExecutionStatus.RUNNING else "closed"


async def _start_by_id(client: Client, workflow_id: str, intent: dict):
    """Start, or attach to, the request's one execution under its own id."""
    return await client.start_workflow(
        intent["workflow"], intent["request"], id=workflow_id, task_queue=intent["task_queue"],
        id_conflict_policy=WorkflowIDConflictPolicy.USE_EXISTING,
        id_reuse_policy=WorkflowIDReusePolicy.REJECT_DUPLICATE)


def _operation_id(effect) -> str | None:
    for event, _code, ref in reversed(effect.events):
        if event in ("succeeded", "resolved") and ref:
            try:
                return json.loads(ref).get("operation_id")
            except (ValueError, AttributeError):
                return None
    return None


async def reconcile(client: Client, register_path, plugin: Callable | None = None, *,
                    now: datetime | None = None, recover: bool = True) -> list[str]:
    """One sweep. Returns the keys it marked unknown.

    Everything local is done and committed first: unknowns marked, planned
    attempts reconciled from the plugin's stored receipts, reservations
    released or restarted. Only then, with `recover` (the periodic sweep), does
    it read executor receipts back, bounded (RECOVER_PER_SWEEP attempts and
    RECOVER_BUDGET_S, each read with a short deadline, longest-waiting first),
    so a slow runner never holds up the sweep's safety bookkeeping. Admission
    and worker start pass recover=False: no historical receipt scan."""
    moment = timestamp(now or utc_now())
    owner = ThreadPoolExecutor(1, thread_name_prefix="eitl-sweep-owner")
    async def owned(fn, *args, **kwargs):
        return await asyncio.get_running_loop().run_in_executor(owner, partial(fn, *args, **kwargs))
    ledger = await owned(open_ledger, register_path, check_same_thread=True)
    try:
        effects = await owned(ledger.effects)
        by_key = {e.key: e for e in effects}
        dead, statuses = [], {}

        async def status(workflow_id):
            if workflow_id not in statuses:
                statuses[workflow_id] = await _status(client, workflow_id)
            return statuses[workflow_id]

        async def is_closed(workflow_id):
            """No live run: started effects of it are unknown, never assumed not done."""
            return await status(workflow_id) != "running"

        for e in effects:
            if e.state != "started" or e.parent is not None:
                continue
            if e.deadline and e.deadline < moment:
                dead.append((e.key, "past its deadline"))
            elif e.workflow_id.startswith(OUTSIDE_TEMPORAL):
                continue  # a person's request: only its deadline makes it unknown
            elif await is_closed(e.workflow_id):
                dead.append((e.key, "its workflow is closed or missing"))
            else:
                described = await client.get_workflow_handle(e.workflow_id).describe()
                if e.occurrence not in {p.activity_id for p in described.raw_description.pending_activities}:
                    dead.append((e.key, "its activity is no longer pending"))

        # Planned attempts: from the plugin's receipts, then unknown if still
        # claimed when their workflow has closed. Unstarted intents keep blocking.
        recoverable = []
        for parent in sorted({e.parent for e in effects if e.parent and not e.settled}):
            submitted = by_key[parent]
            operation = _operation_id(submitted)
            if (not operation and plugin and submitted.target == PluginSubmit.name and submitted.request
                    and submitted.state in ("started", "unknown")
                    and await is_closed(submitted.workflow_id)):
                # Its answer was lost: ask the receiver again, under the same key.
                operation = await owned(PluginSubmit(plugin).recover, ledger, submitted)
            if plugin and operation:
                def from_receipts(operation=operation, parent=parent):
                    with closing(plugin()) as p:  # the plugin's own store only
                        reconcile_attempts(ledger, parent, p.get_operation(operation))
                await owned(from_receipts)
                recoverable.append((parent, operation))
            if await is_closed(submitted.workflow_id):
                for child in await owned(ledger.effects, workflow_id=submitted.workflow_id):
                    if child.parent == parent and child.state == "started":
                        dead.append((child.key, "claimed, no receipt, and its workflow is closed"))

        marked = await owned(
            lambda: [key for key, reason in dead if ledger.mark_unknown(key, reason)])
        # Reservations: released only once seen closed and settled. A request whose
        # workflow can't be found is started (or attached to) under its own id.
        for _scope, workflow_id in await owned(ledger.reserved):
            if workflow_id.startswith(OUTSIDE_TEMPORAL):
                # Not Temporal work (a person's request, or a ref move): never started by
                # id, reconciled through its effects only. Released once everything it did
                # has settled, or, if it never claimed anything, once its intent is older
                # than a move's deadline (a sender that late would be refused at its claim).
                await owned(ledger.release_settled, workflow_id,
                                        timestamp((now or utc_now()) - MOVE_DEADLINE))
                continue
            found = await status(workflow_id)
            if found == "closed":
                await owned(ledger.release, workflow_id)
            elif found == "missing" and (intent := await owned(ledger.start_intent, workflow_id)):
                await _start_by_id(client, workflow_id, intent)
        # Last, and bounded: lost attempt results read back from executor receipts
        # (a late result resolves an unknown; a contained one stops blocking).
        checks = [e for e in effects if e.target == PluginCheck.name and e.request
                  and e.state in ("started", "unknown")]
        if recover and plugin and (recoverable or checks):
            def from_executor():
                with closing(plugin()) as p:
                    if read_back := getattr(p, "recover_receipts", None):
                        read_back(*sorted({op for _, op in recoverable}),
                                  check_keys=tuple(e.key for e in checks), limit=RECOVER_PER_SWEEP,
                                  budget_s=RECOVER_BUDGET_S)
                    elif read_back := getattr(p, "recover_attempts", None):
                        read_back(*sorted({op for _, op in recoverable}), limit=RECOVER_PER_SWEEP,
                                  budget_s=RECOVER_BUDGET_S)
                    for parent, operation in recoverable:
                        reconcile_attempts(ledger, parent, p.get_operation(operation))
                with closing(Register(register_path, identities=LocalIdentities({}), gates=NoEvidence())) as reg:
                    for check in checks:
                        PluginCheck(plugin).recover(reg, check)
            await owned(from_executor)
        return marked
    finally:
        await owned(ledger.close)
        owner.shutdown(wait=True)


async def sweep_forever(client: Client, register_path, plugin: Callable | None = None, *,
                        every: float = SWEEP_EVERY) -> None:
    """The periodic sweep. A transient failure is retried at the next interval;
    SWEEP_FAILURES in a row raise SweepFailed, which stops the worker."""
    failures = 0
    while True:
        await asyncio.sleep(every)
        try:
            await reconcile(client, register_path, plugin)
            failures = 0
        except Exception as exc:  # noqa: BLE001 - counted, logged, and bounded
            failures += 1
            log.warning("reconcile sweep failed (%d in a row): %s", failures, type(exc).__name__)
            if failures >= SWEEP_FAILURES:
                raise SweepFailed(f"{failures} sweeps in a row failed") from None


def worker(client: Client, activities: Activities, *, task_queue: str = TASK_QUEUE,
           max_concurrent: int = 8, identity: str = IDENTITY) -> Worker:
    return Worker(client, task_queue=task_queue, workflows=WORKFLOWS,
                  activities=activities.all(),
                  activity_executor=ThreadPoolExecutor(max_workers=max_concurrent),
                  max_concurrent_activities=max_concurrent, identity=identity,
                  graceful_shutdown_timeout=__import__("datetime").timedelta(seconds=10))


async def run_worker(client: Client, activities: Activities, register_path, *,
                     plugin: Callable | None = None, task_queue: str = TASK_QUEUE,
                     sweep_every: float = SWEEP_EVERY) -> None:
    """Sweep, then serve until the sweep fails for good (or the task is cancelled).
    The first sweep is local only; receipts are read back by the periodic one."""
    await reconcile(client, register_path, plugin, recover=False)
    async with worker(client, activities, task_queue=task_queue):
        await sweep_forever(client, register_path, plugin, every=sweep_every)


def check_request(request, register_path) -> None:
    """Every field has its shape, an approval request matches its ruling, and an
    engineering run's patch set is exactly its patch's."""
    dto(asdict(request), SHAPES[type(request)])
    if not isinstance(request, ApprovalRequest | EngineeringRequest):
        return
    reg = Register(register_path, identities=LocalIdentities({}), gates=NoEvidence())
    try:
        if isinstance(request, EngineeringRequest):
            patch = reg.record(request.patch_id, "engineering_patch")
            if (patch is None or (patch["profile"], patch["profile_version"]) != (
                    request.profile, request.profile_version)
                    or record("patch_set", {"patches": patch["patches"]})["id"] != request.patch_set_id):
                raise ValueError("the request doesn't match the engineering patch it names")
            return
        content = reg.ruling_content(request.ruling_id, request.ruling_version)
        ruling = reg.get(request.ruling_id) if content else None
        if (content is None or content["triggering_case"] != request.triggering_case
                or ruling.profile != {"name": request.profile, "version": request.profile_version}
                or reg.record(request.patch_set_id, "patch_set") is None):
            raise ValueError("the request doesn't match the ruling it names")
    finally:
        reg.close()


async def _start(client: Client, register_path, workflow: str, request, *, task_queue: str,
                 plugin: Callable | None = None) -> WorkflowHandle:
    await asyncio.to_thread(check_request, request, register_path)
    await reconcile(client, register_path, plugin, recover=False)  # admission: no receipt scan
    intent = {"workflow": workflow, "task_queue": task_queue, "request": asdict(request)}
    def reserve():
        with closing(open_ledger(register_path, check_same_thread=True)) as ledger:
            ledger.reserve(request.scope, request.workflow_id, intent)
            return ledger.start_intent(request.workflow_id)  # the first one's
    intent = await asyncio.to_thread(reserve)
    return await _start_by_id(client, request.workflow_id, intent)


async def start_approval_run(client: Client, register_path, request: ApprovalRequest, *,
                             task_queue: str = TASK_QUEUE, plugin: Callable | None = None) -> WorkflowHandle:
    return await _start(client, register_path, "ApprovalRun", request, task_queue=task_queue,
                        plugin=plugin)


async def start_noise_floor(client: Client, register_path, request: NoiseFloorRequest, *,
                            task_queue: str = TASK_QUEUE, plugin: Callable | None = None) -> WorkflowHandle:
    return await _start(client, register_path, "NoiseFloor", request, task_queue=task_queue,
                        plugin=plugin)


async def start_release_candidate(client: Client, register_path, request: ReleaseRequest, *,
                                  task_queue: str = TASK_QUEUE, plugin: Callable | None = None) -> WorkflowHandle:
    return await _start(client, register_path, "ReleaseCandidate", request, task_queue=task_queue,
                        plugin=plugin)


async def start_engineering_run(client: Client, register_path, request: EngineeringRequest, *,
                                task_queue: str = TASK_QUEUE, plugin: Callable | None = None) -> WorkflowHandle:
    return await _start(client, register_path, "EngineeringRun", request, task_queue=task_queue,
                        plugin=plugin)


async def start_deploy(client: Client, register_path, request: DeployRequest, *,
                       task_queue: str = TASK_QUEUE, plugin: Callable | None = None) -> WorkflowHandle:
    return await _start(client, register_path, "Deploy", request, task_queue=task_queue, plugin=plugin)


async def start_expedite(client: Client, register_path, request: ExpediteRequest, *,
                         task_queue: str = TASK_QUEUE, plugin: Callable | None = None) -> WorkflowHandle:
    return await _start(client, register_path, "Expedite", request, task_queue=task_queue, plugin=plugin)


async def schedule_cutoff(client: Client, request: CutoffRequest, spec: ScheduleSpec, *,
                          task_queue: str = TASK_QUEUE) -> ScheduleHandle:
    """The profile's period cutoff: a Schedule that fires Cutoff, which starts that
    week's ReleaseCandidate under its own id (a second firing attaches)."""
    return await client.create_schedule(
        f"eitl-cutoff-{request.profile}",
        Schedule(action=ScheduleActionStartWorkflow("Cutoff", request, id=f"eitl/cutoff/{request.profile}",
                                                    task_queue=task_queue), spec=spec))


# Weekdays among the 1st to the 3rd: the month's first business day is always one
# of them, and is its first firing (the delivery has a receipt per month).
MONTHLY = ScheduleSpec(calendars=[ScheduleCalendarSpec(
    day_of_month=[ScheduleRange(1, 3)], day_of_week=[ScheduleRange(1, 5)], hour=[ScheduleRange(8)])])


async def schedule_staleness(client: Client, request: StalenessRequest, spec: ScheduleSpec = MONTHLY, *,
                             task_queue: str = TASK_QUEUE) -> ScheduleHandle:
    """The expert lead's monthly staleness queue, delivered by a Schedule."""
    return await client.create_schedule(
        f"eitl-staleness-{request.profile}",
        Schedule(action=ScheduleActionStartWorkflow("StalenessQueue", request,
                                                    id=f"eitl/staleness/{request.profile}",
                                                    task_queue=task_queue), spec=spec))
