"""The activities ApprovalRun and NoiseFloor run.

All are synchronous: they run on the worker's thread pool, each with its own
SQLite connections to the register and the plugin store. Each activity's whole
body sits inside one sanitising boundary: what leaves it is a result built from
ids, digests, enums and counts, or an ApplicationError with a fixed code and no
cause, context or details. Cancellation passes through as cancellation.
"""

import functools
from collections.abc import Callable, Iterable
from contextlib import closing

from temporalio import activity
from temporalio.exceptions import ApplicationError, CancelledError

from eitl import evaluation, golden
from eitl.deploy import CoordinatorDeploy
from eitl.effects import EffectFailed, Target, effect_key, perform
from eitl.evidence import EMPTY_PATCH_SET, LABELS, MISSING, WITHHELD, Reviewer, baseline_compatibility
from eitl.gates import NoEvidence
from eitl.identity import LocalIdentities
from eitl.ids import timestamp
from eitl.ledger import LedgerRefused
from eitl.register import Refused, Register
from eitl.release import MAIN, GitRef, GitShipping, branch, move, pull, record_engineering_run, record_release_run


def bounded(fn):
    """The sanitising boundary around a whole activity entry."""
    @functools.wraps(fn)
    def run(*args):
        try:
            return fn(*args)
        except CancelledError:
            raise CancelledError("cancelled") from None
        except EffectFailed as failed:
            if activity.is_cancelled():  # recorded as it should be; reported as cancelled
                raise CancelledError("cancelled") from None
            raise ApplicationError(failed.code, type="EffectFailed",
                                   non_retryable=not failed.retryable) from None
        except (Refused, LedgerRefused):  # the register's definite no: a fixed code, not retried
            raise ApplicationError("refused", type="Refused", non_retryable=True) from None
        except BaseException:  # noqa: BLE001 - whatever it was, only a fixed code leaves
            raise ApplicationError("internal", type="ActivityFailed") from None
    return run


def _key(activity_id: str) -> str:
    """The key of an occurrence in the calling workflow."""
    info = activity.info()
    if info.workflow_id is None:
        raise EffectFailed("invalid_request")  # effects belong to a workflow's identity
    return effect_key(info.namespace, info.workflow_id, activity_id)


class _NoJudge:
    name = "none"

    def complete(self, request):
        raise RuntimeError("no reviewer is configured")


class Activities:
    def __init__(self, register_path, plugin: Callable, *, reviewer: Reviewer | None = None,
                 targets: Iterable[Target] = (), reader: str = "bot", identities=None, gates=None,
                 repo=None, coordinator=None, client=None, task_queue: str | None = None, signing=None,
                 seals=None, development: bool = False, ref_factory=GitRef):
        self._path = register_path
        self._plugin = plugin
        self._reviewer = reviewer or Reviewer(_NoJudge(), model="none", prompt="", version="0")
        self._reader = reader  # the platform principal: reads redacted case views, runs register commands
        self._identities, self._gates = identities or LocalIdentities({}), gates or NoEvidence()
        # The register's signing policy. Activities sign nothing, but which approvals
        # count depends on it (a development signature only under DEVELOPMENT_SIGNING).
        self._signing, self._seals, self._development = signing, seals, development
        self._ref_factory = ref_factory
        self._repo, self._coordinator = repo, coordinator  # source control and the deploy coordinator
        self._client, self._queue = client, task_queue  # to start the cutoff's release candidate
        shipping = (CoordinatorDeploy(coordinator, heartbeat=activity.heartbeat),) if coordinator else ()
        self._targets = {t.name: t for t in (evaluation.PluginCheck(plugin),
                                             evaluation.PluginSubmit(plugin), *shipping, *targets)}
        with self._register() as reg:  # the reference arm's (empty) patch set
            evaluation.keep(reg, [EMPTY_PATCH_SET])

    def all(self) -> list:
        return [self.perform_effect, self.mark_unknown, self.plan, self.find_baseline,
                self.drive, self.grade, self.record_arm, self.review,
                self.record_evaluation, self.record_noise_floor, self.release_build, self.move_ref,
                self.release_plan, self.record_release_run, self.record_engineering_run,
                self.expedite_check, self.expedite_deploy,
                self.expedite_complete,
                self.deliver_staleness, self.start_release]

    def _register(self):
        return closing(Register(self._path, identities=self._identities, gates=self._gates, signing=self._signing,
                                seals=self._seals, development=self._development,
                                shipping=(GitShipping(self._repo, self._plugin, reader=self._reader)
                                          if self._repo else None)))

    # -- effects ---------------------------------------------------------------

    @activity.defn(name="perform_effect")
    @bounded
    def perform_effect(self, e: dict) -> dict:
        """Every external effect: claim the key, call the target once, record the outcome."""
        info = activity.info()
        key = _key(info.activity_id)
        target = self._targets.get(e.get("target"))
        if target is None:
            raise EffectFailed("invalid_request")
        deadline = (timestamp(info.scheduled_time + info.schedule_to_close_timeout)
                    if info.schedule_to_close_timeout else None)
        with self._register() as reg:
            return perform(reg, target, key, scope=e["scope"], workflow_id=info.workflow_id,
                           occurrence=info.activity_id, kind=target.name, request=e["request"],
                           deadline=deadline)

    @activity.defn(name="mark_unknown")
    @bounded
    def mark_unknown(self, activity_id: str) -> bool:
        """From the workflow's failure path: a started effect it can no longer
        vouch for. Its outcome is unknown, never assumed."""
        with self._register() as reg:
            return reg.ledger.mark_unknown(_key(activity_id), "the workflow gave up on its activity")

    # -- steps -------------------------------------------------------------------

    @activity.defn(name="plan")
    @bounded
    def plan(self, a: dict) -> dict:
        with self._register() as reg, closing(self._plugin()) as plugin:
            return evaluation.plan(reg, plugin, profile=a["profile"], version=a["version"],
                                   golden_ref=a["golden_ref"], triggering_case=a["triggering_case"])

    @activity.defn(name="find_baseline")
    @bounded
    def find_baseline(self, a: dict) -> dict | None:
        """A completed, compatible baseline record, as the workflow's arm."""
        with self._register() as reg, closing(self._plugin()) as plugin:
            policy = evaluation.policy_for(reg, a["profile"], a["version"])
            check = reg.record(a["check_id"], "check")
            found = evaluation.find_baseline(reg, baseline_compatibility(
                execution_digest=check["execution_digest"], case_ids=a["case_ids"], policy=policy,
                answer_key_ref=a["answer_key_ref"],
                grader_version=plugin.describe()["grader_version"]))
            if not found:
                return None
            baseline = reg.record(found, "baseline")
            rows = [[r["case_id"], r["field"], r["repeat"], r["result"]]
                    for g in baseline["grading_ids"] for r in reg.record(g, "grading")["results"]]
            attempts = {}
            for attempt in baseline["attempts"]:
                attempts[attempt["case_id"]] = attempts.get(attempt["case_id"], 0) + 1
            return {"id": found, "operations": baseline["operation_record_ids"],
                    "gradings": baseline["grading_ids"], "rows": rows, "attempts": attempts}

    @activity.defn(name="drive")
    @bounded
    def drive(self, a: dict) -> dict:
        def beat():
            activity.heartbeat()
            if activity.is_cancelled():
                raise CancelledError("cancelled")
        with self._register() as reg, closing(self._plugin()) as plugin:
            return evaluation.drive(reg, plugin, parent_key=_key(a["parent"]),
                                    operation_id=a["operation_id"], heartbeat=beat)

    @activity.defn(name="grade")
    @bounded
    def grade(self, a: dict) -> dict:
        with self._register() as reg, closing(self._plugin()) as plugin:
            return evaluation.grade(reg, plugin, operation_id=a["operation_id"],
                                    answer_key_ref=a["answer_key_ref"])

    @activity.defn(name="record_arm")
    @bounded
    def record_arm(self, a: dict) -> dict:
        with self._register() as reg:
            return {"id": evaluation.record_arm(
                reg, a["kind"], check_id=a["check_id"], operation_record_ids=a["operation_record_ids"],
                grading_ids=a["grading_ids"], policy=evaluation.policy_for(reg, a["profile"], a["version"]),
                case_ids=a["case_ids"])}

    @activity.defn(name="review")
    @bounded
    def review(self, a: dict) -> dict:
        """The judge's labels go into the register; only ids and labels come back."""
        with self._register() as reg, closing(self._plugin()) as plugin:
            out = evaluation.reviewer_labels(
                reg, plugin, self._reviewer, ruling_id=a["ruling_id"], version=a["version"],
                regressions=a["regressions"], baseline_id=a["baseline_id"],
                candidate_id=a["candidate_id"], actor=self._reader)
        if any(label not in (*LABELS, MISSING, WITHHELD) for _, label in out["labels"]):
            raise EffectFailed("invalid_result")
        return out

    @activity.defn(name="record_evaluation")
    @bounded
    def record_evaluation(self, a: dict) -> dict:
        with self._register() as reg:
            return {"evaluation_id": evaluation.record_evaluation(
                reg, workflow_id=activity.info().workflow_id, request=a["request"], plan_=a["plan"],
                check_ids=a["check_ids"], baseline_id=a["baseline_id"], candidate_id=a["candidate_id"],
                reviewer_record_ids=a["reviewer_record_ids"],
                noise_floor_id=evaluation.latest_noise_floor(
                    reg, reg.record(a["check_ids"]["reference"], "check")["execution_digest"]),
                created_at=a["created_at"])}

    @activity.defn(name="record_noise_floor")
    @bounded
    def record_noise_floor(self, a: dict) -> dict:
        with self._register() as reg:
            return {"noise_floor_id": evaluation.record_noise_floor(
                reg, workflow_id=activity.info().workflow_id, check_id=a["check_id"],
                grading_ids=a["grading_ids"], policy=evaluation.policy_for(reg, a["profile"], a["version"]),
                k=a["k"])}

    # -- shipping ----------------------------------------------------------------------

    @activity.defn(name="release_build")
    @bounded
    def release_build(self, a: dict) -> dict:
        """The cutoff's build, once per period: a retry finds it built."""
        with self._register() as reg:
            rc = reg.release_candidate(a["profile"], a["period"]) or reg.build_release_candidate(
                a["profile"], a["period"], actor=self._reader)
            return {"head": rc.head["commit"], "items": len(rc.items)}

    @activity.defn(name="move_ref")
    @bounded
    def move_ref(self, a: dict) -> dict:
        """Move a ref to where the register's decision puts it now: the register
        reserves the move against that decision, in the ref's one scope."""
        ref = {"main": MAIN, "branch": branch(a["profile"], a["period"]),
               "pr": pull(a["profile"], a["period"])}[a["ref"]]
        with self._register() as reg:
            moved = move(reg, self._ref_factory(self._repo, reg.ledger), a["profile"], ref)
        return {"moved": moved is not None}

    @activity.defn(name="release_plan")
    @bounded
    def release_plan(self, a: dict) -> dict:
        """The candidate's head and its reference (its main), and the head's governed
        membership, all derived from the candidate."""
        with self._register() as reg:
            rc = reg.release_candidate(a["profile"], a["period"])
            membership = reg.record(rc.head["membership"], "golden")["membership"]
            policy = evaluation.policy_for(reg, a["profile"], a["version"])
            return {"cases": golden.split(membership)[0],
                    "criteria": [c["id"] for c in policy.required], "repeats": policy.start_repeats(),
                    "policy": {"version": policy.version, "digest": policy.digest},
                    "head": {k: rc.head[k] for k in ("commit", "ref")},
                    "reference": {k: rc.main[k] for k in ("commit", "ref")}}

    @activity.defn(name="record_release_run")
    @bounded
    def record_release_run(self, a: dict) -> dict:
        with self._register() as reg:
            return {"release_run_id": record_release_run(
                reg, profile={"name": a["profile"], "version": a["version"]}, period=a["period"],
                workflow_id=activity.info().workflow_id, head=a["plan"]["head"], checks=a["check_ids"],
                baseline_id=a["baseline_id"], candidate_id=a["candidate_id"], created_at=a["created_at"])}

    @activity.defn(name="record_engineering_run")
    @bounded
    def record_engineering_run(self, a: dict) -> dict:
        with self._register() as reg:
            return {"engineering_run_id": record_engineering_run(
                reg, patch_id=a["patch_id"], workflow_id=activity.info().workflow_id, base={"ref": a["base_ref"]},
                checks=a["check_ids"], baseline_id=a["baseline_id"], candidate_id=a["candidate_id"],
                created_at=a["created_at"])}

    def _expedited(self, reg, a):
        ruling = reg.get(a["ruling_id"])
        if ruling.subject_id != a["subject_id"] or ruling.profile["name"] != a["profile"]:
            raise EffectFailed("invalid_request")  # only the subject its author and validator marked
        return ruling

    @activity.defn(name="expedite_check")
    @bounded
    def expedite_check(self, a: dict) -> dict:
        """The expedited gate, then the receipted plan, bound to the build the
        coordinator serves now (a retry gets the same plan, never a refreshed one)."""
        with self._register() as reg:
            self._expedited(reg, a)
            plan = reg.check_expedite(a["ruling_id"], actor=self._reader,
                                      serving=self._coordinator.active(a["profile"])["build"])
            return {"passed": plan["passed"]}

    @activity.defn(name="expedite_deploy")
    @bounded
    def expedite_deploy(self, a: dict) -> dict:
        """The plan's deploy. The register authorizes it again and claims the command
        in one transaction; then the coordinator drains, refusing a from-build it
        isn't serving."""
        info = activity.info()
        key = _key(info.activity_id)
        with self._register() as reg:
            self._expedited(reg, a)
            authorized = reg.dispatch_expedite(a["ruling_id"], actor=self._reader, key=key,
                                               scope=f"deploy/{a['profile']}", workflow_id=info.workflow_id)
            if not authorized["passed"]:
                return {"status": "gate_failed"}
            return perform(reg, self._targets["coordinator.deploy"], key, scope=f"deploy/{a['profile']}",
                           workflow_id=info.workflow_id, occurrence=info.activity_id, kind="deploy",
                           request=authorized["request"], deadline=None)

    @activity.defn(name="expedite_complete")
    @bounded
    def expedite_complete(self, a: dict) -> dict:
        """Completes only the plan, with a receipt: a retry returns the same result."""
        with self._register() as reg:
            self._expedited(reg, a)
            return {"state": reg.complete_expedited(a["ruling_id"], actor=self._reader,
                                                    deploy_key=_key("deploy"))["state"]}

    @activity.defn(name="deliver_staleness")
    @bounded
    def deliver_staleness(self, a: dict) -> int:
        with self._register() as reg:
            return len(reg.deliver_staleness(a["profile"], a["month"], actor=self._reader)["cases"])

    @activity.defn(name="start_release")
    async def start_release(self, a: dict) -> str:
        """The cutoff starts the week's release candidate, or finds it started."""
        from .worker import start_release_candidate
        from .workflows import ReleaseRequest
        request = ReleaseRequest(a["profile"], a["version"], a["period"])
        try:
            await start_release_candidate(self._client, self._path, request, task_queue=self._queue,
                                          plugin=self._plugin)
        except LedgerRefused as refused:
            if refused.code != "already_ran":
                raise ApplicationError("refused", non_retryable=True) from None
        except BaseException:  # noqa: BLE001 - only a fixed code leaves
            raise ApplicationError("internal", type="ActivityFailed") from None
        return request.workflow_id
