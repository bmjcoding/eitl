"""ApprovalRun and NoiseFloor: evidence for one ruling subject, and the reference
against itself.

Workflow code is deterministic: no I/O, clock or randomness beyond
workflow.now(); ids and keys come from inputs. Every external effect is a
perform_effect activity with an explicit activity id naming its occurrence, so
its key never changes. Classification is a pure function here, over grading
rows (case ids, criteria, pass or fail); the gate recomputes it from the records.

History holds ids, digests, enums and counts only. Failures leave as fixed
codes, with their cause suppressed.
"""

import asyncio
from dataclasses import asdict, dataclass
from datetime import timedelta

from temporalio import workflow
from temporalio.common import RetryPolicy
from temporalio.exceptions import ActivityError, ApplicationError, CancelledError, TimeoutError

with workflow.unsafe.imports_passed_through():
    from eitl.canonical import digest
    from eitl.evidence import (
        EMPTY_PATCH_SET,
        REGRESSION,
        UNDECIDED,
        candidate_repeats,
        classify_plan,
        results_by_pair,
    )

TASK_QUEUE = "eitl"
DEPLOY = {"start_to_close_timeout": timedelta(minutes=30), "heartbeat_timeout": timedelta(seconds=30),
          "schedule_to_close_timeout": timedelta(hours=1),
          "retry_policy": RetryPolicy(initial_interval=timedelta(seconds=1),
                                      maximum_interval=timedelta(seconds=5), maximum_attempts=3)}
EFFECT = {"start_to_close_timeout": timedelta(seconds=60), "schedule_to_close_timeout": timedelta(minutes=5),
          "retry_policy": RetryPolicy(initial_interval=timedelta(seconds=1),
                                              maximum_interval=timedelta(seconds=5), maximum_attempts=3)}
# A check's command takes 60 s, plus the runner's 1800 s setup/export
# allowance, 300 s termination grace, 2 s kill wait and 60 s receipt read.
# Timeout attributes can change compatibly; activity types, ids and ordering stay.
CHECK_EFFECT = {**EFFECT, "start_to_close_timeout": timedelta(minutes=40),
                "schedule_to_close_timeout": timedelta(minutes=45)}
STEP = {"start_to_close_timeout": timedelta(seconds=60),
        "retry_policy": RetryPolicy(initial_interval=timedelta(seconds=1),
                                    maximum_interval=timedelta(seconds=2), maximum_attempts=5)}
DRIVE = {"start_to_close_timeout": timedelta(minutes=30), "heartbeat_timeout": timedelta(seconds=30),
         "retry_policy": RetryPolicy(initial_interval=timedelta(seconds=1),
                                    maximum_interval=timedelta(seconds=2), maximum_attempts=5)}
CODES = ("check_failed", "changed_request", "refused", "unknown", "invalid_request", "invalid_result",
         "not_performed", "transport", "idempotency_key_reused", "stale_check", "unknown_case",
         "not_admitted")


@dataclass(frozen=True)
class ApprovalRequest:
    profile: str
    profile_version: int
    ruling_id: str
    ruling_version: int
    base_ref: str
    patch_set_id: str
    golden_ref: str
    triggering_case: str
    policy_version: str
    tier: str = "full"

    @property
    def scope(self) -> str:
        return f"approval/{self.profile}/{self.ruling_id}"

    @property
    def workflow_id(self) -> str:
        """One logical request, one id, one key space, forever."""
        return "eitl/approval/" + digest(asdict(self))


@dataclass(frozen=True)
class NoiseFloorRequest:
    profile: str
    profile_version: int
    base_ref: str
    golden_ref: str
    reference: str  # digest of the model route and runtime the reference runs under
    k: int

    @property
    def scope(self) -> str:
        return f"noise/{self.profile}"

    @property
    def workflow_id(self) -> str:
        return "eitl/noise/" + digest(asdict(self))


@dataclass(frozen=True)
class ReleaseRequest:
    """The cutoff's release candidate for one profile and ISO week, or (with
    `head`) a full run of that candidate's head after a drop moved it."""
    profile: str
    profile_version: int
    period: str
    head: str = ""

    @property
    def scope(self) -> str:
        return f"release/{self.profile}/{self.period}"

    @property
    def workflow_id(self) -> str:
        if not self.head:
            return f"eitl/release/{self.profile}/{self.period}"
        return "eitl/release-run/" + digest(asdict(self))


@dataclass(frozen=True)
class EngineeringRequest:
    """An engineering patch's full run: the release base against the patch on it."""
    profile: str
    profile_version: int
    patch_id: str
    base_ref: str
    patch_set_id: str

    @property
    def scope(self) -> str:
        return f"engineering/{self.profile}/{self.patch_id}"

    @property
    def workflow_id(self) -> str:
        return "eitl/engineering/" + digest(asdict(self))


@dataclass(frozen=True)
class DeployRequest:
    """A drained deploy of `to_build` over `from_build`; rollback swaps them."""
    profile: str
    from_build: str
    to_build: str
    ruleset: str
    command: str  # names the logical request: a new deploy is a new command

    @property
    def scope(self) -> str:
        return f"deploy/{self.profile}"

    @property
    def workflow_id(self) -> str:
        return "eitl/deploy/" + digest(asdict(self))


@dataclass(frozen=True)
class ExpediteRequest:
    profile: str
    ruling_id: str
    subject_id: str

    @property
    def scope(self) -> str:
        return f"deploy/{self.profile}"  # it deploys: one at a time per profile

    @property
    def workflow_id(self) -> str:
        return f"eitl/expedite/{self.subject_id}"


@dataclass(frozen=True)
class CutoffRequest:
    profile: str
    profile_version: int


def _code(err: BaseException) -> str:
    cause = err.cause if isinstance(err, ActivityError) else err
    if isinstance(cause, TimeoutError):
        return "timeout"
    if isinstance(cause, ApplicationError) and cause.message in CODES:
        return cause.message
    return "internal"


class _Run:
    """What both workflows share: effects with the failure path, and arms."""

    def __init__(self):
        self._open_effect: str | None = None

    async def _effect(self, activity_id: str, target: str, scope: str, request: dict, options=None) -> dict:
        self._open_effect = activity_id
        if options is None and target == "plugin.check":
            options = CHECK_EFFECT
        result = await workflow.execute_activity(
            "perform_effect", {"target": target, "scope": scope, "request": request},
            activity_id=activity_id, **(options or EFFECT))
        self._open_effect = None
        return result

    async def _step(self, name: str, arg: dict, **options) -> dict:
        return await workflow.execute_activity(name, arg, **(options or STEP))

    async def _guarded(self, body):
        """Run the body; on failure, an effect still in flight becomes unknown (its
        activity may have acted), and the workflow fails with a fixed code."""
        try:
            return await body
        except (ActivityError, ApplicationError, asyncio.CancelledError, CancelledError) as err:
            cancelled = isinstance(err, (asyncio.CancelledError, CancelledError)) or (
                isinstance(err, ActivityError) and isinstance(err.cause, CancelledError))
            if self._open_effect:
                await asyncio.shield(asyncio.ensure_future(workflow.execute_activity(
                    "mark_unknown", self._open_effect, **STEP)))
            if cancelled:
                raise asyncio.CancelledError() from None
            raise ApplicationError(err.message if isinstance(err, ApplicationError) and
                                   err.message in CODES else _code(err), non_retryable=True) from None

    async def _arm(self, arm: dict, *, name: str, scope: str, kind: str, check_id: str,
                   case_ids: list[str], repeats: int, tier: str, answer_key_ref: str) -> None:
        """Submit (the submission registers every planned attempt first), drive,
        grade; append to the arm."""
        arm.pop("id", None)  # an extended arm is a new record
        submit_id = f"submit/{name}/{len(arm['operations'])}"
        submitted = await self._effect(submit_id, "plugin.submit_run", scope, {
            "kind": kind, "check_id": check_id, "case_ids": case_ids, "repeats": repeats, "tier": tier})
        driven = await self._step("drive", {"parent": submit_id,
                                            "operation_id": submitted["operation_id"]}, **DRIVE)
        graded = await self._step("grade", {"operation_id": submitted["operation_id"],
                                            "answer_key_ref": answer_key_ref})
        arm["operations"].append(driven["operation_record_id"])
        arm["gradings"].append(graded["grading_id"])
        arm["rows"].extend(graded["results"])
        for case in case_ids:
            arm["attempts"][case] = arm["attempts"].get(case, 0) + repeats


    async def _compare(self, *, scope: str, tier: str, answer_key_ref: str, checks: dict, plan: dict,
                       profile: str, version: int) -> tuple[dict, dict]:
        """Baseline (a compatible completed one if there is one) and candidate arms
        over the plan, extended to k = 5 then 10 where undecided; their records."""
        common = {"scope": scope, "tier": tier, "answer_key_ref": answer_key_ref}
        arms = {"baseline": _new_arm(), "candidate": _new_arm()}
        found = await self._step("find_baseline", {
            "check_id": checks["reference"]["check_id"], "case_ids": plan["cases"],
            "profile": profile, "version": version, "answer_key_ref": answer_key_ref})
        if found:
            arms["baseline"] = found
        else:
            await self._arm(arms["baseline"], name="baseline", kind="baseline",
                            check_id=checks["reference"]["check_id"], case_ids=plan["cases"],
                            repeats=plan["repeats"], **common)
        await self._arm(arms["candidate"], name="candidate", kind="dry_run",
                        check_id=checks["candidate"]["check_id"], case_ids=plan["cases"],
                        repeats=candidate_repeats(_pairs(arms["baseline"]["rows"]), plan["cases"],
                                                  plan["criteria"], plan["repeats"]), **common)

        for _ in range(2):  # extend undecided cases: to k = 5, then to k = 10
            need = {}
            classes = classify_plan(plan["cases"], plan["criteria"], _pairs(arms["baseline"]["rows"]),
                                    _pairs(arms["candidate"]["rows"]))
            for (case, _crit), (cls, k) in classes.items():
                if cls == UNDECIDED and k:
                    need[case] = max(need.get(case, 0), k)
            if not need:
                break
            for name, kind, check in (("baseline", "baseline", "reference"),
                                      ("candidate", "dry_run", "candidate")):
                extra = max(k - arms[name]["attempts"].get(case, 0) for case, k in need.items())
                if extra > 0:
                    await self._arm(arms[name], name=name, kind=kind,
                                    check_id=checks[check]["check_id"], case_ids=sorted(need),
                                    repeats=min(extra, 10), **common)

        ids = {}
        for name, check in (("baseline", "reference"), ("candidate", "candidate")):
            ids[name] = arms[name].get("id") or (await self._step("record_arm", {
                "kind": name, "check_id": checks[check]["check_id"],
                "operation_record_ids": arms[name]["operations"],
                "grading_ids": arms[name]["gradings"], "profile": profile,
                "version": version, "case_ids": plan["cases"]}))["id"]
        return arms, ids

    async def _move(self, profile: str, ref: str, period: str = "") -> None:
        """Move a ref to where the register's decision puts it now (the register
        reserves the move against that decision; see Register.ref_move)."""
        await self._step("move_ref", {"profile": profile, "ref": ref, "period": period})


def _pairs(rows):
    return results_by_pair([{"results": [{"case_id": c, "field": f, "repeat": r, "result": res}
                                         for c, f, r, res in rows]}])


def _new_arm():
    return {"operations": [], "gradings": [], "rows": [], "attempts": {}}


@workflow.defn
class ApprovalRun(_Run):
    """check -> baseline (reused if a compatible one completed) -> candidate dry run ->
    grade both arms -> classify -> extend undecided cases to k = 5, then 10 ->
    reviewer labels -> the evaluation record. Returns its id."""

    @workflow.run
    async def run(self, req: ApprovalRequest) -> str:
        return await self._guarded(self._run(req))

    async def _run(self, req: ApprovalRequest) -> str:
        scope = req.scope
        plan = await self._step("plan", {"profile": req.profile, "version": req.profile_version,
                                         "golden_ref": req.golden_ref,
                                         "triggering_case": req.triggering_case})
        if plan["policy"]["version"] != req.policy_version:
            raise ApplicationError("invalid_request", non_retryable=True)
        checks = {}
        for name, patch_set_id in (("reference", EMPTY_PATCH_SET["id"]), ("candidate", req.patch_set_id)):
            checks[name] = await self._effect(f"check/{name}", "plugin.check", scope,
                                              {"base_ref": req.base_ref, "patch_set_id": patch_set_id})
            if not checks[name]["passed"]:
                raise ApplicationError("check_failed", non_retryable=True)
        arms, ids = await self._compare(scope=scope, tier=req.tier, answer_key_ref=req.golden_ref, checks=checks,
                                        plan=plan, profile=req.profile, version=req.profile_version)
        classes = classify_plan(plan["cases"], plan["criteria"], _pairs(arms["baseline"]["rows"]),
                                _pairs(arms["candidate"]["rows"]))
        regressions = {}
        for (case, crit), (cls, _) in sorted(classes.items()):
            if cls == REGRESSION:
                regressions.setdefault(case, []).append(crit)
        reviewer_ids = []
        if regressions:
            reviewed = await self._step("review", {
                "ruling_id": req.ruling_id, "version": req.ruling_version, "regressions": regressions,
                "baseline_id": ids["baseline"], "candidate_id": ids["candidate"]})
            reviewer_ids.append(reviewed["reviewer_record_id"])
        recorded = await self._step("record_evaluation", {
            "request": asdict(req), "plan": plan,
            "check_ids": {k: v["check_id"] for k, v in checks.items()},
            "baseline_id": ids["baseline"], "candidate_id": ids["candidate"],
            "reviewer_record_ids": reviewer_ids, "created_at": workflow.now().isoformat()})
        return recorded["evaluation_id"]


@workflow.defn
class NoiseFloor(_Run):
    """The reference run twice at k repeats and compared with itself."""

    @workflow.run
    async def run(self, req: NoiseFloorRequest) -> str:
        return await self._guarded(self._run(req))

    async def _run(self, req: NoiseFloorRequest) -> str:
        plan = await self._step("plan", {"profile": req.profile, "version": req.profile_version,
                                         "golden_ref": req.golden_ref, "triggering_case": None})
        check = await self._effect("check/reference", "plugin.check", req.scope,
                                   {"base_ref": req.base_ref, "patch_set_id": EMPTY_PATCH_SET["id"]})
        if not check["passed"]:
            raise ApplicationError("check_failed", non_retryable=True)
        arms = {"first": _new_arm(), "second": _new_arm()}
        for name in arms:
            await self._arm(arms[name], name=name, scope=req.scope, kind="baseline",
                            check_id=check["check_id"], case_ids=plan["cases"], repeats=req.k,
                            tier="full", answer_key_ref=req.golden_ref)
        recorded = await self._step("record_noise_floor", {
            "check_id": check["check_id"], "profile": req.profile, "version": req.profile_version,
            "k": req.k, "grading_ids": {name: arm["gradings"] for name, arm in arms.items()}})
        return recorded["noise_floor_id"]


@workflow.defn
class ReleaseCandidate(_Run):
    """At the cutoff: build the candidate (the register decides what goes in and
    rolls what it skips), move its branch and open its PR, then the full run of
    its head against the release reference and the value report. With a head in
    the request, only the full run, and only of that head. Merge, drop and the
    final review are people's commands in the register."""

    @workflow.run
    async def run(self, req: ReleaseRequest) -> str:
        return await self._guarded(self._run(req))

    async def _run(self, req: ReleaseRequest) -> str:
        where = {"profile": req.profile, "period": req.period}
        if not req.head:
            built = await self._step("release_build", where)
            if not built["items"]:
                return ""
            await self._move(req.profile, "branch", req.period)
            await self._move(req.profile, "pr", req.period)
        plan = await self._step("release_plan", {**where, "version": req.profile_version})
        if req.head and plan["head"]["commit"] != req.head:
            raise ApplicationError("invalid_request", non_retryable=True)  # not the candidate's head now
        checks = {}
        for name in ("reference", "candidate"):
            base = plan["reference" if name == "reference" else "head"]["ref"]
            checks[name] = await self._effect(f"check/{name}", "plugin.check", req.scope,
                                              {"base_ref": base, "patch_set_id": EMPTY_PATCH_SET["id"]})
            if not checks[name]["passed"]:
                raise ApplicationError("check_failed", non_retryable=True)
        _, ids = await self._compare(scope=req.scope, tier="full", answer_key_ref=plan["head"]["ref"],
                                     checks=checks, plan=plan, profile=req.profile, version=req.profile_version)
        recorded = await self._step("record_release_run", {
            **where, "version": req.profile_version, "plan": plan,
            "check_ids": {k: v["check_id"] for k, v in checks.items()},
            "baseline_id": ids["baseline"], "candidate_id": ids["candidate"],
            "created_at": workflow.now().isoformat()})
        return recorded["release_run_id"]


@workflow.defn
class EngineeringRun(_Run):
    """An engineering patch's full run: check the base and the patch on it, then
    the same arms as an approval run (a compatible completed baseline reused,
    undecided cases extended to k = 5, then 10) over every non-stale golden case of
    the base, both graded against the base's answer key, and the run record. The
    register derives what it moved; the lead signs off each of those cases."""

    @workflow.run
    async def run(self, req: EngineeringRequest) -> str:
        return await self._guarded(self._run(req))

    async def _run(self, req: EngineeringRequest) -> str:
        plan = await self._step("plan", {"profile": req.profile, "version": req.profile_version,
                                         "golden_ref": req.base_ref, "triggering_case": None})
        checks = {}
        for name, patch_set_id in (("reference", EMPTY_PATCH_SET["id"]), ("candidate", req.patch_set_id)):
            checks[name] = await self._effect(f"check/{name}", "plugin.check", req.scope,
                                              {"base_ref": req.base_ref, "patch_set_id": patch_set_id})
            if not checks[name]["passed"]:
                raise ApplicationError("check_failed", non_retryable=True)
        _, ids = await self._compare(scope=req.scope, tier="full", answer_key_ref=req.base_ref, checks=checks,
                                     plan=plan, profile=req.profile, version=req.profile_version)
        recorded = await self._step("record_engineering_run", {
            "patch_id": req.patch_id, "base_ref": req.base_ref,
            "check_ids": {k: v["check_id"] for k, v in checks.items()},
            "baseline_id": ids["baseline"], "candidate_id": ids["candidate"],
            "created_at": workflow.now().isoformat()})
        return recorded["engineering_run_id"]


@workflow.defn
class Deploy(_Run):
    """Ask the coordinator to drain, verify zero in flight and switch. Exclusion and
    receipts are the coordinator's; an unknown deploy blocks the next in its scope."""

    @workflow.run
    async def run(self, req: DeployRequest) -> dict:
        return await self._guarded(self._effect("deploy", "coordinator.deploy", req.scope, {
            "profile": req.profile, "from_build": req.from_build, "to_build": req.to_build,
            "ruleset": req.ruleset}, DEPLOY))


@workflow.defn
class Expedite(_Run):
    """The expedited evidence gate (which refuses a tripped tripwire even if the
    lead cleared it for the normal route), then main plus this ruling alone,
    deployed with a drain. A failing gate returns the ruling to validated."""

    @workflow.run
    async def run(self, req: ExpediteRequest) -> str:
        return await self._guarded(self._run(req))

    async def _run(self, req: ExpediteRequest) -> str:
        where = {"profile": req.profile, "ruling_id": req.ruling_id, "subject_id": req.subject_id}
        plan = await self._step("expedite_check", where)  # the gate, then one receipted plan
        if not plan["passed"]:
            return "validated"
        # The plan's deploy: authorized again in the transaction that claims its command.
        self._open_effect = "deploy"
        deployed = await workflow.execute_activity("expedite_deploy", where, activity_id="deploy", **DEPLOY)
        self._open_effect = None
        if deployed["status"] == "gate_failed":
            return "validated"
        if deployed["status"] != "switched":
            return "blocked"
        await self._step("expedite_complete", where)
        await self._move(req.profile, "main")
        return "merged"


@workflow.defn
class Cutoff:
    """Fired by the profile's cutoff Schedule: starts that ISO week's release
    candidate under its own id. A second firing in the same week attaches."""

    @workflow.run
    async def run(self, req: CutoffRequest) -> str:
        year, week, _ = workflow.now().isocalendar()
        return await workflow.execute_activity("start_release", {
            "profile": req.profile, "version": req.profile_version, "period": f"{year}-W{week:02d}"},
            **STEP)


@dataclass(frozen=True)
class StalenessRequest:
    profile: str


@workflow.defn
class StalenessQueue:
    """Fired by the profile's monthly Schedule (weekdays among the 1st to 3rd, so
    its first firing each month is the first business day): delivers that month's
    stale golden cases to the expert lead's queue, once per month."""

    @workflow.run
    async def run(self, req: StalenessRequest) -> int:
        now = workflow.now()
        return await workflow.execute_activity("deliver_staleness", {
            "profile": req.profile, "month": f"{now.year}-{now.month:02d}"}, **STEP)
