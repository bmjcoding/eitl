"""The steps of an evaluation, against a plugin and the register.

Each function here is one step an ApprovalRun or NoiseFloor workflow takes as
an activity; they're plain functions so they can be tested and used without
Temporal. Anything that changes the target goes through effects.perform (check
and submit_run); reading, driving the plugin's queue, grading (content-addressed
over retained artifacts) and recording evidence (receipted register commands)
are repeatable.

What comes back to the caller is ids, digests, enums and counts; the records
themselves go into the register.
"""

import time
from collections.abc import Callable
from contextlib import closing

from . import golden
from .canonical import canonical_json, digest
from .effects import (
    DIGEST,
    ID,
    NAME,
    TargetRefused,
    TargetUnknown,
    dto,
    reconcile_attempts,
    register_attempts,
    settle_unsent,
)
from .evidence import (
    Policy,
    Reviewer,
    arm_record,
    bound_arm,
    classify_plan,
    expected_revisions,
    noise_floor,
    record,
    regression_facts,
    results_by_pair,
    review,
)
from .plugin import TERMINAL, PluginRefused



def _need(register):
    def need(record_id, kind):
        found = register.record(record_id, kind)
        if found is None:
            raise ValueError(f"{kind} {record_id} is missing")
        return found
    return need


def policy_for(register, profile: str, version: int) -> Policy:
    doc = register.profile_document(profile, version)
    policy = Policy.from_document((doc or {}).get("evaluation"))
    if errors := policy.readiness_errors():
        raise ValueError("; ".join(errors))
    return policy


def keep(register, records: list[dict]) -> list[str]:
    """Record evidence once: the same records are the same request."""
    ids = [r["id"] for r in records]
    return register.record_evidence(records, request_id="evidence/" + digest(ids))


def store_patches(register, patches: list[dict]) -> str:
    patch_set = record("patch_set", {"patches": patches})
    keep(register, [patch_set])
    return patch_set["id"]


def membership_at(register, plugin, profile: str, ref: str) -> str:
    """Record the golden membership the plugin reads at a ref; its record id."""
    found = plugin.get_golden(ref)
    membership = golden.membership({k: found[k] for k in golden.FIELDS})
    rec = record("golden", {"profile": profile, "digest": digest(membership), "membership": membership})
    keep(register, [rec])
    return rec["id"]


def plan(register, plugin, *, profile: str, version: int, golden_ref: str,
         triggering_case: str | None) -> dict:
    """The whole required plan: every non-stale golden case plus the triggering case.
    Staleness is derived from the membership's policy stamps."""
    policy = policy_for(register, profile, version)
    membership_id = membership_at(register, plugin, profile, golden_ref)
    members, stale = golden.split(register.record(membership_id, "golden")["membership"])
    cases = set(members) | ({triggering_case} if triggering_case else set())
    return {"cases": sorted(cases), "golden": members, "stale": stale, "membership_id": membership_id,
            "criteria": [c["id"] for c in policy.required], "repeats": policy.start_repeats(),
            "policy": {"version": policy.version, "digest": policy.digest}}


# -- the plugin's mutations, as effect targets ---------------------------------------


class PluginCheck:
    """check, with the effect key as its idempotency key: the plugin keeps a receipt."""

    name = "plugin.check"
    receipts = True
    request_fields = {"base_ref": DIGEST, "patch_set_id": DIGEST}
    result_fields = {"check_id": DIGEST, "passed": bool, "execution_digest": f"({DIGEST})?"}

    def __init__(self, plugin: Callable):
        self._plugin = plugin

    def perform(self, key, request, register):
        patch_set = register.record(request["patch_set_id"], "patch_set")
        if patch_set is None:
            raise TargetRefused("invalid_request")
        with closing(self._plugin()) as plugin:
            try:
                check = plugin.check(patch_set["patches"], base_ref=request["base_ref"],
                                     idempotency_key=key)
            except PluginRefused as refused:
                if refused.code == "unknown_result":
                    raise TargetUnknown() from None
                raise TargetRefused(refused.code) from None
        return self._result(check)

    @staticmethod
    def _result(check):
        return ({"check_id": check["id"], "passed": bool(check["passed"]),
                 "execution_digest": check.get("execution_digest") or ""}, [check])

    def recover(self, register, effect) -> None:
        """Only a committed positive receipt can resolve the original effect.
        This path cannot prepare or dispatch a check, even with a missing store.
        Executor I/O belongs to the shared bounded recovery queue."""
        request = dto(effect.request, self.request_fields)
        patch_set = register.record(request["patch_set_id"], "patch_set")
        if patch_set is None:
            return
        with closing(self._plugin()) as plugin:
            read = getattr(plugin, "read_check", None)
            if read is None:
                return
            try:
                check = read(idempotency_key=effect.key, budget_s=0, request_digest=digest({
                    "patches": patch_set["patches"], "base_ref": request["base_ref"]}))
            except PluginRefused:
                return  # absence, mismatch and uncertainty are never negative proof
        result, records = self._result(check)
        result = dto(result, self.result_fields, "invalid_result")
        register.ledger.finish(effect.key, "succeeded", result_ref=canonical_json(result).decode(),
                               records=records)


class PluginSubmit:
    """submit_run: the plugin keeps a receipt per idempotency key."""

    name = "plugin.submit_run"
    receipts = True
    request_fields = {"kind": "baseline|dry_run", "check_id": DIGEST, "case_ids": [NAME],
                      "repeats": int, "tier": "full|cached"}
    result_fields = {"operation_id": ID}

    def __init__(self, plugin: Callable):
        self._plugin = plugin

    def perform(self, key, request, register):
        # Every planned attempt is an intent in the register before the plugin
        # can queue any of them. A definite refusal means none will run; an
        # ambiguous failure leaves them blocking.
        register_attempts(register.ledger, key, request["case_ids"], request["repeats"])
        with closing(self._plugin()) as plugin:
            try:
                operation_id = plugin.submit_run(
                    {"kind": request["kind"], "check_evidence_id": request["check_id"],
                     "case_ids": request["case_ids"], "repeats": request["repeats"],
                     "tier": request["tier"]}, idempotency_key=key)
            except PluginRefused as refused:
                if refused.code == "unknown_result":
                    raise TargetUnknown() from None
                settle_unsent(register.ledger, key)
                raise TargetRefused(refused.code) from None
        return {"operation_id": operation_id}, []

    def recover(self, ledger, effect) -> str | None:
        """The positive read-back for a submission whose answer was lost: the same
        call under the same key and request. The plugin keeps a receipt per key,
        so this returns the original operation (or, had the first call never
        arrived, makes it now, once, under that key). Its outcome is recorded:
        a late result resolves an unknown, never rewrites it."""
        request = effect.request
        with closing(self._plugin()) as plugin:
            try:
                operation_id = plugin.submit_run(
                    {"kind": request["kind"], "check_evidence_id": request["check_id"],
                     "case_ids": request["case_ids"], "repeats": request["repeats"],
                     "tier": request["tier"]}, idempotency_key=effect.key)
            except PluginRefused as refused:
                if refused.code == "unknown_result":
                    return None
                ledger.finish(effect.key, "failed", code=refused.code)
                settle_unsent(ledger, effect.key)
                return None
        result = dto({"operation_id": operation_id}, self.result_fields, "invalid_result")
        ledger.finish(effect.key, "succeeded", result_ref=canonical_json(result).decode())
        return operation_id


# -- driving, grading, recording ------------------------------------------------------


def drive(register, plugin, *, parent_key: str, operation_id: str,
          heartbeat: Callable[[], None] = lambda: None, idle_s: float = 0.2) -> dict:
    """Advance the operation until it is terminal, then reconcile every planned
    attempt's intent from the plugin's receipts and keep the operation view."""
    while True:
        driver = getattr(plugin, "local_driver", None)
        ran = driver(limit=1, operation_id=operation_id) if driver else 0
        heartbeat()
        view = plugin.get_operation(operation_id)
        reconcile_attempts(register.ledger, parent_key, view)
        if view["status"] in TERMINAL:
            break
        if not ran:
            time.sleep(idle_s)  # another worker holds a claim; wait for it or its lease
    operation = record("operation", {"operation_id": operation_id,
                                     **{k: v for k, v in view.items() if k != "id"}})
    keep(register, [operation])
    return {"operation_record_id": operation["id"], "status": view["status"]}


def grade(register, plugin, *, operation_id: str, answer_key_ref: str) -> dict:
    grading = plugin.grade(operation_id, answer_key_ref=answer_key_ref)
    keep(register, [grading])
    return {"grading_id": grading["id"],
            "results": [[r["case_id"], r["field"], r["repeat"], r["result"]]
                        for r in grading["results"]]}


def results(rows: list) -> dict:
    """Compact grading rows back into (case, criterion) -> [True | False | None]."""
    return results_by_pair([{"results": [
        {"case_id": c, "field": f, "repeat": r, "result": res} for c, f, r, res in rows]}])


def latest_noise_floor(register, execution_digest: str) -> str | None:
    """The latest noise floor measured for exactly this reference execution."""
    return register.find_record("noise_floor", "reference.execution_digest", execution_digest)


def find_baseline(register, compatibility: str) -> str | None:
    """A completed, compatible baseline, unless anything behind it is unsettled."""
    found = register.find_record("baseline", "compatibility", compatibility)
    if found and register.unsettled_under(register.record(found, "baseline")["source_effects"]):
        return None
    return found


def record_arm(register, kind: str, *, check_id: str, operation_record_ids: list[str],
               grading_ids: list[str], policy: Policy, case_ids) -> str:
    """An arm, pinning the effects that submitted its operations, found in the ledger."""
    operations = [register.record(o, "operation") for o in operation_record_ids]
    ops = {o["operation_id"] for o in operations}
    submitted = register.submissions(ops)
    if set(submitted) != ops:
        raise ValueError("every operation in an arm is submitted through a recorded effect")
    check = register.record(check_id, "check")
    arm = arm_record(kind, check=check, operations=operations,
                     gradings=[register.record(g, "grading") for g in grading_ids],
                     policy=policy, case_ids=case_ids, source_effects=list(submitted.values()))
    bound_arm(register, _need(register), arm, kind, check, policy)  # what every gate will check, now
    keep(register, [arm])
    return arm["id"]


def reviewer_labels(register, plugin, reviewer: Reviewer, *, ruling_id: str, version: int,
                    regressions: dict[str, list[str]], baseline_id: str, candidate_id: str,
                    actor: str) -> dict:
    """Ask the judge about each regressed case. Labels show only if a passing
    qualification is bound to this judge; the record keeps the citations."""
    content = register.ruling_content(ruling_id, version)
    candidate = register.record(candidate_id, "candidate")
    gradings = [register.record(g, "grading") for g in candidate["grading_ids"]]
    base = [register.record(g, "grading") for g in register.record(baseline_id, "baseline")["grading_ids"]]
    pairs = classify_plan(sorted(regressions), sorted({c for cs in regressions.values() for c in cs}),
                          results_by_pair(base), results_by_pair(gradings))
    facts = []
    for case_id, crits in sorted(regressions.items()):
        view = plugin.get_case(case_id, actor=actor)["view"]
        facts.append(regression_facts(
            case_id, crits, pairs, gradings, ruling_id=ruling_id, statement=content["statement"],
            scope=content["scope"], strata={d: view[d] for d in content["scope"]}))
    qualification_id = register.find_record("reviewer_qualification", "reviewer", reviewer.binding)
    qualification = register.record(qualification_id, "reviewer_qualification") if qualification_id else None
    reviewed = review(reviewer, facts, qualification, ruling_id=ruling_id, baseline_id=baseline_id,
                      candidate_evidence_id=candidate_id)
    keep(register, [reviewed])
    return {"reviewer_record_id": reviewed["id"],
            "labels": [[item["case_id"], item["label"]] for item in reviewed["labels"]]}


def record_evaluation(register, *, workflow_id: str, request: dict, plan_: dict, check_ids: dict,
                      baseline_id: str, candidate_id: str, reviewer_record_ids: list[str],
                      noise_floor_id: str | None, created_at: str,
                      expected_value_revisions: list[dict] = ()) -> str:
    """The evaluation context a subject pins: every id the gate resolves."""
    baseline = register.record(baseline_id, "baseline")
    candidate = register.record(candidate_id, "candidate")
    evaluation = record("evaluation", {
        "workflow_id": workflow_id,
        "request_digest": digest(request),
        "profile": {"name": request["profile"], "version": request["profile_version"]},
        "ruling": {"id": request["ruling_id"], "version": request["ruling_version"]},
        "policy": plan_["policy"],
        "base_ref": request["base_ref"],
        "triggering_case": request["triggering_case"],
        "golden": {"ref": request["golden_ref"], "membership_id": plan_["membership_id"],
                   "cases": plan_["golden"], "stale": plan_["stale"]},
        "check_evidence_id": check_ids["candidate"],
        "reference_check_id": check_ids["reference"],
        "baseline_id": baseline_id,
        "candidate_evidence_id": candidate_id,
        "grading": {"baseline": baseline["grading_ids"], "candidate": candidate["grading_ids"]},
        "answer_key_ref": candidate["answer_key_ref"],
        "expected_value_revisions": list(expected_value_revisions),
        "reviewer_record_ids": sorted(reviewer_record_ids),
        "noise_floor_id": noise_floor_id,
        "tier": {"requested": request.get("tier", "full"), "reuse": candidate["reuse"]},
        "created_at": created_at,
    })
    keep(register, [evaluation])
    return evaluation["id"]


def materialise(register, plugin, manifest_id: str, value: dict, *, answer_key_ref: str,
                request_id: str) -> dict:
    """The target writes exactly the signed revision; the register records it."""
    made = plugin.materialise_revision(register.record(manifest_id, "revision_manifest"), value,
                                       answer_key_ref=answer_key_ref,
                                       signatures=register.revision_signatures(manifest_id))
    register.record_revision(manifest_id, rev_id=made["rev_id"], content_hash=made["content_hash"],
                             answer_key_ref=made["answer_key_ref"], request_id=request_id)
    return made


def regrade(register, plugin, evaluation_id: str, *, answer_key_ref: str, created_at: str) -> str:
    """Grade both arms again from retained artifacts against a new answer key.

    No new execution or repeat: the same operations, new grading records. Which
    expected answers changed is derived from the gradings, and each must be a
    revision signed for this evaluation and materialised; otherwise nothing is
    recorded. The result is a new evaluation, so pinning it is a new subject.
    """
    old = register.record(evaluation_id, "evaluation")
    if not register.is_original(old):
        raise ValueError("regrade the original evaluation, graded against its checks' base")
    policy = Policy.from_document(register.profile_document(
        old["profile"]["name"], old["profile"]["version"])["evaluation"])
    regraded, original = {}, {}
    for kind, arm_id in (("baseline", old["baseline_id"]), ("candidate", old["candidate_evidence_id"])):
        arm = register.record(arm_id, kind)
        original |= arm["expected_revisions"]
        operations = [register.record(o, "operation") for o in arm["operation_record_ids"]]
        regraded[kind] = (arm, [grade(register, plugin, operation_id=o["operation_id"],
                                      answer_key_ref=answer_key_ref)["grading_id"] for o in operations])
    current = expected_revisions([register.record(g, "grading") for _, gs in regraded.values() for g in gs])
    revisions = []
    for case, rev in sorted(current.items()):
        if rev == original.get(case):
            continue
        found = register.revision(rev["rev_id"], rev["content_hash"])
        manifest = (found or {}).get("manifest") or {}
        if (not found or found["signers"] != {"author", "validator"}
                or manifest.get("evaluation_id") != evaluation_id or manifest.get("old") != original.get(case)):
            raise ValueError(f"{case}'s expected answer changed without a revision signed for this "
                             "evaluation")
        revisions.append({"rev_id": rev["rev_id"], "content_hash": rev["content_hash"]})
    arms = {kind: record_arm(register, kind, check_id=arm["reference"]["check_id"],
                             operation_record_ids=arm["operation_record_ids"], grading_ids=gradings,
                             policy=policy, case_ids=arm["case_ids"])
            for kind, (arm, gradings) in regraded.items()}
    baseline, candidate = (register.record(arms[k], k) for k in ("baseline", "candidate"))
    evaluation = record("evaluation", {
        **{k: v for k, v in old.items() if k not in ("id", "kind")},
        "baseline_id": arms["baseline"], "candidate_evidence_id": arms["candidate"],
        "grading": {"baseline": baseline["grading_ids"], "candidate": candidate["grading_ids"]},
        "answer_key_ref": answer_key_ref,
        "expected_value_revisions": sorted(revisions, key=lambda r: r["rev_id"]),
        "regraded_from": evaluation_id,
        "created_at": created_at,
    })
    keep(register, [evaluation])
    return evaluation["id"]


def record_noise_floor(register, *, workflow_id: str, check_id: str, grading_ids: dict,
                       policy: Policy, k: int) -> str:
    """The reference against itself; criteria that flip beyond the rule are unstable."""
    first, second = ([register.record(g, "grading") for g in grading_ids[arm]]
                     for arm in ("first", "second"))
    check = register.record(check_id, "check")
    floor = record("noise_floor", {
        "workflow_id": workflow_id, "reference": {"check_id": check_id,
                                                  "execution_digest": check["execution_digest"]},
        "k": k, "policy": {"version": policy.version, "digest": policy.digest},
        "grading_ids": grading_ids,
        "criteria": noise_floor(results_by_pair(first), results_by_pair(second),
                                [c["id"] for c in policy.required]),
    })
    keep(register, [floor])
    return floor["id"]
