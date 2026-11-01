"""Where evidence comes from: every expected-value change, label, repeat and
effect behind a subject is derived from authoritative records, never from a
list someone supplied."""

import json
import secrets
from contextlib import closing

import pytest

from eitl.canonical import digest
from eitl.effects import EffectFailed, child_key, perform
from eitl.evaluation import (
    PluginCheck,
    PluginSubmit,
    grade,
    keep,
    materialise,
    policy_for,
    record_arm,
    regrade,
    store_patches,
)
from eitl.evidence import Decision, record
from eitl.execution import LocalExecutor
from eitl.ids import timestamp, utc_now
from eitl.ledger import LedgerRefused
from eitl.plugin import PluginRefused
from eitl.register import Refused
from flow import BROAD_RULES, RULING_RULES, create_ruling, evaluate, make_world, pin
from refunds.harness import RefundsHarness
from refunds.plugin import RefundsPlugin
from refunds.policy import SENSITIVE_FIELDS
from test_evidence import VALUE, clear, gate, labels, manifest_for, qualified, rid, sign

# End-to-end on the refunds target with real sandboxed attempts: the deep tier
# (`uv run --group temporal pytest -m deep`); step acceptance needs all three tiers.
pytestmark = pytest.mark.deep

EU_SUB = {"region": ["EU"], "product": ["subscription"]}


@pytest.fixture
def world(tmp_path):
    w = make_world(tmp_path)
    yield w
    w.register.close()


def signed_revision(world, evaluation, case="case_047"):
    reg = world.register
    manifest = manifest_for(world, evaluation, case)
    reg.sign_revision(manifest["id"], capacity="author", actor="ana", request_id=rid())
    reg.sign_revision(manifest["id"], capacity="validator", actor="ben", request_id=rid())
    with closing(world.plugin()) as plugin:
        return materialise(reg, plugin, manifest["id"], VALUE, answer_key_ref=world.base, request_id=rid())


def regraded_by_hand(world, evaluation, answer_key_ref, revisions):
    """What a caller could record without regrade(): both arms graded against
    another answer key, listing whatever revisions it likes."""
    reg = world.register
    old = reg.record(evaluation, "evaluation")
    policy = policy_for(reg, "refunds", 1)
    arms = {}
    with closing(world.plugin()) as plugin:
        for kind, arm_id in (("baseline", old["baseline_id"]), ("candidate", old["candidate_evidence_id"])):
            arm = reg.record(arm_id, kind)
            gradings = [grade(reg, plugin, operation_id=reg.record(o, "operation")["operation_id"],
                              answer_key_ref=answer_key_ref)["grading_id"] for o in arm["operation_record_ids"]]
            arms[kind] = record_arm(reg, kind, check_id=arm["reference"]["check_id"],
                                    operation_record_ids=arm["operation_record_ids"], grading_ids=gradings,
                                    policy=policy, case_ids=arm["case_ids"])
    forged = record("evaluation", {
        **old, "baseline_id": arms["baseline"], "candidate_evidence_id": arms["candidate"],
        "grading": {k: reg.record(arms[k], k)["grading_ids"] for k in arms},
        "answer_key_ref": answer_key_ref, "expected_value_revisions": revisions,
        "regraded_from": evaluation, "created_at": timestamp(utc_now())})
    keep(reg, [forged])
    return forged["id"]


def test_an_unsigned_or_foreign_rewrite_never_erases_a_real_regression(world):
    """A real regression (case_047 is outside this ruling's scope) can't be made to
    disappear by grading against a rewritten answer key nobody signed for it."""
    reg = world.register
    patches = world.patches(BROAD_RULES)
    real = create_ruling(world, patches, scope=EU_SUB)
    evaluation = evaluate(world, real, patches, workflow_id="wf-real", reviewer=qualified(world))
    pin(world, real, evaluation)
    assert labels(world, evaluation)[1] == {"case_047": "real"}
    with closing(world.plugin()) as plugin, pytest.raises(PluginRefused, match="unsigned_revision"):
        plugin.materialise_revision(manifest_for(world, evaluation, "case_047"), VALUE,
                                    answer_key_ref=world.base, signatures=[])
    # A rewrite legitimately signed for another ruling's evaluation.
    other = create_ruling(world, patches)
    other_evaluation = evaluate(world, other, patches, workflow_id="wf-other", reviewer=qualified(world))
    made = signed_revision(world, other_evaluation)
    with closing(world.plugin()) as plugin, pytest.raises(ValueError, match="without a revision signed"):
        regrade(reg, plugin, evaluation, answer_key_ref=made["answer_key_ref"],
                created_at=timestamp(utc_now()))
    rev = [{"rev_id": made["rev_id"], "content_hash": made["content_hash"]}]
    for listed, reason in (([], "an expected answer changed without being listed as a revision"),
                           (rev, f"expected-value revision {made['rev_id']} is not signed for this "
                                 "comparison and materialised")):
        pin(world, real, regraded_by_hand(world, evaluation, made["answer_key_ref"], listed))
        clear(reg, real)
        result = gate(world, real)
        assert result.decision is Decision.FAIL and reason in result.reasons
        with pytest.raises(Refused, match="gate fail"):
            sign(reg, real, "ana", "author")


def test_a_label_counts_only_from_the_manifests_own_evaluation(world):
    """Ruling A's reviewer labelled case_047 intended; ruling B's labelled it real.
    B's manifest can't borrow A's label, and can't drop a regressed criterion."""
    reg = world.register
    patches = world.patches(BROAD_RULES)
    a = create_ruling(world, patches)
    evaluation_a = evaluate(world, a, patches, workflow_id="wf-a", reviewer=qualified(world))
    b = create_ruling(world, patches, scope=EU_SUB)
    evaluation_b = evaluate(world, b, patches, workflow_id="wf-b", reviewer=qualified(world))
    assert labels(world, evaluation_a)[1] == {"case_047": "intended"}
    assert labels(world, evaluation_b)[1] == {"case_047": "real"}
    borrowed = manifest_for(world, evaluation_b, "case_047")
    with pytest.raises(Refused, match="a real regression can't be signed away"):
        reg.sign_revision(borrowed["id"], capacity="author", actor="ana", request_id=rid())
    # Naming A's evaluation from B's ruling is refused outright.
    crossed = record("revision_manifest", {**manifest_for(world, evaluation_a, "case_047"), "ruling_id": b})
    keep(reg, [crossed])
    with pytest.raises(Refused, match="not_this_comparison"):
        reg.sign_revision(crossed["id"], capacity="author", actor="ana", request_id=rid())
    partial = manifest_for(world, evaluation_a, "case_047",
                           regressions=[{"case_id": "case_047", "criteria": ["decision"]}])
    with pytest.raises(Refused, match="incomplete"):
        reg.sign_revision(partial["id"], capacity="author", actor="ana", request_id=rid())
    stale_old = record("revision_manifest", {**manifest_for(world, evaluation_a, "case_047"),
                                             "old": {"rev_id": "rev_x", "content_hash": digest("x")}})
    keep(reg, [stale_old])
    with pytest.raises(Refused, match="not_this_comparison"):
        reg.sign_revision(stale_old["id"], capacity="author", actor="ana", request_id=rid())


class LoseOnce(LocalExecutor):
    """The first case attempt's process runs to the end; its result never arrives."""

    lost = False

    def run(self, request):
        result = super().run(request)
        if not self.lost and not request.run_key.startswith("check"):
            self.lost = True
            raise ConnectionResetError("completion lost after the process finished")
        return result


def test_a_baseline_with_an_unknown_source_attempt_is_never_reused_or_accepted(world):
    reg = world.register
    world.executor = LoseOnce()
    patches = world.patches(RULING_RULES)
    first = create_ruling(world, patches)
    tainted = evaluate(world, first, patches, workflow_id="wf-lost")
    pin(world, first, tainted)
    clear(reg, first)
    assert not gate(world, first).passed
    baseline = reg.record(tainted, "evaluation")["baseline_id"]
    assert reg.unsettled_under(reg.record(baseline, "baseline")["source_effects"])
    second = create_ruling(world, patches)
    fresh = evaluate(world, second, patches, workflow_id="wf-reuse")
    assert reg.record(fresh, "evaluation")["baseline_id"] != baseline  # not reused
    # Pinned anyway, the tainted baseline blocks every gate.
    ctx = reg.record(fresh, "evaluation")
    forced = record("evaluation", {**ctx, "baseline_id": baseline,
                                   "grading": {**ctx["grading"],
                                               "baseline": reg.record(baseline, "baseline")["grading_ids"]}})
    keep(reg, [forced])
    pin(world, second, forced["id"])
    clear(reg, second)
    result = gate(world, second)
    assert not result.passed
    assert any("behind the arms are started or unknown" in r for r in result.reasons)


def test_one_execution_counts_once_however_often_it_is_referenced(world):
    """One repeat per arm is undecided. Listing the same operation and grading three
    times doesn't make three repeats, and a regrade never adds one."""
    reg = world.register
    patches = world.patches(RULING_RULES)
    ruling = create_ruling(world, patches)
    evaluation = evaluate(world, ruling, patches, workflow_id="wf-one", repeats=1)
    pin(world, ruling, evaluation)
    clear(reg, ruling)
    assert not gate(world, ruling).passed
    ctx = reg.record(evaluation, "evaluation")
    old = reg.record(ctx["baseline_id"], "baseline")
    with pytest.raises(ValueError, match="exactly once"):
        record_arm(reg, "baseline", check_id=old["reference"]["check_id"],
                   operation_record_ids=old["operation_record_ids"] * 3,
                   grading_ids=old["grading_ids"] * 3, policy=policy_for(reg, "refunds", 1),
                   case_ids=old["case_ids"])
    # Written by hand, past arm_record: still one execution per (operation, case, repeat).
    tripled = record("baseline", {**old, "operation_record_ids": old["operation_record_ids"] * 3,
                                  "grading_ids": old["grading_ids"] * 3})
    with closing(world.plugin()) as plugin:  # a second grading of the same operation
        regraded = grade(reg, plugin, operation_id=reg.record(old["operation_record_ids"][0],
                                                              "operation")["operation_id"],
                         answer_key_ref=world.base)["grading_id"]
    doubled = record("baseline", {**old, "grading_ids": old["grading_ids"] + [regraded]})
    # One grading per operation, but its rows repeated inside it.
    genuine = reg.record(old["grading_ids"][0], "grading")
    repeated = record("grading", {**genuine, "results": genuine["results"] * 3})
    keep(reg, [repeated])
    inside = record("baseline", {**old, "grading_ids": [repeated["id"]]})
    for forged in (tripled, doubled, inside):
        keep(reg, [forged])
        evidence = record("evaluation", {**ctx, "baseline_id": forged["id"],
                                         "grading": {**ctx["grading"], "baseline": forged["grading_ids"]}})
        keep(reg, [evidence])
        pin(world, ruling, evidence["id"])
        clear(reg, ruling)
        assert not gate(world, ruling).passed


class Eager(RefundsPlugin):
    """A queue worker wins the race and runs an attempt the moment it's queued."""

    seen: list = []
    register = None

    def submit_run(self, request, *, idempotency_key):
        op = super().submit_run(request, idempotency_key=idempotency_key)
        Eager.seen.append(len([e for e in self.register.ledger.effects() if e.parent == idempotency_key]))
        self.run_pending(limit=1, operation_id=op)
        return op


def test_every_planned_attempt_is_registered_before_the_plugin_can_queue_it(world):
    reg = world.register
    reg.ledger.reserve("scope", "wf")
    check = perform(reg, PluginCheck(world.plugin), "eitl-check", scope="scope", workflow_id="wf",
                    occurrence="check", kind="check", deadline=None,
                    request={"base_ref": world.base, "patch_set_id": store_patches(reg, [])})
    Eager.seen, Eager.register = [], reg
    world.plugin_class = Eager
    perform(reg, PluginSubmit(world.plugin), "eitl-parent", scope="scope", workflow_id="wf",
            occurrence="submit/0", kind="submit", deadline=None,
            request={"kind": "baseline", "check_id": check["check_id"], "case_ids": ["case_048"],
                     "repeats": 1, "tier": "full"})
    assert Eager.seen == [1]  # the intent existed before the plugin could dispatch
    with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
        reg.ledger.admit("scope", "successor")


class Refusing(RefundsPlugin):
    def submit_run(self, request, *, idempotency_key):
        raise PluginRefused("unknown_case", "no such case")


class LostSubmit(RefundsPlugin):
    def submit_run(self, request, *, idempotency_key):
        super().submit_run(request, idempotency_key=idempotency_key)
        raise ConnectionResetError("the response was lost")


@pytest.mark.parametrize("plugin_class, state", [(Refusing, "not_dispatched"), (LostSubmit, None)])
def test_a_refused_submission_settles_its_attempts_and_a_lost_one_keeps_them_blocking(
        world, plugin_class, state):
    reg = world.register
    reg.ledger.reserve("scope", "wf")
    check = perform(reg, PluginCheck(world.plugin), "eitl-check", scope="scope", workflow_id="wf",
                    occurrence="check", kind="check", deadline=None,
                    request={"base_ref": world.base, "patch_set_id": store_patches(reg, [])})
    world.plugin_class = plugin_class
    with pytest.raises(EffectFailed):
        perform(reg, PluginSubmit(world.plugin), "eitl-parent", scope="scope", workflow_id="wf",
                occurrence="submit/0", kind="submit", deadline=None,
                request={"kind": "baseline", "check_id": check["check_id"], "case_ids": ["case_048"],
                         "repeats": 2, "tier": "full"})
    children = [reg.ledger.effect(child_key("eitl-parent", f"attempt/case_048/{r}")) for r in (0, 1)]
    assert [c.state for c in children] == [state, state]


class EchoAccount(LocalExecutor):
    """A bad target output: the planted case's account id echoed as its reason code."""

    def __init__(self, case_id):
        super().__init__()
        self.case_id = case_id

    def run(self, request):
        record_, files = super().run(request)
        if not request.run_key.startswith("check"):
            case = json.loads(request.inputs["case.json"])
            if case["case_id"] == self.case_id:
                decision = json.loads(files["out/decision.json"])
                files["out/decision.json"] = json.dumps(decision | {"reason_code": case["account_id"]}).encode()
                usage = json.loads(files["out/model_calls.json"])
                files["out/model_calls.json"] = json.dumps(
                    [u | {"model": case["account_id"], "route": case["customer_email"]}
                     for u in usage]).encode()
        return record_, files


@pytest.mark.parametrize("prefix", ["CANARY", "canary"])
def test_a_target_value_outside_its_enum_never_leaves_the_plugin(world, prefix):
    """Canaries planted in every sensitive field; the target echoes them into a
    graded field and into its model metadata. A lowercase canary looks just like a
    model id; it still doesn't match the configured route, so nothing reaches the
    register."""
    case_id = f"fixture-{secrets.token_hex(4)}"
    fields = {f: f"{prefix}{secrets.token_hex(8)}" for f in SENSITIVE_FIELDS}
    with closing(world.plugin()) as plugin:
        plugin.conformance_load_fixtures([RefundsHarness(plugin).make_fixture(case_id, fields)])
        full = plugin.get_full_case(case_id, token=plugin.grant_full_case(case_id, actor="ana"), actor="ana")
        assert all(c.lower() in str(full[f]).lower() for f, c in fields.items())
    world.executor = EchoAccount(case_id)
    patches = world.patches(RULING_RULES)
    ruling = create_ruling(world, patches, triggering=case_id)
    evaluation = evaluate(world, ruling, patches, workflow_id="wf-echo")
    dump = "\n".join(world.register._db.iterdump()).lower()
    assert [f for f, c in fields.items() if c.lower() in dump] == []
    candidate = world.register.record(world.register.record(evaluation, "evaluation")["candidate_evidence_id"],
                                      "candidate")
    rows = [r for g in candidate["grading_ids"] for r in world.register.record(g, "grading")["results"]
            if r["case_id"] == case_id and r["field"] == "reason_code"]
    assert rows and {r["actual_value"] for r in rows} == {"invalid_output"}
    assert {r["result"] for r in rows} == {"fail"}
    operations = [world.register.record(o, "operation") for o in candidate["operation_record_ids"]]
    usage = [m for o in operations for a in o["attempts"] if a["case_id"] == case_id for m in a["model"]]
    assert usage and all(m["model"] == m["route"] == "invalid_output" for m in usage)
    assert {m["provider"] for m in usage} == {"fake"}  # the configured route still exports


def test_a_regrade_relabelled_as_an_original_still_needs_its_signed_revisions(world):
    """The regraded evidence of a real regression, re-recorded without its link to the
    original and with its declared base pointed at the rewritten answer key. The base
    comes from the reference check's own tree, so it is still a regrade."""
    reg = world.register
    patches = world.patches(BROAD_RULES)
    real = create_ruling(world, patches, scope=EU_SUB)
    evaluation = evaluate(world, real, patches, workflow_id="wf-real", reviewer=qualified(world))
    other = create_ruling(world, patches)
    made = signed_revision(world, evaluate(world, other, patches, workflow_id="wf-other",
                                           reviewer=qualified(world)))
    regraded = reg.record(regraded_by_hand(world, evaluation, made["answer_key_ref"], []), "evaluation")
    unlinked = {k: v for k, v in regraded.items() if k != "regraded_from"}
    for laundered, reason in (
            (unlinked, "an expected answer changed without being listed as a revision"),
            (unlinked | {"base_ref": made["answer_key_ref"],
                         "golden": unlinked["golden"] | {"ref": made["answer_key_ref"]}},
             "the evaluation's declared base isn't its checks' base")):
        forged = record("evaluation", laundered)
        keep(reg, [forged])
        pin(world, real, forged["id"])
        clear(reg, real)
        result = gate(world, real)
        assert not result.passed and reason in result.reasons
        with pytest.raises(Refused, match="gate"):
            sign(reg, real, "ana", "author")
    assert reg._db.execute("SELECT count(*) FROM decisions WHERE kind = 'revision_signature' AND ref IN "
                           "(SELECT id FROM records WHERE json_extract(body, '$.ruling_id') = ?)",
                           (real,)).fetchone() == (0,)
