"""Step 3: evidence, end to end on the refunds target and its plugin, through the
real EvidenceGate (EITL-16, 18, 19, 20, 21, 22, 23, 26, 27)."""

import json
import sqlite3
import sys
import uuid
from contextlib import closing
from datetime import timedelta

import pytest

from eitl.seals import DEVELOPMENT_SEAL

from eitl.canonical import digest
from eitl.effects import EffectFailed, effect_key, perform
from eitl.evaluation import (
    PluginCheck,
    materialise,
    PluginSubmit,
    keep,
    policy_for,
    regrade,
    store_patches,
)
from eitl.evidence import (
    REUSE_UNAVAILABLE,
    EvidenceGate,
    Reviewer,
    arm_record,
    Policy,
    qualify,
    record,
    revision_manifest,
)
from eitl.execution import LocalExecutor
from eitl.gates import GATES, Decision, GateResult
from eitl.identity import DEVELOPMENT_SIGNING
from eitl.ids import timestamp, utc_now
from eitl.plugin import PluginRefused
from eitl.register import Refused, Register
from refunds.fake_model import FakeJudge
from shipping import Shop
from flow import (
    BROAD_RULES,
    IDENTITIES,
    RULES,
    RULING_RULES,
    SPILL_RULES,
    STATEMENT,
    create_ruling,
    evaluate,
    make_world,
    pin,
)

# End-to-end on the refunds target with real sandboxed attempts: the deep tier
# (`uv run --group temporal pytest -m deep`); step acceptance needs all three tiers.
pytestmark = pytest.mark.deep

VALUE = {"decision": "manual_review", "reason_code": "NEEDS_REVIEW"}


def rid():
    return str(uuid.uuid4())


def sign(reg, ruling_id, actor, capacity, decision="approve", reason=""):
    if (capacity, decision) == ("author", "approve") and reg.get(ruling_id).state == "draft":
        reg.review_conflicts(ruling_id, subject_id=reg.get(ruling_id).subject_id, actor=actor)  # the author proposes with the current review
    return reg.sign(ruling_id, subject_id=reg.get(ruling_id).subject_id, capacity=capacity,
                    decision=decision, actor=actor, request_id=rid(), reason=reason)


def clear(reg, ruling_id):
    reg.clear_tripwire(ruling_id, subject_id=reg.get(ruling_id).subject_id, actor="lee",
                       reason="the outcome movement is the ruling's intent", request_id=rid())


def gate(world, ruling_id, which="validate"):
    return EvidenceGate().evaluate(which, world.register.subject(ruling_id).manifest, world.register)


def judge():
    return Reviewer(FakeJudge(), model="fake-judge-1", prompt="Label each regression.", version="1")


def facts(case_id, statement, scope, strata, candidate):
    return {"case_id": case_id, "criteria": ["decision"], "rev_id": "rev_x", "ruling_id": "rul_x",
            "statement": statement, "scope": scope, "strata": strata,
            "delta": {"decision": {"expected": "deny", "candidate": candidate}}, "classes": {}}


US_HW = {"region": ["US"], "product": ["hardware"]}
LABELLED = [  # expert-labelled regressions the judge is evaluated against
    (facts("e1", STATEMENT, US_HW, {"region": "US", "product": "hardware"}, "manual_review"), "intended"),
    (facts("e2", STATEMENT, US_HW, {"region": "EU", "product": "subscription"}, "manual_review"), "real"),
    (facts("e3", "Late claims need care.", US_HW, {"region": "US", "product": "hardware"}, "deny"),
     "cannot_judge"),
]


def qualified(world):
    reviewer = judge()
    keep(world.register, [qualify(reviewer, LABELLED)])
    return reviewer


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    w = make_world(tmp_path_factory.mktemp("evidence"))
    yield w
    w.register.close()


def evaluated(world, rules, *, statement=STATEMENT, reviewer=None, **kwargs):
    patches = world.patches(rules)
    ruling_id = create_ruling(world, patches, statement=statement)
    evaluation = evaluate(world, ruling_id, patches, workflow_id=f"wf-{ruling_id}", reviewer=reviewer,
                          **kwargs)
    pin(world, ruling_id, evaluation)
    return ruling_id, evaluation


def test_complete_evidence_passes_every_gate_and_the_ruling_ships(tmp_path):
    world = make_world(tmp_path)
    shop = Shop(world)
    reg = world.register
    ruling_id, _ = evaluated(world, RULING_RULES)
    sign(reg, ruling_id, "ana", "author")
    clear(reg, ruling_id)
    sign(reg, ruling_id, "ben", "validator")
    assert reg.get(ruling_id).state == "validated"
    assert shop.build("2026-W45").included == (ruling_id,)
    shop.ship("2026-W45")
    assert reg.get(ruling_id).state == "merged"
    world.register.close()


def test_a_tripped_tripwire_needs_the_lead_whoever_signed(world):
    """EITL-18."""
    reg = world.register
    ruling_id, _ = evaluated(world, RULING_RULES)
    sign(reg, ruling_id, "ana", "author")
    with pytest.raises(Refused, match="tripwire tripped: pending the expert lead"):
        sign(reg, ruling_id, "ben", "validator")
    assert reg.get(ruling_id).state == "proposed"
    with pytest.raises(Refused, match="role"):  # a validator can't clear it
        reg.clear_tripwire(ruling_id, subject_id=reg.get(ruling_id).subject_id, actor="ben",
                           reason="looks fine", request_id=rid())
    clear(reg, ruling_id)
    sign(reg, ruling_id, "ben", "validator")
    # The expedited route refuses a tripped tripwire even after the lead cleared it.
    sign(reg, ruling_id, "ana", "author", "expedite")
    with pytest.raises(Refused, match="tripwire tripped; an expedited ruling"):
        sign(reg, ruling_id, "ben", "validator", "expedite")
    assert reg.get(ruling_id).state == "validated"


class Switch:
    """Passes every gate until switched to the real one, to reach each later gate."""

    def __init__(self):
        self.real = None

    def evaluate(self, which, subject, source):
        if self.real is None:
            return GateResult(Decision.PASS)
        return self.real.evaluate(which, subject, source)


def test_insufficient_repeats_make_every_gate_refuse(tmp_path):
    """EITL-19: one repeat per arm can't prove determinism, so nothing classifies."""
    switch = Switch()
    world = make_world(tmp_path, gate=switch)
    shop = Shop(world)
    reg = world.register
    ruling_id, _ = evaluated(world, RULING_RULES, repeats=1)
    for which in GATES:
        result = gate(world, ruling_id, which)
        assert not result.passed and "case_048: decision undecided" in result.reasons
    switch.real = EvidenceGate()
    with pytest.raises(Refused, match="propose gate undecided"):
        sign(reg, ruling_id, "ana", "author")
    switch.real = None
    sign(reg, ruling_id, "ana", "author")
    switch.real = EvidenceGate()
    with pytest.raises(Refused, match="validate gate undecided"):
        sign(reg, ruling_id, "ben", "validator")
    switch.real = None
    sign(reg, ruling_id, "ben", "validator")
    switch.real = EvidenceGate()
    sign(reg, ruling_id, "ana", "author", "expedite")
    with pytest.raises(Refused, match="expedite gate"):
        sign(reg, ruling_id, "ben", "validator", "expedite")
    rc = shop.build("2026-W45")
    assert rc.included == () and rc.skipped == ((ruling_id, "release gate undecided"),)
    switch.real = None
    shop.build("2026-W46")
    shop.full_run("2026-W46")
    shop.review("2026-W46")
    switch.real = EvidenceGate()
    with pytest.raises(Refused, match="merge gate undecided"):
        reg.merge_release("refunds", "2026-W46", actor="eng")
    world.register.close()


class FailingAttempts(LocalExecutor):
    """Every case attempt exits with an error and writes no decision."""

    def run(self, request):
        if not request.run_key.startswith("check/"):
            request = type(request)(**{**request.__dict__,
                                       "command": (sys.executable, "-I", "-B", "-c", "raise SystemExit(3)")})
        return super().run(request)


def test_failed_runs_never_classify_unchanged(tmp_path):
    """EITL-20: the baseline ran; every candidate attempt failed. Nothing is unchanged."""
    world = make_world(tmp_path)
    patches = world.patches(RULING_RULES)
    first = create_ruling(world, patches)
    evaluate(world, first, patches, workflow_id="wf-baseline")  # a good baseline to reuse
    world.executor = FailingAttempts()
    ruling_id, _ = evaluated(world, RULING_RULES)
    result = gate(world, ruling_id)
    assert result.decision is Decision.UNDECIDED
    for case in ("case_002", "case_047"):  # cases that would be unchanged are undecided
        assert f"{case}: decision undecided" in result.reasons
    world.register.close()


def test_instability_never_removes_a_regression_at_the_gate(world):
    """EITL-21: the noise floor flags both criteria unstable; the regression still fails."""
    floor = record("noise_floor", {"criteria": {c: {"cases": 4, "flips": 2, "undecided": 0,
                                                    "unstable": True}
                                                for c in ("decision", "reason_code")}})
    keep(world.register, [floor])
    ruling_id, _ = evaluated(world, BROAD_RULES, noise_floor_id=floor["id"])
    result = gate(world, ruling_id)
    assert result.decision is Decision.FAIL
    assert "case_047: decision regresses" in result.reasons
    # Unstable criteria can block but never establish anything:
    assert "case_048: decision is unstable at the noise floor and can't gate" in result.reasons


def test_a_failing_invariant_blocks_the_ruling_from_reaching_proposed(world):
    """EITL-16: the closed-account rule no longer matches, so closed accounts get credited."""
    reg = world.register
    good_id, good = evaluated(world, RULING_RULES)
    bad_rules = RULES.replace('when = { account_status = "closed" }', 'when = { account_status = "x" }')
    patches = world.patches(bad_rules)
    key = effect_key("test", "wf-invariant", "check/candidate")
    reg.ledger.reserve("s", "wf-invariant")
    check = perform(reg, PluginCheck(world.plugin), key, scope="s", workflow_id="wf-invariant",
                    occurrence="check/candidate", kind="check",
                    request={"base_ref": world.base, "patch_set_id": store_patches(reg, patches)},
                    deadline=None)
    assert check["passed"] is False
    with pytest.raises(EffectFailed, match="check_failed"):  # and no run is possible
        perform(reg, PluginSubmit(world.plugin), "eitl-x", scope="s", workflow_id="wf-invariant",
                occurrence="submit", kind="submit", request={
                    "kind": "dry_run", "check_id": check["check_id"], "case_ids": ["case_048"],
                    "repeats": 1, "tier": "full"}, deadline=None)
    # Even pinned alongside otherwise complete evidence, the failing check blocks.
    ruling_id = create_ruling(world, patches)
    ctx = reg.record(good, "evaluation")
    forged = record("evaluation", {**ctx, "ruling": {"id": ruling_id, "version": 1},
                                   "check_evidence_id": check["check_id"]})
    keep(reg, [forged])
    pin(world, ruling_id, forged["id"])
    with pytest.raises(Refused, match="propose gate fail: a check or invariant failed"):
        sign(reg, ruling_id, "ana", "author")
    assert reg.get(ruling_id).state == "draft"
    assert reg.get(good_id).state == "draft"


def manifest_for(world, evaluation_id, case_id, *, label="intended", regressions=None):
    """One case's complete replacement: both graded criteria regress on these cases."""
    reg = world.register
    ctx = reg.record(evaluation_id, "evaluation")
    baseline = reg.record(ctx["baseline_id"], "baseline")
    m = revision_manifest(ruling_id=ctx["ruling"]["id"],
                          regressions=regressions or [{"case_id": case_id,
                                                       "criteria": ["decision", "reason_code"]}],
                          old=baseline["expected_revisions"][case_id], new_content_hash=digest(VALUE),
                          evaluation_id=evaluation_id, policy_version=ctx["policy"]["version"],
                          label=label)
    keep(reg, [m])
    return m


def labels(world, evaluation_id):
    reg = world.register
    (reviewer_id,) = reg.record(evaluation_id, "evaluation")["reviewer_record_ids"]
    return reviewer_id, {i["case_id"]: i["label"] for i in reg.record(reviewer_id, "reviewer")["labels"]}


def sign_revision(reg, manifest, actor, capacity):
    return reg.sign_revision(manifest["id"], capacity=capacity, actor=actor, request_id=rid())


def test_only_intended_regressions_are_signed_away_one_by_one_by_two_people(world):
    """EITL-22."""
    reg = world.register
    ruling_id, evaluation = evaluated(world, SPILL_RULES, reviewer=qualified(world))
    reviewer_id, got = labels(world, evaluation)
    assert got == {"case_002": "real", "case_047": "intended"}  # case_002 is outside the scope

    real = manifest_for(world, evaluation, "case_002", label="real")
    with pytest.raises(Refused, match="a real regression can't be signed away"):
        sign_revision(reg, real, "ana", "author")
    lying = manifest_for(world, evaluation, "case_002", label="intended")
    with pytest.raises(Refused, match="a real regression can't be signed away"):
        sign_revision(reg, lying, "ana", "author")
    raw = sqlite3.connect(world.root / "register.sqlite3", isolation_level=None)
    with pytest.raises(sqlite3.DatabaseError, match="one intended regression"):
        raw.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, "
                    "reason, at) VALUES ('x', 'revision_signature', ?, 'ana', 'author', 'approve', "
                    "'', 'now')", (real["id"],))

    batch = manifest_for(world, evaluation, "case_047", label="intended",
                         regressions=[{"case_id": "case_047", "criteria": ["decision"]},
                                      {"case_id": "case_048", "criteria": ["decision"]}])
    with pytest.raises(Refused, match="batch"):
        sign_revision(reg, batch, "ana", "author")
    with pytest.raises(sqlite3.DatabaseError, match="one intended regression"):
        raw.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, "
                    "reason, at) VALUES ('y', 'revision_signature', ?, 'ana', 'author', 'approve', "
                    "'', 'now')", (batch["id"],))

    with pytest.raises(Refused, match="only cannot_judge"):  # a real label isn't adjudicated away
        reg.adjudicate(reviewer_id, "case_002", "intended", actor="lee", reason="r", request_id=rid())
    one = manifest_for(world, evaluation, "case_047", label="intended")
    with pytest.raises(Refused, match="author signs first"):
        sign_revision(reg, one, "ben", "validator")
    with pytest.raises(Refused, match="role"):
        sign_revision(reg, one, "ben", "author")
    assert sign_revision(reg, one, "ana", "author") == {"author"}
    with pytest.raises(Refused, match="self_validation"):
        sign_revision(reg, one, "ana", "validator")
    with pytest.raises(Refused, match="each capacity once"):
        sign_revision(reg, one, "ana", "author")
    for n, person in enumerate(("ana", "eng")):  # by hand: the author, an engineer; neither counts nor blocks
        raw.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, "
                    "reason, at) VALUES (?, 'revision_signature', ?, ?, 'validator', "
                    "'approve', '', 'now')", (f"z{n}", one["id"], person))
    assert reg._revision_signers(one["id"]) == {"author"}
    assert sign_revision(reg, one, "ben", "validator") == {"author", "validator"}
    raw.close()


def test_withheld_labels_sign_nothing_and_cannot_judge_needs_an_expert(world):
    reg = world.register
    unqualified = Reviewer(FakeJudge(), model="fake-judge-1", prompt="untested prompt", version="9")
    _, evaluation = evaluated(world, BROAD_RULES, reviewer=unqualified)
    reviewer_id, got = labels(world, evaluation)
    assert got == {"case_047": "withheld"}
    hidden = manifest_for(world, evaluation, "case_047", label="intended")
    with pytest.raises(Refused, match="can't be signed away"):
        sign_revision(reg, hidden, "ana", "author")

    _, evaluation = evaluated(world, BROAD_RULES, statement="Late hardware claims need a closer look.",
                              reviewer=qualified(world))
    reviewer_id, got = labels(world, evaluation)
    assert got == {"case_047": "cannot_judge"}
    pending = manifest_for(world, evaluation, "case_047", label="intended")
    with pytest.raises(Refused, match="a cannot_judge regression"):
        sign_revision(reg, pending, "ana", "author")
    with pytest.raises(Refused, match="role"):
        reg.adjudicate(reviewer_id, "case_047", "intended", actor="eng", reason="r", request_id=rid())
    with pytest.raises(Refused, match="only cannot_judge"):
        reg.adjudicate(reviewer_id, "case_048", "intended", actor="lee", reason="r", request_id=rid())
    reg.adjudicate(reviewer_id, "case_047", "intended", actor="lee",
                   reason="the ruling deliberately reviews every late hardware claim", request_id=rid())
    with pytest.raises(sqlite3.DatabaseError):  # adjudicated once, never re-decided
        reg.adjudicate(reviewer_id, "case_047", "real", actor="ben", reason="r", request_id=rid())
    assert sign_revision(reg, pending, "ana", "author") == {"author"}


def test_a_golden_rewrite_follows_the_layered_order_and_reverts_with_its_commit(world):
    """EITL-23: manifest, two signatures, materialise exactly that, regrade both arms,
    a new subject back in draft. Reverting makes the case grade against its old value."""
    reg = world.register
    ruling_id, evaluation = evaluated(world, BROAD_RULES, reviewer=qualified(world))
    with pytest.raises(Refused, match="case_047: decision regresses"):
        sign(reg, ruling_id, "ana", "author")
    reviewer_id, _ = labels(world, evaluation)
    manifest = manifest_for(world, evaluation, "case_047")
    with closing(world.plugin()) as plugin:
        for signatures in ([], [{"person": "ana", "capacity": "author"}],
                           [{"person": "ana", "capacity": "author"}, {"person": "ana", "capacity": "validator"}],
                           [{"person": "ana", "capacity": "author"}, {"person": "eng", "capacity": "validator"}]):
            with pytest.raises(PluginRefused, match="unsigned_revision"):  # the target refuses too
                plugin.materialise_revision(manifest, VALUE, answer_key_ref=world.base,
                                            signatures=signatures)
        with pytest.raises(PluginRefused, match="unsigned_revision"):
            materialise(reg, plugin, manifest["id"], VALUE, answer_key_ref=world.base, request_id=rid())
    with pytest.raises(Refused, match="both signatures come before"):  # the register refuses too
        reg.record_revision(manifest["id"], rev_id="rev_x", content_hash=manifest["new_content_hash"],
                            answer_key_ref=world.base, request_id=rid())
    sign_revision(reg, manifest, "ana", "author")
    with pytest.raises(Refused, match="both signatures come before"):
        reg.record_revision(manifest["id"], rev_id="rev_x", content_hash=manifest["new_content_hash"],
                            answer_key_ref=world.base, request_id=rid())
    sign_revision(reg, manifest, "ben", "validator")
    signatures = reg.revision_signatures(manifest["id"])
    with closing(world.plugin()) as plugin:
        with pytest.raises(PluginRefused, match="changed_revision"):
            plugin.materialise_revision(manifest, VALUE | {"reason_code": "OVER_CAP"},
                                        answer_key_ref=world.base, signatures=signatures)
        with pytest.raises(PluginRefused, match="incomplete_revision"):
            plugin.materialise_revision(manifest, {"decision": "manual_review"},
                                        answer_key_ref=world.base, signatures=signatures)
        made = materialise(reg, plugin, manifest["id"], VALUE, answer_key_ref=world.base, request_id=rid())
        assert plugin.materialise_revision(manifest, VALUE, answer_key_ref=world.base,
                                           signatures=signatures) == made
    with pytest.raises(Refused, match="not the one signed"):
        reg.record_revision(manifest["id"], rev_id=made["rev_id"], content_hash=digest({"x": 1}),
                            answer_key_ref=made["answer_key_ref"], request_id=rid())

    attempts_before = sqlite3.connect(world.root / "plugin.sqlite3").execute(
        "SELECT count(*) FROM attempts").fetchone()
    with closing(world.plugin()) as plugin:
        regraded = regrade(reg, plugin, evaluation, answer_key_ref=made["answer_key_ref"],
                           created_at=timestamp(utc_now()))
    assert sqlite3.connect(world.root / "plugin.sqlite3").execute(
        "SELECT count(*) FROM attempts").fetchone() == attempts_before  # no new execution
    old, new = reg.record(evaluation, "evaluation"), reg.record(regraded, "evaluation")
    assert new["baseline_id"] != old["baseline_id"]  # both arms regraded, new records
    assert new["candidate_evidence_id"] != old["candidate_evidence_id"]
    old_subject = reg.get(ruling_id).subject_id
    pin(world, ruling_id, regraded)
    assert reg.get(ruling_id).subject_id != old_subject and reg.get(ruling_id).state == "draft"
    assert reg.get(ruling_id).content["expected_value_revisions"] == [
        {"rev_id": made["rev_id"], "content_hash": made["content_hash"]}]
    sign(reg, ruling_id, "ana", "author")
    clear(reg, ruling_id)
    sign(reg, ruling_id, "ben", "validator")
    assert reg.get(ruling_id).state == "validated"

    # Revert the revision's tree change: the original tree, and the old expected value.
    assert made["reverts_to"] == world.base
    candidate = reg.record(new["candidate_evidence_id"], "candidate")
    op = reg.record(candidate["operation_record_ids"][0], "operation")["operation_id"]
    with closing(world.plugin()) as plugin:
        after = plugin.grade(op, answer_key_ref=made["answer_key_ref"])
        reverted = plugin.grade(op, answer_key_ref=made["reverts_to"])
    rows = {(g["field"], g["rev_id"], g["result"]) for g in reverted["results"]
            if g["case_id"] == "case_047"}
    assert rows == {("decision", "rev_case_047_1", "fail"), ("reason_code", "rev_case_047_1", "fail")}
    assert {g["rev_id"] for g in after["results"] if g["case_id"] == "case_047"} == {made["rev_id"]}


def test_baselines_are_comparison_specific_and_reused_only_when_compatible(world):
    """EITL-26: different grading criteria never share a baseline id."""
    reg = world.register
    _, first = evaluated(world, RULING_RULES)
    _, second = evaluated(world, BROAD_RULES)
    baseline_id = reg.record(first, "evaluation")["baseline_id"]
    assert reg.record(second, "evaluation")["baseline_id"] == baseline_id  # reused, not rerun
    plugin_db = sqlite3.connect(world.root / "plugin.sqlite3")
    assert plugin_db.execute("SELECT count(*) FROM operations WHERE request LIKE '%\"baseline\"%'"
                             ).fetchone() == (1,)
    baseline = reg.record(baseline_id, "baseline")
    inputs = dict(check=reg.record(baseline["reference"]["check_id"], "check"),
                  operations=[reg.record(o, "operation") for o in baseline["operation_record_ids"]],
                  gradings=[reg.record(g, "grading") for g in baseline["grading_ids"]],
                  case_ids=baseline["case_ids"], source_effects=baseline["source_effects"])
    policy = policy_for(reg, "refunds", 1)
    assert arm_record("baseline", policy=policy, **inputs)["id"] == baseline_id
    narrower = Policy.from_document(policy.document | {"criteria": policy.document["criteria"][:1]})
    other = arm_record("baseline", policy=narrower, **inputs)
    assert other["id"] != baseline_id and other["compatibility"] != baseline["compatibility"]
    # The candidate arm binds its criteria the same way, with no compatibility key.
    assert arm_record("candidate", policy=policy, **inputs)["id"] != arm_record(
        "candidate", policy=narrower, **inputs)["id"]
    assert all(a["status"] == "succeeded" and a["inputs_digest"] for a in baseline["attempts"])


def test_a_compatible_baseline_is_reused_whatever_else_its_checks_report(tmp_path):
    """Two checks of one execution may differ beside passing: this target's check
    attaches a fresh diagnostic id each time it passes, so the second evaluation's
    reference check is another record. Its compatible baseline is still reused,
    bound to the check it really ran, and both gates pass."""
    world = make_world(tmp_path)
    check_main = world.target / "refunds/check_main.py"
    check_main.write_text(check_main.read_text().replace('    Path("out").mkdir()', (
        '    results[next(iter(results))]["measurement_id"] = __import__("uuid").uuid4().hex\n'
        '    Path("out").mkdir()')))
    reg, evaluations, verdicts = world.register, [], []
    for n in range(2):
        patches = world.patches(RULING_RULES)
        ruling_id = create_ruling(world, patches)
        evaluation = evaluate(world, ruling_id, patches, workflow_id=f"diagnostics-{n}")
        pin(world, ruling_id, evaluation)
        clear(reg, ruling_id)
        evaluations.append(reg.record(evaluation, "evaluation"))
        verdicts.append(EvidenceGate().evaluate("validate", reg.subject(ruling_id).manifest, reg))
    checks = [reg.record(e["reference_check_id"], "check") for e in evaluations]
    assert evaluations[0]["baseline_id"] == evaluations[1]["baseline_id"]  # reused
    assert checks[0]["id"] != checks[1]["id"] and checks[0]["execution_digest"] == checks[1]["execution_digest"]
    assert [v.decision for v in verdicts] == [Decision.PASS, Decision.PASS], verdicts[1].reasons


def test_a_cached_tier_request_runs_full_and_records_why(world):
    """EITL-27: reuse isn't demonstrated, so every attempt runs."""
    reg = world.register
    ruling_id, evaluation = evaluated(world, RULING_RULES, tier="cached")
    ctx = reg.record(evaluation, "evaluation")
    assert ctx["tier"]["requested"] == "cached"
    assert ctx["tier"]["reuse"] == [{"tier_requested": "cached", "tier_run": "full",
                                     "decision": REUSE_UNAVAILABLE}]
    candidate = reg.record(ctx["candidate_evidence_id"], "candidate")
    (op_id,) = candidate["operation_record_ids"]
    op = reg.record(op_id, "operation")
    # A proven-deterministic baseline: k = 1 per case for the candidate.
    assert len(op["attempts"]) == 4 and all(a["status"] == "succeeded" for a in op["attempts"])
    assert len({a["sandbox_id"] for a in op["attempts"]}) == 4  # each one really ran
    assert op["reuse"][0]["decision"] == REUSE_UNAVAILABLE


def test_expired_or_tampered_evidence_is_undecided(world):
    reg = world.register
    ruling_id, evaluation = evaluated(world, RULING_RULES)
    later = Register(world.root / "register.sqlite3", identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=EvidenceGate(),
                     clock=lambda: utc_now() + timedelta(days=31))
    result = EvidenceGate().evaluate("validate", later.subject(ruling_id).manifest, later)
    assert "the evidence has expired" in result.reasons
    later.close()
    # A subject that pins grading records the evaluation doesn't hold.
    content = reg.get(ruling_id).content
    content = content | {"evidence": content["evidence"] | {
        "grading_record_ids": content["evidence"]["grading_record_ids"][:1]}}
    reg.edit(ruling_id, content, actor="ana")
    result = gate(world, ruling_id)
    assert result.decision is Decision.UNDECIDED
    assert result.reasons == ("the subject's grading_record_ids is not the evaluation's",)


def test_stale_golden_cases_are_excluded_listed_and_never_satisfy_coverage(tmp_path):
    """Two cases flagged stale, one whose policy stamp predates the membership's
    policy: all three are excluded and listed, and under a policy needing two
    distinct non-stale cases they don't count toward it."""
    world = make_world(tmp_path, stale=("case_002", "case_047"), old_stamps=("case_049",), min_cases=2)
    reg = world.register
    ruling_id, evaluation = evaluated(world, RULING_RULES)
    ctx = reg.record(evaluation, "evaluation")
    assert ctx["golden"]["stale"] == ["case_002", "case_047", "case_049"]
    assert ctx["golden"]["cases"] == ["case_048"]
    result = gate(world, ruling_id)
    assert result.decision is Decision.UNDECIDED
    assert "criterion decision: fewer than 2 non-stale cases (3 stale cases excluded)" in result.reasons
    world.register.close()


def test_regression_facts_carry_enums_and_ids_only(world):
    _, evaluation = evaluated(world, BROAD_RULES, reviewer=qualified(world))
    reviewer_id, _ = labels(world, evaluation)
    item = world.register.record(reviewer_id, "reviewer")["labels"][0]
    assert item["delta"] == {"decision": {"expected": "deny", "candidate": "manual_review"},
                             "reason_code": {"expected": "OUTSIDE_WINDOW", "candidate": "NEEDS_REVIEW"}}
    assert item["strata"] == {"region": "US", "product": "hardware"}
    assert "Test Customer" not in json.dumps(item) and "acct_" not in json.dumps(item)


def test_the_gate_enumerates_the_whole_plan_not_the_rows_a_run_returned(world):
    """EITL-19: the candidate ran on three of the four golden cases; the missing
    case is undecided, not silently covered."""
    patches = world.patches(RULING_RULES)
    ruling_id = create_ruling(world, patches)
    evaluation = evaluate(world, ruling_id, patches, workflow_id=f"wf-{ruling_id}",
                          candidate_cases=["case_047", "case_048", "case_049"])
    pin(world, ruling_id, evaluation)
    result = gate(world, ruling_id)
    assert result.decision is Decision.UNDECIDED
    assert {"case_002: decision undecided", "case_002: reason_code undecided"} <= set(result.reasons)


def test_an_unsettled_effect_behind_the_evidence_blocks_every_gate(world):
    """A started or unknown effect of the run that produced the evidence blocks it."""
    reg = world.register
    ruling_id, evaluation = evaluated(world, RULING_RULES)
    clear(reg, ruling_id)
    assert gate(world, ruling_id).passed
    workflow_id = reg.record(evaluation, "evaluation")["workflow_id"]
    reg.ledger.claim("eitl-lost", scope="s", workflow_id=workflow_id, occurrence="late/1", kind="k",
                     target="t", request_digest="d", receipts=False, deadline=None)
    for which in GATES:
        result = gate(world, ruling_id, which)
        assert not result.passed
        assert "1 effect(s) behind this evidence are started or unknown" in result.reasons
    reg.ledger.mark_unknown("eitl-lost", "the worker is gone")
    assert not gate(world, ruling_id).passed
