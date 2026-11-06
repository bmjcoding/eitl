"""Engineering patches: a model swap, a dependency bump or a refactor, opened by
engineering, shipped only once the expert lead has signed off every outcome its
full run moved, one case at a time.

The runs here are evidence records written directly (checks, arms and gradings
with the values each case produced), so the register's derivation of what moved
is exercised without a target; the end-to-end path with the real plugin is in
examples/refunds/tests/test_engineering.py."""

import sqlite3

import pytest

from eitl.canonical import canonical_json, digest
from eitl.effects import effect_key, perform
from eitl.evaluation import PluginSubmit
from eitl.evidence import SUBMITTED_AS, record
from eitl.ids import new_id
from eitl.gates import Decision
from eitl.register import Refused, StaleSubject
from eitl.schema import Profile
from helpers import BASE, FakeShipping, build, drive, next_period, rid, ship
from test_triage_artifacts import raw_record

SWAP = [{"kind": "code", "path": "refunds/fake_model.py", "base_digest": digest("model"), "content": "a newer model"}]
POLICY = {"version": "p", "digest": digest("p")}
# What each case decided: (reference, candidate). The swap moves two of three.
MOVES = {"case_8f2c": ("deny", "approve"), "case_9a1d": ("approve", "manual_review"), "case_5e00": ("deny", "deny")}


def opened(reg, actor="eng", patches=SWAP) -> str:
    return reg.open_engineering_patch("refunds", kind="model_swap", summary="Swap the classifier's model.",
                                      patches=patches, actor=actor, request_id=rid())


class Submitted:
    """A submission the plugin answered with `operation_id`: a receipted effect."""

    name, receipts = PluginSubmit.name, True
    request_fields, result_fields = PluginSubmit.request_fields, PluginSubmit.result_fields

    def __init__(self, operation_id):
        self.operation_id = operation_id

    def perform(self, key, request, register):
        return {"operation_id": self.operation_id}, []


def ran(reg, patch_id, outcomes=MOVES, base=BASE, repeats=(1, 1)) -> str:
    """A full run of the patch on `base`, as its receipts would make it: both
    checks, one submitted operation per arm through a recorded effect, the
    attempts that submission planned, and a grading of each operation's evidence.
    `outcomes` gives each case's decisions, (reference, candidate), a value or a
    list per repeat (None: that attempt failed)."""
    checks = {name: record("check", {"base_ref": base, "candidate_ref": ref, "patch_digests": digests,
                                     "execution_digest": digest(ref), "passed": True})
              for name, ref, digests in (("reference", base, []), ("candidate", digest(f"{base}+{patch_id}"), ["p"]))}
    workflow_id = f"engineering-run/{rid()}"
    reg.ledger.reserve(f"engineering/refunds/{patch_id}", workflow_id)
    records, arms = list(checks.values()), {}
    for side, (kind, check) in enumerate((("baseline", checks["reference"]), ("candidate", checks["candidate"]))):
        reg.record_evidence([check], request_id=rid())
        values = {case: v[side] if isinstance(v[side], list) else [v[side]] * repeats[side]
                  for case, v in outcomes.items()}
        key = effect_key("test", workflow_id, f"submit/{kind}/0")
        op = perform(reg, Submitted(new_id("op")), key, scope=f"engineering/refunds/{patch_id}",
                     workflow_id=workflow_id, occurrence=f"submit/{kind}/0", kind="plugin.submit_run", deadline=None,
                     request={"kind": SUBMITTED_AS[kind], "check_id": check["id"], "case_ids": sorted(values),
                              "repeats": repeats[side], "tier": "full"})["operation_id"]
        attempts = [{"case_id": case, "repeat": n, "status": "failed" if v is None else "succeeded",
                     "inputs_digest": None} for case in sorted(values) for n, v in enumerate(values[case])]
        operation = record("operation", {"operation_id": op, "status": "succeeded", "evidence_id": digest(op),
                                         "attempts": attempts})
        grading = record("grading", {"operation_id": op, "evidence_id": digest(op), "answer_key_ref": base,
                                     "grader_version": "exact",
                                     "results": [{"case_id": case, "field": "decision", "repeat": n, "result": "pass",
                                                  "actual_value": v} for case in sorted(values)
                                                 for n, v in enumerate(values[case])]})
        arm = record(kind, {"reference": {"check_id": check["id"], "execution_digest": check["execution_digest"],
                                          "source_ref": check["candidate_ref"]},
                            "case_ids": sorted(values), "operation_record_ids": [operation["id"]],
                            "grading_ids": [grading["id"]], "source_effects": [key],
                            "attempts": [{"operation_id": op, **a} for a in attempts],
                            "policy": POLICY, "answer_key_ref": base, "grader_version": "exact",
                            "compatibility": digest({"execution_digest": check["execution_digest"],
                                                     "case_ids": sorted(values), "policy": POLICY["digest"],
                                                     "answer_key_ref": base, "grader_version": "exact"})})
        records += [operation, grading, arm]
        arms[kind] = arm["id"]
    reg.ledger.release(workflow_id)
    run = record("engineering_run", {
        "patch_id": patch_id, "profile": {"name": "refunds", "version": 1}, "workflow_id": workflow_id,
        "base": {"ref": base}, "reference_check_id": checks["reference"]["id"],
        "candidate_check_id": checks["candidate"]["id"], "baseline_id": arms["baseline"],
        "candidate_id": arms["candidate"], "policy": None, "created_at": "now"})
    reg.record_evidence([*records, run], request_id=rid())
    return run["id"]


def signed(reg, run_id, actor="lee", cases=None):
    for move in reg.engineering_moves(run_id):
        if cases is None or move["case_id"] in cases:
            reg.sign_off_move(run_id, move["case_id"], move_id=move["id"], actor=actor, request_id=rid())


def queue(reg, patch_id, run_id, actor="eng"):
    return reg.queue_engineering_patch(patch_id, run_id=run_id, actor=actor, request_id=rid())


def test_engineering_opens_an_engineering_patch_and_only_inside_its_allowlist(reg):
    for actor in ("ana", "lee", "bot"):  # experts, the lead and the platform don't
        with pytest.raises(Refused, match="role"):
            opened(reg, actor)
    for change in ({"path": "rules/refunds.toml"}, {"path": "prompts/classify.md"},  # rulings change those
                   {"path": "config/eitl/golden.toml"}, {"path": "expected/answer_key.jsonl"},
                   {"path": "refunds/../rules/refunds.toml"}, {"kind": "rules"}, {"extra": 1}):
        with pytest.raises(Refused, match="engineering"):
            opened(reg, patches=[SWAP[0] | change])
    with pytest.raises(Refused, match="engineering"):
        opened(reg, patches=[])
    patch = reg.engineering_patch(opened(reg))
    assert (patch["status"], patch["opened_by"], patch["change"]) == ("open", "eng", "model_swap")


def test_the_engineering_allowlist_never_covers_the_experts_files_or_the_governed_ones():
    loose = Profile("loose", 1, ("region",), ("rules/*.toml",),
                    engineering_allowlist=("rules/*.toml", "config/eitl/*.toml", "refunds/*.py"))
    assert loose.engineering_allows("refunds/agent.py")
    assert not loose.engineering_allows("rules/refunds.toml")  # a ruling's file, whatever the profile says
    assert not loose.engineering_allows("config/eitl/golden.toml")  # the membership and the profile
    assert not loose.engineering_allows("refunds/../rules/refunds.toml")


def test_the_moved_outcomes_are_derived_from_the_run_one_manifest_per_case(reg):
    run_id = ran(reg, opened(reg))
    moves = reg.engineering_moves(run_id)
    assert [m["case_id"] for m in moves] == ["case_8f2c", "case_9a1d"]  # case_5e00 didn't move
    assert moves[0]["outcome"] == {"decision": {"baseline": {"deny": 1}, "candidate": {"approve": 1}}}
    assert reg.engineering_moves(run_id) == moves  # the same every time: what the lead signs
    # A case that can't be shown unmoved (its candidate attempt failed) is moved too.
    failed = reg.engineering_moves(ran(reg, opened(reg), outcomes=MOVES | {"case_5e00": ("deny", None)}))
    assert {m["case_id"]: m["outcome"] for m in failed}["case_5e00"] == {
        "decision": {"baseline": {"deny": 1}, "candidate": {}}}


def test_a_move_is_a_change_in_how_often_each_value_comes_back_not_in_which_values_do(reg):
    """A nondeterministic case answering manual_review 4 times in 5, then approve 4
    times in 5, saw both values in both arms: it moved by 60 points, and the counts
    are in what the lead signs. Three of three and two of two is the same answer."""
    mixed = {"case_8f2c": (["manual_review"] * 4 + ["approve"], ["approve"] * 4 + ["manual_review"])}
    (move,) = reg.engineering_moves(ran(reg, opened(reg), outcomes=mixed, repeats=(5, 5)))
    assert move["outcome"] == {"decision": {"baseline": {"approve": 1, "manual_review": 4},
                                            "candidate": {"approve": 4, "manual_review": 1}}}
    same = {"case_8f2c": (["deny"] * 3, ["deny"] * 2), "case_9a1d": (["deny"] * 2 + ["approve"], ["deny", "approve"])}
    assert [m["case_id"] for m in reg.engineering_moves(ran(reg, opened(reg), outcomes=same, repeats=(3, 2)))] == [
        "case_9a1d"]  # 2 in 3 against 1 in 2 moved; 3 of 3 against 2 of 2 didn't


def test_an_arm_counts_only_what_its_own_check_ran(reg):
    """The arms are read through their receipts, never their summaries: an arm
    whose case list hides the moved cases still shows them, and a candidate arm
    made of the reference's own executions (submitted for the reference check)
    derives nothing at all, so the patch can't be queued."""
    patch_id = opened(reg)
    run_id = ran(reg, patch_id)
    run = reg.record(run_id, "engineering_run")
    hidden = {}
    for kind in ("baseline", "candidate"):
        arm = reg.record(run[f"{kind}_id"], kind)
        hidden[kind] = record(kind, {k: v for k, v in arm.items() if k != "id"} | {"case_ids": []})
    misbound = record("candidate", {k: v for k, v in reg.record(run["baseline_id"], "baseline").items()
                                    if k not in ("id", "kind")} | {"reference": reg.record(
                                        run["candidate_id"], "candidate")["reference"]})
    candidate = reg.record(run["candidate_id"], "candidate")
    recounted = record("candidate", {k: v for k, v in candidate.items() if k != "id"} | {"attempts": [
        a | {"status": "succeeded"} for a in candidate["attempts"]] + [candidate["attempts"][0] | {"repeat": 1}]})
    forged = {name: record("engineering_run", {k: v for k, v in run.items() if k != "id"} | arms)
              for name, arms in (("hidden", {"baseline_id": hidden["baseline"]["id"],
                                             "candidate_id": hidden["candidate"]["id"]}),
                                 ("misbound", {"candidate_id": misbound["id"]}),
                                 ("recounted", {"candidate_id": recounted["id"]}))}
    reg.record_evidence([*hidden.values(), misbound, recounted, *forged.values()], request_id=rid())
    with pytest.raises(Refused, match="isn't what its operations"):  # a summary its operations don't give
        reg.engineering_moves(forged["recounted"]["id"])
    assert [m["case_id"] for m in reg.engineering_moves(forged["hidden"]["id"])] == ["case_8f2c", "case_9a1d"]
    with pytest.raises(Refused, match="wasn't submitted for this arm's check"):
        reg.engineering_moves(forged["misbound"]["id"])
    signed(reg, run_id)  # every genuine move is signed; the forged runs still don't queue
    for name, message in (("hidden", "2 moved case"), ("misbound", "can't be derived")):
        with pytest.raises(Refused, match=message):
            queue(reg, patch_id, forged[name]["id"])
    queue(reg, patch_id, run_id)


def test_a_baseline_counts_only_as_the_execution_it_ran(reg):
    """A reused baseline is bound to the check it really ran, which must be this
    comparison's execution: another base's baseline, or the candidate's executions
    relabelled as a baseline under their own (patched) check, are refused."""
    patch_id = opened(reg)
    run = reg.record(ran(reg, patch_id), "engineering_run")
    elsewhere = reg.record(ran(reg, patch_id, base="ba5e"), "engineering_run")
    candidate = reg.record(run["candidate_id"], "candidate")
    relabelled = record("baseline", {k: v for k, v in candidate.items() if k not in ("id", "kind")})
    forged = {name: record("engineering_run", {k: v for k, v in run.items() if k != "id"} | {"baseline_id": arm})
              for name, arm in (("elsewhere", elsewhere["baseline_id"]), ("relabelled", relabelled["id"]))}
    reg.record_evidence([relabelled, *forged.values()], request_id=rid())
    for name in forged:
        with pytest.raises(Refused, match="wasn't run from a passing check of this comparison's execution"):
            reg.engineering_moves(forged[name]["id"])
    # Another passing check of the same execution, reporting something else besides:
    # the baseline is reused under it, as long as it is compatible as documented.
    reference = reg.record(run["reference_check_id"], "check")
    again = record("check", {k: v for k, v in reference.items() if k != "id"} | {"measurement": rid()})
    baseline = reg.record(run["baseline_id"], "baseline")
    regraded = record("baseline", {k: v for k, v in baseline.items() if k not in ("id", "kind")}
                      | {"answer_key_ref": "another-key"})  # says it was graded against another key
    reused = {name: record("engineering_run", {k: v for k, v in run.items() if k != "id"}
                           | {"reference_check_id": again["id"], "baseline_id": arm})
              for name, arm in (("compatible", baseline["id"]), ("regraded", regraded["id"]))}
    reg.record_evidence([again, regraded, *reused.values()], request_id=rid())
    assert [m["case_id"] for m in reg.engineering_moves(reused["compatible"]["id"])] == ["case_8f2c", "case_9a1d"]
    with pytest.raises(Refused, match="isn't compatible"):
        reg.engineering_moves(reused["regraded"]["id"])


def test_a_sign_off_counts_only_from_someone_who_is_the_lead_now(reg):
    """A decision row isn't authority: one written by hand in the lead's capacity
    by an engineer, an expert, or someone who left, counts for nothing, and it
    doesn't stop the real lead signing."""
    patch_id = opened(reg, actor="lea")
    run_id = ran(reg, patch_id)
    moves = reg.engineering_moves(run_id)
    reg.ledger.put_records(moves)
    for move in moves:
        for person in ("eng", "ben", "gone"):
            reg._db.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                            "VALUES (?, 'engineering_signoff', ?, ?, 'lead', 'approve', '', 'now')",
                            (rid(), move["id"], person))
    with pytest.raises(Refused, match="2 moved case"):
        queue(reg, patch_id, run_id)
    signed(reg, run_id)  # the lead, who isn't the opener
    queue(reg, patch_id, run_id)


def test_a_model_swap_that_moves_outcomes_never_ships_without_the_lead_seeing_each_moved_case(reg):
    patch_id = opened(reg)
    run_id = ran(reg, patch_id)
    with pytest.raises(Refused, match="2 moved case"):
        queue(reg, patch_id, run_id)
    signed(reg, run_id, cases={"case_8f2c"})
    with pytest.raises(Refused, match="1 moved case.*case_9a1d"):  # one signature covers one case
        queue(reg, patch_id, run_id)
    # Queued by hand, as engineering would, without the lead: the build leaves it out.
    reg._db.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                    "VALUES ('forged', 'engineering_queue', ?, 'eng', 'engineer', 'queue', '', 'now')", (run_id,))
    # The unsealed insert above no longer queues anything. To keep exercising the
    # build's independent gate, this trusted fixture stamps the queued state while
    # deliberately bypassing the command's gate (never a public signing path).
    queued = reg._decision_rows(kind="engineering_queue", ref=run_id)[-1]
    queued.update(seq=reg._next_seq("decisions"), request_id=rid(), roles=["engineer"],
                  authentication={"policy": "development"}, profile={"name": "refunds", "version": 1},
                  intent="independent-build-gate")
    reg._insert_receipt("decisions", reg._stamp(queued))
    assert reg.engineering_patch(patch_id)["status"] == "queued"
    rc = build(reg)
    assert rc.included == () and rc.skipped == ((patch_id, "1 moved case(s) await the expert lead: case_9a1d"),)
    signed(reg, run_id, cases={"case_9a1d"})
    queue(reg, patch_id, run_id)
    period = next_period(reg)
    rc = build(reg, period=period)
    assert rc.included == (patch_id,) and rc.items[0]["subject_id"] == run_id
    ship(reg, period)
    assert reg.engineering_patch(patch_id)["status"] == "shipped"
    assert reg.main_head("refunds")["ref"] == reg.record(
        reg.record(run_id, "engineering_run")["candidate_check_id"], "check")["candidate_ref"]


def test_merge_asks_the_engineering_gate_again(reg, gate):
    patch_id = opened(reg)
    run_id = ran(reg, patch_id)
    signed(reg, run_id)
    queue(reg, patch_id, run_id)
    period = build(reg).id.split("/")[1]
    gate.decisions["engineering"] = Decision.UNDECIDED  # say, its evidence expired since the build
    with pytest.raises(Refused, match="engineering gate undecided"):
        ship(reg, period)
    gate.decisions["engineering"] = Decision.PASS
    ship(reg, period)
    other = opened(reg)
    other_run = ran(reg, other, base=reg.main_head("refunds")["ref"])
    signed(reg, other_run)
    gate.decisions["engineering"] = Decision.FAIL  # a regression, say
    with pytest.raises(Refused, match="engineering gate fail"):
        queue(reg, other, other_run)


def test_a_candidate_forged_to_hold_an_unsigned_patch_never_merges(reg):
    """The release events are insert-only, not unwritable: a candidate whose items
    were rewritten by hand to carry a patch nobody signed off still can't merge."""
    signed_patch = opened(reg)
    run_id = ran(reg, signed_patch)
    signed(reg, run_id)
    queue(reg, signed_patch, run_id)
    rc = build(reg)
    period = rc.id.split("/")[1]
    unsigned = opened(reg)
    unsigned_run = ran(reg, unsigned, base=rc.head["ref"])
    forged = {"id": unsigned, "kind": "engineering_patch", "subject_id": unsigned_run, "queued": None,
              "commit": "f" * 40, "ref": rc.head["ref"], "membership": rc.head["membership"]}
    reg._db.execute("INSERT INTO releases VALUES (?, 'refunds', ?, ?, 'now')", (
        f"refunds/{period}/999999", period, canonical_json({"event": "edited", "items": [*rc.items, forged]}).decode()))
    assert reg.release_candidate("refunds", period).included == (signed_patch, unsigned)
    with pytest.raises(Refused, match="2 moved case.*await the expert lead"):
        ship(reg, period)


def test_a_batch_sign_off_is_refused_and_each_case_is_signed_once(reg):
    patch_id = opened(reg)
    run_id = ran(reg, patch_id)
    moves = {m["case_id"]: m for m in reg.engineering_moves(run_id)}
    with pytest.raises(Refused, match="batch"):
        reg.sign_off_move(run_id, ["case_8f2c", "case_9a1d"], move_id=moves["case_8f2c"]["id"], actor="lee",
                          request_id=rid())
    with pytest.raises(Refused, match="batch"):
        reg.sign_off_move(run_id, "case_8f2c", move_id=[m["id"] for m in moves.values()], actor="lee",
                          request_id=rid())
    with pytest.raises(StaleSubject):  # another case's manifest
        reg.sign_off_move(run_id, "case_8f2c", move_id=moves["case_9a1d"]["id"], actor="lee", request_id=rid())
    with pytest.raises(Refused, match="not_moved"):  # the whole run, or a case it didn't move
        reg.sign_off_move(run_id, run_id, move_id=run_id, actor="lee", request_id=rid())
    with pytest.raises(Refused, match="not_moved"):
        reg.sign_off_move(run_id, "case_5e00", move_id=moves["case_8f2c"]["id"], actor="lee", request_id=rid())
    signed(reg, run_id, cases={"case_8f2c"})
    with pytest.raises(Refused, match="once"):
        signed(reg, run_id, cases={"case_8f2c"})
    # The database refuses a manifest covering several cases.
    batch = record("engineering_move", {"patch_id": patch_id, "run_id": run_id,
                                        "case_id": ["case_8f2c", "case_9a1d"], "outcome": {}})
    reg._db.execute("INSERT INTO records (id, kind, body) VALUES (?, 'engineering_move', ?)",
                    (batch["id"], canonical_json(batch).decode()))
    with pytest.raises(sqlite3.DatabaseError, match="one moved case at a time"):
        reg._db.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                        "VALUES (?, 'engineering_signoff', ?, 'lee', 'lead', 'approve', '', 'now')", (rid(), batch["id"]))
    with pytest.raises(Refused, match="1 moved case"):  # the forged batch covers nothing
        queue(reg, patch_id, run_id)


def test_an_engineer_cannot_sign_off_as_the_lead_nor_a_lead_their_own_patch(reg):
    patch_id = opened(reg)
    run_id = ran(reg, patch_id)
    move = reg.engineering_moves(run_id)[0]
    for actor in ("eng", "ana", "bot"):
        with pytest.raises(Refused, match="role"):
            reg.sign_off_move(run_id, move["case_id"], move_id=move["id"], actor=actor, request_id=rid())
    own = opened(reg, actor="lea")  # an engineer who is also a lead
    own_run = ran(reg, own)
    own_move = reg.engineering_moves(own_run)[0]
    with pytest.raises(Refused, match="self_validation"):
        reg.sign_off_move(own_run, own_move["case_id"], move_id=own_move["id"], actor="lea", request_id=rid())
    reg.ledger.put_records([move, own_move])
    for ref, person, capacity in ((move["id"], "lea", "engineer"), (own_move["id"], "lea", "lead")):
        with pytest.raises(sqlite3.DatabaseError, match="one moved case at a time"):
            reg._db.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                            "VALUES (?, 'engineering_signoff', ?, ?, ?, 'approve', '', 'now')",
                            (rid(), ref, person, capacity))
    signed(reg, own_run)  # another lead signs it
    queue(reg, own, own_run, actor="lea")
    with pytest.raises(Refused, match="role"):
        queue(reg, patch_id, run_id, actor="lee")  # queuing is engineering's


def test_an_engineering_patch_record_is_checked_wherever_it_is_used(reg):
    """A record written into the database rather than opened: the database refuses
    one outside the engineering allowlist, and what SQL can't see (who opened it,
    an exact path match) is checked again at queue."""
    good = reg.record(opened(reg), "engineering_patch")
    body = {k: v for k, v in good.items() if k != "id"}
    for change in ({"patches": [SWAP[0] | {"kind": "rules", "path": "rules/refunds.toml"}]},
                   {"patches": [SWAP[0] | {"path": "rules/refunds.toml"}]},
                   {"patches": [SWAP[0] | {"path": "config/eitl/golden.toml"}]},
                   {"patches": []}, {"profile_version": 9}, {"extra": True}):
        with pytest.raises(sqlite3.DatabaseError, match="engineering allowlist"):
            raw_record(reg, record("engineering_patch", body | change))
    for change, problem in (({"opened_by": "ana"}, "opened by engineering"),  # an expert, not engineering
                            ({"patches": [SWAP[0] | {"path": "refunds/vendor/agent.py"}]}, "allowlist")):
        forged = record("engineering_patch", body | change)
        raw_record(reg, forged)  # SQL's looser match lets it in...
        run_id = ran(reg, forged["id"])
        signed(reg, run_id)
        with pytest.raises(Refused, match=problem):  # ...and the register's exact one stops it
            queue(reg, forged["id"], run_id)


def test_a_patch_ships_only_on_the_release_base_its_run_ran(reg):
    patch_id = opened(reg)
    elsewhere = ran(reg, patch_id, base="ba5e")
    signed(reg, elsewhere)
    with pytest.raises(Refused, match="release_base"):
        queue(reg, patch_id, elsewhere)
    ruling = drive(reg, "validated")  # stacks first: the release base is now main and the ruling
    on_main = ran(reg, patch_id)
    signed(reg, on_main)
    with pytest.raises(Refused, match="release_base"):
        queue(reg, patch_id, on_main)
    on_base = ran(reg, patch_id, base=reg.release_base("refunds")["ref"])
    signed(reg, on_base)
    queue(reg, patch_id, on_base)
    assert build(reg).included == (ruling, patch_id)


def test_its_commit_is_exactly_the_tree_its_run_ran(reg):
    patch_id = opened(reg)
    run_id = ran(reg, patch_id)
    signed(reg, run_id)
    queue(reg, patch_id, run_id)

    class Elsewhere(FakeShipping):
        def build(self, register, profile, item, parent):
            commit = super().build(register, profile, item, parent)
            self.trees[commit] = "a-tree-nobody-ran"
            return commit
    reg._shipping = Elsewhere()
    with pytest.raises(Refused, match="exactly the tree"):
        build(reg)


def test_a_dropped_patch_goes_back_to_engineering_to_queue_again(reg):
    patch_id = opened(reg)
    run_id = ran(reg, patch_id)
    signed(reg, run_id)
    queue(reg, patch_id, run_id)
    rc = build(reg)
    with pytest.raises(Refused, match="role"):
        reg.drop(patch_id, actor="lee", reason="no")
    # Another patch, queued on the release base while the first is in the candidate.
    later = opened(reg)
    later_run = ran(reg, later, base=reg.release_base("refunds")["ref"])
    signed(reg, later_run)
    queue(reg, later, later_run)
    with pytest.raises(Refused, match="not_merged"):
        reg.revert(later, actor="eng", reason="not shipped yet")
    reg.drop(patch_id, actor="eng", reason="breaks billing")
    assert reg.release_candidate("refunds", rc.id.split("/")[1]).included == ()
    assert reg.engineering_patch(patch_id)["status"] == "withdrawn"
    rc = build(reg)  # withdrawn: not in the queue; the later one's base is gone
    assert rc.included == () and rc.skipped == ((later, "the run isn't of this patch on this base"),)
    queue(reg, patch_id, run_id)  # its base is still main: the same run serves
    period = next_period(reg)
    assert build(reg, period=period).included == (patch_id,)
    ship(reg, period)
    reg.revert(patch_id, actor="eng", reason="production problem")
    assert reg.engineering_patch(patch_id)["status"] == "reverted"
    with pytest.raises(Refused, match="reverted"):
        queue(reg, patch_id, run_id)
