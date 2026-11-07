"""Engineering patches and golden answer key corrections, end to end on the refunds
target: real sandboxed attempts, the real plugin and gate, a local repository.

The synthetic target's model is part of its tree (refunds/fake_model.py), so a
model swap here is a code patch to it: the swapped-in model doesn't recognise "not as
described", so those claims read as unclear and go to a person."""

import uuid
from contextlib import closing

import pytest

from eitl.canonical import digest, digest_bytes
from eitl.evaluation import policy_for, record_arm
from eitl.evidence import record
from eitl.register import Refused
from eitl.release import MAIN, pull, record_engineering_run, record_release_run
from flow import make_world
from shipping import Shop

# End to end with real sandboxed attempts: the deep tier.
pytestmark = pytest.mark.deep

NOT_AS_DESCRIBED = '    ("not_as_described", ("not as described", "different from", "wrong item", "not what")),\n'
CHANGED_MIND = '    ("changed_mind", ("changed my mind", "no longer need", "don\'t need", "do not need")),\n'


def rid() -> str:
    return str(uuid.uuid4())


def swap(world, drop=NOT_AS_DESCRIBED) -> list[dict]:
    """A newer classifier model: one that doesn't know a category."""
    text = (world.target / "refunds/fake_model.py").read_text()
    assert drop in text
    return [{"kind": "code", "path": "refunds/fake_model.py", "base_digest": digest_bytes(text.encode()),
             "content": text.replace(drop, "")}]


def opened(shop, patches) -> str:
    return shop.reg.open_engineering_patch("refunds", kind="model_swap", summary="Swap to a more cautious model.",
                                           patches=patches, actor="eng", request_id=rid())


def test_a_model_swap_ships_only_once_the_lead_has_signed_off_each_case_it_moved(tmp_path):
    shop = Shop(make_world(tmp_path))
    reg, repo = shop.reg, shop.repo
    patch_id = opened(shop, swap(shop.world))
    run_id = shop.engineering_run(patch_id)
    moved = reg.engineering_moves(run_id)
    assert [m["case_id"] for m in moved] == ["case_048", "case_049"]  # late hardware "not as described"
    assert moved[0]["outcome"]["decision"] == {"baseline": {"deny": 3}, "candidate": {"manual_review": 1}}
    with pytest.raises(Refused, match="2 moved case"):  # the real gate passes; the lead hasn't looked
        reg.queue_engineering_patch(patch_id, run_id=run_id, actor="eng", request_id=rid())
    for move in moved:
        reg.sign_off_move(run_id, move["case_id"], move_id=move["id"], actor="lee", request_id=rid())
    reg.queue_engineering_patch(patch_id, run_id=run_id, actor="eng", request_id=rid())
    before = repo.ref(MAIN)
    rc = shop.build("2026-W45")
    assert rc.included == (patch_id,)
    commit = rc.items[0]["commit"]
    assert {p for p, sha in repo.files(commit).items() if repo.files(before).get(p) != sha} == {
        "refunds/fake_model.py"}
    assert repo.message(commit).startswith(f"{patch_id}: engineering model swap")
    pr = shop.move(pull("refunds", "2026-W45"))["new"]
    assert "2 moved case(s), each signed off by the expert lead" in repo.message(pr)
    shop.ship("2026-W45")
    assert repo.ref(MAIN) == commit and reg.engineering_patch(patch_id)["status"] == "shipped"


def test_a_regression_is_never_signed_through(tmp_path):
    """A swap that also stops recognising a changed mind regresses case_002, which
    should be approved; signing off every moved case doesn't make it pass."""
    shop = Shop(make_world(tmp_path))
    reg = shop.reg
    patch_id = opened(shop, swap(shop.world, CHANGED_MIND))
    run_id = shop.engineering_run(patch_id)
    for move in reg.engineering_moves(run_id):
        reg.sign_off_move(run_id, move["case_id"], move_id=move["id"], actor="lee", request_id=rid())
    with pytest.raises(Refused, match="engineering gate fail: case_002: decision regresses"):
        reg.queue_engineering_patch(patch_id, run_id=run_id, actor="eng", request_id=rid())
    other = opened(shop, swap(shop.world))  # its run is another patch's
    with pytest.raises(Refused, match="release_base"):
        reg.queue_engineering_patch(other, run_id=run_id, actor="eng", request_id=rid())
    # A run record naming the other patch over this run's checks and arms: the gate
    # reads what the candidate check applied, not what the run says it is.
    run = reg.record(run_id, "engineering_run")
    forged = record_engineering_run(
        reg, patch_id=other, workflow_id=run["workflow_id"], base=run["base"], baseline_id=run["baseline_id"],
        checks={"reference": run["reference_check_id"], "candidate": run["candidate_check_id"]},
        candidate_id=run["candidate_id"], created_at=run["created_at"])
    for move in reg.engineering_moves(forged):
        reg.sign_off_move(forged, move["case_id"], move_id=move["id"], actor="lee", request_id=rid())
    with pytest.raises(Refused, match="exactly this patch"):
        reg.queue_engineering_patch(other, run_id=forged, actor="eng", request_id=rid())


def test_a_golden_answer_key_correction_ships_as_its_own_commit_and_reverts_by_commit(tmp_path):
    """The target was right about case_049 after all: late is late. The expert
    corrects the key, a different expert validates it, it ships as one commit
    changing only the answer key, and reverting that commit restores the old key."""
    shop = Shop(make_world(tmp_path))
    reg, repo, world = shop.reg, shop.repo, shop.world
    session = reg.open_session("refunds", "case_049", "decision", run="run-1", actor="ana", request_id=rid())
    reg.classify(session, "target_correct", "policy_interpretation", actor="ana", request_id=rid())
    said = reg.turn(session, "assistant", "restatement", {
        "text": "So we record:", "statement": "Late hardware claims are denied as outside the window."},
        actor="ana", request_id=rid())
    reg.confirm(session, restatement=said["n"], actor="ana", request_id=rid())
    expected = {"decision": "deny", "reason_code": "OUTSIDE_WINDOW"}
    correction_id = reg.correct_answer_key(session, expected=expected, actor="ana", request_id=rid())
    with closing(world.plugin()) as plugin:
        old = plugin.expected_revision("case_049", ref=world.base)
    assert reg.answer_key_correction(correction_id)["old"] == old
    assert shop.build("2026-W45").included == ()  # its author alone ships nothing
    reg.validate_correction(correction_id, actor="ben", request_id=rid())
    before = repo.ref(MAIN)
    rc = shop.build("2026-W46")
    assert rc.included == (correction_id,)
    commit = rc.items[0]["commit"]
    assert {p for p, sha in repo.files(commit).items() if repo.files(before).get(p) != sha} == {
        "expected/answer_key.jsonl"}
    with closing(world.plugin()) as plugin:
        assert plugin.expected_revision("case_049", ref=rc.head["ref"])["content_hash"] == digest(expected)
    shop.ship("2026-W46")
    assert reg.answer_key_correction(correction_id)["status"] == "shipped"
    reg.revert(correction_id, actor="eng", reason="the key was right after all")
    shop.move(MAIN)
    with closing(world.plugin()) as plugin:
        assert plugin.expected_revision("case_049", ref=reg.main_head("refunds")["ref"]) == old
    assert repo.ref(MAIN) == reg.main_head("refunds")["commit"]


SUMMARY = '        summary = f"Customer says: {message[:60]}"\n'


def edit(world, base_text, old, new) -> list[dict]:
    """A code patch to the model's file, against `base_text` (what the base holds)."""
    assert old in base_text
    return [{"kind": "code", "path": "refunds/fake_model.py", "base_digest": digest_bytes(base_text.encode()),
             "content": base_text.replace(old, new)}]


def signed_and_queued(shop, patch_id, run_id=None) -> str:
    reg = shop.reg
    run_id = run_id or shop.engineering_run(patch_id)
    for move in reg.engineering_moves(run_id):
        reg.sign_off_move(run_id, move["case_id"], move_id=move["id"], actor="lee", request_id=rid())
    reg.queue_engineering_patch(patch_id, run_id=run_id, actor="eng", request_id=rid())
    return run_id


def test_a_full_run_counts_only_executions_submitted_for_its_own_check(tmp_path):
    """The real reference executions, re-labelled as the candidate (under the
    candidate's own check, content-addressed so every hash is valid), prove
    nothing about the candidate: not as an engineering run, not as the release's
    full run. Only what was submitted for an arm's check counts for it."""
    shop = Shop(make_world(tmp_path))
    reg = shop.reg
    patch_id = opened(shop, swap(shop.world))
    run = reg.record(shop.engineering_run(patch_id), "engineering_run")

    def relabelled(arm_id, kind, check_id):
        arm = reg.record(arm_id, "baseline")
        check = reg.record(check_id, "check")
        forged = record(kind, {k: v for k, v in arm.items() if k not in ("id", "kind")} | {"reference": {
            "check_id": check["id"], "execution_digest": check["execution_digest"], "source_ref": check["candidate_ref"]}})
        reg.record_evidence([forged], request_id=rid())
        return forged["id"]
    with pytest.raises(ValueError, match="wasn't submitted for this arm's check"):
        record_arm(reg, "candidate", check_id=run["candidate_check_id"], operation_record_ids=reg.record(
            run["baseline_id"], "baseline")["operation_record_ids"], grading_ids=reg.record(
            run["baseline_id"], "baseline")["grading_ids"], policy=policy_for(reg, "refunds", 1),
            case_ids=["case_002"])
    forged = record_engineering_run(
        reg, patch_id=patch_id, workflow_id=run["workflow_id"], base=run["base"],
        checks={"reference": run["reference_check_id"], "candidate": run["candidate_check_id"]},
        baseline_id=run["baseline_id"], candidate_id=relabelled(run["baseline_id"], "candidate",
                                                                run["candidate_check_id"]),
        created_at=run["created_at"])
    with pytest.raises(Refused, match="wasn't submitted for this arm's check"):
        reg.engineering_moves(forged)
    with pytest.raises(Refused, match="can't be derived"):
        reg.queue_engineering_patch(patch_id, run_id=forged, actor="eng", request_id=rid())
    signed_and_queued(shop, patch_id, run["id"])
    rc = shop.build("2026-W45")
    real = reg.record(shop.full_run("2026-W45"), "release_run")
    head_check = real["candidate_check_id"]  # a real check of the head; main's executions under it
    fake = record_release_run(
        reg, profile={"name": "refunds", "version": 1}, period="2026-W45", workflow_id=real["workflow_id"],
        head={k: rc.head[k] for k in ("commit", "ref")},
        checks={"reference": real["reference_check_id"], "candidate": head_check},
        baseline_id=real["baseline_id"], candidate_id=relabelled(real["baseline_id"], "candidate", head_check),
        created_at=real["created_at"])
    assert reg.latest_release_run("refunds", "2026-W45")["id"] == fake
    shop.review("2026-W45")
    with pytest.raises(Refused, match="release run undecided: the candidate arm isn't|wasn't submitted"):
        shop.merge("2026-W45")
    record_release_run(  # the genuine arms again, as the latest run: reviewed again, it merges
        reg, profile={"name": "refunds", "version": 1}, period="2026-W45", workflow_id=real["workflow_id"],
        head={k: rc.head[k] for k in ("commit", "ref")},
        checks={"reference": real["reference_check_id"], "candidate": head_check},
        baseline_id=real["baseline_id"], candidate_id=real["candidate_id"], created_at=reg.now().isoformat())
    shop.review("2026-W45")
    shop.merge("2026-W45")
    assert reg.engineering_patch(patch_id)["status"] == "shipped"


def test_reverting_one_correction_restores_only_its_case(tmp_path):
    """Two golden corrections ship as two commits changing neighbouring lines of the
    answer key. Reverting the first restores only its case; the second stays, and
    a later correction of the same case makes reverting the earlier one a conflict."""
    shop = Shop(make_world(tmp_path))
    reg, world = shop.reg, shop.world

    def correction(case, expected):
        session = reg.open_session("refunds", case, "decision", run="run-1", actor="ana", request_id=rid())
        reg.classify(session, "target_correct", "policy_interpretation", actor="ana", request_id=rid())
        said = reg.turn(session, "assistant", "restatement", {
            "text": "So:", "statement": "Late claims are denied as outside the window."}, actor="ana", request_id=rid())
        reg.confirm(session, restatement=said["n"], actor="ana", request_id=rid())
        made = reg.correct_answer_key(session, expected=expected, actor="ana", request_id=rid())
        reg.validate_correction(made, actor="ben", request_id=rid())
        return made

    def answers():
        with closing(world.plugin()) as plugin:
            return {c: plugin.expected_revision(c, ref=reg.main_head("refunds")["ref"]) for c in ("case_048", "case_049")}
    founding = answers()
    deny = {"decision": "deny", "reason_code": "OUTSIDE_WINDOW"}
    first, second = correction("case_048", deny), correction("case_049", deny)
    assert shop.build("2026-W45").included == (first, second)
    shop.ship("2026-W45")
    shipped = answers()
    reg.revert(first, actor="eng", reason="the first was wrong")
    shop.move(MAIN)
    assert answers() == {"case_048": founding["case_048"], "case_049": shipped["case_049"]}
    assert reg.answer_key_correction(second)["status"] == "shipped"
    third = correction("case_049", {"decision": "manual_review", "reason_code": "NEEDS_REVIEW"})
    shop.build("2026-W46")
    shop.ship("2026-W46")
    with pytest.raises(Refused, match="revert_conflict"):  # case_049 has changed since: not undone alone
        reg.revert(second, actor="eng", reason="too late")
    assert reg.answer_key_correction(third)["status"] == "shipped"


def test_reverting_an_engineering_patch_keeps_later_changes_to_its_file(tmp_path):
    """Three patches to one file ship together: a model swap, then a reworded
    summary, then that line reworded again. Reverting the swap undoes only its own
    lines; reverting the first rewording would undo the second's line too, so it
    is refused."""
    shop = Shop(make_world(tmp_path))
    reg, repo, world = shop.reg, shop.repo, shop.world
    text = (world.target / "refunds/fake_model.py").read_text()
    swapped = text.replace(NOT_AS_DESCRIBED, "")
    first = SUMMARY.replace("Customer says", "The customer says")
    second = SUMMARY.replace("Customer says", "In the customer's words")
    patches = []
    for base_text, old, new in ((text, NOT_AS_DESCRIBED, ""), (swapped, SUMMARY, first),
                                (swapped.replace(SUMMARY, first), first, second)):
        patches.append(opened(shop, edit(world, base_text, old, new)))
        signed_and_queued(shop, patches[-1])
    assert shop.build("2026-W45").included == tuple(patches)
    shop.ship("2026-W45")
    reg.revert(patches[0], actor="eng", reason="the new model is too cautious")
    shop.move(MAIN)
    (blob,) = [sha for path, sha in repo.files(repo.ref(MAIN)).items() if path == "refunds/fake_model.py"]
    assert repo.read_blobs([blob])[blob].decode() == text.replace(SUMMARY, second)  # the swap alone undone
    with pytest.raises(Refused, match="revert_conflict"):
        reg.revert(patches[1], actor="eng", reason="its line changed since")


def test_a_patch_stacks_on_a_ruling_whose_case_joins_in_the_same_candidate(tmp_path):
    """The ruling's triggering case isn't a golden member yet: it joins in the
    ruling's commit. A patch run on the release base above it queues before the
    cutoff, and both ship in one candidate."""
    from test_release import MEMBERS, validated_ruling
    shop = Shop(make_world(tmp_path, members=MEMBERS))
    reg = shop.reg
    ruling_id = validated_ruling(shop)
    patch_id = opened(shop, swap(shop.world))
    signed_and_queued(shop, patch_id)
    assert reg.engineering_patch(patch_id)["status"] == "queued"
    assert shop.build("2026-W45").included == (ruling_id, patch_id)
    shop.ship("2026-W45")
    assert reg.get(ruling_id).state == "merged" and reg.engineering_patch(patch_id)["status"] == "shipped"
    join = next(c for c in reg.golden_changes("refunds") if c["op"] == "join")
    assert join["governs"] and reg.golden_governed("refunds", join["to"])  # its approval still stands, merged


def test_a_join_stands_only_on_the_approval_that_made_it(tmp_path):
    """The release base derived for a validated ruling joins its case_048. The
    ruling is then changed to be about case_049, already a member, and validated
    again: the old join was the old approval's, so it never governs again, and
    what ships doesn't hold case_048."""
    from test_evidence import clear, sign
    from test_release import MEMBERS, validated_ruling
    from flow import RULING_RULES, confirm, evaluate, pin
    shop = Shop(make_world(tmp_path, members=MEMBERS))
    reg, world = shop.reg, shop.world
    ruling_id = validated_ruling(shop)
    reg.release_base("refunds")
    join = next(c for c in reg.golden_changes("refunds") if c["op"] == "join")
    assert (join["subject_id"], join["version"]) == (reg.get(ruling_id).subject_id, reg.get(ruling_id).version)
    assert reg.golden_governed("refunds", join["to"])
    yes = reg.session(confirm(world, triggering="case_049"), actor="ana")["confirmation"]
    reg.edit(ruling_id, reg.get(ruling_id).content | {
        "triggering_case": "case_049", "confirmation_turn": yes["id"], "triage": yes["body"]["triage"],
        "dry_runs": [], "evidence": None, "conflict_review": None}, actor="ana")
    reg.review_conflicts(ruling_id, subject_id=reg.get(ruling_id).subject_id, actor="ana")
    pin(world, ruling_id, evaluate(world, ruling_id, world.patches(RULING_RULES), workflow_id=f"again-{rid()}",
                                   base=shop.base()))
    sign(reg, ruling_id, "ana", "author")
    clear(reg, ruling_id)
    sign(reg, ruling_id, "ben", "validator")
    assert reg.get(ruling_id).state == "validated"
    assert not reg.golden_governed("refunds", join["to"])  # the old approval's join, not this one's
    rc = shop.build("2026-W45")
    shop.ship("2026-W45")
    assert "case_048" not in {c["case_id"] for c in reg.record(rc.head["membership"], "golden")["membership"]["cases"]}
    assert not reg.golden_governed("refunds", join["to"])
