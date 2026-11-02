"""EITL-15: approvals bind an immutable subject, checked atomically."""

import json
import threading

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from eitl.canonical import canonical_json, digest
from eitl.gates import Decision
from eitl.register import Refused, StaleSubject
from helpers import build, confirmed, drive, new_register, rid, sign


def test_subject_id_is_the_sha256_of_the_canonical_manifest(reg):
    ruling_id = drive(reg, "draft")
    subject = reg.subject(ruling_id)
    assert subject.id == digest(subject.manifest)
    assert subject.manifest["ruling"]["content_digest"] == digest(reg.get(ruling_id).content)


def test_eitl_15_editing_the_patch_between_view_and_sign_is_a_stale_subject(reg):
    ruling_id = drive(reg, "proposed")
    seen = reg.subject(ruling_id).id
    edited = reg.get(ruling_id).content
    edited["patches"] = [dict(edited["patches"][0], digest=digest("cap = 999"))]
    reg.edit(ruling_id, edited, actor="ana")  # returns it to draft
    sign(reg, ruling_id, "ana", "author", "approve")

    with pytest.raises(StaleSubject):
        reg.sign(ruling_id, subject_id=seen, capacity="validator", decision="approve",
                 actor="ben", request_id=rid())
    assert reg.get(ruling_id).state == "proposed"


def test_eitl_15_replaying_an_old_approval_is_refused(reg):
    ruling_id = drive(reg, "proposed")
    old_subject, request = reg.subject(ruling_id).id, rid()
    reg.sign(ruling_id, subject_id=old_subject, capacity="validator", decision="approve",
             actor="ben", request_id=request)
    reg.edit(ruling_id, confirmed(reg, "ana", reg.get(ruling_id).content | {"statement": "New text."}),
             actor="ana")
    sign(reg, ruling_id, "ana", "author", "approve")
    current = reg.get(ruling_id).subject_id

    # The same request again, as captured on the wire.
    with pytest.raises(Refused, match="replayed_request"):
        reg.sign(ruling_id, subject_id=old_subject, capacity="validator", decision="approve",
                 actor="ben", request_id=request)
    # The same request id pointed at the new subject.
    with pytest.raises(Refused, match="replayed_request"):
        reg.sign(ruling_id, subject_id=current, capacity="validator", decision="approve",
                 actor="ben", request_id=request)
    # A fresh request carrying the old subject.
    with pytest.raises(StaleSubject):
        reg.sign(ruling_id, subject_id=old_subject, capacity="validator", decision="approve",
                 actor="ben", request_id=rid())
    assert reg.get(ruling_id).state == "proposed"


def test_an_approval_never_transfers_to_a_replacement_subject(reg):
    ruling_id = drive(reg, "validated")
    reg.edit(ruling_id, confirmed(reg, "ana", reg.get(ruling_id).content | {"statement": "Changed."}),
             actor="ana")
    ruling = sign(reg, ruling_id, "ana", "author", "approve")
    assert ruling.state == "proposed"  # needs a fresh validator signature


def test_display_only_formatting_keeps_the_subject_and_its_approval(reg):
    ruling_id = drive(reg, "validated")
    before = reg.get(ruling_id)
    reformatted = before.content | {
        "statement": "  Refunds over the regional cap\n route to   manual review. ",
        "scope": {"product": ["subscription"], "region": ["EU", "EU"]},
    }
    after = reg.edit(ruling_id, reformatted, actor="ana")
    assert (after.version, after.subject_id, after.state) == (before.version, before.subject_id,
                                                             "validated")


PINNED = {
    "statement": "A different statement.",
    "scope": {"region": ["US"]},
    "patches": [{"kind": "prompt", "path": "prompts/classify.md", "digest": digest("x")}],
    "expected_value_revisions": [{"rev_id": "rev_9", "content_hash": digest("v")}],
    "evidence.base_commit": "beef",
    "evidence.candidate_manifest": digest("other"),
    "evidence.check_evidence_id": "chk_2",
    "evidence.baseline_id": "base_2",
    "evidence.candidate_evidence_id": "cand_2",
    "evidence.evaluation_context_id": "ctx_2",
    "evidence.policy_version": "policy-2",
    "evidence.grading_record_ids": ["grade_2"],
    "evidence.reviewer_record_ids": ["rev_rec_2"],
    "evidence.adjudication_ids": ["adj_2"],
}


@settings(max_examples=len(PINNED) * 2, deadline=None)
@given(st.sampled_from(sorted(PINNED)))
def test_changing_any_pinned_input_creates_a_new_subject_and_returns_to_draft(field):
    reg = new_register()
    ruling_id = drive(reg, "validated")
    before = reg.get(ruling_id)
    changed = canonical_copy(before.content)
    if "." in field:
        outer, inner = field.split(".")
        changed[outer][inner] = PINNED[field]
    else:
        changed[field] = PINNED[field]
    if field == "statement":  # a new statement needs the author's yes to it
        changed = confirmed(reg, "ana", changed)
    after = reg.edit(ruling_id, changed, actor="ana")
    assert after.subject_id != before.subject_id
    assert after.state == "draft"
    reg.close()


def canonical_copy(value):
    return json.loads(canonical_json(value))


def test_a_concurrent_edit_from_another_connection_makes_the_signature_stale(tmp_path):
    path = tmp_path / "register.sqlite3"
    viewer, editor = new_register(path), new_register(path)
    ruling_id = drive(viewer, "proposed")
    seen = viewer.subject(ruling_id).id
    editor.edit(ruling_id, confirmed(editor, "ana", editor.get(ruling_id).content
                                     | {"statement": "Edited elsewhere."}), actor="ana")
    with pytest.raises(StaleSubject):
        viewer.sign(ruling_id, subject_id=seen, capacity="validator", decision="approve",
                    actor="ben", request_id=rid())
    viewer.close(), editor.close()


def test_racing_sign_and_edit_never_validate_a_subject_nobody_signed(tmp_path):
    path = tmp_path / "register.sqlite3"
    setup = new_register(path)
    outcomes = []
    for _ in range(10):
        ruling_id = drive(setup, "proposed", body=rid())
        seen = setup.subject(ruling_id).id
        barrier = threading.Barrier(2)

        def signer(ruling_id=ruling_id, seen=seen, barrier=barrier):
            reg = new_register(path)
            barrier.wait()
            try:
                reg.sign(ruling_id, subject_id=seen, capacity="validator", decision="approve",
                         actor="ben", request_id=rid())
                outcomes.append("signed")
            except StaleSubject:
                outcomes.append("stale")
            reg.close()

        def editor(ruling_id=ruling_id, barrier=barrier):
            reg = new_register(path)
            edited = confirmed(reg, "ana", reg.get(ruling_id).content | {"statement": f"Edited {rid()}."})
            barrier.wait()
            reg.edit(ruling_id, edited, actor="ana")
            reg.close()

        threads = [threading.Thread(target=signer), threading.Thread(target=editor)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        ruling = setup.get(ruling_id)
        # Either the signature landed first (then the edit sent it back to draft),
        # or the edit landed first (then the signature was stale). Never validated
        # on the edited subject.
        assert ruling.state == "draft"
        approvals = [s for s in ruling.signatures if s.decision == "approve"
                     and s.capacity == "validator"]
        assert all(s.subject_id == seen for s in approvals)
    assert set(outcomes) <= {"signed", "stale"}
    setup.close()


def test_undecided_evidence_blocks_proposal_and_validation(reg, gate):
    ruling_id = drive(reg, "draft")
    gate.decisions["propose"] = Decision.UNDECIDED
    with pytest.raises(Refused, match="gate"):
        sign(reg, ruling_id, "ana", "author", "approve")
    gate.decisions["propose"] = Decision.PASS
    sign(reg, ruling_id, "ana", "author", "approve")
    gate.decisions["validate"] = Decision.FAIL
    with pytest.raises(Refused, match="gate"):
        sign(reg, ruling_id, "ben", "validator", "approve")
    assert reg.get(ruling_id).state == "proposed"


def test_expedite_marks_from_an_earlier_period_do_not_count(reg):
    ruling_id = drive(reg, "validated")
    sign(reg, ruling_id, "ana", "author", "expedite")
    reg.roll_cutoff("refunds", actor="bot")
    ruling = sign(reg, ruling_id, "ben", "validator", "expedite")
    assert ruling.state == "validated"
    assert sign(reg, ruling_id, "ana", "author", "expedite").state == "expedited"


def test_a_failing_expedite_gate_at_deploy_returns_the_ruling_to_validated(reg, gate):
    ruling_id = drive(reg, "expedited")
    build(reg)  # main is known: the expedited ruling ships alone onto it
    gate.decisions["expedite"] = Decision.FAIL
    assert reg.check_expedite(ruling_id, actor="bot", serving="c" * 40) == {"passed": False}
    assert reg.get(ruling_id).state == "validated"
