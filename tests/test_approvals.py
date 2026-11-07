"""Approval receipts at the register: an approval counts only if the one verifier
(Register._verify) says so: the person, resolved through the identity adapter,
holds the capacity's role in the profile; the capacity and decision are the
kind's; the author is the subject's; a validator is someone else; each person and
capacity counts once. Only counted rows take a slot, so a row written by hand
never keeps a real signer out. A keyed seal also refuses rows naming a legitimate role holder."""

import pytest

from eitl.canonical import digest
from eitl.evidence import record, value_report
from eitl.identity import LocalIdentities
from eitl.register import Refused
from helpers import IDENTITIES, MEMBERSHIP, build, drive, rid, ship


def by_hand(reg, kind, ref, person, capacity, decision="approve"):
    reg._db.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                    "VALUES (?, ?, ?, ?, ?, ?, '', 'now')", (rid(), kind, ref, person, capacity, decision))


def golden(reg) -> str:
    rec = record("golden", {"profile": "refunds", "digest": digest(MEMBERSHIP), "membership": MEMBERSHIP})
    reg.ledger.put_records([rec])
    return rec["id"]


def test_a_founding_signature_by_hand_neither_adopts_nor_blocks(reg):
    membership = golden(reg)
    for who in ("ana", "ben"):
        reg.sign_founding(membership, actor=who, request_id=rid())
    by_hand(reg, "golden_founding", membership, "eng", "lead")  # an engineer, as lead
    by_hand(reg, "golden_founding", membership, "lee", "expert", "reject")  # the lead, but not an approval
    assert reg.founding("refunds") is None
    assert reg.sign_founding(membership, actor="lee", request_id=rid())["adopted"] is True  # not blocked


def test_a_membership_validation_by_hand_neither_approves_nor_blocks(reg):
    membership = golden(reg)
    for who in ("ana", "ben", "lee"):
        reg.sign_founding(membership, actor=who, request_id=rid())
    change = reg.propose_golden_change(membership, op="add", case_id="case_5e00", strata={"region": "EU"},
                                       actor="ana", request_id=rid())
    for person in ("eng", "ana", "nobody"):
        by_hand(reg, "golden_change", change, person, "validator")
    assert {c["id"]: c["status"] for c in reg.golden_changes("refunds")}[change] == "proposed"
    assert build(reg).included == ()
    assert reg.sign_golden_change(change, actor="ben", request_id=rid())["status"] == "approved"
    with pytest.raises(Refused, match="once"):
        reg.sign_golden_change(change, actor="lee", request_id=rid())
    # Both people count, or it isn't approved: the proposer, its role removed, isn't an expert here.
    reg._identities = LocalIdentities({**IDENTITIES._roles, "ana": {}}, aliases={"ana@sso": "ana"})
    assert {c["id"]: c["status"] for c in reg.golden_changes("refunds")}[change] == "proposed"


def test_the_verifier_alone_decides_what_counts(reg):
    """The one verifier, without the triggers: a subject's author never counts as its
    validator, nor as a lead approving it; an author row is only the subject's
    author; a person and a capacity count once; a reject is not an approval."""
    def rows(*specs):  # each as the signing boundary records it on this (development) register
        return [reg._stamp({"person": p, "capacity": c, "decision": d, "at": "now",
                            "authentication": {"policy": "development"}, "roles": sorted(IDENTITIES.resolve(p, "refunds").roles),
                            "kind": current_kind, "ref": "ref", "profile": {"name": "refunds", "version": 1}})
                for p, c, d in specs]
    def verified(kind, *specs):
        nonlocal current_kind
        current_kind = kind
        return [(r["person"], r["capacity"]) for r in reg._verify(
            kind, "ref", "refunds", rows(*specs), author="ana")]
    current_kind = None
    verify = verified
    assert verify("ruling", ("ana", "validator", "approve"), ("lee", "lead", "approve")) == [("lee", "lead")]
    assert verify("ruling", ("lea", "lead", "approve"), ("ana", "lead", "approve")) == [("lea", "lead")]
    assert verify("ruling", ("ben", "author", "approve"), ("ana", "author", "approve")) == [("ana", "author")]
    assert verify("revision_signature", ("ana", "author", "approve"), ("ana", "validator", "approve"),
                  ("ben", "validator", "approve"), ("lee", "validator", "approve")) == [
        ("ana", "author"), ("ben", "validator")]
    assert verify("golden_founding", ("lee", "lead", "reject"), ("ana", "expert", "approve"),
                  ("ana", "expert", "approve")) == [("ana", "expert")]


@pytest.mark.parametrize("signer", ["eng", "ben@x"])  # an engineer; nobody the adapter knows
def test_a_ruling_moved_by_hand_never_ships_nor_counts_as_approved(reg, signer):
    ruling = drive(reg, "proposed")
    subject = reg.get(ruling).subject_id
    epoch = reg.get(ruling).epoch
    reg._db.execute("INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, capacity, "
                    "decision, reason, at) VALUES ('sig_x', ?, ?, ?, ?, ?, '[\"expert\"]', 'validator', "
                    "'approve', '', 'now')", (rid(), ruling, subject, epoch, signer))
    reg._db.execute("INSERT INTO transitions (ruling_id, from_state, to_state, kind, actor, reason, subject_id, at) "
                    "VALUES (?, 'proposed', 'validated', 'validate', ?, 'by hand', ?, 'now')", (ruling, signer, subject))
    assert reg.get(ruling).state == "validated"  # the trigger saw a signature row...
    rc = build(reg)  # ...the release doesn't count it
    assert rc.included == () and rc.skipped == ((ruling, f"{ruling}'s validate doesn't rest on verified signatures"),)
    assert ruling not in [r.id for r in reg._approved("refunds")]
    honest = drive(reg, "validated")
    assert reg._ruling_unverified(reg.get(honest)) == []


def test_a_release_review_or_tripwire_clearance_by_hand_counts_for_nothing(reg):
    drive(reg, "validated")
    period = build(reg).id.split("/")[1]
    rc = reg.release_candidate("refunds", period)
    run = record("release_run", {"release": {"profile": "refunds", "period": period},
                                 "head": {k: rc.head[k] for k in ("commit", "ref")}})
    reg.record_evidence([run, value_report(run, reg)], request_id=rid())
    manifest = digest(reg.release_review_manifest("refunds", period))
    by_hand(reg, "release_review", manifest, "eng", "lead")
    with pytest.raises(Refused, match="review"):
        reg.merge_release("refunds", period, actor="eng")
    ship(reg, period)  # the lead's own review: it merges
    ruling = drive(reg, "proposed")
    subject = reg.get(ruling).subject_id
    by_hand(reg, "tripwire_clearance", subject, "ben", "lead", "clear")
    assert not reg.tripwire_cleared(subject)
    reg.clear_tripwire(ruling, subject_id=subject, actor="lee", reason="looked", request_id=rid())
    assert reg.tripwire_cleared(subject)
