"""The signing boundary and the verifier, for the engineering and triage commands.

Each command that records a signature or a signed decision (the lead's sign-off on
a moved case, engineering's queuing of a patch, a recorded tolerance, an
engineering ticket, an answer key correction, its validation) signs under the
register's signing policy: under a real one it needs a sign-in attestation bound
to exactly that command and its arguments, and is refused, writing nothing,
without one. What it records counts (Register._verify) only with the record the
boundary kept, and for a sign-in adapter that knows people only while they act,
by the roles the boundary checked them against."""

import json
import sqlite3
from dataclasses import replace

import pytest
from helpers import PROFILE, drive, new_register, rid
from test_engineering_patches import opened, ran
from test_signing_identity import TEST_SEALS, Issued, SignedIn, attest
from test_triage_artifacts import KEY, confirmed, corrected, raw_record

from eitl.evidence import record
from eitl.identity import DEVELOPMENT_SIGNING, Identity, UnknownIdentity, signing_intent
from eitl.register import Refused
from eitl.seals import DEVELOPMENT_SEAL

SUBS = {"ana": "sub-ana", "ben": "sub-ben", "lee": "sub-lee", "eng": "sub-eng"}


def signed_in(reg):
    """The register from here on signs only with attestations; eng has an account too."""
    adapter, policy = attest(reg)
    adapter.people[("https://idp.test", "sub-eng")] = "eng"
    return adapter, policy


def bound(adapter, policy, person, command, **arguments):
    """The attestation a fresh sign-in by `person` gives for exactly this command."""
    adapter.attestation = policy.add(id=f"att-{rid()}", intent=signing_intent(command, arguments), sub=SUBS[person])


def decisions(reg):
    return reg._db.execute("SELECT count(*) FROM decisions").fetchone()[0]


def records(reg):
    return reg._db.execute("SELECT count(*) FROM records").fetchone()[0]


def both_ways(reg, adapter, policy, person, command, call, **arguments):
    """Refused, writing nothing, without an attestation and with one for another
    command; then it signs with its own, and the audit names the person's sign-in."""
    before = (decisions(reg), records(reg))
    adapter.attestation = None
    with pytest.raises(Refused, match="step_up"):
        call()
    bound(adapter, policy, person, "sign", **arguments)  # a sign-in for something else
    with pytest.raises(Refused, match="step_up"):
        call()
    assert (decisions(reg), records(reg)) == before
    bound(adapter, policy, person, command, **arguments)
    result = call()
    (audit,) = reg._db.execute("SELECT authentication FROM decisions ORDER BY seq DESC LIMIT 1").fetchone()
    assert f'"sub":"{SUBS[person]}"' in audit
    return result


def test_the_lead_signs_off_each_moved_case_and_engineering_queues_only_with_their_own_sign_ins(reg):
    patch_id = opened(reg)
    run_id = ran(reg, patch_id)
    adapter, policy = signed_in(reg)
    for move in reg.engineering_moves(run_id):
        both_ways(reg, adapter, policy, "lee", "sign_off_move",
                  lambda m=move: reg.sign_off_move(run_id, m["case_id"], move_id=m["id"], actor="lee",
                                                   request_id=rid()),
                  run_id=run_id, case_id=move["case_id"], move_id=move["id"])
    queued = both_ways(reg, adapter, policy, "eng", "queue_engineering_patch",
                       lambda: reg.queue_engineering_patch(patch_id, run_id=run_id, actor="eng", request_id=rid()),
                       patch_id=patch_id, run_id=run_id)
    assert queued["status"] == "queued"


@pytest.mark.parametrize("verdict, command, kind", [
    ("both_defensible", "record_tolerance", "tolerance"),
    ("input_missing", "file_engineering_ticket", "engineering_ticket")])
def test_a_tolerance_or_a_ticket_is_its_authors_signature(reg, verdict, command, kind):
    session = confirmed(reg, verdict)
    adapter, policy = signed_in(reg)
    made = both_ways(reg, adapter, policy, "ana", command,
                     lambda: getattr(reg, command)(session, actor="ana", request_id=rid()), session_id=session)
    assert [a["id"] for a in reg.artifacts("refunds", kind)] == [made]


def test_a_correction_outside_the_golden_set_is_its_authors_signature(reg):
    session = confirmed(reg, "target_correct", case="case_5e00")
    adapter, policy = signed_in(reg)
    made = both_ways(reg, adapter, policy, "ana", "correct_answer_key",
                     lambda: reg.correct_answer_key(session, expected=KEY, actor="ana", request_id=rid()),
                     session_id=session, expected=KEY)
    assert reg.answer_key_correction(made)["status"] == "recorded"


def test_a_golden_correction_is_signed_by_its_author_and_validated_with_a_sign_in(reg):
    session = confirmed(reg, "stale_key")
    adapter, policy = signed_in(reg)
    made = both_ways(reg, adapter, policy, "ana", "correct_answer_key",
                     lambda: reg.correct_answer_key(session, expected=KEY, actor="ana", request_id=rid()),
                     session_id=session, expected=KEY)
    assert reg.answer_key_correction(made)["status"] == "proposed"
    validated = both_ways(reg, adapter, policy, "ben", "validate_correction",
                          lambda: reg.validate_correction(made, actor="ben", request_id=rid()), correction_id=made)
    assert validated["status"] == "approved"


def test_a_row_counts_only_with_the_record_the_boundary_kept(reg):
    """An approval row written without the boundary's record, or with a sign-in it
    never consumed, counts for nothing; a development row counts only on a
    register signing under the development policy."""
    ruling_id = drive(reg, "proposed")
    subject = reg.get(ruling_id).subject_id
    forged = {"id": "att-forged", "session": "s", "iss": "https://idp.test", "sub": "sub-lee", "auth_time": 1,
              "acr": "phr", "amr": [], "levels": [], "translation": "t", "level": None}
    for audit in (None, json.dumps(forged)):
        reg._db.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at, "
                        "authentication, roles) VALUES (?, 'tripwire_clearance', ?, 'lee', 'lead', 'clear', 'r', "
                        "'now', ?, '[\"expert\", \"expert_lead\"]')", (rid(), subject, audit))
    adapter, policy = signed_in(reg)
    assert not reg.tripwire_cleared(subject)  # neither was signed here
    adapter.attestation = None
    reg._signing_policy, reg._seals = DEVELOPMENT_SIGNING, DEVELOPMENT_SEAL
    reg.clear_tripwire(ruling_id, subject_id=subject, actor="lee", reason="looked", request_id=rid())
    assert reg.tripwire_cleared(subject)  # the development policy's own record, on its register
    reg._signing_policy, reg._seals = policy, TEST_SEALS
    assert not reg.tripwire_cleared(subject)  # but not on one that signs with sign-ins
    bound(adapter, policy, "lee", "clear_tripwire", ruling_id=ruling_id, subject_id=subject, reason="looked")
    reg.clear_tripwire(ruling_id, subject_id=subject, actor="lee", reason="looked", request_id=rid())
    assert reg.tripwire_cleared(subject)


class OnlyActing(SignedIn):
    """A sign-in adapter like the web service's: it knows the person acting now, by
    the group names their sign-in holds (roles come from the profile's bindings),
    and nobody else."""

    GROUPS = {"lee": {"refunds-experts", "refunds-leads"}, "eng": {"refunds-eng"}, "ana": {"refunds-experts"},
              "ben": {"refunds-experts"}}

    def __init__(self):
        super().__init__()
        self.people[("https://idp.test", "sub-eng")] = "eng"
        self.acting = None

    def resolve(self, principal, profile):
        if principal != self.acting:
            raise UnknownIdentity(principal)
        return Identity(principal, frozenset(), groups=frozenset(self.GROUPS[principal]), session="ses-1",
                        attestation=self.attestation)


ACCESS = {"roles": {"expert": ["refunds-experts"], "expert_lead": ["refunds-leads"], "engineer": ["refunds-eng"]}}


def test_a_sign_in_adapter_counts_the_lead_by_the_roles_their_sign_in_was_checked_against():
    """With an adapter that knows only who is acting, the lead's sign-offs still count
    when engineering queues (by the roles the boundary checked at signing, for a
    sign-in it maps to the lead), and stop counting once the lead's account is gone."""
    reg = new_register(profile=replace(PROFILE, access=ACCESS))
    try:
        patch_id = opened(reg)
        run_id = ran(reg, patch_id)
        moves = reg.engineering_moves(run_id)
        adapter, policy = OnlyActing(), Issued()
        reg._identities, reg._signing_policy, reg._seals = adapter, policy, TEST_SEALS
        adapter.acting = "lee"
        for move in moves:
            bound(adapter, policy, "lee", "sign_off_move", run_id=run_id, case_id=move["case_id"], move_id=move["id"])
            reg.sign_off_move(run_id, move["case_id"], move_id=move["id"], actor="lee", request_id=rid())
        adapter.acting = "eng"
        assert reg.engineering_signoff_queue("refunds") == []  # signed, though lee isn't acting
        adapter.attestation = None
        with pytest.raises(Refused, match="step_up"):
            reg.queue_engineering_patch(patch_id, run_id=run_id, actor="eng", request_id=rid())
        bound(adapter, policy, "eng", "queue_engineering_patch", patch_id=patch_id, run_id=run_id)
        assert reg.queue_engineering_patch(patch_id, run_id=run_id, actor="eng", request_id=rid())["status"] == "queued"
        del adapter.people[("https://idp.test", "sub-lee")]  # lee's account leaves the people table
        assert [m["case_id"] for m in reg.engineering_signoff_queue("refunds")[0]["moves"]] == [
            m["case_id"] for m in moves]
    finally:
        reg.close()


def test_the_leads_queue_lists_each_moved_case_until_its_sign_off_counts(reg):
    patch_id = opened(reg)
    run_id = ran(reg, patch_id)
    moves = reg.engineering_moves(run_id)
    (waiting,) = reg.engineering_signoff_queue("refunds")
    assert (waiting["id"], waiting["run_id"], waiting["moves"]) == (patch_id, run_id, moves)
    reg.sign_off_move(run_id, moves[0]["case_id"], move_id=moves[0]["id"], actor="lee", request_id=rid())
    assert [m["case_id"] for m in reg.engineering_signoff_queue("refunds")[0]["moves"]] == [moves[1]["case_id"]]
    reg.sign_off_move(run_id, moves[1]["case_id"], move_id=moves[1]["id"], actor="lee", request_id=rid())
    assert reg.engineering_signoff_queue("refunds") == []


def test_an_artifact_recorded_without_its_authors_signature_is_nobodys_say_so(reg):
    made = reg.record(reg.record_tolerance(confirmed(reg, "both_defensible"), actor="ana", request_id=rid()),
                      "tolerance")
    again = confirmed(reg, "both_defensible")
    yes = reg.session(again, actor="ana")["confirmation"]
    by_hand = record("tolerance", {k: v for k, v in made.items() if k != "id"} | {
        "session": again, "confirmation_turn": yes["id"]})
    raw_record(reg, by_hand)  # a well-formed record on a real yes, but no signature
    row = ("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
           "VALUES (?, 'artifact_signature', ?, ?, 'author', 'tolerance', '', 'now')")
    with pytest.raises(sqlite3.DatabaseError, match="signed by its author"):
        reg._db.execute(row, (rid(), by_hand["id"], "ben"))  # someone else's name on it
    reg._db.execute(row, (rid(), by_hand["id"], "ana"))  # the author's name, but the boundary never signed it
    assert [a["id"] for a in reg.artifacts("refunds", "tolerance")] == [made["id"]]
    correction = reg.record(corrected(reg, confirmed(reg, "target_correct", case="case_5e00")),
                            "answer_key_correction")
    again = confirmed(reg, "target_correct", case="case_5e00")
    yes = reg.session(again, actor="ana")["confirmation"]
    by_hand = record("answer_key_correction", {k: v for k, v in correction.items() if k != "id"} | {
        "session": again, "confirmation_turn": yes["id"]})
    raw_record(reg, by_hand)
    assert reg.answer_key_correction(by_hand["id"])["status"] == "unsigned"
