"""Triage outcomes that aren't rulings, as created artifacts: an answer key
correction (target_correct, stale_key), an engineering ticket (input_missing) and
a recorded tolerance (both_defensible). Each is created only from a session whose
triage resolved to it, on the expert's yes to what will be recorded, and none
carries a patch. A correction on a golden case also needs a different validator,
through the expected-value revision machinery, and ships as its own commit."""

import sqlite3

import pytest

from eitl.canonical import canonical_json, digest
from eitl.evidence import record
from eitl.register import Refused
from helpers import build, drive, next_period, rid, ship

KEY = {"decision": "manual_review", "reason_code": "NEEDS_REVIEW"}


def confirmed(reg, verdict, cause="other", case="case_8f2c", actor="ana",
              statement="The key should send this case to manual review.") -> str:
    """A session on `case`, triaged, the artifact restated and the expert's yes."""
    session = reg.open_session("refunds", case, "decision", run="run-1", actor=actor, request_id=rid())
    reg.classify(session, verdict, cause, actor=actor, request_id=rid())
    said = reg.turn(session, "assistant", "restatement", {"text": "So we record:", "statement": statement},
                    actor=actor, request_id=rid())
    reg.confirm(session, restatement=said["n"], actor=actor, request_id=rid())
    return session


def corrected(reg, session, actor="ana", expected=KEY) -> str:
    return reg.correct_answer_key(session, expected=expected, actor=actor, request_id=rid())


def raw_record(reg, rec):
    reg._db.execute("INSERT INTO records (id, kind, body) VALUES (?, ?, ?)",
                    (rec["id"], rec["kind"], canonical_json(rec).decode()))


def test_a_tolerance_and_a_ticket_are_register_records_from_their_own_route(reg):
    tolerated = reg.record_tolerance(confirmed(reg, "both_defensible"), actor="ana", request_id=rid())
    found = reg.record(tolerated, "tolerance")
    assert (found["author"], found["case_id"], found["triage"]["resolved_route"]) == ("ana", "case_8f2c", "tolerance")
    assert reg.artifacts("refunds", "tolerance") == [found]
    ticket = reg.file_engineering_ticket(confirmed(reg, "input_missing", case="case_9a1d"), actor="ana",
                                         request_id=rid())
    assert reg.artifacts("refunds", "engineering_ticket")[0]["id"] == ticket
    assert "patches" not in found and not reg.rulings("refunds")  # not a ruling, no patch
    with pytest.raises(Refused, match="route"):  # each from its own route only
        reg.file_engineering_ticket(confirmed(reg, "both_defensible"), actor="ana", request_id=rid())


@pytest.mark.parametrize("verdict, create", [
    ("both_defensible", lambda reg, s: reg.record_tolerance(s, actor="ana", request_id=rid())),
    ("input_missing", lambda reg, s: reg.file_engineering_ticket(s, actor="ana", request_id=rid()))])
def test_a_tolerance_or_a_ticket_never_carries_a_patch(reg, verdict, create):
    session = confirmed(reg, verdict)
    with pytest.raises(Refused, match="triage_first"):  # no draft on its route
        reg.turn(session, "assistant", "draft", {"patches": [{"kind": "rules", "path": "rules/refunds.toml",
                                                              "base_digest": "x", "content": "y"}]},
                 actor="ana", request_id=rid())
    route = reg.session(session, actor="ana")["confirmation"]["body"]["triage"]["resolved_route"]
    for kind in ("rules", route[len("ruling:"):]):  # nor for any writer, a kind named after the route included
        with pytest.raises(sqlite3.DatabaseError, match="then code"):
            reg._db.execute("INSERT INTO turns VALUES (?, 5, 'assistant', 'draft', ?, 'now')", (
                session, canonical_json({"patches": [{"kind": kind, "path": "rules/refunds.toml",
                                                      "base_digest": "x", "content": "y"}]}).decode()))
    with pytest.raises(Refused, match="no_patch"):  # nor a ruling standing on its yes
        reg.draft_ruling(session, scope={"region": ["EU"]}, actor="ana", request_id=rid())
    made = reg.record(create(reg, session), "tolerance" if verdict == "both_defensible" else "engineering_ticket")
    again = confirmed(reg, verdict)  # a fresh yes, so only the patch is wrong
    yes = reg.session(again, actor="ana")["confirmation"]
    smuggled = record(made["kind"], {k: v for k, v in made.items() if k != "id"} | {
        "session": again, "confirmation_turn": yes["id"],
        "patches": [{"kind": "rules", "path": "rules/refunds.toml", "digest": digest("x")}]})
    with pytest.raises(sqlite3.DatabaseError, match="current confirmation"):
        raw_record(reg, smuggled)
    rc = build(reg)
    assert rc.included == () and made["id"] not in {i for i, _ in rc.skipped}  # nothing ships


def test_an_artifact_is_created_only_from_a_session_whose_triage_resolved_to_it(reg):
    ruling_session = confirmed(reg, "expert_correct", "policy_interpretation")
    with pytest.raises(Refused, match="route"):  # a ruling's route
        corrected(reg, ruling_session)
    unconfirmed = reg.open_session("refunds", "case_8f2c", "decision", run="run-1", actor="ana", request_id=rid())
    reg.classify(unconfirmed, "target_correct", "other", actor="ana", request_id=rid())
    with pytest.raises(Refused, match="unconfirmed"):  # triaged, but no yes to what will be recorded
        corrected(reg, unconfirmed)
    clarifying = reg.open_session("refunds", "case_8f2c", "decision", run="run-1", actor="ana", request_id=rid())
    reg.classify(clarifying, "expert_correct", "input_extraction", actor="ana", request_id=rid())
    with pytest.raises(Refused, match="triage_first"):  # unresolved: nothing is restated, nothing created
        reg.turn(clarifying, "assistant", "restatement", {"text": "So:", "statement": "A ticket."},
                 actor="ana", request_id=rid())
    session = confirmed(reg, "target_correct")
    with pytest.raises(Refused, match="one_expert"):  # only its own expert
        corrected(reg, session, actor="ben")
    stale = reg.session(session, actor="ana")["confirmation"]
    reg.classify(session, "stale_key", "other", actor="ana", request_id=rid())  # the yes is taken back
    with pytest.raises(Refused, match="unconfirmed"):
        corrected(reg, session)
    # For any writer: a correction standing on a ruling's yes, or on no yes at all.
    good = reg.record(corrected(reg, confirmed(reg, "target_correct", case="case_5e00")), "answer_key_correction")
    yes = reg.session(ruling_session, actor="ana")["confirmation"]
    for forged in ({"session": ruling_session, "confirmation_turn": yes["id"], "triage": yes["body"]["triage"],
                    "statement": yes["body"]["statement"], "case_id": "case_8f2c"},  # a ruling's yes
                   {"session": session, "confirmation_turn": stale["id"], "triage": stale["body"]["triage"],
                    "statement": stale["body"]["statement"], "case_id": "case_8f2c"},  # a yes taken back
                   {"confirmation_turn": f"{good['session']}/2"}):  # not a yes
        with pytest.raises(sqlite3.DatabaseError, match="current confirmation"):
            raw_record(reg, record("answer_key_correction", {k: v for k, v in good.items() if k != "id"} | forged))
    with pytest.raises(Refused, match="once"):  # one artifact per yes
        corrected(reg, good["session"], expected={"decision": "deny", "reason_code": "OUTSIDE_WINDOW"})


def test_an_artifact_record_has_exactly_its_fields_of_their_types(reg):
    """On a fresh, correctly confirmed yes, a correction with its old revision
    swapped for a patch, or any field of the wrong type, is refused by the database."""
    good = reg.record(corrected(reg, confirmed(reg, "target_correct", case="case_5e00")), "answer_key_correction")
    golden = reg.record(corrected(reg, confirmed(reg, "target_correct")), "answer_key_correction")
    for source, change in (
            (good, {"patches": [{"kind": "rules", "path": "rules/refunds.toml", "digest": digest("x")}], "old": None}),
            (good, {"old": "rev"}), (good, {"golden": "yes"}), (good, {"profile_version": "1"}),
            (good, {"expected": {"decision": "deny"}}),  # not the complete answer
            (good, {"expected": {"decision": "deny", "reason_code": 3}}),
            (good, {"expected": {"decision": "deny", "message": "x"}}),
            (golden, {"old": None}),  # a golden correction names what it replaces
            (good, {"old": "missing"})):  # every field present
        session = confirmed(reg, "target_correct", case=source["case_id"])
        yes = reg.session(session, actor="ana")["confirmation"]
        body = {k: v for k, v in source.items() if k not in ("id", "old")} | {
            "session": session, "confirmation_turn": yes["id"], "old": source["old"]} | change
        if "patches" in change or change.get("old") == "missing":
            del body["old"]  # with a patch in its place the count stays right: only the names are wrong
        with pytest.raises(sqlite3.DatabaseError, match="current confirmation"):
            raw_record(reg, record("answer_key_correction", body))


def test_a_correction_outside_the_golden_set_needs_only_its_author_and_no_patch(reg):
    correction = reg.answer_key_correction(corrected(reg, confirmed(reg, "target_correct", case="case_5e00")))
    assert (correction["golden"], correction["status"], correction["manifest_id"]) == (False, "recorded", None)
    assert correction["expected"] == KEY and correction["old"] == {"rev_id": "rev_case_5e00_1",
                                                                   "content_hash": digest("case_5e00")}
    with pytest.raises(Refused, match="golden"):
        reg.validate_correction(correction["id"], actor="ben", request_id=rid())
    assert build(reg).included == ()  # no commit, no patch
    with pytest.raises(Refused, match="complete expected answer"):
        corrected(reg, confirmed(reg, "stale_key", case="case_5e00"), expected={"decision": "deny"})


def test_a_golden_correction_needs_its_author_and_a_different_validator(reg):
    correction_id = corrected(reg, confirmed(reg, "stale_key"))
    correction = reg.answer_key_correction(correction_id)
    assert (correction["golden"], correction["status"]) == (True, "proposed")
    manifest = reg.record(correction["manifest_id"], "revision_manifest")
    assert (manifest["label"], manifest["correction_id"], manifest["old"]) == (
        "correction", correction_id, {"rev_id": "rev_case_8f2c_1", "content_hash": digest("case_8f2c")})
    assert reg.revision_signatures(manifest["id"]) == [{"person": "ana", "capacity": "author"}]
    assert build(reg).included == ()  # one person: it never ships
    for actor in ("ana", "ana@sso"):  # the author, under any login
        with pytest.raises(Refused, match="self_validation"):
            reg.validate_correction(correction_id, actor=actor, request_id=rid())
    for actor in ("eng", "bot"):
        with pytest.raises(Refused, match="role"):
            reg.validate_correction(correction_id, actor=actor, request_id=rid())
    for person in ("ana", "eng"):  # by hand: the author, an engineer; neither counts, neither blocks ben
        reg._db.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                        "VALUES (?, 'revision_signature', ?, ?, 'validator', 'approve', '', 'now')",
                        (rid(), manifest["id"], person))
    forged = record("revision_manifest", {k: v for k, v in manifest.items() if k != "id"} | {"policy_version": "x"})
    raw_record(reg, forged)  # a manifest for the correction nobody has signed yet
    with pytest.raises(sqlite3.DatabaseError, match="one intended regression"):  # nor a forged author
        reg._db.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                        "VALUES (?, 'revision_signature', ?, 'ben', 'author', 'approve', '', 'now')",
                        (rid(), forged["id"]))
    assert reg.answer_key_correction(correction_id)["status"] == "proposed"
    reg.validate_correction(correction_id, actor="ben", request_id=rid())
    assert reg.answer_key_correction(correction_id)["status"] == "approved"
    with pytest.raises(Refused, match="once"):
        reg.validate_correction(correction_id, actor="lee", request_id=rid())
    period = next_period(reg)
    rc = build(reg, period=period)
    assert rc.included == (correction_id,) and rc.items[0]["subject_id"] == manifest["id"]
    ship(reg, period)
    assert reg.answer_key_correction(correction_id)["status"] == "shipped"
    reg.revert(correction_id, actor="eng", reason="the key was right after all")  # revert by commit
    assert reg.answer_key_correction(correction_id)["status"] == "reverted"
    assert reg.main_events("refunds")[-1]["cause"] == f"revert:{correction_id}"


def test_a_dropped_golden_correction_is_withdrawn(reg):
    ruling = drive(reg, "validated")
    correction_id = corrected(reg, confirmed(reg, "target_correct"))
    reg.validate_correction(correction_id, actor="ben", request_id=rid())
    assert build(reg).included == (ruling, correction_id)  # approval order
    reg.drop(ruling, actor="eng", reason="not this week")  # and everything stacked above it
    assert reg.get(ruling).state == "draft"
    assert reg.answer_key_correction(correction_id)["status"] == "withdrawn"
    assert build(reg).included == ()
