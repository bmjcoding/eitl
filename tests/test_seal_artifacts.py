"""Unsigned artifacts and workflow caches cannot reserve a signing slot."""

import pytest
from helpers import rid
from test_signing_commands import bound
from test_signing_identity import attest
from test_triage_artifacts import KEY, confirmed, raw_record

from eitl.canonical import canonical_json, digest
from eitl.evidence import record
from eitl.ledger import LedgerRefused
from eitl.register import Refused

CREATIONS = [
    ("both_defensible", "record_tolerance", "tolerance", False),
    ("input_missing", "file_engineering_ticket", "engineering_ticket", False),
    ("target_correct", "correct_answer_key", "answer_key_correction", False),
    ("target_correct", "correct_answer_key", "answer_key_correction", True),
]


def creation(reg, verdict, golden):
    session = confirmed(reg, verdict, case="case_8f2c" if golden else "case_5e00")
    return session, {"session_id": session} | ({"expected": KEY} if verdict == "target_correct" else {})


@pytest.mark.parametrize("verdict, method, kind, golden, different", [
    (*spec, different) for spec in CREATIONS for different in ((False, True) if spec[2] == "answer_key_correction" else (False,))])
def test_only_a_verified_author_spends_the_confirmation(reg, verdict, method, kind, golden, different):
    session, args = creation(reg, verdict, golden)
    found = reg.session(session, actor="ana")
    yes = found["confirmation"]
    body = {"profile": found["profile"], "profile_version": found["profile_version"], "session": session,
            "case_id": found["case_id"], "field": found["field"], "run": found["run"], "author": "ana",
            "confirmation_turn": yes["id"], "statement": yes["body"]["statement"], "triage": yes["body"]["triage"]}
    if kind == "answer_key_correction":
        with reg._plugin("refunds") as plugin:
            old = plugin.expected_revision(found["case_id"], ref=plugin.describe()["source_ref"])
        body |= {"golden": golden, "old": old,
                 "expected": {"decision": "deny", "reason_code": "OUTSIDE_WINDOW"} if different else KEY}
    claim = record(kind, body)
    raw_record(reg, claim)
    assert not reg._artifact_signed(claim)
    adapter, policy = attest(reg)
    bound(adapter, policy, "ana", method, **args)
    request = rid()
    if not golden:
        # Even a claim on this exact author's derived request id is only audit.
        reg._db.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                        "VALUES (?, 'artifact_signature', ?, 'ana', 'author', ?, '', 'now')",
                        (f"{request}/author", claim["id"], kind))
    made = getattr(reg, method)(**args, actor="ana", request_id=request)
    artifact = reg.record(made, kind)
    assert (made != claim["id"]) is different
    assert artifact["confirmation_turn"] == yes["id"] and reg._artifact_signed(artifact)
    if kind == "answer_key_correction":
        assert artifact["expected"] == KEY
        if golden:
            manifest = reg.answer_key_correction(made)["manifest_id"]
            assert reg.revision_signatures(manifest) == [{"person": "ana", "capacity": "author"}]
    # The author's receipt spends this slot, without waiting for a validator.
    bound(adapter, policy, "ana", method, **args)
    with pytest.raises(Refused, match="once"):
        getattr(reg, method)(**args, actor="ana", request_id=rid())
    assert getattr(reg, method)(**args, actor="ana", request_id=request) == made


@pytest.mark.parametrize("verdict, method, kind, golden", CREATIONS)
@pytest.mark.parametrize("matching", [True, False])
def test_signed_creation_ignores_unsigned_request_caches(reg, verdict, method, kind, golden, matching):
    session, args = creation(reg, verdict, golden)
    adapter, policy = attest(reg)
    bound(adapter, policy, "ana", method, **args)
    attestation = adapter.attestation
    request = rid()
    command = "correct_answer_key" if kind == "answer_key_correction" else kind
    request_digest = digest({"command": command, "request": {"session": session, "actor": "ana",
                              **({"expected": KEY} if kind == "answer_key_correction" else {})}})
    if not matching:
        request_digest = digest("a different unsigned workflow request")
    result = canonical_json("untrusted-result").decode()
    reg._db.execute("INSERT INTO receipts VALUES (?, ?, ?, ?, 'now')", (request, command, request_digest, result))
    made = getattr(reg, method)(**args, actor="ana", request_id=request)
    assert made != "untrusted-result" and reg._artifact_signed(reg.record(made, kind))
    assert attestation not in policy.held
    count = reg._db.execute("SELECT count(*) FROM decisions").fetchone()[0]
    adapter.attestation = None
    assert getattr(reg, method)(**args, actor="ana", request_id=request) == made
    assert reg._db.execute("SELECT count(*) FROM decisions").fetchone()[0] == count
    assert reg._db.execute("SELECT result FROM receipts WHERE request_id = ?", (request,)).fetchone()[0] == result
    _, changed = creation(reg, verdict, golden)
    bound(adapter, policy, "ana", method, **changed)
    unused = adapter.attestation
    with pytest.raises(LedgerRefused, match="changed_request"):
        getattr(reg, method)(**changed, actor="ana", request_id=request)
    assert unused in policy.held
    with pytest.raises(Refused, match="one_expert"):
        getattr(reg, method)(**args, actor="ben", request_id=request)
