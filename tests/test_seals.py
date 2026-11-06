"""Ordinary INSERTs cannot manufacture approval or occupy a signer's slot.

Tests use public development keys only in explicit development mode; private-format
keys below are synthetic fixtures. No production secret is needed or generated.
"""

import copy
import json
import sqlite3

import pytest
from helpers import IDENTITIES, SwitchGate, build, drive, new_register, rid, sign
from test_approvals import golden
from test_engineering_patches import opened, queue, ran, signed
from test_signing_identity import TEST_SEALS, _intent, _validate, attest
from test_triage_artifacts import confirmed, corrected

from eitl.canonical import digest
from eitl.evidence import record, value_report
from eitl.identity import DEVELOPMENT_SIGNING, LocalIdentities
from eitl.register import APPROVALS, Refused, Register
from eitl.seals import DEVELOPMENT_SEAL, SealKeys, load


def poison(reg, kind, ref, person, capacity, decision="approve", *, request_id=None, authentication=None):
    """Names the real signer, with plausible roles/audit; all triggers remain."""
    reg._db.execute(
        "INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at, roles, authentication) "
        "VALUES (?, ?, ?, ?, ?, ?, 'forged', 'now', ?, ?)",
        (request_id or rid(), kind, ref, person, capacity, decision,
         json.dumps(sorted(IDENTITIES.resolve(person, "refunds").roles)),
         json.dumps(authentication or {"policy": "development"})))


def clear(reg, ruling, *, request_id=None):
    reg.clear_tripwire(ruling, subject_id=reg.get(ruling).subject_id, actor="lee", reason="reviewed",
                       request_id=request_id or rid())


def test_real_lead_rows_do_not_sign_off_or_block_and_promotion_never_authorizes_them(reg):
    patch, run = opened(reg), None
    run = ran(reg, patch)
    moves = reg.engineering_moves(run)
    for move in moves:
        reg.ledger.put_records([move])
        poison(reg, "engineering_signoff", move["id"], "lee", "lead")
        poison(reg, "engineering_signoff", move["id"], "ben", "lead")
    with pytest.raises(Refused, match="2 moved case"):
        queue(reg, patch, run)
    with pytest.raises(Refused, match="role"):
        reg.sign_off_move(run, moves[0]["case_id"], move_id=moves[0]["id"], actor="ben", request_id=rid())
    reg._identities = LocalIdentities(IDENTITIES._roles | {"ben": {"refunds": ["expert", "expert_lead"]}})
    with pytest.raises(Refused, match="2 moved case"):
        queue(reg, patch, run)
    signed(reg, run)
    assert queue(reg, patch, run)["status"] == "queued"


def test_founding_and_membership_ignore_real_people_in_unsigned_slots(reg):
    membership = golden(reg)
    for person in ("ana", "ben"):
        reg.sign_founding(membership, actor=person, request_id=rid())
    poison(reg, "golden_founding", membership, "lee", "lead")
    assert reg.founding("refunds") is None
    assert reg.sign_founding(membership, actor="lee", request_id=rid())["adopted"]
    change = reg.propose_golden_change(membership, op="add", case_id="case_5e00", strata={"region": "EU"},
                                       actor="ana", request_id=rid())
    poison(reg, "golden_change", change, "ben", "validator")
    assert reg.golden_changes("refunds")[0]["status"] == "proposed"
    assert build(reg).included == ()
    assert reg.sign_golden_change(change, actor="ben", request_id=rid())["status"] == "approved"


def test_revision_and_artifact_rows_need_their_own_receipts(reg):
    correction = corrected(reg, confirmed(reg, "stale_key"))
    manifest = reg.answer_key_correction(correction)["manifest_id"]
    poison(reg, "revision_signature", manifest, "ben", "validator")
    assert reg.answer_key_correction(correction)["status"] == "proposed"
    assert reg.validate_correction(correction, actor="ben", request_id=rid())["status"] == "approved"
    artifact = reg.record_tolerance(confirmed(reg, "both_defensible"), actor="ana", request_id=rid())
    original = reg._decision_rows(kind="artifact_signature", ref=artifact)[0]
    # Copy the real authentication to a new, legitimately shaped artifact record.
    source = reg.record(artifact, "tolerance")
    session = confirmed(reg, "both_defensible")
    yes = reg.session(session, actor="ana")["confirmation"]
    other = record("tolerance", {k: v for k, v in source.items() if k != "id"} |
                   {"session": session, "confirmation_turn": yes["id"]})
    reg.ledger.put_records([other])
    poison(reg, "artifact_signature", other["id"], "ana", "author", "tolerance",
           authentication=original["authentication"])
    assert [a["id"] for a in reg.artifacts("refunds", "tolerance")] == [artifact]


def test_release_tripwire_invariant_and_queue_rows_cannot_consume_authority(reg):
    ruling = drive(reg, "validated")
    (proposal,) = reg.invariant_proposals("refunds")
    poison(reg, "invariant_decision", proposal["id"], "lee", "lead", "accept")
    assert reg.invariant_proposals("refunds")[0]["decision"] is None
    reg.decide_invariant(proposal["id"], "decline", actor="lee", reason="reviewed", request_id=rid())
    assert reg.invariant_proposals("refunds", pending=False)[0]["decision"] == "decline"
    subject = reg.get(ruling).subject_id
    poison(reg, "tripwire_clearance", subject, "lee", "lead", "clear")
    assert not reg.tripwire_cleared(subject)
    clear(reg, ruling)
    assert reg.tripwire_cleared(subject)
    rc = build(reg)
    period = rc.id.split("/")[1]
    run = record("release_run", {"release": {"profile": "refunds", "period": period},
                                 "head": {k: rc.head[k] for k in ("commit", "ref")}})
    reg.record_evidence([run, value_report(run, reg)], request_id=rid())
    manifest = digest(reg.release_review_manifest("refunds", period))
    poison(reg, "release_review", manifest, "lee", "lead")
    with pytest.raises(Refused, match="review"):
        reg.merge_release("refunds", period, actor="eng")
    reg.review_release("refunds", period, manifest_id=manifest, actor="lee", request_id=rid())
    assert reg.merge_release("refunds", period, actor="eng").merged
    patch = opened(reg)
    run = ran(reg, patch, base=reg.release_base("refunds")["ref"])
    poison(reg, "engineering_queue", run, "eng", "engineer", "queue")
    assert reg.engineering_patch(patch)["status"] == "open"
    signed(reg, run)
    assert queue(reg, patch, run)["status"] == "queued"


def test_forged_expedite_mark_cannot_replace_the_validators_approval(reg):
    ruling = drive(reg, "validated")
    found = reg.get(ruling)
    reg._db.execute("INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, capacity, "
                    "decision, reason, at, authentication) VALUES (?, ?, ?, ?, ?, 'ben', '[\"expert\"]', "
                    "'validator', 'expedite', '', 'now', '{\"policy\":\"development\"}')",
                    (rid(), rid(), ruling, found.subject_id, found.epoch))
    assert sign(reg, ruling, "ana", "author", "expedite").state == "validated"
    assert sign(reg, ruling, "ben", "validator", "expedite").state == "expedited"


@pytest.mark.parametrize("kind, decision", [("tripwire_clearance", "clear"), ("field_verdict", "right")])
def test_unsealed_request_ids_do_not_keep_legitimate_signers_out(reg, kind, decision):
    ruling = drive(reg, "proposed")
    request = rid()
    poison(reg, kind, reg.get(ruling).subject_id, "lee", "lead", decision, request_id=request)
    clear(reg, ruling, request_id=request)
    assert reg.tripwire_cleared(reg.get(ruling).subject_id)
    request = rid()
    found = reg.get(ruling)
    reg._db.execute("INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, capacity, "
                    "decision, reason, at) VALUES (?, ?, ?, ?, ?, 'ben', '[\"expert\"]', 'validator', 'approve', '', 'now')",
                    (rid(), request, ruling, found.subject_id, found.epoch))
    assert reg.sign(ruling, subject_id=found.subject_id, capacity="validator", decision="approve", actor="ben",
                    request_id=request).state == "validated"
    with pytest.raises(Refused, match="replayed_request"):
        reg.sign(ruling, subject_id=found.subject_id, capacity="validator", decision="approve", actor="ben",
                 request_id=request)


def test_unsigned_grades_and_authenticated_approvals_have_separate_replay_namespaces(reg):
    ruling = drive(reg, "draft")
    adapter, policy = attest(reg)
    from eitl.identity import signing_intent
    args = {"ruling_id": ruling, "subject_id": reg.get(ruling).subject_id, "reason": "reviewed"}
    request = rid()
    poison(reg, "field_verdict", "{}", "ana", "expert", "right", request_id=request)
    adapter.attestation = policy.add(id=rid(), sub="sub-lee", intent=signing_intent("clear_tripwire", args))
    reg.clear_tripwire(**args, actor="lee", request_id=request)
    assert reg.tripwire_cleared(args["subject_id"])
    with pytest.raises(Refused, match="replayed_request"):
        reg.clear_tripwire(**args, actor="lee", request_id=request)

    # Conversely, a genuine approval id doesn't reserve a host grade's namespace.
    request = rid()
    adapter.attestation = policy.add(id=rid(), sub="sub-lee", intent=signing_intent("clear_tripwire", args))
    reg.clear_tripwire(**args, actor="lee", request_id=request)
    grade = {"profile": "refunds", "case_id": "case_8f2c", "field": "decision", "verdict": "right",
             "run": "run-1", "actor": "ana", "request_id": request}
    reg.record_verdict(**grade)
    with pytest.raises(Refused, match="replayed_request"):
        reg.record_verdict(**grade)


def test_the_sealed_signing_time_role_is_required_even_after_promotion(reg):
    ruling = drive(reg, "draft")
    ref = reg.get(ruling).subject_id
    # A trusted fixture isolates the role rule from MAC rejection. No command can
    # issue this receipt: Ben has never been permitted to sign in the lead capacity.
    row = reg._stamp({"seq": 1, "request_id": rid(), "kind": "tripwire_clearance", "ref": ref,
                      "person": "ben", "roles": ["expert"], "capacity": "lead", "decision": "clear", "at": "now",
                      "authentication": {"policy": "development"}, "profile": {"name": "refunds", "version": 1}})
    reg._identities = LocalIdentities(IDENTITIES._roles | {"ben": {"refunds": ["expert", "expert_lead"]}})
    assert reg._sealed("tripwire_clearance", ref, row)
    assert reg._verify("tripwire_clearance", ref, "refunds", [row]) == []


def test_local_revocation_and_person_removal_stop_counting(reg):
    ruling = drive(reg, "draft")
    clear(reg, ruling)
    subject = reg.get(ruling).subject_id
    assert reg.tripwire_cleared(subject)
    reg._identities = LocalIdentities(IDENTITIES._roles | {"lee": {"refunds": ["expert"]}})
    assert not reg.tripwire_cleared(subject)
    reg._identities = LocalIdentities({k: v for k, v in IDENTITIES._roles.items() if k != "lee"})
    assert not reg.tripwire_cleared(subject)


def real_clear(reg):
    ruling = drive(reg, "draft")
    adapter, policy = attest(reg)
    arguments = {"ruling_id": ruling, "subject_id": reg.get(ruling).subject_id, "reason": "reviewed"}
    from eitl.identity import signing_intent
    adapter.attestation = policy.add(id=rid(), sub="sub-lee", intent=signing_intent("clear_tripwire", arguments))
    clear(reg, ruling)
    return ruling, adapter, policy


def test_copied_real_authentication_is_not_a_receipt_and_removed_people_stop_counting(reg):
    other = drive(reg, "draft", statement="A second decision.")
    ruling, adapter, _ = real_clear(reg)
    original = reg._decision_rows(kind="tripwire_clearance", ref=reg.get(ruling).subject_id)[0]
    subject = reg.get(other).subject_id
    poison(reg, "tripwire_clearance", subject, "lee", "lead", "clear", authentication=original["authentication"])
    assert not reg.tripwire_cleared(subject)  # the audit really was consumed, for a different row
    assert reg.tripwire_cleared(reg.get(ruling).subject_id)
    adapter.people.clear()
    assert not reg.tripwire_cleared(reg.get(ruling).subject_id)


@pytest.mark.parametrize("table", ["decisions", "signatures"])
def test_every_stored_field_is_covered_by_the_mac(reg, table):
    ruling = drive(reg, "proposed")
    if table == "decisions":
        ruling, _, _ = real_clear(reg)
        row = reg._decision_rows(kind="tripwire_clearance")[0]
    else:
        adapter, policy = attest(reg)
        adapter.attestation = policy.add(intent=_intent(reg, ruling))
        _validate(reg, ruling)
        row = reg._signature_rows(ruling)[-1]
    # A key-id alias with identical bytes isolates whether the id is MAC-bound.
    reg._seals = SealKeys("test", dict(TEST_SEALS.keys) | {"test-changed": TEST_SEALS.keys["test"]})
    assert reg._sealed(row["kind"], row["ref"], row)
    for name, value in row.items():
        altered = copy.deepcopy(row)
        altered[name] = (value + 1 if isinstance(value, int) else value + "-changed" if isinstance(value, str)
                         else ["expert_lead"] if name == "roles" else {"changed": True})
        assert not reg._sealed(altered["kind"], altered["ref"], altered), name


def test_seals_use_constant_time_comparison(reg, monkeypatch):
    ruling = drive(reg, "draft")
    clear(reg, ruling)
    row = reg._decision_rows(kind="tripwire_clearance")[0]
    import eitl.register as module
    compare, calls = module.hmac.compare_digest, []
    def checked(left, right):
        calls.append((left, right))
        return compare(left, right)
    monkeypatch.setattr(module.hmac, "compare_digest", checked)
    assert reg._sealed(row["kind"], row["ref"], row)
    assert calls and calls[-1] == (row["seal"], row["seal"])


def test_real_register_rejects_public_development_bytes_under_any_key_id(tmp_path):
    key = DEVELOPMENT_SEAL.keys[DEVELOPMENT_SEAL.active]
    for name in ("development", "production", "rotated"):
        with pytest.raises(ValueError, match="private keys"):
            SealKeys(name, {name: key})
    for kwargs in ({}, {"development": True}, {"signing": DEVELOPMENT_SIGNING}):
        with pytest.raises(ValueError, match="development seals"):
            Register(tmp_path / "bad.sqlite3", identities=IDENTITIES, gates=SwitchGate(), seals=DEVELOPMENT_SEAL,
                     **kwargs)


def test_missing_keys_fail_closed_for_writes_and_reads(tmp_path):
    path = tmp_path / "register.sqlite3"
    dev = new_register(path)
    ruling = drive(dev, "draft")
    clear(dev, ruling)
    real = Register(path, identities=IDENTITIES, gates=SwitchGate(), signing=DEVELOPMENT_SIGNING, development=True)
    try:
        assert not real.tripwire_cleared(real.get(ruling).subject_id)
        with pytest.raises(Refused, match="seal"):
            clear(real, ruling)
    finally:
        real.close()
        dev.close()


def test_restart_rotation_wrong_key_and_retirement(tmp_path):
    path = tmp_path / "register.sqlite3"
    reg = new_register(path)
    ruling, adapter, policy = real_clear(reg)
    subject = reg.get(ruling).subject_id
    reg.close()
    second = b"another synthetic key".ljust(32, b".")
    def reopened(keys):
        return Register(path, identities=adapter, signing=policy, gates=SwitchGate(), seals=keys)
    wrong = reopened(SealKeys("test", {"test": second}))
    assert not wrong.tripwire_cleared(subject)
    wrong.close()
    rotated = SealKeys("next", dict(TEST_SEALS.keys) | {"next": second})
    reg = reopened(rotated)
    assert reg.tripwire_cleared(subject)
    from eitl.identity import signing_intent
    adapter.attestation = policy.add(id=rid(), sub="sub-lee", intent=signing_intent("clear_tripwire", {
        "ruling_id": ruling, "subject_id": subject, "reason": "reviewed"}))
    clear(reg, ruling)
    assert [r["seal_key"] for r in reg._decision_rows(kind="tripwire_clearance")] == ["test", "next"]
    reg.close()
    reg = reopened(SealKeys("next", {"next": second}))
    rows = reg._decision_rows(kind="tripwire_clearance")
    assert not reg._sealed("tripwire_clearance", subject, rows[0])
    assert reg._sealed("tripwire_clearance", subject, rows[1])
    assert reg.tripwire_cleared(subject)
    reg.close()


def test_file_config_and_key_reprs_reveal_no_bytes(tmp_path):
    (tmp_path / "key").write_bytes(TEST_SEALS.keys["test"])
    (tmp_path / "seal.toml").write_text('active = "test"\n[keys]\ntest = "key"\n')
    config = load(tmp_path / "seal.toml")
    assert config.keys == TEST_SEALS.keys
    assert TEST_SEALS.keys["test"].decode() not in repr(config)
    for text in ('active = "test"\n[keys]\ntest = 1', 'active = "test"\n[keys]\ntest = "key"\nextra = "missing"'):
        (tmp_path / "seal.toml").write_text(text)
        with pytest.raises((ValueError, FileNotFoundError)):
            load(tmp_path / "seal.toml")


@pytest.mark.parametrize("kind", APPROVALS)
def test_all_approval_kinds_share_the_seal_rule(reg, kind):
    capacity, (roles, decisions) = next(iter(APPROVALS[kind].items()))
    person = "eng" if "engineer" in roles else "lee" if "expert_lead" in roles and "expert" not in roles else "ana"
    row = {"person": person, "roles": sorted(IDENTITIES.resolve(person, "refunds").roles), "kind": kind,
           "ref": "reference", "capacity": capacity, "decision": decisions[0], "at": "now",
           "profile": {"name": "refunds", "version": 1}, "authentication": {"policy": "development"}}
    assert reg._verify(kind, "reference", "refunds", [row], author="ana") == []
    assert len(reg._verify(kind, "reference", "refunds", [reg._stamp(row)], author="ana")) == 1


def test_adjudication_sql_rows_neither_settle_labels_nor_block_the_expert(reg):
    ruling = drive(reg, "draft")
    reviewer = record("reviewer", {"ruling_id": ruling, "shown": True, "baseline_id": "b",
                                   "candidate_evidence_id": "c", "labels": [
                                       {"case_id": "case_x", "label": "cannot_judge"}]})
    reg.record_evidence([reviewer], request_id=rid())
    ctx = {"ruling": {"id": ruling}, "profile": {"name": "refunds", "version": 1}, "baseline_id": "b",
           "candidate_evidence_id": "c", "reviewer_record_ids": [reviewer["id"]]}
    poison(reg, "adjudication", reviewer["id"] + "#case_x", "lee", "expert", "intended")
    assert reg._label(ctx, "case_x") == "cannot_judge"
    reg.adjudicate(reviewer["id"], "case_x", "real", actor="lee", reason="reviewed", request_id=rid())
    assert reg._label(ctx, "case_x") == "real"
    with pytest.raises(sqlite3.DatabaseError):
        reg.adjudicate(reviewer["id"], "case_x", "intended", actor="ben", reason="again", request_id=rid())


def test_authentication_and_profile_and_canonical_person_are_independent_requirements(reg):
    ruling, _, _ = real_clear(reg)
    ref = reg.get(ruling).subject_id
    row = reg._decision_rows(kind="tripwire_clearance")[0]
    assert reg._verify("tripwire_clearance", ref, "refunds", [row])
    assert reg._verify("tripwire_clearance", ref, "other", [row]) == []
    assert reg._verify("tripwire_clearance", ref, {"name": "refunds", "version": 2}, [row]) == []
    audit = row["authentication"] | {"id": "unconsumed"}
    assert reg._verify("tripwire_clearance", ref, "refunds", [reg._stamp(row | {"authentication": audit})]) == []
    reg._signing_policy, reg._seals = DEVELOPMENT_SIGNING, DEVELOPMENT_SEAL
    reg._identities = LocalIdentities(IDENTITIES._roles, aliases={"lee-login": "lee"})
    row = reg._stamp(row | {"person": "lee-login", "roles": ["expert_lead"],
                            "authentication": {"policy": "development"}})
    assert reg._verify("tripwire_clearance", ref, "refunds", [row]) == []


@pytest.mark.parametrize("active, keys", [("absent", {"one": b"x" * 32}), ("one", {"one": b"short"}),
                                         ("one", {"one": "x" * 32}), ("", {"": b"x" * 32})])
def test_real_key_configuration_requires_a_valid_active_key(active, keys):
    with pytest.raises(ValueError):
        SealKeys(active, keys)


@pytest.mark.parametrize("roles", ["not json", "7", "null", '{"expert": true}', '[7]'])
def test_malformed_sql_receipts_cannot_deny_the_real_signer(reg, roles):
    ruling = drive(reg, "proposed")
    found, request = reg.get(ruling), rid()
    reg._db.execute("INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, capacity, "
                    "decision, reason, at) VALUES (?, ?, ?, ?, ?, 'ben', ?, 'validator', 'approve', '', 'now')",
                    (rid(), request, ruling, found.subject_id, found.epoch, roles))
    assert reg.sign(ruling, subject_id=found.subject_id, capacity="validator", decision="approve", actor="ben",
                    request_id=request).state == "validated"


def test_raw_signature_rows_remain_audit_but_never_appear_in_approval_lists(reg):
    ruling = drive(reg, "proposed")
    found = reg.get(ruling)
    reg._db.execute("INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, capacity, "
                    "decision, reason, at) VALUES ('forged-lead', ?, ?, ?, ?, 'lee', '[\"expert_lead\"]', "
                    "'lead', 'approve', '', 'now')", (rid(), ruling, found.subject_id, found.epoch))
    found = reg.get(ruling)
    assert found.signatures[-1].id == "forged-lead" and not found.signatures[-1].verified
    assert "forged-lead" not in found.document()["approvals"]


def test_development_signing_needs_the_named_pair_at_the_boundary(reg):
    ruling = drive(reg, "draft")
    reg._seals = TEST_SEALS
    with pytest.raises(Refused, match="development signing needs"):
        clear(reg, ruling)


def test_missing_keys_refuse_an_otherwise_authenticated_decision(reg):
    ruling = drive(reg, "draft")
    adapter, policy = attest(reg)
    from eitl.identity import signing_intent
    adapter.attestation = policy.add(sub="sub-lee", intent=signing_intent("clear_tripwire", {
        "ruling_id": ruling, "subject_id": reg.get(ruling).subject_id, "reason": "reviewed"}))
    reg._seals = None
    before = reg._db.execute("SELECT count(*) FROM signing_uses").fetchone()[0]
    with pytest.raises(Refused, match="seal"):
        clear(reg, ruling)
    assert reg._db.execute("SELECT count(*) FROM signing_uses").fetchone()[0] == before


def test_hmac_sha256_canonical_receipt_vector():
    from eitl.seals import mac
    # Public test vector, never a configured approval key.
    row = {"seq": 1, "request_id": "request", "kind": "tripwire_clearance", "ref": "subject", "person": "lee",
           "capacity": "lead", "decision": "clear", "reason": "reviewed", "at": "now", "roles": ["expert_lead"],
           "authentication": {"auth_time": 1790000000.5}, "profile": {"name": "refunds", "version": 1},
           "intent": "intent", "seal_key": "vector"}
    assert mac(b"\x0b" * 32, row) == '549993dba4966a49aaee9aee443c7ac6fb74736807c5147a9ebc2e6aaaaf4d0e'
