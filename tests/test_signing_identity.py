"""The register's signing boundary, shared by signatures and signed decisions.

By default every signature needs a sign-in attestation, consumed once, for this
session, exactly what the running command signs, this profile, a principal the
identity adapter maps to the signer, and the profile's required level. Only the
named development policy signs without one, and says so in the record. A field
verdict is a grade, not a signature."""

import pytest
from helpers import IDENTITIES, PROFILE, drive, rid, sign

from eitl.identity import DEVELOPMENT_SIGNING, Identity, signing_intent
from eitl.register import Refused
from eitl.seals import SealKeys

TEST_SEALS = SealKeys("test", {"test": b"synthetic seal test key".ljust(32, b".")})

ACCESS = {"roles": {"expert": ["x"]}, "sign_level": "approve"}


class SignedIn:
    """The local identities, as a sign-in adapter: a session, an attestation, and
    a people table mapping principals to persons."""

    def __init__(self):
        self.attestation, self.people = None, {("https://idp.test", "sub-ben"): "ben",
                                               ("https://idp.test", "sub-ana"): "ana",
                                               ("https://idp.test", "sub-lee"): "lee"}

    def resolve(self, principal, profile):
        who = IDENTITIES.resolve(principal, profile)
        return Identity(who.person, who.roles, session="ses-1", attestation=self.attestation)

    def person_of(self, issuer, subject):
        return self.people.get((issuer, subject))


class Issued:
    """A signing policy holding attestations by id; consumed once."""

    def __init__(self):
        self.held = {}

    def add(self, **over):
        att = {"id": f"att-{len(self.held)}", "session": "ses-1", "profile": {"name": "refunds", "version": 1},
               "iss": "https://idp.test",
               "sub": "sub-ben", "auth_time": 1_790_000_000.5, "acr": "phr", "amr": ["hwk"], "levels": ["approve"],
               "translation": "sha256:t"} | over
        self.held[att["id"]] = att
        return att["id"]

    def consume(self, attestation):
        return self.held.pop(attestation, None)


def attest(reg):
    """From here on, this register signs only with attestations."""
    adapter, policy = SignedIn(), Issued()
    reg._identities, reg._signing_policy, reg._seals = adapter, policy, TEST_SEALS
    return adapter, policy


def _validate(reg, ruling_id, actor="ben"):
    return reg.sign(ruling_id, subject_id=reg.get(ruling_id).subject_id, capacity="validator", decision="approve",
                    actor=actor, request_id=rid())


def _intent(reg, ruling_id):
    return signing_intent("sign", {"ruling_id": ruling_id, "subject_id": reg.get(ruling_id).subject_id,
                                   "capacity": "validator", "decision": "approve", "reason": ""})


def test_the_default_policy_refuses_a_signature_without_an_attestation(reg):
    ruling_id = drive(reg, "proposed", author="ana")
    reg._signing_policy = None
    with pytest.raises(Refused, match="step_up"):
        sign(reg, ruling_id, "ben", "validator", "approve")
    with pytest.raises(Refused, match="step_up"):  # and a signed decision
        reg.clear_tripwire(ruling_id, subject_id=reg.get(ruling_id).subject_id, actor="lee", reason="r",
                           request_id=rid())
    assert reg.get(ruling_id).state == "proposed" and reg.decisions_on(reg.get(ruling_id).subject_id) == []


def test_the_development_policy_is_named_in_every_record_it_signs(reg):
    ruling_id = drive(reg, "proposed", author="ana")
    assert reg._signing_policy is DEVELOPMENT_SIGNING
    assert sign(reg, ruling_id, "ben", "validator", "approve").signatures[-1].authentication == {
        "policy": "development"}


def test_an_attestation_signs_once_and_only_its_audit_claims_are_kept(reg):
    ruling_id = drive(reg, "proposed", author="ana")
    adapter, policy = attest(reg)
    adapter.attestation = policy.add(intent=_intent(reg, ruling_id))
    kept = dict(policy.held[adapter.attestation])
    signed = _validate(reg, ruling_id)
    assert signed.state == "validated"
    assert signed.signatures[-1].authentication == {k: kept[k] for k in (
        "id", "session", "iss", "sub", "auth_time", "acr", "amr", "levels", "translation")} | {"level": None}
    stored = reg._db.execute("SELECT authentication FROM signatures ORDER BY seq DESC LIMIT 1").fetchone()[0]
    assert '"auth_time":1790000000.5' in stored  # the exact claim, a finite JSON number
    with pytest.raises(Refused, match="step_up"):  # spent
        reg.clear_tripwire(ruling_id, subject_id=reg.get(ruling_id).subject_id, actor="lee", reason="r",
                           request_id=rid())


def test_an_attestation_the_policy_would_hand_out_again_still_signs_once(reg):
    first, second = drive(reg, "proposed", author="ana"), drive(reg, "proposed", author="ana")
    adapter, policy = attest(reg)
    adapter.attestation = policy.add(intent=_intent(reg, first))
    held = dict(policy.held[adapter.attestation])
    _validate(reg, first)
    policy.held[adapter.attestation] = held | {"intent": _intent(reg, second)}  # a policy that forgot it
    with pytest.raises(Refused, match="step_up"):
        _validate(reg, second)
    assert reg.get(second).state == "proposed"


@pytest.mark.parametrize("why, over", [
    ("another intent", {"intent": "sha256:" + "0" * 64}),
    ("another session", {"session": "ses-2"}),
    ("another profile", {"profile": {"name": "other", "version": 1}}),
    ("another version of the profile", {"profile": {"name": "refunds", "version": 2}}),
    ("another profile, by name", {"profile": "other"}),
    ("another person's principal", {"sub": "sub-ana"}),
    ("an unmapped principal", {"sub": "sub-zed"}),
])
def test_an_attestation_for_anything_else_signs_nothing(reg, why, over):
    ruling_id = drive(reg, "proposed", author="ana")
    adapter, policy = attest(reg)
    adapter.attestation = policy.add(**({"intent": _intent(reg, ruling_id)} | over))
    with pytest.raises(Refused, match="step_up"):
        _validate(reg, ruling_id)
    assert reg.get(ruling_id).state == "proposed", why


def test_the_profiles_required_level_is_checked_at_the_subjects_version(tmp_path):
    from dataclasses import replace

    from helpers import Clock, FakeShipping, SwitchGate, new_register, passing_report

    from eitl.register import Register
    path = tmp_path / "r.sqlite3"
    seed = new_register(str(path), profile=replace(PROFILE, access=ACCESS))
    ruling_id = drive(seed, "proposed", author="ana")
    seed.add_profile(replace(PROFILE, version=2, access={"roles": ACCESS["roles"]}),
                     passing_report(replace(PROFILE, version=2)))  # a later version drops the level
    adapter, policy = SignedIn(), Issued()
    reg = Register(path, identities=adapter, signing=policy, seals=TEST_SEALS, gates=SwitchGate(), clock=Clock(),
                   shipping=FakeShipping())
    adapter.attestation = policy.add(intent=_intent(reg, ruling_id), levels=[])
    with pytest.raises(Refused, match="step_up"):  # the subject's version (1) needs "approve"
        _validate(reg, ruling_id)
    adapter.attestation = policy.add(intent=_intent(reg, ruling_id))
    assert _validate(reg, ruling_id).signatures[-1].authentication["level"] == "approve"
    reg.close()
    seed.close()


def test_a_field_verdict_is_a_grade_and_needs_no_attestation(reg):
    attest(reg)
    reg.record_verdict("refunds", "case_8f2c", "decision", "wrong", run="run-1", actor="ana", request_id=rid())
    (row,) = reg._db.execute("SELECT authentication FROM decisions WHERE kind = 'field_verdict'").fetchall()
    assert row == (None,)


def test_a_non_finite_claim_is_never_stored(reg):
    ruling_id = drive(reg, "proposed", author="ana")
    adapter, policy = attest(reg)
    adapter.attestation = policy.add(intent=_intent(reg, ruling_id), auth_time=float("nan"))
    with pytest.raises(ValueError):
        _validate(reg, ruling_id)
    assert reg.get(ruling_id).state == "proposed"
