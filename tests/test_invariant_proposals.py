"""EITL-17: every approved ruling files a pending invariant proposal for the
expert lead, who accepts its bright lines or declines it. Also: a profile registers only with its plugin's
passing conformance report at the platform's protocol version."""

import sqlite3

import pytest

from eitl.conformance import ConformanceReport
from eitl.plugin import PROTOCOL_VERSION
from eitl.register import Refused
from eitl.schema import Profile
from helpers import PROFILE, drive, new_register, rid, sign


@pytest.mark.parametrize("statement", [
    "Refunds over 500 EUR never auto-approve.",
    "Refunds over five hundred EUR require manual review.",  # a numeric limit without a digit
    "Refunds for closed accounts must not be issued.",  # a never without the word
    "Late claims go to manual review.",  # no bright line: the lead declines it
])
def test_every_approved_ruling_files_a_pending_proposal_for_the_lead(reg, statement):
    """Whether a statement draws a bright line is the lead's judgment, so every
    approved ruling files one; no pattern decides what the lead sees."""
    ruling_id = drive(reg, "validated", statement=statement)
    (proposal,) = reg.invariant_proposals("refunds")
    ruling = reg.get(ruling_id)
    assert proposal["ruling_id"] == ruling_id and proposal["subject_id"] == ruling.subject_id
    assert proposal["statement"] == statement and proposal["decision"] is None


def test_only_the_lead_decides_a_proposal_once(reg):
    drive(reg, "validated", statement="Refunds over 500 EUR never auto-approve.")
    (proposal,) = reg.invariant_proposals("refunds")
    with pytest.raises(Refused, match="role"):
        reg.decide_invariant(proposal["id"], "accept", actor="ana", reason="r", request_id=rid())
    with pytest.raises(Refused, match="reason"):
        reg.decide_invariant(proposal["id"], "accept", actor="lee", reason="", request_id=rid())
    reg.decide_invariant(proposal["id"], "accept", actor="lee", reason="write the test", request_id=rid())
    assert reg.invariant_proposals("refunds") == []
    assert reg.invariant_proposals("refunds", pending=False)[0]["decision"] == "accept"
    with pytest.raises(sqlite3.DatabaseError, match="the lead decides an invariant proposal once"):
        reg.decide_invariant(proposal["id"], "decline", actor="lee", reason="changed my mind", request_id=rid())


def test_a_lead_approval_of_a_dispute_files_one_too(reg):
    ruling_id = drive(reg, "disputed", statement="Hardware refunds always need the receipt.")
    assert reg.invariant_proposals("refunds") == []  # not approved yet
    sign(reg, ruling_id, "lee", "lead", "approve")
    assert [p["ruling_id"] for p in reg.invariant_proposals("refunds")] == [ruling_id]


FRESH = Profile("refunds", 3, PROFILE.scope_dimensions, PROFILE.patch_allowlist)


def report(**over) -> ConformanceReport:
    return ConformanceReport(**{"kit_version": "0.2", "protocol_version": PROTOCOL_VERSION,
                                "fixture_version": "2", "profile": FRESH.ref, "paths_covered": ["describe"]}
                             | over)


@pytest.mark.parametrize("bad", [
    None, report(failures=["canary leaked via get_case"]), report(protocol_version="0.0"),
    report(profile={"name": "other", "version": 1}), report(profile={"name": "refunds", "version": 2}),
    report(paths_covered=[]),
], ids=["none", "failing", "other-protocol", "other-profile", "other-version", "covered-nothing"])
def test_a_profile_registers_only_with_its_plugins_passing_conformance_report(bad):
    reg = new_register()
    with pytest.raises(Refused, match="conformance"):
        reg.add_profile(FRESH, bad)
    assert reg.profile_document("refunds", 3) is None
    reg.add_profile(FRESH, report())
    assert reg.profile_document("refunds", 3)["version"] == 3
