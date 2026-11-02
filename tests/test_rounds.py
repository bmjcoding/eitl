"""EITL-13: two rounds without agreement become a dispute."""

import pytest

from eitl.canonical import digest
from eitl.register import Refused
from helpers import confirmed, drive, sign


def _revision(reg, ruling_id, actor, text):
    """The reviser's wording, confirmed in the reviser's own session."""
    return confirmed(reg, actor, reg.get(ruling_id).content | {"statement": text})


def _revise(reg, ruling_id, actor, text, content=None):
    return reg.revise(ruling_id, content or _revision(reg, ruling_id, actor, text),
                      subject_id=reg.get(ruling_id).subject_id, actor=actor, request_id=f"{actor}-{text}")


def _queue(reg):
    return [r.id for r in reg.lead_queue("refunds")]


def test_eitl_13_the_second_rejection_makes_the_dispute_at_once(reg):
    ruling_id = drive(reg, "proposed")
    assert sign(reg, ruling_id, "ben", "validator", "reject", "one").state == "draft"
    assert _queue(reg) == []
    sign(reg, ruling_id, "ana", "author", "approve")
    assert sign(reg, ruling_id, "ben", "validator", "reject", "two").state == "disputed"
    assert _queue(reg) == [ruling_id]


def test_eitl_13_the_second_revision_is_not_applied_and_makes_the_dispute(reg):
    ruling_id = drive(reg, "proposed", author="ana")
    _revise(reg, ruling_id, "ben", "Round one.")             # ben authors, ana validates
    sign(reg, ruling_id, "ben", "author", "approve")
    before = reg.get(ruling_id)

    revision = _revision(reg, ruling_id, "ana", "Round two.")
    after = _revise(reg, ruling_id, "ana", "Round two.", revision)

    assert after.state == "disputed" and _queue(reg) == [ruling_id]
    assert (after.version, after.content, after.author) == (before.version, before.content, "ben")
    refused = after.signatures[-1]
    assert refused.decision == "revise"
    assert refused.reason == "revision not applied: " + digest(revision)


@pytest.mark.parametrize("first, second", [("reject", "revise"), ("revise", "reject")])
def test_eitl_13_mixed_disagreements_also_escalate_on_the_second(reg, first, second):
    ruling_id = drive(reg, "proposed", author="ana")
    validator = "ben"
    for step in (first, second):
        if reg.get(ruling_id).state == "draft":
            sign(reg, ruling_id, reg.get(ruling_id).author, "author", "approve")
        validator = "ana" if reg.get(ruling_id).author == "ben" else "ben"
        if step == "reject":
            sign(reg, ruling_id, validator, "validator", "reject", "no")
        else:
            _revise(reg, ruling_id, validator, f"Revision by {validator}.")
    assert reg.get(ruling_id).state == "disputed" and _queue(reg) == [ruling_id]


def test_eitl_13_a_third_revision_round_is_refused_and_stays_in_the_leads_queue(reg):
    ruling_id = drive(reg, "disputed", author="ana", validator="ben")
    for attempt in (lambda: _revise(reg, ruling_id, "ben", "Round three."),
                    lambda: _revise(reg, ruling_id, "ana", "Round three."),
                    lambda: sign(reg, ruling_id, "ben", "validator", "approve")):
        with pytest.raises(Refused):
            attempt()
    assert reg.get(ruling_id).state == "disputed" and _queue(reg) == [ruling_id]


def test_nobody_but_the_lead_can_act_on_a_dispute(reg):
    ruling_id = drive(reg, "disputed", author="ana", validator="ben")
    with pytest.raises(Refused, match="role"):
        sign(reg, ruling_id, "ben", "lead", "approve")
    with pytest.raises(Refused):
        reg.edit(ruling_id, confirmed(reg, "ana", reg.get(ruling_id).content | {"statement": "Sneaky."}),
                 actor="ana")
    assert reg.get(ruling_id).state == "disputed"


def test_the_lead_settles_a_dispute_either_way(reg):
    approved = drive(reg, "disputed")
    assert sign(reg, approved, "lee", "lead", "approve").state == "validated"
    returned = drive(reg, "disputed")
    with pytest.raises(Refused, match="reason"):
        sign(reg, returned, "lee", "lead", "return")
    assert sign(reg, returned, "lee", "lead", "return", "narrower scope").state == "draft"


def test_agreement_resets_the_round_count(reg):
    ruling_id = drive(reg, "proposed")
    sign(reg, ruling_id, "ben", "validator", "reject", "one")
    sign(reg, ruling_id, "ana", "author", "approve")
    sign(reg, ruling_id, "ben", "validator", "approve")
    reg.edit(ruling_id, confirmed(reg, "ana", reg.get(ruling_id).content
                                  | {"statement": "Changed after validation."}), actor="ana")
    sign(reg, ruling_id, "ana", "author", "approve")
    assert sign(reg, ruling_id, "ben", "validator", "reject", "two").state == "draft"


def test_a_lead_return_resets_the_round_count(reg):
    ruling_id = drive(reg, "disputed")
    sign(reg, ruling_id, "lee", "lead", "return", "try again")
    sign(reg, ruling_id, "ana", "author", "approve")
    assert sign(reg, ruling_id, "ben", "validator", "reject", "one").state == "draft"
