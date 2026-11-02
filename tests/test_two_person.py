"""EITL-12: the author cannot validate their own ruling."""

import pytest

from eitl.register import Refused
from helpers import confirmed, drive, sign


def test_eitl_12_author_cannot_validate_their_own_ruling(reg):
    ruling_id = drive(reg, "proposed", author="ana")
    with pytest.raises(Refused) as refused:
        sign(reg, ruling_id, "ana", "validator", "approve")
    assert refused.value.code == "self_validation"
    assert reg.get(ruling_id).state == "proposed"


def test_eitl_12_a_second_login_for_the_author_is_still_the_author(reg):
    ruling_id = drive(reg, "proposed", author="ana")
    with pytest.raises(Refused, match="self_validation"):
        sign(reg, ruling_id, "ana@sso", "validator", "approve")


def test_eitl_12_one_identity_holding_two_roles_cannot_validate_as_the_other(reg):
    # lee is both an expert and the expert lead.
    ruling_id = drive(reg, "proposed", author="lee")
    with pytest.raises(Refused, match="self_validation"):
        sign(reg, ruling_id, "lee", "validator", "approve")


def test_eitl_12_the_lead_as_author_cannot_settle_their_own_dispute_by_approving(reg):
    ruling_id = drive(reg, "disputed", author="lee", validator="ben")
    with pytest.raises(Refused, match="self_validation"):
        sign(reg, ruling_id, "lee", "lead", "approve")
    assert reg.get(ruling_id).state == "disputed"


@pytest.mark.parametrize("actor", ["eng", "bot", "out", "nobody"])
def test_only_experts_in_this_profile_validate(reg, actor):
    ruling_id = drive(reg, "proposed")
    with pytest.raises(Refused) as refused:
        sign(reg, ruling_id, actor, "validator", "approve")
    assert refused.value.code in ("role", "identity")


def test_a_validator_who_revises_becomes_the_author_and_cannot_then_validate(reg):
    ruling_id = drive(reg, "proposed", author="ana")
    reg.revise(ruling_id, confirmed(reg, "ben", reg.get(ruling_id).content | {"statement": "Ben's wording."}),
               subject_id=reg.get(ruling_id).subject_id, actor="ben", request_id="r-1")
    assert reg.get(ruling_id).author == "ben"
    sign(reg, ruling_id, "ben", "author", "approve")
    with pytest.raises(Refused, match="self_validation"):
        sign(reg, ruling_id, "ben", "validator", "approve")
    assert sign(reg, ruling_id, "ana", "validator", "approve").state == "validated"


def test_only_the_author_proposes(reg):
    ruling_id = drive(reg, "draft", author="ana")
    with pytest.raises(Refused, match="role"):
        sign(reg, ruling_id, "ben", "author", "approve")
