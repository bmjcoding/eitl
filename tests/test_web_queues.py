"""The service's queues for engineering patches and answer key corrections: the
moved cases awaiting the expert lead's sign-off (never on the lead's own patch),
and golden answer key corrections awaiting a different expert. Both are reads of
the register; what counts as signed is what the register's verifier counts."""

import pytest
from helpers import rid
from test_engineering_patches import opened, ran
from test_triage_artifacts import confirmed, corrected
from web_support import LEAD, Web


@pytest.fixture
def web(tmp_path):
    w = Web(tmp_path)
    yield w
    w.close()


def test_the_lead_sees_each_moved_case_awaiting_their_sign_off(web):
    patch_id = opened(web.seed)
    run_id = ran(web.seed, patch_id)
    moves = web.seed.engineering_moves(run_id)
    lead = web.sign_in("sub-lee", groups=LEAD)
    page = lead.get("/api/profiles/refunds").json()
    (waiting,) = page["engineering_signoffs"]
    assert (waiting["id"], waiting["run_id"]) == (patch_id, run_id)
    assert [(m["case_id"], m["id"]) for m in waiting["moves"]] == [(m["case_id"], m["id"]) for m in moves]
    assert "awaiting the lead" in lead.get("/profiles/refunds").text
    expert = web.sign_in("sub-ben")
    assert expert.get("/api/profiles/refunds").json()["engineering_signoffs"] == []  # the lead's queue
    # Signed off without a sign-in (the development policy, on the seeding register):
    # the service, which signs only with sign-ins, still shows it waiting.
    web.seed.sign_off_move(run_id, moves[0]["case_id"], move_id=moves[0]["id"], actor="lee", request_id=rid())
    assert len(lead.get("/api/profiles/refunds").json()["engineering_signoffs"][0]["moves"]) == 2


def test_an_expert_sees_golden_corrections_awaiting_a_different_validator(web):
    golden = corrected(web.seed, confirmed(web.seed, "stale_key"))
    corrected(web.seed, confirmed(web.seed, "target_correct", case="case_5e00"))  # not golden: nothing to validate
    ben = web.sign_in("sub-ben")
    (waiting,) = ben.get("/api/profiles/refunds").json()["corrections_to_validate"]
    assert (waiting["id"], waiting["author"], waiting["case_id"]) == (golden, "ana", "case_8f2c")
    assert "Answer key corrections to validate" in ben.get("/profiles/refunds").text
    ana = web.sign_in("sub-ana")
    assert ana.get("/api/profiles/refunds").json()["corrections_to_validate"] == []  # not their own
