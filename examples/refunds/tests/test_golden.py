"""Step 4: golden set governance on the refunds target, through the real
EvidenceGate (EITL-24, EITL-25, staleness)."""

import sqlite3
from datetime import date

import pytest

from eitl import golden
from eitl.canonical import digest
from eitl.evaluation import keep
from eitl.evidence import record
from eitl.gates import Decision
from eitl.register import Refused
from flow import RULING_RULES, adopt, make_world
from shipping import rid
from test_evidence import clear, evaluated, gate

# End-to-end on the refunds target with real sandboxed attempts: the deep tier
# (`uv run --group temporal pytest -m deep`); step acceptance needs all three tiers.
pytestmark = pytest.mark.deep

US_HW = {"region": "US", "product": "hardware"}


def test_the_founding_set_needs_three_people_including_the_lead(tmp_path):
    """EITL-24: activate with two signatures, or three without the lead: refused."""
    world = make_world(tmp_path, adopted=False)
    reg = world.register
    ruling_id, _ = evaluated(world, RULING_RULES)
    clear(reg, ruling_id)
    unadopted = gate(world, ruling_id)
    assert unadopted.decision is Decision.UNDECIDED
    assert unadopted.reasons[0].startswith("the golden membership is not governed")

    other = record("golden", {**{k: v for k, v in reg.record(world.founding, "golden").items()
                                 if k not in ("id", "kind")}, "profile": "refunds"})
    other = record("golden", {"profile": "refunds", "membership": {**other["membership"], "version": 1},
                              "digest": digest({**other["membership"], "version": 1})})
    keep(reg, [other])
    assert adopt(reg, other["id"], ("lee", "ana"))[-1] == {"signers": ["ana", "lee"], "adopted": False}
    assert adopt(reg, world.founding, ("ana", "ben"))[-1] == {"signers": ["ana", "ben"], "adopted": False}
    assert not gate(world, ruling_id).passed  # two people, with or without the lead: not active
    with pytest.raises(Refused, match="once"):  # one person twice, here under a second login
        adopt(reg, world.founding, ("ana@sso",))
    raw = sqlite3.connect(world.root / "register.sqlite3", isolation_level=None)
    for person in ("ben", "eng"):  # by hand: ben again (and as lead), an engineer as lead
        raw.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                    "VALUES (?, 'golden_founding', ?, ?, 'lead', 'approve', '', 'now')",
                    (f"x-{person}", world.founding, person))
    raw.close()
    assert reg._founding_status(world.founding, "refunds") == {"signers": ["ana", "ben"], "adopted": False}
    assert adopt(reg, world.founding, ("cat",))[-1] == {"signers": ["ana", "ben", "cat"], "adopted": False}
    assert not gate(world, ruling_id).passed  # three people, no lead: not active
    assert reg.founding("refunds") is None

    assert adopt(reg, world.founding, ("lee",))[-1]["adopted"] is True
    assert gate(world, ruling_id).passed
    with pytest.raises(Refused, match="already_adopted"):  # adopted once
        adopt(reg, world.founding, ("cat",))
    with pytest.raises(Refused, match="role"):
        reg.sign_founding(world.founding, actor="eng", request_id=rid())


def test_membership_changes_need_two_distinct_people_and_ship_as_a_patch(tmp_path):
    """EITL-25: one signature, or two from the same person: refused. The plugin has
    no route to write membership (test_plugin checks its operations); a change
    reaches the target only as a commit in a release (test_release ships one)."""
    world = make_world(tmp_path, members=("case_002", "case_047", "case_049"))
    reg = world.register
    change = reg.propose_golden_change(world.founding, op="add", case_id="case_050", strata=US_HW,
                                       actor="ana", request_id=rid())
    proposed = next(c for c in reg.golden_changes("refunds") if c["id"] == change)
    assert proposed["status"] == "proposed" and not reg.golden_governed("refunds", proposed["to"])
    assert reg.release_queue("refunds") == []  # one signature ships nothing
    with pytest.raises(Refused, match="self_validation"):
        reg.sign_golden_change(change, actor="ana", request_id=rid())
    with pytest.raises(Refused, match="self_validation"):  # the same person under a second login
        reg.sign_golden_change(change, actor="ana@sso", request_id=rid())
    raw = sqlite3.connect(world.root / "register.sqlite3", isolation_level=None)
    for person in ("ana", "eng"):  # by hand: the proposer, an engineer; neither counts nor blocks
        raw.execute("INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at) "
                    "VALUES (?, 'golden_change', ?, ?, 'validator', 'approve', '', 'now')",
                    (f"x-{person}", change, person))
    raw.close()
    assert next(c for c in reg.golden_changes("refunds") if c["id"] == change)["status"] == "proposed"
    with pytest.raises(Refused, match="role"):
        reg.sign_golden_change(change, actor="eng", request_id=rid())

    after = reg.record(reg.find_record("golden", "digest", proposed["to"]), "golden")["membership"]
    added = next(c for c in after["cases"] if c["case_id"] == "case_050")
    assert added["origin"] == f"proposal:{proposed['proposal']}" and added["policy_stamp"] == after["policy"]
    assert reg.sign_golden_change(change, actor="ben", request_id=rid())["status"] == "approved"
    assert reg.golden_governed("refunds", proposed["to"])
    assert [kind for kind, _ in reg.release_queue("refunds")] == ["golden_change"]


def test_a_membership_edited_outside_governance_never_activates(tmp_path):
    """A membership file changed by hand in the repository, not by a signed change,
    is never governed: evidence graded over it is undecided."""
    world = make_world(tmp_path)
    reg = world.register
    target = world.target / "config/eitl/golden.toml"
    edited = golden.parse(target.read_text())
    edited["cases"] = [c for c in edited["cases"] if c["case_id"] != "case_047"]
    target.write_text(golden.render(edited))  # the plugin now reads a tree with the edit
    ruling_id, evaluation = evaluated(world, RULING_RULES)
    clear(reg, ruling_id)
    result = gate(world, ruling_id)
    assert result.decision is Decision.UNDECIDED
    assert result.reasons[0].startswith("the golden membership is not governed")


def test_stale_cases_wait_in_the_leads_monthly_queue_and_restamping_takes_two_people(tmp_path):
    world = make_world(tmp_path, old_stamps=("case_049",))
    reg = world.register
    membership = reg.record(world.founding, "golden")["membership"]
    assert golden.split(membership) == (["case_002", "case_047", "case_048"], ["case_049"])
    assert golden.first_business_day(2026, 11) == date(2026, 11, 2)  # the 1st is a Sunday
    queue = golden.staleness_queue(membership, date(2026, 11, 2))
    assert queue["due"] == "2026-11-02" and queue["cases"] == ["case_049"]
    assert golden.staleness_queue(membership, date(2026, 11, 1))["due"] == "2026-10-01"
    change = reg.propose_golden_change(world.founding, op="restamp", case_id="case_049", strata=None,
                                       actor="lee", request_id=rid())
    reg.sign_golden_change(change, actor="ben", request_id=rid())
    after = reg.record(reg.find_record("golden", "digest", reg.record(change, "golden_change")["to"]),
                       "golden")["membership"]
    assert golden.split(after)[1] == []



def test_the_monthly_queue_is_delivered_to_the_lead_once_a_month(tmp_path):
    from shipping import Shop
    world = make_world(tmp_path, old_stamps=("case_049",))
    shop = Shop(world)
    reg = shop.reg
    with pytest.raises(Refused, match="role"):
        reg.deliver_staleness("refunds", "2026-11", actor="ana")
    first = reg.deliver_staleness("refunds", "2026-11", actor="bot")
    assert first["cases"] == ["case_049"] and reg.staleness_queue("refunds") == first
    # Main's membership changes mid-month: case_049 is re-stamped and shipped.
    change = reg.propose_golden_change(world.founding, op="restamp", case_id="case_049", strata=None,
                                       actor="lee", request_id=rid())
    reg.sign_golden_change(change, actor="ben", request_id=rid())
    shop.build("2026-W45")
    shop.ship("2026-W45")
    assert reg.deliver_staleness("refunds", "2026-11", actor="bot") == first  # a later firing that month
    assert len(reg._db.execute("SELECT id FROM records WHERE kind = 'staleness_queue'").fetchall()) == 1
    assert reg.deliver_staleness("refunds", "2026-12", actor="bot")["cases"] == []  # next month's
