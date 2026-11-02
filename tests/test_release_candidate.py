"""EITL-14: disputed rulings never enter a release candidate."""

import sqlite3

import pytest

from eitl.gates import Decision
from eitl.register import Refused
from helpers import build, confirmed, drive, ship


def test_eitl_14_build_with_an_open_dispute_skips_and_lists_it(reg):
    disputed = drive(reg, "disputed")
    validated = drive(reg, "validated")

    rc = build(reg, period="2026-W44")

    assert rc.branch == "eitl/refunds/2026-W44"
    assert rc.included == (validated,)
    assert (disputed, "open dispute") in rc.skipped
    assert reg.get(disputed).state == "disputed"
    assert reg.get(validated).state == "in_release_candidate"


def test_eitl_14_storage_refuses_a_disputed_ruling_entering_a_candidate(reg):
    disputed = drive(reg, "disputed")
    with pytest.raises(sqlite3.DatabaseError):
        reg._db.execute(
            "INSERT INTO transitions (ruling_id, from_state, to_state, kind, actor, reason, "
            "subject_id, at) VALUES (?, 'disputed', 'in_release_candidate', 'x', 'x', 'x', 'x', 'x')",
            (disputed,),
        )


def test_missing_release_evidence_skips_a_validated_ruling(reg, gate):
    validated = drive(reg, "validated")
    gate.decisions["release"] = Decision.UNDECIDED
    rc = build(reg)
    assert rc.included == () and rc.skipped == ((validated, "release gate undecided"),)


def test_only_the_platform_or_engineering_builds(reg):
    drive(reg, "validated")
    with pytest.raises(Refused, match="role"):
        build(reg, actor="ana")


def test_cutoff_rolls_unbuilt_rulings_and_marks_dry_runs_for_rebase(reg):
    validated = drive(reg, "validated")
    assert reg.roll_cutoff("refunds", actor="bot") == [validated]
    last = reg.get(validated).history[-1]
    assert (last.from_state, last.to_state) == ("validated", "validated")
    assert "rebase" in last.reason


def test_a_drop_returns_the_ruling_to_draft_with_the_reason(reg):
    ruling_id = drive(reg, "in_release_candidate")
    with pytest.raises(Refused, match="role"):
        reg.drop(ruling_id, actor="ana", reason="no")
    reg.drop(ruling_id, actor="eng", reason="breaks billing")
    assert reg.get(ruling_id).state == "draft"


def test_a_ruling_edited_in_a_candidate_blocks_the_merge_until_it_is_dropped(reg):
    ruling_id = drive(reg, "in_release_candidate")
    period = reg.release_candidate("refunds", "2026-W01").id.split("/")[1]
    reg.edit(ruling_id, confirmed(reg, "ana", reg.get(ruling_id).content | {"statement": "An edited statement."}),
             actor="ana")
    assert reg.get(ruling_id).state == "draft"
    with pytest.raises(Refused, match="changed since it was built"):
        ship(reg, period)
    reg.drop(ruling_id, actor="eng", reason="edited after the build")
    assert reg.release_candidate("refunds", period).included == ()
    assert reg.get(ruling_id).history[-1].kind == "subject_changed"
