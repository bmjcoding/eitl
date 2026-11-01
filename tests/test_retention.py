"""EITL-11: rulings are never deleted while the profile exists."""

import sqlite3

import pytest

from eitl import lifecycle
from eitl.register import Register
from helpers import drive

STATES = lifecycle.load().states
TABLES = ("rulings", "versions", "subjects", "transitions", "signatures", "profiles")


def test_the_register_offers_no_way_to_delete():
    assert not [name for name in dir(Register) if "delete" in name or "remove" in name]


@pytest.mark.parametrize("state", STATES)
def test_eitl_11_delete_and_rewrite_are_refused_in_every_state(reg, state):
    ruling_id = drive(reg, state)
    before = reg.get(ruling_id)
    for table in TABLES:
        if not reg._db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]:
            continue  # nothing stored yet, so nothing to delete
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            reg._db.execute(f"DELETE FROM {table}")
        column = reg._db.execute(f"PRAGMA table_info({table})").fetchone()[1]
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            reg._db.execute(f"UPDATE {table} SET {column} = {column}")
    assert reg.get(ruling_id) == before


@pytest.mark.parametrize("state", ["reverted", "superseded"])
def test_eitl_11_reverted_and_superseded_rulings_stay_readable_with_full_history(reg, state):
    ruling_id = drive(reg, state)
    ruling = reg.get(ruling_id)
    assert ruling.state == state
    path = [t.to_state for t in ruling.history]
    assert path[-3:] == ["in_release_candidate", "merged", state]
    doc = ruling.document()
    assert doc["statement"] and doc["approvals"] and doc["state_history"][-1]["to"] == state
    assert reg.subject(ruling_id).id == ruling.subject_id


def test_superseding_names_the_replacement_and_keeps_the_original(reg):
    old = drive(reg, "superseded")
    replacement = next(r for r in reg.rulings("refunds") if r.content.get("supersedes") == old)
    assert reg.get(old).history[-1].reason == f"replaced by {replacement.id}"
    assert replacement.state == "merged"
