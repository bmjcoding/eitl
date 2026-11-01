"""EITL-10: rulings follow only lifecycle.yaml transitions."""

import sqlite3

import pytest
from hypothesis import given
from hypothesis import strategies as st

from eitl import lifecycle
from eitl.register import COMMAND_EDGES, SIGNED
from helpers import drive

LC = lifecycle.load()
STATES = list(LC.states)


def test_lifecycle_file_has_the_specs_nine_states_two_terminal():
    assert len(STATES) == 9
    assert LC.terminal == {"reverted", "superseded"}
    assert len(LC.edges) == 17


@pytest.mark.parametrize(
    "text",
    [
        "draft:\n  proposed: a\n  proposed: b\n",  # duplicate key a YAML parser would merge
        "draft:\n  proposed: a\ndraft:\n  merged: b\n",
        "draft:\n  proposed: a # comment\n",
        "draft:\n\tproposed: a\n",
        "draft:\n  nowhere: a\n",
        "draft:\n   proposed: a\n",
        "draft: [proposed]\n",
        "proposed: terminal\n",
    ],
)
def test_strict_loader_refuses_files_that_could_mean_something_else(text):
    with pytest.raises(lifecycle.LifecycleError):
        lifecycle.parse(text)


def test_every_command_edge_is_in_the_file_and_every_file_edge_has_a_command():
    produced = set().union(*COMMAND_EDGES.values())
    assert produced == set(LC.edges)


@given(st.sampled_from(STATES + ["deleted", "", "Draft"]), st.sampled_from(STATES + ["deleted"]))
def test_eitl_10_lifecycle_refuses_every_pair_not_in_the_file(a, b):
    if (a, b) in LC.edges:
        assert LC.require(a, b)
    else:
        with pytest.raises(lifecycle.IllegalTransition):
            LC.require(a, b)


def _raw_transition(reg, ruling_id, from_state, to_state, kind):
    """Insert a transition by hand, the way a bug or an operator might."""
    db = reg._db
    db.execute("SAVEPOINT probe")
    try:
        db.execute(
            "INSERT INTO transitions (ruling_id, from_state, to_state, kind, actor, reason, "
            "subject_id, at) VALUES (?, ?, ?, ?, 'x', 'x', ?, 'x')",
            (ruling_id, from_state, to_state, kind, reg.get(ruling_id).subject_id),
        )
        return True
    except sqlite3.DatabaseError:
        return False
    finally:
        db.execute("ROLLBACK TO probe")
        db.execute("RELEASE probe")


@pytest.mark.parametrize("from_state", STATES)
def test_eitl_10_storage_refuses_every_pair_not_in_the_file_even_via_raw_sql(reg, from_state):
    ruling_id = drive(reg, from_state)
    for to_state in STATES + ["deleted"]:
        kinds = [k for k, edges in COMMAND_EDGES.items() if (from_state, to_state) in edges]
        for kind in kinds or ["subject_changed", "raw"]:
            accepted = _raw_transition(reg, ruling_id, from_state, to_state, kind)
            # Only file edges, made by their own command, without needing an
            # expert's signature, can be written by hand.
            expected = (from_state, to_state) in LC.edges and kind not in SIGNED
            assert accepted == expected, (from_state, to_state, kind)


def test_eitl_10_an_injected_lifecycle_edge_is_refused_and_cannot_be_used(reg):
    ruling_id = drive(reg, "draft")
    with pytest.raises(sqlite3.DatabaseError, match="sealed"):
        reg._db.execute("INSERT INTO lifecycle_edges VALUES ('draft', 'merged', 'injected')")
    with pytest.raises(sqlite3.DatabaseError, match="sealed"):
        reg._db.execute(
            "INSERT INTO command_edges VALUES ('raw', 'draft', 'merged', NULL, NULL, 0)")
    assert not _raw_transition(reg, ruling_id, "draft", "merged", "merge")
    assert reg.get(ruling_id).state == "draft"


def test_a_register_with_altered_triggers_refuses_to_open(tmp_path):
    from eitl.register import Refused
    from helpers import new_register
    path = tmp_path / "r.sqlite3"
    reg = new_register(path)
    reg._db.execute("DROP TRIGGER transitions_need_signatures")
    reg.close()
    with pytest.raises(Refused, match="corrupt_register"):
        new_register(path)


def test_eitl_10_storage_refuses_a_transition_from_a_state_the_ruling_is_not_in(reg):
    ruling_id = drive(reg, "draft")
    with pytest.raises(sqlite3.DatabaseError):
        reg._db.execute(
            "INSERT INTO transitions (ruling_id, from_state, to_state, kind, actor, reason, "
            "subject_id, at) VALUES (?, 'validated', 'in_release_candidate', 'raw', 'x', 'x', 'x', 'x')",
            (ruling_id,),
        )
