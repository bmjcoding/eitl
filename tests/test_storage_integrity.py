"""EITL-11 and EITL-15 at the storage boundary: the database itself keeps the
register append-only and keeps every version bound to its own subject, for any
SQL connection, not just this library's."""

import sqlite3

import pytest

from eitl.canonical import canonical_json, digest
from eitl.evidence import record
from eitl.register import _KEYS, Refused
from eitl.schema import subject_manifest
from helpers import build, drive, new_register, rid, sign

TABLES = tuple(_KEYS)  # every table the register has, sessions and turns included


@pytest.fixture
def stored(tmp_path):
    """A register on disk with a validated ruling, plus a raw connection to the same file."""
    path = tmp_path / "register.sqlite3"
    reg = new_register(path)
    ruling_id = drive(reg, "validated")
    build(reg)  # releases rows
    # Evidence, a person's decision about it, and an effect with its events.
    reg.record_evidence([record("noise_floor", {"criteria": {}})], request_id="evidence-1")
    reg.clear_tripwire(ruling_id, subject_id=reg.get(ruling_id).subject_id, actor="lee",
                       reason="reviewed the movement", request_id="clear-1")
    reg.ledger.claim("eitl-k", scope="s", workflow_id="wf", occurrence="o", kind="k", target="t",
                     request_digest="d", receipts=True, deadline=None)
    reg.ledger.finish("eitl-k", "succeeded", result_ref="r")
    reg.ledger.reserve("approval/refunds/r1", "wf")
    reg._db.execute("INSERT INTO signing_uses VALUES ('att-1', 'now')")  # as an attested signature writes
    raw = sqlite3.connect(path, isolation_level=None)  # no pragmas, no library code
    yield reg, raw, ruling_id
    raw.close()
    reg.close()


def dump(db):
    return {t: sorted(db.execute(f"SELECT * FROM {t}").fetchall(), key=repr) for t in TABLES}


def refused(db, sql, args=()):
    with pytest.raises(sqlite3.DatabaseError):
        db.execute(sql, args)


@pytest.mark.parametrize("verb", ["INSERT OR REPLACE", "REPLACE"])
def test_replace_cannot_rewrite_any_row_and_history_is_byte_for_byte_unchanged(stored, verb):
    reg, raw, ruling_id = stored
    before = dump(raw)
    for table in TABLES:
        for row in before[table]:
            marks = ", ".join("?" * len(row))
            refused(raw, f"{verb} INTO {table} VALUES ({marks})", row)
    # Same key and subject, a different statement.
    old = reg.get(ruling_id)
    changed = canonical_json(old.content | {"statement": "Never reviewed."}).decode()
    refused(raw, f"{verb} INTO versions VALUES (?, ?, ?, ?, ?, ?)",
            (ruling_id, old.version, old.author, changed, old.subject_id, "now"))
    assert dump(raw) == before
    assert reg.get(ruling_id) == old


def test_upserts_cannot_rewrite_rows(stored):
    reg, raw, ruling_id = stored
    old = reg.get(ruling_id)
    refused(raw, "INSERT INTO versions VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE "
                 "SET content = excluded.content",
            (ruling_id, old.version, old.author, "{}", old.subject_id, "now"))
    assert reg.get(ruling_id) == old


def test_an_appended_unsigned_version_never_becomes_current(stored):
    reg, raw, ruling_id = stored
    old = reg.get(ruling_id)
    content = old.content | {"statement": "Unsigned appended version."}
    manifest = subject_manifest(ruling_id, old.version + 1, old.author, old.profile, content)
    raw.execute("INSERT INTO subjects VALUES (?, ?)",
                (digest(manifest), canonical_json(manifest).decode()))
    for subject_id in (old.subject_id, digest(manifest)):
        refused(raw, "INSERT INTO versions VALUES (?, ?, ?, ?, ?, ?)",
                (ruling_id, old.version + 1, old.author, canonical_json(content).decode(),
                 subject_id, "now"))
    assert reg.get(ruling_id) == old and old.state == "in_release_candidate"


def test_a_version_cannot_borrow_another_rulings_subject(tmp_path):
    reg = new_register(tmp_path / "r.sqlite3")
    mine, theirs = drive(reg, "draft"), drive(reg, "draft")
    other = reg.get(theirs)
    with pytest.raises(sqlite3.DatabaseError):
        reg._db.execute("INSERT INTO versions VALUES (?, ?, 'ana', ?, ?, 'now')",
                        (mine, reg.get(mine).version + 1, canonical_json(other.content).decode(), other.subject_id))


def test_content_that_does_not_match_its_subject_fails_closed_on_read_and_sign(tmp_path):
    reg = new_register(tmp_path / "r.sqlite3")
    ruling_id = drive(reg, "draft")
    old = reg.get(ruling_id)
    signed_content = old.content | {"dry_runs": ["what the subject says"]}
    stored_content = old.content | {"dry_runs": ["what is actually stored"]}
    manifest = subject_manifest(ruling_id, old.version + 1, old.author, old.profile, signed_content)
    reg._db.execute("INSERT INTO subjects VALUES (?, ?)",
                    (digest(manifest), canonical_json(manifest).decode()))
    reg._db.execute(f"INSERT INTO versions VALUES (?, {old.version + 1}, ?, ?, ?, 'now')",
                    (ruling_id, old.author, canonical_json(stored_content).decode(),
                     digest(manifest)))
    with pytest.raises(Refused, match="corrupt_register"):
        reg.get(ruling_id)
    with pytest.raises(Refused, match="corrupt_register"):
        reg.sign(ruling_id, subject_id=digest(manifest), capacity="author", decision="approve",
                 actor="ana", request_id=rid())


def test_hand_written_signatures_cannot_approve_for_the_author_or_an_old_subject(stored):
    reg, raw, _ = stored
    ruling_id = drive(reg, "proposed", author="ana")
    old = reg.get(ruling_id)
    row = "INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, " \
          "capacity, decision, reason, at) VALUES (?, ?, ?, ?, ?, ?, '[]', ?, 'approve', '', 'now')"
    # The author approving as validator.
    refused(raw, row, ("s1", "r1", ruling_id, old.subject_id, old.epoch, "ana", "validator"))
    # An approval on a subject that is not current, or in an earlier state.
    refused(raw, row, ("s2", "r2", ruling_id, "sha256:" + "0" * 64, old.epoch, "ben", "validator"))
    refused(raw, row, ("s3", "r3", ruling_id, old.subject_id, old.epoch - 1, "ben", "validator"))
    # A transition that claims a validator approved, with no signature.
    with pytest.raises(sqlite3.DatabaseError, match="signature"):
        raw.execute("INSERT INTO transitions (ruling_id, from_state, to_state, kind, actor, reason, "
                    "subject_id, at) VALUES (?, 'proposed', 'validated', 'validate', 'ben', 'x', ?, "
                    "'now')", (ruling_id, old.subject_id))
    assert reg.get(ruling_id) == old


def test_an_approval_signed_by_one_expert_cannot_be_credited_to_another(reg):
    ruling_id = drive(reg, "proposed", author="ana")
    sign(reg, ruling_id, "ben", "validator", "approve")
    ruling = drive(reg, "proposed", author="ana")
    r = reg.get(ruling)
    reg._db.execute(
        "INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, "
        "capacity, decision, reason, at) VALUES ('s', 'q', ?, ?, ?, 'ben', '[]', 'validator', "
        "'approve', '', 'now')", (ruling, r.subject_id, r.epoch))
    with pytest.raises(sqlite3.DatabaseError, match="signature"):
        reg._db.execute("INSERT INTO transitions (ruling_id, from_state, to_state, kind, actor, "
                        "reason, subject_id, at) VALUES (?, 'proposed', 'validated', 'validate', "
                        "'lee', 'x', ?, 'now')", (ruling, r.subject_id))


@pytest.mark.parametrize("field, value", [
    ("statement", "The harmless statement shown for approval."),
    ("check_evidence_id", "never-checked"),
    ("patches", []),
    ("profile", {"name": "refunds", "version": 99}),
])
def test_a_manifest_whose_readable_fields_differ_from_the_content_is_refused(tmp_path, field, value):
    # Only ordinary inserts: the next version with its real content digest, but a
    # readable field in the manifest saying something else.
    reg = new_register(tmp_path / "r.sqlite3")
    ruling_id = drive(reg, "draft")
    old = reg.get(ruling_id)
    content = old.content | {"dry_runs": ["changed stored content"]}
    manifest = subject_manifest(ruling_id, old.version + 1, old.author, old.profile, content) | {field: value}
    reg._db.execute("INSERT INTO subjects VALUES (?, ?)",
                    (digest(manifest), canonical_json(manifest).decode()))
    reg._db.execute(f"INSERT INTO versions VALUES (?, {old.version + 1}, ?, ?, ?, 'now')",
                    (ruling_id, old.author, canonical_json(content).decode(), digest(manifest)))
    for read in (lambda: reg.get(ruling_id), lambda: reg.subject(ruling_id)):
        with pytest.raises(Refused, match="corrupt_register"):
            read()
    with pytest.raises(Refused, match="corrupt_register"):
        reg.sign(ruling_id, subject_id=digest(manifest), capacity="author", decision="approve",
                 actor="ana", request_id=rid())


def test_every_gate_evaluates_exactly_the_subject_that_was_shown_and_signed(tmp_path):
    from eitl.gates import Decision, GateResult

    class RecordingGate:
        def __init__(self):
            self.seen = []

        def evaluate(self, gate, subject, source=None):
            self.seen.append((gate, digest(subject), subject))
            return GateResult(Decision.PASS)

    gate = RecordingGate()
    reg = new_register(tmp_path / "r.sqlite3", gate=gate)
    ruling_id = drive(reg, "draft")
    shown = reg.subject(ruling_id)
    for actor, capacity in (("ana", "author"), ("ben", "validator")):
        reg.sign(ruling_id, subject_id=shown.id, capacity=capacity, decision="approve",
                 actor=actor, request_id=rid())
    assert [g for g, _, _ in gate.seen] == ["propose", "validate"]
    assert all(sid == shown.id and subject == shown.manifest for _, sid, subject in gate.seen)
    assert {s.subject_id for s in reg.get(ruling_id).signatures} == {shown.id}


def test_no_row_can_be_replaced_through_a_hidden_rowid(stored):
    """INSERT OR REPLACE naming an existing rowid with a new key would delete the old
    row with no key colliding, and a fresh connection doesn't fire delete triggers
    for REPLACE. Every table either has no hidden rowid or uses its key as the rowid."""
    reg, raw, ruling_id = stored
    before = dump(raw)
    assert raw.execute("PRAGMA recursive_triggers").fetchone() == (0,)
    for table in TABLES:
        columns = [r[1] for r in raw.execute(f"PRAGMA table_info({table})")]
        row = list(before[table][0])
        try:
            (rowid,) = raw.execute(f"SELECT rowid FROM {table} LIMIT 1").fetchone()
        except sqlite3.OperationalError:
            rowid = 1  # WITHOUT ROWID: there is no rowid to aim at
        keyed = {c for key in _KEYS[table] for c in key}
        for i, column in enumerate(columns):  # a new value in every text key column, nothing else
            if column in keyed and isinstance(row[i], str):
                row[i] = "replacement-" + row[i]
        refused(raw, f"INSERT OR REPLACE INTO {table} (rowid, {', '.join(columns)}) "
                     f"VALUES ({', '.join('?' * (len(columns) + 1))})", [rowid, *row])
    assert dump(raw) == before
    reg.close()
    new_register(raw.execute("PRAGMA database_list").fetchone()[2]).close()  # still opens, intact
