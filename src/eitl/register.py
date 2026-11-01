"""The register: rulings, their versions, approval subjects, signatures and history.

Storage is SQLite and insert-only, and the rules live in the database file as
triggers, so they hold for any connection, including hand-typed SQL:
- no row is ever updated, deleted or replaced;
- the lifecycle and command tables are sealed at creation and checked on open;
- a transition must be a lifecycle edge from the current state, on the current
  subject, and an expert's decision needs that expert's signature;
- a new version starts in draft, with a subject naming that exact version.
Every read rebuilds the approval subject from the stored version and requires the
stored manifest to be exactly those bytes, with the subject id their hash; the
same verified manifest is what signers see and what every gate evaluates.

Every command runs in one IMMEDIATE transaction: it reads the current state and
subject, checks the request against them, and writes, with no other writer in
between. A refused command writes nothing.
"""

import json
import re
import sqlite3
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime

from . import lifecycle as lifecycle_module
from .canonical import canonical_json, digest, digest_bytes
from .gates import EvidenceGate
from .identity import EXPERTS, Identity, IdentityAdapter, UnknownIdentity
from .ids import new_id, timestamp, utc_now
from .schema import Profile, normalise, readiness_errors, shape_errors, subject_manifest

# Which transitions each command may produce. Every edge here must be in
# lifecycle.yaml, and every edge in lifecycle.yaml must be produced by some
# command (both checked by tests), so the file stays the single oracle.
COMMAND_EDGES = {
    "propose": {("draft", "proposed")},
    "validate": {("proposed", "validated")},
    "reject": {("proposed", "draft")},
    "revise": {("proposed", "draft")},
    "dispute": {("proposed", "disputed")},
    "lead_approve": {("disputed", "validated")},
    "lead_return": {("disputed", "draft")},
    "subject_changed": {
        ("proposed", "draft"),
        ("validated", "draft"),
        ("expedited", "draft"),
        ("in_release_candidate", "draft"),
    },
    "build": {("validated", "in_release_candidate")},
    "roll": {("validated", "validated")},
    "expedite": {("validated", "expedited")},
    "expedite_gate_failed": {("expedited", "validated")},
    "deploy": {("expedited", "merged")},
    "merge": {("in_release_candidate", "merged")},
    "drop": {("in_release_candidate", "draft")},
    "revert": {("merged", "reverted")},
    "supersede": {("merged", "superseded")},
}
# Commands that record an expert's decision: the transition needs a signature
# with one of these decisions, from these capacities, on the current subject,
# given in the current state, and the actor must be the latest such signer.
# kind -> (decisions, capacities, distinct capacities required)
SIGNED = {
    "propose": (("approve",), ("author",), 1),
    "validate": (("approve",), ("validator",), 1),
    "reject": (("reject",), ("validator",), 1),
    "revise": (("revise",), ("validator",), 1),
    "dispute": (("reject", "revise"), ("validator",), 1),
    "lead_approve": (("approve",), ("lead",), 1),
    "lead_return": (("return",), ("lead",), 1),
    "expedite": (("expedite",), ("author", "validator"), 2),
}
# A validator response other than approval ends a round without agreement.
# The second such round ends in a dispute; a third round is never opened.
ROUND_LIMIT = 2
_ROUND_ENDS = {"reject", "revise"}
_AGREEMENTS = {"validate", "lead_approve", "lead_return"}

# SQL fragments for "this ruling's current ..." inside triggers.
_STATE = ("COALESCE((SELECT to_state FROM transitions WHERE ruling_id = NEW.ruling_id "
          "ORDER BY seq DESC LIMIT 1), 'draft')")
_EPOCH = "COALESCE((SELECT max(seq) FROM transitions WHERE ruling_id = NEW.ruling_id), 0)"
_SUBJECT = ("(SELECT subject_id FROM versions WHERE ruling_id = NEW.ruling_id "
            "ORDER BY version DESC LIMIT 1)")
_AUTHOR = ("(SELECT author FROM versions WHERE ruling_id = NEW.ruling_id "
           "ORDER BY version DESC LIMIT 1)")
_EDGE = ("command_edges ce WHERE ce.kind = NEW.kind AND ce.from_state = NEW.from_state "
         "AND ce.to_state = NEW.to_state")
# The signatures that authorise this transition's command edge.
_SIGNERS = (
    "FROM command_edges ce JOIN signatures s ON s.ruling_id = NEW.ruling_id "
    f"AND s.subject_id = NEW.subject_id AND s.epoch = {_EPOCH} "
    "AND instr(',' || ce.decisions || ',', ',' || s.decision || ',') > 0 "
    "AND instr(',' || ce.capacities || ',', ',' || s.capacity || ',') > 0 "
    "WHERE ce.kind = NEW.kind AND ce.from_state = NEW.from_state AND ce.to_state = NEW.to_state"
)

# Every table is insert-only. The rules live in the database file as triggers,
# so they hold for any connection, not just this module's.
_KEYS = {
    "meta": [("key",)],
    "lifecycle_edges": [("from_state", "to_state")],
    "command_edges": [("kind", "from_state", "to_state")],
    "profiles": [("name", "version")],
    "subjects": [("subject_id",)],
    "rulings": [("id",)],
    "versions": [("ruling_id", "version")],
    "transitions": [("seq",)],
    "signatures": [("seq",), ("id",), ("request_id",)],
    "releases": [("id",)],
}

_SCHEMA = (
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE lifecycle_edges (
         from_state TEXT NOT NULL, to_state TEXT NOT NULL, guard TEXT NOT NULL,
         PRIMARY KEY (from_state, to_state))""",
    """CREATE TABLE command_edges (
         kind TEXT NOT NULL, from_state TEXT NOT NULL, to_state TEXT NOT NULL,
         decisions TEXT, capacities TEXT, quorum INTEGER NOT NULL,
         PRIMARY KEY (kind, from_state, to_state))""",
    """CREATE TABLE profiles (
         name TEXT NOT NULL, version INTEGER NOT NULL, document TEXT NOT NULL,
         PRIMARY KEY (name, version))""",
    "CREATE TABLE subjects (subject_id TEXT PRIMARY KEY, manifest TEXT NOT NULL)",
    """CREATE TABLE rulings (
         id TEXT PRIMARY KEY, profile TEXT NOT NULL, profile_version INTEGER NOT NULL,
         created_by TEXT NOT NULL, created_at TEXT NOT NULL,
         FOREIGN KEY (profile, profile_version) REFERENCES profiles (name, version))""",
    """CREATE TABLE versions (
         ruling_id TEXT NOT NULL REFERENCES rulings (id), version INTEGER NOT NULL,
         author TEXT NOT NULL, content TEXT NOT NULL,
         subject_id TEXT NOT NULL REFERENCES subjects (subject_id), created_at TEXT NOT NULL,
         PRIMARY KEY (ruling_id, version))""",
    """CREATE TABLE transitions (
         seq INTEGER PRIMARY KEY AUTOINCREMENT,
         ruling_id TEXT NOT NULL REFERENCES rulings (id),
         from_state TEXT NOT NULL, to_state TEXT NOT NULL, kind TEXT NOT NULL,
         actor TEXT NOT NULL, reason TEXT NOT NULL, subject_id TEXT NOT NULL, at TEXT NOT NULL)""",
    """CREATE TABLE signatures (
         seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
         request_id TEXT NOT NULL UNIQUE, ruling_id TEXT NOT NULL REFERENCES rulings (id),
         subject_id TEXT NOT NULL, epoch INTEGER NOT NULL, signer TEXT NOT NULL,
         roles TEXT NOT NULL, capacity TEXT NOT NULL, decision TEXT NOT NULL,
         reason TEXT NOT NULL, at TEXT NOT NULL)""",
    """CREATE TABLE releases (
         id TEXT PRIMARY KEY, profile TEXT NOT NULL, period TEXT NOT NULL,
         document TEXT NOT NULL, at TEXT NOT NULL)""",
    "CREATE INDEX transitions_by_ruling ON transitions (ruling_id, seq)",
    "CREATE INDEX signatures_by_ruling ON signatures (ruling_id, seq)",
    # The oracle tables are written once, at creation, then sealed.
    *(
        f"""CREATE TRIGGER {table}_sealed BEFORE INSERT ON {table}
            WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'sealed')
            BEGIN SELECT RAISE(ABORT, '{table} is sealed'); END"""
        for table in ("meta", "lifecycle_edges", "command_edges")
    ),
    # A new version starts in draft, takes the next number, and carries its own
    # subject: one whose manifest names this ruling, version and author.
    f"""CREATE TRIGGER versions_start_in_draft BEFORE INSERT ON versions
        WHEN NOT EXISTS (SELECT 1 FROM rulings WHERE id = NEW.ruling_id)
          OR NEW.version IS NOT COALESCE(
               (SELECT max(version) FROM versions WHERE ruling_id = NEW.ruling_id), 0) + 1
          OR {_STATE} <> 'draft'
          OR NOT EXISTS (SELECT 1 FROM subjects WHERE subject_id = NEW.subject_id
               AND json_extract(manifest, '$.ruling.id') = NEW.ruling_id
               AND json_extract(manifest, '$.ruling.version') = NEW.version
               AND json_extract(manifest, '$.ruling.author') = NEW.author)
        BEGIN SELECT RAISE(ABORT, 'a version starts in draft with its own subject'); END""",
    # A transition is an edge in lifecycle.yaml, made by a known command, from
    # the ruling's current state, on its current subject.
    f"""CREATE TRIGGER transitions_follow_lifecycle BEFORE INSERT ON transitions
        WHEN NOT EXISTS (SELECT 1 FROM lifecycle_edges
                         WHERE from_state = NEW.from_state AND to_state = NEW.to_state)
          OR NOT EXISTS (SELECT 1 FROM {_EDGE})
          OR NEW.from_state IS NOT {_STATE}
          OR NEW.subject_id IS NOT {_SUBJECT}
        BEGIN SELECT RAISE(ABORT, 'transition not in lifecycle.yaml'); END""",
    # An expert's decision moves a ruling only with that expert's signature.
    f"""CREATE TRIGGER transitions_need_signatures BEFORE INSERT ON transitions
        WHEN (SELECT decisions FROM {_EDGE}) IS NOT NULL AND (
             (SELECT count(DISTINCT s.capacity) {_SIGNERS}) < (SELECT quorum FROM {_EDGE})
          OR NEW.actor IS NOT (SELECT s.signer {_SIGNERS} ORDER BY s.seq DESC LIMIT 1))
        BEGIN SELECT RAISE(ABORT, 'an expert decision needs its signature'); END""",
    # A signature is given on the current subject, in the current state; a
    # validator or lead approval never comes from the author.
    f"""CREATE TRIGGER signatures_bind_current_subject BEFORE INSERT ON signatures
        WHEN NOT EXISTS (SELECT 1 FROM rulings WHERE id = NEW.ruling_id)
          OR NEW.subject_id IS NOT {_SUBJECT}
          OR NEW.epoch IS NOT {_EPOCH}
          OR (NEW.decision = 'approve' AND NEW.capacity IN ('validator', 'lead')
              AND NEW.signer = {_AUTHOR})
          OR (NEW.decision = 'approve' AND NEW.capacity = 'author' AND NEW.signer IS NOT {_AUTHOR})
        BEGIN SELECT RAISE(ABORT, 'a signature binds the current subject'); END""",
    # No row is ever replaced: an insert that collides with any key is refused
    # before INSERT OR REPLACE could delete the existing row.
    *(
        f"""CREATE TRIGGER {table}_no_replace_{i} BEFORE INSERT ON {table}
            WHEN EXISTS (SELECT 1 FROM {table} WHERE
              {" AND ".join(f"{c} = NEW.{c}" for c in key)})
            BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END"""
        for table, keys in _KEYS.items()
        for i, key in enumerate(keys)
    ),
    *(
        f"""CREATE TRIGGER {table}_no_{action.lower()} BEFORE {action} ON {table}
            BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END"""
        for table in _KEYS
        for action in ("UPDATE", "DELETE")
    ),
)
_PERIOD = re.compile(r"\d{4}-W(0[1-9]|[1-4]\d|5[0-3])")


class Refused(Exception):
    """The register refused a command; nothing was written."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


class StaleSubject(Refused):
    def __init__(self, message: str):
        super().__init__("stale_subject", message)


@dataclass(frozen=True)
class Transition:
    seq: int
    from_state: str
    to_state: str
    kind: str
    actor: str
    reason: str
    subject_id: str
    at: str


@dataclass(frozen=True)
class Signature:
    id: str
    request_id: str
    subject_id: str
    epoch: int
    signer: str
    roles: tuple[str, ...]
    capacity: str
    decision: str
    reason: str
    at: str


@dataclass(frozen=True)
class Subject:
    id: str
    manifest: dict


@dataclass(frozen=True)
class Ruling:
    id: str
    profile: dict
    version: int
    author: str
    content: dict
    subject_id: str
    state: str
    history: tuple[Transition, ...]
    signatures: tuple[Signature, ...]

    @property
    def epoch(self) -> int:
        """The seq of the latest transition; signatures count only within one epoch."""
        return self.history[-1].seq if self.history else 0

    def document(self) -> dict:
        """The ruling in the spec's shape."""
        return {
            "id": self.id,
            "version": self.version,
            "profile": self.profile,
            **self.content,
            "author": self.author,
            "approvals": [s.id for s in self.signatures if s.decision == "approve"],
            "state": self.state,
            "state_history": [
                {"from": t.from_state, "to": t.to_state, "actor": t.actor,
                 "reason": t.reason, "at": t.at}
                for t in self.history
            ],
        }


@dataclass(frozen=True)
class ReleaseCandidate:
    id: str
    branch: str
    included: tuple[str, ...]
    skipped: tuple[tuple[str, str], ...]  # (ruling id, reason)


class Register:
    def __init__(
        self,
        path,
        *,
        identities: IdentityAdapter,
        gates: EvidenceGate,
        lifecycle: lifecycle_module.Lifecycle | None = None,
        clock: Callable[[], datetime] = utc_now,
    ):
        self.lifecycle = lifecycle or lifecycle_module.load()
        self._identities = identities
        self._gates = gates
        self._clock = clock
        self._db = sqlite3.connect(path, isolation_level=None, timeout=10)
        self._db.execute("PRAGMA foreign_keys = ON")
        self._initialise()

    def close(self):
        self._db.close()

    # -- setup -------------------------------------------------------------

    def _oracle(self):
        edges = sorted((a, b, guard) for (a, b), guard in self.lifecycle.edges.items())
        commands = sorted(
            (kind, a, b, *((",".join(SIGNED[kind][0]), ",".join(SIGNED[kind][1]), SIGNED[kind][2])
                           if kind in SIGNED else (None, None, 0)))
            for kind, pairs in COMMAND_EDGES.items()
            for a, b in pairs
        )
        return edges, commands

    def _initialise(self):
        edges, commands = self._oracle()
        with self._tx():
            exists = self._db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'"
            ).fetchone()
            if not exists:
                for statement in _SCHEMA:
                    self._db.execute(statement)
                self._db.executemany("INSERT INTO lifecycle_edges VALUES (?, ?, ?)", edges)
                self._db.executemany("INSERT INTO command_edges VALUES (?, ?, ?, ?, ?, ?)", commands)
                self._db.execute("INSERT INTO meta VALUES ('lifecycle_digest', ?)",
                                 (self.lifecycle.digest,))
                self._db.execute("INSERT INTO meta VALUES ('sealed', 'true')")
            # Checked on every open: the schema, triggers and oracle tables are
            # exactly what this code and the packaged lifecycle.yaml define.
            schema = {sql for (sql,) in self._db.execute(
                "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name <> 'sqlite_sequence'")}
            if schema != set(_SCHEMA):
                raise Refused("corrupt_register", "the register's schema or triggers were altered")
            stored = dict(self._db.execute("SELECT key, value FROM meta"))
            if (stored.get("lifecycle_digest") != self.lifecycle.digest
                    or sorted(self._db.execute("SELECT * FROM lifecycle_edges")) != edges):
                raise lifecycle_module.LifecycleError(
                    "this register was created with a different lifecycle.yaml"
                )
            if sorted(self._db.execute("SELECT * FROM command_edges")) != commands:
                raise Refused("corrupt_register", "the register's command edges were altered")

    @contextmanager
    def _snapshot(self):
        """Several reads that see one consistent state."""
        if self._db.in_transaction:
            yield
            return
        self._db.execute("BEGIN")
        try:
            yield
        finally:
            self._db.execute("COMMIT")

    @contextmanager
    def _tx(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def add_profile(self, profile: Profile) -> None:
        document = canonical_json(profile.document()).decode()
        with self._tx():
            row = self._db.execute(
                "SELECT document FROM profiles WHERE name = ? AND version = ?",
                (profile.name, profile.version),
            ).fetchone()
            if row and row[0] != document:
                raise Refused("profile_immutable", "a profile version never changes; bump it")
            if not row:
                self._db.execute(
                    "INSERT INTO profiles VALUES (?, ?, ?)",
                    (profile.name, profile.version, document),
                )

    # -- reads -------------------------------------------------------------

    def get(self, ruling_id: str) -> Ruling:
        with self._snapshot():
            return self._read(ruling_id)

    def _read(self, ruling_id: str) -> Ruling:
        row = self._db.execute(
            "SELECT profile, profile_version FROM rulings WHERE id = ?", (ruling_id,)
        ).fetchone()
        if not row:
            raise Refused("unknown_ruling", ruling_id)
        profile = {"name": row[0], "version": row[1]}
        version, author, content, subject_id = self._db.execute(
            "SELECT version, author, content, subject_id FROM versions "
            "WHERE ruling_id = ? ORDER BY version DESC LIMIT 1",
            (ruling_id,),
        ).fetchone()
        history = tuple(
            Transition(*r)
            for r in self._db.execute(
                "SELECT seq, from_state, to_state, kind, actor, reason, subject_id, at "
                "FROM transitions WHERE ruling_id = ? ORDER BY seq",
                (ruling_id,),
            )
        )
        signatures = tuple(
            Signature(r[0], r[1], r[2], r[3], r[4], tuple(json.loads(r[5])), *r[6:])
            for r in self._db.execute(
                "SELECT id, request_id, subject_id, epoch, signer, roles, capacity, decision, "
                "reason, at FROM signatures WHERE ruling_id = ? ORDER BY seq",
                (ruling_id,),
            )
        )
        state = history[-1].to_state if history else "draft"
        ruling = Ruling(ruling_id, profile, version, author, json.loads(content), subject_id,
                        state, history, signatures)
        self._manifest(ruling)  # fail closed before anything uses this ruling
        return ruling

    def subject(self, ruling_id: str) -> Subject:
        """The current approval subject: what a signer is shown and signs."""
        with self._snapshot():
            ruling = self._read(ruling_id)
            return Subject(ruling.subject_id, self._manifest(ruling))

    def rulings(self, profile: str, state: str | None = None) -> list[Ruling]:
        with self._snapshot():
            ids = [r[0] for r in self._db.execute(
                "SELECT id FROM rulings WHERE profile = ? ORDER BY created_at, id", (profile,)
            )]
            found = [self._read(i) for i in ids]
        return [r for r in found if state is None or r.state == state]

    def lead_queue(self, profile: str) -> list[Ruling]:
        return self.rulings(profile, "disputed")

    # -- authoring ---------------------------------------------------------

    def create(self, profile: str, content: dict, *, actor: str) -> Ruling:
        with self._tx():
            row = self._db.execute(
                "SELECT document FROM profiles WHERE name = ? ORDER BY version DESC LIMIT 1",
                (profile,),
            ).fetchone()
            if not row:
                raise Refused("unknown_profile", profile)
            prof = Profile.from_document(json.loads(row[0]))
            who = self._resolve(actor, prof.name)
            if not who.has(*EXPERTS):
                raise Refused("role", "only experts author rulings")
            content = self._checked(content)
            ruling_id = new_id("rul")
            self._db.execute(
                "INSERT INTO rulings VALUES (?, ?, ?, ?, ?)",
                (ruling_id, prof.name, prof.version, who.person, self._now()),
            )
            self._put_version(ruling_id, 1, who.person, prof.ref, content)
        return self.get(ruling_id)

    def edit(self, ruling_id: str, content: dict, *, actor: str) -> Ruling:
        """The author changes their ruling. A changed subject returns it to draft."""
        with self._tx():
            ruling = self.get(ruling_id)
            who = self._resolve(actor, ruling.profile["name"])
            if who.person != ruling.author or not who.has(*EXPERTS):
                raise Refused("role", "only the current author edits; validators revise")
            content = self._checked(content)
            if canonical_json(content) == canonical_json(ruling.content):
                return ruling
            # The ruling returns to draft first; a new version only ever starts in draft.
            if ruling.state != "draft":
                self._move(ruling, "draft", "subject_changed", who, "subject changed")
            self._put_version(ruling_id, ruling.version + 1, ruling.author, ruling.profile, content)
        return self.get(ruling_id)

    def revise(
        self, ruling_id: str, content: dict, *, subject_id: str, actor: str, request_id: str
    ) -> Ruling:
        """A validator rewrites the ruling in their own session; roles swap.

        A revision that would end the second round without agreement is not
        applied: the ruling goes to the expert lead as a dispute instead, with
        the refused revision's digest recorded, and no third round opens.
        """
        with self._tx():
            ruling, who = self._signing(ruling_id, subject_id, actor, request_id)
            self._as_validator(ruling, who)
            content = self._checked(content)
            if self._ends_last_round(ruling):
                self._sign(ruling, who, request_id, "validator", "revise",
                           f"revision not applied: {digest(content)}")
                self._move(ruling, "disputed", "dispute", who,
                           "second round ended without agreement")
                return self.get(ruling_id)
            self._sign(ruling, who, request_id, "validator", "revise", "revised")
            self._move(ruling, "draft", "revise", who, "validator revised; roles swap")
            self._put_version(ruling_id, ruling.version + 1, who.person, ruling.profile, content)
        return self.get(ruling_id)

    # -- signing -----------------------------------------------------------

    def sign(
        self,
        ruling_id: str,
        *,
        subject_id: str,
        capacity: str,
        decision: str,
        actor: str,
        request_id: str,
        reason: str = "",
    ) -> Ruling:
        """Record a signer's decision on the subject they saw.

        The subject id, the request id and the gates are checked in the same
        transaction that writes the signature and the transition.
        """
        with self._tx():
            ruling, who = self._signing(ruling_id, subject_id, actor, request_id)
            key = (ruling.state, capacity, decision)
            if key == ("draft", "author", "approve"):
                if who.person != ruling.author or not who.has(*EXPERTS):
                    raise Refused("role", "only the author approves a draft for proposal")
                prof = self._profile(ruling.profile)
                if errors := readiness_errors(ruling.content, prof):
                    raise Refused("schema", "; ".join(errors))
                self._gate("propose", ruling)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                self._move(ruling, "proposed", "propose", who, "author approved")
            elif key == ("proposed", "validator", "approve"):
                self._as_validator(ruling, who)
                self._gate("validate", ruling)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                self._move(ruling, "validated", "validate", who, "validator approved")
            elif key == ("proposed", "validator", "reject"):
                self._as_validator(ruling, who)
                self._need_reason(reason)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                if self._ends_last_round(ruling):
                    self._move(ruling, "disputed", "dispute", who,
                               f"second round ended without agreement: {reason}")
                else:
                    self._move(ruling, "draft", "reject", who, reason)
            elif key == ("disputed", "lead", "approve"):
                self._as_lead(ruling, who)
                if who.person == ruling.author:
                    raise Refused("self_validation", "a lead cannot validate their own ruling")
                self._gate("validate", ruling)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                self._move(ruling, "validated", "lead_approve", who, "expert lead approved")
            elif key == ("disputed", "lead", "return"):
                self._as_lead(ruling, who)
                self._need_reason(reason)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                self._move(ruling, "draft", "lead_return", who, reason)
            elif key in (("validated", "author", "expedite"), ("validated", "validator", "expedite")):
                self._mark_expedite(ruling, who, request_id, capacity, reason)
            else:
                raise Refused("illegal_decision", f"{capacity} {decision} in state {ruling.state}")
        return self.get(ruling_id)

    def _mark_expedite(self, ruling, who, request_id, capacity, reason):
        expected = ruling.author if capacity == "author" else self._validator_of(ruling)
        if who.person != expected:
            raise Refused("role", f"only the ruling's {capacity} marks it expedited")
        self._sign(ruling, who, request_id, capacity, "expedite", reason)
        marked = {
            s.capacity
            for s in self.get(ruling.id).signatures
            if s.decision == "expedite" and s.subject_id == ruling.subject_id
            and s.epoch == ruling.epoch
        }
        if marked == {"author", "validator"}:
            self._gate("expedite", ruling)
            self._move(ruling, "expedited", "expedite", who, "author and validator marked it")

    # -- shipping ----------------------------------------------------------

    def build_release_candidate(self, profile: str, period: str, *, actor: str) -> ReleaseCandidate:
        """Include every validated ruling whose release evidence passes; list the rest."""
        if not _PERIOD.fullmatch(period):
            raise Refused("period", "period must be an ISO week like 2026-W44")
        with self._tx():
            who = self._resolve(actor, profile)
            if not who.has("platform", "engineer"):
                raise Refused("role", "release candidates are built by the platform or engineering")
            included, skipped = [], []
            for ruling in self.rulings(profile):
                if ruling.state == "disputed":
                    skipped.append((ruling.id, "open dispute"))
                elif ruling.state == "validated":
                    result = self._gates.evaluate("release", self._manifest(ruling))
                    if result.passed:
                        self._move(ruling, "in_release_candidate", "build", who,
                                   f"included in eitl/{profile}/{period}")
                        included.append(ruling.id)
                    else:
                        skipped.append((ruling.id, f"release gate {result.decision}"))
            rc = ReleaseCandidate(
                new_id("rc"), f"eitl/{profile}/{period}", tuple(included), tuple(skipped)
            )
            self._db.execute(
                "INSERT INTO releases VALUES (?, ?, ?, ?, ?)",
                (rc.id, profile, period, json.dumps(
                    {"branch": rc.branch, "included": included, "skipped": skipped}
                ), self._now()),
            )
        return rc

    def roll_cutoff(self, profile: str, *, actor: str) -> list[str]:
        """Validated rulings left unbuilt at the cutoff roll to the next period."""
        with self._tx():
            who = self._resolve(actor, profile)
            if not who.has("platform", "engineer"):
                raise Refused("role", "the cutoff is run by the platform or engineering")
            rolled = []
            for ruling in self.rulings(profile, "validated"):
                self._move(ruling, "validated", "roll", who,
                           "cutoff passed unbuilt; dry runs marked for rebase")
                rolled.append(ruling.id)
        return rolled

    def drop(self, ruling_id: str, *, actor: str, reason: str) -> Ruling:
        with self._tx():
            ruling = self.get(ruling_id)
            who = self._resolve(actor, ruling.profile["name"])
            if not who.has("engineer"):
                raise Refused("role", "only engineering drops a ruling from a candidate")
            self._need_reason(reason)
            self._move(ruling, "draft", "drop", who, reason)
        return self.get(ruling_id)

    def merge(self, ruling_id: str, *, actor: str) -> Ruling:
        with self._tx():
            ruling = self.get(ruling_id)
            who = self._resolve(actor, ruling.profile["name"])
            if not who.has("engineer"):
                raise Refused("role", "only engineering merges a release candidate")
            self._require("merge", ruling.state, "merged")
            self._gate("merge", ruling)
            self._ship(ruling, who, "merge", "engineering merged the candidate")
        return self.get(ruling_id)

    def complete_expedited(self, ruling_id: str, *, actor: str) -> Ruling:
        """The drained deploy finished. The evidence gate is checked again first."""
        with self._tx():
            ruling = self.get(ruling_id)
            who = self._resolve(actor, ruling.profile["name"])
            if not who.has("platform", "engineer"):
                raise Refused("role", "deploys are recorded by the platform or engineering")
            self._require("deploy", ruling.state, "merged")
            result = self._gates.evaluate("expedite", self._manifest(ruling))
            if result.passed:
                self._ship(ruling, who, "deploy", "drained deploy completed")
            else:
                self._move(ruling, "validated", "expedite_gate_failed", who,
                           f"evidence gate {result.decision}: " + "; ".join(result.reasons))
        return self.get(ruling_id)

    def revert(self, ruling_id: str, *, actor: str, reason: str) -> Ruling:
        with self._tx():
            ruling = self.get(ruling_id)
            who = self._resolve(actor, ruling.profile["name"])
            if not who.has("engineer", "expert_lead"):
                raise Refused("role", "reverts are made by engineering or the expert lead")
            self._need_reason(reason)
            self._move(ruling, "reverted", "revert", who, reason)
        return self.get(ruling_id)

    def _ship(self, ruling, who, kind, reason):
        replaced = ruling.content.get("supersedes")
        if replaced:
            old = self.get(replaced)
            if old.profile["name"] != ruling.profile["name"] or old.state != "merged":
                raise Refused("supersedes", "a ruling can only supersede a merged ruling in its profile")
            self._move(old, "superseded", "supersede", who, f"replaced by {ruling.id}")
        self._move(ruling, "merged", kind, who, reason)

    # -- internals ---------------------------------------------------------

    def _now(self) -> str:
        return timestamp(self._clock())

    def _resolve(self, actor: str, profile: str) -> Identity:
        try:
            return self._identities.resolve(actor, profile)
        except UnknownIdentity:
            raise Refused("identity", "unknown identity") from None

    def _profile(self, ref: dict) -> Profile:
        (document,) = self._db.execute(
            "SELECT document FROM profiles WHERE name = ? AND version = ?",
            (ref["name"], ref["version"]),
        ).fetchone()
        return Profile.from_document(json.loads(document))

    def _checked(self, content: dict) -> dict:
        if errors := shape_errors(content):
            raise Refused("schema", "; ".join(errors))
        return normalise(content)

    def _manifest(self, ruling: Ruling) -> dict:
        """The one approval subject: shown to signers, signed, and given to every gate.

        The stored manifest bytes must be exactly the canonical manifest of the
        current version, and the subject id their hash; any divergence refuses.
        """
        row = self._db.execute(
            "SELECT manifest FROM subjects WHERE subject_id = ?", (ruling.subject_id,)
        ).fetchone()
        expected = canonical_json(subject_manifest(
            ruling.id, ruling.version, ruling.author, ruling.profile, ruling.content)).decode()
        if row is None or row[0] != expected or digest_bytes(row[0].encode()) != ruling.subject_id:
            raise Refused("corrupt_register",
                          f"{ruling.id} v{ruling.version} does not match its subject")
        return json.loads(row[0])

    def _put_version(self, ruling_id, version, author, profile, content) -> str:
        manifest = subject_manifest(ruling_id, version, author, profile, content)
        subject_id = digest(manifest)
        self._db.execute(
            "INSERT INTO subjects VALUES (?, ?)", (subject_id, canonical_json(manifest).decode())
        )
        self._db.execute(
            "INSERT INTO versions VALUES (?, ?, ?, ?, ?, ?)",
            (ruling_id, version, author, canonical_json(content).decode(), subject_id, self._now()),
        )
        return subject_id

    def _require(self, kind, from_state, to_state):
        if (from_state, to_state) not in COMMAND_EDGES[kind]:
            raise Refused("illegal_transition", f"{kind} cannot move {from_state} -> {to_state}")
        try:
            self.lifecycle.require(from_state, to_state)
        except lifecycle_module.IllegalTransition as exc:
            raise Refused("illegal_transition", str(exc)) from None

    def _move(self, ruling, to_state, kind, who, reason):
        self._require(kind, ruling.state, to_state)
        self._db.execute(
            "INSERT INTO transitions (ruling_id, from_state, to_state, kind, actor, reason, "
            "subject_id, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (ruling.id, ruling.state, to_state, kind, who.person, reason,
             ruling.subject_id, self._now()),
        )

    def _signing(self, ruling_id, subject_id, actor, request_id):
        ruling = self.get(ruling_id)
        who = self._resolve(actor, ruling.profile["name"])
        if not isinstance(request_id, str) or not request_id:
            raise Refused("request_id", "a request id is required")
        if self._db.execute(
            "SELECT 1 FROM signatures WHERE request_id = ?", (request_id,)
        ).fetchone():
            raise Refused("replayed_request", "this approval request was already used")
        if subject_id != ruling.subject_id:
            raise StaleSubject("the subject changed since it was viewed; review it again")
        return ruling, who

    def _sign(self, ruling, who, request_id, capacity, decision, reason):
        self._db.execute(
            "INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, "
            "capacity, decision, reason, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (new_id("sig"), request_id, ruling.id, ruling.subject_id, ruling.epoch, who.person,
             json.dumps(sorted(who.roles)), capacity, decision, reason, self._now()),
        )

    def _as_validator(self, ruling, who):
        if ruling.state != "proposed":
            raise Refused("illegal_decision", f"validators act on proposed rulings, not {ruling.state}")
        if not who.has(*EXPERTS):
            raise Refused("role", "only experts in this profile validate")
        if who.person == ruling.author:
            raise Refused("self_validation", "the author cannot validate their own ruling")

    def _as_lead(self, ruling, who):
        if not who.has("expert_lead"):
            raise Refused("role", "only the expert lead settles disputes")

    def _validator_of(self, ruling) -> str | None:
        for s in reversed(ruling.signatures):
            if s.decision == "approve" and s.capacity in ("validator", "lead") \
                    and s.subject_id == ruling.subject_id:
                return s.signer
        return None

    def _ends_last_round(self, ruling) -> bool:
        """Would one more disagreement, counted with the earlier ones, use up the rounds?"""
        earlier = 0
        for t in reversed(ruling.history):
            if t.kind in _AGREEMENTS:
                break
            earlier += t.kind in _ROUND_ENDS
        return earlier + 1 >= ROUND_LIMIT

    def _gate(self, gate, ruling):
        result = self._gates.evaluate(gate, self._manifest(ruling))
        if not result.passed:
            raise Refused("gate", f"{gate} gate {result.decision}: " + "; ".join(result.reasons))

    @staticmethod
    def _need_reason(reason):
        if not isinstance(reason, str) or not reason.strip():
            raise Refused("reason", "a reason is required")
