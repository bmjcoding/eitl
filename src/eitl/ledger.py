"""The effect ledger and command receipts, stored in the register.

Every external effect has a key that never changes for its logical occurrence,
an immutable intent (kind, target, request digest, guarantee), and insert-only
events:

    started -> succeeded | failed | unknown;  unknown -> resolved
    unknown -> contained -> resolved  (planned attempts only, decision 41)
    not_dispatched (an intent the receiver's own receipt proves never ran)

The order is enforced by a trigger in the register file, so it holds for any
connection. A started effect with no outcome is unsettled; so is an unknown one
until it resolves, and so is an intent that hasn't started. Unsettled effects
block the evidence they stand behind and any successor request in their scope.

One exception for successors only: a `contained` attempt is an unknown one whose
receiver showed that its claim was exactly the request recorded before dispatch
and that the request granted no egress (no allowlist, no model route), so it
could not have changed anything outside its sandbox. It stays unsettled (it
never counts, and the evidence it stands behind stays undecided), but it no
longer blocks successor requests or holds its request's scope. A late result
still resolves it.

An `unknown` resolves only two ways: `performed` (a matching late result, or a
read-back showing the effect) or `refused` (the receiver's final no), or
`not_performed`, which needs proof that the old sender's authority ended plus a
negative read-back. A person saying "nothing happened" is not a resolution.

Command receipts make register commands from workflows exactly-once: the
request digest, the change and its result commit in one transaction; the same
request returns the stored result and a changed one is refused.
"""

import json
import sqlite3
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime

from .canonical import canonical_json, digest
from .ids import timestamp, utc_now

GUARANTEES = ("exactly_once", "at_most_once")
SETTLED = ("succeeded", "failed", "not_dispatched", "resolved")
RESOLUTIONS = ("performed", "refused", "not_performed")

_LAST = "(SELECT event FROM effect_events WHERE key = NEW.key ORDER BY seq DESC LIMIT 1)"
SCHEMA = (
    """CREATE TABLE effects (
         key TEXT PRIMARY KEY, scope TEXT NOT NULL, workflow_id TEXT NOT NULL,
         occurrence TEXT NOT NULL, parent TEXT REFERENCES effects (key), kind TEXT NOT NULL,
         target TEXT NOT NULL, request_digest TEXT NOT NULL,
         guarantee TEXT NOT NULL CHECK (guarantee IN ('exactly_once', 'at_most_once')),
         deadline TEXT, at TEXT NOT NULL, request TEXT) WITHOUT ROWID""",
    """CREATE TABLE effect_events (
         seq INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL REFERENCES effects (key),
         event TEXT NOT NULL, code TEXT NOT NULL, result_ref TEXT, at TEXT NOT NULL)""",
    """CREATE TABLE receipts (
         request_id TEXT PRIMARY KEY, command TEXT NOT NULL, request_digest TEXT NOT NULL,
         result TEXT NOT NULL, at TEXT NOT NULL) WITHOUT ROWID""",
    # One logical request holds a scope at a time: reserved before its workflow
    # starts (with what it takes to start it, so a lost start is retried under the
    # same id), released once it was seen closed with every effect settled.
    """CREATE TABLE reservations (
         workflow_id TEXT NOT NULL, event TEXT NOT NULL CHECK (event IN ('reserved', 'released')),
         scope TEXT NOT NULL, start TEXT, at TEXT NOT NULL,
         PRIMARY KEY (workflow_id, event)) WITHOUT ROWID""",
    "CREATE INDEX effect_events_by_key ON effect_events (key, seq)",
    "CREATE INDEX effects_by_scope ON effects (scope, workflow_id)",
    "CREATE INDEX reservations_by_scope ON reservations (scope, event)",
    # A scope has at most one unreleased reservation, whoever writes; a release
    # follows its own reservation, in the same scope.
    """CREATE TRIGGER reservations_hold_one_request_per_scope BEFORE INSERT ON reservations
        WHEN (NEW.event = 'reserved' AND EXISTS (
               SELECT 1 FROM reservations r WHERE r.scope = NEW.scope AND r.event = 'reserved'
               AND r.workflow_id <> NEW.workflow_id AND NOT EXISTS (
                 SELECT 1 FROM reservations x WHERE x.workflow_id = r.workflow_id
                 AND x.event = 'released')))
          OR (NEW.event = 'released' AND NOT EXISTS (
               SELECT 1 FROM reservations r WHERE r.workflow_id = NEW.workflow_id
               AND r.event = 'reserved' AND r.scope = NEW.scope))
        BEGIN SELECT RAISE(ABORT, 'one request holds a scope at a time'); END""",
    # Events follow the effect lifecycle, whoever writes them.
    f"""CREATE TRIGGER effect_events_follow_lifecycle BEFORE INSERT ON effect_events
        WHEN NOT EXISTS (SELECT 1 FROM effects WHERE key = NEW.key) OR NOT (
             (NEW.event IN ('started', 'not_dispatched') AND {_LAST} IS NULL)
          OR (NEW.event IN ('succeeded', 'failed', 'unknown') AND {_LAST} = 'started')
          OR (NEW.event = 'contained' AND {_LAST} = 'unknown' AND NEW.result_ref IS NOT NULL
              AND (SELECT kind FROM effects WHERE key = NEW.key) = 'attempt'
              AND (SELECT parent FROM effects WHERE key = NEW.key) IS NOT NULL)
          OR (NEW.event = 'resolved' AND {_LAST} IN ('unknown', 'contained')
              AND NEW.code IN ('performed', 'refused', 'not_performed')
              AND (NEW.code <> 'not_performed' OR NEW.result_ref IS NOT NULL)))
        BEGIN SELECT RAISE(ABORT, 'effect events follow the effect lifecycle'); END""",
)
KEYS = {
    "effects": [("key",)],
    "effect_events": [("seq",)],
    "receipts": [("request_id",)],
    "reservations": [("workflow_id", "event")],
}


class LedgerRefused(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Claim:
    """What the caller may do with a key: dispatch, return a known outcome, or stop."""

    dispatch: bool
    last: str | None  # the latest event before this claim
    code: str = ""
    result_ref: str | None = None


@dataclass(frozen=True)
class Effect:
    key: str
    scope: str
    workflow_id: str
    occurrence: str
    parent: str | None
    kind: str
    target: str
    request_digest: str
    guarantee: str
    deadline: str | None
    request: dict | None
    events: tuple[tuple[str, str, str | None], ...]  # (event, code, result_ref)

    @property
    def state(self) -> str | None:
        """The latest event, or None for an intent that hasn't started."""
        return self.events[-1][0] if self.events else None

    @property
    def settled(self) -> bool:
        return self.state in SETTLED

    @property
    def blocks(self) -> bool:
        """Whether it holds back successor work: anything unsettled, except an
        unknown attempt shown contained (decision 41)."""
        return not self.settled and self.state != "contained"


class Ledger:
    def __init__(self, db: sqlite3.Connection, clock: Callable[[], datetime] = utc_now):
        self._db = db
        self._clock = clock

    def close(self):
        self._db.close()

    @contextmanager
    def _tx(self):
        if self._db.in_transaction:  # part of a register command's transaction
            yield
            return
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def _now(self) -> str:
        return timestamp(self._clock())

    def _event(self, key, event, code="", result_ref=None):
        self._db.execute(
            "INSERT INTO effect_events (key, event, code, result_ref, at) VALUES (?, ?, ?, ?, ?)",
            (key, event, code, result_ref, self._now()))

    def put_records(self, records: Iterable[dict]) -> None:
        """Content-addressed inserts: the same record twice is one row."""
        for rec in records:
            body = canonical_json(rec).decode()
            row = self._db.execute("SELECT body FROM records WHERE id = ?", (rec["id"],)).fetchone()
            if row is None:
                self._db.execute("INSERT INTO records (id, kind, body) VALUES (?, ?, ?)",
                                 (rec["id"], rec["kind"], body))
            elif row[0] != body:
                raise LedgerRefused("corrupt_record", f"{rec['id']} differs from its stored bytes")

    # -- commands with receipts -------------------------------------------------

    def command(self, request_id: str, command: str, request, change: Callable[[], object]):
        """Run `change` once per request id, with its receipt, in one transaction."""
        request_digest = digest({"command": command, "request": request})
        with self._tx():
            row = self._db.execute(
                "SELECT request_digest, result FROM receipts WHERE request_id = ?", (request_id,)
            ).fetchone()
            if row:
                if row[0] != request_digest:
                    raise LedgerRefused("changed_request", "this request id was used for another request")
                return json.loads(row[1])
            result = change()
            self._db.execute("INSERT INTO receipts VALUES (?, ?, ?, ?, ?)", (
                request_id, command, request_digest, canonical_json(result).decode(), self._now()))
            return result

    def receipt(self, request_id: str):
        """A command's stored result, or None if it never ran."""
        row = self._db.execute("SELECT result FROM receipts WHERE request_id = ?", (request_id,)).fetchone()
        return json.loads(row[0]) if row else None

    # -- the effect primitives ---------------------------------------------------

    def claim(self, key: str, *, scope: str, workflow_id: str, occurrence: str, kind: str,
              target: str, request_digest: str, receipts: bool, deadline: str | None,
              admitted: bool = False, request: dict | None = None) -> Claim:
        """One transaction: compare the intent, then dispatch, return, or stop.

        A changed request under a known key is refused and the original is
        untouched. A started effect is re-dispatched only to a receiver that
        keeps receipts; otherwise it becomes unknown and nothing is dispatched.
        With `admitted`, nothing is dispatched unless the workflow holds its
        scope's reservation and no other request's effect there is unsettled.
        `request`, an allowlisted DTO, is kept so a receipt-keeping receiver can be
        asked again under the same key.
        """
        guarantee = GUARANTEES[0] if receipts else GUARANTEES[1]
        with self._tx():
            row = self._db.execute(
                "SELECT kind, target, request_digest, guarantee FROM effects WHERE key = ?", (key,)
            ).fetchone()
            if row is None:
                self._db.execute(
                    "INSERT INTO effects VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)",
                    (key, scope, workflow_id, occurrence, kind, target, request_digest, guarantee,
                     deadline, self._now(), canonical_json(request).decode() if request else None))
            elif row != (kind, target, request_digest, guarantee):
                raise LedgerRefused("changed_request", "this key was used for another request")
            last = self._last(key)
            if admitted and (last is None or (last[0] == "started" and receipts)):
                self._require_admitted(scope, workflow_id)
            if last is None:
                self._event(key, "started")
                return Claim(True, None)
            event, code, result_ref = last
            if event == "started" and receipts:
                return Claim(True, event)
            if event == "started":
                self._event(key, "unknown", "started; outcome not recorded")
                return Claim(False, "unknown")
            return Claim(False, event, code, result_ref)

    def finish(self, key: str, event: str, *, code: str = "", result_ref: str | None = None,
               records: Iterable[dict] = ()) -> str:
        """Record an outcome. After `unknown`, a real outcome appends `resolved`
        instead; it never rewrites anything. Returns the event written (or the
        settled state already there)."""
        if event not in ("succeeded", "failed"):
            raise ValueError(event)
        with self._tx():
            self.put_records(records)
            last = self._last(key)
            state = last[0] if last else None
            if state == "started":
                self._event(key, event, code, result_ref)
                return event
            if state in ("unknown", "contained"):
                self._event(key, "resolved", "performed" if event == "succeeded" else "refused",
                            result_ref)
                return "resolved"
            if state in SETTLED:
                return state
            raise LedgerRefused("not_started", f"{key} has no started event")

    def mark_unknown(self, key: str, reason: str) -> bool:
        """A started effect whose activity is no longer live. Idempotent."""
        with self._tx():
            last = self._last(key)
            if last and last[0] == "started":
                self._event(key, "unknown", reason)
                return True
            return False

    def resolve_not_performed(self, key: str, *, authority_ended: str, read_back: str) -> None:
        """`authority_ended` is the reference the ledger keeps: the caller binds it
        to the effect's target, key and request digest."""
        """Only with proof that the old sender can no longer act, and a negative
        read-back after that. The caller (the target adapter) supplies both."""
        if not authority_ended or read_back != "absent":
            raise LedgerRefused("not_proven", "absence alone is not proof the effect never ran")
        with self._tx():
            last = self._last(key)
            if not last or last[0] != "unknown":
                raise LedgerRefused("not_unknown", f"{key} is not unknown")
            self._event(key, "resolved", "not_performed", authority_ended)

    # -- child intents (one per planned attempt) --------------------------------

    def intend(self, parent: str, children: dict[str, str], *, kind: str, target: str) -> None:
        """Pre-register child intents {key: occurrence} under a started parent."""
        with self._tx():
            row = self._db.execute(
                "SELECT scope, workflow_id, guarantee FROM effects WHERE key = ?", (parent,)).fetchone()
            if row is None:
                raise LedgerRefused("unknown_parent", parent)
            for key, occurrence in sorted(children.items()):
                if self._db.execute("SELECT 1 FROM effects WHERE key = ?", (key,)).fetchone():
                    continue
                self._db.execute(
                    "INSERT INTO effects VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'exactly_once', NULL, ?, NULL)",
                    (key, row[0], row[1], occurrence, parent, kind, target, digest(occurrence),
                     self._now()))

    def reconcile_child(self, key: str, receipt: str, evidence: str | None = None) -> None:
        """Bring a child intent up to date with the receiver's attempt receipt:
        'pending', 'started' (claimed, no result), 'done', 'unknown',
        'contained' (unknown, with `evidence`: its claim was the recorded request,
        with no egress), 'late' (unknown, then a result) or 'never_dispatched'.
        Moves forward only."""
        with self._tx():
            state = (self._last(key) or (None,))[0]
            if receipt == "never_dispatched" and state is None:
                self._event(key, "not_dispatched", receipt)
                return
            if receipt in ("started", "done", "unknown", "contained", "late") and state is None:
                self._event(key, "started")
                state = "started"
            if state == "started" and receipt == "done":
                self._event(key, "succeeded", "attempt receipt")
                return
            if state == "started" and receipt in ("unknown", "contained", "late"):
                self._event(key, "unknown", "claimed by the receiver; no result receipt")
                state = "unknown"
            if state == "unknown" and receipt == "contained" and evidence:
                self._event(key, "contained", "a matching claim with no egress", evidence)
            elif state in ("unknown", "contained") and receipt in ("done", "late"):
                self._event(key, "resolved", "performed")

    # -- reads -------------------------------------------------------------------

    def _last(self, key):
        return self._db.execute(
            "SELECT event, code, result_ref FROM effect_events WHERE key = ? ORDER BY seq DESC LIMIT 1",
            (key,)).fetchone()

    def effect(self, key: str) -> Effect | None:
        row = self._db.execute(
            "SELECT key, scope, workflow_id, occurrence, parent, kind, target, request_digest, "
            "guarantee, deadline, request FROM effects WHERE key = ?", (key,)).fetchone()
        if row is None:
            return None
        row = (*row[:-1], json.loads(row[-1]) if row[-1] else None)
        events = tuple(self._db.execute(
            "SELECT event, code, result_ref FROM effect_events WHERE key = ? ORDER BY seq", (key,)))
        return Effect(*row, events)

    def effects(self, *, scope: str | None = None, workflow_id: str | None = None) -> list[Effect]:
        sql, args = "SELECT key FROM effects WHERE 1 = 1", []
        if scope is not None:
            sql, args = sql + " AND scope = ?", [*args, scope]
        if workflow_id is not None:
            sql, args = sql + " AND workflow_id = ?", [*args, workflow_id]
        return [self.effect(k) for (k,) in self._db.execute(sql + " ORDER BY at, key", args)]

    def unsettled(self, **where) -> list[Effect]:
        return [e for e in self.effects(**where) if not e.settled]

    def admit(self, scope: str, workflow_id: str) -> None:
        """Refused while any other request's effect in the scope is an unstarted
        intent, started, or unknown."""
        blocking = [e for e in self.effects(scope=scope) if e.blocks and e.workflow_id != workflow_id]
        if blocking:
            raise LedgerRefused("predecessor_unsettled",
                                f"{len(blocking)} predecessor effect(s) in {scope} are not settled")

    # -- reservations: one logical request holds a scope at a time ------------------

    def reserve(self, scope: str, workflow_id: str, start: dict | None = None) -> None:
        """Reserve the scope for this request before its workflow starts, keeping
        `start` (workflow, task queue, request) so the start can be retried under
        the same id. The same request attaches; a request that already ran and was
        released is refused; another is refused while one is reserved or anything
        is unsettled."""
        with self._tx():
            if self._reservation(workflow_id, "released"):
                raise LedgerRefused("already_ran", "this request ran and was released")
            held = self._reservation(workflow_id, "reserved")
            if held and held != scope:
                raise LedgerRefused("scope_reserved", "this request holds another scope")
            self.admit(scope, workflow_id)
            if held:
                return
            try:
                self._db.execute(
                    "INSERT INTO reservations VALUES (?, 'reserved', ?, ?, ?)",
                    (workflow_id, scope, canonical_json(start).decode() if start else None, self._now()))
            except sqlite3.IntegrityError:
                raise LedgerRefused("scope_reserved", f"another request holds {scope}") from None

    def release(self, workflow_id: str) -> bool:
        """Release a closed request's reservation once every one of its effects has
        settled. The caller (the reconcile sweep) must have seen the execution
        closed; a workflow that can't be found is not closed (its start may still
        be on its way)."""
        with self._tx():
            scope = self._reservation(workflow_id, "reserved")
            if not scope or self._reservation(workflow_id, "released"):
                return False
            if any(e.blocks for e in self.effects(workflow_id=workflow_id)):
                return False
            self._db.execute("INSERT INTO reservations VALUES (?, 'released', ?, NULL, ?)",
                             (workflow_id, scope, self._now()))
            return True

    def release_settled(self, workflow_id: str, idle_before: str) -> bool:
        """Release a request that runs outside Temporal: once every one of its
        effects has settled, or, if it has none, once it was reserved before
        `idle_before` (its sender never claimed anything)."""
        with self._tx():
            if not self.effects(workflow_id=workflow_id):
                row = self._db.execute("SELECT at FROM reservations WHERE workflow_id = ? AND event = 'reserved'",
                                       (workflow_id,)).fetchone()
                if row is None or row[0] >= idle_before:
                    return False
            return self.release(workflow_id)

    def reservation(self, workflow_id: str) -> str | None:
        """'reserved', 'released', or None if this request never reserved anything."""
        if self._reservation(workflow_id, "released"):
            return "released"
        return "reserved" if self._reservation(workflow_id, "reserved") else None

    def reserved(self) -> list[tuple[str, str]]:
        """(scope, workflow id) for every unreleased reservation."""
        return list(self._db.execute(
            "SELECT scope, workflow_id FROM reservations r WHERE event = 'reserved' AND NOT EXISTS "
            "(SELECT 1 FROM reservations x WHERE x.workflow_id = r.workflow_id AND x.event = 'released')"))

    def start_intent(self, workflow_id: str) -> dict | None:
        row = self._db.execute("SELECT start FROM reservations WHERE workflow_id = ? AND event = 'reserved'",
                               (workflow_id,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None

    def _reservation(self, workflow_id, event) -> str | None:
        row = self._db.execute("SELECT scope FROM reservations WHERE workflow_id = ? AND event = ?",
                               (workflow_id, event)).fetchone()
        return row[0] if row else None

    def _require_admitted(self, scope, workflow_id):
        if (self._reservation(workflow_id, "reserved") != scope
                or self._reservation(workflow_id, "released")):
            raise LedgerRefused("not_admitted", f"this request does not hold {scope}")
        try:
            self.admit(scope, workflow_id)
        except LedgerRefused:
            raise LedgerRefused("not_admitted", "a predecessor's effect is unsettled") from None

    # -- provenance --------------------------------------------------------------

    def submissions(self, operation_ids) -> dict[str, str]:
        """{operation id: the key of the effect that submitted it}, from recorded results."""
        found = {}
        for (key, ref) in self._db.execute(
                "SELECT e.key, v.result_ref FROM effects e JOIN effect_events v ON v.key = e.key "
                "WHERE e.target = 'plugin.submit_run' AND v.event IN ('succeeded', 'resolved') "
                "AND v.result_ref IS NOT NULL"):
            try:
                op = json.loads(ref).get("operation_id")
            except (ValueError, AttributeError):
                continue
            if op in operation_ids:
                found[op] = key
        return found

    def unsettled_under(self, keys) -> list[Effect]:
        """Unsettled effects among these keys and their planned children."""
        keys = set(keys)
        return [e for e in self.effects() if (e.key in keys or e.parent in keys) and not e.settled]
