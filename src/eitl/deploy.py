"""Drain-and-switch deploys: a local coordinator, and the platform's adapter to it.

The coordinator belongs to the target. It owns which build serves each profile:
- one deploy per profile at a time: a command holds the profile's exclusion from
  the moment it starts draining until it switches, through any failure of its
  caller; another command is refused meanwhile;
- a receipt per command: the same command and request return the original
  outcome (a retry that finds it still draining keeps waiting on it); the same
  command with a changed request is refused;
- it switches only after verifying zero work in flight: every worker it knows has
  reported after the drain began, recently, with nothing in flight. A stale or
  missing report keeps it waiting;
- a drain that times out blocks: it holds the exclusion and cancels nothing, and
  in-flight work finishes on the build it started on;
- every run it admits is stamped with the build and ruleset it started on; while
  a drain is under way no new run starts, and after the switch new runs start on
  the new build.

A rollback is the same command with the builds swapped.
"""

import sqlite3
import threading
import time
from collections.abc import Callable
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

from .canonical import digest
from .effects import DIGEST, NAME, TargetRefused
from .ids import new_id, timestamp, utc_now

SHA = r"[0-9a-f]{40}"
_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS builds (profile TEXT PRIMARY KEY, build TEXT NOT NULL,
         ruleset TEXT NOT NULL, holder TEXT)""",
    """CREATE TABLE IF NOT EXISTS commands (command TEXT PRIMARY KEY, profile TEXT NOT NULL,
         request_digest TEXT NOT NULL, status TEXT NOT NULL, drain_started TEXT NOT NULL,
         to_build TEXT NOT NULL, ruleset TEXT NOT NULL)""",
    "CREATE TABLE IF NOT EXISTS workers (worker TEXT PRIMARY KEY, profile TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS reports (worker TEXT PRIMARY KEY, at TEXT NOT NULL,
         in_flight INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS runs (run TEXT PRIMARY KEY, profile TEXT NOT NULL, worker TEXT NOT NULL,
         build TEXT NOT NULL, ruleset TEXT NOT NULL, open INTEGER NOT NULL)""",
)


class CoordinatorRefused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class LocalCoordinator:
    def __init__(self, path, *, clock=utc_now, fresh: timedelta = timedelta(seconds=5),
                 drain_timeout: timedelta = timedelta(seconds=30), poll_s: float = 0.02):
        self._path, self._local, self._opened, self._guard = path, threading.local(), [], threading.Lock()
        for statement in _SCHEMA:
            self._db.execute(statement)
        self._clock, self._fresh, self._timeout, self._poll = clock, fresh, drain_timeout, poll_s

    @property
    def _db(self) -> sqlite3.Connection:
        """Each calling thread gets its own connection, as separate processes would:
        concurrent callers wait on SQLite's lock; none shares a transaction."""
        db = getattr(self._local, "db", None)
        if db is None:
            db = sqlite3.connect(self._path, isolation_level=None, timeout=10, check_same_thread=False)
            self._local.db = db
            with self._guard:
                self._opened.append(db)
        return db

    def close(self):
        with self._guard:
            for db in self._opened:
                db.close()
            self._opened.clear()
        self._local = threading.local()

    @contextmanager
    def _tx(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def _now(self) -> str:
        return timestamp(self._clock())

    # -- the target's runtime ------------------------------------------------------

    def install(self, profile: str, build: str, ruleset: str) -> None:
        self._db.execute("INSERT INTO builds VALUES (?, ?, ?, NULL)", (profile, build, ruleset))

    def active(self, profile: str) -> dict:
        build, ruleset, holder = self._db.execute(
            "SELECT build, ruleset, holder FROM builds WHERE profile = ?", (profile,)).fetchone()
        return {"build": build, "ruleset": ruleset, "held_by": holder}

    def add_worker(self, profile: str, worker: str) -> None:
        self._db.execute("INSERT INTO workers VALUES (?, ?)", (worker, profile))

    def _worker(self, profile: str | None, worker: str) -> str:
        row = self._db.execute("SELECT profile FROM workers WHERE worker = ?", (worker,)).fetchone()
        if row is None or (profile is not None and row[0] != profile):
            raise CoordinatorRefused("unknown_worker")  # only known workers count toward zero
        return row[0]

    def report(self, worker: str) -> None:
        """A worker's heartbeat: how many of its runs are in flight. Counted,
        timestamped and published in one transaction, so no run can be admitted
        between the count and the moment it claims to describe."""
        with self._tx():
            self._worker(None, worker)
            (n,) = self._db.execute("SELECT count(*) FROM runs WHERE worker = ? AND open = 1",
                                    (worker,)).fetchone()
            self._db.execute("INSERT OR REPLACE INTO reports VALUES (?, ?, ?)", (worker, self._now(), n))

    def begin_run(self, profile: str, worker: str) -> dict:
        """Admit one run on a known worker of this profile, stamped with the build
        and ruleset it starts on."""
        with self._tx():
            self._worker(profile, worker)
            build, ruleset, holder = self._db.execute(
                "SELECT build, ruleset, holder FROM builds WHERE profile = ?", (profile,)).fetchone()
            if holder:
                raise CoordinatorRefused("draining")  # new work waits for the switch
            run = new_id("run")
            self._db.execute("INSERT INTO runs VALUES (?, ?, ?, ?, ?, 1)", (run, profile, worker, build, ruleset))
        return {"run": run, "build": build, "ruleset": ruleset}

    def end_run(self, run: str) -> dict:
        with self._tx():
            self._db.execute("UPDATE runs SET open = 0 WHERE run = ?", (run,))
        build, ruleset = self._db.execute("SELECT build, ruleset FROM runs WHERE run = ?", (run,)).fetchone()
        return {"run": run, "build": build, "ruleset": ruleset}

    # -- deploy commands -------------------------------------------------------------

    def deploy(self, command: str, request: dict, *, heartbeat: Callable[[], None] = lambda: None) -> dict:
        """Drain, verify zero in flight, switch. Returns {status, build}: 'switched',
        or 'blocked' when the drain timed out (still holding the profile)."""
        profile = request["profile"]
        with self._tx():
            row = self._db.execute("SELECT request_digest, status FROM commands WHERE command = ?",
                                   (command,)).fetchone()
            if row and row[0] != digest(request):
                raise CoordinatorRefused("changed_request")
            if not row:
                active = self._db.execute("SELECT build, holder FROM builds WHERE profile = ?",
                                          (profile,)).fetchone()
                if active is None or active[1] is not None:
                    raise CoordinatorRefused("busy")  # one deploy per profile at a time
                if active[0] != request["from_build"]:
                    raise CoordinatorRefused("stale_from")
                self._db.execute("INSERT INTO commands VALUES (?, ?, ?, 'draining', ?, ?, ?)", (
                    command, profile, digest(request), self._now(), request["to_build"], request["ruleset"]))
                self._db.execute("UPDATE builds SET holder = ? WHERE profile = ?", (command, profile))
        while True:
            status = self.receipt(command)
            if status["status"] != "draining":
                return status
            with self._tx():  # verified zero and the switch, with no admission in between
                if self._drained(command) and self._db.execute(
                        "UPDATE commands SET status = 'switched' WHERE command = ? AND status = 'draining'",
                        (command,)).rowcount:
                    self._db.execute("UPDATE builds SET build = ?, ruleset = ?, holder = NULL "
                                     "WHERE profile = ?", (request["to_build"], request["ruleset"], profile))
            if self.receipt(command)["status"] != "draining":
                continue
            if self._clock() - _parse(self._started(command)) > self._timeout:
                self._db.execute("UPDATE commands SET status = 'blocked' WHERE command = ? AND "
                                 "status = 'draining'", (command,))
                continue
            heartbeat()
            time.sleep(self._poll)

    def receipt(self, command: str, *, profile: str | None = None) -> dict | None:
        row = self._db.execute("SELECT status, to_build, profile FROM commands WHERE command = ?", (command,)).fetchone()
        if row and profile is not None and row[2] != profile:
            raise CoordinatorRefused("unknown_command")
        return {"status": row[0], "build": row[1]} if row else None

    def release_blocked(self, command: str) -> None:
        """An operator ends a blocked drain without switching: the old build stays."""
        with self._tx():
            if self._db.execute("UPDATE commands SET status = 'released' WHERE command = ? AND "
                                "status = 'blocked'", (command,)).rowcount:
                self._db.execute("UPDATE builds SET holder = NULL WHERE holder = ?", (command,))

    def _started(self, command) -> str:
        return self._db.execute("SELECT drain_started FROM commands WHERE command = ?", (command,)).fetchone()[0]

    def _drained(self, command) -> bool:
        """Verified zero: every known worker reported since the drain began, within
        the freshness window, with nothing in flight; and no run the coordinator
        admitted is still open, which is the authority the reports describe."""
        profile, started = self._db.execute("SELECT profile, drain_started FROM commands WHERE command = ?",
                                            (command,)).fetchone()
        fresh = timestamp(self._clock() - self._fresh)
        for at, in_flight in self._db.execute(
                "SELECT r.at, r.in_flight FROM workers w LEFT JOIN reports r ON r.worker = w.worker "
                "WHERE w.profile = ?", (profile,)).fetchall():
            if at is None or at < started or at < fresh or in_flight:
                return False
        return not self._db.execute("SELECT 1 FROM runs WHERE profile = ? AND open = 1", (profile,)).fetchone()


def _parse(stamp: str) -> datetime:
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


class CoordinatorDeploy:
    """The platform's side: a deploy command is an effect whose key is the command
    id. The coordinator keeps a receipt per command, so this is exactly once."""

    name = "coordinator.deploy"
    receipts = True
    request_fields = {"profile": NAME, "from_build": SHA, "to_build": SHA, "ruleset": DIGEST}
    result_fields = {"status": "switched|blocked|released", "build": SHA}

    def __init__(self, coordinator: LocalCoordinator, heartbeat: Callable[[], None] = lambda: None):
        self._coordinator, self._heartbeat = coordinator, heartbeat

    def perform(self, key, request, register):
        try:
            return self._coordinator.deploy(key, request, heartbeat=self._heartbeat), []
        except CoordinatorRefused as refused:
            raise TargetRefused("refused" if refused.code != "changed_request" else "changed_request") from None

    def read_back(self, key):
        found = self._coordinator.receipt(key)
        # A terminal receipt is positive evidence of what the command did: switched,
        # blocked, or blocked and then released by an operator (no switch).
        if found and found["status"] in ("switched", "blocked", "released"):
            return "performed", found
        return None, None  # still draining, or never seen: it can't tell

    def authority_ended(self, key):
        return None  # a command the coordinator hasn't seen may still arrive

