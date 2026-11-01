"""Shared pieces for the Temporal tests: pinned servers, fake receivers, a worker."""

import asyncio
import importlib.util
import json
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from temporalio.client import Client
from temporalio.testing import WorkflowEnvironment
from temporalio.worker import Worker

from eitl.canonical import digest
from eitl.durable import DATA_CONVERTER, IDENTITY
from eitl.durable.activities import Activities
from eitl.durable.worker import WORKFLOWS, reconcile, sweep_forever
from eitl.register import open_ledger
from eitl.effects import NAME, TargetRefused
from durable_probe import EffectProbe
from history_scan import readable  # noqa: F401 - re-exported for the history tests

ROOT = Path(__file__).resolve().parents[3]
_spec = importlib.util.spec_from_file_location("temporal_servers", ROOT / "scripts/temporal_servers.py")
servers = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(servers)


def server_path(name: str) -> str:
    try:
        return str(servers.verified(name))
    except (FileNotFoundError, RuntimeError) as exc:
        pytest.fail(f"{exc}. The Temporal tiers need the pinned servers: "
                    "uv run python -I scripts/temporal_servers.py", pytrace=False)


def local_env():
    return WorkflowEnvironment.start_local(
        dev_server_existing_path=server_path(servers.DEV_SERVER), ui=False,
        dev_server_log_level="error", data_converter=DATA_CONVERTER, identity=IDENTITY)


def time_skipping_env():
    return WorkflowEnvironment.start_time_skipping(
        test_server_existing_path=server_path(servers.TEST_SERVER), data_converter=DATA_CONVERTER,
        identity=IDENTITY)


@asynccontextmanager
async def running(client: Client, activities: Activities, *, queue: str, register_path=None,
                  sweep_every: float | None = None, max_concurrent: int = 8, plugin=None):
    """A worker on its own task queue, with the supervised sweep alongside it when
    asked. A sweep that gave up fails the test."""
    from concurrent.futures import ThreadPoolExecutor
    sweeping = None
    if sweep_every:
        await reconcile(client, register_path, plugin)
        sweeping = asyncio.create_task(sweep_forever(client, register_path, plugin, every=sweep_every))
    try:
        async with Worker(client, task_queue=queue, workflows=[*WORKFLOWS, EffectProbe],
                          activities=activities.all(),
                          activity_executor=ThreadPoolExecutor(max_workers=max_concurrent),
                          max_concurrent_activities=max_concurrent, identity=IDENTITY):
            yield
    finally:
        if sweeping:
            if sweeping.done():
                sweeping.result()  # raises what stopped it
            sweeping.cancel()


async def start_probe(client: Client, register_path, probe, *, workflow_id: str, queue: str):
    """Start EffectProbe the way start_approval_run starts a request: sweep, reserve, start."""
    await reconcile(client, register_path)
    ledger = open_ledger(register_path)
    try:
        ledger.reserve(probe.scope, workflow_id)
    finally:
        ledger.close()
    return await client.start_workflow("EffectProbe", probe, id=workflow_id, task_queue=queue)


class Receiver:
    """A target's receiving end, in its own SQLite file, so a separate process can
    count executions. With receipts, it remembers each key's first result: the
    receipt check and the execution commit in one transaction, and a unique key
    refuses a second execution whoever races.

    A credential per key (issued at the first call, expiring after `lease`)
    fences late senders: once expired, the receiver refuses, so its expiry is
    proof that the old sender's authority ended.
    """

    request_fields = {"amount": int, "account": NAME}
    result_fields = {"ref": r"pay-[0-9a-f]{12}"}

    def __init__(self, path, *, receipts: bool, name: str = "fake.payments",
                 lease: timedelta = timedelta(minutes=10)):
        self.path, self.receipts, self.name, self.lease = str(path), receipts, name, lease
        self.gate = threading.Event()  # set: paused senders may go on
        self.reached = threading.Event()  # a paused sender is waiting
        self.paused = 0  # how many first calls wait for the gate
        self.waiting = 0  # paused calls still waiting right now
        self.lost = 0  # how many first calls lose their response after committing
        self.hang_after_commit = False
        self.calls = 0
        self._lock = threading.Lock()
        db = self._db()
        db.execute("CREATE TABLE IF NOT EXISTS executions (seq INTEGER PRIMARY KEY, key TEXT, "
                   "request TEXT, result TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS credentials (key TEXT PRIMARY KEY, expires TEXT)")
        if receipts:
            db.execute("CREATE UNIQUE INDEX IF NOT EXISTS one_execution_per_key ON executions (key)")
        db.close()

    def _db(self):
        return sqlite3.connect(self.path, isolation_level=None, timeout=30)

    def perform(self, key, request, register):
        db = self._db()
        try:
            db.execute("INSERT OR IGNORE INTO credentials VALUES (?, ?)",
                       (key, (datetime.now(UTC) + self.lease).isoformat()))
            with self._lock:
                call, self.calls = self.calls, self.calls + 1
            if call < self.paused:  # a paused sender, about to make its outbound call
                with self._lock:
                    self.waiting += 1
                self.reached.set()
                try:
                    self.gate.wait()
                finally:
                    with self._lock:
                        self.waiting -= 1
            (expires,) = db.execute("SELECT expires FROM credentials WHERE key = ?", (key,)).fetchone()
            if expires < datetime.now(UTC).isoformat():
                raise TargetRefused("refused")  # the credential expired: the receiver fences it
            result = {"ref": f"pay-{digest(request)[7:19]}"}
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute("SELECT result FROM executions WHERE key = ?", (key,)).fetchone()
                if row and self.receipts:
                    db.execute("COMMIT")
                    return json.loads(row[0]), []
                db.execute("INSERT INTO executions (key, request, result) VALUES (?, ?, ?)",
                           (key, json.dumps(request), json.dumps(result)))
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
            if call < self.lost:
                raise ConnectionResetError("the response was lost")
            if self.hang_after_commit:
                self.reached.set()
                while True:  # the completion report never comes back
                    time.sleep(0.05)
                    if not self.hang_after_commit:
                        break
            return result, []
        finally:
            db.close()

    def executions(self, key=None) -> int:
        db = self._db()
        try:
            sql, args = ("SELECT count(*) FROM executions WHERE key = ?", (key,)) if key else (
                "SELECT count(*) FROM executions", ())
            return db.execute(sql, args).fetchone()[0]
        finally:
            db.close()

    def read_back(self, key):
        db = self._db()
        try:
            row = db.execute("SELECT result FROM executions WHERE key = ?", (key,)).fetchone()
        finally:
            db.close()
        return ("performed", json.loads(row[0])) if row else ("absent", None)

    def authority_ended(self, key):
        db = self._db()
        try:
            row = db.execute("SELECT expires FROM credentials WHERE key = ?", (key,)).fetchone()
        finally:
            db.close()
        if row and row[0] < datetime.now(UTC).isoformat():
            return f"credential for {key} expired at {row[0]}"
        return None


HISTORIES = Path(__file__).resolve().parent / "histories"


async def keep_history(handle, name: str) -> str:
    """The full history, readable for scanning; written to the replay corpus when
    asked to record."""
    import os
    text = (await handle.fetch_history()).to_json()
    if os.environ.get("EITL_RECORD_HISTORIES"):
        HISTORIES.mkdir(exist_ok=True)
        (HISTORIES / f"{name}.json").write_text(json.dumps(
            {"workflow_id": handle.id, "history": json.loads(text)}, indent=1, sort_keys=True))
    return readable(text)
