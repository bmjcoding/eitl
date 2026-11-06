"""Lost attempt results on an executor that keeps receipts (Blacksand's), and the
execution configuration every request is built from.

The plugin records an attempt's full run request before dispatching it. When
the answer is lost, the receipt is read back with exactly that request: the
dispatcher stores the original result; later, it is a late result appended to
an attempt that is already unknown and never counts. Recovery uses an explicit
receipt-only method, so it cannot dispatch even if a completed receipt disappears. An unknown attempt
whose claim is the recorded request, made with no egress, is contained
Containment means it never counts, but stops blocking successors.

The executor here drives the stand-in Blacksand CLI (tests/blacksand_fixtures);
its records are fixture data for the plumbing, not isolation evidence.
"""

import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from contextlib import asynccontextmanager, closing
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from eitl.blacksand import RUNTIME_IMAGE, BlacksandExecutor
from eitl.effects import perform
from eitl.evaluation import PluginCheck, PluginSubmit, store_patches
from eitl.execution import ExecutionConfig, ExecutionError, LocalExecutor, RunRequest
from eitl.ids import timestamp, utc_now
from eitl.ledger import LedgerRefused
from eitl.plugin import PluginRefused
from flow import IDENTITIES, LOCAL, TARGET, make_world
from refunds.plugin import (
    ATTEMPT_TIMEOUT_S,
    READBACK_BUDGET_S,
    STORE_VERSION,
    RefundsPlugin,
    attempt_lease,
)

FAKE = Path(__file__).resolve().parents[3] / "tests" / "blacksand_fixtures" / "fake_blacksand.py"
IMAGE = "registry.example/attempt-runtime@sha256:" + "a" * 64
# The fake runs commands on this host, so the attempt interpreter is this host's.
FAKE_EXECUTION = ExecutionConfig(interpreter=(sys.executable,), image=IMAGE)
# Past any attempt claim's lease on this executor (the request's timeout plus its runner allowance).
PAST_LEASE = attempt_lease(BlacksandExecutor, ATTEMPT_TIMEOUT_S) + timedelta(seconds=1)
ALLOW = ExecutionConfig(interpreter=(sys.executable,), image=IMAGE, allow=("api.example.com:443",))


class Lab:
    """A receipts root provisioned by the fake's `k8s setup`, its controls and logs."""

    def __init__(self, root: Path):
        self.dir = root
        self.receipts = root / "receipts"
        subprocess.run([sys.executable, "-I", "-B", str(FAKE), "k8s", "setup", f"--receipts={self.receipts}"],
                       check=True)

    def executor(self) -> BlacksandExecutor:
        return BlacksandExecutor([sys.executable, "-I", "-B", str(FAKE)], self.receipts, IMAGE)

    def control(self, **values):
        (self.dir / "control.json").write_text(json.dumps(values))

    def runs(self) -> list[list[str]]:
        """Every `k8s run` call, launched or answered from its receipt, each input
        staging path replaced by the digest of the file it named."""
        path = self.dir / "calls.jsonl"
        calls = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        return [[f"--input={a.split('=')[1]}={c['inputs'][a.split('=')[1]]}" if a.startswith("--input=") else a
                 for a in c["argv"]] for c in calls if c["argv"][:2] == ["k8s", "run"]]

    def launches(self) -> int:
        path = self.dir / "launches.jsonl"
        return len(path.read_text().splitlines()) if path.exists() else 0

    def receipt(self, key) -> Path:
        return self.receipts / hashlib.sha256(key.encode()).hexdigest()

    def release(self, key):
        """The paused runner resumes and publishes the record it held."""
        (self.receipt(key) / "record.held").rename(self.receipt(key) / "record.json")


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def submit(plugin, key="k1", cases=("case_001",)):
    check = plugin.check([], base_ref=plugin.describe()["source_ref"])
    assert check["passed"]
    return plugin.submit_run({"kind": "baseline", "check_evidence_id": check["id"],
                              "case_ids": list(cases), "repeats": 1}, idempotency_key=key)


def only_attempt(plugin, op) -> dict:
    (attempt,) = plugin.get_operation(op)["attempts"]
    return attempt


def run_key(op, case="case_001"):
    return f"{op}/{case}/0"


def lose_answers(executor, count=1):
    """The runner finishes (and publishes its record), but its next `count` answers
    to `k8s run` never reach the plugin."""
    real, lost = executor._call, {"n": 0}

    def call(cli, *args):
        exit_code, stdout = real(cli, *args)
        if "run" in cli and lost["n"] < count:
            lost["n"] += 1
            return None, b""
        return exit_code, stdout
    executor._call = call
    return lost


# -- F6: a lost answer, read back with the recorded request ------------------------

def test_a_lost_answer_is_read_back_from_its_receipt_with_the_recorded_request(lab, make_plugin):
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(plugin)
    lost = lose_answers(plugin._executor)
    plugin.run_pending()

    attempt = only_attempt(plugin, op)
    assert lost["n"] == 1
    assert attempt["status"] == "succeeded" and attempt["counts_for_approval"]
    assert lab.launches() == 2  # the check and the attempt, each once
    # One dispatch, one replay of the same receipt with the same request: nothing relaunched.
    dispatched, replayed = [r for r in lab.runs() if f"--key={run_key(op)}" in r]
    assert "--replay-only" in replayed and "--replay-only" not in dispatched
    assert dispatched == [a for a in replayed if a != "--replay-only"]
    # The request was recorded before dispatch, exactly what ran.
    recorded = plugin._recorded_request(op, "case_001", 0)
    record = plugin._record(attempt["run_record_id"], "run_record")
    assert recorded.digest() == record["request_digest"]
    assert plugin.get_operation(op)["status"] == "succeeded"


def test_a_late_result_is_appended_to_an_unknown_attempt_and_never_counts(lab, make_plugin):
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(plugin)
    lab.control(hold_record=True)  # the runner pauses before publishing its record
    plugin.run_pending()
    assert only_attempt(plugin, op)["status"] == "unknown"
    finished = plugin.get_operation(op)
    assert finished["status"] == "failed"
    pinned = plugin._record(finished["evidence_id"], "run_evidence")

    plugin.recover_attempts(op)  # still claimed, no record: nothing to read back
    assert "late" not in only_attempt(plugin, op)
    lab.release(run_key(op))  # the sender resumes and finishes
    plugin.recover_attempts(op)

    attempt = only_attempt(plugin, op)
    assert attempt["status"] == "unknown" and not attempt["counts_for_approval"]
    assert attempt["late"]["status"] == "succeeded"
    late = plugin._record(attempt["late"]["run_record_id"], "run_record")
    assert late["run_key"] == run_key(op) and late["status"] == "succeeded"
    # The pinned evidence is untouched, and grading still sees no result for it.
    assert plugin._record(finished["evidence_id"], "run_evidence") == pinned
    assert plugin.get_operation(op)["evidence_id"] == finished["evidence_id"]
    assert {r["result"] for r in plugin.grade(op)["results"]} == {"undecided"}
    assert lab.launches() == 2  # nothing relaunched
    before = plugin.get_operation(op)
    plugin.recover_attempts(op)  # a second sweep changes nothing
    assert plugin.get_operation(op) == before
    # Neither the unknown nor its events can be rewritten.
    for sql in ("UPDATE attempts SET status = 'succeeded'", "UPDATE attempts SET record = '{}'",
                "UPDATE attempt_events SET body = '{}'", "DELETE FROM attempt_events"):
        with pytest.raises(sqlite3.DatabaseError):
            plugin._db.execute(sql)


def test_a_claim_past_its_lease_is_unknown_and_its_result_late(lab, make_plugin):
    """A worker dies after its runner published the record but before storing it."""
    first = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(first)
    real = first._store_result
    first._store_result = lambda *a: (_ for _ in ()).throw(Died())
    with pytest.raises(Died):
        first.run_pending()
    first._store_result = real
    later = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION,
                        clock=lambda: utc_now() + PAST_LEASE)
    later.recover_attempts(op)
    attempt = only_attempt(later, op)
    assert attempt["status"] == "unknown" and attempt["late"]["status"] == "succeeded"
    assert not attempt["counts_for_approval"] and lab.launches() == 2


class Died(BaseException):  # a process death, not an error the code handles
    pass


def test_a_record_that_isnt_quiescent_is_never_stored_as_an_outcome(lab, make_plugin):
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(plugin)
    lab.control(cleanup={"status": "incomplete", "remaining": ["blacksand-runs/Pod/sabc"], "foreign": []})
    plugin.run_pending()
    plugin.recover_attempts(op)
    attempt = only_attempt(plugin, op)
    assert attempt["status"] == "unknown" and "late" not in attempt
    assert not attempt["counts_for_approval"] and lab.launches() == 2


# -- what recovery never does: call run() without a completed receipt ---------------

def test_an_unclaimed_key_is_never_run_from_recovery(lab, make_plugin):
    """The worker recorded the request, then died before the runner was called."""
    first = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(first)
    first._executor.run = lambda request: (_ for _ in ()).throw(Died())
    with pytest.raises(Died):
        first.run_pending()
    assert first._recorded_request(op, "case_001", 0) is not None
    runs = len(lab.runs())
    later = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION,
                        clock=lambda: utc_now() + PAST_LEASE)
    later.recover_attempts(op)
    attempt = only_attempt(later, op)
    assert attempt["status"] == "unknown" and "contained" not in attempt  # no claim: blocking
    assert len(lab.runs()) == runs and lab.launches() == 1  # only the check ever launched


def test_an_unreadable_receipt_is_never_run_and_stays_blocking(lab, make_plugin):
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(plugin)
    lab.control(hold_record=True)
    real = plugin._executor._call
    plugin._executor._call = lambda cli, *a: (1, b"") if "status" in cli else real(cli, *a)
    plugin.run_pending()
    lab.release(run_key(op))  # completed now, but its status can't be read
    runs = len(lab.runs())
    plugin.recover_attempts(op)
    attempt = only_attempt(plugin, op)
    assert attempt["status"] == "unknown" and not {"contained", "late"} & set(attempt)
    assert len(lab.runs()) == runs


def test_a_lost_result_on_the_local_executor_stays_unknown_and_blocking(make_plugin):
    """No receipts (a new process would run the key again) and no network policy:
    nothing is read back and nothing is contained."""
    plugin = make_plugin()
    op = submit(plugin)
    plugin._store_result = lambda *a: (_ for _ in ()).throw(OSError(28, "disk full"))
    plugin.run_pending()
    plugin.recover_attempts(op)
    attempt = only_attempt(plugin, op)
    assert attempt["status"] == "unknown" and not {"contained", "late"} & set(attempt)
    assert plugin.describe()["executor"]["per_run_isolation"] is False


# -- matching sealed no-egress claim: contained only for a matching claim with no egress -----------------

def test_a_lost_attempt_with_no_egress_and_a_matching_claim_is_contained(lab, make_plugin):
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(plugin)
    lab.control(crash_after_claim=True)
    plugin.run_pending()
    attempt = only_attempt(plugin, op)
    recorded = plugin._recorded_request(op, "case_001", 0)
    assert attempt["status"] == "unknown" and not attempt["counts_for_approval"]
    assert attempt["contained"] == {"request_sha256": plugin._executor.substrate_request_digest(recorded),
                                    "egress": "none"}


def test_a_lost_attempt_that_could_reach_a_host_is_not_contained(lab, make_plugin):
    plugin = make_plugin(executor=lab.executor(), execution=ALLOW)
    op = submit(plugin)
    lab.control(crash_after_claim=True)
    plugin.run_pending()
    plugin.recover_attempts(op)
    attempt = only_attempt(plugin, op)
    assert attempt["status"] == "unknown" and "contained" not in attempt
    assert plugin._recorded_request(op, "case_001", 0).allow == ("api.example.com:443",)


def test_a_claim_that_isnt_the_recorded_request_is_not_contained(lab, make_plugin):
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(plugin)
    lab.control(crash_after_claim=True)
    plugin._contained = lambda status, recorded: None  # let the dispatcher only mark it unknown
    plugin.run_pending()
    del plugin._contained
    claim = lab.receipt(run_key(op)) / "claim.json"
    claim.write_text(json.dumps(json.loads(claim.read_text()) | {"request_sha256": "b" * 64}))
    plugin.recover_attempts(op)
    assert "contained" not in only_attempt(plugin, op)


# -- through the reconcile sweep, into the register ---------------------------------

pytest.importorskip("temporalio")
import eitl.durable.worker as worker_module  # noqa: E402
from eitl.durable.worker import RECOVER_PER_SWEEP, reconcile  # noqa: E402
from test_sweep import Closed  # noqa: E402


@pytest.fixture
def world(tmp_path, lab):
    w = make_world(tmp_path / "world")
    w.executor, w.execution = lab.executor(), FAKE_EXECUTION
    yield w
    w.register.close()


def submitted(world, cases=("case_048",)):
    reg = world.register
    reg.ledger.reserve("scope", "wf-gone")
    check = perform(reg, PluginCheck(world.plugin), "eitl-check", scope="scope", workflow_id="wf-gone",
                    occurrence="check", kind="check", deadline=None,
                    request={"base_ref": world.base, "patch_set_id": store_patches(reg, [])})
    op = perform(reg, PluginSubmit(world.plugin), "eitl-parent", scope="scope", workflow_id="wf-gone",
                 occurrence="submit/0", kind="submit", deadline=None,
                 request={"kind": "baseline", "check_id": check["check_id"],
                          "case_ids": list(cases), "repeats": 1, "tier": "full"})
    return op["operation_id"]


def child(world):
    (effect,) = [e for e in world.register.ledger.effects() if e.parent]
    return effect


def test_the_sweep_contains_a_sealed_lost_attempt_and_resolves_its_late_result(world, lab):
    op = submitted(world)
    lab.control(hold_record=True)
    with closing(world.plugin()) as plugin:
        plugin.run_pending(operation_id=op)
    sweep = lambda: asyncio.run(reconcile(Closed(), world.root / "register.sqlite3", world.plugin))  # noqa: E731
    now = [utc_now()]
    world.clock = lambda: now[0]
    sweep()
    contained = child(world)
    assert contained.state == "contained" and not contained.settled
    assert world.register.unsettled_under(["eitl-parent"]) == [contained.key]  # never counts
    world.register.ledger.reserve("scope", "a-successor")  # but doesn't block the next request
    lab.release(f"{op}/case_048/0")
    sweep()  # asked a minute ago: not yet again
    assert child(world).state == "contained"
    now[0] += timedelta(seconds=61)
    sweep()
    assert child(world).events[-1][:2] == ("resolved", "performed")
    with closing(world.plugin()) as plugin:
        attempt = only_attempt(plugin, op)
    assert attempt["status"] == "unknown" and attempt["late"]["status"] == "succeeded"
    assert lab.launches() == 2


def test_the_sweep_keeps_a_lost_attempt_that_could_reach_a_host_blocking(world, lab):
    world.execution = ALLOW
    op = submitted(world)
    lab.control(crash_after_claim=True)
    with closing(world.plugin()) as plugin:
        plugin.run_pending(operation_id=op)
    asyncio.run(reconcile(Closed(), world.root / "register.sqlite3", world.plugin))
    assert child(world).state == "unknown"
    with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
        world.register.ledger.reserve("scope", "a-successor")


# -- the execution configuration: interpreter, image and egress, bound and passed -----

class Recording:
    """The local executor, keeping every request it was given."""

    def __init__(self):
        self.inner, self.requests = LocalExecutor(), []

    def describe(self):
        return self.inner.describe()

    def launched(self, run_key):
        return self.inner.launched(run_key)

    def run(self, request):
        self.requests.append(request)
        return self.inner.run(request)


def test_check_and_attempt_commands_use_the_configured_interpreter(make_plugin, tmp_path):
    python = tmp_path / "bin" / "python-for-attempts"
    python.parent.mkdir()
    python.symlink_to(sys.executable)
    executor = Recording()
    plugin = make_plugin(executor=executor, execution=ExecutionConfig(interpreter=(str(python),)))
    op = submit(plugin)
    plugin.run_pending()
    assert only_attempt(plugin, op)["status"] == "succeeded"
    check, attempt = executor.requests
    assert check.command == (str(python), "-I", "-B", "inputs/refunds/check_main.py")
    assert attempt.command == (str(python), "-I", "-B", "inputs/refunds/attempt.py")


@pytest.mark.parametrize("change", [
    {"interpreter": ("/usr/bin/python3",)},
    {"image": "registry.example/other@sha256:" + "b" * 64},
    {"allow": ("api.example.com:443",)},
    {"allow_private": ("ledger.internal:8443",)},
])
def test_any_change_to_the_execution_configuration_makes_a_check_stale(make_plugin, tmp_path, change):
    plugin = make_plugin()
    check = plugin.check([], base_ref=plugin.describe()["source_ref"])
    plugin.close()
    changed = RefundsPlugin(TARGET, tmp_path / "plugin.sqlite3", identities=IDENTITIES,
                            executor=LocalExecutor(), execution=replace(LOCAL, **change))
    assert changed.describe()["execution"] != plugin.describe()["execution"]
    with pytest.raises(PluginRefused, match="stale_check"):
        changed.submit_run({"kind": "baseline", "check_evidence_id": check["id"],
                            "case_ids": ["case_001"], "repeats": 1}, idempotency_key="k")


def test_the_configured_image_and_allowlist_reach_every_request(lab, make_plugin):
    configured = "registry.example/configured-runtime@sha256:" + "c" * 64  # not the executor's default
    plugin = make_plugin(executor=lab.executor(), execution=ExecutionConfig(
        interpreter=(sys.executable,), image=configured, allow=("api.example.com:443",),
        allow_private=("ledger.internal:8443",)))
    op = submit(plugin)
    plugin.run_pending()
    assert only_attempt(plugin, op)["status"] == "succeeded"
    check, attempt = lab.runs()
    for argv in (check, attempt):
        assert f"--image={configured}" in argv
        assert [a for a in argv if a.startswith("--allow")] == [
            "--allow=api.example.com:443", "--allow-private=ledger.internal:8443"]


def test_the_blacksand_runtime_is_a_pinned_python_with_the_substrates_tools(lab, make_plugin):
    executor = BlacksandExecutor([sys.executable, "-I", "-B", str(FAKE)], lab.receipts)
    assert executor.describe()["runtime"] == RUNTIME_IMAGE
    plugin = make_plugin(executor=executor, execution=ExecutionConfig(interpreter=(sys.executable,)))
    submit(plugin)
    (check,) = lab.runs()
    assert f"--image={RUNTIME_IMAGE}" in check
    assert os.path.basename(RUNTIME_IMAGE.split("@")[0]) == "python"


def test_a_result_that_outlives_its_claims_lease_is_a_late_result(lab, make_plugin):
    """Another worker marked the claim unknown while the run was still going; the
    dispatcher's own result then arrives, and is appended, not dropped or stored."""
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(plugin)
    real = plugin._executor.run

    def run_while_another_worker_gives_up(request):
        result = real(request)
        plugin._attempt_unknown(op, "case_001", 0)  # the lease passed meanwhile
        return result
    plugin._executor.run = run_while_another_worker_gives_up
    plugin.run_pending()
    attempt = only_attempt(plugin, op)
    assert attempt["status"] == "unknown" and not attempt["counts_for_approval"]
    assert attempt["late"]["status"] == "succeeded" and lab.launches() == 2


# -- leases, insert-only events and the store check ---------------------------

@pytest.mark.parametrize("answer", ["delivered", "lost"])
def test_a_result_after_the_lease_is_never_the_receipt(lab, make_plugin, answer):
    """F1 (the reviewer's direct_after_lease and readback_after_lease): the claim's
    lease passes while the run is going, so everyone already reads the attempt as
    unknown. Its result, delivered or read back, is then late, and never counts."""
    now = [utc_now()]
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION, clock=lambda: now[0])
    op = submit(plugin)
    real, seen = plugin._executor._call, []

    def call(cli, *args):
        result = real(cli, *args)
        if "run" in cli and not seen:
            now[0] += attempt_lease(plugin._executor) + timedelta(seconds=1)
            seen.append(only_attempt(plugin, op)["status"])
            if answer == "lost":
                return None, b""
        return result
    plugin._executor._call = call
    plugin.run_pending()
    attempt = only_attempt(plugin, op)
    assert seen == ["unknown"]
    assert attempt["status"] == "unknown" and not attempt["counts_for_approval"]
    assert attempt["late"]["status"] == "succeeded" and lab.launches() == 2
    pinned = plugin._record(plugin.get_operation(op)["evidence_id"], "run_evidence")
    assert [a["counts_for_approval"] for a in pinned["attempts"]] == [False]


def test_a_claim_whose_lease_passed_before_dispatch_dispatches_nothing(lab, make_plugin):
    now = [utc_now()]
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION, clock=lambda: now[0])
    op = submit(plugin)
    claim = plugin._claim

    def claim_then_stall(*args):
        claimed = claim(*args)
        now[0] += attempt_lease(plugin._executor) + timedelta(seconds=1)
        return claimed
    plugin._claim = claim_then_stall
    plugin.run_pending(limit=1)
    assert plugin._recorded_request(op, "case_001", 0) is None
    assert not [r for r in lab.runs() if f"--key={run_key(op)}" in r] and lab.launches() == 1


def test_the_lease_is_the_requests_timeout_plus_the_runners_allowance(lab, make_plugin):
    now = utc_now()
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION, clock=lambda: now)
    op = submit(plugin)
    plugin._executor.run = lambda request: (_ for _ in ()).throw(Died())
    with pytest.raises(Died):
        plugin.run_pending()
    (lease,) = plugin._db.execute("SELECT lease_until FROM attempts WHERE operation_id = ?", (op,)).fetchone()
    assert lease == timestamp(now + timedelta(seconds=ATTEMPT_TIMEOUT_S + 1800 + 300))
    assert plugin._recorded_request(op, "case_001", 0).timeout_s == ATTEMPT_TIMEOUT_S


def _late(lab, make_plugin):
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(plugin)
    lab.control(hold_record=True)
    plugin.run_pending()
    lab.release(run_key(op))
    plugin.recover_attempts(op)
    assert only_attempt(plugin, op)["late"]["status"] == "succeeded"
    return plugin, op


def test_history_and_attempts_cant_be_replaced_from_a_fresh_connection(lab, make_plugin, tmp_path):
    """F2: a fresh connection (recursive_triggers off), INSERT OR REPLACE with the
    same key, or with an explicit rowid, can't rewrite or erase a row."""
    plugin, op = _late(lab, make_plugin)
    raw = sqlite3.connect(tmp_path / "plugin.sqlite3", isolation_level=None)
    assert raw.execute("PRAGMA recursive_triggers").fetchone()[0] == 0
    for table in ("attempt_events", "attempts", "operations"):  # no hidden rowid to replace by
        with pytest.raises(sqlite3.OperationalError, match="rowid"):
            raw.execute(f"SELECT rowid FROM {table}")
    resolved = list(raw.execute("SELECT * FROM attempt_events WHERE event = 'resolved'").fetchone())
    changed = resolved[:4] + [json.dumps(json.loads(resolved[4]) | {"status": "changed-by-replace"})] + resolved[5:]
    attacks = [
        ("INSERT OR REPLACE INTO attempt_events VALUES (?, ?, ?, ?, ?, ?)", changed),
        ("REPLACE INTO attempt_events VALUES (?, ?, ?, ?, ?, ?)", changed),
        ("INSERT OR REPLACE INTO attempt_events (rowid, operation_id, case_id, repeat, event, body, at) "
         "VALUES (1, ?, 'case_001', 0, 'contained', '{}', 'now')", [op]),
        ("INSERT OR REPLACE INTO attempts VALUES (?, 'case_001', 0, 'succeeded', '{}', NULL, NULL)", [op]),
        ("INSERT OR REPLACE INTO operations SELECT id, idempotency_key, request_digest, request, 'queued', "
         "NULL, created_at FROM operations", []),
    ]
    for sql, args in attacks:
        with pytest.raises(sqlite3.DatabaseError):
            raw.execute(sql, args)
    raw.close()
    attempt = only_attempt(plugin, op)
    assert attempt["status"] == "unknown" and attempt["late"]["status"] == "succeeded"
    assert plugin._recorded_request(op, "case_001", 0) is not None
    assert plugin.get_operation(op)["status"] == "failed"


GUARDS = ["attempt_events_follow_the_attempt", "attempt_events_are_never_changed",
          "attempt_events_are_never_deleted", "settled_attempts_stay_settled",
          "attempt_events_are_never_replaced", "attempts_are_never_replaced",
          "operations_are_never_replaced", "terminal_operations_stay_terminal"]


@pytest.mark.parametrize("guard", GUARDS)
def test_a_store_whose_guard_was_altered_refuses_to_open(make_plugin, tmp_path, guard):
    """F3: the store's schema is checked on every open, before anything is written:
    a guard with its expected name but other SQL is refused, never blessed by name."""
    make_plugin().close()
    raw = sqlite3.connect(tmp_path / "plugin.sqlite3", isolation_level=None)
    table = raw.execute("SELECT tbl_name FROM sqlite_master WHERE name = ?", (guard,)).fetchone()[0]
    raw.execute(f"DROP TRIGGER {guard}")
    raw.execute(f"CREATE TRIGGER {guard} BEFORE UPDATE ON {table} BEGIN SELECT 1; END")
    def state():
        return (sorted(raw.execute("SELECT type, name, sql FROM sqlite_master")),
                raw.execute("SELECT count(*) FROM blobs").fetchone(), raw.execute("SELECT * FROM trees").fetchall())
    before = state()
    raw.close()
    with pytest.raises(PluginRefused, match="corrupt_store"):
        make_plugin()
    raw = sqlite3.connect(tmp_path / "plugin.sqlite3", isolation_level=None)
    assert state() == before  # nothing was written
    raw.close()


@pytest.mark.parametrize("change", ["DROP TRIGGER settled_attempts_stay_settled",
                                    "CREATE TABLE extra (x)", "DROP TABLE attempt_polls"])
def test_a_store_with_a_missing_or_extra_object_refuses_to_open(make_plugin, tmp_path, change):
    make_plugin().close()
    raw = sqlite3.connect(tmp_path / "plugin.sqlite3", isolation_level=None)
    raw.execute(change)
    raw.close()
    with pytest.raises(PluginRefused, match="corrupt_store"):
        make_plugin()


def test_receipt_recovery_is_bounded_fair_and_short(lab, make_plugin):
    """F4: at most `limit` per call, each read with a short deadline, the
    never-asked first, then the longest-waiting; each one asked backs off."""
    now = [utc_now()]
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION, clock=lambda: now[0])
    cases = [f"case_{n:03d}" for n in range(1, 6)]
    op = submit(plugin, cases=cases)
    lab.control(crash_after_claim=True)
    plugin.run_pending()
    asked, real = [], plugin._executor.status

    def status(key, **kwargs):
        asked.append((key.split("/")[1], kwargs))
        return real(key, **kwargs)
    plugin._executor.status = status
    assert plugin.recover_attempts(op, limit=2) == 2
    assert [c for c, _ in asked] == cases[:2]
    assert all(set(kw) == {"budget_s"} and 0 < kw["budget_s"] <= READBACK_BUDGET_S for _, kw in asked)
    assert plugin.recover_attempts(op, limit=2) == 2  # the never-asked come first
    assert plugin.recover_attempts(op, limit=2) == 1  # the rest are backing off
    assert [c for c, _ in asked] == cases
    now[0] += timedelta(seconds=61)
    asked.clear()
    plugin.recover_attempts(op, limit=2)
    assert [c for c, _ in asked] == cases[:2]  # the longest-waiting
    now[0] += timedelta(seconds=61)
    asked.clear()
    plugin.recover_attempts(op, limit=2)
    assert [c for c, _ in asked] == cases[2:4]  # the first two now wait twice as long
    assert plugin.recover_attempts(op, limit=10, budget_s=0) == 0  # out of time: none begun


def test_the_sweep_commits_its_local_work_before_reading_any_receipt(world, lab):
    """F4 (the reviewer's sweep_probe): one executor read is held; an unrelated
    effect past its deadline is already unknown, and the contained attempt already
    reconciled, while it waits."""
    op = submitted(world)
    lab.control(crash_after_claim=True)
    with closing(world.plugin()) as plugin:
        plugin.run_pending(operation_id=op)
    world.register.ledger.claim("eitl-expired", scope="different-scope", workflow_id="wf-gone",
                                occurrence="expired", kind="test", target="test", request_digest="d",
                                receipts=False, deadline="2000-01-01T00:00:00.000Z")
    reached, release = threading.Event(), threading.Event()
    real = world.executor.status

    def status(key, **kwargs):
        reached.set()
        assert release.wait(10)
        return real(key, **kwargs)
    world.executor.status = status

    async def main():
        task = asyncio.create_task(reconcile(Closed(), world.root / "register.sqlite3", world.plugin))
        try:
            assert await asyncio.to_thread(reached.wait, 5)
            seen = (world.register.ledger.effect("eitl-expired").state, child(world).state)
        finally:
            release.set()
        await task
        return seen
    assert asyncio.run(main()) == ("unknown", "contained")


def test_the_sweep_reads_back_at_most_its_share_of_receipts(world, lab):
    cases = [f"case_{n:03d}" for n in range(40, 41 + RECOVER_PER_SWEEP)]
    op = submitted(world, cases)
    lab.control(crash_after_claim=True)
    with closing(world.plugin()) as plugin:
        plugin.run_pending(operation_id=op)
    asked, real = [], world.executor.status
    world.executor.status = lambda key, **kw: (asked.append(key), real(key, **kw))[1]
    asyncio.run(reconcile(Closed(), world.root / "register.sqlite3", world.plugin))
    assert len(asked) == RECOVER_PER_SWEEP < len(cases)


def test_admission_and_worker_start_read_no_receipts(world, lab):
    op = submitted(world)
    lab.control(crash_after_claim=True)
    with closing(world.plugin()) as plugin:
        plugin.run_pending(operation_id=op)
    world.executor.status = lambda *a, **k: pytest.fail("a receipt was read")
    asyncio.run(reconcile(Closed(), world.root / "register.sqlite3", world.plugin, recover=False))
    calls = []

    async def spy(*args, **kwargs):
        calls.append(kwargs.get("recover", True))
        return []

    async def nothing(*args, **kwargs):
        return None

    @dataclass
    class Request:
        scope: str = "s-admit"
        workflow_id: str = "wf-admit"

    with (patch.object(worker_module, "reconcile", spy), patch.object(worker_module, "check_request", lambda *a: None),
          patch.object(worker_module, "_start_by_id", nothing)):
        asyncio.run(worker_module._start(None, world.root / "register.sqlite3", "X", Request(), task_queue="q"))
    with (patch.object(worker_module, "reconcile", spy), patch.object(worker_module, "worker", serving),
          patch.object(worker_module, "sweep_forever", nothing)):
        asyncio.run(worker_module.run_worker(None, None, None))
    assert calls == [False, False]


@asynccontextmanager
async def serving(*args, **kwargs):
    yield


# -- older stores, read-back budgets and poll order -----------------------------

# The plugin store's schema at 481621a, verbatim: a store an earlier version made.
SCHEMA_481621A = (
    'CREATE TABLE IF NOT EXISTS blobs (digest TEXT PRIMARY KEY, data BLOB NOT NULL)',
    'CREATE TABLE IF NOT EXISTS trees (ref TEXT PRIMARY KEY, manifest TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, kind TEXT NOT NULL, body TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS operations (\n         id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, '
    'request_digest TEXT NOT NULL,\n         request TEXT NOT NULL, status TEXT NOT NULL, evidence_id TEXT, '
    'created_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS attempts (\n         operation_id TEXT NOT NULL, case_id TEXT NOT NULL, '
    'repeat INTEGER NOT NULL,\n         status TEXT NOT NULL, record TEXT, owner TEXT, lease_until TEXT,\n'
    '         PRIMARY KEY (operation_id, case_id, repeat))',
    'CREATE TABLE IF NOT EXISTS check_receipts (\n         idempotency_key TEXT PRIMARY KEY, '
    'request_digest TEXT NOT NULL, record_id TEXT)',
    'CREATE TABLE IF NOT EXISTS grants (\n         token_hash TEXT PRIMARY KEY, person TEXT NOT NULL, '
    'case_id TEXT NOT NULL,\n         expires_at TEXT NOT NULL)',
    'CREATE TABLE IF NOT EXISTS fixtures (\n         case_id TEXT PRIMARY KEY, body TEXT NOT NULL, '
    'expected TEXT NOT NULL)',
    "CREATE TRIGGER IF NOT EXISTS terminal_operations_stay_terminal\n         BEFORE UPDATE OF status ON operations\n"
    "         WHEN OLD.status IN ('succeeded', 'failed', 'cancelled')\n"
    "         BEGIN SELECT RAISE(ABORT, 'terminal operations never restart'); END",
)


def _contents(path):
    raw = sqlite3.connect(path)
    try:
        return (raw.execute("PRAGMA user_version").fetchone()[0],
                sorted(raw.execute("SELECT type, name, sql FROM sqlite_master")),
                raw.execute("SELECT * FROM blobs").fetchall(), raw.execute("SELECT * FROM operations").fetchall(),
                raw.execute("SELECT * FROM attempts").fetchall())
    finally:
        raw.close()


def test_a_store_made_by_an_earlier_version_is_refused_not_migrated(make_plugin, tmp_path):
    """N1: no migration (nothing is deployed). A store from 481621a, with settled and
    in-flight work in it, fails closed with its own message, and is left as it was."""
    path = tmp_path / "plugin.sqlite3"
    raw = sqlite3.connect(path)
    for statement in SCHEMA_481621A:
        raw.execute(statement)
    raw.execute("INSERT INTO blobs VALUES ('sentinel', x'0102')")
    raw.executemany("INSERT INTO operations VALUES (?, ?, 'd', '{}', ?, NULL, 'now')",
                    [("op_done", "k1", "succeeded"), ("op_live", "k2", "running")])
    raw.executemany("INSERT INTO attempts VALUES (?, 'case_001', 0, ?, NULL, 'w', '9999')",
                    [("op_done", "succeeded"), ("op_live", "started")])
    raw.commit()
    raw.close()
    before = _contents(path)
    with pytest.raises(PluginRefused, match="earlier version and isn't migrated; recreate it") as refused:
        make_plugin()
    assert refused.value.code == "outdated_store"
    assert _contents(path) == before


def test_a_store_of_a_version_this_code_doesnt_know_is_refused(make_plugin, tmp_path):
    make_plugin().close()
    raw = sqlite3.connect(tmp_path / "plugin.sqlite3")
    assert raw.execute("PRAGMA user_version").fetchone()[0] == STORE_VERSION
    raw.execute(f"PRAGMA user_version = {STORE_VERSION + 1}")
    raw.close()
    with pytest.raises(PluginRefused, match="doesn't know; recreate it") as refused:
        make_plugin()
    assert refused.value.code == "outdated_store"


STALLED_CLI = """import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)  # a runner that ignores its cancel
subprocess.Popen(["sleep", "5"])  # and leaves a child holding its output open
os.write(1, b'{"schema": "blacksand.run/1", "run": ')  # half an answer
time.sleep(60)
"""


def test_a_stalled_read_is_cancelled_and_killed_within_its_budget(lab, tmp_path):
    """N2: an actual stalled runner (ignores SIGTERM, a child holds its pipe): a
    status and a replay each end within their whole budget, as no answer."""
    stalled = tmp_path / "stalled_cli.py"
    stalled.write_text(STALLED_CLI)
    executor = BlacksandExecutor([sys.executable, "-I", "-B", str(stalled)], lab.receipts, IMAGE)
    for read in (lambda: executor.status(KEY_R2, budget_s=1.0),
                 lambda: executor.run(request_r2(), budget_s=1.0),
                 lambda: executor.read_receipt(request_r2(), budget_s=1.0)):
        began = time.monotonic()
        with pytest.raises(ExecutionError):
            read()
        assert time.monotonic() - began < 1.5


def test_every_wait_of_a_read_is_bounded_and_within_its_budget(lab):
    """N2, at the Popen boundary: no wait is unbounded, and they sum to the budget."""
    waits = []

    class Stalled:
        returncode = -9

        def __init__(self, *args, **kwargs):
            pass

        def communicate(self, timeout=None):
            waits.append(timeout)
            raise subprocess.TimeoutExpired("read", timeout)

        terminate = kill = lambda self: None
    executor = lab.executor()
    with patch("eitl.blacksand.subprocess.Popen", Stalled):
        with pytest.raises(ExecutionError):
            executor.run(request_r2(), budget_s=10)
    assert len(waits) == 3 and None not in waits and abs(sum(waits) - 10) < 1e-9 and waits[1] <= 2


def test_a_sweeps_receipt_work_ends_within_its_budget(lab, make_plugin):
    """N2: three lost attempts whose runner stalls on every read; one shared budget."""
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    op = submit(plugin, cases=["case_001", "case_002", "case_003"])
    lab.control(crash_after_claim=True)
    plugin.run_pending()
    stalled = lab.dir / "stalled_cli.py"
    stalled.write_text(STALLED_CLI)
    plugin._executor._blacksand = [sys.executable, "-I", "-B", str(stalled)]
    began = time.monotonic()
    plugin.recover_attempts(op, limit=8, budget_s=1.5)
    assert time.monotonic() - began < 2.0


KEY_R2 = "op_r2/case_001/0"


def request_r2():
    return RunRequest(run_key=KEY_R2, command=(sys.executable, "-I", "-B", "x.py"), inputs={})


def test_an_overdue_retry_is_never_starved_by_arrivals(make_plugin):
    """N3 (the reviewer's starvation probe): eight new unknowns arrive before every
    sweep; the old one, polled once and then overdue, is asked at its first due sweep."""
    now = [utc_now()]
    plugin = make_plugin(clock=lambda: now[0])
    plugin._db.execute("INSERT INTO attempts VALUES ('old', 'case', 0, 'unknown', NULL, NULL, NULL)")
    asked = []
    plugin._settle = lambda op, *args, **kwargs: asked.append(op)
    assert plugin.recover_attempts("old", limit=8) == 1
    ops, first_due = ["old"], None
    for sweep in range(4):
        now[0] += timedelta(seconds=61)
        new = [f"new-{sweep}-{j}" for j in range(8)]
        for op in new[:4]:  # some arrive raw, some as the plugin makes them unknown
            plugin._db.execute("INSERT INTO attempts VALUES (?, 'case', 0, 'unknown', NULL, NULL, NULL)", (op,))
        for op in new[4:]:
            plugin._db.execute("INSERT INTO attempts VALUES (?, 'case', 0, 'started', NULL, 'w', '9999')", (op,))
            plugin._attempt_unknown(op, "case", 0)
        ops += new
        asked.clear()
        assert plugin.recover_attempts(*ops, limit=8) == 8
        if "old" in asked and first_due is None:
            first_due = sweep
            assert asked[0] == "old"  # the most overdue first
    assert first_due == 0


def test_an_attempt_is_due_for_a_read_back_from_when_it_became_unknown(lab, make_plugin):
    now = utc_now()
    plugin = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION, clock=lambda: now)
    op = submit(plugin)
    lab.control(crash_after_claim=True)
    plugin.run_pending()
    assert plugin._db.execute("SELECT polls, next_at FROM attempt_polls WHERE operation_id = ?",
                              (op,)).fetchone() == (0, timestamp(now))
