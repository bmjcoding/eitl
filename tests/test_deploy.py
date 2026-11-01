"""The local drain-and-switch coordinator, and the platform's deploy effect.

One deploy per profile, held through the caller's failure; a receipt per command;
a switch only after verified zero in flight; stale or missing reports block; a
drain timeout blocks and cancels nothing; every run is stamped with the build and
ruleset it started on; an unknown deploy blocks the next."""

import json
import threading
import time
from datetime import timedelta

import pytest

from eitl.deploy import CoordinatorDeploy, CoordinatorRefused, LocalCoordinator
from eitl.effects import EffectFailed, effect_key, perform
from eitl.ledger import LedgerRefused
from eitl.release import settle
from helpers import new_register

B0, B1, B2 = ("0" * 40, "1" * 40, "2" * 40)
R0, R1 = ("sha256:" + "a" * 64, "sha256:" + "b" * 64)
TO_B1 = {"profile": "refunds", "from_build": B0, "to_build": B1, "ruleset": R1}


@pytest.fixture
def coordinator(tmp_path):
    c = LocalCoordinator(tmp_path / "coordinator.sqlite3", drain_timeout=timedelta(seconds=5))
    c.install("refunds", B0, R0)
    c.add_worker("refunds", "w1")
    yield c
    c.close()


def in_background(fn):
    out = {}

    def run():
        try:
            out["result"] = fn()
        except Exception as exc:  # noqa: BLE001 - the test reads it
            out["error"] = exc
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread, out


def until(condition, seconds=5.0):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


def test_it_switches_only_after_verified_zero_and_runs_finish_on_the_build_they_started_on(coordinator):
    run = coordinator.begin_run("refunds", "w1")
    assert (run["build"], run["ruleset"]) == (B0, R0)
    thread, out = in_background(lambda: coordinator.deploy("cmd-1", TO_B1))
    until(lambda: coordinator.active("refunds")["held_by"] == "cmd-1")
    with pytest.raises(CoordinatorRefused, match="draining"):  # new work waits for the switch
        coordinator.begin_run("refunds", "w1")
    coordinator.report("w1")  # one run in flight
    time.sleep(0.1)
    assert coordinator.active("refunds")["build"] == B0 and thread.is_alive()
    assert coordinator.end_run(run["run"])["build"] == B0  # it finished on its own build
    coordinator.report("w1")  # zero now
    thread.join(5)
    assert out["result"] == {"status": "switched", "build": B1}
    assert coordinator.active("refunds") == {"build": B1, "ruleset": R1, "held_by": None}
    assert coordinator.begin_run("refunds", "w1")["build"] == B1  # new work starts on the new build


def test_stale_or_missing_reports_block_and_a_drain_timeout_cancels_nothing(tmp_path):
    c = LocalCoordinator(tmp_path / "c.sqlite3", drain_timeout=timedelta(milliseconds=300))
    c.install("refunds", B0, R0)
    c.add_worker("refunds", "w1")
    c.add_worker("refunds", "w2")
    c.report("w1")
    c.report("w2")  # both report zero, but before the drain began: stale for it
    assert c.deploy("cmd-1", TO_B1) == {"status": "blocked", "build": B1}
    assert c.active("refunds") == {"build": B0, "ruleset": R0, "held_by": "cmd-1"}  # held, not switched
    with pytest.raises(CoordinatorRefused, match="busy"):
        c.deploy("cmd-2", TO_B1)

    c2 = LocalCoordinator(tmp_path / "c2.sqlite3", drain_timeout=timedelta(milliseconds=300))
    c2.install("refunds", B0, R0)
    c2.add_worker("refunds", "w1")
    c2.add_worker("refunds", "w2")  # w2 never reports
    run = c2.begin_run("refunds", "w1")
    thread, out = in_background(lambda: c2.deploy("cmd-1", TO_B1))
    until(lambda: c2.active("refunds")["held_by"] == "cmd-1")
    c2.end_run(run["run"])
    c2.report("w1")
    thread.join(5)
    assert out["result"]["status"] == "blocked"  # a missing report blocks
    c2.release_blocked("cmd-1")  # an operator ends it; the old build stays
    assert c2.active("refunds") == {"build": B0, "ruleset": R0, "held_by": None}


def test_a_timed_out_drain_never_cancels_work_in_flight(tmp_path):
    c = LocalCoordinator(tmp_path / "c.sqlite3", drain_timeout=timedelta(milliseconds=200))
    c.install("refunds", B0, R0)
    c.add_worker("refunds", "w1")
    run = c.begin_run("refunds", "w1")
    thread, out = in_background(lambda: c.deploy("cmd-1", TO_B1))
    until(lambda: c.active("refunds")["held_by"] == "cmd-1")
    c.report("w1")
    thread.join(5)
    assert out["result"]["status"] == "blocked"
    assert c.end_run(run["run"]) == {"run": run["run"], "build": B0, "ruleset": R0}  # it ran to the end


def test_exclusion_is_held_through_the_callers_failure(coordinator):
    def dies():
        raise RuntimeError("the caller's process died")
    run = coordinator.begin_run("refunds", "w1")
    with pytest.raises(RuntimeError):
        coordinator.deploy("cmd-1", TO_B1, heartbeat=dies)
    assert coordinator.active("refunds")["held_by"] == "cmd-1"
    with pytest.raises(CoordinatorRefused, match="busy"):  # never two deploys at once
        coordinator.deploy("cmd-2", {**TO_B1, "to_build": B2})
    coordinator.end_run(run["run"])
    assert coordinator.deploy("cmd-1", TO_B1, heartbeat=lambda: coordinator.report("w1")) == {
        "status": "switched", "build": B1}  # the same command, retried
    with pytest.raises(CoordinatorRefused, match="stale_from"):
        coordinator.deploy("cmd-2", {**TO_B1, "to_build": B2})


def test_one_receipt_per_command(coordinator):
    def reports():  # the worker reports while the drain runs
        coordinator.report("w1")
    assert coordinator.deploy("cmd-1", TO_B1, heartbeat=reports)["status"] == "switched"
    assert coordinator.deploy("cmd-1", TO_B1) == {"status": "switched", "build": B1}  # the receipt
    with pytest.raises(CoordinatorRefused, match="changed_request"):
        coordinator.deploy("cmd-1", {**TO_B1, "to_build": B2})
    # Rollback is the same command with the builds swapped.
    back = {"profile": "refunds", "from_build": B1, "to_build": B0, "ruleset": R0}
    assert coordinator.deploy("cmd-2", back, heartbeat=reports) == {"status": "switched", "build": B0}


def test_an_unknown_deploy_blocks_the_next_until_its_receipt_is_read_back(coordinator, tmp_path):
    reg = new_register(tmp_path / "register.sqlite3")

    def reports():
        coordinator.report("w1")

    class Lost(CoordinatorDeploy):
        def perform(self, key, request, register):
            super().perform(key, request, register)
            raise ConnectionError("the answer was lost")

    def deploy(target, request, workflow_id):
        reg.ledger.reserve("deploy/refunds", workflow_id)
        key = effect_key("test", workflow_id, "deploy")
        perform(reg, target, key, scope="deploy/refunds", workflow_id=workflow_id, occurrence="deploy",
                kind="deploy", request=request, deadline=None)
        return key
    with pytest.raises(EffectFailed, match="transport"):  # a receipt-keeping receiver: retryable
        deploy(Lost(coordinator, reports), TO_B1, "deploy-1")
    (effect,) = [e for e in reg.ledger.effects() if e.workflow_id == "deploy-1"]
    reg.ledger.mark_unknown(effect.key, "its workflow closed")  # what the sweep does
    with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
        deploy(CoordinatorDeploy(coordinator), {**TO_B1, "from_build": B1, "to_build": B2}, "deploy-2")
    assert settle(reg, CoordinatorDeploy(coordinator), effect.key) == "performed"  # the coordinator's receipt
    deploy(CoordinatorDeploy(coordinator, reports), {**TO_B1, "from_build": B1, "to_build": B2}, "deploy-2")
    assert coordinator.active("refunds")["build"] == B2
    reg.close()


def test_only_known_workers_count_and_a_report_is_atomic_with_admission(tmp_path):
    c = LocalCoordinator(tmp_path / "c.sqlite3", drain_timeout=timedelta(milliseconds=300))
    c.install("refunds", B0, R0)
    c.add_worker("refunds", "w1")
    c.add_worker("other", "w9")
    for profile, worker in (("refunds", "stranger"), ("refunds", "w9")):
        with pytest.raises(CoordinatorRefused, match="unknown_worker"):  # no run nobody would report on
            c.begin_run(profile, worker)
    with pytest.raises(CoordinatorRefused, match="unknown_worker"):
        c.report("stranger")

    # A report counted before a run was admitted can't be published after it: the
    # admission waits for the report's transaction.
    counted, go = threading.Event(), threading.Event()
    now = c._now

    def slow_clock():
        if threading.current_thread().name == "reporter":
            counted.set()
            assert go.wait(10)
        return now()
    c._now = slow_clock
    reporter = threading.Thread(target=c.report, args=("w1",), name="reporter")
    reporter.start()
    assert counted.wait(10)
    admitter, admitted = in_background(lambda: c.begin_run("refunds", "w1"))
    time.sleep(0.3)
    assert admitted == {}  # it waits for the report to be published, without failing
    go.set()
    reporter.join(10)
    admitter.join(10)
    c._now = now
    assert "error" not in admitted and admitted["result"]["build"] == B0  # admitted, after the report
    assert c._db.execute("SELECT count(*) FROM runs WHERE open = 1").fetchone() == (1,)
    (at, in_flight) = c._db.execute("SELECT at, in_flight FROM reports WHERE worker = 'w1'").fetchone()
    assert in_flight == 0  # the published report describes the moment before the run
    assert c.deploy("cmd-1", TO_B1) == {"status": "blocked", "build": B1}  # one run is open: never zero


def test_an_open_run_blocks_the_switch_whatever_the_reports_say(tmp_path):
    """The coordinator's own open runs are the authority the reports describe."""
    c = LocalCoordinator(tmp_path / "c.sqlite3", drain_timeout=timedelta(milliseconds=300))
    c.install("refunds", B0, R0)
    c.add_worker("refunds", "w1")
    c.begin_run("refunds", "w1")

    def says_zero():  # a report that describes some other moment
        c._db.execute("INSERT OR REPLACE INTO reports VALUES ('w1', ?, 0)", (c._now(),))
    assert c.deploy("cmd-1", TO_B1, heartbeat=says_zero)["status"] == "blocked"
    assert c.active("refunds")["build"] == B0


def test_a_released_blocked_deploy_settles_without_claiming_a_switch(tmp_path):
    """An operator released a blocked drain whose answer was lost: its terminal
    receipt reads back, so the unknown settles and the next deploy may start."""
    c = LocalCoordinator(tmp_path / "c.sqlite3", drain_timeout=timedelta(milliseconds=50))
    c.install("refunds", B0, R0)
    c.add_worker("refunds", "w1")
    reg = new_register(tmp_path / "register.sqlite3")

    class Lost(CoordinatorDeploy):
        def perform(self, key, request, register):
            super().perform(key, request, register)
            raise ConnectionError("the answer was lost")
    reg.ledger.reserve("deploy/refunds", "first")
    key = effect_key("test", "first", "deploy")
    with pytest.raises(EffectFailed, match="transport"):
        perform(reg, Lost(c), key, scope="deploy/refunds", workflow_id="first", occurrence="deploy",
                kind="deploy", request=TO_B1, deadline=None)
    reg.ledger.mark_unknown(key, "its workflow closed")
    c.release_blocked(key)
    assert settle(reg, CoordinatorDeploy(c), key) == "performed"
    assert json.loads(reg.ledger.effect(key).events[-1][2]) == {"status": "released", "build": B1}
    assert c.deploy(key, TO_B1) == {"status": "released", "build": B1}  # the same command, retried
    reg.ledger.reserve("deploy/refunds", "next")  # admitted
    with pytest.raises(LedgerRefused, match="sender_live"):  # a command it never saw stays unknown
        reg.ledger.claim("eitl-never", scope="deploy/refunds", workflow_id="next", occurrence="deploy",
                         kind="deploy", target=CoordinatorDeploy.name, request_digest="d", receipts=True,
                         deadline=None, request=TO_B1)
        reg.ledger.mark_unknown("eitl-never", "lost")
        settle(reg, CoordinatorDeploy(c), "eitl-never")
    reg.close()
