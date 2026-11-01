"""The effect ledger and command receipts in the register, and the one path
every effect takes (claim, call, finish) without Temporal."""

import hashlib
import json
import sqlite3
import threading

import pytest

from eitl.canonical import canonical_json, digest
from eitl.effects import (
    NAME,
    EffectFailed,
    TargetRefused,
    TargetUnknown,
    child_key,
    effect_key,
    issue_grant,
    perform,
    resolve,
)
from eitl.evidence import record
from eitl.ledger import LedgerRefused
from eitl.register import Refused, open_ledger
from helpers import new_register

CANARY = "CANARYc0ffee1234"


class Receiver:
    """A target's receiving end: counts executions per key, and optionally keeps receipts."""

    def __init__(self, receipts: bool, name="fake.target"):
        self.name, self.receipts = name, receipts
        self.request_fields = {"amount": int, "account": NAME}
        self.result_fields = {"ref": r"done-[0-9a-f]{6}"}
        self.executions: dict[str, int] = {}
        self.fail_after = self.fail_before = self.refuse = None
        self.result = None
        self.authority, self.seen = None, None

    def perform(self, key, request, register):
        if self.fail_before:
            raise self.fail_before
        if self.refuse:
            raise TargetRefused(self.refuse)
        if not (self.receipts and key in self.executions):
            self.executions[key] = self.executions.get(key, 0) + 1
        if self.fail_after:
            raise self.fail_after
        return self.result or {"ref": f"done-{digest(key)[7:13]}"}, []

    def read_back(self, key):
        return (self.seen, {"ref": "done-5ee11d"} if self.seen == "performed" else None)

    def authority_ended(self, key):
        return self.authority


@pytest.fixture
def reg(tmp_path):
    register = new_register(tmp_path / "register.sqlite3")
    yield register
    register.close()


def go(reg, target, key="eitl-k", request=None, workflow_id="wf-1"):
    reg.ledger.reserve("approval/refunds/r1", workflow_id)
    return perform(reg, target, key, scope="approval/refunds/r1", workflow_id=workflow_id,
                   occurrence="submit/1", kind="submit", request=request or {"amount": 5, "account": "a1"},
                   deadline=None)


def test_the_key_names_the_occurrence_and_nothing_about_the_attempt():
    key = effect_key("eitl", "eitl/approval/sha256:ab", "attempt/case_001/0")
    assert key == effect_key("eitl", "eitl/approval/sha256:ab", "attempt/case_001/0")
    assert key.startswith("eitl-") and len(key) == len("eitl-") + 40
    assert key == "eitl-" + hashlib.sha256(canonical_json(
        {"ns": "eitl", "workflow_id": "eitl/approval/sha256:ab",
         "activity_id": "attempt/case_001/0"})).hexdigest()[:40]
    others = {effect_key("other", "eitl/approval/sha256:ab", "attempt/case_001/0"),
              effect_key("eitl", "eitl/approval/sha256:cd", "attempt/case_001/0"),
              effect_key("eitl", "eitl/approval/sha256:ab", "attempt/case_001/1")}
    assert key not in others and len(others) == 3
    assert child_key(key, "attempt/c/0") != child_key(key, "attempt/c/1")


def test_a_receipt_keeping_target_gets_exactly_once_across_retries(reg):
    target = Receiver(receipts=True)
    target.fail_after = ConnectionError("response lost")
    with pytest.raises(EffectFailed) as lost:
        go(reg, target)
    assert (lost.value.code, lost.value.retryable) == ("transport", True)
    target.fail_after = None
    first = go(reg, target)  # the retry: same key, the receiver remembers
    assert go(reg, target) == first  # and a later retry returns the recorded result
    assert target.executions == {"eitl-k": 1}
    assert reg.ledger.effect("eitl-k").state == "succeeded"


def test_a_target_without_receipts_is_never_dispatched_twice_and_a_lost_answer_is_unknown(reg):
    target = Receiver(receipts=False)
    target.fail_after = ConnectionError("response lost")
    with pytest.raises(EffectFailed) as lost:
        go(reg, target)
    assert (lost.value.code, lost.value.retryable) == ("unknown", False)
    target.fail_after = None
    with pytest.raises(EffectFailed, match="unknown"):
        go(reg, target)
    assert target.executions == {"eitl-k": 1}
    effect = reg.ledger.effect("eitl-k")
    assert (effect.guarantee, effect.state) == ("at_most_once", "unknown")


def test_a_started_effect_found_by_a_retry_becomes_unknown_without_dispatch(reg):
    # The first attempt claimed the key and died before recording anything.
    reg.ledger.claim("eitl-k", scope="s", workflow_id="wf-1", occurrence="submit/1", kind="submit",
                     target="fake.target", request_digest=digest({"amount": 5, "account": "a1"}),
                     receipts=False, deadline=None)
    target = Receiver(receipts=False)
    with pytest.raises(EffectFailed, match="unknown"):
        go(reg, target)
    assert target.executions == {} and reg.ledger.effect("eitl-k").state == "unknown"


def test_a_changed_request_under_a_known_key_fails_loudly_and_the_original_stands(reg):
    target = Receiver(receipts=True)
    original = go(reg, target)
    with pytest.raises(EffectFailed, match="changed_request"):
        go(reg, target, request={"amount": 6, "account": "a1"})
    assert go(reg, target) == original and target.executions == {"eitl-k": 1}
    assert [e[0] for e in reg.ledger.effect("eitl-k").events] == ["started", "succeeded"]


def test_a_definite_refusal_is_recorded_with_its_code_only(reg):
    target = Receiver(receipts=True)
    target.refuse = f"no {CANARY}"  # not an allowlisted code
    with pytest.raises(EffectFailed) as refused:
        go(reg, target)
    assert refused.value.code == "refused" and CANARY not in str(refused.value)
    assert reg.ledger.effect("eitl-k").events[-1][:2] == ("failed", "refused")


@pytest.mark.parametrize("where", ["before", "during", "after"])
def test_unexpected_exceptions_leave_only_a_fixed_code(reg, where):
    target = Receiver(receipts=False)
    error = RuntimeError(f"boom {CANARY}")
    error.__cause__ = KeyError(CANARY)
    if where == "before":
        request = {"amount": 5, "account": f"x {CANARY}"}  # not an allowlisted value
    else:
        request = None
        target.fail_before = error if where == "during" else None
        target.result = {"ref": f"done-{CANARY}"} if where == "after" else None
    with pytest.raises(EffectFailed) as failed:
        go(reg, target, request=request)
    exc = failed.value
    assert failed.value.code in ("invalid_request", "unknown", "invalid_result")
    assert CANARY not in str(exc) and exc.__cause__ is None
    assert exc.__context__ is None or exc.__suppress_context__
    dump = "\n".join(reg._db.iterdump())
    assert CANARY not in dump


def test_a_late_result_resolves_an_unknown_and_never_rewrites_it(reg):
    ledger = reg.ledger
    ledger.claim("eitl-k", scope="s", workflow_id="wf", occurrence="o", kind="k", target="t",
                 request_digest="d", receipts=False, deadline=None)
    assert ledger.mark_unknown("eitl-k", "worker gone")
    assert ledger.finish("eitl-k", "succeeded", result_ref="late") == "resolved"
    assert ledger.effect("eitl-k").events == (("started", "", None), ("unknown", "worker gone", None),
                                               ("resolved", "performed", "late"))
    assert ledger.finish("eitl-k", "succeeded", result_ref="again") == "resolved"  # no-op
    assert len(ledger.effect("eitl-k").events) == 3


def test_the_effect_lifecycle_holds_for_hand_written_sql(reg):
    reg.ledger.claim("eitl-k", scope="s", workflow_id="wf", occurrence="o", kind="k", target="t",
                     request_digest="d", receipts=False, deadline=None)
    reg.record_evidence([record("noise_floor", {"criteria": {}})], request_id="r1")
    raw = sqlite3.connect(reg._db.execute("PRAGMA database_list").fetchone()[2], isolation_level=None)
    for event, code, ref in (("resolved", "performed", None), ("started", "", None),
                             ("resolved", "not_performed", None), ("bogus", "", None)):
        with pytest.raises(sqlite3.DatabaseError):
            raw.execute("INSERT INTO effect_events (key, event, code, result_ref, at) "
                        "VALUES ('eitl-k', ?, ?, ?, 'now')", (event, code, ref))
    raw.execute("INSERT INTO effect_events (key, event, code, result_ref, at) "
                "VALUES ('eitl-k', 'unknown', 'x', NULL, 'now')")
    with pytest.raises(sqlite3.DatabaseError):  # not_performed needs its proof reference
        raw.execute("INSERT INTO effect_events (key, event, code, result_ref, at) "
                    "VALUES ('eitl-k', 'resolved', 'not_performed', NULL, 'now')")
    for sql in ("UPDATE effect_events SET event = 'succeeded'", "DELETE FROM effect_events",
                "UPDATE effects SET request_digest = 'other'", "DELETE FROM receipts",
                "DELETE FROM records", "INSERT OR REPLACE INTO receipts SELECT * FROM receipts"):
        with pytest.raises(sqlite3.DatabaseError):
            raw.execute(sql)
    raw.close()


def test_absence_is_not_proof_that_an_effect_never_happened(reg):
    target = Receiver(receipts=False)
    target.fail_after = ConnectionError("lost")
    with pytest.raises(EffectFailed):
        go(reg, target)
    target.seen = "absent"  # the receiver shows nothing, but the sender may still act
    with pytest.raises(LedgerRefused, match="sender_live"):
        resolve(reg.ledger, target, "eitl-k")
    with pytest.raises(LedgerRefused, match="not_proven"):  # nor can anyone just say so
        reg.ledger.resolve_not_performed("eitl-k", authority_ended="", read_back="absent")
    assert reg.ledger.effect("eitl-k").state == "unknown"
    target.authority = "credential cred-1 expired at 2026-11-01T00:00:00Z"
    assert resolve(reg.ledger, target, "eitl-k") == "not_performed"
    event, code, ref = reg.ledger.effect("eitl-k").events[-1]
    assert (event, code) == ("resolved", "not_performed")
    assert json.loads(ref) == {"target": "fake.target", "key": "eitl-k",
                               "request_digest": digest({"amount": 5, "account": "a1"}),
                               "authority_ended": digest(target.authority)}


def test_a_positive_read_back_resolves_as_performed(reg):
    target = Receiver(receipts=False)
    target.fail_after = ConnectionError("lost")
    with pytest.raises(EffectFailed):
        go(reg, target)
    target.seen = "performed"
    assert resolve(reg.ledger, target, "eitl-k") == "performed"
    assert reg.ledger.effect("eitl-k").settled


def test_successors_block_on_any_unsettled_predecessor_in_their_scope(reg):
    ledger = reg.ledger
    target = Receiver(receipts=False)
    ledger.claim("eitl-p", scope="approval/refunds/r1", workflow_id="wf-1", occurrence="o",
                 kind="k", target=target.name, request_digest="d", receipts=False, deadline=None)
    ledger.intend("eitl-p", {"eitl-c": "attempt/c/0"}, kind="attempt", target="plugin.attempt")
    for state in ("intent", "started", "unknown"):
        with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
            ledger.admit("approval/refunds/r1", "wf-2")
        if state == "intent":
            ledger.reconcile_child("eitl-c", "done")
        elif state == "started":
            ledger.mark_unknown("eitl-p", "gone")
    ledger.admit("approval/refunds/r1", "wf-1")  # the same request attaches
    ledger.admit("approval/refunds/r2", "wf-2")  # another scope is unaffected
    target.authority, target.seen = "lease expired", "absent"
    resolve(ledger, target, "eitl-p")
    ledger.admit("approval/refunds/r1", "wf-2")


def test_command_receipts_return_the_original_result_and_refuse_a_changed_request(reg):
    first = record("noise_floor", {"criteria": {}})
    assert reg.record_evidence([first], request_id="wf-1/record") == [first["id"]]
    assert reg.record_evidence([first], request_id="wf-1/record") == [first["id"]]
    other = record("noise_floor", {"criteria": {"decision": {}}})
    with pytest.raises(LedgerRefused, match="changed_request"):
        reg.record_evidence([other], request_id="wf-1/record")
    assert reg.record(other["id"], "noise_floor") is None
    with pytest.raises(Refused, match="evidence"):
        reg.record_evidence([first | {"criteria": {"forged": 1}}], request_id="wf-1/forged")


def test_a_failed_change_writes_neither_the_change_nor_the_receipt(reg):
    def change():
        reg.ledger.put_records([record("noise_floor", {"criteria": {}})])
        raise RuntimeError("disk full")
    records = reg._db.execute("SELECT count(*) FROM records").fetchone()
    with pytest.raises(RuntimeError):
        reg.ledger.command("wf-1/x", "test", {}, change)
    assert reg._db.execute("SELECT count(*) FROM receipts").fetchone() == (0,)
    assert reg._db.execute("SELECT count(*) FROM records").fetchone() == records


def test_concurrent_claims_of_one_key_dispatch_once(tmp_path):
    path = tmp_path / "register.sqlite3"
    new_register(path).close()
    claims, barrier = [], threading.Barrier(6)

    def claim():
        ledger = open_ledger(path)
        barrier.wait()
        claims.append(ledger.claim("eitl-k", scope="s", workflow_id="wf", occurrence="o", kind="k",
                                   target="t", request_digest="d", receipts=False, deadline=None))
    threads = [threading.Thread(target=claim) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(c.dispatch for c in claims) == 1


def test_the_ledger_tables_are_part_of_the_register_self_check(tmp_path):
    path = tmp_path / "register.sqlite3"
    new_register(path).close()
    raw = sqlite3.connect(path, isolation_level=None)
    raw.execute("DROP TRIGGER effect_events_follow_lifecycle")
    raw.close()
    with pytest.raises(Refused, match="corrupt_register"):
        open_ledger(path)
    with pytest.raises(Refused, match="corrupt_register"):
        new_register(path)


class Plugin:
    def __init__(self):
        self.issued = []
        self.lose_response = False

    def grant_full_case(self, case_id, *, actor):
        token = f"tok-{CANARY}-{len(self.issued)}"
        self.issued.append(token)
        if self.lose_response:
            raise ConnectionError("connection reset")
        return token


def test_a_grant_is_issued_at_most_once_and_its_token_never_reaches_the_register(reg):
    plugin = Plugin()
    token = issue_grant(reg.ledger, lambda: plugin.grant_full_case("case_001", actor="ana"),
                        case_id="case_001", actor="ana", request_id="grant-1")
    assert token in plugin.issued
    with pytest.raises(LedgerRefused, match="already_requested"):
        issue_grant(reg.ledger, lambda: plugin.grant_full_case("case_001", actor="ana"),
                    case_id="case_001", actor="ana", request_id="grant-1")
    assert len(plugin.issued) == 1
    assert CANARY not in "\n".join(reg._db.iterdump())


def test_a_lost_grant_response_is_unknown_and_is_not_retried(reg):
    plugin = Plugin()
    plugin.lose_response = True
    with pytest.raises(LedgerRefused, match="unknown"):
        issue_grant(reg.ledger, lambda: plugin.grant_full_case("case_001", actor="ana"),
                    case_id="case_001", actor="ana", request_id="grant-2")
    plugin.lose_response = False
    with pytest.raises(LedgerRefused, match="already_requested"):
        issue_grant(reg.ledger, lambda: plugin.grant_full_case("case_001", actor="ana"),
                    case_id="case_001", actor="ana", request_id="grant-2")
    assert len(plugin.issued) == 1  # issued once, by the lost call; never again
    (grant,) = reg.ledger.effects(scope="grant/case_001")
    assert (grant.kind, grant.guarantee, grant.state) == ("grant_full_case", "at_most_once", "unknown")
    assert CANARY not in "\n".join(reg._db.iterdump())


def test_a_receivers_own_unknown_receipt_is_unknown_here(reg):
    class Claimed(Receiver):
        def perform(self, key, request, register):
            raise TargetUnknown()
    target = Claimed(receipts=True)
    with pytest.raises(EffectFailed):
        go(reg, target)
    # A receipt-keeping receiver that says "claimed, no result" is asked again on
    # retry (it stays started); it never becomes a refusal.
    assert reg.ledger.effect("eitl-k").state == "started"


def test_only_the_effects_own_receiver_can_resolve_it(reg):
    """The original receiver's sender is still live; an unrelated adapter whose own
    credential expired and which sees nothing proves nothing about it."""
    original = Receiver(receipts=False, name="original.target")
    original.fail_after = ConnectionError("lost")
    with pytest.raises(EffectFailed):
        go(reg, original)
    unrelated = Receiver(receipts=False, name="unrelated.target")
    unrelated.authority, unrelated.seen = "unrelated credential expired", "absent"
    with pytest.raises(LedgerRefused, match="wrong_target"):
        resolve(reg.ledger, unrelated, "eitl-k")
    assert reg.ledger.effect("eitl-k").state == "unknown"
    with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
        reg.ledger.admit("approval/refunds/r1", "a-successor")


def test_a_positive_read_back_passes_the_same_result_check_as_perform(reg):
    target = Receiver(receipts=False)
    target.fail_after = ConnectionError("lost")
    with pytest.raises(EffectFailed):
        go(reg, target)
    target.read_back = lambda key: ("performed", {"ref": f"done-{CANARY}"})
    with pytest.raises(LedgerRefused, match="invalid_result"):
        resolve(reg.ledger, target, "eitl-k")
    assert reg.ledger.effect("eitl-k").state == "unknown"
    assert CANARY not in "\n".join(reg._db.iterdump())


def test_nothing_dispatches_without_the_scopes_reservation_or_past_an_unsettled_predecessor(reg):
    target = Receiver(receipts=True)
    with pytest.raises(EffectFailed, match="not_admitted"):  # never reserved
        perform(reg, target, "eitl-a", scope="approval/refunds/r1", workflow_id="wf-1",
                occurrence="submit/1", kind="submit", request={"amount": 5, "account": "a1"},
                deadline=None)
    assert reg.ledger.effect("eitl-a") is None and target.executions == {}  # nothing written
    reg.ledger.reserve("approval/refunds/r1", "wf-1")
    with pytest.raises(LedgerRefused, match="scope_reserved"):  # one request per scope
        reg.ledger.reserve("approval/refunds/r1", "wf-2")
    lossy = Receiver(receipts=False)
    lossy.fail_after = ConnectionError("lost")
    with pytest.raises(EffectFailed, match="unknown"):
        go(reg, lossy, key="eitl-b")
    # Even if wf-2 got in (a release written by hand), it can't dispatch past the unknown.
    raw = sqlite3.connect(reg._db.execute("PRAGMA database_list").fetchone()[2], isolation_level=None)
    raw.execute("INSERT INTO reservations VALUES ('wf-1', 'released', 'approval/refunds/r1', NULL, 'now')")
    raw.execute("INSERT INTO reservations VALUES ('wf-2', 'reserved', 'approval/refunds/r1', NULL, 'now')")
    raw.close()
    with pytest.raises(EffectFailed, match="not_admitted"):
        perform(reg, target, "eitl-c", scope="approval/refunds/r1", workflow_id="wf-2",
                occurrence="submit/1", kind="submit", request={"amount": 5, "account": "a1"},
                deadline=None)
    assert target.executions == {}


def test_a_released_request_is_never_started_again_and_release_waits_for_every_effect(reg):
    ledger = reg.ledger
    ledger.reserve("s", "wf-1")
    ledger.claim("eitl-k", scope="s", workflow_id="wf-1", occurrence="o", kind="k", target="t",
                 request_digest="d", receipts=False, deadline=None)
    assert ledger.release("wf-1") is False  # started, not settled
    ledger.finish("eitl-k", "succeeded")
    assert ledger.release("wf-1") is True
    with pytest.raises(LedgerRefused, match="already_ran"):
        ledger.reserve("s", "wf-1")
    ledger.reserve("s", "wf-2")


def test_a_contained_attempt_stops_blocking_successors_but_never_settles(reg):
    """Decision 41: an unknown attempt whose claim was its recorded request, with no
    egress, holds back no successor and no reservation; the evidence it stands behind
    stays undecided, and a late result still resolves it."""
    ledger = reg.ledger
    ledger.reserve("approval/refunds/r1", "wf-1")
    ledger.claim("eitl-p", scope="approval/refunds/r1", workflow_id="wf-1", occurrence="o", kind="submit",
                 target="plugin.submit_run", request_digest="d", receipts=True, deadline=None)
    ledger.finish("eitl-p", "succeeded", result_ref='{"operation_id": "op"}')
    ledger.intend("eitl-p", {"eitl-c": "attempt/c/0"}, kind="attempt", target="plugin.attempt")
    evidence = canonical_json({"request_sha256": "a" * 64, "egress": "none"}).decode()
    ledger.reconcile_child("eitl-c", "contained")  # no evidence: unknown, still blocking
    assert ledger.effect("eitl-c").state == "unknown"
    with pytest.raises(LedgerRefused, match="predecessor_unsettled"):
        ledger.admit("approval/refunds/r1", "wf-2")
    assert not ledger.release("wf-1")
    ledger.reconcile_child("eitl-c", "contained", evidence)
    effect = ledger.effect("eitl-c")
    assert effect.events[-1] == ("contained", "a matching claim with no egress", evidence)
    assert not effect.settled and not effect.blocks
    assert ledger.unsettled_under(["eitl-p"]) == [effect]  # it never counts
    ledger.admit("approval/refunds/r1", "wf-2")
    assert ledger.release("wf-1")  # its scope is free for the next request
    ledger.reconcile_child("eitl-c", "late")  # the sender resumed and finished
    assert ledger.effect("eitl-c").events[-1][:2] == ("resolved", "performed")


def test_only_an_unknown_planned_attempt_can_be_contained(reg):
    ledger = reg.ledger
    ledger.claim("eitl-k", scope="s", workflow_id="wf", occurrence="o", kind="attempt", target="t",
                 request_digest="d", receipts=False, deadline=None)
    ledger.claim("eitl-p", scope="s", workflow_id="wf", occurrence="p", kind="submit", target="t",
                 request_digest="d", receipts=True, deadline=None)
    ledger.intend("eitl-p", {"eitl-c": "attempt/c/0"}, kind="attempt", target="plugin.attempt")
    ledger.reconcile_child("eitl-c", "started")
    raw = sqlite3.connect(reg._db.execute("PRAGMA database_list").fetchone()[2], isolation_level=None)
    insert = ("INSERT INTO effect_events (key, event, code, result_ref, at) "
              "VALUES (?, 'contained', 'c', ?, 'now')")
    with pytest.raises(sqlite3.DatabaseError):  # still started, not unknown
        raw.execute(insert, ("eitl-c", "{}"))
    ledger.mark_unknown("eitl-k", "gone")
    ledger.reconcile_child("eitl-c", "unknown")
    for key, ref in (("eitl-k", "{}"), ("eitl-c", None)):  # no parent; no evidence
        with pytest.raises(sqlite3.DatabaseError):
            raw.execute(insert, (key, ref))
    raw.execute(insert, ("eitl-c", "{}"))
    raw.close()
