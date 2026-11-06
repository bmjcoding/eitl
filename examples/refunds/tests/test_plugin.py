"""The plugin's operations and their guarantees."""

import errno
import json
import sqlite3
import subprocess
import threading
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import pytest

from eitl.canonical import digest_bytes
from eitl.execution import LocalExecutor
from eitl.ids import utc_now
from eitl.plugin import OPERATIONS, PluginRefused
from refunds.plugin import RefundsPlugin

TARGET = Path(__file__).resolve().parents[1]
RULES = (TARGET / "rules/refunds.toml").read_text()
GOLDEN_IDS = [json.loads(line)["case_id"]
              for line in (TARGET / "cases/cases.jsonl").read_text().splitlines()]

# The ruling the planted disagreements call for, as a rules patch.
RULING_PATCH = RULES.replace(
    '[[rule]]\nid = "outside-window"',
    '[[rule]]\nid = "late-hardware-mismatch"\n'
    'when = { product = "hardware", category = "not_as_described", outside_window = true }\n'
    'decision = "manual_review"\nreason_code = "NEEDS_REVIEW"\n\n'
    '[[rule]]\nid = "outside-window"',
)


def rules_patch(plugin, content):
    base = plugin.describe()["source_ref"]
    return [{"kind": "rules", "path": "rules/refunds.toml",
             "base_digest": digest_bytes(RULES.encode()), "content": content}], base


def run(plugin, kind, check, case_ids, key, repeats=1):
    operation = plugin.submit_run({"kind": kind, "check_evidence_id": check["id"],
                                   "case_ids": case_ids, "repeats": repeats},
                                  idempotency_key=key)
    plugin.run_pending()
    return plugin.get_operation(operation)


def failing_cases(grading):
    return sorted({r["case_id"] for r in grading["results"] if r["result"] != "pass"})


@pytest.mark.deep
def test_baseline_and_dry_run_over_the_golden_cases(plugin):
    base = plugin.describe()["source_ref"]
    clean = plugin.check([], base_ref=base)
    baseline = run(plugin, "baseline", clean, GOLDEN_IDS, "baseline-1")
    assert baseline["status"] == "succeeded" and len(baseline["attempts"]) == 50
    assert len({a["sandbox_id"] for a in baseline["attempts"]}) == 50  # one sandbox per attempt
    before = failing_cases(plugin.grade(baseline["id"]))
    assert len(before) == 3

    patches, base = rules_patch(plugin, RULING_PATCH)
    check = plugin.check(patches, base_ref=base)
    assert check["passed"] and check["footprint"]["files"] == ["rules/refunds.toml"]
    dry = run(plugin, "dry_run", check, GOLDEN_IDS, "dry-1")
    assert failing_cases(plugin.grade(dry["id"])) == []
    assert dry["evidence_id"] != baseline["evidence_id"]


def test_a_patch_that_breaks_an_invariant_fails_check_and_never_reaches_the_model(plugin):
    bad = RULES.replace('when = { account_status = "closed" }', 'when = { account_status = "x" }')
    patches, base = rules_patch(plugin, bad)
    check = plugin.check(patches, base_ref=base)
    assert not check["passed"]
    assert not check["invariants"]["closed_account_never_credited"]["passed"]
    with pytest.raises(PluginRefused, match="check_failed"):
        plugin.submit_run({"kind": "dry_run", "check_evidence_id": check["id"],
                           "case_ids": GOLDEN_IDS[:1], "repeats": 1}, idempotency_key="k")
    assert plugin.model_calls == 0


@pytest.mark.parametrize("change, error", [
    ({"path": "rules/../config/eitl/golden.toml"}, "allowlist"),
    ({"path": "config/eitl/golden.toml"}, "allowlist"),
    ({"kind": "prompt"}, "kind"),
    ({"base_digest": "sha256:" + "1" * 64}, "does not apply"),
    ({"content": "x" * 70_000}, "content"),
])
def test_patches_that_do_not_apply_are_refused_by_check(plugin, change, error):
    patches, base = rules_patch(plugin, RULES)
    check = plugin.check([patches[0] | change], base_ref=base)
    assert not check["applies"] and not check["passed"]
    assert any(error in e for e in check["errors"])


def test_golden_membership_cannot_be_written_through_the_plugin(plugin):
    public = {n for n in dir(RefundsPlugin) if not n.startswith("_")}
    extras = public - set(OPERATIONS)
    # materialise_revision writes expected values (signed revisions), never membership;
    # export_tree writes inert git objects, never a ref; recover_attempts reads
    # attempt receipts back, never membership; expected_revision reads a revision's
    # id and hash; restore_revision undoes one signed revision's line, nothing else.
    assert extras == {"run_pending", "model_calls", "conformance_load_fixtures",
                      "conformance_remove_fixtures", "materialise_revision", "profile",
                      "close", "export_tree", "import_tree", "recover_attempts", "expected_revision",
                      "restore_revision", "read_check", "recover_receipts"}
    golden = plugin.get_golden(plugin.describe()["source_ref"])
    assert len(golden["cases"]) == 50 and golden["version"] == 0
    assert "message" not in json.dumps(golden)


def test_concurrent_duplicate_submissions_start_exactly_one_operation(make_plugin):
    plugins = [make_plugin() for _ in range(4)]
    clean = plugins[0].check([], base_ref=plugins[0].describe()["source_ref"])
    request = {"kind": "baseline", "check_evidence_id": clean["id"], "case_ids": GOLDEN_IDS[:2],
               "repeats": 1}
    ids, barrier = [], threading.Barrier(len(plugins))

    def submit(p):
        barrier.wait()
        ids.append(p.submit_run(dict(request), idempotency_key="same"))

    threads = [threading.Thread(target=submit, args=(p,)) for p in plugins]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(set(ids)) == 1
    assert plugins[0]._db.execute("SELECT count(*) FROM attempts").fetchone()[0] == 2


def test_terminal_operations_never_restart_even_via_raw_sql(plugin):
    clean = plugin.check([], base_ref=plugin.describe()["source_ref"])
    done = run(plugin, "baseline", clean, GOLDEN_IDS[:1], "k1")
    with pytest.raises(sqlite3.DatabaseError):
        plugin._db.execute("UPDATE operations SET status = 'queued' WHERE id = ?", (done["id"],))
    assert plugin.cancel(done["id"])["status"] == "succeeded"


def test_case_grants_expire(make_plugin):
    now = [utc_now()]
    plugin = make_plugin(clock=lambda: now[0], grant_ttl=timedelta(minutes=5))
    token = plugin.grant_full_case("case_001", actor="ana")
    assert plugin.get_full_case("case_001", token=token, actor="ana")["message"]
    now[0] += timedelta(minutes=6)
    with pytest.raises(PluginRefused, match="grant"):
        plugin.get_full_case("case_001", token=token, actor="ana")


def test_redacted_views_carry_no_customer_text(plugin):
    view = plugin.get_case("case_001", actor="eng")
    text = json.dumps(view)
    for value in ("Test Customer 001", "customer001@example.test", "acct_0001"):
        assert value not in text


def test_evidence_records_the_sandbox_and_the_model_actually_used(plugin):
    clean = plugin.check([], base_ref=plugin.describe()["source_ref"])
    done = run(plugin, "baseline", clean, ["case_001"], "k2")
    (attempt,) = done["attempts"]
    assert attempt["sandbox_id"].startswith("local:") and attempt["per_run_isolation"] is False
    assert attempt["model"] == [{"provider": "fake", "model": "fake-keyword-1",
                                 "transport": "in-process", "route": "",
                                 "input_tokens": attempt["model"][0]["input_tokens"],
                                 "output_tokens": attempt["model"][0]["output_tokens"],
                                 "latency_ms": 0}]


class CountingExecutor(LocalExecutor):
    def __init__(self):
        super().__init__()
        self.completed = 0

    def run(self, request):
        result = super().run(request)
        if not request.run_key.startswith("check_"):  # count case attempts only
            self.completed += 1
        return result


def _two_queued_runs(plugin):
    clean = plugin.check([], base_ref=plugin.describe()["source_ref"])
    request = {"kind": "baseline", "check_evidence_id": clean["id"], "case_ids": ["case_001"],
               "repeats": 1}
    return (request, plugin.submit_run(request, idempotency_key="first"),
            plugin.submit_run(request, idempotency_key="second"))


def test_a_transient_full_disk_fails_one_attempt_visibly_and_the_queue_moves_on(make_plugin):
    executor = CountingExecutor()
    plugin = make_plugin(executor=executor)
    request, first, second = _two_queued_runs(plugin)
    full = OSError(errno.ENOSPC, "No space left on device")
    with patch("eitl.execution.tempfile.mkdtemp", side_effect=full):
        plugin.run_pending(limit=1)
    plugin.run_pending()  # the disk has space again

    failed = plugin.get_operation(first)
    assert failed["status"] == "failed"
    assert [(a["status"], a["error"], a["retryable"]) for a in failed["attempts"]] == [
        ("error", "OSError errno 28", True)]
    assert plugin.get_operation(second)["status"] == "succeeded"
    assert executor.completed == 1 and plugin.model_calls == 1
    retry = plugin.submit_run(request, idempotency_key="first-retry")
    plugin.run_pending()
    assert plugin.get_operation(retry)["status"] == "succeeded"


def test_a_failed_write_after_an_attempt_ran_never_runs_it_twice(make_plugin):
    executor = CountingExecutor()
    plugin = make_plugin(executor=executor)
    _, first, second = _two_queued_runs(plugin)
    original = RefundsPlugin._put_blob
    calls = {"failed": False}

    def full_once(self, data):
        # The first write after the attempt ran (its request was recorded before).
        if executor.completed == 1 and not calls["failed"]:
            calls["failed"] = True
            raise OSError(errno.ENOSPC, "No space left on device")
        return original(self, data)

    with patch.object(RefundsPlugin, "_put_blob", full_once):
        plugin.run_pending()

    assert calls["failed"]
    # The process ran, so a lost result is unknown: never rerun, never counted.
    (lost,) = plugin.get_operation(first)["attempts"]
    assert (lost["status"], lost["counts_for_approval"]) == ("unknown", False)
    assert plugin.get_operation(first)["status"] == "failed"
    assert plugin.get_operation(second)["status"] == "succeeded"
    assert executor.completed == 2  # one run per operation; the first was not rerun


class _FullDisk:
    """The plugin's connection on a full disk: error records can't be written."""

    def __init__(self, connection):
        self._connection = connection

    def execute(self, sql, *args):
        if sql.startswith("UPDATE attempts SET status = ?, record = ?") and "'pending'" in sql:
            raise sqlite3.OperationalError("database or disk is full")
        return self._connection.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self._connection, name)


def test_an_attempt_whose_result_and_error_were_both_lost_is_never_run_again(make_plugin):
    # One full-disk episode: capturing the attempt's output fails after its
    # process ran, and recording that error fails too. When space returns, the
    # attempt becomes a terminal error, never a second execution.
    executor = CountingExecutor()
    plugin = make_plugin(executor=executor)
    request, first, second = _two_queued_runs(plugin)
    real_write = Path.write_bytes
    launched = []
    real_run = subprocess.run

    def counting_run(*args, **kwargs):
        done = real_run(*args, **kwargs)
        if args[0][-1] == "inputs/refunds/attempt.py":
            launched.append(done.returncode)
        return done

    def stdout_full(path, data):
        if path.parts[-2:] == ("logs", "stdout"):
            raise OSError(errno.ENOSPC, "No space left on device")
        return real_write(path, data)

    with patch("subprocess.run", counting_run):
        with patch.object(Path, "write_bytes", stdout_full), \
                patch.object(plugin, "_db", _FullDisk(plugin._db)), \
                pytest.raises(sqlite3.OperationalError):
            plugin.run_pending(limit=1)
        assert launched == [0]
        assert [a["status"] for a in plugin.get_operation(first)["attempts"]] == ["started"]

        assert plugin.submit_run(request, idempotency_key="first") == first
        plugin.run_pending()  # the disk has space again

    assert launched == [0, 0]  # one process per operation: the first never ran twice
    (lost,) = plugin.get_operation(first)["attempts"]
    assert (lost["status"], lost["error"], lost["counts_for_approval"]) == (
        "unknown", "started; result unavailable", False)
    assert plugin.get_operation(first)["status"] == "failed"
    assert plugin.get_operation(second)["status"] == "succeeded"
