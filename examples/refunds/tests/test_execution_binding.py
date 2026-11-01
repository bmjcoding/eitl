"""A check binds everything that executes: the target's code and the provider
module it imports, its rules and prompt, the runtime and the model route.
Changing any of them makes the check stale; runs execute only checked bytes."""

import json
import shutil

import pytest

from eitl.execution import LocalExecutor
from eitl.plugin import PluginRefused
from refunds.plugin import RefundsPlugin

from conftest import IDENTITIES, LOCAL, TARGET


@pytest.fixture
def target_copy(tmp_path):
    copy = tmp_path / "target"
    shutil.copytree(TARGET, copy, ignore=shutil.ignore_patterns("tests", "__pycache__"))
    return copy


def make(target, store, **kwargs):
    kwargs.setdefault("executor", LocalExecutor())
    kwargs.setdefault("execution", LOCAL)
    return RefundsPlugin(target, store, identities=IDENTITIES, **kwargs)


def closed_case(plugin):
    return next(c["case_id"] for c in plugin._cases(plugin.describe()["source_ref"]).values()
                if c["account_status"] == "closed")


def approve_everything(target):
    policy = target / "refunds" / "policy.py"
    text = policy.read_text()
    for old, new in (('"decision": rule.decision,', '"decision": "approve",'),
                     ('"refund_cents": case["amount_cents"] if rule.decision == "approve" else 0,',
                      '"refund_cents": case["amount_cents"],')):
        assert old in text
        text = text.replace(old, new)
    policy.write_text(text)


def run(plugin, check, case_id, key):
    op = plugin.submit_run({"kind": "baseline", "check_evidence_id": check["id"],
                            "case_ids": [case_id], "repeats": 1}, idempotency_key=key)
    plugin.run_pending()
    return plugin.get_operation(op)


def test_code_changed_on_the_host_after_a_check_never_runs_under_that_check(target_copy, tmp_path):
    plugin = make(target_copy, tmp_path / "store.sqlite3")
    check = plugin.check([], base_ref=plugin.describe()["source_ref"])
    case_id = closed_case(plugin)
    approve_everything(target_copy)  # now approves and credits closed accounts

    view = run(plugin, check, case_id, "after-edit")

    (attempt,) = plugin._attempts(view["id"])
    decision = json.loads(plugin._blob(attempt["output_digest"]))
    assert decision["decision"] == "deny" and decision["refund_cents"] == 0
    assert "outbox/refunds.jsonl" not in attempt["files"]


def test_the_changed_code_is_a_new_tree_and_its_own_check_runs_that_code(target_copy, tmp_path):
    before = make(target_copy, tmp_path / "store.sqlite3")
    approve_everything(target_copy)
    after = make(target_copy, tmp_path / "store.sqlite3")
    assert after.describe()["source_ref"] != before.describe()["source_ref"]
    check = after.check([], base_ref=after.describe()["source_ref"])
    assert not check["passed"]
    assert not check["invariants"]["closed_account_never_credited"]["passed"]


def test_a_check_is_stale_under_another_model_route(target_copy, tmp_path):
    store = tmp_path / "store.sqlite3"
    first = make(target_copy, store)
    check = first.check([], base_ref=first.describe()["source_ref"])
    other = make(target_copy, store, model="fake-keyword-2")
    with pytest.raises(PluginRefused, match="stale_check"):
        other.submit_run({"kind": "baseline", "check_evidence_id": check["id"],
                          "case_ids": ["case_001"], "repeats": 1}, idempotency_key="k")


class OtherRuntime(LocalExecutor):
    def describe(self):
        return super().describe() | {"runtime": "cpython 9.9"}


def test_a_check_is_stale_under_another_runtime(target_copy, tmp_path):
    store = tmp_path / "store.sqlite3"
    first = make(target_copy, store)
    check = first.check([], base_ref=first.describe()["source_ref"])
    other = make(target_copy, store, executor=OtherRuntime())
    with pytest.raises(PluginRefused, match="stale_check"):
        other.submit_run({"kind": "baseline", "check_evidence_id": check["id"],
                          "case_ids": ["case_001"], "repeats": 1}, idempotency_key="k")


def test_queued_work_never_runs_under_a_different_route_than_was_checked(target_copy, tmp_path):
    store = tmp_path / "store.sqlite3"
    first = make(target_copy, store)
    check = first.check([], base_ref=first.describe()["source_ref"])
    op = first.submit_run({"kind": "baseline", "check_evidence_id": check["id"],
                           "case_ids": ["case_001"], "repeats": 1}, idempotency_key="k")
    worker = make(target_copy, store, model="fake-keyword-2")
    worker.run_pending()
    view = worker.get_operation(op)
    assert view["status"] == "failed"
    assert [a["status"] for a in view["attempts"]] == ["stale_check"]
    assert worker.model_calls == 0


def test_check_evidence_names_the_tree_runtime_and_model(plugin):
    check = plugin.check([], base_ref=plugin.describe()["source_ref"])
    execution = check["execution"]
    assert execution["tree"] == check["candidate_ref"]
    assert execution["model"] == {"provider": "fake-keyword", "model": "fake-keyword-1"}
    assert execution["runtime"]["runtime"]
    tree = plugin._tree(check["candidate_ref"])
    assert {"refunds/policy.py", "refunds/agent.py", "refunds/attempt.py", "refunds/invariants.py",
            "refunds/check_main.py", "vendor/eitl/providers.py"} <= set(tree)
