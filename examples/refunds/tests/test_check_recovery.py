"""Check recovery retains one immutable request and never authorizes dispatch.

The CLI fixture tests protocol plumbing. Real receiver tests and the native
lab test separately establish its non-dispatching behavior and isolation.
"""

import asyncio
import json
import shutil
import sqlite3
import subprocess
import sys
import threading
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from eitl.canonical import digest
from eitl.effects import EffectFailed, perform
from eitl.evaluation import PluginCheck, store_patches
from eitl.execution import LocalExecutor
from eitl.plugin import PluginRefused
from flow import make_world
from test_attempt_recovery import Died, FAKE_EXECUTION, Lab, lose_answers, submit
from test_sweep import Closed


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def check(plugin, key="original"):
    return plugin.check([], base_ref=plugin.describe()["source_ref"], idempotency_key=key)


def test_check_request_is_committed_before_dispatch_and_lost_answer_recovers(lab, make_plugin):
    p = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    run = p._executor.run
    seen = []

    def observe(request):
        assert not p._db.in_transaction
        stored = json.loads(p._db.execute("SELECT run_request FROM check_receipts").fetchone()[0])
        assert p._request_from_body(stored, request.run_key) == request
        assert stored["executor"] == p._executor.describe()
        seen.append(request.run_key)
        return run(request)
    p._executor.run = observe
    lose_answers(p._executor)
    result = check(p)
    assert result["passed"] and seen == ["check/original"] and lab.launches() == 1
    assert check(make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)) == result
    assert "--replay-only" in lab.runs()[-1]
    assert lab.launches() == 1


@pytest.mark.parametrize("point,launched", [("prepare", 0), ("persisted", 0), ("completed", 1),
                                             ("record", 1), ("committed", 1)])
def test_death_at_each_check_boundary(point, launched, lab, make_plugin):
    p = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    name = {"prepare": "_prepare_check", "persisted": "_dispatch_check", "completed": "_commit_check",
            "record": "_put_record", "committed": "_commit_check"}[point]
    real = getattr(p, name)

    def die(*args, **kwargs):
        if point in ("record", "committed"):
            real(*args, **kwargs)
        raise Died()
    setattr(p, name, die)
    with pytest.raises(Died):
        check(p)
    assert lab.launches() == launched
    if point == "record":
        assert p._db.execute("SELECT count(*) FROM records WHERE kind = 'check'").fetchone()[0] == 0
        assert p._db.execute("SELECT record_id FROM check_receipts").fetchone()[0] is None
    p.close()
    later = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    if point == "persisted":
        for _ in range(2):
            with pytest.raises(PluginRefused, match="unknown_result"):
                check(later)
        assert lab.launches() == 0 and not lab.receipt("check/original").exists()
    else:
        result = check(later)
        assert result["passed"] and check(later) == result and lab.launches() == 1


@pytest.mark.parametrize("change", ["runtime", "image", "interpreter", "egress", "model", "proxy"])
def test_recovery_uses_original_bytes_and_binding(change, lab, make_plugin):
    p = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    original = p._execution(p.describe()["source_ref"])
    lab.control(hold_record=True)
    with pytest.raises(PluginRefused, match="unknown_result"):
        check(p)
    lab.release("check/original")
    executor, config, kwargs = lab.executor(), FAKE_EXECUTION, {}
    if change == "runtime":
        executor._image = "registry.example/other@sha256:" + "b" * 64
    elif change == "proxy":
        executor._proxy_image = "registry.example/proxy@sha256:" + "b" * 64
    elif change == "image":
        config = replace(config, image="registry.example/other@sha256:" + "b" * 64)
    elif change == "interpreter":
        config = replace(config, interpreter=("/missing/new/python",))
    elif change == "egress":
        config = replace(config, allow=("new.example:443",))
    else:
        kwargs["model"] = "new-model"
    later = make_plugin(executor=executor, execution=config, **kwargs)
    result = check(later)
    assert result["passed"] and result["execution"] == original["execution"]
    assert result["execution_digest"] == original["execution_digest"] and lab.launches() == 1
    for patches, base in [([{"changed": True}], p.describe()["source_ref"]), ([], "sha256:" + "f" * 64)]:
        with pytest.raises(PluginRefused, match="idempotency_key_reused"):
            later.check(patches, base_ref=base, idempotency_key="original")
    assert check(later) == result and lab.launches() == 1


def test_two_plugin_instances_never_take_over_a_check_dispatch(lab, make_plugin):
    first = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    second = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    reached, release, results = threading.Event(), threading.Event(), []
    real = first._dispatch_check

    def paused(*args):
        reached.set()
        assert release.wait(10)
        return real(*args)
    first._dispatch_check = paused
    worker = threading.Thread(target=lambda: results.append(check(first)))
    worker.start()
    try:
        assert reached.wait(5)
        with pytest.raises(PluginRefused, match="unknown_result"):
            check(second)
        assert lab.launches() == 0
    finally:
        release.set()
        worker.join(10)
    assert not worker.is_alive() and len(results) == 1
    assert check(second) == results[0] and lab.launches() == 1


@pytest.mark.parametrize("control,known", [({"force_timeout": True}, True), ({"lost_api": True, "cleanup": {"status": "incomplete", "remaining": ["sandbox"], "foreign": []}}, False),
                                          ({"crash_after_claim": True}, False)])
def test_known_check_failure_and_uncertainty_are_distinct(control, known, lab, make_plugin):
    p = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    lab.control(**control)
    if known:
        result = check(p)
        assert not result["passed"] and result["fast_tests"] == {"check_ran": False}
        assert check(p) == result
    else:
        with pytest.raises(PluginRefused, match="unknown_result"):
            check(p)
        assert p._db.execute("SELECT record_id FROM check_receipts").fetchone()[0] is None
        assert p._db.execute("SELECT status FROM check_receipts").fetchone()[0] == "unknown"


@pytest.mark.parametrize("output", [None, b"garbage", b'{}', b'{"fast_tests": {}, "invariants": {}}',
                                   b'{"fast_tests":{"check_ran":true},"invariants":{}}'])
def test_missing_or_malformed_outputs_never_pass(output, make_plugin):
    class Broken(LocalExecutor):
        def run(self, request):
            record, files = super().run(request)
            files.pop("out/check.json", None)
            if output is not None:
                files["out/check.json"] = output
            return record, files
    assert not check(make_plugin(executor=Broken()))["passed"]


def test_invalid_patches_commit_negative_receipt_without_a_sandbox(lab, make_plugin):
    p = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    result = p.check([{}], base_ref=p.describe()["source_ref"], idempotency_key="invalid")
    assert not result["passed"] and not result["applies"] and lab.launches() == 0
    assert p._db.execute("SELECT record_id, run_request FROM check_receipts").fetchone() == (result["id"], None)
    for statement in ("UPDATE check_receipts SET owner = 'new'", "DELETE FROM check_receipts",
                      "UPDATE check_receipts SET record_id = NULL"):
        with pytest.raises(sqlite3.DatabaseError):
            p._db.execute(statement)


def test_check_without_explicit_receipt_capability_stays_unknown(make_plugin):
    p = make_plugin()
    real = p._executor.run
    def lost(request):
        real(request)
        raise OSError("lost")
    p._executor.run = lost
    with pytest.raises(PluginRefused, match="unknown_result"):
        check(p)
    p._executor.run = lambda *a, **k: pytest.fail("ordinary dispatch used for read-back")
    with pytest.raises(PluginRefused, match="unknown_result"):
        check(p)


def test_mixed_recovery_queue_is_bounded_and_fair(lab, make_plugin):
    from eitl.ids import utc_now
    now = [utc_now()]
    p = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION, clock=lambda: now[0])
    op = submit(p, cases=("case_001", "case_002", "case_003"))
    lab.control(crash_after_claim=True)
    for key in ("a", "b", "c"):
        with pytest.raises(PluginRefused):
            check(p, key)
    p.run_pending()
    asked, status = [], p._executor.status
    p._executor.status = lambda key, **kw: (asked.append((key, kw["budget_s"])), status(key, **kw))[1]
    for _ in range(3):
        assert p.recover_receipts(op, check_keys=("a", "b", "c"), limit=2, budget_s=5) == 2
    assert len({key for key, _ in asked}) == 6 and all(0 < b <= 5 for _, b in asked)
    assert p.recover_receipts(op, check_keys=("a", "b", "c"), limit=8, budget_s=5) == 0
    now[0] += timedelta(seconds=61)
    assert p.recover_receipts(op, check_keys=("a", "b", "c"), limit=2, budget_s=5) == 2
    assert [key for key, _ in asked[-2:]] == [key for key, _ in asked[:2]]
    assert p.recover_receipts(op, check_keys=("a", "b", "c"), limit=8, budget_s=0) == 0


def test_late_check_resolves_original_closed_workflow_without_attempts(tmp_path, lab):
    from eitl.durable.worker import reconcile
    w = make_world(tmp_path / "world")
    w.executor, w.execution = lab.executor(), FAKE_EXECUTION
    reg = w.register
    reg.ledger.reserve("scope", "wf-gone")
    req = {"base_ref": w.base, "patch_set_id": store_patches(reg, [])}
    lab.control(hold_record=True)
    with pytest.raises(EffectFailed, match="transport"):
        perform(reg, PluginCheck(w.plugin), "eitl-late-check", scope="scope", workflow_id="wf-gone",
                occurrence="check/reference", kind="check", deadline=None, request=req)
    assert len(reg.ledger.effects()) == 1
    asyncio.run(reconcile(Closed(), w.root / "register.sqlite3", w.plugin, recover=False))
    before = reg.ledger.effect("eitl-late-check")
    assert before.state == "unknown" and len(before.events) == 2
    lab.release("check/eitl-late-check")
    asyncio.run(reconcile(Closed(), w.root / "register.sqlite3", w.plugin))
    after = reg.ledger.effect("eitl-late-check")
    assert after.events[:2] == before.events and after.events[-1][:2] == ("resolved", "performed")
    result = json.loads(after.events[-1][2])
    assert result["passed"] and reg.record(result["check_id"], "check")["passed"]
    assert after.key == before.key and after.request == req and lab.launches() == 1
    asyncio.run(reconcile(Closed(), w.root / "register.sqlite3", w.plugin, recover=False))
    assert reg.ledger.reserved() == [] and len(reg.ledger.effects()) == 1
    reg.close()


def test_original_effect_lookup_with_missing_plugin_claim_cannot_dispatch(tmp_path):
    w = make_world(tmp_path / "world")
    reg = w.register
    reg.ledger.reserve("scope", "wf-gone")
    req = {"base_ref": w.base, "patch_set_id": store_patches(reg, [])}
    reg.ledger.claim("eitl-missing-check", scope="scope", workflow_id="wf-gone", occurrence="check",
                     kind="check", target=PluginCheck.name, request_digest=digest(req), receipts=True,
                     deadline=None, request=req)
    reg.ledger.mark_unknown("eitl-missing-check", "closed")
    with closing(w.plugin()) as p:
        p._executor.run = lambda *a, **k: pytest.fail("dispatch used during recovery")
        assert p._db.execute("SELECT count(*) FROM check_receipts").fetchone()[0] == 0
    w.executor.run = lambda *a, **k: pytest.fail("dispatch used during recovery")
    PluginCheck(w.plugin).recover(reg, reg.ledger.effect("eitl-missing-check"))
    assert reg.ledger.effect("eitl-missing-check").state == "unknown"
    reg.close()


@pytest.mark.parametrize("point,launched", [("prepare", 0), ("persisted", 0), ("completed", 1), ("record", 1)])
def test_real_process_death_retains_one_original_check(point, launched, lab, make_plugin, tmp_path):
    p = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    base = p.describe()["source_ref"]
    p.close()
    root = Path(__file__).resolve().parents[3]
    script = tmp_path / "crash.py"
    script.write_text('''import json, os, sys
from pathlib import Path
root, store, receipts, point, base = sys.argv[1:]
sys.path[:0] = [str(Path(root)/"src"), str(Path(root)/"examples/refunds"), str(Path(root)/"examples/refunds/tests")]
from conftest import IDENTITIES, TARGET
from test_attempt_recovery import Lab, FAKE_EXECUTION
from refunds.plugin import RefundsPlugin
lab = Lab(Path(receipts).parent)
p = RefundsPlugin(TARGET, store, identities=IDENTITIES, executor=lab.executor(), execution=FAKE_EXECUTION)
name = {"prepare":"_prepare_check", "persisted":"_dispatch_check", "completed":"_commit_check", "record":"_put_record"}[point]
real = getattr(p, name)
def crash(*args, **kwargs):
    if point == "record": real(*args, **kwargs)
    os._exit(73)
setattr(p, name, crash)
p.check([], base_ref=base, idempotency_key="original")
''')
    done = subprocess.run([sys.executable, "-I", "-B", str(script), str(root), str(tmp_path / "plugin.sqlite3"),
                           str(lab.receipts), point, base], capture_output=True, timeout=30)
    assert done.returncode == 73, done.stderr.decode()
    assert lab.launches() == launched
    later = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    if point == "persisted":
        with pytest.raises(PluginRefused, match="unknown_result"):
            check(later)
        assert not lab.receipt("check/original").exists() and lab.launches() == 0
    else:
        assert check(later)["passed"] and lab.launches() == 1


def test_check_status_deletion_race_and_older_cli_remain_unknown(lab, make_plugin):
    p = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION)
    lab.control(hold_record=True)
    with pytest.raises(PluginRefused, match="unknown_result"):
        check(p)
    lab.release("check/original")
    status = p._executor.status
    def deleted(key, **kwargs):
        answer = status(key, **kwargs)
        assert answer.state == "completed"
        shutil.rmtree(lab.receipt(key))
        return answer
    p._executor.status = deleted
    with pytest.raises(PluginRefused, match="unknown_result"):
        check(p)
    assert lab.launches() == 1 and not lab.receipt("check/original").exists()
    p._executor.status = status
    lab.control(reject_replay=True)
    with pytest.raises(PluginRefused, match="unknown_result"):
        check(p)
    assert lab.launches() == 1


def test_check_specific_activity_timeout_bounds_the_actual_runner():
    from eitl.blacksand import KILL_WAIT_S, RUNNER_MARGIN_S, TERMINATE_GRACE_S
    from eitl.durable.workflows import CHECK_EFFECT, EFFECT
    from refunds.plugin import ATTEMPT_TIMEOUT_S, READBACK_BUDGET_S
    maximum = ATTEMPT_TIMEOUT_S + RUNNER_MARGIN_S + TERMINATE_GRACE_S + KILL_WAIT_S + READBACK_BUDGET_S
    assert CHECK_EFFECT["start_to_close_timeout"].total_seconds() > maximum
    assert CHECK_EFFECT["schedule_to_close_timeout"] > CHECK_EFFECT["start_to_close_timeout"]
    assert EFFECT["start_to_close_timeout"] == timedelta(seconds=60)
    assert EFFECT["schedule_to_close_timeout"] == timedelta(minutes=5)


def test_live_periodic_sweep_resolves_a_late_closed_check(tmp_path, lab):
    from eitl.durable.worker import sweep_forever
    from eitl.ids import utc_now
    now = [utc_now()]
    w = make_world(tmp_path / "world")
    w.executor, w.execution, w.clock = lab.executor(), FAKE_EXECUTION, lambda: now[0]
    reg = w.register
    reg.ledger.reserve("scope", "wf-gone")
    req = {"base_ref": w.base, "patch_set_id": store_patches(reg, [])}
    lab.control(hold_record=True)
    with pytest.raises(EffectFailed):
        perform(reg, PluginCheck(w.plugin), "eitl-periodic-check", scope="scope", workflow_id="wf-gone",
                occurrence="check/reference", kind="check", deadline=None, request=req)

    async def until(predicate):
        async with asyncio.timeout(10):
            while not predicate():
                await asyncio.sleep(0.02)

    async def run():
        sweep = asyncio.create_task(sweep_forever(Closed(), w.root / "register.sqlite3", w.plugin, every=0.02))
        try:
            await until(lambda: reg.ledger.effect("eitl-periodic-check").state == "unknown")
            # Let the first read finish and back off, then publish the original receipt.
            await asyncio.sleep(0.2)
            lab.release("check/eitl-periodic-check")
            now[0] += timedelta(seconds=61)
            await until(lambda: reg.ledger.effect("eitl-periodic-check").state == "resolved")
            assert not sweep.done()
        finally:
            sweep.cancel()
            try:
                await sweep
            except asyncio.CancelledError:
                pass
    asyncio.run(run())
    assert lab.launches() == 1 and len(reg.ledger.effects()) == 1
    reg.close()


def test_schema_two_is_refused_without_writing_or_migrating(tmp_path, make_plugin):
    store = tmp_path / "plugin.sqlite3"
    db = sqlite3.connect(store)
    db.execute("CREATE TABLE previous_schema (value)")
    db.execute("INSERT INTO previous_schema VALUES ('retained')")
    db.execute("PRAGMA user_version = 2")
    db.commit()
    before = store.read_bytes()
    db.close()
    with pytest.raises(PluginRefused, match="outdated_store"):
        make_plugin()
    assert store.read_bytes() == before


def test_check_lease_expiry_never_grants_a_new_dispatch(lab, make_plugin):
    from eitl.ids import utc_now
    from refunds.plugin import attempt_lease
    now = [utc_now()]
    p = make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION, clock=lambda: now[0])
    real = p._dispatch_check
    def stalled(key, run):
        now[0] += attempt_lease(p._executor) + timedelta(seconds=1)
        return real(key, run)
    p._dispatch_check = stalled
    with pytest.raises(PluginRefused, match="unknown_result"):
        check(p)
    assert lab.launches() == 0
    assert p.recover_receipts(check_keys=("original",), limit=8, budget_s=5) == 1
    with pytest.raises(PluginRefused, match="unknown_result"):
        check(make_plugin(executor=lab.executor(), execution=FAKE_EXECUTION))
    assert lab.launches() == 0


def test_check_receipt_io_follows_local_safety_commits(tmp_path, lab):
    from eitl.durable.worker import reconcile
    w = make_world(tmp_path / "world")
    w.executor, w.execution = lab.executor(), FAKE_EXECUTION
    reg = w.register
    reg.ledger.reserve("scope", "wf-gone")
    req = {"base_ref": w.base, "patch_set_id": store_patches(reg, [])}
    lab.control(hold_record=True)
    with pytest.raises(EffectFailed):
        perform(reg, PluginCheck(w.plugin), "eitl-held-check", scope="scope", workflow_id="wf-gone",
                occurrence="check", kind="check", deadline=None, request=req)
    entered, release = threading.Event(), threading.Event()
    real = w.executor.status
    def held(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return real(*args, **kwargs)
    w.executor.status = held
    async def run():
        sweep = asyncio.create_task(reconcile(Closed(), w.root / "register.sqlite3", w.plugin))
        try:
            assert await asyncio.to_thread(entered.wait, 5)
            assert reg.ledger.effect("eitl-held-check").state == "unknown"
        finally:
            release.set()
        await sweep
    asyncio.run(run())
    assert lab.launches() == 1
    reg.close()


@pytest.mark.temporal
def test_real_closed_workflow_check_resolves_with_worker_and_sweep_alive(tmp_path, lab):
    import uuid
    from temporalio.client import WorkflowFailureError
    from durable_support import local_env, running, readable
    from eitl.durable.activities import Activities
    from eitl.durable.worker import start_noise_floor
    from eitl.durable.workflows import NoiseFloorRequest
    from eitl.ids import utc_now
    w = make_world(tmp_path / "world")
    now = [utc_now()]
    w.executor, w.execution, w.clock = lab.executor(), FAKE_EXECUTION, lambda: now[0]
    base = w.base
    with closing(w.plugin()) as p:
        reference = p._execution(base)["execution_digest"]
    req = NoiseFloorRequest(profile="refunds", profile_version=1, base_ref=base, golden_ref=base,
                            reference=reference, k=1)
    path = w.root / "register.sqlite3"
    activities = Activities(path, w.plugin)
    lab.control(hold_record=True)

    async def run():
        async with await local_env() as env:
            queue = f"q-{uuid.uuid4()}"
            async with running(env.client, activities, queue=queue, register_path=path,
                               sweep_every=0.1, plugin=w.plugin):
                handle = await start_noise_floor(env.client, path, req, task_queue=queue, plugin=w.plugin)
                with pytest.raises(WorkflowFailureError):
                    await handle.result()
                effects = w.register.ledger.effects(workflow_id=req.workflow_id)
                assert len(effects) == 1 and effects[0].target == "plugin.check"
                original = effects[0]
                assert original.state == "unknown"
                lab.release(f"check/{original.key}")
                now[0] += timedelta(seconds=61)
                async with asyncio.timeout(10):
                    while w.register.ledger.effect(original.key).state != "resolved":
                        await asyncio.sleep(0.05)
                final = w.register.ledger.effect(original.key)
                assert final.events[:len(original.events)] == original.events
                assert final.events[-1][:2] == ("resolved", "performed")
                assert len(w.register.ledger.effects(workflow_id=req.workflow_id)) == 1
                with pytest.raises(WorkflowFailureError):
                    await handle.result()  # positive read-back did not restart the failed workflow
                history = readable((await handle.fetch_history()).to_json())
                assert str(tmp_path) not in history and str(lab.receipts) not in history
                assert "cases.json" not in history and "--key=" not in history
                assert "check/reference" in history
                return history
    history = asyncio.run(run())
    assert lab.launches() == 1 and "run_request" not in history
    w.register.close()


def test_reopened_target_files_do_not_replace_original_check_bytes(tmp_path, lab):
    from conftest import IDENTITIES, TARGET
    from refunds.plugin import RefundsPlugin
    target = tmp_path / "target"
    shutil.copytree(TARGET, target, ignore=shutil.ignore_patterns("tests", "__pycache__"))
    store = tmp_path / "retained.sqlite3"
    def plugin():
        return RefundsPlugin(target, store, identities=IDENTITIES, executor=lab.executor(), execution=FAKE_EXECUTION)
    with closing(plugin()) as first:
        base = first.describe()["source_ref"]
        expected = first._execution(base)
        lab.control(hold_record=True)
        with pytest.raises(PluginRefused):
            first.check([], base_ref=base, idempotency_key="original")
    (target / "refunds/check_main.py").write_text("raise RuntimeError('new source must never run')")
    lab.release("check/original")
    with closing(plugin()) as later:
        assert later.describe()["source_ref"] != base
        result = later.check([], base_ref=base, idempotency_key="original")
        assert result["passed"] and result["execution"] == expected["execution"]
    assert lab.launches() == 1


def test_only_check_activities_get_the_longer_timeout_and_keep_identity(monkeypatch):
    from eitl.durable import workflows
    calls = []
    async def execute(name, arg, **options):
        calls.append((name, arg, options))
        return {}
    monkeypatch.setattr(workflows.workflow, "execute_activity", execute)
    async def run():
        runner = workflows._Run()
        await runner._effect("check/reference", "plugin.check", "scope", {})
        await runner._effect("submit/first", "plugin.submit_run", "scope", {})
    asyncio.run(run())
    assert calls[0][0] == calls[1][0] == "perform_effect"
    assert calls[0][2]["activity_id"] == "check/reference"
    assert calls[1][2]["activity_id"] == "submit/first"
    assert calls[0][2]["start_to_close_timeout"] == timedelta(minutes=40)
    assert calls[1][2]["start_to_close_timeout"] == timedelta(seconds=60)


@pytest.mark.parametrize("fast", [{"rules_file_valid": "yes", "prompt_has_placeholders": True},
                                   {"wrong_test": True},
                                   {"rules_file_valid": True, "prompt_has_placeholders": 1}])
def test_truthy_or_substituted_fast_tests_are_not_passing_checks(fast, make_plugin):
    class BadOutput(LocalExecutor):
        def run(self, request):
            record, files = super().run(request)
            output = json.loads(files["out/check.json"])
            output["fast_tests"] = fast
            files["out/check.json"] = json.dumps(output).encode()
            return record, files
    assert not check(make_plugin(executor=BadOutput()))["passed"]


def test_unkeyed_development_check_cannot_complete_a_keyed_claim(make_plugin, monkeypatch):
    p = make_plugin()
    real = p._dispatch_check
    p._dispatch_check = lambda *a: (_ for _ in ()).throw(Died())
    with pytest.raises(Died):
        check(p, "check_collision")
    p._dispatch_check = real
    # Force the unkeyed development run's generated name to equal a caller key.
    # It is a different run from check/check_collision and cannot receipt it.
    monkeypatch.setattr("refunds.plugin.new_id", lambda prefix: "check_collision")
    assert p.check([], base_ref=p.describe()["source_ref"])["passed"]
    assert p._db.execute("SELECT record_id FROM check_receipts").fetchone()[0] is None
    with pytest.raises(PluginRefused, match="unknown_result"):
        check(p, "check_collision")


def test_valid_check_diagnostics_and_extra_boolean_tests_are_retained(make_plugin):
    class Diagnostics(LocalExecutor):
        def run(self, request):
            record, files = super().run(request)
            output = json.loads(files["out/check.json"])
            output["fast_tests"]["extra_test"] = True
            for value in output["invariants"].values():
                value["measurement_id"] = "diagnostic-id"
            files["out/check.json"] = json.dumps(output).encode()
            return record, files
    result = check(make_plugin(executor=Diagnostics()))
    assert result["passed"] and result["fast_tests"]["extra_test"]
    assert all(value["measurement_id"] == "diagnostic-id" for value in result["invariants"].values())


@pytest.mark.parametrize("guard", ["context", "delete", "replace", "complete"])
def test_check_claim_guards_preserve_immutable_ownership_and_results(guard, make_plugin):
    p = make_plugin()
    if guard == "complete":
        assert check(p)["passed"]
        statement, args = "UPDATE check_receipts SET status = 'unknown', record_id = NULL", ()
    else:
        p._dispatch_check = lambda *a: (_ for _ in ()).throw(Died())
        with pytest.raises(Died):
            check(p)
        if guard == "context":
            statement, args = "UPDATE check_receipts SET context = '{}'", ()
        elif guard == "delete":
            statement, args = "DELETE FROM check_receipts", ()
        else:
            args = p._db.execute("SELECT * FROM check_receipts").fetchone()
            statement = "INSERT OR REPLACE INTO check_receipts VALUES (" + ",".join("?" * len(args)) + ")"
    with pytest.raises(sqlite3.DatabaseError):
        p._db.execute(statement, args)
