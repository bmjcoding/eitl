"""Remote plugin successes/refusals/failures through actual Temporal histories."""

import asyncio
import secrets
import uuid
from contextlib import closing

import pytest

from remote_support import Lab
from flow import RULING_RULES, create_ruling, make_world
from refunds.harness import RefundsHarness
from refunds.plugin import RefundsPlugin
from refunds.policy import SENSITIVE_FIELDS
from eitl.plugin import PluginRefused

pytest.importorskip("temporalio")
from durable_support import local_env, running, readable  # noqa: E402
from eitl.durable.activities import Activities  # noqa: E402
from eitl.durable.worker import start_approval_run  # noqa: E402
from test_durable import request_for  # noqa: E402
from temporalio.client import WorkflowFailureError  # noqa: E402

pytestmark = pytest.mark.temporal


def test_remote_histories_errors_and_platform_stores_are_redacted(tmp_path):
    world = make_world(tmp_path)
    canary = "CANARY" + secrets.token_hex(12)
    class Faults(RefundsPlugin):
        mode = None
        def submit_run(self, request, *, idempotency_key):
            if self.mode == "refused":
                raise PluginRefused("unknown_case", canary)
            return super().submit_run(request, idempotency_key=idempotency_key)
        def get_golden(self, ref):
            if self.mode == "failure":
                try:
                    raise KeyError(canary)
                except KeyError as cause:
                    raise RuntimeError(canary) from cause
            return super().get_golden(ref)
    world.plugin_class = Faults
    original_factory = world.plugin
    with closing(original_factory()) as p:
        fixture_id = "fixture-" + secrets.token_hex(4)
        fields = {k: canary + k for k in SENSITIVE_FIELDS}
        p.conformance_load_fixtures([RefundsHarness(p).make_fixture(fixture_id, fields)])
    lab = Lab(tmp_path / "remote", target=world.target, factory=original_factory)
    for grant in lab.case_grants.values():
        grant.add(fixture_id)
    world.plugin = lambda: lab.plugin
    token = lab.plugin.grant_full_case(fixture_id, actor="ana")
    full = lab.plugin.get_full_case(fixture_id, token=token, actor="ana")
    assert all(v.lower() in full[k].lower() for k, v in fields.items())
    histories, results = [], []
    async def main():
        async with await local_env() as env:
            queue = "q-" + uuid.uuid4().hex
            activities = Activities(world.root / "register.sqlite3", world.plugin)
            async with running(env.client, activities, queue=queue):
                for mode in (None, "refused", "failure"):
                    Faults.mode = mode
                    patches = world.patches(RULING_RULES)
                    ruling = create_ruling(world, patches, triggering=fixture_id)
                    req = request_for(world, ruling, patches)
                    handle = await start_approval_run(env.client, world.root / "register.sqlite3", req, task_queue=queue)
                    try:
                        results.append(await handle.result())
                    except WorkflowFailureError:
                        results.append("failed")
                    raw = (await handle.fetch_history()).to_json()
                    histories.append(readable(raw))
                    (tmp_path / f"remote-history-{mode or 'success'}.json").write_text(raw)
                    Faults.mode = None
    try:
        asyncio.run(main())
        assert results[0].startswith("sha256:") and results[1:] == ["failed", "failed"]
        platform = "\n".join(world.register._db.iterdump())
        logs = (lab.root / "proxy.log").read_text()
        logs += "".join(p.read_text() for p in (lab.root / "audit").glob("*.jsonl"))
        for secret in [canary, *fields.values(), token, lab.tokens["plugin"].read_text(), lab.tokens["source"].read_text()]:
            assert secret.lower() not in (platform + logs + "".join(histories)).lower()
        assert not any('File "' in text for text in histories)
        assert len(histories) == 3
    finally:
        Faults.mode = None
        world.register.close()
        lab.close()
