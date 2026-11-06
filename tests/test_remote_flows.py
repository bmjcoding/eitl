"""Retain original release/engineering/session assertions through real HTTPS RPC."""

import pytest

from eitl.deploy import LocalCoordinator
from eitl.identity import DEVELOPMENT_SIGNING
from eitl.register import Register
from eitl.release import GitShipping
from eitl.remote import RemoteGitRef
from eitl.seals import DEVELOPMENT_SEAL
from remote_support import Lab
from shipping import Shop

pytestmark = pytest.mark.deep


class RemoteShop(Shop):
    def __init__(self, world):
        self.lab = Lab(world.root / "remote", target=world.target, factory=world.plugin)
        world.plugin = lambda: self.lab.plugin
        self.world, self.repo = world, self.lab.remote_repo
        self.shipping = GitShipping(self.repo, world.plugin)
        gates = world.register._gates
        world.register.close()
        world.register = self.reg = Register(world.root / "register.sqlite3", identities=__import__("flow").IDENTITIES,
            signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=gates,
            shipping=self.shipping, plugins={"refunds": world.plugin})
        self.git = RemoteGitRef(self.repo, self.reg.ledger)
        self.coordinator = LocalCoordinator(world.root / "coordinator.sqlite3")
        self.coordinator.install("refunds", self.repo.ref("refs/heads/main"), world.base)
        self.workers = ("w1",)
        self.coordinator.add_worker("refunds", "w1")
        self.reg.observe_main("refunds")

    def close(self):
        self.reg.close()
        self.lab.close()


@pytest.mark.parametrize("name", [
    "test_a_model_swap_ships_only_once_the_lead_has_signed_off_each_case_it_moved",
    "test_a_golden_answer_key_correction_ships_as_its_own_commit_and_reverts_by_commit",
])
def test_original_engineering_and_revision_shipping_assertions_remote(tmp_path, monkeypatch, name):
    import test_engineering as original
    shops = []
    def make(world):
        shop = RemoteShop(world)
        shops.append(shop)
        return shop
    monkeypatch.setattr(original, "Shop", make)
    try:
        getattr(original, name)(tmp_path)
        assert not hasattr(shops[0].repo, "path")
        assert shops[0].git.authority_ended("missing") is None
    finally:
        for shop in shops:
            shop.close()


def test_original_approval_and_release_assertions_remote(tmp_path):
    from flow import make_world
    from test_release import test_merge_needs_the_latest_full_run_to_match_the_head
    shop = RemoteShop(make_world(tmp_path, members=("case_002", "case_047", "case_049")))
    try:
        test_merge_needs_the_latest_full_run_to_match_the_head(shop)
    finally:
        shop.close()


def test_original_session_redacted_tools_and_grants_remote(tmp_path):
    from session_support import SessionWorld
    from test_session_assistant import test_the_assistant_restates_waits_for_yes_then_drafts
    world = SessionWorld(tmp_path)
    lab = Lab(tmp_path / "remote", factory=world.plugin)
    world.plugin = lambda: lab.plugin
    try:
        test_the_assistant_restates_waits_for_yes_then_drafts(world)
        token = lab.plugin.grant_full_case("case_048", actor="ana")
        full = lab.plugin.get_full_case("case_048", token=token, actor="ana")
        text = "\n".join(world.register._db.iterdump())
        for name in ("customer_email", "account_id", "message"):
            assert full[name] not in text
    finally:
        world.register.close()
        lab.close()


def test_actual_model_listener_sees_only_redacted_session_tools(tmp_path):
    import json
    import secrets
    from eitl.assistant import Assistant
    from eitl.proxy_model import ResponsesProvider
    from refunds.harness import RefundsHarness
    from refunds.policy import SENSITIVE_FIELDS
    from remote_support import Upstreams
    from session_support import SessionWorld, rid
    world = SessionWorld(tmp_path)
    canary = "CANARY" + secrets.token_hex(12)
    case = "fixture-" + secrets.token_hex(4)
    with __import__("contextlib").closing(world.plugin()) as p:
        p.conformance_load_fixtures([RefundsHarness(p).make_fixture(case, {k: canary + k for k in SENSITIVE_FIELDS})])
    lab = Lab(tmp_path / "remote", factory=world.plugin, upstream_factory=Upstreams)
    world.plugin = lambda: lab.plugin
    try:
        token = lab.plugin.grant_full_case(case, actor="ana")
        full = lab.plugin.get_full_case(case, token=token, actor="ana")
        assert canary.lower() in full["message"].lower()
        def answer(_):
            if lab.upstream.model_calls == 1:
                return {"object": "response", "status": "completed", "model": "returned-model", "output": [{
                    "type": "function_call", "name": "get_case_view", "call_id": "read-view", "arguments": "{}"}]}
            return {"object": "response", "status": "completed", "model": "returned-model", "output": [{
                "type": "message", "id": "answer", "status": "completed", "role": "assistant", "content": [{
                    "type": "output_text", "text": '{"text":"I have the redacted view."}', "annotations": []}]}]}
        lab.upstream.model_answer = answer
        session = world.register.open_session("refunds", case, "decision", run="run-1", actor="ana", request_id=rid())
        world.register.say(session, "Explain this decision.", actor="ana", request_id=rid())
        turns = Assistant(ResponsesProvider(lab.client, models={"requested-model"}), "requested-model").reply(
            world.register, session, actor="ana")
        assert [t["kind"] for t in turns] == ["tool", "message"]
        assert turns[0]["body"]["output"]["result"]["case_id"] == case
        assert lab.upstream.model_calls == 2
        channels = json.dumps(lab.upstream.requests) + "\n".join(world.register._db.iterdump())
        channels += (lab.root / "proxy.log").read_text()
        channels += "".join(p.read_text() for p in (lab.root / "audit").glob("*.jsonl"))
        for secret in (canary, token, lab.tokens["plugin"].read_text(), lab.upstream.secret):
            assert secret.lower() not in channels.lower()
    finally:
        world.register.close()
        lab.close()
