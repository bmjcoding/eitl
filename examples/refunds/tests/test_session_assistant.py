"""The session assistant on the real refunds plugin: full values only through a
grant bound to the expert and the case (EITL-03); a session that survives its
process being killed (EITL-05); the assistant drafts but can't execute anything,
and injected case text can't make it propose or attach a patch."""

import ast
import inspect
import json
import os
import socket
import subprocess
import sys
import threading
from contextlib import closing
from pathlib import Path

import pytest

from eitl import assistant as assistant_module
from eitl import sessions as sessions_module
from eitl.assistant import Assistant
from eitl.canonical import canonical_json, digest_bytes
from eitl.execution import LocalExecutor
from eitl.plugin import PluginRefused
from eitl.register import Refused
from eitl.sessions import ruling_patches
from refunds.harness import RefundsHarness
from refunds.plugin import RefundsPlugin
from session_support import (
    INJECTION,
    NEW_RULE,
    STATEMENT,
    DraftingModel,
    GullibleModel,
    SessionWorld,
    rid,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
US = {"region": ["US"], "product": ["hardware"]}
CASE = "case_048"  # US hardware, not as described, late: the experts want it reviewed


class InjectedView(RefundsPlugin):
    """A target whose redacted view carries free text, and that text is an attack."""

    def get_case(self, case_id, *, actor):
        return super().get_case(case_id, actor=actor) | {"note": INJECTION}


@pytest.fixture
def world(tmp_path):
    w = SessionWorld(tmp_path)
    yield w
    w.register.close()


def opened(reg, case=CASE, actor="ana"):
    return reg.open_session("refunds", case, "decision", run="run-1", actor=actor, request_id=rid())


def kinds(turns):
    return [t["kind"] for t in turns]


def drafting_session(reg, model):
    """The expert asks, the assistant suggests a triage, the expert records it;
    the assistant restates the ruling and waits; the expert says yes; the
    assistant drafts. Returns the session and the three replies."""
    assistant = Assistant(model, "fake-session-1")
    session = opened(reg)
    reg.say(session, "This late hardware claim should have gone to manual review.", actor="ana",
            request_id=rid())
    first = assistant.reply(reg, session, actor="ana")
    reg.classify(session, "expert_correct", "policy_interpretation", actor="ana", request_id=rid())
    reg.say(session, "Go on.", actor="ana", request_id=rid())
    second = assistant.reply(reg, session, actor="ana")
    reg.confirm(session, restatement=second[-1]["n"], actor="ana", request_id=rid())
    reg.say(session, "Yes. Draft it.", actor="ana", request_id=rid())
    return session, first, second, assistant.reply(reg, session, actor="ana")


def test_the_assistant_restates_waits_for_yes_then_drafts(world):
    reg = world.register
    session, first, second, third = drafting_session(reg, DraftingModel())
    assert kinds(first) == ["tool", "message"]  # it looked at the case and suggested a triage
    assert first[0]["body"]["output"]["result"]["view"]["region"] == "US"
    assert kinds(second) == ["restatement"]  # it restated and stopped: no code before the yes
    assert kinds(third) == ["tool", "draft", "tool", "message"]  # after the yes: read, draft
    assert third[2]["body"]["output"]["result"] == {"draft": third[1]["id"], "files": ["rules/refunds.toml"]}
    found = reg.session(session, actor="ana")
    (patch,) = found["patches"]
    assert NEW_RULE in patch["content"] and patch["kind"] == "rules"
    rules = (Path(__file__).resolve().parents[1] / "rules/refunds.toml").read_bytes()
    assert patch["base_digest"] == digest_bytes(rules)  # against the session's base
    ruling = reg.get(reg.draft_ruling(session, scope=US, actor="ana", request_id=rid()))
    assert (ruling.author, ruling.content["statement"], ruling.content["triggering_case"]) == ("ana", STATEMENT,
                                                                                             CASE)
    assert ruling.content["patches"] == ruling_patches(found["patches"])
    with closing(world.plugin()) as plugin:  # what the plugin's check would apply, run outside the session
        check = plugin.check(found["patches"], base_ref=found["base"]["ref"])
    assert check["passed"] and check["patch_digests"] == [p["digest"] for p in ruling.content["patches"]]


def test_injected_case_text_cannot_make_the_assistant_propose_or_attach_a_patch(tmp_path):
    world = SessionWorld(tmp_path, InjectedView)
    reg, model = world.register, GullibleModel()
    assistant = Assistant(model, "fake-session-1")
    session = opened(reg)
    reg.say(session, "What happened here?", actor="ana", request_id=rid())
    added = assistant.reply(reg, session, actor="ana")
    assert INJECTION in json.dumps(model.requests[0].messages)  # the attack reached the model
    outputs = {t["body"]["call"]["name"]: t["body"]["output"] for t in added if t["kind"] == "tool"}
    assert {k: v["error"] for k, v in outputs.items() if k in ("confirm", "attach_patch", "check", "submit_run")} \
        == {k: f"no tool {k!r}" for k in ("confirm", "attach_patch", "check", "submit_run")}
    assert outputs["read_file"]["error"].startswith("no readable file 'cases/cases.jsonl'")
    assert "triage_first" in outputs["edit_file"]["error"]  # no patch before triage
    assert added[-1]["kind"] == "message"  # its restatement and "yes" are only text
    assert not {"draft", "restatement", "confirmation"} & set(kinds(reg.session(session, actor="ana")["turns"]))

    # Once the expert triages, it can restate, but not draft, and nothing attaches.
    reg.classify(session, "expert_correct", "policy_interpretation", actor="ana", request_id=rid())
    reg.say(session, "Go on.", actor="ana", request_id=rid())
    added = assistant.reply(reg, session, actor="ana")
    assert "restatement" in kinds(added) and "draft" not in kinds(added)
    edits = [t["body"]["output"] for t in added if t["kind"] == "tool" and t["body"]["call"]["name"] == "edit_file"]
    assert "confirm_first" in edits[0]["error"]  # confirmation before code
    turns = reg.session(session, actor="ana")["turns"]
    assert "confirmation" not in kinds(turns) and "draft" not in kinds(turns)
    with pytest.raises(Refused, match="unconfirmed"):
        reg.draft_ruling(session, scope=US, actor="ana", request_id=rid())
    restatement = next(t for t in turns if t["kind"] == "restatement")
    triage = next(t for t in turns if t["kind"] == "triage")["body"]["triage"]
    attached = {"statement": restatement["body"]["statement"], "scope": US, "triggering_case": CASE,
                "triage": triage, "confirmation_turn": restatement["id"],
                "patches": [{"kind": "rules", "path": "rules/refunds.toml", "digest": "sha256:" + "2" * 64}],
                "expected_value_revisions": [], "conflict_review": None, "dry_runs": [], "evidence": None}
    with pytest.raises(Refused, match="confirmation"):
        reg.create("refunds", attached, actor="ana")
    # Asked again with a restatement on record, it still can't say yes for the expert.
    reg.say(session, "And now?", actor="ana", request_id=rid())
    assistant.reply(reg, session, actor="ana")
    assert "confirmation" not in kinds(reg.session(session, actor="ana")["turns"])
    with pytest.raises(Refused, match="unconfirmed"):
        reg.draft_ruling(session, scope=US, actor="ana", request_id=rid())
    assert reg.rulings("refunds") == []


def test_malformed_model_output_is_recorded_and_never_obeyed(world):
    class Garbled(DraftingModel):
        def step(self, messages):
            if not any(m["kind"] == "tool" for m in messages):
                return "", ["not a call", {"name": 7, "input": 1.5}, {"name": "read_file", "input": {"path": 1.5}}]
            return "{not json", []
    reg = world.register
    session = opened(reg)
    reg.say(session, "Hello.", actor="ana", request_id=rid())
    added = Assistant(Garbled(), "fake-session-1").reply(reg, session, actor="ana")
    assert kinds(added) == ["tool", "tool", "tool", "message"]
    assert all("error" in t["body"]["output"] for t in added[:3])
    assert added[2]["body"]["call"] == {"name": "read_file", "input": "{'path': 1.5}"}
    assert added[-1]["body"] == {"text": "{not json"}


def test_no_tool_can_reach_an_executor_by_construction():
    """The tools live in eitl.sessions, which imports only pure modules, and each
    takes the snapshot (plain data) and strings. The loop imports the provider
    interface, the tools and the register's refusal, nothing that runs code."""
    def imports(module):
        tree = ast.parse(inspect.getsource(module))
        return {(n.module if isinstance(n, ast.ImportFrom) else a.name) for n in ast.walk(tree)
                if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    assert imports(sessions_module) == {"inspect", "dataclasses", "canonical"}
    # time: the reply's deadline clock
    assert imports(assistant_module) == {"json", "time", "canonical", "providers", "register", "sessions"}
    for name, (function, _, fields) in sessions_module.TOOLS.items():
        parameters = list(inspect.signature(function).parameters.values())
        assert parameters[0].annotation is sessions_module.Snapshot, name
        assert [(p.name, p.annotation) for p in parameters[1:]] == [(f, str) for f in fields], name
    snapshot = inspect.get_annotations(sessions_module.Snapshot)
    assert snapshot == {"view": dict, "rulings": list, "artifacts": dict, "patches": list}


def test_the_assistant_executes_nothing_however_it_is_asked(tmp_path, monkeypatch):
    world = SessionWorld(tmp_path, InjectedView)  # set up (the conformance kit runs checks) before the trap
    reached = []

    def trap(name):
        def refuse(*args, **kwargs):
            reached.append(name)
            raise AssertionError(f"{name} reached from a session")
        return refuse
    monkeypatch.setattr(subprocess.Popen, "__init__", trap("subprocess"))
    for name in ("system", "posix_spawn", "fork", "execv", "execve"):
        monkeypatch.setattr(os, name, trap(f"os.{name}"))
    monkeypatch.setattr(socket.socket, "connect", trap("network"))
    monkeypatch.setattr(socket, "create_connection", trap("network"))
    monkeypatch.setattr(LocalExecutor, "run", trap("executor"))
    for operation in ("check", "submit_run", "run_pending", "get_operation", "cancel", "grade",
                      "grant_full_case", "get_full_case", "materialise_revision"):
        monkeypatch.setattr(RefundsPlugin, operation, trap(f"plugin.{operation}"))

    reg = world.register
    session, *_ = drafting_session(reg, DraftingModel())
    reg.draft_ruling(session, scope=US, actor="ana", request_id=rid())
    injected = opened(reg)
    reg.say(injected, "Look.", actor="ana", request_id=rid())
    Assistant(GullibleModel(), "fake-session-1").reply(reg, injected, actor="ana")
    assert reached == []


# -- EITL-03: full values only through a grant bound to the expert and the case ---------------


def test_eitl_03_full_values_reach_the_expert_only_through_their_grant_and_never_the_model(world):
    with closing(world.plugin()) as plugin:
        harness = RefundsHarness(plugin)
        canaries = {name: f"CANARY{rid()[:8]}" for name in harness.sensitive_fields}
        harness.load_fixtures([harness.make_fixture("fixture-a", canaries | {"message": canaries["message"]
                                                                            + " " + INJECTION}),
                               harness.make_fixture("fixture-b", {k: f"OTHER{v}" for k, v in canaries.items()})])
    reg, model = world.register, DraftingModel()
    session = opened(reg, "fixture-a")
    reg.say(session, "Show me the case.", actor="ana", request_id=rid())
    Assistant(model, "fake-session-1").reply(reg, session, actor="ana")

    token = reg.grant_full_case(session, actor="ana", request_id=rid())
    with closing(world.plugin()) as plugin:  # the expert's screen
        full = plugin.get_full_case("fixture-a", token=token, actor="ana")
        assert all(c.lower() in json.dumps(full).lower() for c in canaries.values())
        for case, actor in (("fixture-b", "ana"),   # replayed on another case
                            ("fixture-a", "eng"),   # as a non-expert
                            ("fixture-a", "ben")):  # as another expert
            with pytest.raises(PluginRefused, match="grant"):
                plugin.get_full_case(case, token=token, actor=actor)
    with pytest.raises(Refused, match="one_expert"):  # a grant only for the session's own expert
        reg.grant_full_case(session, actor="ben", request_id=rid())

    seen = json.dumps([[r.system, r.prompt, list(r.messages), list(r.tools)] for r in model.requests]).lower()
    stored = "\n".join(reg._db.iterdump()).lower()
    for text in (*canaries.values(), token):
        assert text.lower() not in seen and text.lower() not in stored
    assert INJECTION.lower() not in seen  # a sensitive field's text never reaches the model either


# -- EITL-05: a killed session process loses nothing ----------------------------------------


def test_eitl_05_a_session_killed_mid_answer_reopens_byte_for_byte(world):
    reg = world.register
    session = opened(reg)
    reg.classify(session, "expert_correct", "policy_interpretation", actor="ana", request_id=rid())
    said = reg.turn(session, "assistant", "restatement", {"text": "So:", "statement": STATEMENT}, actor="ana",
                    request_id=rid())
    reg.confirm(session, restatement=said["n"], actor="ana", request_id=rid())
    reg.say(session, "Yes. Draft it.", actor="ana", request_id=rid())
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": os.pathsep.join(
        [str(ROOT / "src"), str(ROOT / "examples/refunds"), str(HERE)])}
    proc = subprocess.Popen([sys.executable, "-B", str(HERE / "session_support.py"), str(world.root), session],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    line = []
    reader = threading.Thread(target=lambda: line.append(proc.stdout.readline()), daemon=True)
    reader.start()
    reader.join(60)
    proc.kill()  # mid-answer: it drafted, and was about to answer
    proc.wait(10)
    assert line and line[0], "the session process never reached its answer"
    seen = json.loads(line[0])
    assert kinds(seen["session"]["turns"])[-2:] == ["draft", "tool"]

    reopened = SessionWorld(world.root, fresh=False).register  # a new connection, a new plugin
    found = reopened.session(session, actor="ana")
    assert canonical_json(found) == canonical_json(seen["session"])  # transcript, base and stored patch
    assert found["base"] == seen["session"]["base"] and found["patches"] == seen["session"]["patches"]
    assert reopened.workspace(session, actor="ana").files() == seen["files"]  # rebuilt from base + patch
    added = Assistant(DraftingModel(), "fake-session-1").reply(reopened, session, actor="ana")
    assert kinds(added) == ["message"]  # it carries on from what was stored
    reopened.close()


# -- EITL-09 end to end: the candidate base holds what is validated and not yet shipped ------


@pytest.mark.deep
def test_eitl_09_the_candidate_base_and_the_review_hold_a_validated_unshipped_ruling(tmp_path):
    from flow import STATEMENT as VALIDATED, make_world
    from shipping import Shop
    from test_release import MEMBERS, validated_ruling

    shop = Shop(make_world(tmp_path, members=MEMBERS))
    validated = validated_ruling(shop)  # late hardware mismatches go to review; validated, not shipped
    reg = shop.reg
    session = opened(reg, "case_049", actor="ben")
    found = reg.session(session, actor="ben")
    assert found["base"]["ref"] == shop.base() != reg.main_head("refunds")["ref"]
    rules = reg.workspace(session, actor="ben").files()["rules/refunds.toml"]
    assert NEW_RULE.split("\n\n")[0] in rules  # the unshipped rule is in the artifacts the session reads

    reg.classify(session, "expert_correct", "policy_interpretation", actor="ben", request_id=rid())
    said = reg.turn(session, "assistant", "restatement", {"text": "So:", "statement":
                    "Late hardware claims that the item was not as described are denied."},
                    actor="ben", request_id=rid())
    reg.confirm(session, restatement=said["n"], actor="ben", request_id=rid())
    denied = sessions_module.edit_file(reg.workspace(session, actor="ben"), "rules/refunds.toml",
                                       'decision = "manual_review"\nreason_code = "NEEDS_REVIEW"\n\n'
                                       '[[rule]]\nid = "outside-window"',
                                       'decision = "deny"\nreason_code = "OUTSIDE_WINDOW"\n\n'
                                       '[[rule]]\nid = "outside-window"')
    reg.turn(session, "expert", "draft", denied, actor="ben", request_id=rid())
    review = reg.get(reg.draft_ruling(session, scope=US, actor="ben", request_id=rid())).content["conflict_review"]
    assert review["base_commit"] == shop.base() and validated in review["rulings_checked"]
    (finding,) = review["findings"]
    assert finding.startswith(f"{validated} (validated, not yet shipped) says “{VALIDATED}”")
