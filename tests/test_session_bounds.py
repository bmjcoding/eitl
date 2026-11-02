"""The session assistant's work is bounded, and a malformed request is a recorded
refusal: tool calls and bytes per reply, paged reads, cut lines, a search that
stops at its limit, a model context with a budget, answers and turns with a size."""

import tracemalloc

import pytest

from eitl import assistant as assistant_module
from eitl import sessions
from eitl.assistant import Assistant, context
from eitl.canonical import canonical_json, digest_bytes
from eitl.providers import ModelResponse
from eitl.register import MAX_TURN_BYTES, Refused
from eitl.sessions import Snapshot, run_tool
from helpers import rid
from test_sessions import opened, restated, triaged, yes


class Asks:
    """A model that always answers with the same tool calls, or the same text."""

    def __init__(self, calls=(), text='{"text": "done"}'):
        self.calls, self.text, self.requests = tuple(calls), text, []

    def complete(self, request):
        self.requests.append(request)
        return ModelResponse(self.text, "m", "fake", "in-process", tool_calls=self.calls)


def snapshot(text: str, path="prompts/large.md") -> Snapshot:
    return Snapshot({}, [], {path: {"text": text, "digest": digest_bytes(text.encode()), "kind": "prompt"}}, [])


def test_a_reply_runs_at_most_max_calls_tool_calls_however_many_are_asked_for(reg):
    session = opened(reg)
    added = Assistant(Asks([{"name": "unknown", "input": {}}] * 25), "m", max_steps=1).reply(
        reg, session, actor="ana")
    assert len([t for t in added if t["kind"] == "tool"]) == assistant_module.MAX_CALLS == 12
    added = Assistant(Asks([{"name": "get_case_view", "input": {}}] * 5), "m").reply(reg, session, actor="ana")
    assert len([t for t in added if t["kind"] == "tool"]) == 12 and added[-1]["kind"] == "message"
    assert "reached its limit" in added[-1]["body"]["text"]


def test_a_reply_stops_at_its_deadline(reg):
    session = opened(reg)
    ticks = iter(range(0, 1000, 25))  # every look at the clock is 25 s later
    model = Asks([{"name": "get_case_view", "input": {}}])
    added = Assistant(model, "m", max_steps=8, deadline=60, clock=lambda: next(ticks)).reply(
        reg, session, actor="ana")
    assert len(model.requests) == 2  # asked at 25 s and 50 s; at 75 s it stops
    assert added[-1]["body"]["text"].startswith("(I stopped: this reply reached its limit")


def test_a_reply_stops_at_its_byte_budget(reg, monkeypatch):
    monkeypatch.setattr(assistant_module, "MAX_REPLY_BYTES", 400)
    session = opened(reg)
    added = Assistant(Asks([{"name": "read_file", "input": {"path": "rules/refunds.toml"}}] * 3), "m").reply(
        reg, session, actor="ana")
    tools = [t for t in added if t["kind"] == "tool"]
    assert len(tools) < 12 and "reached its limit" in added[-1]["body"]["text"]
    # Within one model response too: ten reads asked at once stop at the budget.
    added = Assistant(Asks([{"name": "read_file", "input": {"path": "rules/refunds.toml"}}] * 10), "m",
                      max_steps=1).reply(reg, session, actor="ana")
    assert sum(len(canonical_json(t["body"])) for t in added[:-1]) < 400 <= sum(
        len(canonical_json(t["body"])) for t in added) and len(added) < 10


def test_search_numbers_lines_and_cuts_them():
    found = run_tool(snapshot("a\nneedle " + "x" * 1000 + "\nb\nneedle\n"), "search", {"text": "needle"})["result"]
    assert [(m["line"], len(m["text"])) for m in found["matches"]] == [(2, sessions.MAX_LINE + 1), (4, 6)]
    assert "more" not in found


def test_reads_come_a_page_at_a_time_with_long_lines_cut():
    one_line = run_tool(snapshot("x" * 2_000_000), "read_file", {"path": "prompts/large.md"})["result"]
    assert len(one_line["text"]) == sessions.MAX_LINE + 1 and one_line["next"] is None
    many = snapshot("".join(f"line {i}\n" for i in range(1, 1001)))
    first = run_tool(many, "read_file", {"path": "prompts/large.md"})["result"]
    assert first["text"].splitlines()[-1] == "line 200" and first["next"] == "201" and first["lines"] == 1000
    last = run_tool(many, "read_file", {"path": "prompts/large.md", "from_line": "801"})["result"]
    assert last["text"].splitlines()[0] == "line 801" and last["next"] is None
    assert "error" in run_tool(many, "read_file", {"path": "prompts/large.md", "from_line": "0"})


def test_search_stops_at_its_limit_without_building_every_match():
    large = snapshot("hit\n" * 100_000)
    tracemalloc.start()
    found = run_tool(large, "search", {"text": "hit"})["result"]
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert len(found["matches"]) == sessions.MAX_MATCHES and found["more"] is True
    assert [m["line"] for m in found["matches"][:3]] == [1, 2, 3]
    assert peak < 3_000_000  # the review measured 27.6 MB building all 100,000 rows first


@pytest.mark.parametrize("name, arguments", [
    ("read_file", {"path": []}), ("read_file", {"path": {}}), ("read_file", {"path": 1}),
    ("edit_file", {"path": {}, "old": "x", "new": "y"}), ("edit_file", {"path": "p", "old": None, "new": "y"}),
    ("search", {"text": ["hit"]}), ("read_file", {"path": "prompts/large.md", "extra": "x"}),
])
def test_a_malformed_argument_is_a_recorded_tool_error(reg, name, arguments):
    assert "error" in run_tool(snapshot("text\n"), name, arguments)
    session = opened(reg)
    added = Assistant(Asks([{"name": name, "input": arguments}]), "m", max_steps=1).reply(reg, session, actor="ana")
    assert "error" in added[0]["body"]["output"]


def request_bytes(request) -> int:
    """The whole request as the budget measures it: system, tools and messages."""
    return len(canonical_json({"system": request.system, "tools": list(request.tools),
                               "messages": list(request.messages)}))


def test_the_whole_request_fits_its_budget_and_omissions_are_recorded(reg):
    session = opened(reg)
    for i in range(30):
        reg.say(session, f"{i}: " + "a long message " * 1500, actor="ana", request_id=rid())
    model = Asks()
    Assistant(model, "m").reply(reg, session, actor="ana")
    (request,) = model.requests
    assert request_bytes(request) <= assistant_module.MAX_CONTEXT_BYTES
    sent = request.messages
    assert sent[0]["kind"] == "start" and sent[1]["kind"] == "omitted" and sent[-1]["content"]["text"].startswith("29:")
    turns = reg.session(session, actor="ana")["turns"]
    (recorded,) = [t for t in turns if t["kind"] == "context"]  # what was left out, kept with the transcript
    assert recorded["body"]["omitted"] == sent[1]["content"]["omitted"] and recorded["body"]["omitted"][0][0] == 2
    assert len(turns) == 33  # start, 30 messages, the context note, the answer
    messages, omitted = context(turns[:3])
    assert omitted == [] and messages[1]["kind"] == "message"  # nothing left out


def test_the_ruling_and_the_latest_request_are_always_in_the_context(reg):
    """After a yes, eight long messages: the triage, restatement and yes are still
    sent, so an edit is never made under a confirmation the model didn't see."""
    session = opened(reg)
    triage_ = triaged(reg, session)
    said = restated(reg, session, "Refunds above 500.50 EUR require manual review.")
    confirmation = yes(reg, session)
    for i in range(8):
        reg.say(session, f"{i}" + "x" * 20000, actor="ana", request_id=rid())
    model = Asks([{"name": "get_case_view", "input": {}}])
    Assistant(model, "m", max_steps=1).reply(reg, session, actor="ana")
    sent = model.requests[0].messages
    ids = {(m["kind"], canonical_json(m["content"])) for m in sent}
    for turn in (triage_, said, confirmation):
        assert (turn["kind"], canonical_json(turn["body"])) in ids
    assert sent[-1]["content"]["text"].startswith("7")  # the expert's latest message
    assert request_bytes(model.requests[0]) <= assistant_module.MAX_CONTEXT_BYTES


@pytest.mark.parametrize("oversized", ["latest message", "start"])
def test_when_the_pinned_context_cannot_fit_no_model_is_asked_and_the_reason_is_recorded(reg, monkeypatch, oversized):
    session = opened(reg)
    if oversized == "latest message":
        reg.say(session, "PLEASE EXPLAIN THIS: " + "x" * 140_000, actor="ana", request_id=rid())
    else:  # a start trace (the case view) larger than the whole budget
        monkeypatch.setattr(assistant_module, "MAX_CONTEXT_BYTES", 2000)
    model = Asks()
    (stopped,) = Assistant(model, "m").reply(reg, session, actor="ana")
    assert model.requests == []
    assert (stopped["role"], stopped["kind"]) == ("platform", "context")
    assert "no model was asked" in stopped["body"]["stopped"] and stopped["body"]["needed"] > stopped["body"]["budget"]


def test_an_oversized_argument_is_a_recorded_tool_error_and_nothing_runs(reg, monkeypatch):
    ran = []
    monkeypatch.setattr(assistant_module, "run_tool", lambda *a: ran.append(a) or {"result": "ran"})
    session = opened(reg)
    bad = {"name": "read_file", "input": {"path": "x" * 300_000}}
    (tool,) = Assistant(Asks([bad]), "m", max_steps=1).reply(reg, session, actor="ana")
    assert ran == [] and tool["kind"] == "tool" and "nothing was run" in tool["body"]["output"]["error"]
    assert isinstance(tool["body"]["call"]["input"], str) and len(tool["body"]["call"]["input"]) <= 1000


def test_tool_errors_never_echo_a_whole_argument():
    long_path = "p" * 100_000
    error = run_tool(snapshot("text\n"), "read_file", {"path": long_path})["error"]
    assert len(error) <= 500


def test_an_unconvertible_line_number_is_a_recorded_tool_error(reg):
    assert "error" in run_tool(snapshot("text\n"), "read_file", {"path": "prompts/large.md", "from_line": "\u00b2"})
    session = opened(reg)
    call = {"name": "read_file", "input": {"path": "rules/refunds.toml", "from_line": "\u00b2"}}
    (tool,) = Assistant(Asks([call]), "m", max_steps=1).reply(reg, session, actor="ana")
    assert "from_line" in tool["body"]["output"]["error"]


def test_answers_are_cut_and_oversized_turns_refused_before_they_are_journaled(reg):
    session = opened(reg)
    (said,) = Assistant(Asks(text="y" * 100_000), "m").reply(reg, session, actor="ana")
    assert len(said["body"]["text"]) == assistant_module.MAX_ANSWER
    with pytest.raises(Refused, match="too_large"):
        reg.say(session, "z" * (MAX_TURN_BYTES + 1), actor="ana", request_id=rid())


def test_an_oversized_tool_output_is_replaced_by_an_error_before_it_is_journaled(reg, monkeypatch):
    monkeypatch.setattr(assistant_module, "run_tool", lambda *a: {"result": "r" * 100_000})
    session = opened(reg)
    (tool,) = Assistant(Asks([{"name": "list_rulings_in_scope", "input": {}}]), "m", max_steps=1).reply(
        reg, session, actor="ana")
    assert tool["body"]["output"] == {"error": f"the output was over {assistant_module.MAX_OUTPUT} bytes"}
