"""A session through the web service, from the case to a drafted ruling, every
write carrying the turn the expert was shown; and the canary rule: no full case
value or token in any page, log or the register, beyond the grant's own
response."""

import json
import logging

import pytest
from web_support import FLOW, FULL_CASE, SESSION, GrantingPlugin, Web

from eitl.assistant import Assistant
from eitl.providers import ModelResponse

STATEMENT = "Refunds over the cap go to manual review."


class Scripted:
    """The session assistant's model: restate, wait for the yes, then edit the rules."""
    name = "scripted"

    def complete(self, request):
        kinds = [m["kind"] for m in request.messages]
        decided = [k for k in kinds if k in ("triage", "restatement", "confirmation")]
        calls, text = (), json.dumps({"text": "Drafted."})
        if "restatement" not in kinds:
            text = json.dumps({"text": "Is this the ruling?", "restatement": STATEMENT})
        elif decided[-1] == "confirmation" and "draft" not in kinds:
            calls = ({"id": "c1", "name": "edit_file",
                      "input": {"path": "rules/refunds.toml", "old": "cap = 500", "new": "cap = 400"}},)
        return ModelResponse(text=text, model="scripted-1", provider="fake", transport="in-process",
                             tool_calls=calls)


@pytest.fixture
def web(tmp_path):
    w = Web(tmp_path, assistant=Assistant(Scripted(), "scripted-1"))
    yield w
    w.close()


def _fresh():
    import secrets
    return secrets.token_urlsafe(16)


def _write(b, session_id, action, **form):
    latest = b.get(f"/api/sessions/{session_id}").json()["latest_turn"]
    return b.post(f"/api/sessions/{session_id}/{action}", {"turn": str(latest), "request_id": _fresh(), **form})


def _session_to_draft(web, b):
    opened = b.post("/api/profiles/refunds/sessions", {"case_id": "case_8f2c", "field": "decision",
                                                       "run": "run-1", "request_id": _fresh()})
    assert opened.status == 200, opened.text
    session_id = opened.json()["session"]
    assert _write(b, session_id, "classify", verdict="expert_correct", cause="policy_interpretation").status == 200
    assert _write(b, session_id, "assist").status == 200
    shown = b.get(f"/api/sessions/{session_id}").json()
    (restatement,) = [t for t in shown["turns"] if t["kind"] == "restatement"]
    assert restatement["body"]["statement"] == STATEMENT
    done = b.post(f"/api/sessions/{session_id}/confirm", {"restatement": str(restatement["n"]),
                                                          "request_id": _fresh()})
    assert done.status == 200, done.text
    assert _write(b, session_id, "assist").status == 200
    assert b.get(f"/api/sessions/{session_id}").json()["patches"][0]["content"] == "cap = 400\n"
    drafted = _write(b, session_id, "draft", **{"scope.region": "EU", "scope.product": "subscription"})
    assert drafted.status == 200, drafted.text
    return session_id, drafted.json()["ruling"]


def test_an_expert_takes_a_case_to_a_drafted_ruling(web):
    b = web.sign_in("sub-ana")
    session_id, ruling_id = _session_to_draft(web, b)
    ruling = web.seed.get(ruling_id)
    assert (ruling.author, ruling.state, ruling.content["statement"]) == ("ana", "draft", STATEMENT)
    assert [r["id"] for r in b.get("/api/profiles/refunds").json()["my_drafts"]] == [ruling_id]
    page = b.get(f"/sessions/{session_id}")
    assert page.status == 200 and STATEMENT in page.text


def test_a_session_write_must_come_from_the_latest_turn_shown(web):
    b = web.sign_in("sub-ana")
    session_id = b.post("/api/profiles/refunds/sessions", {"case_id": "case_8f2c", "field": "decision",
                                                           "run": "run-1", "request_id": _fresh()}).json()["session"]
    unseen = b.post(f"/api/sessions/{session_id}/say", {"turn": "1", "text": "hi", "request_id": _fresh()})
    assert (unseen.status, unseen.json()["error"]) == (409, "not_seen")  # opened, never looked at
    b.get(f"/api/sessions/{session_id}")
    other = web.browser()
    web.sign_in("sub-ana", browser=other)
    assert _write(other, session_id, "say", text="from another tab").status == 200
    stale = b.post(f"/api/sessions/{session_id}/say", {"turn": "1", "text": "hi", "request_id": _fresh()})
    assert (stale.status, stale.json()["error"]) == (409, "stale_view")


def test_a_confirmation_names_a_restatement_this_session_was_shown(web):
    b = web.sign_in("sub-ana")
    session_id = b.post("/api/profiles/refunds/sessions", {"case_id": "case_8f2c", "field": "decision",
                                                           "run": "run-1", "request_id": _fresh()}).json()["session"]
    _write(b, session_id, "classify", verdict="expert_correct", cause="policy_interpretation")
    latest = b.get(f"/api/sessions/{session_id}").json()["latest_turn"]
    b.post(f"/api/sessions/{session_id}/assist", {"turn": str(latest)})  # the restatement, not looked at
    n = web.seed.session(session_id, actor="ana")["turns"][-1]["n"]
    done = b.post(f"/api/sessions/{session_id}/confirm", {"restatement": str(n), "request_id": _fresh()})
    assert (done.status, done.json()["error"]) == (409, "not_seen")
    assert web.seed.session(session_id, actor="ana")["confirmation"] is None


def test_another_expert_reads_a_session_but_cannot_write_in_it(web):
    ana = web.sign_in("sub-ana")
    session_id = ana.post("/api/profiles/refunds/sessions", {"case_id": "case_8f2c", "field": "decision",
                                                             "run": "run-1", "request_id": _fresh()}).json()["session"]
    ben = web.sign_in("sub-ben")
    assert ben.get(f"/api/sessions/{session_id}").status == 200
    done = _write(ben, session_id, "say", text="me too")
    assert (done.status, done.json()["error"]) == (403, "one_expert")


def test_no_case_value_or_token_reaches_a_page_a_log_or_the_register(web, caplog):
    caplog.set_level(logging.DEBUG)
    b = web.sign_in("sub-ana")
    session_id, ruling_id = _session_to_draft(web, b)
    b.get(f"/rulings/{ruling_id}")
    b.get(f"/sessions/{session_id}")
    granted = b.post(f"/sessions/{session_id}/grant", {"request_id": _fresh()})
    assert granted.status == 200
    (grant,) = GrantingPlugin.grants[-1:]
    assert grant in granted.text  # the grant path: the expert's own screen, once
    web.sign_in("sub-ben").get(f"/sessions/{session_id}")

    secrets_ = set(web.idp.issued) | {grant}
    assert any(s.startswith("code-") for s in secrets_) and any(s.count(".") == 2 for s in secrets_)
    cookies = set()
    for r in b.seen:
        for c in r.all("set-cookie"):
            name, _, rest = c.partition("=")
            if name in (SESSION, FLOW) and rest.split(";")[0]:
                cookies.add(rest.split(";")[0])
    assert len(cookies) >= 2
    for r in b.seen:
        page = r.text + "".join(v for k, v in r.headers if k != "set-cookie")
        for s in secrets_ | cookies | {FULL_CASE}:
            assert s not in page or (r is granted and s == grant), "a page holds a secret"
    logged = caplog.text + "".join(str(rec.args) for rec in caplog.records)
    assert "GET session_view 200" in caplog.text
    for s in secrets_ | cookies | {FULL_CASE}:
        assert s not in logged, "a log holds a secret"
    stored = b"".join(p.read_bytes() for p in web.path.parent.glob("register.sqlite3*"))
    for s in secrets_ | cookies | {FULL_CASE}:
        assert s.encode() not in stored, "the register holds a secret"


def test_a_grant_or_a_conflict_review_needs_what_it_acts_on_to_have_been_shown(web):
    b = web.sign_in("sub-ana")
    session_id = b.post("/api/profiles/refunds/sessions", {"case_id": "case_8f2c", "field": "decision",
                                                           "run": "run-1", "request_id": _fresh()}).json()["session"]
    done = b.post(f"/api/sessions/{session_id}/grant", {"request_id": _fresh()})
    assert (done.status, done.json()["error"]) == (409, "not_seen")
    from helpers import drive
    ruling_id = drive(web.seed, "draft", author="ana")
    subject = web.seed.get(ruling_id).subject_id
    done = b.post(f"/api/rulings/{ruling_id}/review-conflicts", {"subject_id": subject})
    assert (done.status, done.json()["error"]) == (409, "not_seen")
    b.get(f"/rulings/{ruling_id}")
    assert b.post(f"/api/rulings/{ruling_id}/review-conflicts", {"subject_id": subject}).status == 200


def test_a_conflict_review_checks_the_subject_shown_in_the_registers_own_transaction(web):
    from helpers import drive, new_register
    from web_support import WEB_PROFILE
    ruling_id = drive(web.seed, "draft", author="ana")
    b = web.sign_in("sub-ana")
    shown = b.get(f"/api/rulings/{ruling_id}").json()["subject_id"]
    original = web.run(lambda reg: reg.review_conflicts)

    def edited_meanwhile(ruling_id, **kw):
        writer = new_register(str(web.path), gate=web.gate, profile=WEB_PROFILE)  # another connection, after the route's checks
        old = writer.get(ruling_id)
        writer.edit(ruling_id, old.content | {"scope": old.content["scope"] | {"region": ["EU", "US"]},
                                              "conflict_review": None}, actor="ana")
        writer.close()
        return original(ruling_id, **kw)
    web.run(lambda reg: setattr(reg, "review_conflicts", edited_meanwhile))
    done = b.post(f"/api/rulings/{ruling_id}/review-conflicts", {"subject_id": shown})
    assert (done.status, done.json()["error"]) == (409, "stale_subject")
    assert web.seed.get(ruling_id).content["conflict_review"] is None  # only the other edit landed
