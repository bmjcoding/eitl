"""The web service's request rules: CSRF token and Origin on every write, the
session cookie's flags, server-side sessions that expire, no fixation, and the
security headers on every response."""

import re

import pytest
from helpers import content, drive
from web_support import EXPERT, FLOW, SESSION, Web


@pytest.fixture
def web(tmp_path):
    w = Web(tmp_path)
    yield w
    w.close()


@pytest.fixture
def ben(web):
    return web.sign_in("sub-ben")


def _proposed(web, b):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b.get(f"/rulings/{ruling_id}")
    return ruling_id, {"subject_id": web.seed.get(ruling_id).subject_id, "capacity": "validator",
                       "decision": "approve"}


def test_a_write_without_the_csrf_token_is_refused(web, ben):
    ruling_id, form = _proposed(web, ben)
    for token in (None, "", "forged", web.sign_in("sub-lee").csrf()):  # the last: another session's
        sent = form if token is None else form | {"csrf": token}
        done = ben.post(f"/api/rulings/{ruling_id}/sign", sent, csrf=False)
        assert (done.status, done.json()["error"]) == (403, "csrf"), token
    assert ben.get("/api/signing").status == 404  # nothing was held


def test_a_write_from_another_origin_or_none_is_refused(web, ben):
    ruling_id, form = _proposed(web, ben)
    for origin in ("https://evil.test", "null", "https://eitl.test:444", "http://eitl.test", None):
        done = ben.post(f"/api/rulings/{ruling_id}/sign", form, origin=origin)
        assert (done.status, done.json()["error"]) == (403, "origin"), origin
    assert ben.get("/api/signing").status == 404


def test_a_json_write_carries_the_token_in_a_header(web, ben):
    ruling_id, form = _proposed(web, ben)
    import json
    headers = [("content-type", "application/json"), ("x-csrf-token", ben.csrf())]
    done = ben.request("POST", f"/api/rulings/{ruling_id}/sign", body=json.dumps(form).encode(), headers=headers)
    assert done.status == 200 and done.json()["next"] == "/signing"


def test_a_write_needs_a_session(web):
    b = web.browser()
    done = b.post("/api/logout", {"csrf": "x"}, csrf=False)
    assert (done.status, done.json()["error"]) == (401, "signed_out")


def test_writes_are_posts_and_bodies_are_bounded(web, ben):
    ruling_id, _ = _proposed(web, ben)
    assert ben.get(f"/api/rulings/{ruling_id}/sign").status == 405
    assert ben.request("PUT", "/api/logout").status == 405
    big = ben.request("POST", "/api/logout", body=b"x=" + b"a" * 300_000,
                      headers=[("content-type", "application/x-www-form-urlencoded")])
    assert big.status == 413
    odd = ben.request("POST", "/api/logout", body=b"<x/>", headers=[("content-type", "text/xml")])
    assert odd.status == 415


def test_the_session_cookie_is_host_only_secure_http_only_and_strict(web):
    b = web.browser()
    start = b.get("/login/corp")
    (flow,) = start.all("set-cookie")
    assert re.fullmatch(rf"{FLOW}=[\w-]{{43}}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=600", flow)
    done = b.get(web.idp.login(start.location, sub="sub-ben"))
    cookies = done.all("set-cookie")
    assert f"{FLOW}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0" in cookies
    (session,) = [c for c in cookies if c.startswith(SESSION + "=")]
    assert re.fullmatch(rf"{SESSION}=[\w-]{{43}}; Path=/; Secure; HttpOnly; SameSite=Strict", session)


def test_every_response_carries_the_security_headers(web, ben):
    ruling_id, form = _proposed(web, ben)
    responses = [ben.get("/"), ben.get("/api/"), ben.get("/nowhere"), ben.get("/static/eitl.css"),
                 ben.get(f"/rulings/{ruling_id}"), ben.post(f"/api/rulings/{ruling_id}/sign", form, csrf=False),
                 web.browser().get("/auth/callback?code=x&state=y")]
    for r in responses:
        assert r.header("content-security-policy") == ("default-src 'self'; base-uri 'none'; "
                                                       "frame-ancestors 'none'; form-action 'self'")
        assert r.header("x-content-type-options") == "nosniff"
        assert r.header("referrer-policy") == "no-referrer"
        assert r.header("cache-control") == "no-store"
        assert r.header("x-frame-options") == "DENY"
        assert len(r.all("content-type")) == 1
    kinds = {r.header("content-type") for r in responses}
    assert kinds == {"text/html; charset=utf-8", "application/json", "text/css; charset=utf-8"}


def test_pages_hold_no_script_and_no_inline_style_and_escape_what_they_show(web, ben):
    from helpers import create
    ruling_id = create(web.seed, content(statement="Refunds <script>alert(1)</script> go to review.")).id
    pages = [ben.get("/"), ben.get("/profiles/refunds"), ben.get(f"/rulings/{ruling_id}")]
    for page in pages:
        assert page.status == 200
        assert not re.search(r"<script|\sstyle=|\son[a-z]+=|javascript:", page.text, re.I)
    assert "Refunds &lt;script&gt;alert(1)&lt;/script&gt; go to review." in pages[2].text


def test_a_planted_session_value_never_becomes_signed_in(web):
    b = web.browser()
    b.jar[SESSION] = "attacker-chosen-value"
    web.sign_in("sub-ben", browser=b)
    assert b.jar[SESSION] != "attacker-chosen-value"
    attacker = web.browser()
    attacker.jar[SESSION] = "attacker-chosen-value"
    assert attacker.get("/api/").json()["signed_in"] is False


def test_signing_in_again_replaces_the_session(web):
    b = web.sign_in("sub-ben")
    old = b.jar[SESSION]
    web.sign_in("sub-ben", browser=b)
    assert b.jar[SESSION] != old
    stale = web.browser()
    stale.jar[SESSION] = old
    assert stale.get("/api/").json()["signed_in"] is False


def test_sessions_end_after_30_idle_minutes(web, ben):
    web.now.t += 29 * 60
    assert ben.get("/api/").json()["signed_in"] is True
    web.now.t += 30 * 60 + 1
    assert ben.get("/api/").json()["signed_in"] is False


def test_sessions_end_8_hours_after_sign_in_however_busy(web, ben):
    for _ in range(8 * 3 - 1):
        web.now.t += 20 * 60
        assert ben.get("/api/").json()["signed_in"] is True
    web.now.t += 20 * 60
    assert ben.get("/api/").json()["signed_in"] is False


def test_signing_out_ends_the_session(web, ben):
    value = ben.jar[SESSION]
    assert ben.post("/logout").status == 303
    assert SESSION not in ben.jar
    other = web.browser()
    other.jar[SESSION] = value
    assert other.get("/api/").json()["signed_in"] is False


def test_profiles_show_only_to_people_with_a_role_in_them(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    outsider = web.sign_in("sub-ben", groups=("other-team",))
    assert outsider.get("/api/profiles/refunds").json()["error"] == "no_role"
    assert outsider.get(f"/api/rulings/{ruling_id}").json()["error"] == "no_role"
    assert outsider.get("/api/profiles/refunds/release").json()["error"] == "no_role"
    assert outsider.get("/api/").json()["profiles"] == {}
    assert web.sign_in("sub-ben", groups=EXPERT).get("/api/profiles/refunds").status == 200


def test_a_return_path_is_kept_only_when_it_is_this_service(web):
    for target, kept in (("/profiles/refunds", "/profiles/refunds"), ("//evil.test/x", "/"),
                         ("https://evil.test/", "/"), ("/x\\y", "/")):
        b = web.browser()
        start = b.get("/login/corp?next=" + target.replace("/", "%2F").replace("\\", "%5C"))
        done = b.get(web.idp.login(start.location, sub="sub-ben"))
        assert f'content="0; url={kept}"' in done.text, target


def test_a_repeated_field_or_a_malformed_request_id_is_refused(web, ben):
    from urllib.parse import urlencode
    csrf = ben.csrf()
    twice = urlencode([("csrf", csrf), ("csrf", "other")]).encode()
    done = ben.request("POST", "/api/logout", body=twice,
                       headers=[("content-type", "application/x-www-form-urlencoded")])
    assert (done.status, done.json()["error"]) == (400, "form")
    for request_id in (None, "short", "has/a/slash-in-it-0123", "x" * 65):
        form = {"case_id": "case_8f2c", "field": "decision", "run": "run-1"}
        form |= {"request_id": request_id} if request_id else {}
        done = ben.post("/api/profiles/refunds/sessions", form)
        assert (done.status, done.json()["error"]) == (400, "request_id"), request_id


def test_a_failure_shows_an_opaque_reference_never_its_text(web, ben, caplog):
    import logging

    def broken(*args, **kwargs):
        raise RuntimeError("EXCEPTION-CANARY-93")
    caplog.set_level(logging.DEBUG)
    web.run(lambda reg: setattr(reg, "rulings", broken))
    done = ben.get("/profiles/refunds")
    assert done.status == 500 and "EXCEPTION-CANARY-93" not in done.text and "ref " in done.text
    assert "EXCEPTION-CANARY-93" not in caplog.text and "internal error RuntimeError" in caplog.text
    assert ben.get("/api/rulings/rul_nothing").status == 404


def test_what_a_session_was_shown_is_bounded():
    from eitl.web.auth import MAX_SEEN, Session
    s = Session("corp", "i", "s", "ana", frozenset(), "csrf", 0.0, 0.0)
    for n in range(MAX_SEEN + 1):
        s.saw("subject", str(n))
    assert not s.has_seen("subject", "0") and s.has_seen("subject", str(MAX_SEEN))
    s.saw("subject", "1")  # seeing again makes it the newest
    s.saw("subject", "new")
    assert s.has_seen("subject", "1") and not s.has_seen("subject", "2")


def test_expired_sessions_and_flows_are_dropped_from_memory():
    from web_support import Now

    from eitl.web.auth import Sessions
    now = Now()
    sessions = Sessions(now)
    sessions.start(provider="corp", iss="i", sub="s", person="ana", groups=frozenset())
    sessions.begin_flow(purpose="login", provider="corp", state="x", nonce="n", verifier="v")
    now.t += 8 * 3600
    sessions.start(provider="corp", iss="i", sub="s", person="ana", groups=frozenset())
    assert len(sessions._sessions) == 1 and not sessions._flows


def test_a_level_can_require_methods_as_well():
    from eitl.web.config import Level
    level = Level(frozenset({"phr"}), frozenset({"hwk"}))
    assert level.met("phr", ["pwd", "hwk"])
    assert not level.met("phr", ["pwd"]) and not level.met("phr", None) and not level.met("pwd", ["hwk"])
    assert Level(amr=frozenset({"hwk"})).met(None, ["hwk"])


def test_signing_in_again_ends_the_old_session_even_without_its_cookie(web):
    b = web.sign_in("sub-ben")
    old = b.jar[SESSION]
    start = b.get("/login/corp")
    callback = web.idp.login(start.location, sub="sub-ben")
    # the provider's redirect back is cross-site: only the Lax flow cookie comes with it
    assert b.get(callback, cookies={FLOW: b.jar[FLOW]}).status == 200
    assert b.jar[SESSION] != old
    stale = web.browser()
    stale.jar[SESSION] = old
    assert stale.get("/api/").json()["signed_in"] is False


def test_abandoned_sign_ins_are_swept_replaced_and_capped(web, monkeypatch):
    b = web.browser()
    for _ in range(30):
        assert b.get("/login/corp").status == 303
    assert len(web.app.sessions._flows) == 1  # one browser: each flow replaces its last
    for _ in range(30):
        assert web.browser().get("/login/corp").status == 303
        web.now.t += 601
    assert len(web.app.sessions._flows) == 1  # many browsers: expired flows swept as new ones start
    web.now.t += 601
    web.browser().get("/")  # later, any request sweeps
    assert web.app.sessions._flows == {}
    monkeypatch.setattr("eitl.web.auth.MAX_FLOWS", 3)
    for _ in range(3):
        assert web.browser().get("/login/corp").status == 303
    busy = web.browser().get("/login/corp")
    assert busy.status == 503 and len(web.app.sessions._flows) == 3
    web.now.t += 601
    web.app.sessions._swept = web.now.t  # a sweep just ran; these expired a moment later
    assert web.browser().get("/login/corp").status == 303  # full, so it sweeps before turning anyone away


def test_requests_beyond_the_pending_bound_are_turned_away_at_once(tmp_path):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from helpers import rid
    entered, release = threading.Event(), threading.Event()

    class Held:
        def reply(self, *args, **kwargs):
            entered.set()
            assert release.wait(5)
            return []
    web = Web(tmp_path, assistant=Held(), max_pending=1)
    ana = web.sign_in("sub-ana")
    other = web.sign_in("sub-ben")
    session_id = ana.post("/api/profiles/refunds/sessions", {"case_id": "case_8f2c", "field": "decision",
                                                             "run": "run-1", "request_id": rid()}).json()["session"]
    ana.get(f"/api/sessions/{session_id}")
    csrf = ana.csrf()
    with ThreadPoolExecutor(1) as caller:
        held = caller.submit(ana.post, f"/api/sessions/{session_id}/assist", {"turn": "1", "csrf": csrf},
                             csrf=False)
        assert entered.wait(2)
        try:
            turned = other.get("/api/")
        finally:
            release.set()
        assert held.result().status == 200
    assert turned.status == 503 and turned.header("content-security-policy")
    web.close()
