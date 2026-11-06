"""Failed refresh and anonymous completions through ASGI and real TLS adapters."""
import asyncio
import threading
import time

import pytest

from fake_idp import rsa_key
from web_liveness_support import LiveWeb, scope_for, until
from web_support import Result


@pytest.fixture
def live(tmp_path):
    web = LiveWeb(tmp_path)
    web.lab.upstream.server.handle_error = lambda *_: None  # expected peer closes
    try:
        yield web
    finally:
        web.close()


async def asgi(app, method, target, *, browser=None, form=None):
    scope, body = scope_for(method, target, browser=browser, form=form, origin=None)
    scope['asgi'] = {'version': '3.0', 'spec_version': '2.4'}
    sent, received = [], False
    parked = asyncio.Event()

    async def receive():
        nonlocal received
        if not received:
            received = True
            return {'type': 'http.request', 'body': body, 'more_body': False}
        await parked.wait()
        return {'type': 'http.disconnect'}

    async def send(message):
        sent.append(message)

    await asyncio.wait_for(app(scope, receive, send), 5)
    return Result(sent[0]['status'], [(k.decode(), v.decode()) for k, v in sent[0]['headers']],
                  b''.join(m.get('body', b'') for m in sent[1:]))


def test_failed_jwks_arrival_is_throttled_and_refresh_recovers(live, monkeypatch):
    browser = live.sign_in()
    cached = live.token(sub='unrelated-principal')
    client = live.app.clients['local']
    live.idp.key, live.idp.kid = rsa_key('refresh-rotation'), 'refresh-rotated'
    rotated = live.token(sub='unrelated-principal')
    live.on_owner(lambda: setattr(client, '_fetched', time.monotonic() - 61))
    client.http.client.timeout_s = .25
    release = threading.Event()
    arrivals, finished = [], []
    original = live.idp.get_json

    def held(url):
        if url.endswith('/jwks'):
            arrivals.append(url)  # count before waiting, even if the client times out
            assert release.wait(4)
            finished.append(url)
        return original(url)

    monkeypatch.setattr(live.idp, 'get_json', held)

    async def scenario():
        first = await asgi(live.app, 'POST', '/api/auth/backchannel/local', form={'logout_token': rotated})
        await until(lambda: not live.app._jobs)
        first_count = len(arrivals)
        recorded = live.on_owner(lambda: client._failed_refresh is not None)
        second = await asgi(live.app, 'POST', '/api/auth/backchannel/local', form={'logout_token': rotated})
        await until(lambda: not live.app._jobs)
        second_count = len(arrivals)
        unchanged = live.on_owner(lambda: not live.app.sessions._replays and not live.app.sessions._revocations)
        known = await asgi(live.app, 'POST', '/api/auth/backchannel/local', form={'logout_token': cached})
        home = await asgi(live.app, 'GET', '/api/', browser=browser)
        release.set()
        await until(lambda: len(finished) == len(arrivals))
        client.http.client.timeout_s = 2
        live.on_owner(lambda: setattr(client, 'monotonic', lambda: time.monotonic() + 61))
        recovered = await asgi(live.app, 'POST', '/api/auth/backchannel/local', form={'logout_token': rotated})
        assert first.status == second.status == 400
        assert unchanged and home.json()['signed_in']
        assert known.status == recovered.status == 200
        assert first_count == second_count == 1 and recorded

    try:
        asyncio.run(scenario())
    finally:
        release.set()


def test_initial_login_keeps_another_anonymous_callback_live(live, monkeypatch):
    live.sign_in('sub-lee')
    a, b = live.browser(), live.browser()
    ca = live.idp.login(a.get('/login/local').location, sub='sub-ana')
    cb = live.idp.login(b.get('/login/local').location, sub='sub-ben')
    entered, release = threading.Event(), threading.Event()
    original = live.idp.post_form

    def held(url, form, *, auth):
        grant = live.idp.codes.get(form['code'])
        if grant and grant['claims']['sub'] == 'sub-ben':
            entered.set()
            assert release.wait(4)
        return original(url, form, auth=auth)

    monkeypatch.setattr(live.idp, 'post_form', held)

    async def scenario():
        task = asyncio.create_task(asgi(live.app, 'GET', cb, browser=b))
        await until(entered.is_set)
        first = await asgi(live.app, 'GET', ca, browser=a)
        cancelled = live.on_owner(lambda: any(r.key is None and c.is_set()
            for r, c in live.app._tickets.values()))
        release.set()
        second = await task
        assert first.status == second.status == 200
        assert not cancelled

    try:
        asyncio.run(scenario())
        assert live.sign_in('sub-ben').get('/api/').json()['signed_in']
    finally:
        release.set()


def test_initial_login_keeps_token_authenticated_logout_live(live, monkeypatch):
    victim = live.sign_in('sub-ben', sid='victim-session')
    a = live.browser()
    old_key, old_kid = live.idp.key, live.idp.kid
    callback = live.idp.login(a.get('/login/local').location, sub='sub-ana',
                             token=lambda claims: live.idp.sign(claims, key=old_key, kid=old_kid))
    live.idp.key, live.idp.kid = rsa_key('logout-rotation'), 'logout-rotated'
    token = live.token(sub='sub-ben', sid='victim-session')
    client = live.app.clients['local']
    live.on_owner(lambda: setattr(client, '_fetched', time.monotonic() - 61))
    entered, release = threading.Event(), threading.Event()
    original = live.idp.get_json

    def held(url):
        if url.endswith('/jwks'):
            entered.set()
            assert release.wait(4)
        return original(url)

    monkeypatch.setattr(live.idp, 'get_json', held)

    async def scenario():
        task = asyncio.create_task(asgi(live.app, 'POST', '/api/auth/backchannel/local',
                                        form={'logout_token': token}))
        await until(entered.is_set)
        first = await asgi(live.app, 'GET', callback, browser=a)
        cancelled = live.on_owner(lambda: any(r.path.startswith('/auth/backchannel/') and c.is_set()
            for r, c in live.app._tickets.values()))
        release.set()
        logout = await task
        home = await asgi(live.app, 'GET', '/api/', browser=victim)
        retry = await asgi(live.app, 'POST', '/api/auth/backchannel/local', form={'logout_token': token})
        assert first.status == logout.status == retry.status == 200
        assert not cancelled and not home.json()['signed_in']

    try:
        asyncio.run(scenario())
        assert live.sign_in('sub-ben', sid='victim-session').get('/api/').json()['signed_in']
    finally:
        release.set()
