"""Provider-specific signed logout, replay retention, pending-flow races and cleanup."""
import asyncio
import secrets
import threading
from dataclasses import replace

import pytest

from eitl.web.oidc import Client, LOGOUT_EVENT
from fake_idp import FakeIdP, compact, rs256, rsa_key
from helpers import drive
from web_liveness_support import request, until
from web_support import Web


def logout_token(web, *, idp=None, **claims):
    idp = idp or web.idp
    now = web.now()
    return idp.sign({"iss": idp.issuer, "aud": "eitl", "iat": now, "exp": now + 120,
                     "jti": secrets.token_hex(16), "events": {LOGOUT_EVENT: {}}, **claims})


def event(web, token, provider='corp', browser=None):
    return (browser or web.browser()).post('/api/auth/backchannel/' + provider,
        {'logout_token': token}, csrf=False, origin=None)


@pytest.fixture
def web(tmp_path):
    w = Web(tmp_path)
    yield w
    w.close()


@pytest.mark.parametrize('selectors,ended', [({'sub': 'sub-ana'}, (True, True, False)),
    ({'sid': 'device-1'}, (True, False, False)), ({'sub': 'sub-ana', 'sid': 'device-2'}, (False, True, False)),
    ({'sub': 'sub-ben', 'sid': 'device-1'}, (False, False, False))])
def test_selectors_both_match_one_session_and_replay_preserves_fresh_login(web, selectors, ended):
    browsers = [web.sign_in(sub, claims={'sid': sid}) for sub, sid in (
        ('sub-ana', 'device-1'), ('sub-ana', 'device-2'), ('sub-ben', 'device-3'))]
    token = logout_token(web, **selectors)
    assert event(web, token).status == 200
    assert [not b.get('/api/').json()['signed_in'] for b in browsers] == list(ended)
    fresh = web.sign_in('sub-ana', claims={'sid': 'device-1'})
    assert event(web, token).status == 200
    assert fresh.get('/api/').json()['signed_in']
    assert event(web, logout_token(web, sub='absent')).status == 200


def test_canonical_alias_and_another_provider_remain_independent(web):
    alias = web.sign_in('sub-ana-admin')
    b = web.sign_in('sub-ana')
    other_idp = FakeIdP(web.now, 'https://other-idp.test')
    p = replace(web.config.providers['corp'], name='other', issuer=other_idp.issuer)
    web.config.providers['other'] = p
    web.config.people[(p.issuer, 'sub-ana')] = 'ana'
    web.app.clients['other'] = Client(p, other_idp, web.now, web.now)
    other = web.browser()
    cb = other_idp.login(other.get('/login/other').location, sub='sub-ana')
    assert other.get(cb).status == 200
    assert event(web, logout_token(web, sub='sub-ana')).status == 200
    assert b.get('/api/').json()['signed_in'] is False
    assert alias.get('/api/').json()['signed_in'] and other.get('/api/').json()['signed_in']
    assert event(web, logout_token(web, sub='sub-ana'), provider='other').status == 400
    assert other.get('/api/').json()['signed_in']


@pytest.mark.parametrize('changes', [ {'iss': 'https://wrong.test'}, {'aud': 'wrong'}, {'iat': None},
    {'exp': None}, {'iat': float('inf')}, {'exp': 1}, {'exp': 10**20}, {'jti': ''}, {'jti': 'x' * 257},
    {'events': {}}, {'events': {LOGOUT_EVENT: []}}, {'nonce': 'forbidden'}, {'sub': ''}, {'sid': ''},
    {'sub': None}, {'sub': '\ud800'}, {'sid': '\ud800'}, {'jti': '\ud800'}, {'scope': 'plugin.call'}, {'auth_time': 1}, {'azp': 'eitl'}])
def test_invalid_tokens_leave_session_flows_attestations_and_replay_unchanged(web, changes):
    b = web.sign_in('sub-ana')
    before = (dict(web.app.sessions._sessions), dict(web.app.sessions._flows), dict(web.app.sessions._replays),
              list(web.app.sessions._revocations), dict(web.app.attestations._issued))
    claims = {'sub': 'sub-ana'} | changes
    assert event(web, logout_token(web, **claims), browser=b).status == 400
    after = (web.app.sessions._sessions, web.app.sessions._flows, web.app.sessions._replays,
             web.app.sessions._revocations, web.app.attestations._issued)
    assert before == after
    assert b.get('/api/').json()['signed_in']


def test_types_signatures_size_and_browser_write_exemption(web):
    b = web.sign_in('sub-ana')
    now = web.now()
    claims = {'iss': web.idp.issuer, 'aud': 'eitl', 'iat': now, 'exp': now + 60, 'sub': 'sub-ana',
              'jti': 'typed', 'events': {LOGOUT_EVENT: {}}}
    for typ in ('at+jwt', 'secevent+jwt'):
        token = compact({'alg': 'RS256', 'kid': web.idp.kid, 'typ': typ}, claims, rs256(web.idp.key))
        assert event(web, token).status == 400
    assert event(web, web.idp.sign(claims, key=rsa_key('wrong'))).status == 400
    assert event(web, 'A' * 16385).status == 400
    assert b.post('/api/logout', {}, csrf=False, origin=None).status == 403
    assert event(web, web.idp.sign(claims)).status == 200
    assert not b.get('/api/').json()['signed_in']


@pytest.mark.parametrize('selectors,blocked', [({'sub': 'sub-ana'}, True), ({'sid': 'device'}, True),
    ({'sub': 'sub-ana', 'sid': 'device'}, True), ({'sub': 'sub-ben', 'sid': 'device'}, False),
    ({'sub': 'sub-ana', 'sid': 'other'}, False)])
def test_logout_before_subject_is_learned_blocks_only_matching_old_flow(web, selectors, blocked):
    b = web.browser()
    callback = web.idp.login(b.get('/login/corp').location, sub='sub-ana', claims={'sid': 'device'})
    assert event(web, logout_token(web, **selectors)).status == 200
    done = b.get(callback)
    assert done.status == (400 if blocked else 200)
    assert web.sign_in('sub-ana', claims={'sid': 'device'}).get('/api/').json()['signed_in']


def test_replay_and_revocation_capacity_fail_before_applying_and_expiry_is_pruned(web):
    b = web.sign_in('sub-ana')
    web.app.sessions._replays = {('corp', web.idp.issuer, str(i)): web.now() + 120 for i in range(4096)}
    token = logout_token(web, sub='sub-ana')
    assert event(web, token).status == 400
    assert b.get('/api/').json()['signed_in']
    web.now.t += 151
    assert event(web, logout_token(web, sub='sub-ana')).status == 200
    assert not b.get('/api/').json()['signed_in']


def test_logout_cleans_signature_flow_attestation_and_prevents_late_step_up(web):
    b = web.sign_in('sub-ben', claims={'sid': 'device'})
    r = drive(web.seed, 'proposed', author='ana')
    b.get('/rulings/' + r)
    assert b.post('/api/rulings/' + r + '/sign', {'subject_id': web.seed.get(r).subject_id,
        'capacity': 'validator', 'decision': 'approve'}).status == 200
    waiting = b.get('/api/signing').json()
    cb = web.idp.login(waiting['step_up_url'], sub='sub-ben', claims={'sid': 'device'})
    assert event(web, logout_token(web, sub='sub-ben', sid='device')).status == 200
    assert b.get(cb).status == 400
    assert b.post('/api/signing', {'intent': waiting['intent']['id']}, csrf=False).status == 401
    assert not web.app.attestations._issued
    assert web.seed.get(r).state == 'proposed'


def test_stepup_sid_must_be_consistent_and_browser_logout_revokes_attestation(web):
    b = web.sign_in('sub-ben', claims={'sid': 'device'})
    r = drive(web.seed, 'proposed', author='ana')
    def ready():
        b.get('/rulings/' + r)
        assert b.post('/api/rulings/' + r + '/sign', {'subject_id': web.seed.get(r).subject_id,
            'capacity': 'validator', 'decision': 'approve'}).status == 200
        return b.get('/api/signing').json()
    waiting = ready()
    assert b.get(web.idp.login(waiting['step_up_url'], sub='sub-ben', claims={'sid': 'different'})).status == 403
    waiting = ready()
    assert b.get(web.idp.login(waiting['step_up_url'], sub='sub-ben', claims={'sid': 'device'})).status == 200
    assert web.app.attestations._issued
    assert b.post('/api/logout').status == 303
    assert not web.app.attestations._issued


def test_callback_exchange_yields_owner_and_logout_wins_completion_race(web):
    entered, released = threading.Event(), threading.Event()
    post = web.idp.post_form
    def held(*a, **kw):
        entered.set()
        assert released.wait(2)
        return post(*a, **kw)
    b = web.browser()
    cb = web.idp.login(b.get('/login/corp').location, sub='sub-ana', claims={'sid': 'device'})
    # Warm the key independently; a verified callback can run while token I/O is held.
    warm = web.sign_in('sub-ben')
    web.idp.post_form = held
    async def race():
        task = asyncio.create_task(request(web.app, 'GET', cb, browser=b))
        await until(entered.is_set)
        assert (await asyncio.wait_for(request(web.app, 'GET', '/api/', browser=warm), .5)).status == 200
        done = await asyncio.wait_for(request(web.app, 'POST', '/api/auth/backchannel/corp',
            form={'logout_token': logout_token(web, sub='sub-ana', sid='device')}, origin=None), .5)
        assert done.status == 200
        released.set()
        assert (await task).status == 400
    try:
        asyncio.run(race())
    finally:
        released.set()
    assert not any(s.sub == 'sub-ana' for s in web.app.sessions._sessions.values())


def test_replay_survives_owner_restart_and_cannot_end_a_new_session(web):
    from eitl.register import Register
    from eitl.web.app import App
    b = web.sign_in('sub-ana')
    token = logout_token(web, sub='sub-ana')
    assert event(web, token).status == 200
    assert not b.get('/api/').json()['signed_in']
    original = web.app
    original._pool.submit(original.close).result()
    web.app = App(web.config, lambda identities, signing, seals: Register(web.path, identities=identities,
        signing=signing, seals=seals, gates=web.gate), http=web.idp, clock=web.now, monotonic=web.now)
    fresh = web.sign_in('sub-ana')
    assert event(web, token).status == 200
    assert fresh.get('/api/').json()['signed_in']
    assert web.app._pool.submit(lambda: web.app.sessions.replay_store.db.execute(
        'SELECT count(*) FROM logout_replays').fetchone()[0]).result() == 1
