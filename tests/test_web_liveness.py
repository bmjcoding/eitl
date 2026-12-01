"""Actual ASGI scheduling against production TLS adapters and the accepted proxy."""
import asyncio
import secrets
import threading
import time

import pytest

from eitl.web.auth import _ACTING
from web_liveness_support import LiveWeb, request, scope_for, until
from web_support import Web


@pytest.fixture
def live(tmp_path):
    web = LiveWeb(tmp_path)
    try:
        yield web
    finally:
        web.close()


def model_text(text='{"text":"Done."}'):
    return {'object': 'response', 'status': 'completed', 'model': 'returned-model', 'output': [{
        'type': 'message', 'id': 'answer', 'status': 'completed', 'role': 'assistant',
        'content': [{'type': 'output_text', 'text': text, 'annotations': []}]}]}


def test_saturated_real_model_io_leaves_get_and_cached_logout_responsive_and_cancels_sockets(live):
    from eitl.web.app import IO_WORKERS
    b = live.sign_in(sid='device')
    other = live.sign_in('sub-ben')
    sessions = [live.open(b) for _ in range(IO_WORKERS + 1)]
    csrf, held, release = b.csrf(), threading.Event(), threading.Event()
    def answer(_):
        if live.lab.upstream.model_calls == IO_WORKERS:
            held.set()
        assert release.wait(3)
        return model_text()
    live.lab.upstream.model_answer = answer
    async def scenario():
        tasks = [asyncio.create_task(request(live.app, 'POST', f'/api/sessions/{s}/assist', browser=b,
            form={'turn': '1', 'csrf': csrf, 'request_id': secrets.token_hex(16)})) for s in sessions[:-1]]
        await until(held.is_set)
        started = time.monotonic()
        home = await asyncio.wait_for(request(live.app, 'GET', '/api/', browser=other), .5)
        assert home.status == 200 and time.monotonic() - started < .5
        excess = await asyncio.wait_for(request(live.app, 'POST', f'/api/sessions/{sessions[-1]}/assist', browser=b,
            form={'turn': '1', 'csrf': csrf}), .5)
        assert excess.status == 503
        assert live.on_owner(lambda: not live.app.register._db.in_transaction)
        assert live.on_owner(lambda: _ACTING.get()) is None
        done = await asyncio.wait_for(request(live.app, 'POST', '/api/auth/backchannel/local', origin=None,
            form={'logout_token': live.token(sub='sub-ana', sid='device')}), .5)
        assert done.status == 200
        results = await asyncio.wait_for(asyncio.gather(*tasks), .7)
        assert all(r.status == 401 for r in results), [r.text for r in results]
        await until(lambda: not live.app._jobs, .5)
        assert live.lab.upstream.model_calls == IO_WORKERS
        assert all(len(live.seed._session(s)['turns']) == 1 for s in sessions)
    try:
        asyncio.run(scenario())
    finally:
        release.set()
    assert set(live.sql_threads) == {'eitl-web_0'}


@pytest.mark.parametrize('which', ['plugin', 'source'])
def test_real_register_preparation_releases_owner_without_transaction_and_logout_blocks_commit(live, monkeypatch, which):
    b = live.sign_in(sid='device')
    other = live.sign_in('sub-ben')
    entered, release = threading.Event(), threading.Event()
    if which == 'plugin':
        from refunds.plugin import RefundsPlugin
        original = RefundsPlugin.get_case
        def held(self, *a, **kw):
            entered.set()
            assert release.wait(3)
            return original(self, *a, **kw)
        monkeypatch.setattr(RefundsPlugin, 'get_case', held)
    else:
        original = live.lab.repo.ref
        def held(*a, **kw):
            entered.set()
            assert release.wait(3)
            return original(*a, **kw)
        monkeypatch.setattr(live.lab.repo, 'ref', held)
    csrf = b.csrf()
    async def scenario():
        task = asyncio.create_task(request(live.app, 'POST', '/api/profiles/refunds/sessions', browser=b, form={
            'csrf': csrf, 'case_id': 'case_048', 'field': 'decision', 'run': 'run-1', 'request_id': secrets.token_hex(16)}))
        await until(entered.is_set)
        assert live.on_owner(lambda: not live.app.register._db.in_transaction)
        assert (await asyncio.wait_for(request(live.app, 'GET', '/api/', browser=other), .5)).status == 200
        assert (await asyncio.wait_for(request(live.app, 'POST', '/api/auth/backchannel/local', origin=None,
            form={'logout_token': live.token(sub='sub-ana', sid='device')}), .5)).status == 200
        result = await asyncio.wait_for(task, .7)
        assert result.status == 401, result.text
        assert live.seed._db.execute('SELECT count(*) FROM sessions').fetchone()[0] == 0
        assert live.seed.main_head('refunds') is None  # preview did not leak its observation transaction
    try:
        asyncio.run(scenario())
    finally:
        release.set()
    assert set(live.sql_threads) == {'eitl-web_0'}


def test_actual_token_exchange_racing_logout_does_not_restore_subject(live, monkeypatch):
    live.sign_in('sub-ben')  # verified cached key
    b = live.browser()
    cb = live.idp.login(b.get('/login/local').location, sub='sub-ana', claims={'sid': 'device'})
    entered, release = threading.Event(), threading.Event()
    original = live.idp.post_form
    def held(*a, **kw):
        entered.set()
        assert release.wait(3)
        return original(*a, **kw)
    monkeypatch.setattr(live.idp, 'post_form', held)
    async def scenario():
        task = asyncio.create_task(request(live.app, 'GET', cb, browser=b))
        await until(entered.is_set)
        assert (await asyncio.wait_for(request(live.app, 'GET', '/'), .5)).status == 200
        assert (await asyncio.wait_for(request(live.app, 'POST', '/api/auth/backchannel/local', origin=None,
            form={'logout_token': live.token(sub='sub-ana', sid='device')}), .5)).status == 200
        release.set()
        assert (await asyncio.wait_for(task, .7)).status == 400
    try:
        asyncio.run(scenario())
    finally:
        release.set()
    assert not any(s.sub == 'sub-ana' for s in live.app.sessions._sessions.values())


def test_actual_model_deadline_uses_remaining_budget_and_discards_late_tool_request(live):
    b = live.sign_in()
    s = live.open(b)
    release, entered = threading.Event(), threading.Event()
    def answer(_):
        entered.set()
        assert release.wait(3)
        return {'object': 'response', 'status': 'completed', 'model': 'returned-model', 'output': [{
            'type': 'function_call', 'name': 'edit_file', 'call_id': 'late', 'arguments': '{"path":"secret"}'}]}
    live.lab.upstream.model_answer = answer
    live.assistant.deadline = .12
    before = live.seed._session(s)
    start = time.monotonic()
    try:
        done = b.post(f'/api/sessions/{s}/assist', {'turn': '1'})
        assert done.status == 504, done.text
        assert entered.is_set() and time.monotonic() - start < .7
        assert live.seed._session(s) == before
        assert not live.app._jobs
    finally:
        release.set()


def test_model_turn_revalidation_blocks_tools_after_another_request_changes_transcript(live):
    b = live.sign_in()
    s = live.open(b)
    release, entered = threading.Event(), threading.Event()
    def answer(_):
        entered.set()
        assert release.wait(3)
        return {'object': 'response', 'status': 'completed', 'model': 'returned-model', 'output': [{
            'type': 'function_call', 'name': 'get_case_view', 'call_id': 'late', 'arguments': '{}'}]}
    live.lab.upstream.model_answer = answer
    csrf = b.csrf()
    async def scenario():
        task = asyncio.create_task(request(live.app, 'POST', f'/api/sessions/{s}/assist', browser=b,
            form={'csrf': csrf, 'turn': '1'}))
        await until(entered.is_set)
        changed = await request(live.app, 'POST', f'/api/sessions/{s}/say', browser=b, form={
            'csrf': csrf, 'turn': '1', 'text': 'Expert changed this turn.', 'request_id': secrets.token_hex(16)})
        assert changed.status == 200, changed.text
        release.set()
        assert (await task).status == 409
        turns = live.seed._session(s)['turns']
        assert len(turns) == 2 and turns[-1]['role'] == 'expert'
    try:
        asyncio.run(scenario())
    finally:
        release.set()


def test_body_admission_precedes_reception_and_trickle_has_total_deadline(tmp_path, monkeypatch):
    import eitl.web.app as module
    monkeypatch.setattr(module, 'BODY_SECONDS', .08)
    w = Web(tmp_path, max_pending=1)
    entered = asyncio.Event()
    async def slow():
        entered.set()
        await asyncio.sleep(.03)
        return {'type': 'http.request', 'body': b'x', 'more_body': True}
    async def scenario():
        task = asyncio.create_task(request(w.app, 'POST', '/api/logout', form={}, receive=slow))
        await entered.wait()
        async def must_not_receive():
            raise AssertionError('admission happened after receiving a body')
        assert (await request(w.app, 'POST', '/api/logout', receive=must_not_receive)).status == 503
        assert (await asyncio.wait_for(task, .3)).status == 408
    try:
        asyncio.run(scenario())
    finally:
        w.close()


def test_disconnected_asgi_request_cancels_actual_model_work_and_leaves_no_turn(live):
    b = live.sign_in()
    s = live.open(b)
    entered, release = threading.Event(), threading.Event()
    def answer(_):
        entered.set()
        assert release.wait(3)
        return model_text()
    live.lab.upstream.model_answer = answer
    scope, body = scope_for('POST', f'/api/sessions/{s}/assist', browser=b, form={'turn': '1', 'csrf': b.csrf()})
    scope['asgi'] = {'version': '3.0'}
    async def scenario():
        first, disconnected, sent = True, asyncio.Event(), []
        async def receive():
            nonlocal first
            if first:
                first = False
                return {'type': 'http.request', 'body': body, 'more_body': False}
            await disconnected.wait()
            return {'type': 'http.disconnect'}
        async def send(message):
            sent.append(message)
        task = asyncio.create_task(live.app(scope, receive, send))
        await until(entered.is_set)
        disconnected.set()
        await asyncio.wait_for(task, .7)
        await until(lambda: not live.app._jobs, .5)
        assert not sent and len(live.seed._session(s)['turns']) == 1
    try:
        asyncio.run(scenario())
    finally:
        release.set()


def test_held_jwks_refresh_is_single_flight_and_cached_key_logout_uses_no_io(live, monkeypatch):
    from fake_idp import rsa_key
    b = live.sign_in(sid='device')
    old_key, old_kid = live.idp.key, live.idp.kid
    live.idp.key, live.idp.kid = rsa_key('web-jwks-rotation'), 'rotated'
    client = live.app.clients['local']
    live.on_owner(lambda: setattr(client, '_fetched', time.monotonic() - 61))
    entered, release = threading.Event(), threading.Event()
    original = live.idp.get_json
    def held(url):
        if url.endswith('/jwks'):
            entered.set()
            assert release.wait(3)
        return original(url)
    monkeypatch.setattr(live.idp, 'get_json', held)
    before = live.idp.jwks_fetches
    shared_refresh = threading.Event()
    submit = live.app._submit_io

    def observe_submit(work, allowance, control):
        active = live.app._flights.get(work.key) if work.share else None
        future = submit(work, allowance, control)
        if future is active:
            shared_refresh.set()
        return future

    monkeypatch.setattr(live.app, '_submit_io', observe_submit)
    callers = [live.browser(), live.browser()]
    callbacks = [live.idp.login(c.get('/login/local').location, sub=sub, claims={'sid': 'device'})
                 for c, sub in zip(callers, ('sub-ana', 'sub-lee'))]
    token = live.token(sub='sub-ana', sid='device')
    from fake_idp import compact, rs256
    from eitl.web.oidc import _json, _unb64
    claims = _json(_unb64(token.split('.')[1]))
    token = compact({'alg': 'RS256', 'kid': old_kid, 'typ': 'logout+jwt'}, claims, rs256(old_key))
    async def scenario():
        tasks = [asyncio.create_task(request(live.app, 'GET', cb, browser=c)) for cb, c in zip(callbacks, callers)]
        await until(entered.is_set)
        await until(shared_refresh.is_set)
        assert len(live.app._jobs) == 1
        assert (await asyncio.wait_for(request(live.app, 'POST', '/api/auth/backchannel/local', origin=None,
            form={'logout_token': token}), .5)).status == 200
        release.set()
        results = await asyncio.gather(*tasks)
        assert [r.status for r in results] == [400, 200]
        assert live.idp.jwks_fetches == before + 1
    try:
        asyncio.run(scenario())
    finally:
        release.set()
    assert not b.get('/api/').json()['signed_in']
    assert live.sign_in('sub-ana', sid='device').get('/api/').json()['signed_in']


def test_shutdown_cancels_real_io_without_reopening_sqlite(live):
    b = live.sign_in()
    s = live.open(b)
    entered, release = threading.Event(), threading.Event()
    def answer(_):
        entered.set()
        assert release.wait(3)
        return model_text()
    live.lab.upstream.model_answer = answer
    csrf = b.csrf()
    async def scenario():
        task = asyncio.create_task(request(live.app, 'POST', f'/api/sessions/{s}/assist', browser=b,
            form={'csrf': csrf, 'turn': '1'}))
        await until(entered.is_set)
        start = time.monotonic()
        await asyncio.get_running_loop().run_in_executor(live.app._pool, live.app.close)
        assert time.monotonic() - start < .5
        assert (await asyncio.wait_for(task, .5)).status == 503
        assert live.app._register is None and not live.app._jobs and not live.app.attestations._issued
        assert len(live.seed._session(s)['turns']) == 1
    try:
        asyncio.run(scenario())
    finally:
        release.set()


def test_grant_logout_race_preserves_original_claim_as_unknown_without_retry(live, monkeypatch):
    from refunds.plugin import RefundsPlugin
    entered, release = threading.Event(), threading.Event()
    calls = []
    original = RefundsPlugin.grant_full_case
    def held(self, *a, **kw):
        calls.append(a)
        entered.set()
        assert release.wait(3)
        return original(self, *a, **kw)
    b = live.sign_in(sid='device')
    s = live.open(b)
    monkeypatch.setattr(RefundsPlugin, 'grant_full_case', held)
    csrf, rid = b.csrf(), secrets.token_hex(16)
    async def scenario():
        task = asyncio.create_task(request(live.app, 'POST', f'/api/sessions/{s}/grant', browser=b,
            form={'csrf': csrf, 'request_id': rid}))
        await until(entered.is_set)
        effects = live.seed.ledger.unsettled()
        assert len(effects) == 1 and effects[0].kind == 'grant_full_case'
        key = effects[0].key
        assert (await request(live.app, 'POST', '/api/auth/backchannel/local', origin=None,
            form={'logout_token': live.token(sub='sub-ana', sid='device')})).status == 200
        done = await asyncio.wait_for(task, .7)
        assert done.status == 409 and done.json()['error'] == 'unknown' and 'grant' not in done.json()
        effect = live.seed.ledger.effect(key)
        assert effect.state == 'unknown'
        release.set()
        return key
    try:
        key = asyncio.run(scenario())
        fresh = live.sign_in(sid='device')
        fresh.get('/api/sessions/' + s)
        assert fresh.post(f'/api/sessions/{s}/grant', {'request_id': rid}).status == 409
        assert len(calls) == 1 and live.seed.ledger.effect(key).state == 'unknown'
    finally:
        release.set()


@pytest.mark.parametrize('change', ['profile', 'groups', 'intent', 'logout'])
def test_correction_network_preparation_revalidates_authority_before_single_use_signature(live, monkeypatch, change):
    from dataclasses import replace
    from refunds.plugin import RefundsPlugin
    from helpers import passing_report
    from eitl.schema import Profile
    from eitl.web.auth import Acting, acting
    from web_support import EXPERT, SESSION
    b = live.sign_in(sid='device')
    session = live.open(b)
    def confirm_on_owner():
        key, browser_session = live.app.sessions.get(b.jar[SESSION])
        with acting(Acting('local', 'ana', frozenset(EXPERT), browser_session.id)):
            r = live.app.register
            r.classify(session, 'target_correct', 'other', actor='ana', request_id=secrets.token_hex(16))
            restatement = r.turn(session, 'assistant', 'restatement', {'text': 'Proposed key.',
                'statement': 'The key should send this case to manual review.'}, actor='ana', request_id=secrets.token_hex(16))
            r.confirm(session, restatement=restatement['n'], actor='ana', request_id=secrets.token_hex(16))
    live.on_owner(confirm_on_owner)
    shown = b.get('/api/sessions/' + session).json()
    form = {'turn': str(shown['latest_turn']), 'confirmation': shown['confirmation']['id'],
            'expected.decision': 'manual_review', 'expected.reason_code': 'NEEDS_REVIEW'}
    assert b.post(f'/api/sessions/{session}/correct_answer_key', form).status == 200
    waiting = b.get('/api/signing').json()
    assert b.get(live.idp.login(waiting['step_up_url'], sub='sub-ana', claims={'sid': 'device'})).status == 200
    entered, release = threading.Event(), threading.Event()
    original = RefundsPlugin.expected_revision
    def held(self, *a, **kw):
        entered.set()
        assert release.wait(3)
        return original(self, *a, **kw)
    monkeypatch.setattr(RefundsPlugin, 'expected_revision', held)
    csrf = b.csrf()
    async def scenario():
        task = asyncio.create_task(request(live.app, 'POST', '/api/signing', browser=b,
            form={'csrf': csrf, 'intent': waiting['intent']['id']}))
        await until(entered.is_set)
        assert live.on_owner(lambda: not live.app.register._db.in_transaction)
        if change == 'logout':
            assert (await request(live.app, 'POST', '/api/auth/backchannel/local', origin=None,
                form={'logout_token': live.token(sub='sub-ana', sid='device')})).status == 200
        elif change == 'profile':
            profile = replace(Profile.from_document(live.seed.latest_profile_document('refunds')), version=2)
            live.seed.add_profile(profile, passing_report(profile))
        elif change == 'groups':
            def groups():
                _, browser_session = live.app.sessions.get(b.jar[SESSION])
                browser_session.groups = frozenset()
            live.on_owner(groups)
        else:
            new = await request(live.app, 'POST', f'/api/sessions/{session}/correct_answer_key', browser=b,
                                form=form | {'csrf': csrf})
            assert new.status == 200
        release.set()
        result = await asyncio.wait_for(task, .7)
        assert result.status == (401 if change == 'logout' else 409), result.text
        assert live.seed._db.execute("SELECT count(*) FROM records WHERE kind='answer_key_correction'").fetchone()[0] == 0
        assert live.seed._db.execute('SELECT count(*) FROM signing_uses').fetchone()[0] == 0
    try:
        asyncio.run(scenario())
    finally:
        release.set()


def test_actual_model_tools_and_late_errors_keep_private_case_and_credentials_out_of_platform(live, caplog):
    import json
    from contextlib import closing
    from refunds.harness import RefundsHarness
    from refunds.policy import SENSITIVE_FIELDS
    case, canary = 'fixture-' + secrets.token_hex(4), 'CANARY' + secrets.token_hex(12)
    with closing(live.lab.plugin_factory()) as p:
        p.conformance_load_fixtures([RefundsHarness(p).make_fixture(case, {k: canary + k for k in SENSITIVE_FIELDS})])
    for grant in live.lab.case_grants.values():
        grant.add(case)
    b = live.sign_in()
    session = live.open(b, case)
    def answer(_):
        if live.lab.upstream.model_calls == 1:
            return {'object': 'response', 'status': 'completed', 'model': 'returned-model', 'output': [{
                'type': 'function_call', 'name': 'get_case_view', 'call_id': 'view', 'arguments': '{}'}]}
        return model_text()
    live.lab.upstream.model_answer = answer
    done = b.post(f'/api/sessions/{session}/assist', {'turn': '1'})
    assert done.status == 200 and live.lab.upstream.model_calls == 2, done.text
    # Only the expert's grant response may carry this opaque token. Full values
    # are delivered through the target's expert path and never through the model.
    grant = b.post(f'/api/sessions/{session}/grant', {'request_id': secrets.token_hex(16)})
    assert grant.status == 200, grant.text
    token = grant.json()['grant']
    full = live.lab.plugin.get_full_case(case, token=token, actor='ana')
    assert canary.lower() in full['message'].lower()
    view = b.get('/api/sessions/' + session).json()
    live.lab.upstream.model_answer = {'object': 'response', 'status': 'completed', 'model': 'returned-model',
        'output': [{'type': 'unsupported_remote_tool', 'private': canary, 'credential': live.lab.upstream.secret}]}
    error = b.post(f'/api/sessions/{session}/assist', {'turn': str(view['latest_turn'])})
    assert error.status == 504
    platform = '\n'.join(live.seed._db.iterdump()) + json.dumps(live.lab.upstream.requests)
    platform += caplog.text + (live.lab.root / 'proxy.log').read_text()
    platform += '\n'.join(r.text for r in b.seen if r is not grant)
    secrets_to_check = [canary, token, live.lab.upstream.secret, *live.idp.issued]
    # Codes, ID tokens and verifiers are expected at the local OP only, never in
    # these prompts, transcript/register, pages or logs.
    for value in secrets_to_check:
        assert value.lower() not in platform.lower()


def test_real_key_timeout_fails_closed_and_failed_refresh_is_throttled(live, monkeypatch):
    from fake_idp import rsa_key
    b = live.sign_in()
    client = live.app.clients['local']
    live.idp.key, live.idp.kid = rsa_key('web-key-timeout'), 'next'
    live.on_owner(lambda: setattr(client, '_fetched', time.monotonic() - 61))
    client.http.client.timeout_s = .12
    entered, release = threading.Event(), threading.Event()
    original = live.idp.get_json
    def held(url):
        if url.endswith('/jwks'):
            entered.set()
            assert release.wait(3)
        return original(url)
    monkeypatch.setattr(live.idp, 'get_json', held)
    token = live.token(sub='sub-ana')
    try:
        started = time.monotonic()
        assert live.browser().post('/api/auth/backchannel/local', {'logout_token': token}, csrf=False, origin=None).status == 400
        assert entered.is_set() and time.monotonic() - started < .6
        assert not live.app.sessions._replays and not live.app.sessions._revocations
        assert b.get('/api/').json()['signed_in']
        count = live.idp.jwks_fetches
        assert live.browser().post('/api/auth/backchannel/local', {'logout_token': token}, csrf=False, origin=None).status == 400
        assert live.idp.jwks_fetches == count and not live.app._jobs
    finally:
        release.set()


def test_cancelled_asgi_task_unwinds_its_child_and_actual_socket(live):
    b = live.sign_in()
    session = live.open(b)
    entered, release = threading.Event(), threading.Event()
    def answer(_):
        entered.set()
        assert release.wait(3)
        return model_text()
    live.lab.upstream.model_answer = answer
    scope, body = scope_for('POST', f'/api/sessions/{session}/assist', browser=b,
                            form={'csrf': b.csrf(), 'turn': '1'})
    scope['asgi'] = {'version': '3.0'}
    async def scenario():
        first, forever = True, asyncio.Event()
        async def receive():
            nonlocal first
            if first:
                first = False
                return {'type': 'http.request', 'body': body, 'more_body': False}
            await forever.wait()
        async def send(_):
            raise AssertionError('a cancelled request returned private data')
        task = asyncio.create_task(live.app(scope, receive, send))
        await until(entered.is_set)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, .7)
        await until(lambda: not live.app._jobs and not live.app._tickets, .5)
        assert len(live.seed._session(session)['turns']) == 1
    try:
        asyncio.run(scenario())
    finally:
        release.set()
