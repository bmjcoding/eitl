"""Concrete command forms use genuine fresh attestations and transactional approval seals."""
from dataclasses import replace

import pytest

from helpers import passing_report, rid
from eitl.web import html as H
from test_engineering_patches import opened, ran
from test_triage_artifacts import KEY, confirmed
from web_support import LEAD, WEB_PROFILE, Web


@pytest.fixture
def web(tmp_path):
    w = Web(tmp_path)
    yield w
    w.close()


def shown(b, session):
    return b.get('/api/sessions/' + session).json()


def form_for(view):
    return {'confirmation': view['confirmation']['id'], 'turn': str(view['latest_turn']),
            **{'expected.' + k: v for k, v in KEY.items()}}


@pytest.mark.parametrize('verdict,command,kind', [('both_defensible', 'record_tolerance', 'tolerance'),
    ('input_missing', 'file_engineering_ticket', 'engineering_ticket'),
    ('target_correct', 'correct_answer_key', 'answer_key_correction')])
def test_only_confirmed_route_is_offered_and_one_real_signature_creates_it(web, verdict, command, kind):
    session = confirmed(web.seed, verdict)
    b = web.sign_in('sub-ana')
    view = shown(b, session)
    assert view['command'] == command
    html = b.get('/sessions/' + session).text
    assert f'/{command}"' in html and '/draft"' not in html
    for other in {'record_tolerance', 'file_engineering_ticket', 'correct_answer_key'} - {command}:
        assert f'/{other}"' not in html
        assert b.post(f'/api/sessions/{session}/{other}', form_for(view)).status == 409
    result = web.step_up(b, f'/sessions/{session}/{command}', form_for(view), sub='sub-ana')
    assert result.status == 200, result.text
    record_id = result.json()['result']
    assert web.run(lambda r: r.record(record_id, kind))['confirmation_turn'] == view['confirmation']['id']
    assert web.run(lambda r: r._artifact_signed(r.record(record_id, kind)))
    assert b.post('/api/signing', {'intent': 'old'}).status == 404


@pytest.mark.parametrize('seam', ['begin', 'callback', 'confirm'])
def test_session_confirmation_or_turn_change_is_rejected_at_each_signing_seam(web, seam):
    session = confirmed(web.seed, 'both_defensible')
    b = web.sign_in('sub-ana')
    view = shown(b, session)
    target = f'/api/sessions/{session}/record_tolerance'
    if seam == 'begin':
        web.seed.say(session, 'Another turn.', actor='ana', request_id=rid())
        assert b.post(target, form_for(view)).status == 409
        return
    assert b.post(target, form_for(view)).status == 200
    waiting = b.get('/api/signing').json()
    cb = web.idp.login(waiting['step_up_url'], sub='sub-ana')
    if seam == 'confirm':
        assert b.get(cb).status == 200
    web.seed.classify(session, 'input_missing', 'other', actor='ana', request_id=rid())
    if seam == 'callback':
        # The callback may authenticate, but cannot authorize changed command data.
        assert b.get(cb).status in (200, 409)
    result = b.post('/api/signing', {'intent': waiting['intent']['id']})
    assert result.status == 409
    assert not web.seed.artifacts('refunds', 'tolerance')


def test_server_seen_confirmation_other_person_other_session_and_current_profile(web):
    a = confirmed(web.seed, 'both_defensible')
    other = confirmed(web.seed, 'both_defensible')
    b, ben = web.sign_in('sub-ana'), web.sign_in('sub-ben')
    v = shown(b, a)
    assert ben.post(f'/api/sessions/{a}/record_tolerance', form_for(v)).status == 409
    assert b.post(f'/api/sessions/{other}/record_tolerance', form_for(v)).status == 409
    assert b.post(f'/api/sessions/{a}/record_tolerance', form_for(v)).status == 200
    waiting = b.get('/api/signing').json()
    assert b.get(web.idp.login(waiting['step_up_url'], sub='sub-ana')).status == 200
    later = replace(WEB_PROFILE, version=2)
    web.seed.add_profile(later, passing_report(later))
    assert b.post('/api/signing', {'intent': waiting['intent']['id']}).status == 409


def test_correction_queue_validates_exact_displayed_correction_once(web):
    session = confirmed(web.seed, 'target_correct')
    ana, ben = web.sign_in('sub-ana'), web.sign_in('sub-ben')
    view = shown(ana, session)
    made = web.step_up(ana, f'/sessions/{session}/correct_answer_key', form_for(view), sub='sub-ana')
    assert made.status == 200, made.text
    correction = made.json()['result']
    assert ben.post(f'/api/corrections/{correction}/validate').status == 409
    q = ben.get('/api/profiles/refunds').json()['corrections_to_validate']
    assert [c['id'] for c in q] == [correction]
    assert H.path('corrections', correction, 'validate') in ben.get('/profiles/refunds').text
    assert ana.post(f'/api/corrections/{correction}/validate').status == 409  # never offered to author
    done = web.step_up(ben, f'/corrections/{correction}/validate', {}, sub='sub-ben')
    assert done.status == 200, done.text
    assert done.json()['result']['status'] == 'approved'
    assert web.run(lambda r: r.revision_signatures(q[0]['manifest_id'])) == [
        {'person': 'ana', 'capacity': 'author'}, {'person': 'ben', 'capacity': 'validator'}]
    assert web.step_up(ben, f'/corrections/{correction}/validate', {}, sub='sub-ben').status == 409


def test_engineering_move_is_one_displayed_case_per_intent(web):
    patch = opened(web.seed)
    run = ran(web.seed, patch)
    lead = web.sign_in('sub-lee', groups=LEAD)
    moves = web.seed.engineering_moves(run)
    first, second = moves
    target = f'/engineering/{run}/sign-off'
    assert lead.post('/api' + target, {'case_id': first['case_id'], 'move_id': first['id']}).status == 409
    queue = lead.get('/api/profiles/refunds').json()['engineering_signoffs']
    assert len(queue) == 1
    assert '/sign-off' in lead.get('/profiles/refunds').text
    assert lead.post('/api' + target, {'case_id': first['case_id'], 'move_id': second['id']}).status == 409
    result = web.step_up(lead, target, {'case_id': first['case_id'], 'move_id': first['id']}, sub='sub-lee', groups=LEAD)
    assert result.status == 200, result.text
    assert web.run(lambda r: r._signed_off(first['id'], r.record(patch, 'engineering_patch')))
    assert not web.run(lambda r: r._signed_off(second['id'], r.record(patch, 'engineering_patch')))
    assert web.step_up(lead, target, {'case_id': first['case_id'], 'move_id': first['id']}, sub='sub-lee', groups=LEAD).status == 409


@pytest.mark.parametrize('verdict,command', [('both_defensible', 'record_tolerance'),
    ('input_missing', 'file_engineering_ticket'), ('target_correct', 'correct_answer_key')])
def test_logout_revokes_ready_form_command_and_attestation(web, verdict, command):
    from test_web_logout import event, logout_token
    session = confirmed(web.seed, verdict)
    b = web.sign_in('sub-ana')
    view = shown(b, session)
    assert b.post(f'/api/sessions/{session}/{command}', form_for(view)).status == 200
    waiting = b.get('/api/signing').json()
    assert b.get(web.idp.login(waiting['step_up_url'], sub='sub-ana')).status == 200
    csrf = b.csrf()
    assert web.app.attestations._issued
    assert event(web, logout_token(web, sub='sub-ana')).status == 200
    assert b.post('/api/signing', {'intent': waiting['intent']['id'], 'csrf': csrf}, csrf=False).status == 401
    assert not web.app.attestations._issued
    assert web.seed._db.execute("SELECT count(*) FROM records WHERE kind IN ('answer_key_correction', 'tolerance', 'engineering_ticket')").fetchone()[0] == 0


def test_a_new_message_after_stepup_invalidates_the_exact_displayed_turn(web):
    session = confirmed(web.seed, 'both_defensible')
    b = web.sign_in('sub-ana')
    view = shown(b, session)
    assert b.post(f'/api/sessions/{session}/record_tolerance', form_for(view)).status == 200
    waiting = b.get('/api/signing').json()
    assert b.get(web.idp.login(waiting['step_up_url'], sub='sub-ana')).status == 200
    web.seed.say(session, 'The exact displayed turn changed.', actor='ana', request_id=rid())
    assert b.post('/api/signing', {'intent': waiting['intent']['id']}).status == 409
    assert not web.seed.artifacts('refunds', 'tolerance')


def test_turn_is_revalidated_inside_the_core_write_lock(web, monkeypatch):
    from contextlib import contextmanager
    from eitl.register import Register
    session = confirmed(web.seed, 'both_defensible')
    b = web.sign_in('sub-ana')
    view = shown(b, session)
    assert b.post(f'/api/sessions/{session}/record_tolerance', form_for(view)).status == 200
    waiting = b.get('/api/signing').json()
    assert b.get(web.idp.login(waiting['step_up_url'], sub='sub-ana')).status == 200
    original, injected = Register._tx, []
    @contextmanager
    def raced(self):
        if self is not web.seed and not injected:
            injected.append(True)
            from helpers import IDENTITIES
            from eitl.identity import DEVELOPMENT_SIGNING
            from eitl.seals import DEVELOPMENT_SEAL
            writer = Register(web.path, identities=IDENTITIES, gates=web.gate, development=True,
                              signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL)
            try:
                writer.say(session, 'Changed between web validation and BEGIN.', actor='ana', request_id=rid())
            finally:
                writer.close()
        with original(self):
            yield
    monkeypatch.setattr(Register, '_tx', raced)
    assert b.post('/api/signing', {'intent': waiting['intent']['id']}).status == 409
    assert injected and not web.seed.artifacts('refunds', 'tolerance')
