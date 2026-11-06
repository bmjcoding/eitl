"""The two evidence commands over real derived comparisons and genuine attestations."""
from dataclasses import replace

import pytest

from eitl.evidence import EvidenceGate
from eitl.identity import DEVELOPMENT_SIGNING
from eitl.register import Register
from eitl.seals import DEVELOPMENT_SEAL
from web_support import ACCESS, LEAD, Web

pytestmark = pytest.mark.deep


def evidence_web(root):
    import remote_support  # noqa: F401 - loads the existing example support path
    from flow import World, IDENTITIES, small_target, conformance_report, membership_at, adopt, BROAD_RULES
    from test_evidence import evaluated, qualified, manifest_for, labels
    from contextlib import closing
    target = small_target(root)
    register = Register(root / 'evidence.sqlite3', identities=IDENTITIES, gates=EvidenceGate(),
        signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, plugins={'refunds': lambda: world.plugin()})
    world = World(root, target, register)
    with closing(world.plugin()) as p:
        register.add_profile(replace(p.profile(), access=ACCESS), conformance_report(target))
        founding = membership_at(register, p, 'refunds', p.describe()['source_ref'])
    adopt(register, founding)
    ruling, evaluation = evaluated(world, BROAD_RULES, statement='Late hardware claims need a closer look.', reviewer=qualified(world))
    reviewer, got = labels(world, evaluation)
    assert got == {'case_047': 'cannot_judge'}
    manifest = manifest_for(world, evaluation, 'case_047')
    ui = root / 'ui'
    ui.mkdir()
    web = Web(ui)
    web.seed.close()
    web.seed = register
    web.app._open_register = lambda identities, signing, seals: Register(root / 'evidence.sqlite3', identities=identities,
        signing=signing, seals=seals, gates=EvidenceGate(), plugins={'refunds': world.plugin})
    return web, ruling, reviewer, manifest, evaluation


def test_adjudication_and_revision_sign_exact_displayed_records_with_two_people(tmp_path, caplog):
    caplog.set_level("INFO", logger="eitl.web")
    web, ruling, reviewer, manifest, evaluation = evidence_web(tmp_path)
    try:
        lead, ana, ben = web.sign_in('sub-lee', groups=LEAD), web.sign_in('sub-ana'), web.sign_in('sub-ben')
        detail = lead.get('/api/evidence/' + evaluation).json()
        assert detail['reviewer_record_ids'] == [reviewer]
        assert detail['revision_manifest_ids'] == [manifest['id']]
        assert lead.post('/api/evidence/' + reviewer + '/adjudicate', {'case_id': 'case_047', 'label': 'intended',
                                                                    'reason': 'This is the intended change.'}).status == 409
        assert lead.get('/api/evidence/' + reviewer).json()['labels'][0]['label'] == 'cannot_judge'
        assert lead.post('/api/evidence/' + reviewer + '/adjudicate', {'case_id': 'case_048', 'label': 'intended',
                                                                    'reason': 'Wrong case.'}).status == 409
        done = web.step_up(lead, '/evidence/' + reviewer + '/adjudicate', {'case_id': 'case_047', 'label': 'intended',
            'reason': 'The ruling deliberately reviews late hardware claims.'}, sub='sub-lee', groups=LEAD)
        assert done.status == 200, done.text
        target = '/evidence/' + manifest['id'] + '/sign'
        assert ana.post('/api' + target, {'capacity': 'author'}).status == 409
        assert ana.get('/api/evidence/' + manifest['id']).json()['manifest'] == manifest
        assert web.step_up(ana, target, {'capacity': 'validator'}, sub='sub-ana').status == 403
        assert web.step_up(ana, target, {'capacity': 'author'}, sub='sub-ana').status == 200
        # A different principal of the same canonical person cannot be validator.
        alias = web.sign_in('sub-ana-admin')
        alias.get('/api/evidence/' + manifest['id'])
        assert web.step_up(alias, target, {'capacity': 'validator'}, sub='sub-ana-admin').status == 403
        ben.get('/api/evidence/' + manifest['id'])
        assert web.step_up(ben, target, {'capacity': 'validator'}, sub='sub-ben').status == 200
        assert web.run(lambda r: r.revision_signatures(manifest['id'])) == [
            {'person': 'ana', 'capacity': 'author'}, {'person': 'ben', 'capacity': 'validator'}]
    finally:
        web.close()


@pytest.mark.parametrize("change", ["ruling", "profile"])
def test_evidence_intent_goes_stale_when_ruling_changes_before_callback(tmp_path, caplog, change):
    caplog.set_level("INFO", logger="eitl.web")
    web, ruling, reviewer, manifest, _ = evidence_web(tmp_path)
    try:
        b = web.sign_in('sub-lee', groups=LEAD)
        b.get('/api/evidence/' + reviewer)
        assert b.post('/api/evidence/' + reviewer + '/adjudicate', {'case_id': 'case_047', 'label': 'intended',
                                                                 'reason': 'Review.'}).status == 200
        waiting = b.get('/api/signing').json()
        cb = web.idp.login(waiting['step_up_url'], sub='sub-lee', groups=LEAD)
        # Existing confirmation invariants require a matching session edit; its
        # evidence binding changes just as effectively without replacing the yes.
        content = web.seed.get(ruling).content | {'evidence': None}
        if change == "ruling":
            web.seed.edit(ruling, content, actor='ana')
        else:
            from eitl.schema import Profile
            from helpers import passing_report
            newer = replace(Profile.from_document(web.seed.latest_profile_document('refunds')), version=2)
            web.seed.add_profile(newer, passing_report(newer))
        assert b.get(cb).status == 409
        assert not web.run(lambda r: r._approvals('adjudication', reviewer + '#case_047', r.get(ruling).profile))
    finally:
        web.close()
