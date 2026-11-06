"""ASGI concurrency helpers; no browser or network protocol is simulated here."""
import asyncio
from urllib.parse import urlencode, urlsplit

from web_support import ORIGIN, Result


def scope_for(method, target, *, form=None, browser=None, origin=ORIGIN):
    p = urlsplit(target)
    headers = [(b'host', b'eitl.test')]
    if origin is not None:
        headers.append((b'origin', origin.encode()))
    if form is not None:
        headers.append((b'content-type', b'application/x-www-form-urlencoded'))
    if browser and browser.jar:
        headers.append((b'cookie', '; '.join(f'{k}={v}' for k, v in browser.jar.items()).encode()))
    return {"type": "http", "method": method, "path": p.path, "query_string": p.query.encode(), "headers": headers}, (
        urlencode(form).encode() if form is not None else b'')


async def request(app, method, target, *, form=None, browser=None, origin=ORIGIN, receive=None):
    scope, body = scope_for(method, target, form=form, browser=browser, origin=origin)
    sent = []
    async def default_receive():
        return {"type": "http.request", "body": body, "more_body": False}
    async def send(message):
        sent.append(message)
    await app(scope, receive or default_receive, send)
    return Result(sent[0]['status'], [(k.decode(), v.decode()) for k, v in sent[0]['headers']],
                  b''.join(m.get('body', b'') for m in sent[1:]))


async def until(test, timeout=2):
    async with asyncio.timeout(timeout):
        while not test():
            await asyncio.sleep(.005)


class LiveWeb:
    """The production web factory, with sealed approvals and real RP/model/plugin/source TLS adapters."""
    def __init__(self, root):
        import time
        from contextlib import closing
        from dataclasses import replace
        from eitl.assistant import Assistant
        from eitl.evidence import EvidenceGate
        from eitl.identity import DEVELOPMENT_SIGNING
        from eitl.seals import DEVELOPMENT_SEAL
        from eitl.proxy_model import ResponsesProvider
        from eitl.register import Register
        from eitl.release import GitShipping
        from eitl.remote import RemotePlugin
        from eitl.web.app import App
        from eitl.web.config import Config
        from remote_support import Lab, Upstreams
        from flow import IDENTITIES, conformance_report
        from test_signing_identity import TEST_SEALS
        from web_support import ACCESS, Browser
        self.Browser = Browser
        self.lab = Lab(root / 'lab', upstream_factory=Upstreams)
        self.idp = self.lab.upstream.idp
        self.config = Config(ORIGIN, {'local': self.lab.upstream.provider()},
            {(self.idp.issuer, 'sub-' + p): p for p in ('ana', 'ben', 'lee')}, seals=TEST_SEALS)
        self.path = root / 'register.sqlite3'
        self.seed = Register(self.path, identities=IDENTITIES, gates=EvidenceGate(), development=True,
                             signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL)
        with closing(self.lab.plugin_factory()) as local:
            profile = replace(local.profile(), access=ACCESS)
        self.seed.add_profile(profile, conformance_report())
        def factory():
            return RemotePlugin(self.lab.client, self.lab.contract)
        self.assistant = Assistant(ResponsesProvider(self.lab.client, models={'requested-model'}), 'requested-model')
        self.app = App(self.config, lambda identities, signing, seals: Register(self.path, identities=identities,
            signing=signing, seals=seals, gates=EvidenceGate(), plugins={'refunds': factory}, shipping=GitShipping(self.lab.remote_repo, factory)),
            assistant=self.assistant, clock=time.time)
        self.sql_threads = []
        import threading
        self.app._pool.submit(lambda: self.app.register._db.set_trace_callback(
            lambda _: self.sql_threads.append(threading.current_thread().name))).result()

    def browser(self):
        return self.Browser(self.app)

    def sign_in(self, sub='sub-ana', *, browser=None, **claims):
        b = browser or self.browser()
        start = b.get('/login/local')
        assert start.status == 303, start.text
        done = b.get(self.idp.login(start.location, sub=sub, claims=claims))
        assert done.status == 200, done.text
        return b

    def open(self, browser, case='case_048'):
        import secrets
        done = browser.post('/api/profiles/refunds/sessions', {'case_id': case, 'field': 'decision',
            'run': 'run-1', 'request_id': secrets.token_hex(16)})
        assert done.status == 200, done.text
        session = done.json()['session']
        browser.get('/api/sessions/' + session)
        return session

    def token(self, **claims):
        import secrets
        import time
        from eitl.web.oidc import LOGOUT_EVENT
        now = time.time()
        return self.idp.sign({'iss': self.idp.issuer, 'aud': 'eitl', 'iat': now, 'exp': now + 120,
            'jti': secrets.token_hex(16), 'events': {LOGOUT_EVENT: {}}, **claims})

    def on_owner(self, fn):
        return self.app._pool.submit(fn).result()

    def close(self):
        self.app._pool.submit(self.app.close).result()
        self.seed.close()
        self.lab.close()
