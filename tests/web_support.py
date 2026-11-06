"""The web service under test: a register seeded through the register's own
commands, the app over it with the OIDC identity adapter, a fake provider, and
a browser that drives the ASGI app in-process with a cookie jar."""

import asyncio
import json
import uuid
from dataclasses import replace
from urllib.parse import unquote, urlencode, urlsplit

from fake_idp import CLIENT_ID, ISSUER, SECRET, FakeIdP
from helpers import PLUGINS, PROFILE, Clock, FakePlugin, FakeShipping, new_register

from eitl.gates import Decision, GateResult
from eitl.register import Register
from test_signing_identity import TEST_SEALS
from eitl.web.app import TRIPWIRE, App
from eitl.web.config import parse

ORIGIN = "https://eitl.test"
SESSION, FLOW = "__Host-eitl", "__Host-eitl-flow"
SERVICE = {
    "public_origin": ORIGIN,
    "people": "people.toml",
    "providers": {"corp": {"issuer": ISSUER, "client_id": CLIENT_ID, "client_secret_file": "secret",
                           "levels": {"approve": {"acr": ["phr"]}}}},
}
# The governed profile names the groups behind each role and the level a signature needs.
ACCESS = {"roles": {"expert": ["refunds-experts"], "expert_lead": ["refunds-leads"], "engineer": ["refunds-eng"]},
          "sign_level": "approve"}
WEB_PROFILE = replace(PROFILE, access=ACCESS)
# ana holds two accounts; zed's account is in no row.
PEOPLE = {"principal": [{"issuer": ISSUER, "subject": s, "person": p} for s, p in (
    ("sub-ana", "ana"), ("sub-ana-admin", "ana"), ("sub-ben", "ben"), ("sub-lee", "lee"))]}
EXPERT, LEAD = ("refunds-experts",), ("refunds-experts", "refunds-leads")
FULL_CASE = "FULL-CASE-CANARY-7f3e"  # in the plugin's full case only, behind a grant
GRANT = "GRANT-CANARY-"
TRIPWIRE_RESULT = GateResult(Decision.UNDECIDED, (TRIPWIRE,))


class Now:
    def __init__(self, t: float = 1_790_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t


class GrantingPlugin(FakePlugin):
    """The test plugin, with a full case behind a grant."""
    grants: list = []

    def grant_full_case(self, case_id, *, actor):
        token = GRANT + uuid.uuid4().hex
        self.grants.append(token)
        return token

    def get_full_case(self, case_id, *, token, actor):
        return {"case_id": case_id, "message": FULL_CASE}


class Gate:
    """Passes, unless told a gate's result."""

    def __init__(self):
        self.results = {}

    def evaluate(self, gate, subject, source=None):
        return self.results.get(gate, GateResult(Decision.PASS))


class Result:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.body = status, headers, body
        self.text = body.decode(errors="replace")

    def header(self, name):
        return next((v for k, v in self.headers if k == name), None)

    def all(self, name):
        return [v for k, v in self.headers if k == name]

    def json(self):
        return json.loads(self.body)

    @property
    def location(self):
        return self.header("location")


class Browser:
    """One browser: a cookie jar, and every response it got (for the canary scan)."""

    def __init__(self, app: App):
        self.app, self.jar, self.seen = app, {}, []

    def request(self, method, target, *, form=None, body=None, headers=(), origin=ORIGIN, cookies=None):
        parts = urlsplit(target)
        sent = [("host", "eitl.test")] + list(headers)
        if origin is not None:
            sent.append(("origin", origin))
        if form is not None:
            body = urlencode(form).encode()
            sent.append(("content-type", "application/x-www-form-urlencoded"))
        jar = self.jar if cookies is None else cookies
        if jar:
            sent.append(("cookie", "; ".join(f"{k}={v}" for k, v in jar.items())))
        scope = {"type": "http", "method": method, "path": unquote(parts.path), "raw_path": parts.path.encode(),
                 "query_string": parts.query.encode(), "headers": [(k.encode(), v.encode()) for k, v in sent]}
        result = asyncio.run(self._call(scope, body or b""))
        for value in result.all("set-cookie"):
            name, _, rest = value.partition("=")
            if "Max-Age=0" in rest:
                self.jar.pop(name, None)
            else:
                self.jar[name] = rest.split(";")[0]
        self.seen.append(result)
        return result

    async def _call(self, scope, body):
        sent, done = [], False

        async def receive():
            nonlocal done
            if done:
                return {"type": "http.disconnect"}
            done = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            sent.append(message)
        await self.app(scope, receive, send)
        start = sent[0]
        return Result(start["status"], [(k.decode(), v.decode()) for k, v in start["headers"]],
                      b"".join(m.get("body", b"") for m in sent[1:]))

    def get(self, target, **kw):
        return self.request("GET", target, **kw)

    def csrf(self) -> str:
        return self.get("/api/").json()["csrf"]

    def post(self, target, form=None, *, csrf=True, **kw):
        form = dict(form or {})
        if csrf is True:
            form["csrf"] = self.csrf()
        return self.request("POST", target, form=form, **kw)


class Web:
    """A seeded register, the app over it, the provider and browsers."""

    def __init__(self, tmp_path, *, plugin=GrantingPlugin, assistant=None, audiences=(), max_pending=64):
        self.path, self.now, self.gate = tmp_path / "register.sqlite3", Now(), Gate()
        self.idp = FakeIdP(self.now)
        # the seeding register: local identities, development signing
        self.seed = new_register(str(self.path), gate=self.gate, profile=WEB_PROFILE)
        service = SERVICE | {"providers": {"corp": SERVICE["providers"]["corp"] | {"audiences": list(audiences)}}}
        self.config = parse(service, PEOPLE, secrets={"corp": SECRET}, seals=TEST_SEALS)
        plugins = dict(PLUGINS, refunds=plugin)
        self.app = App(self.config, lambda identities, signing, seals: Register(
            self.path, identities=identities, signing=signing, seals=seals, gates=self.gate, clock=Clock(),
            shipping=FakeShipping(), plugins=plugins), http=self.idp, clock=self.now, monotonic=self.now,
            assistant=assistant, max_pending=max_pending)

    @staticmethod
    def config_only():
        return parse(SERVICE, PEOPLE, secrets={"corp": SECRET}, seals=TEST_SEALS)

    def browser(self) -> Browser:
        return Browser(self.app)

    def run(self, fn):
        """Run fn(register) on the app's request thread (the register lives there)."""
        return self.app._pool.submit(lambda: fn(self.app.register)).result()

    def sign_in(self, sub, groups=EXPERT, browser=None, **claims) -> Browser:
        b = browser or self.browser()
        start = b.get("/login/corp")
        assert start.status == 303, start.text
        done = b.get(self.idp.login(start.location, sub=sub, groups=groups, **claims))
        assert done.status == 200, done.text
        return b

    def step_up(self, b: Browser, start: str, form: dict, *, sub, groups=EXPERT, **claims) -> Result:
        """Start a signature, sign in again at the provider, and sign. The last response."""
        begun = b.post("/api" + start, form)
        if begun.status != 200:
            return begun
        assert begun.json()["next"] == "/signing"
        waiting = b.get("/api/signing").json()
        back = b.get(self.idp.login(waiting["step_up_url"], sub=sub, groups=groups, **claims))
        if back.status != 200:
            return back
        return b.post("/api/signing", {"intent": waiting["intent"]["id"]})

    def close(self):
        self.app._pool.submit(self.app.close).result()
        self.seed.close()
