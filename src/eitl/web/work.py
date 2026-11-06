"""The web prepare / bounded I/O / commit module.

Only generator advancement runs on the database owner. A yield carries a Call
(JSON and a transport) or ModelCall; neither can access the register. Preparation
previews always roll back before yielding. The handler/command is invoked once,
with the exact prepared observations and fresh authorization. No transaction or
acting context crosses a yield.
"""

from dataclasses import asdict, dataclass, field

from ..canonical import digest
from ..io_work import Budget, NeedIO, Observations, budget
from ..providers import ModelRequest
from ..service_client import json_bytes, json_value

MAX_CALLS = 128
MAX_OBSERVATIONS = 8 * 1024 * 1024


@dataclass(frozen=True)
class ModelCall:
    provider: object = field(repr=False)
    request: bytes = field(repr=False)
    share: bool = False
    until: float | None = None

    def run(self, allowance):
        args = json_value(self.request)
        args['messages'], args['tools'] = tuple(args['messages']), tuple(args['tools'])
        if self.until is not None:
            allowance = Budget(min(self.until, allowance.until), allowance.cancelled)
        with budget(allowance):
            return self.provider.complete(ModelRequest(**args))

    @classmethod
    def of(cls, provider, request, until=None):
        return cls(provider, json_bytes(asdict(request)), until=until)


def marker(register):
    """An append-only register's revision, including writes by other connections.
    Conservative: an unrelated commit also makes prepared register work stale.
    No uncommitted preview writes survive this check.
    """
    db = register._db
    tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
    return tuple((t, db.execute('SELECT count(*) FROM "' + t + '"').fetchone()[0]) for t in sorted(tables))


def authority(app, req):
    s = app.sessions.by_key(req.key)
    if req.key is not None and s is None:
        from .app import HttpError
        raise HttpError(401, "signed_out", "this session ended: sign in again")
    req.session = s
    if s is None:
        return None
    return (s.id, s.provider, s.iss, s.sub, s.person, tuple(sorted(s.groups)), s.sid,
            digest(s.signing) if s.signing else None,
            digest(s.step_up | {"groups": sorted(s.step_up["groups"])}) if s.step_up else None, app.config.person(s.iss, s.sub))


class Guard:
    def __init__(self, app, req, *, register=False):
        self.app, self.req = app, req
        self.who = authority(app, req)
        self.request = digest({"path": req.path, "form": req.form, "query": req.query})
        self.register = register
        self.revision = marker(app.register) if register else None

    def check(self):
        from .app import HttpError
        if self.app._stopping:
            raise HttpError(503, "stopping", "the service is stopping")
        if authority(self.app, self.req) != self.who or self.request != digest({
                "path": self.req.path, "form": self.req.form, "query": self.req.query}):
            raise HttpError(409, "stale_request", "authorization or the request changed: look again")
        if self.register and marker(self.app.register) != self.revision:
            raise HttpError(409, "stale_view", "the register changed during preparation: look again")


def prepare(app, req, read, *, register=False):
    """Discover only the next missing finite I/O dependency, with no handler retry.
    The caller's read must obey this module's preparation contract.
    """
    from .app import HttpError
    observations, guard = Observations(), Guard(app, req, register=register)
    for _ in range(MAX_CALLS + 1):
        guard.check()
        observations.check_deadline()
        try:
            with observations.use():
                result = read()
        except NeedIO as needed:
            if len(observations.values) + len(observations.errors) >= MAX_CALLS:
                raise HttpError(503, "io_budget", "preparation reached its I/O limit") from None
            failure = None
            try:
                value = yield needed.call
            except Exception as exc:
                failure = exc
            finally:
                guard.check()  # never accept even an error result under a revoked identity
            if failure is None:
                observations.accept(needed.call, value)
            else:
                observations.reject(needed.call, failure)
            if sum(len(v) for v in observations.values.values()) > MAX_OBSERVATIONS:
                raise HttpError(503, "io_budget", "preparation reached its byte limit")
        else:
            observations.check_deadline()
            observations.preparing = False
            def commit_check():
                guard.check()
                observations.check_deadline()
            observations.commit_check = commit_check if register else None
            return result, observations
    raise HttpError(503, "io_budget", "preparation reached its I/O limit")


def preview(app, req, kind, args, *, step_up=None):
    """Only pre-command reads; every preview write is rolled back, even on success.
    This is deliberately separate from command dispatch and signing policy.
    """
    reg, s = app.register, app.person(req)
    db = reg._db
    db.execute("BEGIN IMMEDIATE")
    try:
        with app.acting(s, step_up):
            if kind == "open_session":
                profile = args["profile"]
                who = reg._resolve(s.person, profile)
                from ..identity import EXPERTS
                from ..register import Refused
                if not who.has(*EXPERTS):
                    raise Refused("role", "only an expert opens a session")
                reg._case_view(profile, req.field("case_id"), s.person)
                reg._session_base(profile)
            elif kind == "correct_answer_key":
                found, _, _ = reg._artifact(args["session_id"], "answer_key_correction", s.person)
                tip = reg._release_tip(found["profile"]) if reg._shipping is not None else None
                with reg._plugin(found["profile"]) as plugin:
                    ref = tip["ref"] if tip else plugin.describe()["source_ref"]
                    if tip is None:
                        plugin.get_golden(ref)
                    plugin.expected_revision(found["case_id"], ref=ref)
            elif kind in {"draft", "assist"}:
                found, _ = reg._own_session(args["session_id"], s.person)
                from .app import HttpError
                if not s.has_seen("turn", args["session_id"], req.field("turn")):
                    raise HttpError(409, "not_seen", "open the session first")
                if str(found["turns"][-1]["n"]) != req.field("turn"):
                    raise HttpError(409, "stale_view", "the session moved on: look again")
                reg._artifacts(found, s.person)
            elif kind in {"review_conflicts", "sign"}:
                r = reg.get(args["ruling_id"])
                from ..identity import EXPERTS
                from ..register import Refused
                if not reg._resolve(s.person, r.profile).has(*EXPERTS):
                    raise Refused("role", "only an expert reviews a ruling")
                if kind == "review_conflicts" or (r.state == "draft" and args.get("capacity") == "author"):
                    reg._conflict_review(r.id, r.content)
    finally:
        db.execute("ROLLBACK")
