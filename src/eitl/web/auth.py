"""Server-side sessions, sign-in flows, sign-in attestations, and the register's
identity adapter.

Sessions live in this process only, keyed by the SHA-256 of the cookie's random
value: 8 hours from sign-in at most, 30 minutes idle. A restart signs everyone
out. A sign-in always starts a new session with a new value, so a value planted
before sign-in (session fixation) never becomes signed in, and it ends the
session the browser had when it started signing in (kept in the flow, since the
provider's redirect back doesn't carry the session cookie).

A sign-in flow (login or a signature's step-up) is kept against its own short
lived cookie, because the provider's redirect back is a cross-site navigation
and the session cookie, being SameSite=Strict, isn't sent on it. A flow is used
once and lives 10 minutes; expired flows are swept whenever one starts and every
minute, a browser's new flow replaces its old one, and at most MAX_FLOWS are
outstanding. A step-up flow names the signing intent it was started for.

An attestation is what a verified step-up becomes: issued here, for one session,
one intent (its digest), one profile, the token's audit claims and the EITL
levels its acr/amr meet as this provider translates them, until five minutes
after `auth_time`. It is the register's signing policy (`eitl.identity`): the
register consumes it once, inside the signing command, and checks the rest.

`WebIdentities` is the identity adapter the web service's register uses. The
person is the one the governed people table gives the signed-in principal, and
the group names are the token's, in the profiles' terms; the register takes the
roles from the profile's own bindings. A register command runs inside
`acting(...)`, which says who this request is; with nobody acting, or for any
other person, resolution fails.
"""

import hashlib
import secrets
import sqlite3
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

from ..identity import Identity, UnknownIdentity
from .config import Config
from .oidc import numeric_date

IDLE = 30 * 60
ABSOLUTE = 8 * 3600
STEP_UP_AGE = 5 * 60
FLOW_AGE = 10 * 60
MAX_FLOWS = 10_000
SWEEP_EVERY = 60
MAX_SEEN = 512
SKEW = 30  # seconds an auth_time may be ahead of this clock


class Busy(Exception):
    """Too many sign-ins are outstanding."""


@dataclass
class Session:
    provider: str
    iss: str
    sub: str
    person: str | None  # None: the principal isn't in the people table; it views, never signs
    groups: frozenset[str]
    csrf: str = field(repr=False)
    created: float
    used: float
    id: str = field(default_factory=lambda: secrets.token_urlsafe(16))  # a handle, never the cookie
    seen: dict = field(default_factory=dict)  # what this session was shown, oldest first
    signing: dict | None = None  # the signature waiting for its step-up: id, digest, kind, args, ...
    sid: str | None = None
    step_up: dict | None = None  # its verified sign-in: intent id, attestation id, groups

    def saw(self, *key: str) -> None:
        k = "\x1f".join(key)
        self.seen.pop(k, None)
        self.seen[k] = True
        while len(self.seen) > MAX_SEEN:
            del self.seen[next(iter(self.seen))]

    def has_seen(self, *key: str) -> bool:
        return "\x1f".join(key) in self.seen


@dataclass
class Flow:
    purpose: str  # "login" or "step_up"
    provider: str
    state: str = field(repr=False)
    nonce: str = field(repr=False)
    verifier: str = field(repr=False)
    created: float
    next: str = "/"
    session: str | None = None  # login: the session to end; step-up: the session it belongs to
    serial: int = 0
    intent: str | None = None  # step-up: the signing intent's id


def _key(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Sessions:
    def __init__(self, clock):
        self.clock = clock
        self._sessions: dict[str, Session] = {}
        self._flows: dict[str, Flow] = {}
        self._swept = clock()
        self._serial = 0
        self._completing = {}
        self._replays = {}
        self._revocations = []
        self.replay_store = None

    def _live(self, s: Session, now: float) -> bool:
        return now - s.created < ABSOLUTE and now - s.used < IDLE

    def sweep(self) -> None:
        now = self._swept = self.clock()
        self._sessions = {k: s for k, s in self._sessions.items() if self._live(s, now)}
        self._flows = {k: f for k, f in self._flows.items() if now - f.created < FLOW_AGE}
        self._completing = {k: f for k, f in self._completing.items() if now - f.created < FLOW_AGE}

    def start(self, **fields) -> str:
        """A new session; the cookie value."""
        self.sweep()
        if len(self._sessions) >= MAX_FLOWS:
            raise Busy
        token = secrets.token_urlsafe(32)
        now = self.clock()
        self._sessions[_key(token)] = Session(**fields, csrf=secrets.token_urlsafe(32), created=now, used=now)
        return token

    def _due(self) -> None:
        if self.clock() - self._swept >= SWEEP_EVERY:
            self.sweep()

    def get(self, token: str | None) -> tuple[str, Session] | None:
        """The live session for a cookie value, marked used; None otherwise."""
        self._due()
        if not token:
            return None
        key = _key(token)
        found = self.by_key(key)
        if found is None:
            return None
        found.used = self.clock()
        return key, found

    def by_key(self, key: str | None) -> Session | None:
        found = self._sessions.get(key) if key else None
        if found is not None and not self._live(found, self.clock()):
            del self._sessions[key]
            return None
        return found

    def end(self, key: str | None) -> None:
        if key:
            self._sessions.pop(key, None)
            self._flows = {k: f for k, f in self._flows.items() if f.session != key}
            self._completing = {k: f for k, f in self._completing.items() if f.session != key}

    def begin_flow(self, *, replacing: str | None = None, **fields) -> tuple[str, Flow]:
        """A new flow; its cookie value. The browser's previous flow ends."""
        if replacing:
            self._flows.pop(_key(replacing), None)
        self._due()
        if len(self._flows) + len(self._completing) >= MAX_FLOWS:
            self.sweep()  # full: anything expired since the last sweep goes before anyone is turned away
        if len(self._flows) + len(self._completing) >= MAX_FLOWS:
            raise Busy
        token = secrets.token_urlsafe(32)
        self._serial += 1
        flow = Flow(**fields, created=self.clock(), serial=self._serial)
        self._flows[_key(token)] = flow
        return token, flow

    def drop_flows(self, intent: str) -> None:
        """A replaced or cancelled signature's step-up flows end with it."""
        self._flows = {k: f for k, f in self._flows.items() if f.intent != intent}

    def take_flow(self, token: str | None, state: str | None) -> Flow | None:
        """The flow this browser started, once, if `state` is its own and it's young."""
        flow = self._flows.pop(_key(token), None) if token else None
        if flow is None or not isinstance(state, str) or not secrets.compare_digest(flow.state, state):
            return None
        if self.clock() - flow.created >= FLOW_AGE:
            return None
        self._completing[flow.state] = flow
        return flow

    def finish_flow(self, flow):
        self._completing.pop(flow.state, None)

    def flow_live(self, flow, claims):
        if self._completing.get(flow.state) is not flow or self.clock() - flow.created >= FLOW_AGE:
            return False
        return not any(r["provider"] == flow.provider and flow.serial <= r["cutoff"]
                       and r["iss"] == claims["iss"] and self.matches(r, claims["sub"], claims.get("sid"))
                       for r in self._revocations)

    @staticmethod
    def matches(event, sub, sid):
        return (event.get("sub") is None or event["sub"] == sub) and (
            event.get("sid") is None or event["sid"] == sid)

    def logout_event(self, provider, claims):
        """Remember first, then apply. A replay never touches fresh sessions.
        Tombstones cover every pre-event flow, even one still exchanging a code
        with unknown sub/sid. Both identifiers must match together.
        """
        now = self.clock()
        replays = {k: exp for k, exp in self._replays.items() if exp > now}
        revocations = [r for r in self._revocations if r["until"] > now]
        key = (provider, claims["iss"], claims["jti"])
        if key in replays:
            return []
        if len(replays) >= 4096 or len(revocations) >= 4096:
            raise Busy
        if self.replay_store is not None and not self.replay_store.remember(
                provider, claims["iss"], claims["jti"], claims["exp"] + SKEW, now):
            return []
        self._replays = replays | {key: claims["exp"] + SKEW}
        self._revocations = revocations + [{"provider": provider, "iss": claims["iss"],
            "sub": claims.get("sub"), "sid": claims.get("sid"), "cutoff": self._serial,
            "until": now + FLOW_AGE + 60}]
        return [k for k, s in self._sessions.items() if s.provider == provider and s.iss == claims["iss"]
                and self.matches(claims, s.sub, s.sid)]


class ReplayStore:
    """Only validated event fingerprints and expiry, on the same database owner.
    A tiny separate file avoids changing the sealed register's checked schema.
    Replay protection survives a process restart followed by a fresh login.
    The in-memory cutoff list need not survive: every old flow/session dies on
    restart. No token, subject, sid, signing authority or credential is stored.
    """
    def __init__(self, path):
        self.db = sqlite3.connect(path, timeout=0, isolation_level=None)
        self.db.execute("CREATE TABLE IF NOT EXISTS logout_replays (provider TEXT, issuer TEXT, jti TEXT, "
                        "expires REAL NOT NULL, PRIMARY KEY(provider, issuer, jti)) WITHOUT ROWID")

    def remember(self, provider, issuer, jti, expires, now):
        key = hashlib.sha256(jti.encode()).hexdigest()
        try:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("DELETE FROM logout_replays WHERE expires <= ?", (now,))
            if self.db.execute("SELECT 1 FROM logout_replays WHERE provider=? AND issuer=? AND jti=?",
                               (provider, issuer, key)).fetchone():
                self.db.execute("COMMIT")
                return False
            if self.db.execute("SELECT count(*) FROM logout_replays").fetchone()[0] >= 4096:
                raise Busy
            self.db.execute("INSERT INTO logout_replays VALUES (?, ?, ?, ?)", (provider, issuer, key, expires))
            self.db.execute("COMMIT")
            return True
        except (sqlite3.Error, Busy):
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise Busy from None

    def close(self):
        self.db.close()


class Attestations:
    """Sign-in attestations: issued after a verified step-up, consumed once by the
    register (the register's signing policy)."""

    def __init__(self, clock):
        self.clock = clock
        self._issued: dict[str, dict] = {}

    def issue(self, *, session: str, intent: str, profile: str, provider, claims: dict) -> str | None:
        """An attestation for a step-up's verified claims; None without a usable auth_time."""
        auth_time = claims.get("auth_time")
        if not numeric_date(auth_time):
            return None
        now = self.clock()
        self._issued = {k: a for k, a in self._issued.items() if now < a["expires"]}
        attestation = "att_" + secrets.token_urlsafe(16)
        self._issued[attestation] = {
            "id": attestation, "session": session, "intent": intent, "profile": profile,
            "iss": claims["iss"], "sub": claims["sub"], "auth_time": auth_time, "acr": claims.get("acr"),
            "amr": claims.get("amr"), "levels": provider.levels_met(claims.get("acr"), claims.get("amr")),
            "translation": provider.translation, "expires": auth_time + STEP_UP_AGE}
        return attestation

    def revoke(self, attestation: str | None) -> None:
        self._issued.pop(attestation, None)

    def consume(self, attestation: str) -> dict | None:
        found = self._issued.pop(attestation, None)
        if found is None:
            return None
        now = self.clock()
        return found if found["auth_time"] - SKEW <= now < found["expires"] else None


@dataclass(frozen=True)
class Acting:
    """Who a register command runs for: the session's person, groups and handle,
    and the attestation when the command signs."""
    provider: str
    person: str | None
    groups: frozenset[str]
    session: str | None = None
    attestation: str | None = None


_ACTING: ContextVar[Acting | None] = ContextVar("eitl_web_acting", default=None)


@contextmanager
def acting(who: Acting):
    token = _ACTING.set(who)
    try:
        yield
    finally:
        _ACTING.reset(token)


class WebIdentities:
    def __init__(self, config: Config):
        self.config = config

    def resolve(self, principal: str, profile: str) -> Identity:
        who = _ACTING.get()
        if who is None or who.person is None or principal != who.person:
            raise UnknownIdentity(principal)
        return Identity(who.person, frozenset(), groups=who.groups, session=who.session,
                        attestation=who.attestation)

    def person_of(self, issuer: str, subject: str) -> str | None:
        return self.config.person(issuer, subject)
