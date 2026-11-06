"""The EITL web service: server-rendered pages and a JSON API over the
register's own commands and reads. The web layer decides nothing about
rulings; it signs people in, shows them things, and passes what they did to the
register with the subject or turn they were shown.

Every path has two forms: `/x` renders a page and `/api/x` returns the same data
as JSON. Every write is a POST, and before any route runs a POST needs the
`Origin` of this service and the session's CSRF token (form field `csrf` or
header `X-CSRF-Token`). There is no write without a session.

A signature is three steps, so a person signs exactly what they saw with a
fresh sign-in: the POST names the subject the session was shown and holds an
intent with its own id and digest (the command and its arguments); the person
signs in again at the provider (`prompt=login`, `max_age=0`) as the same account,
in a flow bound to that intent; the verified sign-in becomes an attestation for
this session, intent and profile; then a final POST naming the intent runs the
one register command, which consumes the attestation. A new or cancelled intent
ends the old one's flows and attestation; a form or callback for any other
intent is refused.

Preparation and commit run on one thread owning SQLite and auth/session state.
Only finite immutable I/O work leaves it, through web.work; each resumption
revalidates the live identity, request and register revision. Admission includes
body reception; logout has reserved capacity. Commands run once, without waits. Logs
name the route and status only: never a path's query, a token or a value.
"""

import asyncio
import hmac
import json
import logging
import re
import secrets
import sqlite3
import inspect
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from importlib import resources
from urllib.parse import parse_qsl

from ..canonical import digest
from ..identity import DEVELOPMENT_SIGNING, EXPERTS, roles_from, signing_intent
from ..ledger import LedgerRefused
from ..io_work import Budget, Call, Observations
from ..service_client import ServiceError
from .work import Guard, ModelCall, prepare, preview
from ..register import Refused
from ..plugin import PluginRefused
from ..seals import DEVELOPMENT_SEAL
from . import html as H
from .auth import Acting, Attestations, Busy, ReplayStore, Session, Sessions, WebIdentities, acting
from .config import Config
from .oidc import Client, HttpClient, OidcError, ProxyRPClient, UrllibClient, pkce

log = logging.getLogger("eitl.web")
SESSION_COOKIE = "__Host-eitl"
FLOW_COOKIE = "__Host-eitl-flow"
MAX_BODY = 256 * 1024
BODY_SECONDS = 5.0
REQUEST_SECONDS = 60.0
IO_WORKERS = 4
CONTROL_PENDING = 8
MAX_PENDING = 64  # requests waiting for the request thread
SIGNATURES = ("sign", "clear_tripwire", "decide_invariant", "review_release", "propose_golden_change",
              "sign_golden_change", "record_tolerance", "file_engineering_ticket", "correct_answer_key",
              "validate_correction", "sign_off_move", "adjudicate", "sign_revision")
CSP = "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
SECURITY_HEADERS = (
    ("content-security-policy", CSP),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("x-frame-options", "DENY"),
    ("strict-transport-security", "max-age=31536000"),
)
# The evidence gate's reason for a tripped tripwire awaiting the lead (eitl.evidence).
TRIPWIRE = "the tripwire tripped: pending the expert lead's review"
NEXT_GATE = {"draft": "propose", "proposed": "validate", "disputed": "validate", "validated": "release",
             "expedited": "expedite", "in_release_candidate": "merge"}
ACTIONS = {"draft": (("author", "approve"),), "proposed": (("validator", "approve"), ("validator", "reject")),
           "disputed": (("lead", "approve"), ("lead", "return")),
           "validated": (("author", "expedite"), ("validator", "expedite"))}
_REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{16,64}")
_NEXT = re.compile(r"/(?!/)[A-Za-z0-9/_.~%-]*")
FORBIDDEN = {"role", "identity", "step_up", "one_expert", "self_validation"}
NOT_FOUND = {"unknown_ruling", "unknown_session", "unknown_record", "unknown_profile"}


class HttpError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code = status, code


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    type: str = "text/html; charset=utf-8"
    headers: list = field(default_factory=list)


@dataclass
class View:
    """A page: its data (the API's answer) and how it renders."""
    title: str
    data: dict
    body: object = ()
    cookies: list = field(default_factory=list)
    refresh: str | None = None


@dataclass
class Done:
    """A write's result, and the page to go back to."""
    data: object
    location: str


@dataclass
class Request:
    method: str
    path: str
    api: bool
    query: dict
    headers: dict
    cookies: dict
    form: dict
    key: str | None = None  # the session's key
    session: Session | None = None
    route: str = "-"

    def field(self, name: str) -> str:
        value = self.form.get(name)
        if not isinstance(value, str):
            raise HttpError(400, "form", f"{name} is required")
        return value


ROUTES = []


def route(method: str, pattern: str):
    def add(fn):
        ROUTES.append((method, re.compile(pattern), fn))
        return fn
    return add


def _cookie(name: str, value: str, *, lax: bool = False, max_age: int | None = None) -> tuple[str, str]:
    parts = [f"{name}={value}", "Path=/", "Secure", "HttpOnly", "SameSite=Lax" if lax else "SameSite=Strict"]
    if max_age is not None:
        parts.append(f"Max-Age={max_age}")
    return "set-cookie", "; ".join(parts)


def _unique(pairs) -> dict:
    out = {}
    for k, v in pairs:
        if k in out:
            raise HttpError(400, "form", "a field is repeated")
        out[k] = v
    return out


def _jsonable(value):
    if hasattr(value, "document"):
        return value.document() | {"subject_id": value.subject_id}
    if hasattr(value, "__dataclass_fields__"):
        return asdict(value)
    if isinstance(value, set | frozenset):
        return sorted(value)
    return value


class App:
    def __init__(self, config: Config, open_register, *, http: HttpClient | None = None, clock=None,
                 monotonic=None, assistant=None, max_pending: int = MAX_PENDING):
        """`open_register(identities, signing, seals)` builds the deployment's Register
        over this service's identity adapter and attestations."""
        self.config, self.clock = config, clock or time.time
        http = http or UrllibClient()
        self.clients = {name: Client(p, ProxyRPClient(p, redirect_uri=config.redirect_uri) if p.proxy else http,
                                     self.clock, monotonic or time.monotonic)
                        for name, p in config.providers.items()}
        self.identities = WebIdentities(config)
        self.attestations = Attestations(self.clock)
        self.sessions = Sessions(self.clock)
        self.assistant = assistant
        self.max_pending, self._pending = max_pending, 0
        self._open_register, self._register = open_register, None
        self._pool = ThreadPoolExecutor(1, thread_name_prefix="eitl-web")
        self._io_pool = ThreadPoolExecutor(IO_WORKERS, thread_name_prefix="eitl-io")
        self._control_pool = ThreadPoolExecutor(1, thread_name_prefix="eitl-logout")
        self._io_slots = threading.BoundedSemaphore(IO_WORKERS)
        self._control_slot = threading.BoundedSemaphore(1)
        self._jobs, self._flights, self._job_lock = {}, {}, threading.Lock()
        self._tickets = {}
        self._control_pending = 0
        self._stopping = False

    @property
    def register(self):
        if self._stopping and self._register is None:
            raise RuntimeError("the web owner is stopped")
        if self._register is None:  # opened on the request thread, which keeps it
            register = self._open_register(self.identities, self.attestations, self.config.seals)
            keys_match = self.config.seals is not None and register.seal_keys is self.config.seals
            signed_in = register.signing_policy is self.attestations and register.seal_keys is not DEVELOPMENT_SEAL
            development = (self.config.development and register.development
                           and register.signing_policy is DEVELOPMENT_SIGNING
                           and register.seal_keys is DEVELOPMENT_SEAL)
            if not keys_match or not (signed_in or development):
                register.close()
                raise RuntimeError("the register must use this service's attestations and configured seal keys "
                                   "(development signing and seals need explicit development configuration)")
            self._register = register
        return self._register

    # -- ASGI ----------------------------------------------------------------------

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    try:  # open the register now: a miswired one stops the service starting
                        await asyncio.get_running_loop().run_in_executor(self._pool, lambda: self.register)
                    except RuntimeError as exc:
                        await send({"type": "lifespan.startup.failed", "message": str(exc)})
                        return
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await asyncio.get_running_loop().run_in_executor(self._pool, self.close)
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        if scope["type"] != "http":
            return
        # Admission precedes body reception. Control callbacks have their own small
        # reserve; neither a slow body nor saturated model I/O can take it away.
        control = bool(re.fullmatch(r"/(?:api/)?auth/backchannel/[^/]+", scope["path"]))
        count = self._control_pending if control else self._pending
        maximum = CONTROL_PENDING if control else self.max_pending
        response = None
        if self._stopping or count >= maximum:
            response = self._finish(Response(503, b"busy", "text/plain; charset=utf-8"))
        else:
            if control:
                self._control_pending += 1
            else:
                self._pending += 1
            cancellation = threading.Event()
            deadline = time.monotonic() + REQUEST_SECONDS
            try:
                headers = scope.get("headers", ())
                if len(headers) > 100 or sum(len(k) + len(v) for k, v in headers) > 16384 or (
                        len(scope.get("query_string", b"")) > 16384 or len(scope["path"]) > 4096):
                    raise HttpError(431, "headers", "request headers are too large")
                body = bytearray()
                async with asyncio.timeout(BODY_SECONDS):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return
                        body.extend(message.get("body", b""))
                        if len(body) > MAX_BODY:
                            body = None
                            break
                        if not message.get("more_body"):
                            break
                if scope.get("asgi"):
                    async def disconnected():
                        while (await receive())["type"] != "http.disconnect":
                            pass
                    monitor = asyncio.create_task(disconnected())
                    running = asyncio.create_task(self._drive(scope, None if body is None else bytes(body),
                                                              Budget(deadline, cancellation), control))
                    try:
                        done, _ = await asyncio.wait((monitor, running), return_when=asyncio.FIRST_COMPLETED)
                        if running not in done:
                            cancellation.set()
                            running.cancel()
                            await asyncio.gather(running, return_exceptions=True)
                            return
                        response = await running
                    finally:
                        monitor.cancel()
                        if not running.done():
                            cancellation.set()
                            running.cancel()
                        await asyncio.gather(monitor, running, return_exceptions=True)
                else:
                    response = await self._drive(scope, None if body is None else bytes(body),
                                                 Budget(deadline, cancellation), control)
            except TimeoutError:
                response = self._finish(self._error(None, scope["path"].startswith("/api/"),
                                                    408, "deadline", "the request took too long"))
            except HttpError as exc:
                response = self._finish(self._error(None, scope["path"].startswith("/api/"),
                                                    exc.status, exc.code, str(exc)))
            finally:
                cancellation.set()
                if control:
                    self._control_pending -= 1
                else:
                    self._pending -= 1
        await send({"type": "http.response.start", "status": response.status,
                    "headers": [(k.encode("latin-1"), v.encode("latin-1")) for k, v in response.headers]})
        await send({"type": "http.response.body", "body": response.body})

    async def _owner(self, fn, *args):
        return await asyncio.get_running_loop().run_in_executor(self._pool, fn, *args)

    def _submit_io(self, work, allowance, control):
        pool, slot = (self._control_pool, self._control_slot) if control else (self._io_pool, self._io_slots)
        with self._job_lock:
            key = work.key if work.share else None
            if key is not None and key in self._flights:
                return self._flights[key]
            if not slot.acquire(blocking=False):
                raise ServiceError("admission")
            try:
                future = pool.submit(work.run, allowance)
            except BaseException:
                slot.release()
                raise
            self._jobs[future] = allowance.cancelled
            if key is not None:
                self._flights[key] = future
        def finished(f):
            with self._job_lock:
                self._jobs.pop(f, None)
                if key is not None:
                    self._flights.pop(key, None)
            slot.release()
        future.add_done_callback(finished)
        return future

    @staticmethod
    def _advance(steps, value=None, error=None):
        try:
            return False, steps.throw(error) if error is not None else steps.send(value)
        except StopIteration as done:
            return True, done.value

    async def _drive(self, scope, body, allowance, control):
        steps = self.handle(scope, body, allowance)
        value = error = None
        try:
            while True:
                if allowance.cancelled.is_set() and error is None:
                    error = ServiceError("deadline")
                done, work = await self._owner(self._advance, steps, value, error)
                if done:
                    return work
                try:
                    allowance.remaining()
                    future = self._submit_io(work, allowance, control)
                    wrapped = asyncio.wrap_future(future)
                    # A late exception is consumed without formatting/logging its
                    # potentially private text, even if the browser went away.
                    wrapped.add_done_callback(lambda f: None if f.cancelled() else f.exception())
                    value = await asyncio.wait_for(asyncio.shield(wrapped), allowance.remaining())
                    error = None
                except Exception as exc:
                    if isinstance(exc, TimeoutError):
                        allowance.cancelled.set()
                        exc = ServiceError("deadline")
                    value, error = None, exc
        except BaseException:
            allowance.cancelled.set()
            # Unwind on the owner: outstanding grants become unknown; no late
            # completion can commit or expose private data after cancellation.
            await asyncio.shield(self._owner(self._advance, steps, None, ServiceError("deadline")))
            raise
        finally:
            await asyncio.shield(self._owner(steps.close))

    def close(self):
        self._stopping = True
        for key in list(self.sessions._sessions):
            self.end_session(key)
        self.sessions._flows.clear()
        self.sessions._completing.clear()
        with self._job_lock:
            for cancel in self._jobs.values():
                cancel.set()
        # Bounded transports observe cancellation at most every 100 ms. No new
        # work can enter; workers have no authority to commit their results.
        self._io_pool.shutdown(wait=True, cancel_futures=True)
        self._control_pool.shutdown(wait=True, cancel_futures=True)
        if self.sessions.replay_store is not None:
            self.sessions.replay_store.close()
            self.sessions.replay_store = None
        if self._register is not None:
            self._register.close()
            self._register = None

    # -- one request -----------------------------------------------------------------

    def handle(self, scope, body: bytes | None, allowance=None):
        api = scope["path"] == "/api" or scope["path"].startswith("/api/")
        req = None
        try:
            if self._stopping:
                raise HttpError(503, "stopping", "the service is stopping")
            req = self._request(scope, body, api)
            ticket = _fresh()
            if allowance is not None:
                self._tickets[ticket] = (req, allowance.cancelled)
            response = self._render(req, (yield from self._dispatch(req)))
        except HttpError as exc:
            response = self._error(req, api, exc.status, exc.code, str(exc))
        except (Refused, LedgerRefused) as exc:
            status = 403 if exc.code in FORBIDDEN else 404 if exc.code in NOT_FOUND else 409
            response = self._error(req, api, status, exc.code, str(exc).split(": ", 1)[-1])
        except OidcError as exc:  # fixed phrases, never token contents
            response = self._error(req, api, 400, "sign_in", f"sign-in failed: {exc}")
        except PluginRefused:
            response = self._error(req, api, 409, "plugin_refused", "the target refused the request")
        except sqlite3.IntegrityError:
            response = self._error(req, api, 409, "conflict", "the command conflicts with a recorded decision")
        except ServiceError as exc:
            response = self._error(req, api, 503 if str(exc) == "admission" else 504,
                                   "io_unavailable", "external I/O did not complete")
        except Busy:
            response = self._error(req, api, 503, "busy", "too many sign-ins are under way: try again soon")
        except Exception as exc:  # noqa: BLE001 - an opaque reference, never the exception's text
            ref = secrets.token_hex(4)
            log.error("internal error %s (ref %s)", type(exc).__name__, ref)
            response = self._error(req, api, 500, "internal", f"something went wrong (ref {ref})")
        finally:
            if req is not None and allowance is not None:
                self._tickets.pop(ticket, None)
        log.info("%s %s %d", scope.get("method", "-"), req.route if req else "-", response.status)
        return self._finish(response)

    @staticmethod
    def _finish(response: Response) -> Response:
        """Every response: its media type and the security headers."""
        if len(response.body) > 8 * 1024 * 1024:
            response = Response(413, b"response exceeds its byte budget", "text/plain; charset=utf-8")
        response.headers += [("content-type", response.type), *SECURITY_HEADERS]
        return response

    def _request(self, scope, body, api) -> Request:
        if body is None:
            raise HttpError(413, "too_large", f"a request body holds at most {MAX_BODY} bytes")
        headers, cookie = {}, []
        for k, v in scope["headers"]:
            k, v = k.decode("latin-1").lower(), v.decode("latin-1")
            if k == "cookie":
                cookie.append(v)
            else:
                headers[k] = v
        cookies = {}
        for part in "; ".join(cookie).split(";"):
            name, eq, value = part.strip().partition("=")
            if eq and name not in cookies:
                cookies[name] = value
        try:
            query = _unique(parse_qsl(scope.get("query_string", b"").decode("latin-1"), keep_blank_values=True, max_num_fields=200))
            form = {}
            if scope["method"] == "POST":
                kind = headers.get("content-type", "").split(";")[0].strip().lower()
                if kind == "application/x-www-form-urlencoded":
                    form = _unique(parse_qsl(body.decode(), keep_blank_values=True, max_num_fields=200))
                elif kind == "application/json":
                    from ..service_client import json_value
                    try:
                        form = json_value(body)
                    except ServiceError:
                        raise HttpError(400, "form", "the JSON request couldn't be read") from None
                    if not isinstance(form, dict):
                        raise HttpError(400, "form", "a JSON body is an object")
                else:
                    raise HttpError(415, "content_type", "send a form or JSON")
        except (UnicodeDecodeError, ValueError):
            raise HttpError(400, "form", "the request couldn't be read") from None
        path = (scope["path"][4:] or "/") if api else scope["path"]
        req = Request(scope["method"], path, api, query, headers, cookies, form)
        found = None if re.fullmatch(r"/auth/backchannel/[^/]+", path) else self.sessions.get(cookies.get(SESSION_COOKIE))
        if found:
            req.key, req.session = found
        return req

    def _dispatch(self, req: Request):
        methods = set()
        for method, pattern, fn in ROUTES:
            if (match := pattern.fullmatch(req.path)) is None:
                continue
            methods.add(method)
            if method != req.method:
                continue
            req.route = fn.__name__
            if method == "POST" and fn is not backchannel_logout:
                self._check_write(req)
            args = match.groupdict()
            # Every production remote call in a command must have been observed
            # by this read-only preparation. Commit cannot start a new call.
            kind, operands = fn.__name__, args
            if fn is session_write:
                kind = args["action"]
            if fn is sign_now and req.session is not None and req.session.signing:
                kind, operands = req.session.signing["kind"], req.session.signing["args"]
            observations = Observations()
            observations.preparing = False
            if kind in {"open_session", "draft", "assist", "review_conflicts", "sign", "correct_answer_key"}:
                if fn is sign_now:
                    self.check_intent(req)
                    intent = req.session.signing
                    if req.form.get("intent") != intent["id"]:
                        raise HttpError(409, "stale_intent", "this confirmation was replaced: look again")
                _, observations = yield from prepare(self, req, lambda: preview(self, req, kind, operands,
                    step_up=req.session.step_up if fn is sign_now else None), register=True)
            with observations.use():
                if fn is sign_now and observations.commit_check is not None:
                    with self.register.revalidating(observations.commit_check):
                        result = fn(self, req, **args)
                else:
                    result = fn(self, req, **args)
            if inspect.isgenerator(result):
                value = error = None
                while True:
                    with observations.use():
                        done, work = self._advance(result, value, error)
                    if done:
                        return work
                    try:
                        value = yield work
                        error = None
                    except BaseException as exc:
                        value, error = None, exc
            return result
        if methods:
            raise HttpError(405, "method", "method not allowed")
        raise HttpError(404, "not_found", "no such page")

    def _check_write(self, req: Request) -> None:
        """Every write: this service's Origin, a session, and that session's CSRF token."""
        if req.headers.get("origin") != self.config.public_origin:
            raise HttpError(403, "origin", "a write must come from this service's own pages")
        if req.session is None:
            raise HttpError(401, "signed_out", "sign in first")
        token = req.headers.get("x-csrf-token") or req.form.get("csrf")
        if not isinstance(token, str) or not hmac.compare_digest(token.encode(), req.session.csrf.encode()):
            raise HttpError(403, "csrf", "this form is out of date: load the page again")

    def _render(self, req: Request, result) -> Response:
        if isinstance(result, Response):
            return result
        if isinstance(result, Done):
            if req.api:
                return self._json(200, result.data)
            return Response(303, headers=[("location", result.location)])
        if req.api:
            response = self._json(200, result.data)
        else:
            s = req.session
            response = Response(200, H.page(result.title, result.body, who=self._who(s),
                                             csrf=s.csrf if s else None, refresh=result.refresh))
        response.headers += result.cookies
        return response

    @staticmethod
    def _who(s: Session | None) -> str | None:
        if s is None:
            return None
        return s.person or "an account not mapped to a person (view only)"

    @staticmethod
    def _json(status: int, data) -> Response:
        return Response(status, json.dumps(data, default=_jsonable, ensure_ascii=False).encode(),
                        "application/json")

    def _error(self, req, api, status, code, message) -> Response:
        if api:
            return self._json(status, {"error": code, "message": message})
        s = req.session if req else None
        body = [H.h("p", message), H.h("p", "Code: ", H.h("code", code)), H.link("/", "Back to the start")]
        return Response(status, H.page("Not done", body, who=self._who(s), csrf=s.csrf if s else None))

    # -- who is asking ---------------------------------------------------------------

    def viewer(self, req: Request, profile: str) -> tuple[Session, frozenset]:
        s = self.sessions.by_key(req.key)
        req.session = s
        if s is None:
            raise HttpError(401, "signed_out", "sign in first")
        roles = self.roles(s, profile)
        if not roles:
            raise HttpError(403, "no_role", "you hold no role in this profile")
        return s, roles

    def roles(self, s: Session, profile: str) -> frozenset:
        """Who may view: the roles the profile's current (latest) version gives this
        session's groups. A documented choice for pages only; what a signature
        needs comes from the version it signs under (`signing_profile`)."""
        return roles_from((self.register.latest_profile_document(profile) or {}).get("access"), s.groups)

    def signing_profile(self, profile) -> dict:
        """The profile version a signature is made under, as the register resolves
        it: a subject's own `{name, version}`, or, for a command governed by the
        current profile (named only), its latest version, resolved here, now."""
        if isinstance(profile, dict):
            return {"name": profile["name"], "version": profile["version"]}
        document = self.register.latest_profile_document(profile)
        return {"name": profile, "version": document["version"] if document else None}

    def person(self, req: Request) -> Session:
        s = self.sessions.by_key(req.key)
        req.session = s
        if s is None:
            raise HttpError(401, "signed_out", "sign in first")
        if self.config.person(s.iss, s.sub) != s.person:
            raise HttpError(403, "identity", "the principal mapping changed: sign in again")
        if s.person is None:
            raise HttpError(403, "unmapped", "this account isn't in EITL's people table: it can view, "
                                             "not write or sign")
        return s

    def acting(self, s: Session, step_up: dict | None = None):
        """Run register commands as this session's person: with the step-up's
        groups and attestation for a signature, the session's groups otherwise."""
        if step_up is None:
            return acting(Acting(s.provider, s.person, s.groups, s.id))
        return acting(Acting(s.provider, s.person, step_up["groups"], s.id, step_up["attestation"]))

    def forget_signing(self, s: Session) -> None:
        """The waiting signature ends: its step-up flows and its attestation with it."""
        if s.signing is not None:
            self.sessions.drop_flows(s.signing["id"])
        if s.step_up is not None:
            self.attestations.revoke(s.step_up["attestation"])
        s.signing = s.step_up = None

    def open_replays(self):
        if self.sessions.replay_store is None:
            path = self.register._db.execute("PRAGMA database_list").fetchone()[2]
            try:
                self.sessions.replay_store = ReplayStore(path + ".web-logout.sqlite3" if path else ":memory:")
            except sqlite3.Error:
                raise Busy from None

    def end_session(self, key):
        if key is None:
            return  # absence of a browser session is not shared ownership
        s = self.sessions._sessions.get(key)
        if s is not None:
            self.forget_signing(s)
        self.sessions.end(key)
        for request, cancel in list(self._tickets.values()):
            if request.key == key:
                cancel.set()

    def check_intent(self, req):
        s = self.person(req)
        intent = s.signing
        if intent is None:
            return
        ref = intent["profile"]
        if intent.get("latest") is not None and self.signing_profile(ref["name"]) != intent["latest"]:
            raise HttpError(409, "stale_view", "the profile changed: review the command again")
        binding = intent.get("binding")
        if binding and "session" in binding:
            with self.acting(s):
                found = self.register.session(binding["session"], actor=s.person)
            if (found["expert"] != s.person or str(found["turns"][-1]["n"]) != binding["turn"]
                    or (found["confirmation"] or {}).get("id") != binding["confirmation"]):
                raise HttpError(409, "stale_view", "the confirmed session changed: look again")
        if binding and "ruling" in binding:
            if self.register.get(binding["ruling"]).subject_id != binding["subject"]:
                raise HttpError(409, "stale_view", "the comparison's ruling changed: review it again")
        if binding and "move" in binding:
            if not any(q["run_id"] == binding["run"] and any(m["id"] == binding["move"] for m in q["moves"])
                       for q in self.register.engineering_signoff_queue(ref["name"])):
                raise HttpError(409, "stale_view", "the displayed engineering queue changed: review it again")

    @staticmethod
    def request_id(req: Request) -> str:
        """The id the form was given when it was shown: submitting it twice is one request."""
        value = req.form.get("request_id")
        if not isinstance(value, str) or not _REQUEST_ID.fullmatch(value):
            raise HttpError(400, "request_id", "a write carries the request id its form was given")
        return value

    def flow(self, req: Request, purpose, provider, *, next="/", intent=None, level=None) -> tuple[str, tuple]:
        """Start a sign-in at the provider: its URL, and the flow cookie. The flow
        keeps this browser's session (to end at login, to sign in for a step-up)."""
        verifier, challenge = pkce()
        token, flow = self.sessions.begin_flow(
            replacing=req.cookies.get(FLOW_COOKIE), purpose=purpose, provider=provider,
            state=secrets.token_urlsafe(32), nonce=secrets.token_urlsafe(32), verifier=verifier, next=next,
            session=req.key, intent=intent)
        url, _ = yield from prepare(self, req, lambda: self.clients[provider].authorize_url(
            redirect_uri=self.config.redirect_uri, state=flow.state, nonce=flow.nonce, challenge=challenge,
            step_up=purpose == "step_up", level=level))
        if flow not in self.sessions._flows.values():
            raise HttpError(409, "sign_in", "this sign-in ended: start again")
        return url, _cookie(FLOW_COOKIE, token, lax=True, max_age=600)


def _fresh() -> str:
    return secrets.token_urlsafe(16)


def _brief(r) -> dict:
    return {"id": r.id, "state": r.state, "author": r.author, "statement": r.content.get("statement"),
            "subject_id": r.subject_id}


def _rulings_table(rows) -> object:
    if not rows:
        return H.h("p", "Nothing here.")
    return H.table(("Ruling", "State", "Author", "Statement"),
                   [(H.link(H.path("rulings", r["id"]), r["id"]), r["state"], r["author"], r["statement"]) for r in rows])


# -- sign-in ------------------------------------------------------------------------------


@route("GET", r"/")
def home(app: App, req: Request):
    s = req.session
    if s is None:
        providers = sorted(app.config.providers)
        return View("Sign in", {"signed_in": False, "providers": providers},
                    H.h("ul", [H.h("li", H.link(H.path("login", p), f"Sign in with {p}")) for p in providers]))
    profiles = {p: sorted(app.roles(s, p)) for p in app.register.profile_names()}
    profiles = {p: roles for p, roles in profiles.items() if roles}
    data = {"signed_in": True, "person": s.person, "profiles": profiles, "csrf": s.csrf}
    return View("EITL", data, H.h("ul", [H.h("li", H.link(H.path("profiles", p), p), " (", ", ".join(r), ")")
                                         for p, r in profiles.items()]) if profiles else H.h("p", "No profiles."))


@route("GET", r"/login/(?P<provider>[^/]+)")
def login(app: App, req: Request, provider: str):
    if provider not in app.clients:
        raise HttpError(404, "not_found", "no such identity provider")
    next_ = req.query.get("next", "/")
    url, cookie = yield from app.flow(req, "login", provider, next=next_ if _NEXT.fullmatch(next_) else "/")
    return Response(303, headers=[("location", url), cookie])


@route("GET", r"/auth/callback")
def callback(app: App, req: Request):
    flow = app.sessions.take_flow(req.cookies.get(FLOW_COOKIE), req.query.get("state"))
    clear = _cookie(FLOW_COOKIE, "", lax=True, max_age=0)
    if flow is None:
        raise HttpError(400, "sign_in", "this sign-in wasn't started by this browser, or it expired: start again")
    if flow is not None:
        req.key = flow.session
        req.session = app.sessions.by_key(flow.session)
    if not req.query.get("code"):  # the provider refused, or sent nothing
        raise HttpError(400, "sign_in", "the identity provider didn't sign you in")
    try:
        claims, _ = yield from prepare(app, req, lambda: app.clients[flow.provider].exchange(
            req.query["code"], redirect_uri=app.config.redirect_uri, verifier=flow.verifier, nonce=flow.nonce))
        if not app.sessions.flow_live(flow, claims):
            raise HttpError(400, "sign_in", "this sign-in was revoked: start again")
    finally:
        app.sessions.finish_flow(flow)
    provider = app.config.providers[flow.provider]
    groups = provider.group_names(claims.get(provider.groups_claim))
    iss, sub = claims["iss"], claims["sub"]
    if flow.purpose == "login":
        app.end_session(flow.session)  # the browser's session when it started signing in
        token = app.sessions.start(provider=flow.provider, iss=iss, sub=sub, person=app.config.person(iss, sub),
                                   groups=groups, sid=claims.get("sid"))
        return View("Signed in", {"next": flow.next}, H.link(flow.next, "Continue"), refresh=flow.next,
                    cookies=[clear, _cookie(SESSION_COOKIE, token)])
    s = app.sessions.by_key(flow.session)
    if s is None or s.signing is None or s.signing["id"] != flow.intent:
        raise HttpError(400, "step_up", "the signature this sign-in was for is gone or was replaced: start again")
    if (flow.provider, iss, sub, claims.get("sid")) != (s.provider, s.iss, s.sub, s.sid):
        app.forget_signing(s)
        raise HttpError(403, "step_up", "sign in again as the account that started the signature")
    app.check_intent(req)
    if s.step_up is not None:
        app.attestations.revoke(s.step_up["attestation"])
    s.step_up = {"intent": s.signing["id"], "groups": groups, "attestation": app.attestations.issue(
        session=s.id, intent=s.signing["digest"], profile=s.signing["profile"], provider=provider, claims=claims)}
    return View("Signed in again", {"next": "/signing"}, H.link("/signing", "Continue"), refresh="/signing",
                cookies=[clear])


@route("POST", r"/auth/backchannel/(?P<provider>[^/]+)")
def backchannel_logout(app: App, req: Request, provider: str):
    # This alone is exempt from browser write checks. Token verification is its
    # authorization, independent of every cookie and browser Origin.
    if provider not in app.clients or req.headers.get("content-type", "").split(";")[0].strip().lower() != (
            "application/x-www-form-urlencoded"):
        raise HttpError(400, "logout", "invalid logout request")
    req.key = req.session = None
    try:
        claims, _ = yield from prepare(app, req, lambda: app.clients[provider].logout(req.field("logout_token")))
        app.open_replays()
        for key in app.sessions.logout_event(provider, claims):
            app.end_session(key)
    except (OidcError, Busy, ServiceError):
        raise HttpError(400, "logout", "invalid logout request") from None
    return Response(200, b"", "application/json")


@route("POST", r"/logout")
def logout(app: App, req: Request):
    app.end_session(req.key)
    return Response(303, headers=[("location", "/"), _cookie(SESSION_COOKIE, "", max_age=0)])


# -- signatures ---------------------------------------------------------------------------


def begin_signature(app: App, req: Request, kind: str, args: dict, *, seen: tuple, profile: str, back: str,
                    what: str, binding=None, current=False):
    """Hold a signature on what this session was shown, until its step-up. The
    intent has its own id and the digest of exactly what it signs (the register
    command and its arguments: what the attestation names and the register checks).
    A signature already waiting ends here, with its flows and attestation."""
    s = app.person(req)
    if not s.has_seen(*seen):
        raise HttpError(409, "not_seen", "sign only what you were shown: open it again")
    app.forget_signing(s)
    s.signing = {"id": _fresh(), "digest": signing_intent(kind, args), "kind": kind, "args": args,
                 "profile": app.signing_profile(profile), "back": back, "what": what, "request_id": _fresh(), "binding": binding,
                 "latest": app.signing_profile(profile if isinstance(profile, str) else profile["name"])
                 if current or isinstance(profile, str) else None}
    return Done({"next": "/signing", "intent": s.signing["id"]}, "/signing")


@route("GET", r"/signing")
def signing(app: App, req: Request):
    s = app.person(req)
    intent = s.signing
    if intent is None:
        raise HttpError(404, "nothing_to_sign", "nothing is waiting for your signature")
    shown = {k: intent[k] for k in ("id", "kind", "args", "profile", "what", "back")}
    if s.step_up is None:  # ask for the level of the version this signature is made under
        ref = intent["profile"]
        access = ((app.register.profile_document(ref["name"], ref["version"]) if ref["version"] else None)
                  or {}).get("access") or {}
        level = app.config.providers[s.provider].levels.get(access.get("sign_level"))
        url, cookie = yield from app.flow(req, "step_up", s.provider, intent=intent["id"], level=level)
        return View("Sign in again to sign", {"intent": shown, "step_up_url": url},
                    [H.h("p", intent["what"]), H.pretty(intent["args"]),
                     H.h("p", H.link(url, "Sign in again to sign")),
                     H.form("/signing/cancel", s.csrf, "Cancel")], cookies=[cookie])
    return View("Confirm your signature", {"intent": shown, "ready": True},
                [H.h("p", intent["what"]), H.pretty(intent["args"]),
                 H.form("/signing", s.csrf, "Sign", hidden={"intent": intent["id"]}),
                 H.form("/signing/cancel", s.csrf, "Cancel")])


@route("POST", r"/signing")
def sign_now(app: App, req: Request):
    """Sign the intent this form was shown for, and only that one."""
    s = app.person(req)
    app.check_intent(req)
    intent, step_up = s.signing, s.step_up
    if intent is None:
        raise HttpError(404, "nothing_to_sign", "nothing is waiting for your signature")
    if req.form.get("intent") != intent["id"]:
        raise HttpError(409, "stale_intent", "this confirmation is for a signature that was replaced: look again")
    try:
        if step_up is None or step_up["intent"] != intent["id"]:
            raise HttpError(403, "step_up", "sign in again before signing")
        if intent["kind"] not in SIGNATURES:
            raise HttpError(400, "form", "not a signature")
        with app.acting(s, step_up), app.register.revalidating(lambda: app.check_intent(req)):
            result = getattr(app.register, intent["kind"])(**intent["args"], actor=s.person,
                                                           request_id=intent["request_id"])
    finally:
        # The intent remains available to revalidation under BEGIN IMMEDIATE;
        # no await/request can interleave this owner step. It is then spent on
        # both success and refusal, without consuming an attestation twice.
        s.signing = s.step_up = None
        if step_up is not None:
            app.attestations.revoke(step_up["attestation"])

    return Done({"signed": intent["kind"], "result": result}, intent["back"])


@route("POST", r"/signing/cancel")
def cancel_signing(app: App, req: Request):
    app.forget_signing(app.person(req))
    return Done({"cancelled": True}, "/")


# -- queues and rulings ---------------------------------------------------------------------


@route("GET", r"/profiles/(?P<profile>[^/]+)")
def queues(app: App, req: Request, profile: str):
    s, roles = app.viewer(req, profile)
    reg = app.register
    rulings = reg.rulings(profile)
    proposed = [r for r in rulings if r.state == "proposed"]
    data = {
        "profile": profile, "roles": sorted(roles),
        "my_drafts": [_brief(r) for r in rulings if r.state == "draft" and r.author == s.person],
        "to_validate": [_brief(r) for r in proposed if r.author != s.person],
        "disputes": [_brief(r) for r in rulings if r.state == "disputed"],
        "tripwire_reviews": [_brief(r) for r in proposed if "expert_lead" in roles
                             and TRIPWIRE in reg.gate_result(r.id, "validate").reasons],
        "invariant_proposals": reg.invariant_proposals(profile),
        "stale_golden_cases": reg.staleness_queue(profile),
        "golden_changes": [c for c in reg.golden_changes(profile) if c["status"] == "proposed"],
        # The lead's per-case sign-offs on engineering patches (never their own), and
        # golden answer key corrections awaiting a different expert: read here, signed
        # through the register's commands.
        "engineering_signoffs": [q for q in reg.engineering_signoff_queue(profile)
                                 if "expert_lead" in roles and q["opened_by"] != s.person],
        "corrections_to_validate": [
            {k: c[k] for k in ("id", "case_id", "field", "statement", "expected", "old", "author", "manifest_id")}
            for c in reg.answer_key_corrections(profile)
            if c["status"] == "proposed" and c["author"] != s.person and roles & EXPERTS],
        "release_candidate": (rc.id if (rc := reg.open_release(profile)) else None),
    }
    for p in data["invariant_proposals"]:
        s.saw("invariant", p["id"])
    for c in data["golden_changes"]:
        s.saw("golden_change", c["id"])
    for q in data["engineering_signoffs"]:
        for m in q["moves"]:
            s.saw("move", q["run_id"], m["case_id"], m["id"])
    for c in data["corrections_to_validate"]:
        s.saw("correction", c["id"])
    stale, membership = data["stale_golden_cases"], None
    if stale:
        membership = reg.find_record("golden", "digest", stale["membership"])
        data["stale_golden_cases"] = stale | {"membership_id": membership}
        s.saw("membership", membership)
    body = [
        H.h("h2", "My drafts"), _rulings_table(data["my_drafts"]),
        H.h("h2", "To validate"), _rulings_table(data["to_validate"]),
        H.h("h2", "Disputes for the expert lead"), _rulings_table(data["disputes"]),
        H.h("h2", "Tripwire reviews"), _rulings_table(data["tripwire_reviews"]),
        H.h("h2", "Invariant proposals"),
        [H.h("div", H.h("p", p["statement"], " (", H.link(H.path("rulings", p["ruling_id"]), p["ruling_id"]), ")"),
             H.form(H.path("invariants", p["id"], "decide"), s.csrf, "Decide (signs in again)",
                    H.select("decision", "Decision", ("accept", "decline")), H.text_input("reason", "Reason")))
         for p in data["invariant_proposals"]] or H.h("p", "Nothing here."),
        H.h("h2", "Stale golden cases"),
        [H.h("div", H.h("p", c), H.form(H.path("profiles", profile, "golden", "propose"), s.csrf,
                                        "Propose (signs in again)", H.select("op", "Change", ("restamp", "retire")),
                                        hidden={"membership_id": membership, "case_id": c}))
         for c in (stale or {}).get("cases", [])] or H.h("p", "Nothing here."),
        H.h("h2", "Golden changes to validate"),
        [H.h("div", H.pretty({k: c[k] for k in ("op", "case_id", "from", "to")}),
             H.form(H.path("golden", c["id"], "sign"), s.csrf, "Validate (signs in again)"))
         for c in data["golden_changes"]] or H.h("p", "Nothing here."),
        H.h("h2", "Engineering patches awaiting the lead's sign-off"),
        [H.h("div", H.h("p", q["change"], ": ", q["summary"], " (", q["id"], ", run ", q["run_id"], ")"),
             H.table(("Moved case", "Manifest", "Outcome", "Sign off"),
                     [(m["case_id"], m["id"], H.pretty(m["outcome"]),
                       H.form(H.path("engineering", q["run_id"], "sign-off"), s.csrf,
                              "Sign off this case (signs in again)", hidden={"case_id": m["case_id"], "move_id": m["id"]}))
                      for m in q["moves"]]))
         for q in data["engineering_signoffs"]] or H.h("p", "Nothing here."),
        H.h("h2", "Answer key corrections to validate"),
        [H.h("div", H.h("p", c["case_id"], ": ", c["statement"], " (by ", c["author"], ")"), H.pretty(c["expected"]), H.h("p", "Manifest: ", c["manifest_id"]),
             H.form(H.path("corrections", c["id"], "validate"), s.csrf, "Validate (signs in again)"))
         for c in data["corrections_to_validate"]] or H.h("p", "Nothing here."),
        H.h("h2", "Release candidate"),
        H.link(H.path("profiles", profile, "release"), data["release_candidate"]) if data["release_candidate"]
        else H.h("p", "None open."),
    ]
    if s.person:
        body += [H.h("h2", "Open a session on a case"), H.form(
            H.path("profiles", profile, "sessions"), s.csrf, "Open", H.text_input("case_id", "Case", required=True),
            H.text_input("field", "Field", required=True), H.text_input("run", "Run", required=True),
            hidden={"request_id": _fresh()})]
    return View(f"Profile {profile}", data, body)


@route("GET", r"/rulings/(?P<ruling_id>[^/]+)")
def ruling(app: App, req: Request, ruling_id: str):
    reg = app.register
    r = reg.get(ruling_id)
    s, roles = app.viewer(req, r.profile["name"])
    subject = reg.subject(ruling_id)
    s.saw("subject", ruling_id, subject.id)
    gate = NEXT_GATE.get(r.state)
    result = reg.gate_result(ruling_id, gate) if gate else None
    evidence = {"gate": gate, "decision": str(result.decision), "reasons": list(result.reasons)} if result else None
    signatures = [{k: getattr(sig, k) for k in ("signer", "capacity", "decision", "reason", "at", "authentication", "verified")}
                  for sig in r.signatures]
    data = {"ruling": r.document(), "subject_id": subject.id, "manifest": subject.manifest, "evidence": evidence,
            "signatures": signatures, "decisions": reg.decisions_on(subject.id),
            "viewed_under": "the profile's current version", "signed_under": r.profile}
    hidden = {"subject_id": subject.id}
    forms = [H.form(H.path("rulings", ruling_id, "sign"), s.csrf, f"{capacity}: {decision} (signs in again)",
                    H.text_input("reason", "Reason"), hidden=hidden | {"capacity": capacity, "decision": decision})
             for capacity, decision in ACTIONS.get(r.state, ())] if s.person else []
    if r.state == "draft" and r.author == s.person:
        forms.append(H.form(H.path("rulings", ruling_id, "review-conflicts"), s.csrf, "Review conflicts again",
                            hidden=hidden))
    if evidence and TRIPWIRE in evidence["reasons"] and "expert_lead" in roles and s.person:
        forms.append(H.form(H.path("rulings", ruling_id, "clear-tripwire"), s.csrf,
                            "Clear the tripwire (signs in again)", H.text_input("reason", "Reason", required=True),
                            hidden=hidden))
    body = [H.h("p", r.content.get("statement")), H.h("p", "State: ", r.state, " · author ", r.author),
            H.h("p", f"Signatures on this subject are made under {r.profile['name']} version {r.profile['version']}: "
                     "its roles and sign-in level, whatever version is current."),
            H.h("h2", "Evidence"), H.pretty(evidence) if evidence else H.h("p", "No gate ahead."),
            H.h("h2", "Approvals"),
            H.table(("Signer", "Capacity", "Decision", "Reason", "At", "Signed in"),
                    [(x["signer"], x["capacity"], x["decision"], x["reason"], x["at"],
                      "" if not x["authentication"] else
                      f"acr {x['authentication'].get('acr')} at {x['authentication'].get('auth_time')}")
                     for x in signatures if x["verified"]]),
            H.h("h2", "Comparison details"),
            [H.link(H.path("evidence", record_id), record_id) for record_id in sorted(set(
                subject.manifest.get("reviewer_record_ids", []) +
                ([subject.manifest["evaluation_context_id"]] if subject.manifest.get("evaluation_context_id") else []) +
                [v["manifest_id"] for v in r.content.get("expected_value_revisions", []) if isinstance(v, dict) and "manifest_id" in v]))],
            H.h("h2", "Act on this subject"), forms or H.h("p", "Nothing for you to do here."),
            H.h("h2", "Subject manifest"), H.h("p", "Subject ", H.h("code", subject.id)), H.pretty(subject.manifest)]
    return View(f"Ruling {ruling_id}", data, body)


def _ruling_subject(app: App, req: Request, ruling_id: str) -> tuple[dict, str]:
    r = app.register.get(ruling_id)
    return r.profile, req.field("subject_id")


@route("POST", r"/rulings/(?P<ruling_id>[^/]+)/sign")
def sign_ruling(app: App, req: Request, ruling_id: str):
    profile, subject_id = _ruling_subject(app, req, ruling_id)
    args = {"ruling_id": ruling_id, "subject_id": subject_id, "capacity": req.field("capacity"),
            "decision": req.field("decision"), "reason": req.form.get("reason", "")}
    return begin_signature(app, req, "sign", args, seen=("subject", ruling_id, subject_id), profile=profile,
                           back=H.path("rulings", ruling_id),
                           what=f"{args['capacity']} {args['decision']} on {ruling_id}, subject {subject_id}")


@route("POST", r"/rulings/(?P<ruling_id>[^/]+)/clear-tripwire")
def clear_tripwire(app: App, req: Request, ruling_id: str):
    profile, subject_id = _ruling_subject(app, req, ruling_id)
    args = {"ruling_id": ruling_id, "subject_id": subject_id, "reason": req.form.get("reason", "")}
    return begin_signature(app, req, "clear_tripwire", args, seen=("subject", ruling_id, subject_id),
                           profile=profile, back=H.path("rulings", ruling_id),
                           what=f"Clear the tripwire on {ruling_id}, subject {subject_id}")


@route("POST", r"/rulings/(?P<ruling_id>[^/]+)/review-conflicts")
def review_conflicts(app: App, req: Request, ruling_id: str):
    s = app.person(req)
    _, subject_id = _ruling_subject(app, req, ruling_id)
    if not s.has_seen("subject", ruling_id, subject_id):
        raise HttpError(409, "not_seen", "act only on what you were shown: open it again")
    with app.acting(s):  # the register compares the subject in the same transaction
        r = app.register.review_conflicts(ruling_id, subject_id=subject_id, actor=s.person)
    return Done(_brief(r), H.path("rulings", ruling_id))


@route("POST", r"/invariants/(?P<proposal_id>[^/]+)/decide")
def decide_invariant(app: App, req: Request, proposal_id: str):
    proposal = app.register.record(proposal_id, "invariant_proposal")
    if proposal is None:
        raise HttpError(404, "not_found", "no such proposal")
    args = {"proposal_id": proposal_id, "decision": req.field("decision"), "reason": req.form.get("reason", "")}
    return begin_signature(app, req, "decide_invariant", args, seen=("invariant", proposal_id),
                           profile=proposal["profile"], back=H.path("profiles", proposal["profile"]["name"]),
                           what=f"{args['decision']} the invariant proposal from {proposal['ruling_id']}")


@route("POST", r"/profiles/(?P<profile>[^/]+)/golden/propose")
def propose_golden(app: App, req: Request, profile: str):
    args = {"membership_id": req.field("membership_id"), "op": req.field("op"), "case_id": req.field("case_id"),
            "strata": None}
    return begin_signature(app, req, "propose_golden_change", args, seen=("membership", args["membership_id"]),
                           profile=profile, back=H.path("profiles", profile),
                           what=f"Propose to {args['op']} {args['case_id']} in the golden set")


@route("POST", r"/golden/(?P<change_id>[^/]+)/sign")
def sign_golden(app: App, req: Request, change_id: str):
    change = app.register.record(change_id, "golden_change")
    if change is None:
        raise HttpError(404, "not_found", "no such change")
    return begin_signature(app, req, "sign_golden_change", {"change_id": change_id},
                           seen=("golden_change", change_id), profile=change["profile"],
                           back=H.path("profiles", change["profile"]),
                           what=f"Validate the golden change: {change['op']} {change['case_id']}")


@route("GET", r"/profiles/(?P<profile>[^/]+)/release")
def release(app: App, req: Request, profile: str):
    s, _ = app.viewer(req, profile)
    reg = app.register
    rc = reg.open_release(profile)
    if rc is None:
        return View("Release candidate", {"candidate": None}, H.h("p", "No candidate is open."))
    period = rc.id.split("/", 1)[1]
    data = {"candidate": asdict(rc), "period": period}
    body = [H.h("p", rc.branch), H.h("h2", "Items"), H.table(("Item", "Kind", "Subject"), [
        (H.link(H.path("rulings", i["id"]), i["id"]) if i["kind"] == "ruling" else i["id"], i["kind"],
         i["subject_id"]) for i in rc.items])]
    try:
        manifest = reg.release_review_manifest(profile, period)
    except Refused as refused:
        data["review"] = {"unavailable": str(refused).split(": ", 1)[-1]}
        body.append(H.h("p", "Not ready for the final review: ", data["review"]["unavailable"]))
    else:
        manifest_id = digest(manifest)
        s.saw("release", profile, period, manifest_id)
        data["review"] = {"manifest": manifest, "manifest_id": manifest_id, "decisions": reg.decisions_on(manifest_id)}
        body += [H.h("h2", "Final review"), H.h("p", "Manifest ", H.h("code", manifest_id)), H.pretty(manifest)]
        if s.person:
            body.append(H.form(H.path("profiles", profile, "release", "review"), s.csrf,
                               "Approve the release (signs in again)",
                               hidden={"period": period, "manifest_id": manifest_id}))
    return View(f"Release candidate {rc.id}", data, body)


@route("POST", r"/profiles/(?P<profile>[^/]+)/release/review")
def review_release(app: App, req: Request, profile: str):
    args = {"profile": profile, "period": req.field("period"), "manifest_id": req.field("manifest_id")}
    return begin_signature(app, req, "review_release", args,
                           seen=("release", profile, args["period"], args["manifest_id"]), profile=profile,
                           back=H.path("profiles", profile, "release"),
                           what=f"Approve release {profile}/{args['period']}, manifest {args['manifest_id']}")


# -- sessions ---------------------------------------------------------------------------------


@route("POST", r"/profiles/(?P<profile>[^/]+)/sessions")
def open_session(app: App, req: Request, profile: str):
    s = app.person(req)
    with app.acting(s):
        session_id = app.register.open_session(profile, req.field("case_id"), req.field("field"), run=req.field("run"),
                                               actor=s.person, request_id=app.request_id(req))
    return Done({"session": session_id}, H.path("sessions", session_id))


def _turn(t: dict, owner: bool, csrf: str, session_id: str, latest_restatement: int | None):
    body = t["body"]
    shown = H.h("p", body["text"]) if t["kind"] == "message" else H.pretty(body)
    out = [H.h("h3", f"{t['n']}. {t['role']} {t['kind']}"), shown]
    if t["kind"] == "restatement":
        out.append(H.h("p", H.h("strong", body["statement"])))
        if owner and t["n"] == latest_restatement:
            out.append(H.form(H.path("sessions", session_id, "confirm"), csrf, "Yes, that's the ruling",
                              hidden={"restatement": str(t["n"]), "request_id": _fresh()}))
    return H.h("section", out)


@route("GET", r"/sessions/(?P<session_id>[^/]+)")
def session_view(app: App, req: Request, session_id: str):
    s = app.person(req)
    reg = app.register
    with app.acting(s):
        found = reg.session(session_id, actor=s.person)
    turns, latest = found["turns"], found["turns"][-1]["n"]
    s.saw("session", session_id)
    s.saw("turn", session_id, str(latest))
    restatements = [t["n"] for t in turns if t["kind"] == "restatement"]
    for n in restatements:
        s.saw("turn", session_id, str(n))
    start = turns[0]["body"]
    data = {"anchor": {k: found[k] for k in ("id", "profile", "profile_version", "case_id", "field", "run",
                                              "expert", "base")},
            "view": start["view"], "turns": turns, "confirmation": found["confirmation"], "patches": found["patches"],
            "latest_turn": latest}
    owner = s.person == found["expert"]
    profile = reg.profile_document(found["profile"], found["profile_version"])
    triage = profile["triage"]
    at = {"turn": str(latest), "request_id": _fresh()}
    act = H.path("sessions", session_id)
    body = [H.h("h2", "Case"), H.h("p", found["case_id"], " · field ", found["field"], " · run ", found["run"],
                                   " · base ", found["base"]["ref"]), H.pretty(start["view"]),
            H.h("h2", "Transcript"),
            [_turn(t, owner, s.csrf, session_id, restatements[-1] if restatements else None) for t in turns],
            H.h("h2", "Draft"), H.pretty(found["patches"]) if found["patches"] else H.h("p", "No draft yet.")]
    if owner:
        latest_triage = next((t for t in reversed(turns) if t["kind"] == "triage"), None)
        candidates = latest_triage["body"]["candidate_routes"] if latest_triage and \
            latest_triage["body"]["triage"]["resolved_route"] is None else []
        body += [H.h("h2", "Your turn"),
                 H.form(act + "/say", s.csrf, "Say", H.text_input("text", "Message", required=True), hidden=at),
                 H.form(act + "/assist", s.csrf, "Ask the assistant", hidden=at) if app.assistant else None,
                 H.form(act + "/classify", s.csrf, "Classify", H.select("verdict", "Verdict", triage["verdicts"]),
                        H.select("cause", "Cause", triage["causes"]), hidden=at),
                 H.form(act + "/route", s.csrf, "Pick this route", H.select("route", "Route", candidates), hidden=at)
                 if candidates else None,
                 H.form(act + "/draft", s.csrf, "Draft the ruling",
                        [H.text_input(f"scope.{d}", f"Scope {d} (comma-separated, empty for any)")
                         for d in profile["scope_dimensions"]], hidden=at) if found["confirmation"] and found["confirmation"]["body"]["triage"][
                            "resolved_route"].startswith("ruling:") else None,
                 H.form(act + "/grant", s.csrf, "Get full-case access", hidden={"request_id": _fresh()})]
    confirmed_route = (found["confirmation"] or {}).get("body", {}).get("triage", {}).get("resolved_route")
    command = {"tolerance": "record_tolerance", "engineering_ticket": "file_engineering_ticket",
               "answer_key_correction": "correct_answer_key"}.get(confirmed_route)
    data["command"] = command if owner else None
    if owner and command:
        confirmation = found["confirmation"]["id"]
        s.saw("confirmed", session_id, confirmation, str(latest), command)
        fields = [H.text_input("expected." + f, "Expected " + f, required=True) for f in triage["fields"]] if (
            command == "correct_answer_key") else []
        body.append(H.form(act + "/" + command, s.csrf, "Confirm " + confirmed_route.replace("_", " ") +
                           " (signs in again)", fields, hidden=at | {"confirmation": confirmation}))
    return View(f"Session on {found['case_id']}", data, body)


def _scope(req: Request, dimensions) -> dict:
    if isinstance(req.form.get("scope"), dict):
        return req.form["scope"]
    scope = {}
    for d in dimensions:
        values = [v.strip() for v in str(req.form.get(f"scope.{d}", "")).split(",") if v.strip()]
        if values:
            scope[d] = values
    return scope


@route("POST", r"/sessions/(?P<session_id>[^/]+)/(?P<action>say|classify|route|assist|draft)")
def session_write(app: App, req: Request, session_id: str, action: str):
    """A write in the expert's own session, from the latest turn they were shown."""
    s = app.person(req)
    reg, turn = app.register, req.field("turn")
    if not s.has_seen("turn", session_id, turn):
        raise HttpError(409, "not_seen", "write from the session you were shown: open it again")
    with app.acting(s):
        found = reg.session(session_id, actor=s.person)
        if str(found["turns"][-1]["n"]) != turn:
            raise HttpError(409, "stale_view", "the session moved on since you saw it: look again")
        back = H.path("sessions", session_id)
        if action == "assist":
            if app.assistant is None:
                raise HttpError(404, "no_assistant", "no session assistant is configured")
            if not hasattr(app.assistant, "reply_steps"):
                return Done({"turns": app.assistant.reply(reg, session_id, actor=s.person)}, back)
            assistant_steps = app.assistant.reply_steps(reg, session_id, actor=s.person)
        else:
            assistant_steps = None
    if assistant_steps is not None:
        ends = time.monotonic() + min(60, app.assistant.deadline)
        answer = None
        while True:
            s = app.person(req)
            with app.acting(s):
                try:
                    work = assistant_steps.send(answer)
                except StopIteration as done:
                    return Done({"turns": done.value}, back)
            guard = Guard(app, req, register=True)
            try:
                answer = yield ModelCall.of(app.assistant.provider, work, ends)
                if time.monotonic() >= ends:
                    raise ServiceError("deadline")
            finally:
                guard.check()
    s = app.person(req)
    with app.acting(s):
        rid = app.request_id(req)
        if action == "say":
            return Done(reg.say(session_id, req.field("text"), actor=s.person, request_id=rid), back)
        if action == "classify":
            return Done(reg.classify(session_id, req.field("verdict"), req.field("cause"), actor=s.person,
                                     request_id=rid), back)
        if action == "route":
            return Done(reg.resolve_route(session_id, req.field("route"), actor=s.person, request_id=rid), back)
        dimensions = reg.profile_document(found["profile"], found["profile_version"])["scope_dimensions"]
        ruling_id = reg.draft_ruling(session_id, scope=_scope(req, dimensions), actor=s.person, request_id=rid)
        return Done({"ruling": ruling_id}, H.path("rulings", ruling_id))


@route("POST", r"/sessions/(?P<session_id>[^/]+)/confirm")
def confirm(app: App, req: Request, session_id: str):
    s = app.person(req)
    n = req.field("restatement")
    if not s.has_seen("turn", session_id, n) or not n.isdigit():
        raise HttpError(409, "not_seen", "confirm the restatement you were shown: open the session again")
    with app.acting(s):
        result = app.register.confirm(session_id, restatement=int(n), actor=s.person, request_id=app.request_id(req))
    return Done(result, H.path("sessions", session_id))


@route("POST", r"/sessions/(?P<session_id>[^/]+)/grant")
def grant(app: App, req: Request, session_id: str):
    """The full-case grant: the token goes to this response only, never a log or the register."""
    s = app.person(req)
    if not s.has_seen("session", session_id):
        raise HttpError(409, "not_seen", "open the session first")
    with app.acting(s):
        steps = app.register.grant_full_case_steps(session_id, actor=s.person, request_id=app.request_id(req))
        plugin, case = next(steps)
    guard = Guard(app, req, register=True)
    try:
        from ..service_client import json_bytes
        from ..remote import RemotePlugin
        if isinstance(plugin, RemotePlugin):
            token = yield Call(plugin, "grant_full_case", json_bytes([case]), json_bytes({"actor": s.person}))
        else:  # local reference plugins may own their own SQLite connection
            token = plugin.grant_full_case(case, actor=s.person)
        guard.check()
    except BaseException as exc:
        steps.throw(exc)
        raise
    else:
        with app.acting(app.person(req)):
            try:
                steps.send(token)
            except StopIteration as done:
                token = done.value
    finally:
        steps.close()
    return View("Full-case access", {"grant": token},
                [H.h("p", "Use this grant in the target's case viewer. It is shown once and expires soon."),
                 H.h("pre", token), H.link(H.path("sessions", session_id), "Back to the session")])


@route("GET", r"/static/eitl\.css")
def stylesheet(app: App, req: Request):
    css = resources.files(__package__).joinpath("eitl.css").read_bytes()
    return Response(200, css, "text/css; charset=utf-8")


@route("POST", r"/sessions/(?P<session_id>[^/]+)/(?P<command>record_tolerance|file_engineering_ticket|correct_answer_key)")
def session_command(app: App, req: Request, session_id: str, command: str):
    s = app.person(req)
    confirmation, turn = req.field("confirmation"), req.field("turn")
    with app.acting(s):
        found = app.register.session(session_id, actor=s.person)
    if (found["expert"] != s.person or (found["confirmation"] or {}).get("id") != confirmation
            or str(found["turns"][-1]["n"]) != turn):
        raise HttpError(409, "stale_view", "act on your current confirmed session")
    expected_route = {"record_tolerance": "tolerance", "file_engineering_ticket": "engineering_ticket",
                      "correct_answer_key": "answer_key_correction"}[command]
    if found["confirmation"]["body"]["triage"]["resolved_route"] != expected_route:
        raise HttpError(409, "route", "this is not the confirmed route")
    args = {"session_id": session_id}
    if command == "correct_answer_key":
        fields = app.register.profile_document(found["profile"], found["profile_version"])["triage"]["fields"]
        args["expected"] = {f: req.field("expected." + f) for f in fields}
    return begin_signature(app, req, command, args, seen=("confirmed", session_id, confirmation, turn, command),
                           profile=found["profile"], back=H.path("sessions", session_id),
                           what=f"{command} on {found['case_id']}, confirmation {confirmation}, turn {turn}",
                           binding={"session": session_id, "confirmation": confirmation, "turn": turn})


@route("POST", r"/corrections/(?P<correction_id>[^/]+)/validate")
def validate_correction(app: App, req: Request, correction_id: str):
    correction = app.register.answer_key_correction(correction_id)
    return begin_signature(app, req, "validate_correction", {"correction_id": correction_id},
                           seen=("correction", correction_id), profile=correction["profile"],
                           back=H.path("profiles", correction["profile"]),
                           what=f"Validate correction {correction_id} on {correction['case_id']}, manifest {correction['manifest_id']}")


@route("POST", r"/engineering/(?P<run_id>[^/]+)/sign-off")
def sign_off_move(app: App, req: Request, run_id: str):
    run = app.register._engineering_run(run_id)
    patch = app.register.record(run["patch_id"], "engineering_patch")
    case, move = req.field("case_id"), req.field("move_id")
    if not any(q["run_id"] == run_id and any(m["id"] == move and m["case_id"] == case for m in q["moves"])
               for q in app.register.engineering_signoff_queue(patch["profile"])):
        raise HttpError(409, "stale_view", "the displayed engineering queue changed: look again")
    return begin_signature(app, req, "sign_off_move", {"run_id": run_id, "case_id": case, "move_id": move},
                           seen=("move", run_id, case, move), profile=patch["profile"],
                           back=H.path("profiles", patch["profile"]), what=f"Sign off {case} in {run_id}, manifest {move}",
                           binding={"run": run_id, "move": move})


def _evidence(app, record_id):
    reg = app.register
    for kind in ("reviewer", "revision_manifest", "evaluation"):
        found = reg.record(record_id, kind)
        if found is not None:
            ruling = reg.get(found["ruling_id"] if kind != "evaluation" else found["ruling"]["id"])
            return kind, found, ruling
    raise HttpError(404, "not_found", "no such comparison record")


@route("GET", r"/evidence/(?P<record_id>[^/]+)")
def evidence_detail(app: App, req: Request, record_id: str):
    kind, found, ruling = _evidence(app, record_id)
    s, roles = app.viewer(req, ruling.profile["name"])
    if not roles & EXPERTS:
        raise HttpError(403, "role", "experts review comparison evidence")
    data = {"id": record_id, "kind": kind, "ruling": ruling.id}
    body = [H.link(H.path("rulings", ruling.id), ruling.id)]
    if kind == "reviewer":
        data["labels"] = [{k: r[k] for k in ("case_id", "label", "criteria", "delta", "rev_id", "statement",
                                                          "scope", "strata", "classes", "cites") if k in r}
                          for r in found["labels"]]
        for label in data["labels"]:
            case = label["case_id"]
            body.append(H.pretty(label))
            if label["label"] == "cannot_judge":
                s.saw("adjudication", record_id, case, ruling.subject_id, str(app.signing_profile(ruling.profile["name"])["version"]))
                body.append(H.form(H.path("evidence", record_id, "adjudicate"), s.csrf,
                                   "Adjudicate this case (signs in again)",
                                   H.select("label", "Label", ("intended", "real")),
                                   H.text_input("reason", "Reason", required=True), hidden={"case_id": case}))
    elif kind == "revision_manifest":
        data["manifest"] = found
        s.saw("revision", record_id, ruling.subject_id, str(app.signing_profile(ruling.profile["name"])["version"]))
        body.append(H.pretty(found))
        for capacity in ("author", "validator"):
            body.append(H.form(H.path("evidence", record_id, "sign"), s.csrf,
                               capacity + " (signs in again)", hidden={"capacity": capacity}))
    else:
        data["reviewer_record_ids"] = found["reviewer_record_ids"]
        manifests = [i for (i,) in app.register._db.execute(
            "SELECT id FROM records WHERE kind='revision_manifest' AND json_extract(body, '$.evaluation_id')=?",
            (record_id,)).fetchall()]
        data["revision_manifest_ids"] = manifests
        body += [H.link(H.path("evidence", i), i) for i in found["reviewer_record_ids"] + manifests]
    return View("Comparison evidence", data, body)


@route("POST", r"/evidence/(?P<record_id>[^/]+)/adjudicate")
def adjudicate(app: App, req: Request, record_id: str):
    kind, _, ruling = _evidence(app, record_id)
    if kind != "reviewer":
        raise HttpError(400, "form", "adjudicate one reviewer record")
    case = req.field("case_id")
    args = {"reviewer_record_id": record_id, "case_id": case, "label": req.field("label"), "reason": req.field("reason")}
    return begin_signature(app, req, "adjudicate", args, seen=("adjudication", record_id, case, ruling.subject_id,
                                 str(app.signing_profile(ruling.profile["name"])["version"])),
                           profile=ruling.profile, back=H.path("evidence", record_id),
                           what=f"Adjudicate {case} in {record_id}: {args['label']}",
                           binding={"ruling": ruling.id, "subject": ruling.subject_id}, current=True)


@route("POST", r"/evidence/(?P<record_id>[^/]+)/sign")
def sign_revision(app: App, req: Request, record_id: str):
    kind, _, ruling = _evidence(app, record_id)
    if kind != "revision_manifest":
        raise HttpError(400, "form", "sign one proposed revision manifest")
    args = {"manifest_id": record_id, "capacity": req.field("capacity")}
    return begin_signature(app, req, "sign_revision", args, seen=("revision", record_id, ruling.subject_id,
                                 str(app.signing_profile(ruling.profile["name"])["version"])), profile=ruling.profile,
                           back=H.path("evidence", record_id), what=f"Sign revision {record_id} as {args['capacity']}",
                           binding={"ruling": ruling.id, "subject": ruling.subject_id}, current=True)
