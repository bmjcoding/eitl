"""Finite I/O work at the synchronous adapter seam.

Preparation may be evaluated again to discover its next dependency. It must be
read-only (or a register preview which is always rolled back), never a handler,
command, attestation consumer or effect claim. A call's result or transport
failure is remembered for this preparation only, so owner-side failure handling
runs at the original read without redispatch. Commit uses those observations and refuses any
unprepared call. Detached work contains JSON bytes and a transport, never a
register, SQLite connection, session or acting identity.
"""

import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

from .service_client import ServiceError, json_bytes, json_value

_CAPTURE = ContextVar("eitl_io_capture", default=None)
_BUDGET = ContextVar("eitl_io_budget", default=None)


@dataclass(frozen=True)
class Budget:
    until: float
    cancelled: object

    def remaining(self):
        left = self.until - time.monotonic()
        if left <= 0 or self.cancelled.is_set():
            raise ServiceError("deadline")
        return left


@contextmanager
def budget(value):
    token = _BUDGET.set(value)
    try:
        yield
    finally:
        _BUDGET.reset(token)


def limits(budget_s=None, cancelled=None):
    current = _BUDGET.get()
    if current is not None:
        left = current.remaining()
        return min(left, budget_s) if budget_s is not None else left, current.cancelled
    return budget_s, cancelled


@dataclass(frozen=True)
class Call:
    transport: object = field(repr=False)
    method: str
    arguments: bytes = field(repr=False)
    keywords: bytes = field(repr=False)
    share: bool = False
    until: float | None = None

    @property
    def key(self):
        return id(self.transport), self.method, self.arguments, self.keywords

    def run(self, allowance):
        if self.until is not None:
            allowance = Budget(min(allowance.until, self.until), allowance.cancelled)
        with budget(allowance):
            kwargs = json_value(self.keywords)
            if "auth" in kwargs:
                kwargs["auth"] = tuple(kwargs["auth"])
            return getattr(self.transport, self.method)(*json_value(self.arguments), **kwargs)


class NeedIO(BaseException):
    def __init__(self, call):
        super().__init__("I/O preparation required")
        self.call = call


class Observations:
    def __init__(self):
        self.values = {}
        self.errors = {}
        self.preparing = True
        self.commit_check = None
        self.until = time.monotonic() + 60

    @contextmanager
    def use(self):
        token = _CAPTURE.set(self)
        try:
            yield
        finally:
            _CAPTURE.reset(token)

    def check_deadline(self):
        if time.monotonic() >= self.until:
            raise ServiceError("deadline")

    def accept(self, call, value):
        self.values[call.key] = json_bytes(value)

    def reject(self, call, error):
        # Replay the failure at its original read-only call on the owner, where
        # adapter failure bookkeeping lives. Never dispatch that call again.
        self.errors[call.key] = error.with_traceback(None)


def invoke(transport, method, args=(), kwargs=None, *, share=False):
    capture = _CAPTURE.get()
    if capture is None:
        return getattr(transport, method)(*args, **(kwargs or {}))
    call = Call(transport, method, json_bytes(args), json_bytes(kwargs or {}), share, capture.until)
    if call.key in capture.values:
        return json_value(capture.values[call.key])
    if call.key in capture.errors:
        raise capture.errors[call.key].with_traceback(None) from None
    if not capture.preparing:
        raise ServiceError("protocol")  # a command never starts network I/O
    raise NeedIO(call)
