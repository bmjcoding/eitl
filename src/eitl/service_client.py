"""Bounded synchronous JSON over the configured Blacksand HTTPS service listener.

No upstream credentials, DNS, environment proxies, redirects or retry machinery.
The numeric dial address is deployment configuration; TLS/SNI and Host still use
exactly the trusted origin. All socket waits share one monotonic deadline.
"""

import errno
import ipaddress
import json
import math
import os
import re
import select
import socket
import ssl
import stat
import threading
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_BYTES = 1024 * 1024


class ServiceError(Exception):
    def __init__(self, code="transport"):
        super().__init__(code if code in {"transport", "deadline", "capability", "protocol", "admission"} else "transport")


def json_bytes(value):
    try:
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise ServiceError("protocol") from None


def json_value(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError()
            out[k] = v
        return out

    def constant(_):
        raise ValueError()

    try:
        if len(raw) > MAX_BYTES:
            raise ValueError()
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
        count = 0
        def check(v, depth=0):
            nonlocal count
            count += 1
            if depth > 32 or count > 50000 or (isinstance(v, float) and not math.isfinite(v)):
                raise ValueError()
            if isinstance(v, dict):
                for x in v.values():
                    check(x, depth + 1)
            elif isinstance(v, list):
                for x in v:
                    check(x, depth + 1)
        check(value)
        return value
    except (ValueError, TypeError, RecursionError, UnicodeError):
        raise ServiceError("protocol") from None


def bounded_file(path, limit, *, validate=None):
    """Do not hang on a FIFO/device or read an unbounded capability file."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode):
            raise ServiceError("capability")
        if validate is not None:
            validate(status)  # policy checks the descriptor which will be read
        raw = os.read(fd, limit + 1)
        if len(raw) > limit:
            raise ServiceError("capability")
        return raw
    finally:
        os.close(fd)


@dataclass(frozen=True)
class Operation:
    method: str
    path: str

    def __post_init__(self):
        if self.method not in {"GET", "POST"} or not re.fullmatch(r"/[A-Za-z0-9_./-]+", self.path) or (
                "//" in self.path or any(p in {".", ".."} for p in self.path.split("/"))):
            raise ValueError("invalid service operation")


@dataclass(frozen=True)
class _Deadline:
    until: float
    cancelled: object = None

    def remaining(self):
        left = self.until - time.monotonic()
        if left <= 0 or (self.cancelled is not None and self.cancelled.is_set()):
            raise ServiceError("deadline")
        return left


class ServiceClient:
    def __init__(self, *, origin, dial_address, ca_file, capability_file, service,
                 operations, timeout_s=30.0, max_bytes=MAX_BYTES, concurrency=4):
        p = urlsplit(origin)
        if (p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment
                or p.path or origin != "https://" + p.netloc or p.hostname != p.hostname.lower()):
            raise ValueError("service origin must be an exact HTTPS origin")
        ipaddress.ip_address(dial_address)  # no per-call resolver thread or blocking getaddrinfo
        if (type(timeout_s) not in (int, float) or not math.isfinite(timeout_s) or not 0 < timeout_s <= 120
                or type(max_bytes) is not int or not 1 <= max_bytes <= MAX_BYTES
                or type(concurrency) is not int or not 1 <= concurrency <= 32):
            raise ValueError("invalid service limits")
        self.origin, self.authority, self.hostname, self.port = origin, p.netloc, p.hostname, p.port or 443
        self.dial_address, self.capability_file, self.service = dial_address, capability_file, service
        self.operations = dict(operations)
        if not self.operations or not all(isinstance(v, Operation) for v in self.operations.values()):
            raise ValueError("explicit service operations required")
        self.timeout_s, self.max_bytes = timeout_s, max_bytes
        self._slots = threading.BoundedSemaphore(concurrency)
        self._tls = ssl.create_default_context(cafile=str(ca_file))
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2

    def _capability(self):
        try:
            cap = json_value(bounded_file(self.capability_file, 4096))
            now = time.time() * 1000
            if (not isinstance(cap, dict) or set(cap) != {"schema", "service", "epoch", "expires_at", "token"}
                    or cap["schema"] != "run.blacksand.service-capability/1" or cap["service"] != self.service
                    or type(cap["epoch"]) is not int or not 0 < cap["epoch"] <= 2**53 - 1
                    or type(cap["expires_at"]) is not int or not now < cap["expires_at"] <= now + 900000
                    or not isinstance(cap["token"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", cap["token"])):
                raise ValueError()
            return cap["token"]
        except (OSError, ValueError, ServiceError):
            raise ServiceError("capability") from None

    def call(self, operation, body=None, *, budget_s=None, cancelled=None):
        """Exactly one attempt. An error never proves that a write was unsent."""
        from .io_work import invoke, limits
        budget_s, cancelled = limits(budget_s, cancelled)
        # During web preparation only JSON operands escape the database owner.
        from .io_work import _CAPTURE
        capture = _CAPTURE.get()
        if capture is not None:
            if budget_s is not None:
                capture.until = min(capture.until, time.monotonic() + budget_s)
            return tuple(invoke(self, "call", (operation, body), {}))
        started = time.monotonic()
        timeout = self.timeout_s if budget_s is None else min(self.timeout_s, budget_s)
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
            raise ServiceError("deadline")
        until = _Deadline(started + timeout, cancelled)
        if not self._slots.acquire(blocking=False):
            raise ServiceError("admission")
        try:
            op = self.operations[operation]  # trusted binding only, never a response URL
            data = b"" if body is None else json_bytes(body)
            if len(data) > self.max_bytes or (op.method == "GET" and body is not None):
                raise ServiceError("protocol")
            token = self._capability()
            return self.request_json(op.method, op.path, data, {"Authorization": "Bearer " + token, "Content-Type": "application/json"}, until)
        except ServiceError:
            raise
        except (OSError, ValueError, KeyError, TypeError, OverflowError):
            raise ServiceError() from None
        finally:
            self._slots.release()

    def request_json(self, method, path, data, headers, until):
        """One HTTPS request; fixed callers own endpoint and credential selection.
        Shared framing, total deadline, byte and cancellation controls also serve
        the explicitly addressed direct OIDC adapter.
        """
        sock = None
        try:
            raw = socket.socket(socket.AF_INET6 if ":" in self.dial_address else socket.AF_INET, socket.SOCK_STREAM)
            sock = raw
            raw.setblocking(False)
            result = raw.connect_ex((self.dial_address, self.port))
            if result not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
                raise ServiceError()
            self._wait(raw, until, write=True)
            if raw.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                raise ServiceError()
            sock = self._tls.wrap_socket(raw, server_hostname=self.hostname, do_handshake_on_connect=False)
            self._io(sock, until, sock.do_handshake)
            extra = "".join(k + ": " + v + "\r\n" for k, v in headers.items())
            request = (f"{method} {path} HTTP/1.1\r\nHost: {self.authority}\r\n" + extra +
                       f"Accept: application/json\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n").encode() + data
            at = 0
            while at < len(request):
                sent = self._io(sock, until, lambda: sock.send(request[at:]))
                if not sent:
                    raise ServiceError()
                at += sent
            request = b""
            status, answer = self._response(sock, until)
            return status, json_value(answer)
        except ServiceError:
            raise
        except (OSError, ValueError, TypeError, OverflowError):
            raise ServiceError() from None
        finally:
            if sock is not None:
                sock.close()

    @staticmethod
    def _wait(sock, until, *, write=False):
        while True:
            left = until.remaining()
            ready = select.select([] if write else [sock], [sock] if write else [], [],
                                  min(left, 0.1) if until.cancelled is not None else left)
            if ready[0] or ready[1]:
                return

    @classmethod
    def _io(cls, sock, until, work):
        while True:
            until.remaining()
            try:
                return work()
            except (ssl.SSLWantReadError, BlockingIOError):
                cls._wait(sock, until)
            except ssl.SSLWantWriteError:
                cls._wait(sock, until, write=True)

    def _response(self, sock, until):
        buffer = bytearray()
        wire = 0
        def receive():
            nonlocal wire
            b = self._io(sock, until, lambda: sock.recv(16384))
            if not b:
                raise ServiceError("protocol")
            wire += len(b)
            if wire > self.max_bytes + 65536:
                raise ServiceError("protocol")
            buffer.extend(b)

        def line():
            while b"\r\n" not in buffer:
                if len(buffer) > 8192:
                    raise ServiceError("protocol")
                receive()
            n = buffer.index(b"\r\n")
            if n > 8192:
                raise ServiceError("protocol")
            b = bytes(buffer[:n])
            del buffer[:n + 2]
            return b

        def take(n):
            if not 0 <= n <= self.max_bytes:
                raise ServiceError("protocol")
            while len(buffer) < n:
                receive()
            b = bytes(buffer[:n])
            del buffer[:n]
            return b

        first = line()
        if not re.fullmatch(rb"HTTP/1\.[01] [2-5][0-9]{2} [\x20-\x7e]*", first):
            raise ServiceError("protocol")
        status = int(first.split(b" ")[1])
        headers, size = {}, 0
        while b := line():
            size += len(b) + 2
            if size > 16384 or b[:1] in b" \t" or b":" not in b:
                raise ServiceError("protocol")
            k, v = b.split(b":", 1)
            k, v = k.lower(), v.strip().lower()
            if k in headers:
                raise ServiceError("protocol")
            headers[k] = v
        if (300 <= status < 400 or headers.get(b"content-encoding", b"identity") != b"identity"
                or headers.get(b"content-type", b"").split(b";", 1)[0] != b"application/json"):
            raise ServiceError("protocol")
        if b"transfer-encoding" in headers:
            if headers[b"transfer-encoding"] != b"chunked" or b"content-length" in headers:
                raise ServiceError("protocol")
            out = bytearray()
            while True:
                length = line()
                if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", length):
                    raise ServiceError("protocol")
                n = int(length, 16)
                if n == 0:
                    if line():  # no trailers/extra authority
                        raise ServiceError("protocol")
                    return status, bytes(out)
                if len(out) + n > self.max_bytes:
                    raise ServiceError("protocol")
                out.extend(take(n))
                if take(2) != b"\r\n":
                    raise ServiceError("protocol")
        length = headers.get(b"content-length", b"")
        if not re.fullmatch(rb"[0-9]{1,9}", length):
            raise ServiceError("protocol")
        return status, take(int(length))
