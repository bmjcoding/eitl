import http.client
import json
import socket
import ssl
import threading
import time

import pytest

from eitl.evaluation import PluginSubmit
from eitl.remote_contract import SCHEMA, request_id
from eitl.service_client import Operation, ServiceClient, ServiceError
from remote_support import Lab, certificate


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path)
    try:
        yield lab
    finally:
        lab.close()


def direct(lab, path, value, token=None, *, method="POST", raw=None, headers=None):
    c = http.client.HTTPSConnection("localhost", lab.resource_port,
                                   context=ssl.create_default_context(cafile=str(lab.ca)), timeout=5)
    try:
        c.request(method, path, body=raw if raw is not None else json.dumps(value).encode(), headers={
            "Authorization": "Bearer " + (token or lab.jwt()), "Content-Type": "application/json", **(headers or {})})
        r = c.getresponse()
        try:
            return r.status, r.read()
        except OSError:
            return r.status, b""
    finally:
        c.close()


def envelope(op, args, actor="bot"):
    return {"schema": SCHEMA, "actor": actor, "request_id": request_id(op, actor, args), **args}


@pytest.mark.parametrize("patch", [
    {"iss": "https://other.test/"}, {"aud": "wrong"}, {"aud": ["urn:run.blacksand:plugin", "other"]},
    {"sub": "other"}, {"scope": "other"}, {"exp": 1}, {"iat": float("nan")},
    {"nbf": time.time() + 3600}, {"nonce": "id-token"},
])
def test_receiver_verifies_resource_claims_before_plugin_invocation(lab, patch):
    lab.resource.stop()
    calls = []
    original = lab.resource.plugin_factory
    lab.resource.plugin_factory = lambda: calls.append(True) or original()
    status, response = direct(lab, "/v1/describe", envelope("describe", {}), lab.jwt(**patch))
    assert status == 401 and not calls
    assert response == b'{"code":"unauthorized"}'


def test_receiver_wrong_token_type_signature_and_closed_operations(lab):
    from fake_idp import compact, rs256, rsa_key
    claims = {"iss": lab.issuer, "aud": "urn:run.blacksand:plugin", "sub": "eitl", "scope": "plugin.call",
              "iat": time.time(), "exp": time.time() + 300}
    for header, key in (({"alg": "RS256", "kid": "resource-key", "typ": "JWT"}, lab.issuer_key),
                        ({"alg": "RS256", "kid": "resource-key", "typ": "at+jwt"}, rsa_key("other-resource"))):
        assert direct(lab, "/v1/describe", envelope("describe", {}), compact(header, claims, rs256(key)))[0] == 401
    for path in ("/v1/describe?x=1", "/v1/describe?", "/v1/%64escribe", "/v1/../describe", "/v1/run_pending",
                 "/v1/recover_receipts", "/v1/execute", "/v1/describe/extra", "//v1/describe"):
        assert direct(lab, path, envelope("describe", {}))[0] != 200
    assert direct(lab, "/v1/describe", envelope("describe", {}), method="GET")[0] != 200
    for raw in (b'{"schema":1,"schema":2}', b'{"a":NaN}', b'[' * 1000, b'{"extra":"CANARYrequest"}'):
        status, body = direct(lab, "/v1/describe", {}, raw=raw)
        assert status != 200 and b"CANARY" not in body
    assert direct(lab, "/v1/describe", envelope("describe", {}), headers={"X-Forwarded-User": "ana", "Cookie": "admin"})[0] == 200
    # Service token still can't widen receiver source/case grants.
    assert direct(lab, "/v1/get_case", envelope("get_case", {"case_id": "case_002"}), lab.jwt(cases=["case_003"]))[0] == 409
    for args in ({"repository": "other/repo", "name": "refs/heads/main"},
                 {"repository": "configured/repository", "name": "refs/heads/eitl/other/2026-W45"}):
        assert direct(lab, "/source/v1/ref", envelope("source.ref", args), lab.jwt("source", "source.write"))[0] != 200


def test_ambiguous_submission_refusal_never_settles_unsent(lab):
    from flow import make_world
    from eitl.effects import effect_key, perform, EffectFailed
    world = make_world(lab.root / "world")
    reg = world.register
    try:
        check = lab.plugin.check([], base_ref=lab.base, idempotency_key="check-before-lost-submit")
        request = {"kind": "baseline", "check_id": check["id"], "case_ids": ["case_002"], "repeats": 1, "tier": "full"}
        original = lab.plugin.submit_run
        def lose(request, *, idempotency_key):
            original(request, idempotency_key=idempotency_key)
            raise ServiceError()
        lab.plugin.submit_run = lose
        target = PluginSubmit(lambda: lab.plugin)
        key = effect_key("test", "workflow", "submit")
        reg.ledger.reserve("scope", "workflow")
        with pytest.raises(EffectFailed):
            perform(reg, target, key, scope="scope", workflow_id="workflow", occurrence="submit", kind=target.name,
                    request=request, deadline=None)
        lab.plugin.submit_run = original
        # Same original key, but service's case grant was revoked after it started.
        lab.case_grants["bot"].remove("case_002")
        with pytest.raises(EffectFailed):
            perform(reg, target, key, scope="scope", workflow_id="workflow", occurrence="submit", kind=target.name,
                    request=request, deadline=None)
        effect = reg.ledger.effect(key)
        assert effect.state == "started"
        assert all(e.state is None for e in reg.ledger.effects() if e.parent == key)
    finally:
        reg.close()


@pytest.mark.parametrize("mode", ["headers", "body", "chunked", "handshake", "redirect"])
def test_transport_whole_call_deadline_and_cleanup(tmp_path, mode):
    ca, key = certificate(tmp_path)
    capability = tmp_path / "cap.json"
    capability.write_text(json.dumps({"schema": "run.blacksand.service-capability/1", "service": "eitl", "epoch": 1,
        "expires_at": int(time.time() * 1000) + 60000, "token": "A" * 43}))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(2)
    server_port = listener.getsockname()[1]
    done, received = threading.Event(), []
    def serve():
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(ca, key)
        try:
            conn, _ = listener.accept()
            with conn:
                if mode == "handshake":
                    done.wait(2)
                    return
                with tls.wrap_socket(conn, server_side=True) as s:
                    received.append(s.recv(8192))
                    if mode == "redirect":
                        s.sendall(b'HTTP/1.1 302 Found\r\nContent-Length: 2\r\nContent-Type: application/json\r\nLocation: https://other.test/\r\n\r\n{}')
                        return
                    if mode == "body":
                        s.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n')
                    if mode == "chunked":
                        s.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n')
                    while not done.wait(0.02):
                        s.sendall(b'1\r\n \r\n' if mode == "chunked" else b' ')
        except OSError:
            pass
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = ServiceClient(origin=f"https://localhost:{server_port}", dial_address="127.0.0.1", ca_file=ca,
        capability_file=capability, service="eitl", operations={"one": Operation("GET", "/one")}, timeout_s=0.2)
    started = time.monotonic()
    try:
        with pytest.raises(ServiceError):
            client.call("one")
        assert time.monotonic() - started < 0.7
        if received:
            assert f"Host: localhost:{server_port}\r\n".encode() in received[0]
    finally:
        done.set()
        listener.close()
        thread.join(timeout=2)
        key.write_bytes(b"\0" * key.stat().st_size)
        key.unlink()
        capability.unlink()


def test_bounded_client_admission_and_cancellation(tmp_path):
    from eitl.service_client import _Deadline
    # Cancellation interrupts select without an auxiliary call thread per client.
    left, right = socket.socketpair()
    event = threading.Event()
    timer = threading.Timer(0.05, event.set)
    timer.start()
    started = time.monotonic()
    try:
        with pytest.raises(ServiceError):
            ServiceClient._wait(left, _Deadline(time.monotonic() + 10, event))
        assert time.monotonic() - started < 0.3
    finally:
        timer.cancel()
        left.close()
        right.close()
    ca, key = certificate(tmp_path)
    client = ServiceClient(origin="https://localhost:1", dial_address="127.0.0.1", ca_file=ca,
        capability_file=tmp_path / "absent", service="eitl", operations={"one": Operation("GET", "/one")}, concurrency=1)
    assert client._slots.acquire(False)
    try:
        with pytest.raises(ServiceError, match="admission"):
            client.call("one")
    finally:
        client._slots.release()
        key.write_bytes(b"\0" * key.stat().st_size)
        key.unlink()


def test_result_closure_rejects_context_source_and_cross_case(lab):
    real = lab.resource.plugin_factory
    class Poisoned:
        def __init__(self):
            self.p = real()
        def close(self):
            self.p.close()
        def get_case(self, case_id, *, actor):
            return self.p.get_case(case_id, actor=actor) | {"context": "CANARYcontext", "source": {"secret": "CANARYtree"}}
    lab.resource.plugin_factory = Poisoned
    assert direct(lab, "/v1/get_case", envelope("get_case", {"case_id": "case_002"}, actor="ana"))[0] != 200
    with pytest.raises(ServiceError) as caught:
        lab.plugin.get_case("case_002", actor="ana")
    assert "CANARY" not in str(caught.value)
    lab.resource.plugin_factory = real


def test_source_effect_key_reflog_and_conservative_negative_proof(lab):
    from eitl.remote import RemoteGitRef
    main = lab.remote_repo.ref("refs/heads/main")
    calls = []
    update = lab.repo.update
    def counted(*args, **kwargs):
        calls.append(args)
        return update(*args, **kwargs)
    lab.repo.update = counted
    ref = "refs/heads/eitl/refunds/2026-W45"
    lab.remote_repo.update(ref, main, None, "original-move")
    lab.remote_repo.update(ref, main, None, "original-move")
    assert len(calls) == 1 and calls[0][3] == "original-move"
    assert lab.remote_repo._call("read_move", {"ref": ref, "new": main, "key": "original-move"}) == {"ref": ref, "new": main}
    assert RemoteGitRef(lab.remote_repo).authority_ended("missing") is None
    assert lab.remote_repo._call("read_move", {"ref": ref, "new": main, "key": "missing"}) is None


def test_resource_socket_admission_and_watchdog_are_finite(lab):
    lab.server.request_s = .2
    sockets = []
    try:
        for _ in range(8):
            s = socket.create_connection(("127.0.0.1", lab.resource_port), timeout=1)
            sockets.append(s)  # no TLS handshake: admitted sockets must still expire
        until = time.monotonic() + 1
        while lab.server._slots._value and time.monotonic() < until:
            time.sleep(.005)
        assert lab.server._slots._value == 0
        time.sleep(.4)
        assert lab.server._slots._value == 4
        assert lab.plugin.describe()["source_ref"] == lab.base
    finally:
        for s in sockets:
            s.close()


def test_transport_verifies_hostname_even_with_a_trusted_ca(tmp_path):
    ca, key = certificate(tmp_path, names=("other.test",))
    cap = tmp_path / "cap.json"
    cap.write_text(json.dumps({"schema": "run.blacksand.service-capability/1", "service": "eitl", "epoch": 1,
        "expires_at": int(time.time() * 1000) + 60000, "token": "A" * 43}))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    received = []
    def serve():
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(ca, key)
            conn, _ = listener.accept()
            with conn, context.wrap_socket(conn, server_side=True) as secure:
                received.append(secure.recv(8192))
                secure.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}')
        except OSError:
            pass
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = ServiceClient(origin=f"https://localhost:{port}", dial_address="127.0.0.1", ca_file=ca,
        capability_file=cap, service="eitl", operations={"one": Operation("GET", "/one")}, timeout_s=1)
    try:
        with pytest.raises(ServiceError):
            client.call("one")
        assert not received  # rejection precedes application request bytes
    finally:
        listener.close()
        thread.join(timeout=2)
        key.write_bytes(b"\0" * key.stat().st_size)
        key.unlink()
        cap.unlink()
