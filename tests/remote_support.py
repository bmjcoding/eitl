"""Generated HTTPS lab using the real Blacksand service and production resource."""

import json
import os
import select
import socket
import ssl
import subprocess
import sys
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from eitl.git import MAIN, Repo
from eitl.operator.auth import ResourceAuthority
from eitl.operator.resource import Resource, ResourceServer
from eitl.remote import RemotePlugin, RemoteRepo
from eitl.remote_contract import bindings, proxy_operations
from eitl.service_client import Operation, ServiceClient
from fake_idp import compact, jwk, rs256
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples/refunds/tests"))
from flow import IDENTITIES, LOCAL, TARGET  # noqa: E402
from refunds.plugin import RefundsPlugin
from refunds.service import contract


ROOT = Path(__file__).resolve().parents[1]


def certificate(root, names=("localhost", "service-proxy.test")):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True).sign(key, hashes.SHA256()))
    c, k = root / "ca.pem", root / "tls-key.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    k.chmod(0o600)
    return c, k


def port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Lab:
    def __init__(self, root, *, target=TARGET, factory=None, upstream_factory=None, extra_endpoints=(), proxy_hostname="localhost", proxy_host="127.0.0.1"):
        executable = os.environ.get("EITL_BLACKSAND")
        if not executable:
            import pytest
            pytest.skip("EITL_BLACKSAND must name the accepted Blacksand executable")
        executable = Path(executable)
        self.root, self.proxy_hostname = root, proxy_hostname
        root.mkdir(parents=True, exist_ok=True)
        self.ca, self.key = certificate(root)
        self.issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_keys = [jwk(self.issuer_key, "resource-key")]
        self.issuer = "https://issuer.test/"
        self.contract = contract()
        self.plugin_factory = factory or (lambda: RefundsPlugin(target, root / "plugin.sqlite3", identities=IDENTITIES,
                                                               executor=self.executor, execution=LOCAL))
        from eitl.execution import LocalExecutor
        self.executor = LocalExecutor()
        self.repo = Repo.init(root / "source.git")
        with closing(self.plugin_factory()) as p:
            self.base = p.describe()["source_ref"]
            tree = p.export_tree(self.base, self.repo)
            self.repo.update(MAIN, self.repo.commit(tree, None, "initial\n"), None, "seed")
            cases = set(p._cases(self.base))
        self.case_grants = {a: set(cases) for a in IDENTITIES._people} if hasattr(IDENTITIES, "_people") else {
            a: set(cases) for a in ("bot", "ana", "ben", "cat", "lee", "eng", "ana@sso")}
        self.resource = Resource(plugin_factory=self.plugin_factory, contract=self.contract, queue_path=root / "queue.sqlite3",
            repository="configured/repository", repo=self.repo, plugin_auth=self.authority("plugin", "plugin.call"),
            source_auth=self.authority("source", "source.write"), actors=self.case_grants,
            case_grants=self.case_grants, source_actors={"bot"},
            source_refs={MAIN, *(f"refs/{kind}/eitl/refunds/2026-W{w}" for kind in ("heads", "pull") for w in ("45", "46"))})
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(self.ca, self.key)
        self.resource_port = port()
        self.server = ResourceServer(("127.0.0.1", self.resource_port), resource=self.resource, tls=tls,
                                     authority=f"localhost:{self.resource_port}", request_s=3)
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()
        self.resource.start(tick_s=0.01, recovery_s=0.1)
        self.capability = root / "capability.json"
        tables = proxy_operations(self.contract, repository=self.resource.repository, source_refs=self.resource.source_refs)
        self.tokens = {}
        endpoints = []
        for name, scope in (("plugin", "plugin.call"), ("source", "source.write")):
            f = root / (name + "-token")
            f.write_text(self.jwt(name, scope))
            f.chmod(0o600)
            self.tokens[name] = f
            endpoints.append({"name": name, "url": f"https://localhost:{self.resource_port}/", "private": True,
                "ca_file": str(self.ca), "auth": {"kind": "bearer", "token_file": str(f),
                    "audience": "urn:run.blacksand:" + name, "issuer": self.issuer, "subject": "eitl", "scopes": [scope]},
                "operations": tables[name]})
        self.proxy_port = port()
        self.config = {"schema": "run.blacksand.service-proxy/1", "service": "eitl",
            "listen": {"host": proxy_host, "port": self.proxy_port, "authority": f"{proxy_hostname}:{self.proxy_port}",
                       "cert_file": str(self.ca), "key_file": str(self.key)},
            "control_file": str(root / "epoch.json"), "audit_dir": str(root / "audit"), "max_segments": 32,
            "serve_seconds": 900, "limits": {"request_seconds": 4, "request_bytes": 1048576,
                "response_bytes": 1048576, "requests_total": 1000}, "models": [],
            "endpoints": endpoints + list(extra_endpoints)}
        self.upstream = upstream_factory(self) if upstream_factory else None
        if self.upstream:
            self.config["endpoints"] += self.upstream.endpoints
            self.config["models"] += self.upstream.models
        self.config_file = root / "proxy.json"
        self.config_file.write_text(json.dumps(self.config))
        self.log = (root / "proxy.log").open("w+")
        self.proxy = subprocess.Popen(["node", str(ROOT / "tests/blacksand_fixtures/service_boundary.mjs"),
            str(executable.parent), str(self.config_file), str(self.capability)], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=self.log, text=True,
            env={k: v for k, v in os.environ.items() if k in ("PATH", "TMPDIR", "LANG")})
        self.line()
        self.client = self.new_client()
        self.plugin = RemotePlugin(self.client, self.contract, poll_s=0.01)
        self.remote_repo = RemoteRepo(self.client, "configured/repository")

    def authority(self, name, scope):
        return ResourceAuthority(self.issuer, "urn:run.blacksand:" + name, "eitl", frozenset({scope}), self.public_keys)

    def jwt(self, name="plugin", scope="plugin.call", **changes):
        now = int(time.time())
        return compact({"alg": "RS256", "kid": "resource-key", "typ": "at+jwt"}, {
            "iss": self.issuer, "aud": "urn:run.blacksand:" + name, "sub": "eitl", "scope": scope,
            "iat": now, "exp": now + 900, **changes}, rs256(self.issuer_key))

    def new_client(self, **changes):
        ops = bindings(self.contract) | {"model.responses": Operation("POST", "/openai/v1/responses")}
        return ServiceClient(**({"origin": f"https://{self.proxy_hostname}:{self.proxy_port}", "dial_address": "127.0.0.1",
            "ca_file": self.ca, "capability_file": self.capability, "service": "eitl", "operations": ops,
            "timeout_s": 5} | changes))

    def line(self):
        if not select.select([self.proxy.stdout], [], [], 10)[0]:
            raise AssertionError("proxy fixture timed out")
        line = self.proxy.stdout.readline()
        if not line:
            self.log.flush()
            raise AssertionError("proxy fixture failed: " + (self.root / "proxy.log").read_text()[:1500])
        return json.loads(line)

    def command(self, value):
        self.proxy.stdin.write(value + "\n")
        self.proxy.stdin.flush()
        return self.line()

    def close(self):
        if self.proxy.poll() is None:
            self.command("close")
            self.proxy.stdin.close()
            self.proxy.wait(timeout=10)
        self.server.shutdown()
        self.server.server_close()
        self.resource.stop()
        if self.upstream:
            self.upstream.close()
        self.log.close()
        for p in [self.key, *self.tokens.values(), self.capability]:
            if p.exists():
                p.write_bytes(b"\0" * p.stat().st_size)
                p.unlink()


class Upstreams:
    """Real HTTPS lab OP and Responses listener, credential checks at receiver."""
    def __init__(self, lab):
        import secrets
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        from fake_idp import FakeIdP, SECRET
        self.lab, self.idp = lab, FakeIdP(time.time)
        self.requests, self.model_answer, self.model_calls, self.token_calls = [], None, 0, 0
        self.secret = "sk-local-" + secrets.token_hex(24)
        self.secret_file = lab.root / "model-key"
        self.secret_file.write_text(self.secret)
        self.rp_secret_file = lab.root / "rp-secret"
        self.rp_secret_file.write_text(SECRET)
        fixture = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def answer(self, status, value):
                data = json.dumps(value).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                url = fixture.idp.issuer + ("/.well-known/openid-configuration" if self.path == "/discovery" else self.path)
                self.answer(200, fixture.idp.get_json(url))

            def do_POST(self):
                import base64
                from urllib.parse import parse_qs
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/token":
                    fixture.token_calls += 1
                    auth = self.headers.get("Authorization", "")
                    expected = "Basic " + base64.b64encode(f"eitl:{SECRET}".encode()).decode()
                    if auth != expected:
                        self.answer(401, {"error": "invalid_client"})
                        return
                    form = {k: v[0] for k, v in parse_qs(raw.decode(), keep_blank_values=True).items()}
                    # FakeIdP enforces one-use code, exact redirect, auth grant, PKCE
                    result = fixture.idp.post_form(fixture.idp.issuer + "/token", form, auth=("eitl", SECRET))
                    self.answer(400 if "error" in result else 200, result)
                    return
                if self.path != "/v1/responses" or self.headers.get("Authorization") != "Bearer " + fixture.secret:
                    self.answer(401, {"error": "unauthorized"})
                    return
                fixture.model_calls += 1
                body = json.loads(raw)
                fixture.requests.append(body)
                answer = fixture.model_answer
                if callable(answer):
                    answer = answer(body)
                self.answer(200, answer or {"object": "response", "status": "completed", "model": "returned-model",
                    "output": [{"id": "message-1", "type": "message", "role": "assistant", "status": "completed",
                                "content": [{"type": "output_text", "text": "local answer", "annotations": []}]}],
                    "usage": {"input_tokens": 17, "output_tokens": 3}})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(lab.ca, lab.key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        origin = f"https://localhost:{self.server.server_port}/"
        self.endpoints = [{"name": "idp", "url": origin, "private": True, "ca_file": str(lab.ca), "auth": {
            "kind": "oidc", "client_id": "eitl", "client_secret_file": str(self.rp_secret_file),
            "redirect_uri": "https://eitl.test/auth/callback"}, "operations": [{"id": "code", "method": "POST", "path": "/token"}]},
            {"name": "public-idp", "url": origin, "private": True, "ca_file": str(lab.ca), "auth": {"kind": "public"},
             "operations": [{"id": "discovery", "method": "GET", "path": "/discovery"},
                            {"id": "jwks", "method": "GET", "path": "/jwks"}]}]
        self.models = [{"name": "openai", "url": origin, "private": True, "ca_file": str(lab.ca),
                        "secret_file": str(self.secret_file), "models": ["requested-model"]}]

    def provider(self):
        from eitl.web.config import Provider, ProxyRP, Level
        proxy = ProxyRP(f"https://localhost:{self.lab.proxy_port}", "127.0.0.1", str(self.lab.ca), str(self.lab.capability),
            "eitl", self.idp.issuer + "/authorize", self.idp.issuer + "/token", self.idp.issuer + "/jwks",
            "/intranet/public-idp/discovery", "/intranet/public-idp/jwks", "/intranet/idp/token")
        return Provider("local", self.idp.issuer, "eitl", None, "groups", {"approve": Level(frozenset({"phr"}))}, proxy=proxy)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        for p in (self.secret_file, self.rp_secret_file):
            p.write_bytes(b"\0" * p.stat().st_size)
            p.unlink()
