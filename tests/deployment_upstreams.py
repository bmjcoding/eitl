"""Generated-key, real HTTPS OP and finite Responses fixture; no real accounts."""

import base64
import json
import secrets
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from fake_idp import FakeIdP, SECRET
from flow import STATEMENT


class Upstreams:
    def __init__(self, lab):
        self.lab = lab
        self.model_key = "sk-fixture-" + secrets.token_hex(24)
        self.rp_secret = secrets.token_urlsafe(32)
        self.model_file, self.rp_file = lab.root / "model-key", lab.root / "rp-secret"
        for path, value in ((self.model_file, self.model_key), (self.rp_file, self.rp_secret)):
            path.write_text(value)
            path.chmod(0o600)
        self.requests, self.model_calls = [], 0
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def answer(self, status, value=None, location=None):
                raw = json.dumps(value).encode() if value is not None else b""
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                path = urlsplit(self.path).path
                if path == "/authorize":
                    params = parse_qs(urlsplit(self.path).query)
                    person = params.get("fixture_user", ["ana"])[0]
                    assert person in {"ana", "ben", "lee", "eng"}
                    groups = ["refunds-experts"] + (["refunds-leads"] if person == "lee" else [])
                    if person == "eng":
                        groups = ["refunds-eng"]
                    callback = fixture.idp.login(
                        fixture.idp.issuer + self.path,
                        sub="sub-" + person,
                        groups=groups,
                        claims={"sid": "session-" + person},
                    )
                    self.answer(302, location="https://eitl.test" + callback)
                    return
                self.answer(
                    200,
                    fixture.idp.get_json(
                        fixture.idp.issuer
                        + ("/.well-known/openid-configuration" if path == "/discovery" else path)
                    ),
                )

            def do_POST(self):
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path == "/token":
                    expected = "Basic " + base64.b64encode(("eitl:" + fixture.rp_secret).encode()).decode()
                    if self.headers.get("Authorization") != expected:
                        self.answer(401, {"code": "unauthorized"})
                        return
                    form = {k: v[0] for k, v in parse_qs(raw.decode()).items()}
                    # HTTPS authenticates the generated confidential secret. The
                    # deterministic code/PKCE fixture has no production authority.
                    answer = fixture.idp.post_form(
                        fixture.idp.issuer + "/token", form, auth=("eitl", SECRET)
                    )
                    self.answer(400 if "error" in answer else 200, answer)
                    return
                if (
                    self.path != "/v1/responses"
                    or self.headers.get("Authorization") != "Bearer " + fixture.model_key
                ):
                    self.answer(401, {"code": "unauthorized"})
                    return
                body = json.loads(raw)
                fixture.requests.append(body)
                fixture.model_calls += 1
                if "Review the redacted regression" in body["instructions"]:
                    output = [
                        {
                            "type": "message",
                            "id": "judge",
                            "status": "completed",
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "output_text",
                                    "text": json.dumps(
                                        {
                                            "label": "intended",
                                            "cites": {
                                                "delta": "configured comparison",
                                                "lineage": "configured expectation",
                                                "scope": "configured ruling",
                                            },
                                        }
                                    ),
                                    "annotations": [],
                                }
                            ],
                        }
                    ]
                elif fixture.model_calls == 1:
                    output = [
                        {
                            "type": "function_call",
                            "name": "get_case_view",
                            "call_id": "redacted-view",
                            "arguments": "{}",
                        }
                    ]
                else:
                    output = [
                        {
                            "type": "message",
                            "id": "assistant",
                            "status": "completed",
                            "role": "assistant",
                            "content": [
                                {
                                    "type": "output_text",
                                    "text": json.dumps(
                                        {"text": "I have the redacted view.", "restatement": STATEMENT}
                                    ),
                                    "annotations": [],
                                }
                            ],
                        }
                    ]
                self.answer(
                    200,
                    {
                        "object": "response",
                        "status": "completed",
                        "model": "requested-model",
                        "output": output,
                        "usage": {"input_tokens": 17, "output_tokens": 3},
                    },
                )

        self.server = ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        self.port = self.server.server_port
        self.origin = f"https://service-proxy.test:{self.port}"
        self.idp = FakeIdP(time.time, issuer=self.origin)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(lab.ca, lab.key)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.endpoints = [
            {
                "name": "idp",
                "url": self.origin + "/",
                "private": True,
                "ca_file": str(lab.ca),
                "auth": {
                    "kind": "oidc",
                    "client_id": "eitl",
                    "client_secret_file": str(self.rp_file),
                    "redirect_uri": "https://eitl.test/auth/callback",
                },
                "operations": [{"id": "code", "method": "POST", "path": "/token"}],
            },
            {
                "name": "public-idp",
                "url": self.origin + "/",
                "private": True,
                "ca_file": str(lab.ca),
                "auth": {"kind": "public"},
                "operations": [
                    {"id": "discovery", "method": "GET", "path": "/discovery"},
                    {"id": "jwks", "method": "GET", "path": "/jwks"},
                ],
            },
        ]
        self.models = [
            {
                "name": "openai",
                "url": self.origin + "/",
                "private": True,
                "ca_file": str(lab.ca),
                "secret_file": str(self.model_file),
                "models": ["requested-model"],
            }
        ]

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        for p in (self.model_file, self.rp_file):
            p.write_bytes(b"\0" * p.stat().st_size)
            p.unlink()
