import json
import time
from urllib.parse import parse_qs, urlsplit

import pytest

from eitl.providers import ModelRequest
from eitl.proxy_model import ResponsesProvider
from eitl.service_client import ServiceError
from eitl.web.oidc import Client, OidcError, ProxyRPClient, pkce
from remote_support import Lab, Upstreams


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path, upstream_factory=Upstreams)
    try:
        yield lab
    finally:
        lab.close()


def test_real_rp_confidential_pkce_exchange_and_signature_nonce(lab):
    provider = lab.upstream.provider()
    transport = ProxyRPClient(provider, redirect_uri="https://eitl.test/auth/callback")
    client = Client(provider, transport, time.time)
    def login(**changes):
        verifier, challenge = pkce()
        url = client.authorize_url(redirect_uri="https://eitl.test/auth/callback", state="state", nonce="nonce",
                                   challenge=challenge)
        callback = lab.upstream.idp.login(url, sub="sub-ana", claims=changes)
        code = parse_qs(urlsplit(callback).query)["code"][0]
        return code, verifier
    code, verifier = login()
    claims = client.exchange(code, redirect_uri="https://eitl.test/auth/callback", verifier=verifier, nonce="nonce")
    assert claims["sub"] == "sub-ana" and provider.levels_met(claims["acr"], claims["amr"]) == ["approve"]
    assert provider.client_secret is None
    for changes in ({"nonce": "other"}, {"iss": "https://other.test"}, {"aud": "other"}, {"exp": 1}):
        code, verifier = login(**changes)
        with pytest.raises(OidcError):
            client.exchange(code, redirect_uri="https://eitl.test/auth/callback", verifier=verifier, nonce="nonce")
    code, verifier = login()
    with pytest.raises(OidcError):
        client.exchange(code, redirect_uri="https://eitl.test/auth/callback", verifier="X" * 64, nonce="nonce")
    with pytest.raises(OidcError):
        transport.post_form(provider.proxy.token_endpoint, {"grant_type": "authorization_code", "code": "x",
            "code_verifier": "V" * 64, "redirect_uri": "https://other.test"}, auth=("eitl", None))
    with pytest.raises(OidcError):
        transport.get_json("https://other.test/jwks")
    issued = lab.upstream.idp.issued
    assert any(v.startswith("access-") for v in issued)
    assert not any(v.startswith("access-") for v in json.dumps(claims).split())
    assert lab.upstream.token_calls >= 6


def test_model_returned_route_usage_and_local_tools(lab):
    p = ResponsesProvider(lab.client, models={"requested-model"})
    r = p.complete(ModelRequest("requested-model", "system", "hello"))
    assert (r.text, r.model, r.input_tokens, r.output_tokens) == ("local answer", "returned-model", 17, 3)
    assert r.transport == "https" and r.route == lab.client.origin + "/openai/v1/responses"
    lab.upstream.model_answer = {"object": "response", "status": "completed", "model": "returned-tool-model", "output": [
        {"type": "function_call", "name": "read_file", "call_id": "call-1", "arguments": '{"path":"rules/refunds.toml"}'}]}
    request = ModelRequest("requested-model", "system", "hello", tools=({"name": "read_file", "description": "Read", "input": {"path": "path"}},))
    r = p.complete(request)
    assert r.input_tokens is None and r.output_tokens is None
    assert r.tool_calls == ({"id": "call-1", "name": "read_file", "input": {"path": "rules/refunds.toml"}},)
    assert lab.upstream.model_calls == 2  # adapter reports only; no tool ran
    assert lab.upstream.requests[-1]["tools"][0]["type"] == "function"
    with pytest.raises(ServiceError):
        p.complete(ModelRequest("unconfigured", "system", "hello"))
    for output in ([{"type": "web_search_call"}], [{"type": "function_call", "name": "execute", "call_id": "x", "arguments": "{}"}],
                   [{"type": "function_call", "name": "read_file", "call_id": "x", "arguments": '{"x":1,"x":2}'}]):
        lab.upstream.model_answer["output"] = output
        with pytest.raises(ServiceError):
            p.complete(request)
    # Proxy strips a reflected generated provider credential before adapter sees it.
    lab.upstream.model_answer = {"object": "response", "status": "completed", "model": lab.upstream.secret, "output": []}
    with pytest.raises(ServiceError):
        p.complete(request)


def test_proxy_rp_configuration_loads_without_a_confidential_secret_file(lab):
    from dataclasses import asdict
    from eitl.web.config import ConfigError, load
    provider = lab.upstream.provider()
    service = lab.root / "web.toml"
    (lab.root / "people.toml").write_text(
        f'[[principal]]\nissuer="{provider.issuer}"\nsubject="sub-ana"\nperson="ana"\n')
    service.write_text('public_origin="https://eitl.test"\npeople="people.toml"\n[providers.local]\n'
        f'issuer="{provider.issuer}"\nclient_id="eitl"\n'
        '[providers.local.levels.approve]\nacr=["phr"]\n[providers.local.proxy]\n' +
        '\n'.join(f'{k}={json.dumps(v)}' for k, v in asdict(provider.proxy).items()))
    config = load(service)
    assert config.providers["local"].client_secret is None
    assert config.providers["local"].proxy.token_endpoint == provider.proxy.token_endpoint
    text = service.read_text().replace('[providers.local]\n', '[providers.local]\nclient_secret_file="absent-secret"\n')
    service.write_text(text)
    with pytest.raises(ConfigError):
        load(service)
