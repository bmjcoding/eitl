"""Sign-in: ID tokens are checked for signature, algorithm, key, issuer,
audience, nonce and times, and a failed sign-in starts no session."""

import json

import pytest
from fake_idp import CLIENT_ID, ISSUER, b64, compact, hs256, jwk, rs256, rsa_key
from web_support import SESSION, Web


@pytest.fixture
def web(tmp_path):
    w = Web(tmp_path)
    yield w
    w.close()


def _sign_in(web, **login):
    b = web.browser()
    start = b.get("/login/corp")
    return b, b.get(web.idp.login(start.location, sub="sub-ben", **login))


def test_a_good_token_signs_in(web):
    b, done = _sign_in(web)
    assert done.status == 200 and SESSION in b.jar
    assert b.get("/api/").json()["person"] == "ben"


def _public_pem():
    from cryptography.hazmat.primitives import serialization
    return rsa_key().public_key().public_bytes(serialization.Encoding.PEM,
                                                serialization.PublicFormat.SubjectPublicKeyInfo)


FORGED = {
    "signed by another key under the provider's kid": lambda idp: lambda c: idp.sign(c, key=rsa_key("attacker")),
    "a key the provider doesn't publish": lambda idp: lambda c: idp.sign(c, key=rsa_key("attacker"), kid="k2"),
    "alg none": lambda idp: lambda c: compact({"alg": "none", "kid": idp.kid}, c, lambda d: b""),
    "HS256 keyed with the provider's public key": lambda idp: lambda c: compact(
        {"alg": "HS256", "kid": idp.kid}, c, hs256(_public_pem())),
    "a changed payload": lambda idp: lambda c: _swap_payload(idp.sign(c), c | {"sub": "sub-lee"}),
    "not a JWS": lambda idp: lambda c: "not.a.token",
}


def _swap_payload(token, claims):
    head, _, sig = token.split(".")
    return f"{head}.{b64(json.dumps(claims).encode())}.{sig}"


@pytest.mark.parametrize("why", FORGED)
def test_a_forged_token_starts_no_session(web, why):
    b, done = _sign_in(web, token=FORGED[why](web.idp))
    assert done.status == 400 and SESSION not in b.jar, why
    assert b.get("/api/").json()["signed_in"] is False


BAD_CLAIMS = {
    "expired": lambda now: {"exp": now - 31},
    "issued in the future": lambda now: {"iat": now + 120},
    "not yet valid": lambda now: {"nbf": now + 120},
    "no iat": lambda now: {"iat": None},
    "another issuer": lambda now: {"iss": "https://elsewhere.test"},
    "another audience": lambda now: {"aud": "someone-else"},
    "several audiences and no azp": lambda now: {"aud": [CLIENT_ID, "someone-else"]},
    "azp of another client": lambda now: {"azp": "someone-else"},
    "another sign-in's nonce": lambda now: {"nonce": "not-this-one"},
    "no nonce": lambda now: {"nonce": None},
    "no subject": lambda now: {"sub": ""},
    "a NaN expiry": lambda now: {"exp": float("nan")},
    "an infinite expiry": lambda now: {"exp": float("inf")},
    "an overflowing expiry": lambda now: {"exp": 1e999},
    "a NaN iat": lambda now: {"iat": float("nan")},
    "a NaN nbf": lambda now: {"nbf": float("nan")},
    "a boolean expiry": lambda now: {"exp": True},
    "a boolean iat": lambda now: {"iat": True},
    "no audience": lambda now: {"aud": None},
    "an empty audience": lambda now: {"aud": []},
}


def _raw(web, body: str):
    """A token whose payload is exactly this JSON text, signed by the provider."""
    from fake_idp import b64, rs256

    def make(claims):
        text = body.replace("NONCE", claims["nonce"]).replace("NOW", str(claims["iat"]))
        head = b64(json.dumps({"alg": "RS256", "kid": web.idp.kid}).encode())
        signed = f"{head}.{b64(text.encode())}"
        return f"{signed}.{b64(rs256(web.idp.key)(signed.encode()))}"
    return make


@pytest.mark.parametrize("why, body", [
    ("an exp of 1e999", '{"iss":"%s","sub":"sub-ben","aud":"eitl","iat":NOW,"exp":1e999,"nonce":"NONCE"}'),
    ("NaN in another claim", '{"iss":"%s","sub":"sub-ben","aud":"eitl","iat":NOW,"exp":9e9,"nonce":"NONCE",'
                             '"amr":[NaN]}'),
])
def test_numbers_json_doesnt_have_never_parse(web, why, body):
    b, done = _sign_in(web, token=_raw(web, body % ISSUER))
    assert done.status == 400 and SESSION not in b.jar, why


@pytest.mark.parametrize("why", BAD_CLAIMS)
def test_a_token_with_bad_claims_starts_no_session(web, why):
    b, done = _sign_in(web, claims=BAD_CLAIMS[why](int(web.now())))
    assert done.status == 400 and SESSION not in b.jar, why


def test_another_audience_passes_only_when_the_provider_trusts_it(tmp_path):
    for trusted, status in (([], 400), (["https://other.test"], 200)):
        (tmp_path / str(status)).mkdir()
        web = Web(tmp_path / str(status), audiences=trusted)
        b, done = _sign_in(web, claims={"aud": [CLIENT_ID, "https://other.test"], "azp": CLIENT_ID})
        assert done.status == status and (SESSION in b.jar) == (status == 200), trusted
        b, done = _sign_in(web, claims={"aud": [CLIENT_ID, 7], "azp": CLIENT_ID})
        assert done.status == 400  # every audience is a name
        web.close()


def test_the_callback_works_once_and_only_in_the_browser_that_started_it(web):
    b = web.browser()
    callback = web.idp.login(b.get("/login/corp").location, sub="sub-ben")
    stranger = web.browser()  # login CSRF: someone else's callback, in another browser
    assert stranger.get(callback).status == 400 and SESSION not in stranger.jar


def test_a_flow_is_taken_once_with_its_own_state_while_young():
    from web_support import Now

    from eitl.web.auth import FLOW_AGE, Sessions
    now = Now()
    sessions = Sessions(now)
    flow = dict(purpose="login", provider="corp", nonce="n", verifier="v")
    token, _ = sessions.begin_flow(state="s1", **flow)
    assert sessions.take_flow(token, "s1") is not None
    assert sessions.take_flow(token, "s1") is None  # used once
    token, _ = sessions.begin_flow(state="s2", **flow)
    assert sessions.take_flow(token, "another") is None and sessions.take_flow(token, "s2") is None
    token, _ = sessions.begin_flow(state="s3", **flow)
    now.t += FLOW_AGE
    assert sessions.take_flow(token, "s3") is None


def test_a_state_from_another_flow_is_refused(web):
    b = web.browser()
    first = web.idp.login(b.get("/login/corp").location, sub="sub-ben")
    b.get("/login/corp")  # a second flow replaces the first in this browser
    assert b.get(first).status == 400 and SESSION not in b.jar


def test_the_sign_in_uses_pkce_and_a_fresh_state_and_nonce(web):
    b = web.browser()
    for _ in range(2):
        web.idp.login(b.get("/login/corp").location, sub="sub-ben")
    first, second = web.idp.authorizations
    assert first["code_challenge_method"] == "S256" and len(first["code_challenge"]) == 43
    assert first["redirect_uri"] == "https://eitl.test/auth/callback"
    assert all(first[k] != second[k] for k in ("state", "nonce", "code_challenge"))


def test_a_removed_key_stops_working_when_the_key_set_expires(web):
    _sign_in(web)
    old = web.idp.key
    web.idp.key, web.idp.kid = rsa_key("next"), "k2"  # k1 is withdrawn
    web.now.t += 3600
    b, done = _sign_in(web, token=lambda claims: web.idp.sign(claims, key=old, kid="k1"))
    assert done.status == 400 and web.idp.jwks_fetches == 2


def test_a_key_replaced_under_the_same_kid_is_fetched_after_a_failed_signature(web):
    _sign_in(web)
    web.idp.key = rsa_key("same-kid")
    assert _sign_in(web)[1].status == 400  # within a minute of the last fetch: not fetched again
    web.now.t += 61
    assert _sign_in(web)[1].status == 200 and web.idp.jwks_fetches == 2


def test_an_expired_key_set_is_never_used_even_when_the_fetch_fails(web):
    _sign_in(web)
    web.now.t += 3600
    fetch = web.idp.get_json

    def down(url):
        if url.endswith("/jwks"):
            from eitl.web.oidc import OidcError
            raise OidcError("the provider could not be reached")
        return fetch(url)
    web.idp.get_json = down
    assert _sign_in(web)[1].status == 400
    web.idp.get_json = fetch
    web.now.t += 61
    assert _sign_in(web)[1].status == 200


def test_keys_are_fetched_again_for_a_new_kid_but_not_for_every_unknown_one(web):
    _sign_in(web)
    assert web.idp.jwks_fetches == 1
    web.idp.key, web.idp.kid = rsa_key("rotated"), "k9"  # the provider rotates its key
    assert _sign_in(web)[1].status == 400  # within a minute of the last fetch: not fetched again
    web.now.t += 61
    assert _sign_in(web)[1].status == 200
    assert web.idp.jwks_fetches == 2


def test_the_verifier_refuses_algorithms_and_keys_outside_its_list():
    from eitl.web.oidc import OidcError, verify_signature
    key = rsa_key()
    claims = {"iss": ISSUER}
    good = compact({"alg": "RS256", "kid": "k1"}, claims, rs256(key))
    assert verify_signature(good, [jwk(key, "k1")]) == claims
    bare = {k: v for k, v in jwk(key, "k1").items() if k != "use"}
    assert verify_signature(good, [bare | {"key_ops": ["verify"]}]) == claims
    for keys in ([jwk(key, "k1") | {"use": "enc"}], [jwk(key, "k1") | {"alg": "RS512"}],
                 [jwk(key, "k1"), jwk(key, "k1")], [jwk(key, "k1") | {"kty": "oct"}],
                 [bare | {"key_ops": ["encrypt", "wrapKey"]}], [bare | {"key_ops": "verify"}],
                 [jwk(key, "k1") | {"key_ops": ["sign"]}]):
        with pytest.raises(OidcError):
            verify_signature(good, keys)
    for header in ({"alg": "RS512", "kid": "k1"}, {"alg": ["RS256"], "kid": "k1"},
                   {"alg": "RS256", "kid": "k1", "crit": ["exp"]}):
        with pytest.raises(OidcError):
            verify_signature(compact(header, claims, rs256(key)), [jwk(key, "k1")])


def test_the_verifier_reads_tokens_strictly():
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    from eitl.web.oidc import OidcError, verify_signature
    key = rsa_key()
    signed = f"{b64(b'{\"alg\":\"RS256\",\"kid\":\"k1\"}')}.{b64(b'{\"sub\":\"a\",\"sub\":\"b\"}')}"
    duplicated = f"{signed}.{b64(rs256(key)(signed.encode()))}"
    with pytest.raises(OidcError):  # a repeated claim: which one counts is the parser's guess
        verify_signature(duplicated, [jwk(key, "k1")])
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    with pytest.raises(OidcError):
        verify_signature(compact({"alg": "RS256", "kid": "s"}, {"sub": "a"}, rs256(small)), [jwk(small, "s")])
    ec_key = ec.generate_private_key(ec.SECP256R1())
    numbers = ec_key.public_key().public_numbers()
    ec_jwk = {"kty": "EC", "crv": "P-256", "kid": "e", "x": b64(numbers.x.to_bytes(32, "big")),
              "y": b64(numbers.y.to_bytes(32, "big"))}

    def es256(data):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        r, s = decode_dss_signature(ec_key.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")
    assert verify_signature(compact({"alg": "ES256", "kid": "e"}, {"sub": "a"}, es256), [ec_jwk]) == {"sub": "a"}
    with pytest.raises(OidcError):  # a DER signature isn't a JWS one
        verify_signature(compact({"alg": "ES256", "kid": "e"}, {"sub": "a"},
                                 lambda d: ec_key.sign(d, ec.ECDSA(__import__("cryptography.hazmat.primitives.hashes",
                                                                              fromlist=["SHA256"]).SHA256()))),
                         [ec_jwk])


def test_a_discovery_document_for_another_issuer_is_refused(tmp_path):
    web = Web(tmp_path)
    found = web.idp.get_json

    def other(url):
        return found(url) | ({"issuer": "https://elsewhere.test"} if "openid-configuration" in url else {})
    web.idp.get_json = other
    b = web.browser()
    assert b.get("/login/corp").status == 400
    web.close()


def test_the_http_client_talks_https_only_and_follows_no_redirect():
    import urllib.request

    from eitl.web.oidc import OidcError, UrllibClient
    client = UrllibClient()
    with pytest.raises(OidcError, match="https only"):
        client.get_json("http://idp.test/.well-known/openid-configuration")
    (redirects,) = [h for h in client.opener.handlers if isinstance(h, urllib.request.HTTPRedirectHandler)]
    asked = urllib.request.Request("https://idp.test/jwks")
    assert redirects.redirect_request(asked, None, 302, "Found", {}, "http://idp.test/jwks") is None


def test_a_refused_or_late_sign_in_starts_no_session(web):
    b = web.browser()
    start = b.get("/login/corp")
    state = dict(p.split("=", 1) for p in start.location.split("?", 1)[1].split("&"))["state"]
    assert b.get(f"/auth/callback?error=access_denied&state={state}").status == 400
    b = web.browser()
    callback = web.idp.login(b.get("/login/corp").location, sub="sub-ben")
    web.now.t += 601
    assert b.get(callback).status == 400 and SESSION not in b.jar


def test_a_step_up_always_asks_for_a_new_sign_in_and_names_the_level_when_there_is_one():
    from urllib.parse import parse_qs, urlsplit

    from fake_idp import FakeIdP
    from web_support import Now

    from eitl.web.config import Level
    from eitl.web.oidc import Client
    now = Now()
    client = Client(Web.config_only().providers["corp"], FakeIdP(now), now)

    def asked(**kw):
        url = client.authorize_url(redirect_uri="https://eitl.test/auth/callback", state="s", nonce="n",
                                   challenge="c", **kw)
        return {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
    assert not {"prompt", "max_age", "acr_values"} & set(asked())
    assert asked(step_up=True) | {"prompt": "login", "max_age": "0"} == asked(step_up=True)
    assert "acr_values" not in asked(step_up=True)
    assert asked(step_up=True, level=Level(frozenset({"phr", "phrh"})))["acr_values"] == "phr phrh"
