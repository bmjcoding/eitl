"""A local OpenID provider for the web tests, reached only through the web
service's HttpClient seam: no sockets, no network.

It checks what a real provider would of EITL (client authentication, the PKCE
verifier against the challenge, the redirect URI, one use per code) and signs
ID tokens with a real RSA key, so the relying party's checks run for real.
`login` plays the browser at the provider: it takes the authorize URL EITL
built and returns the callback EITL will receive. Claims can be changed, or the
whole token replaced, per sign-in, to forge what a test needs.
"""

import base64
import hashlib
import json
import secrets
from functools import cache
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import padding, rsa

ISSUER = "https://idp.test"
CLIENT_ID = "eitl"
SECRET = "client-secret-for-tests"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@cache
def rsa_key(name: str = "main"):
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def jwk(key, kid: str) -> dict:
    numbers = key.public_key().public_numbers()
    return {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
            "n": b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
            "e": b64(numbers.e.to_bytes(3, "big"))}


def compact(header: dict, claims: dict, sign) -> str:
    signed = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(claims).encode())}"
    return f"{signed}.{b64(sign(signed.encode()))}"


def rs256(key):
    return lambda data: key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def hs256(secret: bytes):
    def sign(data):
        mac = hmac.HMAC(secret, hashes.SHA256())
        mac.update(data)
        return mac.finalize()
    return sign


class FakeIdP:
    def __init__(self, clock, issuer: str = ISSUER):
        self.clock, self.issuer = clock, issuer
        self.key, self.kid = rsa_key(), "k1"
        self.codes: dict[str, dict] = {}
        self.authorizations: list[dict] = []  # the authorize parameters EITL sent
        self.issued: list[str] = []  # every code, ID token and access token, for the canary scan
        self.jwks_fetches = 0

    # -- the HttpClient seam -------------------------------------------------------

    def get_json(self, url: str) -> dict:
        if url == f"{self.issuer}/.well-known/openid-configuration":
            return {"issuer": self.issuer, "authorization_endpoint": f"{self.issuer}/authorize",
                    "token_endpoint": f"{self.issuer}/token", "jwks_uri": f"{self.issuer}/jwks"}
        if url == f"{self.issuer}/jwks":
            self.jwks_fetches += 1
            return {"keys": [jwk(self.key, self.kid)]}
        raise AssertionError(f"unexpected fetch {url}")

    def post_form(self, url: str, form: dict, *, auth) -> dict:
        assert url == f"{self.issuer}/token" and auth == (CLIENT_ID, SECRET)
        self.issued.append(form["code_verifier"])
        grant = self.codes.pop(form["code"], None)
        if grant is None or form["grant_type"] != "authorization_code" \
                or form["redirect_uri"] != grant["redirect_uri"] \
                or b64(hashlib.sha256(form["code_verifier"].encode()).digest()) != grant["challenge"]:
            return {"error": "invalid_grant"}
        token = grant["token"](grant["claims"]) if grant["token"] else self.sign(grant["claims"])
        access = "access-" + secrets.token_urlsafe(16)
        self.issued += [token, access]
        return {"id_token": token, "access_token": access, "token_type": "Bearer"}

    # -- the browser at the provider ---------------------------------------------------

    def sign(self, claims: dict, *, key=None, kid=None) -> str:
        return compact({"alg": "RS256", "kid": kid or self.kid, "typ": "JWT"}, claims, rs256(key or self.key))

    def login(self, authorize_url: str, *, sub: str, groups=("refunds-experts",), acr="phr",
              amr=("pwd", "hwk"), auth_time="now", claims=None, token=None) -> str:
        """Sign `sub` in; the callback path (with its query) the browser is sent to.
        `claims` overrides claims (None deletes one); `token` builds the whole token."""
        parts = urlsplit(authorize_url)
        assert f"{parts.scheme}://{parts.netloc}{parts.path}" == f"{self.issuer}/authorize"
        params = {k: v[0] for k, v in parse_qs(parts.query).items()}
        assert params["client_id"] == CLIENT_ID and params["response_type"] == "code"
        assert params["code_challenge_method"] == "S256" and "openid" in params["scope"].split()
        self.authorizations.append(params)
        now = int(self.clock())
        body = {"iss": self.issuer, "sub": sub, "aud": CLIENT_ID, "iat": now, "exp": now + 300,
                "nonce": params["nonce"], "auth_time": now if auth_time == "now" else auth_time,
                "acr": acr, "amr": list(amr) if amr is not None else None, "groups": list(groups)}
        body |= claims or {}
        body = {k: v for k, v in body.items() if v is not None}
        code = "code-" + secrets.token_urlsafe(16)
        self.issued.append(code)
        self.codes[code] = {"claims": body, "redirect_uri": params["redirect_uri"],
                            "challenge": params["code_challenge"], "token": token}
        return "/auth/callback?" + urlencode({"code": code, "state": params["state"]})
