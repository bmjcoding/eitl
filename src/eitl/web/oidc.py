"""OpenID Connect for EITL, the relying party: authorization code with PKCE,
EITL a confidential client, and ID tokens checked here.

An ID token is accepted only when all of these hold:
- it is a compact JWS whose `alg` is RS256 or ES256 (never `none`, never an
  HMAC: a public key is not a shared secret), signed by exactly one key in the
  provider's published key set with that `kid`, of the matching key type, and
  not marked for another use, operation or algorithm;
- `iss` is the configured issuer exactly; `aud` holds the client id and nothing
  but audiences the provider's configuration trusts, and when it holds several, or
  `azp` is present, `azp` is the client id (OIDC Core 3.1.3.7);
- `exp` is in the future and `iat` (required) and `nbf` (if present) are not, all
  finite numbers within a small leeway (JSON's NaN and Infinity never parse);
- `nonce` is the one this flow sent, and `sub` is a non-empty string.

The key set is fetched through the provider's discovery document and kept for an
hour at most (by a monotonic clock); an expired set is dropped, never used. When a
token doesn't verify against the set held (a new kid, a kid reused for a new key,
an expired set), the set is fetched again, at most once a minute, and the token
checked once more. All HTTP goes through `HttpClient`, so tests use a local fake
provider and nothing here needs the network. No token, code or verifier is
ever logged or kept beyond the flow that uses it.
"""

import base64
import hashlib
import hmac
import json
import math
import secrets
import ssl
import ipaddress
import time
import urllib.request
from typing import Protocol
from urllib.parse import urlencode, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from ..io_work import invoke
from .config import Level, Provider

LEEWAY = 30  # seconds of clock difference tolerated on exp, iat and nbf
KEYS_REFRESH = 60  # at most one extra key-set fetch a minute (an unknown kid, a failed signature)
KEYS_TTL = 3600  # a fetched key set is used for an hour at most
MAX_RESPONSE = 1024 * 1024
ALGORITHMS = {"RS256": "RSA", "ES256": "EC"}


class OidcError(Exception):
    """Sign-in failed. The message is a fixed phrase, never token contents."""


class HttpClient(Protocol):
    def get_json(self, url: str) -> dict: ...
    def post_form(self, url: str, form: dict, *, auth: tuple[str, str]) -> dict: ...


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect could lead anywhere, plain http included: it fails instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class UrllibClient:
    """HTTPS only, the system's trust store, no redirects, a timeout and a size
    cap. A failure is reported by status alone; bodies may hold tokens and are
    never echoed."""

    def __init__(self, timeout: float = 10.0, *, dial_addresses=None, ca_file=None):
        if not 0 < timeout <= 120:
            raise ValueError("invalid OIDC timeout")
        self.timeout = timeout
        self.dial_addresses = dict(dial_addresses or {})
        for address in self.dial_addresses.values():
            ipaddress.ip_address(address)
        self._tls = ssl.create_default_context(cafile=ca_file)
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirects(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))

    def _fetch(self, request) -> dict:
        if urlsplit(request.full_url).scheme != "https":
            raise OidcError("the provider is reached over https only")
        from ..io_work import limits
        from ..service_client import ServiceClient, ServiceError, _Deadline
        p = urlsplit(request.full_url)
        # Production uses ProxyRPClient. A direct embedded adapter needs a
        # configured numeric address: no unbounded resolver on request workers.
        address = self.dial_addresses.get(p.hostname, p.hostname)
        try:
            ipaddress.ip_address(address)
        except ValueError:
            raise OidcError("a direct provider needs a configured numeric address") from None
        transport = object.__new__(ServiceClient)
        transport.dial_address, transport.port = address, p.port or 443
        transport.hostname, transport.authority = p.hostname, p.netloc
        transport._tls, transport.max_bytes = self._tls, MAX_RESPONSE
        seconds, cancelled = limits(self.timeout)
        path = p.path + ("?" + p.query if p.query else "")
        try:
            status, answer = transport.request_json(request.get_method(), path, request.data or b"",
                dict(request.header_items()), _Deadline(time.monotonic() + seconds, cancelled))
        except ServiceError:
            raise OidcError("the provider could not be reached") from None
        if status != 200:
            raise OidcError(f"the provider answered {status}")
        if not isinstance(answer, dict):
            raise OidcError("not a JSON object")
        return answer

    def get_json(self, url):
        return self._fetch(urllib.request.Request(url, headers={"Accept": "application/json"}))

    def post_form(self, url, form, *, auth):
        basic = base64.b64encode(f"{_form(auth[0])}:{_form(auth[1])}".encode()).decode()
        return self._fetch(urllib.request.Request(url, data=urlencode(form).encode(), method="POST", headers={
            "Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": f"Basic {basic}"}))


def _form(value: str) -> str:
    """client_secret_basic encodes id and secret as form values first (RFC 6749 2.3.1)."""
    return urlencode({"": value})[1:]


def _unique(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise OidcError("a JSON member is repeated")
        out[k] = v
    return out


def _constant(name):
    raise ValueError(name)


def _json(raw: bytes) -> dict:
    try:
        value = json.loads(raw, object_pairs_hook=_unique, parse_constant=_constant)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise OidcError("not JSON") from None
    if not isinstance(value, dict):
        raise OidcError("not a JSON object")
    return value


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    """Lenient on purpose: the signature covers the encoded text, not what it decodes to."""
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (TypeError, ValueError):  # binascii.Error is a ValueError
        raise OidcError("malformed token") from None


def pkce() -> tuple[str, str]:
    """A PKCE verifier and its S256 challenge."""
    verifier = secrets.token_urlsafe(48)
    return verifier, b64url(hashlib.sha256(verifier.encode()).digest())


def _public_key(jwk: dict, alg: str):
    try:
        if alg == "RS256":
            if len(jwk["n"]) > 1400 or len(jwk["e"]) > 8:
                raise OidcError("the provider's key is too large")
            n, e = (int.from_bytes(_unb64(jwk[k]), "big") for k in ("n", "e"))
            key = rsa.RSAPublicNumbers(e, n).public_key()
            if key.key_size < 2048:
                raise OidcError("the provider's key is too small")
            return key
        if jwk.get("crv") != "P-256":
            raise OidcError("unsupported curve")
        x, y = (int.from_bytes(_unb64(jwk[k]), "big") for k in ("x", "y"))
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    except (KeyError, TypeError, ValueError):
        raise OidcError("the provider published an unusable key") from None


def verify_signature(token: str, keys: list[dict]) -> dict:
    """The verified claims of a compact JWS, against a published key set."""
    if not isinstance(token, str) or len(token) > 16384 or token.count(".") != 2:
        raise OidcError("malformed token")
    head, body, sig = token.split(".")
    header = _json(_unb64(head))
    alg, kid = header.get("alg"), header.get("kid")
    if not isinstance(alg, str) or alg not in ALGORITHMS or "crit" in header:
        raise OidcError("token algorithm not accepted")
    matching = [k for k in keys if isinstance(k, dict) and k.get("kid") == kid
                and k.get("kty") == ALGORITHMS[alg] and k.get("use", "sig") == "sig" and k.get("alg", alg) == alg
                and _verifies(k.get("key_ops", ["verify"]))]
    if len(matching) != 1:
        raise OidcError("no single published key for this token")
    key, signed, signature = _public_key(matching[0], alg), f"{head}.{body}".encode(), _unb64(sig)
    try:
        if alg == "RS256":
            key.verify(signature, signed, padding.PKCS1v15(), hashes.SHA256())
        else:  # a JWS ECDSA signature is r and s, 32 bytes each
            if len(signature) != 64:
                raise OidcError("malformed signature")
            r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
            key.verify(encode_dss_signature(r, s), signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise OidcError("token signature not valid") from None
    return _json(_unb64(body))


def _verifies(ops) -> bool:
    """A JWK's key_ops, when published, must allow verification (RFC 7517 4.3)."""
    return isinstance(ops, list) and all(isinstance(o, str) for o in ops) and "verify" in ops


def numeric_date(value) -> bool:
    """A JSON NumericDate: a finite number, never a boolean."""
    return type(value) in (int, float) and math.isfinite(value)


def check_claims(claims: dict, *, issuer: str, client_id: str, nonce: str, now: float,
                 trusted: frozenset[str] = frozenset()) -> dict:
    """The ID token rules of OIDC Core 3.1.3.7 that apply to a code flow."""
    if claims.get("iss") != issuer:
        raise OidcError("token issuer not accepted")
    aud = claims.get("aud")
    audiences = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
    if (client_id not in audiences or not all(isinstance(a, str) and (a == client_id or a in trusted)
                                              for a in audiences)
            or ((len(audiences) > 1 or "azp" in claims) and claims.get("azp") != client_id)):
        raise OidcError("token audience not accepted")
    times = {k: claims.get(k) for k in ("exp", "iat", "nbf")}
    if not (numeric_date(times["exp"]) and numeric_date(times["iat"])
            and (times["nbf"] is None or numeric_date(times["nbf"]))):
        raise OidcError("token times missing or not numbers")
    if times["exp"] <= now - LEEWAY or times["iat"] > now + LEEWAY or (
            times["nbf"] is not None and times["nbf"] > now + LEEWAY):
        raise OidcError("token expired or not yet valid")
    if not isinstance(claims.get("nonce"), str) or not hmac.compare_digest(claims["nonce"], nonce):
        raise OidcError("token nonce not this sign-in's")
    if "events" in claims:
        raise OidcError("not an ID token")
    if "sid" in claims and not identifier(claims["sid"]):
        raise OidcError("token session missing")
    if not identifier(claims.get("sub")):
        raise OidcError("token subject missing")
    return claims


LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout"


def identifier(value):
    if not isinstance(value, str) or not 0 < len(value) <= 256 or any(ord(c) < 32 for c in value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def check_logout(claims, *, issuer, client_id, now):
    if claims.get("iss") != issuer or claims.get("aud") not in (client_id, [client_id]):
        raise OidcError("logout issuer or audience not accepted")
    if (not numeric_date(claims.get("iat")) or not numeric_date(claims.get("exp"))
            or not now - 300 <= claims["iat"] <= now + LEEWAY
            or not now - LEEWAY < claims["exp"] <= claims["iat"] + 300
            or claims["exp"] <= claims["iat"]
            or ("nbf" in claims and (not numeric_date(claims["nbf"]) or claims["nbf"] > now + LEEWAY))):
        raise OidcError("logout times not accepted")
    if (not identifier(claims.get("jti")) or "nonce" in claims
            or claims.get("events") != {LOGOUT_EVENT: {}}
            or not ("sub" in claims or "sid" in claims)
            or any(not identifier(claims[k]) for k in ("sub", "sid") if k in claims)
            or any(k in claims for k in ("scope", "token_use", "auth_time", "acr", "amr", "azp"))):
        raise OidcError("not a logout token")
    return claims


class Client:
    """One identity provider, as EITL's relying party."""

    def __init__(self, provider: Provider, http: HttpClient, clock, monotonic=time.monotonic):
        self.provider, self.http, self.clock, self.monotonic = provider, http, clock, monotonic
        self._metadata, self._keys, self._fetched = None, [], None
        self._failed_refresh = None

    def metadata(self) -> dict:
        if self._metadata is None:
            found = invoke(self.http, "get_json", (self.provider.issuer.rstrip("/") + "/.well-known/openid-configuration",), share=True)
            if found.get("issuer") != self.provider.issuer:
                raise OidcError("the discovery document names another issuer")
            for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                if not isinstance(found.get(k), str) or urlsplit(found[k]).scheme != "https":
                    raise OidcError("the discovery document is incomplete")
            self._metadata = found
        return self._metadata

    def authorize_url(self, *, redirect_uri: str, state: str, nonce: str, challenge: str,
                      step_up: bool = False, level: Level | None = None) -> str:
        params = {"response_type": "code", "client_id": self.provider.client_id, "redirect_uri": redirect_uri,
                  "scope": "openid", "state": state, "nonce": nonce, "code_challenge": challenge,
                  "code_challenge_method": "S256"}
        if step_up:  # sign in again, now, at the level a signature needs
            params |= {"prompt": "login", "max_age": "0"}
            if level is not None and level.acr:
                params["acr_values"] = " ".join(sorted(level.acr))
        endpoint = self.metadata()["authorization_endpoint"]
        return endpoint + ("&" if urlsplit(endpoint).query else "?") + urlencode(params)

    def _key_set(self, *, again: bool = False) -> list[dict]:
        """The published keys: fetched first, and again (at most once a minute)
        when a token didn't verify. An expired set is dropped."""
        now = self.monotonic()
        age = None if self._fetched is None else now - self._fetched
        if age is not None and age >= KEYS_TTL:
            self._keys = []  # never used, even if the next fetch fails
        if age is None or (again and age >= KEYS_REFRESH):
            if self._failed_refresh is not None and now - self._failed_refresh < KEYS_REFRESH:
                raise OidcError("key refresh unavailable")
            try:
                found = invoke(self.http, "get_json", (self.metadata()["jwks_uri"],), share=True).get("keys")
            except Exception:
                self._failed_refresh = now
                raise
            if not isinstance(found, list) or len(found) > 128:
                raise OidcError("key set not accepted")
            self._keys, self._fetched, self._failed_refresh = found, now, None
        return self._keys

    def logout(self, token):
        if not isinstance(token, str) or len(token) > 16384 or token.count(".") != 2:
            raise OidcError("malformed token")
        header = _json(_unb64(token.split(".")[0]))
        if header.get("typ") not in (None, "JWT", "logout+jwt"):
            raise OidcError("not a logout token")
        try:
            claims = verify_signature(token, self._key_set())
        except OidcError:
            claims = verify_signature(token, self._key_set(again=True))
        return check_logout(claims, issuer=self.provider.issuer, client_id=self.provider.client_id, now=self.clock())

    def exchange(self, code: str, *, redirect_uri: str, verifier: str, nonce: str) -> dict:
        """Redeem the code with the verifier and the client's secret; the verified
        ID token's claims. Only the ID token is used."""
        answer = invoke(self.http, "post_form", (self.metadata()["token_endpoint"], {
            "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
            "code_verifier": verifier}, ), {"auth": (self.provider.client_id, self.provider.client_secret)})
        token = answer.get("id_token")
        if not isinstance(token, str):
            raise OidcError("the provider returned no ID token")
        if len(token) > 16384 or token.count(".") != 2 or _json(_unb64(token.split(".")[0])).get("typ") not in (None, "JWT"):
            raise OidcError("not an ID token")
        try:
            claims = verify_signature(token, self._key_set())
        except OidcError:  # once more, with the keys fetched again if the throttle allows
            claims = verify_signature(token, self._key_set(again=True))
        return check_claims(claims, issuer=self.provider.issuer, client_id=self.provider.client_id,
                            nonce=nonce, now=self.clock(), trusted=self.provider.audiences)


class ProxyRPClient:
    """Fixed RP exchange through the shared service client. No confidential secret
    is accepted. Discovery is checked against trusted mappings before use."""

    def __init__(self, provider, *, redirect_uri, client=None):
        from ..service_client import Operation, ServiceClient
        self.provider, self.redirect_uri = provider, redirect_uri
        p = provider.proxy
        if p is None or provider.client_secret is not None:
            raise OidcError("proxy RP configuration required")
        self.client = client or ServiceClient(origin=p.origin, dial_address=p.dial_address, ca_file=p.ca_file,
            capability_file=p.capability_file, service=p.service, operations={
                "rp.discovery": Operation("GET", p.discovery_path), "rp.jwks": Operation("GET", p.jwks_path),
                "rp.exchange": Operation("POST", p.exchange_path)}, timeout_s=10)

    def _call(self, name, body=None):
        from ..service_client import ServiceError
        try:
            status, answer = self.client.call(name, body)
            if status != 200 or not isinstance(answer, dict):
                raise OidcError("provider unavailable")
            return answer
        except ServiceError:
            raise OidcError("provider unavailable") from None

    def get_json(self, url):
        p = self.provider.proxy
        if url == self.provider.issuer.rstrip("/") + "/.well-known/openid-configuration":
            found = self._call("rp.discovery")
            expected = {"issuer": self.provider.issuer, "authorization_endpoint": p.authorization_endpoint,
                        "token_endpoint": p.token_endpoint, "jwks_uri": p.jwks_uri}
            if any(found.get(k) != v for k, v in expected.items()):
                raise OidcError("provider metadata not configured")
            return found
        if url == p.jwks_uri:
            return self._call("rp.jwks")
        raise OidcError("provider operation not configured")

    def post_form(self, url, form, *, auth):
        if (url != self.provider.proxy.token_endpoint or auth != (self.provider.client_id, None)
                or set(form) != {"grant_type", "code", "redirect_uri", "code_verifier"}
                or form["grant_type"] != "authorization_code" or form["redirect_uri"] != self.redirect_uri):
            raise OidcError("provider operation not configured")
        answer = self._call("rp.exchange", {"code": form["code"], "code_verifier": form["code_verifier"]})
        if set(answer) != {"id_token"} or not isinstance(answer["id_token"], str):
            raise OidcError("provider returned no ID token")
        return answer
