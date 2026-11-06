"""Resource JWT rules, separate from RP ID token/nonce validation."""

import base64
import math
import time
from dataclasses import dataclass, field

from ..service_client import ServiceError, json_value
from ..web.oidc import OidcError, verify_signature


class Unauthorized(Exception):
    def __init__(self):
        super().__init__("unauthorized")


@dataclass(frozen=True)
class ResourceAuthority:
    issuer: str
    audience: str
    principal: str
    scopes: frozenset[str]
    keys: list[dict] = field(repr=False)
    algorithms: frozenset[str] = frozenset({"RS256", "ES256"})
    max_lifetime_s: int = 900

    def verify(self, authorization):
        try:
            if not isinstance(authorization, str) or not authorization.startswith("Bearer ") or len(authorization) > 16384:
                raise Unauthorized()
            token = authorization[7:]
            head = token.split(".")[0]
            h = json_value(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))
            if (not isinstance(h, dict) or set(h) - {"alg", "kid", "typ"} or h.get("typ") != "at+jwt"
                    or h.get("alg") not in self.algorithms or not isinstance(h.get("kid"), str)):
                raise Unauthorized()
            claims = verify_signature(token, self.keys)
            now = time.time()
            if (claims.get("iss") != self.issuer or claims.get("aud") != self.audience
                    or claims.get("sub") != self.principal or "nonce" in claims
                    or any(type(claims.get(k)) not in (int, float) or not math.isfinite(claims[k])
                           for k in ("iat", "exp"))
                    or not claims["iat"] <= now < claims["exp"] <= claims["iat"] + self.max_lifetime_s
                    or ("nbf" in claims and (type(claims["nbf"]) not in (int, float)
                        or not math.isfinite(claims["nbf"]) or claims["nbf"] > now))
                    or not isinstance(claims.get("scope"), str)
                    or not self.scopes <= set(claims["scope"].split())):
                raise Unauthorized()
            for field in ("actors", "cases"):
                if field in claims and (not isinstance(claims[field], list)
                        or not all(isinstance(v, str) for v in claims[field]) or len(claims[field]) > 10000):
                    raise Unauthorized()
            return claims
        except (ValueError, TypeError, KeyError, OidcError, ServiceError, UnicodeError, AttributeError):
            raise Unauthorized() from None
