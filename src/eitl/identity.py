"""Identity adapter: who is acting, and which roles they hold in a profile.

Production deployments plug in OIDC, SAML or directory groups (eitl.web has the
OIDC one). Comparisons that matter (the two-person rule) use the resolved
person, never the login name, so one person with two logins or two roles is
still one person.

Roles come from the adapter, or, for an adapter that reports group names (sign-in
through an identity provider), from the role bindings the governed profile
declares (`access.roles`), at the profile version being acted on.

Signing. A register signs only under a signing policy. The default needs a sign-in
attestation for every signature and signed decision: issued by the service that
verified a fresh sign-in, for one session, one intent (`signing_intent`: the
command and its arguments), one profile, until it expires; the register consumes it
once, resolves its `(iss, sub)` to the acting person, checks the profile's required
level, and keeps only its audit claims. `DEVELOPMENT_SIGNING` is the one exception,
named so it is never the default: signatures without sign-in, for local tools and
tests, recorded as such.
"""

import json
import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Protocol

from .canonical import digest

ROLES = frozenset({"expert", "expert_lead", "engineer", "platform"})
EXPERTS = frozenset({"expert", "expert_lead"})


class UnknownIdentity(Exception):
    pass


@dataclass(frozen=True)
class Identity:
    person: str
    roles: frozenset[str]  # roles in the profile that was asked about
    # An adapter with sign-in: the group names the principal holds (the register then
    # takes roles from the profile's bindings), the sign-in session, and the
    # attestation this request signs with, if it signs.
    groups: frozenset[str] | None = None
    session: str | None = None
    attestation: str | None = None
    profile: Mapping | None = None  # set by the register: the profile version resolved against

    def has(self, *roles: str) -> bool:
        return bool(self.roles.intersection(roles))


class IdentityAdapter(Protocol):
    def resolve(self, principal: str, profile: str) -> Identity: ...


def roles_from(access: Mapping | None, groups: Iterable[str]) -> frozenset[str]:
    """The roles a profile's bindings give these group names."""
    held = set(groups)
    return frozenset(role for role, names in ((access or {}).get("roles") or {}).items() if held & set(names))


def signing_intent(command: str, arguments: Mapping) -> str:
    """What a signature signs: the command and every argument but actor and request id."""
    return digest({"command": command, "arguments": dict(arguments)})


class SigningPolicy(Protocol):
    def consume(self, attestation: str) -> Mapping | None:
        """The attestation, once, while it hasn't expired; None otherwise. Its keys:
        id, session, intent, profile (the version signed under: {name, version}),
        iss, sub, auth_time, acr, amr, levels, translation."""


@dataclass(frozen=True)
class DevelopmentSigning:
    """Signatures without sign-in: local tools and tests only."""
    name: str = "development"


DEVELOPMENT_SIGNING = DevelopmentSigning()
AUDIT = ("id", "session", "iss", "sub", "auth_time", "acr", "amr", "levels", "translation")


def audit_json(claims: Mapping) -> str:
    """The audit record as stored: exact claims, finite JSON numbers only."""
    for v in claims.values():
        if isinstance(v, float) and not math.isfinite(v):
            raise ValueError("a non-finite number")
    return json.dumps(dict(claims), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


class LocalIdentities:
    """Development adapter backed by in-memory mappings.

    roles: {person: {profile: [role, ...]}}
    aliases: {principal: person}; every person is also its own principal.
    """

    def __init__(
        self,
        roles: Mapping[str, Mapping[str, Iterable[str]]],
        aliases: Mapping[str, str] | None = None,
    ):
        self._roles = {
            person: {profile: frozenset(granted) for profile, granted in profiles.items()}
            for person, profiles in roles.items()
        }
        for profiles in self._roles.values():
            for granted in profiles.values():
                if not granted <= ROLES:
                    raise ValueError(f"unknown roles: {sorted(granted - ROLES)}")
        self._aliases = dict(aliases or {})
        for person in self._aliases.values():
            if person not in self._roles:
                raise ValueError(f"alias for unknown person {person}")

    def resolve(self, principal: str, profile: str) -> Identity:
        person = self._aliases.get(principal, principal)
        if person not in self._roles:
            raise UnknownIdentity(principal)
        return Identity(person, self._roles[person].get(profile, frozenset()))
