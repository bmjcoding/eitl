"""Identity adapter: who is acting, and which roles they hold in a profile.

Production deployments plug in OIDC, SAML or directory groups. Comparisons that
matter (the two-person rule) use the resolved person, never the login name, so
one person with two logins or two roles is still one person.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Protocol

ROLES = frozenset({"expert", "expert_lead", "engineer", "platform"})
EXPERTS = frozenset({"expert", "expert_lead"})


class UnknownIdentity(Exception):
    pass


@dataclass(frozen=True)
class Identity:
    person: str
    roles: frozenset[str]  # roles in the profile that was asked about

    def has(self, *roles: str) -> bool:
        return bool(self.roles.intersection(roles))


class IdentityAdapter(Protocol):
    def resolve(self, principal: str, profile: str) -> Identity: ...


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
