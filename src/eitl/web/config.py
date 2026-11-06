"""The web service's configuration: identity providers, how each translates its
claims into EITL's terms, and the governed table that maps provider principals
to people. Which groups grant which role, and the level a signature needs, are not
here: the governed profile declares them (`access` in `profile.toml`), per version.

Two files, both reviewed like code and read once at start:

- the service file (`web.toml`): the public origin and each identity provider:
  issuer, client, its groups claim and (optionally) which claim value stands for
  each group name profiles use, the `acr`/`amr` values that meet each EITL level,
  and any audience trusted besides EITL's own. Each provider's translation has an
  identity (a digest), kept in every signature's audit record;
- the people file it names: one row per provisioned principal, `(issuer,
  subject) -> person`. Rows are added by the people who govern access, never by
  sign-in, and never derived from an email address. A principal with no row can
  view what its groups allow and sign nothing.

Everything is checked strictly: unknown keys, an empty level, and a principal
listed twice or under an unknown issuer all refuse.
"""

import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from ..canonical import digest
from ..seals import SealKeys, load as load_seals


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Level:
    """An EITL sign-in level as one provider expresses it: the token's `acr` is
    one of `acr` (when listed) and its `amr` holds every method in `amr` (when
    listed). A level lists at least one."""
    acr: frozenset[str] = frozenset()
    amr: frozenset[str] = frozenset()

    def met(self, acr, amr) -> bool:
        if self.acr and not (isinstance(acr, str) and acr in self.acr):
            return False
        if self.amr and not (isinstance(amr, list) and self.amr <= {m for m in amr if isinstance(m, str)}):
            return False
        return True


@dataclass(frozen=True)
class ProxyRP:
    origin: str
    dial_address: str
    ca_file: str
    capability_file: str
    service: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    discovery_path: str
    jwks_path: str
    exchange_path: str


@dataclass(frozen=True)
class Provider:
    name: str
    issuer: str
    client_id: str
    client_secret: str | None = field(repr=False)
    groups_claim: str
    levels: dict[str, Level]
    groups: dict[str, str] | None = None  # group name profiles use -> this provider's claim value
    audiences: frozenset[str] = frozenset()  # audiences trusted besides EITL's client id

    proxy: ProxyRP | None = None

    def group_names(self, claim) -> frozenset[str]:
        """The group names a token's groups claim holds, in the profiles' terms."""
        values = {v for v in claim if isinstance(v, str)} if isinstance(claim, list) else set()
        if self.groups is None:
            return frozenset(values)
        return frozenset(name for name, value in self.groups.items() if value in values)

    def levels_met(self, acr, amr) -> list[str]:
        return sorted(name for name, level in self.levels.items() if level.met(acr, amr))

    @property
    def translation(self) -> str:
        """The identity of this provider's translation, for the audit record."""
        return digest({"issuer": self.issuer, "groups_claim": self.groups_claim, "groups": self.groups,
                       "levels": {k: {"acr": sorted(v.acr), "amr": sorted(v.amr)} for k, v in self.levels.items()}})


@dataclass(frozen=True)
class Config:
    public_origin: str
    providers: dict[str, Provider]
    people: dict[tuple[str, str], str]  # (issuer, subject) -> person
    development: bool = False  # allows explicit development signing and seals
    seals: SealKeys | None = field(default=None, repr=False)

    @property
    def redirect_uri(self) -> str:
        return self.public_origin + "/auth/callback"

    def person(self, issuer: str, subject: str) -> str | None:
        return self.people.get((issuer, subject))


def _keys(table, required, optional=(), where="") -> dict:
    if not isinstance(table, dict):
        raise ConfigError(f"{where or 'the file'} must be a table")
    if missing := set(required) - set(table):
        raise ConfigError(f"{where}: missing {', '.join(sorted(missing))}")
    if extra := set(table) - set(required) - set(optional):
        raise ConfigError(f"{where}: unknown {', '.join(sorted(extra))}")
    return table


def _strings(value, where) -> frozenset[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise ConfigError(f"{where} must be a list of names")
    return frozenset(value)


def _https(url, where) -> str:
    parts = urlsplit(url) if isinstance(url, str) else None
    if not parts or parts.scheme != "https" or not parts.hostname or parts.query or parts.fragment:
        raise ConfigError(f"{where} must be an https URL")
    return url


def parse(service: dict, people: dict, *, secrets: dict[str, str], seals: SealKeys | None = None) -> Config:
    """Build the configuration from the two parsed files; `secrets` holds each
    provider's client secret by provider name."""
    _keys(service, ("public_origin", "providers", "people"), ("development", "seal_keys_file"))
    if not isinstance(service.get("development", False), bool):
        raise ConfigError("development is true or false")
    origin = _https(service["public_origin"], "public_origin")
    if urlsplit(origin).path not in ("",):
        raise ConfigError("public_origin is an origin: scheme, host and port only")
    providers = {}
    for name, p in service["providers"].items():
        _keys(p, ("issuer", "client_id", "levels"), ("client_secret_file", "proxy", "groups_claim", "groups", "audiences"),
              f"providers.{name}")
        levels = {}
        for level, spec in p["levels"].items():
            _keys(spec, (), ("acr", "amr"), f"providers.{name}.levels.{level}")
            built = Level(_strings(spec.get("acr", []), "acr"), _strings(spec.get("amr", []), "amr"))
            if not (built.acr or built.amr):
                raise ConfigError(f"providers.{name}.levels.{level} lists acr or amr values")
            levels[level] = built
        proxy = None
        if ("proxy" in p) == ("client_secret_file" in p):
            raise ConfigError("select proxy or explicit local client-secret transport")
        if "proxy" in p:
            from ..service_client import Operation
            import ipaddress
            fields = tuple(ProxyRP.__dataclass_fields__)
            _keys(p["proxy"], fields, where="proxy")
            if not all(isinstance(v, str) and v for v in p["proxy"].values()):
                raise ConfigError("invalid proxy RP configuration")
            proxy = ProxyRP(**p["proxy"])
            try:
                ipaddress.ip_address(proxy.dial_address)
                for path in (proxy.discovery_path, proxy.jwks_path, proxy.exchange_path):
                    Operation("POST", path)
                for url in (proxy.origin, proxy.authorization_endpoint, proxy.token_endpoint, proxy.jwks_uri):
                    _https(url, "proxy")
            except ValueError:
                raise ConfigError("invalid proxy RP configuration") from None
            if name in secrets:
                raise ConfigError("proxy RP has no client secret")
        elif name not in secrets:
            raise ConfigError(f"providers.{name}: no client secret")
        groups = p.get("groups")
        if groups is not None and not (isinstance(groups, dict) and all(
                isinstance(k, str) and k and isinstance(v, str) and v for k, v in groups.items())):
            raise ConfigError(f"providers.{name}.groups maps group names to claim values")
        providers[name] = Provider(name, _https(p["issuer"], f"providers.{name}.issuer"), p["client_id"],
                                   secrets.get(name), p.get("groups_claim", "groups"), levels, groups,
                                   _strings(p.get("audiences", []), f"providers.{name}.audiences"), proxy)
    if len({p.issuer for p in providers.values()}) != len(providers):
        raise ConfigError("each provider has its own issuer")
    issuers = {p.issuer for p in providers.values()}
    table = {}
    _keys(people, ("principal",), (), "people")
    for row in people["principal"]:
        _keys(row, ("issuer", "subject", "person"), (), "a principal")
        if row["issuer"] not in issuers:
            raise ConfigError("a principal names an issuer that isn't a configured provider")
        if not all(isinstance(row[k], str) and row[k] for k in ("subject", "person")):
            raise ConfigError("a principal has a subject and a person")
        key = (row["issuer"], row["subject"])
        if key in table:
            raise ConfigError("a principal is listed twice")
        table[key] = row["person"]
    return Config(origin, providers, table, service.get("development", False), seals)


def load(path, *, read=None) -> Config:
    """Read the service file, the people file it names and each client secret
    file (paths relative to the service file)."""
    path = Path(path)
    from ..service_client import bounded_file
    read = read or (lambda p, limit, *, private=False: bounded_file(p, limit))
    service = tomllib.loads(read(path, 65536).decode("utf-8"))
    if not isinstance(service.get("providers"), dict) or not isinstance(service.get("people"), str):
        raise ConfigError("the service file names its providers and its people file")
    secrets = {}
    for name, p in service["providers"].items():
        if "proxy" in p:
            for field in ("ca_file", "capability_file"):
                if field in p["proxy"]:
                    p["proxy"][field] = str(path.parent / p["proxy"][field])
            continue
        secret = read(path.parent / str(p.get("client_secret_file", "")), 4096, private=True).decode("utf-8").strip()
        if not secret:
            raise ConfigError(f"providers.{name}: the client secret file is empty")
        secrets[name] = secret
    people = tomllib.loads(read(path.parent / service["people"], 65536).decode("utf-8"))
    seals = load_seals(path.parent / service["seal_keys_file"], read=read) if "seal_keys_file" in service else None
    return parse(service, people, secrets=secrets, seals=seals)
