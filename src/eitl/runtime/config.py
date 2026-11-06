"""Trusted deployment facts, with one checked file-relative path convention.

No executable factory names, credentials, discovered endpoints or backend fallback.
"""

import ipaddress
import os
import re
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path

from eitl.remote_contract import Contract
from eitl.service_client import ServiceError, bounded_file, json_value
from eitl.web.config import ConfigError, load as load_web

SCHEMA = "run.blacksand.eitl.deployment/1"


def keys(value, required, optional=()):
    if (
        not isinstance(value, dict)
        or set(required) - value.keys()
        or value.keys() - set(required) - set(optional)
    ):
        raise ConfigError("invalid deployment fields")
    return value


def text(v):
    if not isinstance(v, str) or not v or len(v) > 1024 or any(ord(c) < 32 for c in v):
        raise ConfigError("invalid deployment value")
    return v


def _check_file(s, private):
    # Kubernetes projects Secret symlinks; validate the resolved regular file.
    if not stat.S_ISREG(s.st_mode) or s.st_mode & 0o022 or (private and s.st_mode & 0o007):
        raise ConfigError("deployment file permissions")
    if private and s.st_uid not in (0, os.getuid()):
        raise ConfigError("deployment file owner")


def file_path(base, value, *, private=False):
    p = (base / text(value)).absolute()
    _check_file(p.stat(), private)
    return p


def checked_file(path, limit, *, private=False):
    """Bounded read after validating the actual opened regular file descriptor."""
    return bounded_file(path, limit, validate=lambda s: _check_file(s, private))


def _shape(s, depth=0):
    if depth > 16 or not isinstance(s, list) or not s:
        raise ConfigError("invalid contract shape")
    tag = s[0]
    if tag == "bool" and len(s) == 1:
        return bool
    if tag == "int" and len(s) == 1:
        return int
    if tag in {"text", "pattern"} and len(s) == 2:
        if tag == "text" and type(s[1]) is int and 0 < s[1] <= 1048576:
            return tuple(s)
        if tag == "pattern" and isinstance(s[1], str) and len(s[1]) <= 512:
            re.compile(s[1])
            return tuple(s)
    if (
        tag == "enum"
        and len(s) == 2
        and isinstance(s[1], list)
        and s[1]
        and all(isinstance(x, str) for x in s[1])
    ):
        return (tag, tuple(s[1]))
    if tag == "nullable" and len(s) == 2:
        return (tag, _shape(s[1], depth + 1))
    if tag in {"list", "map"} and len(s) == (3 if tag == "list" else 4):
        if type(s[-1]) is not int or not 1 <= s[-1] <= 100000:
            raise ConfigError("invalid contract bound")
        return (tag, *(_shape(x, depth + 1) for x in s[1:-1]), s[-1])
    if tag == "object" and len(s) == 3 and all(isinstance(x, dict) for x in s[1:]):
        return (tag, *({text(k): _shape(v, depth + 1) for k, v in x.items()} for x in s[1:]))
    raise ConfigError("invalid contract shape")


def contract_document(c):
    """Operator exports public vocabulary; no target Python enters the image."""

    def shape(s):
        if s is bool:
            return ["bool"]
        if s is int:
            return ["int"]
        if isinstance(s, tuple):
            return [shape(x) for x in s]
        if isinstance(s, dict):
            return {k: shape(v) for k, v in s.items()}
        return s

    return {k: shape(getattr(c, k)) for k in Contract.__dataclass_fields__}


@dataclass(frozen=True)
class Deployment:
    path: Path
    register: Path
    web: object
    contract: Contract
    proxy: dict
    source: dict
    reader: str
    model: dict
    temporal: dict
    tls: dict
    coordinator: dict
    engineering_directory: Path


def engineers(path, profile, people):
    """Current operator-owned engineering roles; no sessions or expert capacity."""
    path = Path(path)
    document = json_value(bounded_file(file_path(path.parent, path.name), 65536))
    keys(document, ("profile", "engineers"))
    members = document["engineers"]
    if (
        document["profile"] != profile
        or not isinstance(members, list)
        or any(not isinstance(p, str) or p not in people for p in members)
        or len(set(members)) != len(members)
    ):
        raise ConfigError("invalid engineering directory")
    return frozenset(members)


def load(path):
    try:
        path = Path(path).absolute()
        raw = tomllib.loads(bounded_file(file_path(path.parent, path.name), 65536).decode())
        keys(
            raw,
            (
                "schema",
                "register",
                "web_file",
                "contract_file",
                "reader",
                "proxy",
                "source",
                "model",
                "temporal",
                "tls",
                "coordinator",
                "engineering_directory_file",
            ),
        )
        if raw["schema"] != SCHEMA:
            raise ConfigError("unsupported deployment schema")
        base = path.parent
        web = load_web(file_path(base, raw["web_file"]), read=checked_file)
        if (
            web.development
            or web.seals is None
            or not web.providers
            or any(p.proxy is None for p in web.providers.values())
        ):
            raise ConfigError("deployed sign-in and private seals required")
        # Nested web/people/seal files were consumed exactly once by checked_file.
        for p in web.providers.values():
            file_path(base, p.proxy.ca_file)
            file_path(base, p.proxy.capability_file, private=True)
        register = (base / text(raw["register"])).absolute()
        if not register.is_file() or register.is_symlink() or register.stat().st_mode & 0o077:
            raise ConfigError("operator-initialized private register required")
        parent = register.parent.stat()
        if parent.st_mode & 0o077 or parent.st_uid != os.getuid():
            raise ConfigError("private state directory required")
        sibling = Path(str(register) + ".web-logout.sqlite3")
        if not sibling.is_file() or sibling.is_symlink() or sibling.stat().st_mode & 0o077:
            raise ConfigError("operator-initialized logout store required")
        c = json_value(bounded_file(file_path(base, raw["contract_file"]), 65536))
        keys(c, Contract.__dataclass_fields__)
        for name in ("patch_paths", "artifact_paths"):
            if (
                not isinstance(c[name], list)
                or not c[name]
                or any(
                    not re.fullmatch(r"[A-Za-z0-9_./-]{1,256}", p) or ".." in p.split("/") for p in c[name]
                )
            ):
                raise ConfigError("invalid contract paths")
            c[name] = tuple(c[name])
        c["view"], c["full_case"], c["execution"] = (_shape(c[k]) for k in ("view", "full_case", "execution"))
        c["graded"] = {text(k): _shape(v) for k, v in c["graded"].items()}
        if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", c["profile"]):
            raise ConfigError("invalid profile")
        contract = Contract(**c)
        proxy = keys(raw["proxy"], ("origin", "dial_address", "ca_file", "capability_file", "service"))
        ipaddress.ip_address(proxy["dial_address"])
        proxy["ca_file"] = file_path(base, proxy["ca_file"])
        proxy["capability_file"] = file_path(base, proxy["capability_file"], private=True)
        if any(
            p.proxy.origin != proxy["origin"]
            or p.proxy.dial_address != proxy["dial_address"]
            or Path(p.proxy.ca_file) != proxy["ca_file"]
            or Path(p.proxy.capability_file) != proxy["capability_file"]
            or p.proxy.service != proxy["service"]
            for p in web.providers.values()
        ):
            raise ConfigError("RP must use the configured proxy")
        source = keys(raw["source"], ("backend", "repository"))
        if source["backend"] != "remote-reference":
            raise ConfigError("unsupported source backend")
        text(source["repository"])
        coordinator = keys(raw["coordinator"], ("backend",))
        if coordinator["backend"] != "remote-reference":
            raise ConfigError("unsupported deploy backend")
        reader = text(raw["reader"])
        if reader in web.people.values() or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", reader):
            raise ConfigError("automation must have a separate configured identity")
        directory = file_path(base, raw["engineering_directory_file"])
        engineers(directory, contract.profile, frozenset(web.people.values()))
        model = keys(
            raw["model"], ("backend", "assistant", "reviewer", "reviewer_prompt_file", "reviewer_version")
        )
        if model["backend"] != "responses-proxy":
            raise ConfigError("unsupported model backend")
        for k in ("assistant", "reviewer", "reviewer_version"):
            text(model[k])
        model["reviewer_prompt_file"] = file_path(base, model["reviewer_prompt_file"])
        temporal = keys(
            raw["temporal"],
            ("topology", "address", "server_name", "namespace", "ca_file", "cert_file", "key_file"),
        )
        if temporal["topology"] != "dedicated-postgresql-1.32.1" or temporal["namespace"] != "eitl":
            raise ConfigError("dedicated Temporal topology required")
        host, port = temporal["address"].rsplit(":", 1)
        ipaddress.ip_address(host.strip("[]"))
        if port != "7233" or not re.fullmatch(r"[a-z0-9.-]{1,253}", temporal["server_name"]):
            raise ConfigError("fixed numeric Temporal frontend required")
        for f in ("ca_file", "cert_file", "key_file"):
            temporal[f] = file_path(base, temporal[f], private=f == "key_file")
        tls = keys(raw["tls"], ("cert_file", "key_file", "ca_file", "port"))
        if type(tls["port"]) is not int or not 1024 <= tls["port"] <= 65535:
            raise ConfigError("invalid HTTPS port")
        for f in ("cert_file", "key_file", "ca_file"):
            tls[f] = file_path(base, tls[f], private=f == "key_file")
        return Deployment(
            path, register, web, contract, proxy, source, reader, model, temporal, tls, coordinator, directory
        )
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ServiceError):
        raise ConfigError("invalid deployment configuration") from None
