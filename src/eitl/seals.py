"""Approval receipts: HMAC keys live in process configuration, never SQLite.

The finite, sorted UTF-8 JSON encoding includes the complete verified row and a
versioned domain. Authentication audit dates may be fractional, unlike evidence
content digests. This is an attributable service receipt, not a public signature.
"""

import hmac
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType

from .identity import audit_json
from .service_client import bounded_file

_DEVELOPMENT_KEY = b"eitl public development approval seal key; never production"
_DEVELOPMENT_ID = "development"


@dataclass(frozen=True)
class SealKeys:
    """One active signing key and all retained verification keys (at least 32 bytes).

    Keys are raw bytes. Key ids are public, stable names; never reuse an id for
    different bytes. The public development bytes are refused under every id.
    """
    active: str
    keys: dict[str, bytes] = field(repr=False)

    def __post_init__(self):
        keys = dict(self.keys)
        if (not keys or self.active not in keys or any(
                not isinstance(k, str) or not k
                or not isinstance(v, bytes) or len(v) < 32 or hmac.compare_digest(v, _DEVELOPMENT_KEY)
                for k, v in keys.items())):
            raise ValueError("seal keys need an active id and private keys of at least 32 bytes")
        object.__setattr__(self, "keys", MappingProxyType(keys))


@dataclass(frozen=True)
class _DevelopmentSeal:
    active: str = _DEVELOPMENT_ID
    keys: object = field(default_factory=lambda: MappingProxyType({_DEVELOPMENT_ID: _DEVELOPMENT_KEY}), repr=False)


# Must be named explicitly, alongside DEVELOPMENT_SIGNING and development=True.
DEVELOPMENT_SEAL = _DevelopmentSeal()


def payload(row: dict) -> bytes:
    """All meaning-bearing fields, including sequence, ids, profile and key id."""
    return audit_json({"domain": "run.blacksand.eitl.approval.v1",
                       "row": {k: v for k, v in row.items() if k != "seal"}}).encode("utf-8")


def mac(key: bytes, row: dict) -> str:
    return hmac.digest(key, payload(row), "sha256").hex()


def load(path, *, read=None) -> SealKeys:
    """File-delivered configuration: active = "id", [keys] id = "raw-key-file".

    Paths are relative to this TOML file. No key bytes or secret values appear in
    errors or repr. The caller delivers private key files; this never creates any.
    """
    path = Path(path)
    read = read or (lambda p, limit, *, private=False: bounded_file(p, limit))
    document = tomllib.loads(read(path, 65536).decode("utf-8"))
    if (set(document) != {"active", "keys"} or not isinstance(document["active"], str)
            or not isinstance(document["keys"], dict) or not all(
                isinstance(v, str) and v for v in document["keys"].values())):
        raise ValueError("seal configuration names an active key and key files")
    return SealKeys(document["active"], {k: read(path.parent / v, 4096, private=True)
                                         for k, v in document["keys"].items()})
