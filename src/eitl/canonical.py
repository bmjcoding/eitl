"""Canonical JSON and content digests.

Everything that gets signed or referenced by id is hashed through here, so two
parties that hold the same content always compute the same id.
"""

import hashlib
import json

PREFIX = "sha256:"


def _check(value, path="$"):
    # Floats are refused: their text form is not canonical across languages,
    # and nothing that gets signed needs one (money is in integer cents).
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            _check(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"{path}: object keys must be strings")
            _check(item, f"{path}.{key}")
        return
    raise TypeError(f"{path}: {type(value).__name__} is not canonical JSON")


def canonical_json(value) -> bytes:
    """Sorted keys, no insignificant whitespace, UTF-8."""
    _check(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def digest_bytes(data: bytes) -> str:
    return PREFIX + hashlib.sha256(data).hexdigest()


def digest(value) -> str:
    """sha256 of the canonical JSON of value, as 'sha256:<hex>'."""
    return digest_bytes(canonical_json(value))


def is_digest(value) -> bool:
    if not isinstance(value, str) or not value.startswith(PREFIX):
        return False
    hexpart = value[len(PREFIX):]
    return len(hexpart) == 64 and all(c in "0123456789abcdef" for c in hexpart)
