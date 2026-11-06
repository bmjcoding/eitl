"""Profiles, the ruling schema, and approval subject manifests.

A ruling's content is what its author writes; the register adds id, version,
profile, author, state, history and approvals. Content is checked twice:
shape on every write (types, no unknown fields), readiness before it can leave
draft (every required field present, patches inside the profile allowlist).
"""

import fnmatch
import re
from dataclasses import dataclass

from .canonical import digest, is_digest

PATCH_KINDS = frozenset({"rules", "prompt", "code", "grader", "mapping", "narrative"})
# What a triage route can call for. Only a ruling carries patches.
ARTIFACTS = ("ruling", "answer_key_correction", "engineering_ticket", "tolerance")
_SLUG = r"[a-z][a-z0-9_-]{0,62}"


@dataclass(frozen=True)
class Profile:
    name: str
    version: int
    scope_dimensions: tuple[str, ...]
    patch_allowlist: tuple[str, ...]  # path patterns, one glob per path segment
    invariants: tuple[str, ...] = ()  # named tests every check must pass
    evaluation: dict | None = None  # the evaluation policy (eitl.evidence.Policy)
    triage: dict | None = None  # sessions: fields, verdict and cause vocabulary, routing
    access: dict | None = None  # sign-in: role -> group names, and the level a signature needs
    # Paths an engineering patch (a model swap, a dependency bump, a refactor) may
    # change. Never the experts' allowlist: rules and prompts change only by ruling.
    engineering_allowlist: tuple[str, ...] = ()

    def __post_init__(self):
        if not re.fullmatch(_SLUG, self.name):
            raise ValueError("profile name must be a short lowercase slug")
        if not isinstance(self.version, int) or self.version < 1:
            raise ValueError("profile version must be a positive integer")
        if self.triage is not None and (errors := triage_errors(self.triage)):
            raise ValueError("triage: " + "; ".join(errors))
        if self.access is not None and (errors := access_errors(self.access)):
            raise ValueError("access: " + "; ".join(errors))
        if not all(_safe_path(p) for p in self.engineering_allowlist):
            raise ValueError("engineering_allowlist holds relative path patterns")

    @property
    def ref(self) -> dict:
        return {"name": self.name, "version": self.version}

    def document(self) -> dict:
        doc = {
            **self.ref,
            "scope_dimensions": list(self.scope_dimensions),
            "patch_allowlist": list(self.patch_allowlist),
        }
        if self.invariants:
            doc["invariants"] = list(self.invariants)
        if self.evaluation is not None:
            doc["evaluation"] = self.evaluation
        if self.triage is not None:
            doc["triage"] = self.triage
        if self.access is not None:
            doc["access"] = self.access
        if self.engineering_allowlist:
            doc["engineering_allowlist"] = list(self.engineering_allowlist)
        return doc

    @classmethod
    def from_document(cls, doc: dict) -> "Profile":
        return cls(
            doc["name"],
            doc["version"],
            tuple(doc["scope_dimensions"]),
            tuple(doc["patch_allowlist"]),
            tuple(doc.get("invariants", ())),
            doc.get("evaluation"),
            doc.get("triage"),
            doc.get("access"),
            tuple(doc.get("engineering_allowlist", ())),
        )

    def allows_path(self, path: str) -> bool:
        """Inside the experts' patch allowlist: what a ruling may change."""
        return _matches(self.patch_allowlist, path)

    def engineering_allows(self, path: str) -> bool:
        """What an engineering patch may change: its allowlist, never the experts'."""
        return (_safe_path(path) and _matches(self.engineering_allowlist, path) and not self.allows_path(path)
                and not path.startswith("config/eitl/"))  # the profile and golden membership are governed


def _matches(patterns, path: str) -> bool:
    parts = path.split("/")
    for pattern in patterns:
        globs = pattern.split("/")
        if len(globs) == len(parts) and all(
            fnmatch.fnmatchcase(p, g) for p, g in zip(parts, globs, strict=True)
        ):
            return True
    return False


def access_errors(access) -> list[str]:
    """The profile's access section: which group names grant each role, and the
    EITL sign-in level (a slug, translated per identity provider by the service)
    every signature in the profile needs."""
    from .identity import ROLES
    if not isinstance(access, dict) or "roles" not in access or not set(access) <= {"roles", "sign_level"}:
        return ["access has roles and optionally sign_level"]
    roles, errors = access["roles"], []
    if not isinstance(roles, dict) or not roles or not set(roles) <= ROLES:
        errors.append(f"access roles are some of {', '.join(sorted(ROLES))}")
    elif not all(isinstance(g, list) and g and all(isinstance(x, str) and x for x in g) for g in roles.values()):
        errors.append("each role names a list of group names")
    if "sign_level" in access and not (isinstance(access["sign_level"], str)
                                       and re.fullmatch(_SLUG, access["sign_level"])):
        errors.append("sign_level is a slug")
    return errors


def triage_errors(triage) -> list[str]:
    """The profile's triage section: the case fields a session may work, the
    verdict and cause vocabulary, and routing rules from a classification to an
    artifact. A rule names verdicts and, optionally, causes (absent: any cause)."""
    slugs = lambda v: isinstance(v, list) and v != [] and all(  # noqa: E731
        isinstance(x, str) and re.fullmatch(_SLUG, x) for x in v) and len(set(v)) == len(v)
    if not isinstance(triage, dict) or set(triage) != {"fields", "verdicts", "causes", "routing"}:
        return ["triage has exactly fields, verdicts, causes and routing"]
    errors = [f"{k} must be distinct slugs" for k in ("fields", "verdicts", "causes") if not slugs(triage[k])]
    rules = triage["routing"]
    if errors or not isinstance(rules, list) or not rules:
        return errors or ["routing needs at least one rule"]
    for rule in rules:
        if not isinstance(rule, dict) or not {"id", "verdicts", "artifact"} <= set(rule) <= {
                "id", "verdicts", "causes", "artifact", "patch_kinds"}:
            errors.append("a routing rule has id, verdicts, artifact and optionally causes, patch_kinds")
            continue
        if not (isinstance(rule["id"], str) and re.fullmatch(_SLUG, rule["id"])):
            errors.append("a routing rule's id is a slug")
        if not slugs(rule["verdicts"]) or not set(rule["verdicts"]) <= set(triage["verdicts"]):
            errors.append(f"{rule['id']}: verdicts outside the vocabulary")
        if "causes" in rule and (not slugs(rule["causes"]) or not set(rule["causes"]) <= set(triage["causes"])):
            errors.append(f"{rule['id']}: causes outside the vocabulary")
        if rule["artifact"] not in ARTIFACTS:
            errors.append(f"{rule['id']}: unknown artifact")
        kinds = rule.get("patch_kinds")
        if (rule["artifact"] == "ruling") != (kinds is not None) or (
                kinds is not None and (not slugs(kinds) or not set(kinds) <= PATCH_KINDS)):
            errors.append(f"{rule['id']}: a ruling route names its patch kinds, and nothing else does")
    if len({r.get("id") for r in rules if isinstance(r, dict)}) != len(rules):
        errors.append("routing rule ids are unique")
    return errors


def _text(v):
    return isinstance(v, str) and v.strip() != ""


def _texts(v):
    return isinstance(v, list) and all(_text(x) for x in v)


def _safe_path(v):
    if not _text(v) or v.startswith("/") or "\\" in v:
        return False
    return all(part not in ("", ".", "..") for part in v.split("/"))


def _record(fields):
    """Validator for an object with exactly these keys."""

    def check(v):
        return isinstance(v, dict) and set(v) == set(fields) and all(
            ok(v[k]) for k, ok in fields.items()
        )

    return check


def _list_of(check):
    return lambda v: isinstance(v, list) and all(check(x) for x in v)


def _optional(check):
    return lambda v: v is None or check(v)


_PATCH = _record(
    {"kind": lambda v: v in PATCH_KINDS, "path": _safe_path, "digest": is_digest}
)
# Expected-value revisions are references only: an id and a content hash, never values.
_REVISION = _record({"rev_id": _text, "content_hash": is_digest})
_EVIDENCE = _record(
    {
        "base_commit": _text,
        "candidate_manifest": is_digest,
        "check_evidence_id": _text,
        "baseline_id": _text,
        "candidate_evidence_id": _text,
        "evaluation_context_id": _text,
        "policy_version": _text,
        "grading_record_ids": _texts,
        "reviewer_record_ids": _texts,
        "adjudication_ids": _texts,
    }
)

FIELDS = {
    "statement": _text,
    "scope": lambda v: isinstance(v, dict) and all(_text(k) and _texts(x) for k, x in v.items()),
    "triggering_case": _text,
    "triage": _record(
        {"verdict": _text, "cause": _text, "matching_rules": _texts, "resolved_route": _text}
    ),
    "confirmation_turn": _optional(_text),
    "patches": _list_of(_PATCH),
    "expected_value_revisions": _list_of(_REVISION),
    "conflict_review": _optional(
        _record(
            {
                "base_commit": _text,
                "rulings_checked": _texts,
                "artifacts_checked": _texts,
                "findings": _texts,
            }
        )
    ),
    "dry_runs": _texts,
    "evidence": _optional(_EVIDENCE),
    "supersedes": _optional(_text),
}
# Everything except supersedes must be present (and non-null) to leave draft.
REQUIRED = tuple(name for name in FIELDS if name != "supersedes")


def shape_errors(content) -> list[str]:
    if not isinstance(content, dict):
        return ["content must be an object"]
    errors = [f"unknown field: {k}" for k in sorted(set(content) - set(FIELDS))]
    errors += [f"malformed field: {k}" for k in FIELDS if k in content and not FIELDS[k](content[k])]
    return errors


def readiness_errors(content: dict, profile: Profile) -> list[str]:
    errors = shape_errors(content)
    if errors:
        return errors
    nullable = {"confirmation_turn"}
    for name in REQUIRED:
        if name not in content or (content[name] is None and name not in nullable):
            errors.append(f"missing field: {name}")
    for dimension in content.get("scope", {}):
        if dimension not in profile.scope_dimensions:
            errors.append(f"scope dimension not in profile: {dimension}")
    for patch in content.get("patches", []):
        if not profile.allows_path(patch["path"]):
            errors.append(f"patch outside the profile allowlist: {patch['path']}")
    if content.get("patches") and not content.get("confirmation_turn"):
        errors.append("patches need a recorded confirmation turn")
    if not content.get("dry_runs"):
        errors.append("no dry run attached")
    return errors


def normalise(content: dict) -> dict:
    """Remove display-only differences so they don't create a new version.

    Statement whitespace and the order of values within a scope dimension don't
    change meaning; everything else is kept exactly.
    """
    out = dict(content)
    if isinstance(out.get("statement"), str):
        out["statement"] = " ".join(out["statement"].split())
    if isinstance(out.get("scope"), dict):
        out["scope"] = {
            k: sorted(set(v)) if isinstance(v, list) and all(isinstance(x, str) for x in v) else v
            for k, v in out["scope"].items()
        }
    return out


def subject_manifest(ruling_id: str, version: int, author: str, profile: dict, content: dict) -> dict:
    """What a signer reviews: references and whole-artifact digests, never protected contents."""
    evidence = content.get("evidence") or {}
    return {
        "schema": "eitl.approval_subject/v1",
        "profile": profile,
        "ruling": {
            "id": ruling_id,
            "version": version,
            "author": author,
            "content_digest": digest(content),
        },
        "statement": content.get("statement"),
        "scope": content.get("scope"),
        "base_commit": evidence.get("base_commit"),
        "patches": content.get("patches", []),
        "candidate_manifest": evidence.get("candidate_manifest"),
        "check_evidence_id": evidence.get("check_evidence_id"),
        "baseline_id": evidence.get("baseline_id"),
        "candidate_evidence_id": evidence.get("candidate_evidence_id"),
        "evaluation_context_id": evidence.get("evaluation_context_id"),
        "grading_record_ids": evidence.get("grading_record_ids", []),
        "policy_version": evidence.get("policy_version"),
        "expected_value_revisions": content.get("expected_value_revisions", []),
        "reviewer_record_ids": evidence.get("reviewer_record_ids", []),
        "adjudication_ids": evidence.get("adjudication_ids", []),
    }
