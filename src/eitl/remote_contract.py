"""Closed versioned plugin/source JSON contract. No code or destinations on wire."""

import re
from dataclasses import dataclass

from .effects import DIGEST, ID, NAME
from .release import REF, SHA
from .service_client import Operation, ServiceError, json_bytes

SCHEMA = "run.blacksand.eitl.remote/1"
TEXT = ("text", 65536)
SHORT = ("text", 256)
KEY = ("pattern", r"[A-Za-z0-9_./:-]{1,256}")
D = ("pattern", DIGEST)
OP_ID = ("pattern", ID)
N = ("pattern", NAME)
S = ("pattern", SHA)
R = ("pattern", REF)
BOOL = bool
COUNT = int
MAX_ATTEMPTS = 1000
LEGACY_ATTEMPTS = 10000  # readable: 1000 cases x ten reference-target repeats
MAX_GRADE_ROWS = 10000
PAGE_ROWS = 128
MAX_CASE_GRADES = 100000


def obj(required, optional=None):
    return ("object", required, optional or {})


def seq(shape, limit=1000):
    return ("list", shape, limit)


def maybe(shape):
    return ("nullable", shape)


def choices(*values):
    return ("enum", values)


def mapping(key, value, limit=1000):
    return ("map", key, value, limit)


def validate(value, shape):
    """No coercion, unknown fields, NaN, unbounded recursion, or echoing errors."""
    def ok(v, s):
        if s is bool:
            return type(v) is bool
        if s is int:
            return type(v) is int and 0 <= v < 2**31
        tag = s[0]
        if tag == "nullable":
            return v is None or ok(v, s[1])
        if tag == "enum":
            return v in s[1] and type(v) in {type(x) for x in s[1]}
        if tag == "pattern":
            return isinstance(v, str) and len(v) <= 512 and re.fullmatch(s[1], v) is not None
        if tag == "text":
            return isinstance(v, str) and len(v.encode("utf-8")) <= s[1]
        if tag == "list":
            return isinstance(v, list) and (s[2] is None or len(v) <= s[2]) and all(ok(x, s[1]) for x in v)
        if tag == "map":
            return isinstance(v, dict) and len(v) <= s[3] and all(ok(k, s[1]) and ok(x, s[2]) for k, x in v.items())
        if tag == "object":
            return (isinstance(v, dict) and set(s[1]) <= set(v) <= set(s[1]) | set(s[2])
                    and all(ok(x, (s[1] | s[2])[k]) for k, x in v.items()))
        return False
    try:
        if not ok(value, shape):
            raise ServiceError("protocol")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ServiceError("protocol") from None
    return value


REVISION = obj({"rev_id": KEY, "content_hash": D})
REGRESSION = obj({"case_id": N, "criteria": seq(N)})
MANIFEST = obj({"id": D, "kind": choices("revision_manifest"), "ruling_id": maybe(KEY),
                "regressions": seq(REGRESSION, 1), "old": REVISION, "new_content_hash": D,
                "evaluation_id": maybe(D), "policy_version": KEY, "label": choices("intended", "correction")},
               {"correction_id": D})
SIGNATURE = obj({"person": KEY, "capacity": choices("author", "validator")})
EXECUTOR = obj({"substrate": SHORT, "adapter_version": SHORT, "per_run_isolation": bool,
                "network_policy": SHORT, "runtime": TEXT}, {"proxy_image": SHORT})
EXECUTION = obj({"interpreter": seq(SHORT, 16), "image": maybe(SHORT), "allow": seq(SHORT),
                 "allow_private": seq(SHORT)})
# A check's execution object contains provenance composed by ExecutionBinding.


@dataclass(frozen=True)
class Contract:
    """Trusted per-target vocabulary, supplied in both deployments; never discovered
    from a server response. Full-case text is permitted on that operation alone."""
    view: object
    full_case: object
    graded: dict
    patch_paths: tuple[str, ...]
    artifact_paths: tuple[str, ...]
    execution: object
    profile: str

    def inputs(self):
        patch = obj({"kind": choices("rules", "prompt", "code"), "path": choices(*self.patch_paths),
                     "base_digest": D, "content": TEXT})
        return {
            "describe": obj({}),
            "get_case": obj({"case_id": N}, {"cursor": COUNT}),
            "grant_full_case": obj({"case_id": N}),
            "get_full_case": obj({"case_id": N, "token": ("pattern", r"[A-Za-z0-9_-]{43}")}),
            "check": obj({"patches": seq(patch, 128), "base_ref": D, "idempotency_key": KEY}),
            "read_check": obj({"idempotency_key": KEY, "request_digest": D}),
            "check_status": obj({"idempotency_key": KEY, "request_digest": D}),
            "submit_run": obj({"request": obj({"kind": choices("baseline", "dry_run"), "check_evidence_id": D,
                "case_ids": seq(N), "repeats": COUNT}, {"tier": choices("full", "cached")}), "idempotency_key": KEY}),
            "get_operation": obj({"operation_id": OP_ID}, {"cursor": COUNT}),
            "get_model_usage": obj({"operation_id": OP_ID, "case_id": N, "repeat": COUNT}, {"cursor": COUNT}),
            "cancel": obj({"operation_id": OP_ID}),
            "grade": obj({"operation_id": OP_ID, "answer_key_ref": maybe(D)}, {"cursor": COUNT}),
            "get_golden": obj({"ref": D}), "get_artifacts": obj({"ref": D}),
            "expected_revision": obj({"case_id": N, "ref": D}),
            "materialise_revision": obj({"manifest": MANIFEST, "value": obj(self.graded), "answer_key_ref": D,
                "signatures": seq(SIGNATURE, 2)}),
            "restore_revision": obj({"manifest": MANIFEST, "answer_key_ref": D, "from_ref": D}),
            "import_tree": obj({"repository": KEY, "commit": S}),
            "export_tree": obj({"repository": KEY, "ref": D}),
        }

    def outputs(self, *, pages=True):
        grade_row = obj({"case_id": N, "repeat": COUNT, "field": choices(*self.graded),
            "result": choices("pass", "fail", "undecided"), "rev_id": maybe(KEY),
            "expected_value": maybe(choices(*self.values)), "actual_value": maybe(choices(*self.values, "invalid_output"))})
        usage = obj({k: SHORT for k in ("provider", "model", "transport", "route")} | {
            k: maybe(COUNT) for k in ("input_tokens", "output_tokens", "latency_ms")})
        attempt = obj({"case_id": N, "repeat": COUNT, "status": choices("pending", "started", "unknown",
            "succeeded", "failed", "timed_out", "cancelled", "error", "stale_check"), "counts_for_approval": bool},
            {"sandbox_id": KEY, "substrate": SHORT, "per_run_isolation": bool, "run_record_id": D,
             "inputs_digest": D, "output_digest": maybe(D), "effects_digest": D, "model": seq(usage, None),
             "error": choices("unavailable"), "retryable": bool,
             "contained": obj({"request_sha256": ("pattern", r"[0-9a-f]{64}"), "egress": choices("none")}),
             "late": obj({"status": choices("succeeded", "failed", "timed_out"), "run_record_id": D})})
        operation = obj({"id": OP_ID, "status": choices("queued", "running", "succeeded", "failed", "cancelling", "cancelled"),
            "evidence_id": maybe(D), "request_digest": D, "attempts": seq(attempt, LEGACY_ATTEMPTS),
            "reuse": seq(obj({"tier_requested": choices("full", "cached"), "tier_run": choices("full"),
                "decision": choices("no reuse: every attempt ran", "reuse unavailable: dependencies not demonstrated")}))})
        errors = ["a patch has kind, path, base_digest and content", "patch path is outside the profile allowlist"]
        errors += [p + ": " + e for p in self.patch_paths for e in (
            "patches change existing files only", "kind does not match the path", "patch does not apply to this base",
            "content must be text up to 65536 bytes")]
        check = obj({"id": D, "kind": choices("check"), "base_ref": D, "patch_digests": seq(D),
            "applies": bool, "errors": seq(choices(*errors)), "footprint": obj({"files": seq(choices(*self.patch_paths)),
                "kinds": seq(choices("rules", "prompt", "code"))}), "valid_tiers": seq(choices("full", "cached")),
            "candidate_ref": maybe(D), "fast_tests": mapping(N, bool),
            "invariants": mapping(N, obj({"passed": bool, "violations": COUNT})), "passed": bool},
            {"execution": self.execution, "execution_digest": D})
        golden_case = obj({"case_id": N, "strata": mapping(N, KEY), "policy_stamp": KEY, "stale": bool, "origin": KEY})
        outputs = {
            "describe": obj({"profile": obj({"name": choices(self.profile), "version": COUNT, "digest": D}),
                "protocol_version": choices("0.1"), "source_ref": D,
                "capabilities": obj({"determinism": SHORT, "cached_tiers": seq(N), "agentic": bool}),
                "executor": EXECUTOR, "execution": EXECUTION,
                "model": obj({"provider": SHORT, "model": SHORT}, {"seed": COUNT}), "grader_version": SHORT}),
            "get_case": obj({"case_id": N, "view": self.view, "redacted": seq(N),
                "grades": seq(obj(grade_row[1] | {"grading_id": D}), MAX_CASE_GRADES)}),
            "grant_full_case": ("pattern", r"[A-Za-z0-9_-]{43}"), "get_full_case": self.full_case,
            "check": obj({"state": choices("queued", "running", "unknown", "complete"), "check": maybe(check)}),
            "check_status": obj({"state": choices("queued", "running", "unknown", "complete"), "check": maybe(check)}),
            "read_check": check, "submit_run": OP_ID, "get_operation": operation, "cancel": operation,
            "get_model_usage": obj({"operation_id": OP_ID, "case_id": N, "repeat": COUNT,
                "model_digest": D, "records": seq(usage, None)}),
            "grade": obj({"id": D, "kind": choices("grading"), "operation_id": OP_ID, "evidence_id": D,
                "answer_key_ref": D, "answer_key_digest": D, "grader_version": SHORT,
                "expected_revisions": mapping(N, REVISION),
                "results": seq(grade_row, LEGACY_ATTEMPTS * len(self.graded))}),
            "get_golden": obj({"ref": D, "version": COUNT, "policy": KEY, "cases": seq(golden_case)}),
            "get_artifacts": mapping(choices(*self.artifact_paths), obj({"digest": D, "kind": choices("rules", "prompt"),
                "text": TEXT})),
            "expected_revision": maybe(REVISION),
            "materialise_revision": obj({"rev_id": KEY, "content_hash": D, "answer_key_ref": D, "reverts_to": D}),
            "restore_revision": obj({"answer_key_ref": D}), "import_tree": D, "export_tree": S,
        }
        if pages:
            for name, key in (("get_case", "grades"), ("get_operation", "attempts"),
                              ("get_model_usage", "records"), ("grade", "results")):
                shape = outputs[name][1]
                item = shape[key][1]
                if name == "get_operation":
                    item = obj(attempt[1], attempt[2] | {"model": seq(usage, 16),
                        "model_count": COUNT, "model_digest": D})
                outputs[name] = obj(shape | {key: seq(item, PAGE_ROWS), "offset": COUNT,
                    "total": COUNT, "next_cursor": maybe(COUNT)})
            outputs["cancel"] = obj({"id": OP_ID, "status": operation[1]["status"]})
        return outputs

    @property
    def values(self):
        return tuple({x for s in self.graded.values() for x in s[1]})


SOURCE_INPUTS = {
    "ref": obj({"name": R}), "files": obj({"treeish": S}), "tree_id": obj({"commit": S}),
    "blob": obj({"membership": obj({"version": COUNT, "policy": KEY, "cases": seq(obj({
        "case_id": N, "strata": mapping(N, KEY), "policy_stamp": KEY, "stale": bool, "origin": KEY}))})}),
    "tree": obj({"files": mapping(("pattern", r"[A-Za-z0-9_./-]{1,256}"), S)}),
    "commit": obj({"tree": S, "parent": maybe(S), "message": TEXT}),
    "parent": obj({"commit": S}), "message": obj({"commit": S}),
    "undo": obj({"path": ("pattern", r"[A-Za-z0-9_./-]{1,256}"), "before": maybe(S), "mine": maybe(S), "now": maybe(S)}),
    "move": obj({"ref": R, "old": maybe(S), "new": S, "key": KEY}),
    "read_move": obj({"ref": R, "new": S, "key": KEY}),
}
SOURCE_OUTPUTS = {k: S for k in ("tree_id", "blob", "tree", "commit")}
SOURCE_OUTPUTS |= {"ref": maybe(S), "files": mapping(("pattern", r"[A-Za-z0-9_./-]{1,256}"), S),
                   "parent": maybe(S), "message": TEXT, "undo": maybe(S),
                   "move": obj({"ref": R, "new": S}), "read_move": maybe(obj({"ref": R, "new": S}))}


def proxy_operations(contract, endpoint="plugin", source_endpoint="source", *, repository, source_refs):
    """Operator may use these exact tables in accepted Blacksand configuration."""
    def table(inputs, source=False):
        out = []
        for name, shape in inputs.items():
            required = ["schema", "actor", "request_id", *shape[1]] + (["repository"] if source else [])
            fields = required + list(shape[2])
            values = {"schema": [SCHEMA]}
            if "repository" in fields:
                values["repository"] = [repository]
            if source:
                for ref_field in ("ref", "name"):
                    if ref_field in fields:
                        values[ref_field] = sorted(source_refs)
            out.append({"id": name, "method": "POST", "path": ("/source/v1/" if source else "/v1/") + name,
                        "body": {"fields": fields, "required": required, "values": values, "prefixes": {}}})
        return out
    return {endpoint: table(contract.inputs()), source_endpoint: table(SOURCE_INPUTS, True)}


def bindings(contract, endpoint="plugin", source_endpoint="source"):
    return {**{k: Operation("POST", f"/intranet/{endpoint}/v1/{k}") for k in contract.inputs()},
            **{"source." + k: Operation("POST", f"/intranet/{source_endpoint}/source/v1/{k}") for k in SOURCE_INPUTS}}


def request_id(operation, actor, args):
    import hashlib
    return "request-" + hashlib.sha256(json_bytes([SCHEMA, operation, actor, args])).hexdigest()
