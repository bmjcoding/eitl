"""Platform adapters. Only proxy connection/capability and public bindings live here."""

import time
import uuid
from contextlib import contextmanager

from . import golden
from .canonical import digest
from .effects import TargetRefused
from .git import GitError
from .plugin import PluginRefused
from .release import GitRef
from .remote_contract import (LEGACY_ATTEMPTS, MAX_CASE_GRADES, SCHEMA, SOURCE_INPUTS,
                              SOURCE_OUTPUTS, request_id, validate)
from .service_client import ServiceError

# Resource errors are codes only. All other outcomes, including proxy errors,
# authentication loss, malformed replies and admission failure, remain ambiguous.
REFUSALS = frozenset({"request", "role", "identity", "grant", "unknown_case", "unknown_ref", "unknown_record",
    "check_failed", "stale_check", "idempotency_key_reused", "unknown_operation", "not_gradable", "golden",
    "batch", "unsigned_revision", "incomplete_revision", "changed_revision", "stale_revision", "refused"})


class RemotePlugin:
    def __init__(self, client, contract, *, actor="bot", check_timeout_s=2350, poll_s=0.2):
        if not 0 < check_timeout_s <= 2350 or not 0 < poll_s <= 5:
            raise ValueError("invalid check poll bounds")
        self.client, self.contract, self.actor = client, contract, actor
        self.check_timeout_s, self.poll_s = check_timeout_s, poll_s

    def close(self):
        pass

    def _call(self, operation, args, *, actor=None, budget_s=None):
        actor = self.actor if actor is None else actor
        try:
            validate(args, self.contract.inputs()[operation])
        except ServiceError:
            code = "unknown_result" if operation in {"submit_run", "check", "check_status"} else "request"
            raise PluginRefused(code, "refused") from None
        try:
            result = rpc(self.client, operation, actor, args, self.contract.outputs()[operation], budget_s=budget_s)
        except PluginRefused as refused:
            if operation in {"submit_run", "check", "check_status"}:
                # A later ACL/validation refusal is not negative proof about an
                # earlier same-key operation whose response was lost. Retain only
                # the closed diagnostic code, not a definite execution outcome.
                raise PluginRefused("unknown_result", refused.code) from None
            raise
        if operation in {"get_case", "get_full_case", "get_model_usage"} and result["case_id"] != args["case_id"]:
            raise ServiceError("protocol")
        if operation in {"get_operation", "cancel", "grade", "get_model_usage"} and result.get(
                "operation_id" if operation in {"grade", "get_model_usage"} else "id") != args["operation_id"]:
            raise ServiceError("protocol")
        if operation == "get_model_usage" and result["repeat"] != args["repeat"]:
            raise ServiceError("protocol")
        return result

    def describe(self):
        return self._call("describe", {})

    def get_case(self, case_id, *, actor):
        return self._pages("get_case", "grades", {"case_id": case_id}, MAX_CASE_GRADES, actor=actor)

    def grant_full_case(self, case_id, *, actor):
        return self._call("grant_full_case", {"case_id": case_id}, actor=actor)

    def get_full_case(self, case_id, *, token, actor):
        return self._call("get_full_case", {"case_id": case_id, "token": token}, actor=actor)

    def check(self, patches, *, base_ref, idempotency_key=None):
        key = idempotency_key or "check-" + uuid.uuid4().hex  # local/harness callers only; effects always supply the key
        args = {"patches": patches, "base_ref": base_ref, "idempotency_key": key}
        until = time.monotonic() + self.check_timeout_s
        answer = self._call("check", args, budget_s=until - time.monotonic())
        while answer["state"] != "complete":
            left = until - time.monotonic()
            if left <= 0:
                raise ServiceError("deadline")
            if answer["state"] == "unknown":
                raise PluginRefused("unknown_result", "unavailable")
            time.sleep(min(left, self.poll_s))
            answer = self._call("check_status", {"idempotency_key": key,
                "request_digest": digest({"patches": patches, "base_ref": base_ref})},
                budget_s=until - time.monotonic())
        if answer["check"] is None:
            raise ServiceError("protocol")
        return answer["check"]

    def read_check(self, *, idempotency_key, request_digest, budget_s=0):
        # budget_s=0 means cached plugin record only, as the register's recovery sweep uses.
        return self._call("read_check", {"idempotency_key": idempotency_key, "request_digest": request_digest})

    def submit_run(self, request, *, idempotency_key):
        return self._call("submit_run", {"request": request, "idempotency_key": idempotency_key})

    def get_operation(self, operation_id):
        return self._pages("get_operation", "attempts", {"operation_id": operation_id}, LEGACY_ATTEMPTS)

    def cancel(self, operation_id):
        self._call("cancel", {"operation_id": operation_id})
        return self.get_operation(operation_id)

    def grade(self, operation_id, *, answer_key_ref=None):
        return self._pages("grade", "results", {"operation_id": operation_id, "answer_key_ref": answer_key_ref},
                           LEGACY_ATTEMPTS * len(self.contract.graded))

    def _pages(self, operation, key, args, limit, *, actor=None, until=None):
        # One overall read deadline, never one new budget per page. Only reads
        # repeat; cancellation has already happened once before collecting status.
        if until is None:
            until = time.monotonic() + min(120, getattr(self.client, "timeout_s", 30))
        cursor, rows, header = 0, [], None
        while True:
            page = self._call(operation, args | {"cursor": cursor}, actor=actor,
                              budget_s=until - time.monotonic())
            total, next_cursor = page["total"], page["next_cursor"]
            if page["offset"] != cursor or (limit is not None and total > limit):
                raise ServiceError("protocol")
            batch = page[key]
            page = {k: v for k, v in page.items() if k not in {key, "offset", "total", "next_cursor"}}
            if header is None:
                header, expected = page, total
            if page != header or total != expected:
                raise ServiceError("protocol")  # changing observation; caller may read again
            if operation == "get_operation":
                batch = [self._usage(a, args["operation_id"], actor, until) for a in batch]
            rows.extend(batch)
            cursor += len(batch)
            if next_cursor is None:
                if cursor != total:
                    raise ServiceError("protocol")
                break
            if not batch or next_cursor != cursor or cursor >= total:
                raise ServiceError("protocol")
        result = validate(header | {key: rows}, self.contract.outputs(pages=False)[operation])
        if time.monotonic() >= until:
            raise ServiceError("deadline")
        return result

    def _usage(self, attempt, operation_id, actor, until):
        if ("model_count" in attempt) != ("model_digest" in attempt):
            raise ServiceError("protocol")
        if "model_count" not in attempt:
            return attempt
        if "model" in attempt:
            raise ServiceError("protocol")
        found = self._pages("get_model_usage", "records", {"operation_id": operation_id,
            "case_id": attempt["case_id"], "repeat": attempt["repeat"]}, None, actor=actor, until=until)
        if (found["model_digest"] != attempt["model_digest"] or len(found["records"]) != attempt["model_count"]
                or digest(found["records"]) != attempt["model_digest"]):
            raise ServiceError("protocol")
        return {k: v for k, v in attempt.items() if k not in {"model_count", "model_digest"}} | {
            "model": found["records"]}

    def get_golden(self, ref):
        return self._call("get_golden", {"ref": ref})

    def get_artifacts(self, ref, *, actor):
        return self._call("get_artifacts", {"ref": ref}, actor=actor)

    def expected_revision(self, case_id, *, ref):
        return self._call("expected_revision", {"case_id": case_id, "ref": ref})

    def materialise_revision(self, manifest, value, *, answer_key_ref, signatures):
        return self._call("materialise_revision", {"manifest": manifest, "value": value,
            "answer_key_ref": answer_key_ref, "signatures": signatures})

    def restore_revision(self, manifest, *, answer_key_ref, from_ref):
        return self._call("restore_revision", {"manifest": manifest, "answer_key_ref": answer_key_ref, "from_ref": from_ref})

    def import_tree(self, repo, commit):
        if not isinstance(repo, RemoteRepo) or repo.client is not self.client:
            raise ServiceError("protocol")
        return self._call("import_tree", {"repository": repo.repository, "commit": commit})

    def export_tree(self, ref, repo):
        if not isinstance(repo, RemoteRepo) or repo.client is not self.client:
            raise ServiceError("protocol")
        return self._call("export_tree", {"repository": repo.repository, "ref": ref})


def rpc(client, operation, actor, args, output_shape, *, budget_s=None):
    rid = request_id(operation, actor, args)
    status, reply = client.call(operation, {"schema": SCHEMA, "actor": actor, "request_id": rid, **args},
                                budget_s=budget_s)
    if status == 409 and isinstance(reply, dict) and set(reply) == {"schema", "operation", "request_id", "code"}:
        if reply["schema"] == SCHEMA and reply["operation"] == operation and reply["request_id"] == rid:
            code = reply["code"]
            if code == "unknown_result":
                # submit_run consumers treat PluginRefused as proof none ran.
                if operation in {"read_check", "check_status", "check"}:
                    raise PluginRefused(code, "unavailable")
                raise ServiceError()
            if code in REFUSALS:
                raise PluginRefused(code, "refused")
    if (status != 200 or not isinstance(reply, dict) or set(reply) != {"schema", "operation", "request_id", "result"}
            or reply["schema"] != SCHEMA or reply["operation"] != operation or reply["request_id"] != rid):
        raise ServiceError()
    return validate(reply["result"], output_shape)


class RemoteRepo:
    """Narrow object metadata/build API. No blob reads, git command or filesystem path.
    Only the governed membership is uploaded; target/answer-key bytes stay remote."""
    def __init__(self, client, repository, *, actor="bot"):
        self.client, self.repository, self.actor = client, repository, actor

    def _call(self, operation, args):
        validate(args, SOURCE_INPUTS[operation])
        return rpc(self.client, "source." + operation, self.actor, {"repository": self.repository, **args},
                   SOURCE_OUTPUTS[operation])

    def ref(self, name):
        return self._call("ref", {"name": name})

    def files(self, treeish):
        return self._call("files", {"treeish": treeish})

    def tree_id(self, commit):
        return self._call("tree_id", {"commit": commit})

    def blob(self, data):
        try:
            membership = golden.parse(data.decode())
        except (ValueError, UnicodeError, AttributeError):
            raise ServiceError("protocol") from None
        return self._call("blob", {"membership": membership})

    def tree(self, files):
        return self._call("tree", {"files": files})

    def commit(self, tree, parent, message):
        return self._call("commit", {"tree": tree, "parent": parent, "message": message})

    def parent(self, commit):
        return self._call("parent", {"commit": commit})

    def message(self, commit):
        return self._call("message", {"commit": commit})

    def undo(self, path, before, mine, now):
        return self._call("undo", {"path": path, "before": before, "mine": mine, "now": now})

    def update(self, name, new, old, reason, *, hold_fd=None):
        try:
            self._call("move", {"ref": name, "old": old, "new": new, "key": reason})
        except PluginRefused:
            raise GitError("refused") from None


class RemoteGitRef(GitRef):
    """Keep the original at-most-once guarantee. The remote sender is not fenced
    by a platform flock. Positive operator reflogs resolve; absence stays unknown."""
    @contextmanager
    def fenced(self):
        yield

    def perform(self, key, request, register):
        try:
            result = self.repo._call("move", {"ref": request["ref"], "old": request["old"] or None,
                "new": request["new"], "key": key})
        except PluginRefused:
            raise TargetRefused("refused") from None
        return result, []

    def read_back(self, key):
        effect = self._ledger.effect(key)
        if not effect or not effect.request:
            return None, None
        result = self.repo._call("read_move", {"ref": effect.request["ref"], "new": effect.request["new"], "key": key})
        return ("performed", result) if result else (None, None)

    def authority_ended(self, key):
        return None
