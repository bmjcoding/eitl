"""External effects: keys, targets, and the one path every effect takes.

    key = "eitl-" + hex(sha256(canonical_json({ns, workflow_id, activity_id})))[:40]

The key names a logical occurrence and never changes across retries,
restarts, overlapping attempts or resets (no run id, no attempt number). A
receiver that keeps a durable receipt per key (same key and request: the
original result; same key, changed request: refused) gets exactly-once. Every
other receiver gets at-most-once: once `started` is recorded, the key is never
dispatched again, and a lost answer becomes `unknown`. That refusal does not
fence a sender already past the claim; only proof that its authority ended
does, which is why `not_performed` needs that proof (see resolve()).

Only allowlisted DTOs cross this boundary: each target declares the shape of
every field (a digest, an id, a name, a bool, a count, or a pattern), and a
value that doesn't match its field's shape doesn't pass, so free text can't.
"""

import hashlib
import json
import re
from collections.abc import Callable
from datetime import timedelta
from typing import Protocol

from .canonical import canonical_json, digest
from .ids import timestamp, utc_now
from .ledger import Ledger, LedgerRefused

PREFIX = "eitl-"
OUTSIDE_TEMPORAL = "outside-temporal"  # the workflow id of effects made by a person's request
DIGEST = r"sha256:[0-9a-f]{64}"
ID = r"[a-z]{1,10}_[0-9A-HJKMNP-TV-Z]{26}"  # a prefixed ULID, as ids.new_id makes
NAME = r"[a-z][a-z0-9_-]{0,63}"  # case ids, kinds, enums
# Codes that may leave this boundary; anything else becomes 'refused' or 'internal'.
CODES = frozenset({
    "invalid_request", "invalid_result", "changed_request", "refused", "unknown", "transport",
    "internal", "not_performed", "check_failed", "idempotency_key_reused", "stale_check",
    "unknown_case", "request", "cancelled", "not_admitted",
})
GRANT_DEADLINE_S = 120  # a grant's issuance that hasn't finished by then is unknown


def effect_key(namespace: str, workflow_id: str, activity_id: str) -> str:
    material = {"ns": namespace, "workflow_id": workflow_id, "activity_id": activity_id}
    return PREFIX + hashlib.sha256(canonical_json(material)).hexdigest()[:40]


def child_key(parent: str, occurrence: str) -> str:
    """A planned child effect (one attempt of a submitted run) under its parent."""
    return PREFIX + hashlib.sha256(canonical_json({"parent": parent, "occurrence": occurrence})
                                   ).hexdigest()[:40]


class EffectFailed(Exception):
    """A fixed code, nothing else: no values, no cause."""

    def __init__(self, code: str, *, retryable: bool = False):
        super().__init__(code if code in CODES else "internal")
        self.code = code if code in CODES else "internal"
        self.retryable = retryable


class TargetRefused(Exception):
    """The receiver's definite no. Only its code is kept."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class TargetUnknown(Exception):
    """The receiver's own receipt says: claimed, no result."""


def dto(value, shape: dict, code: str = "invalid_request") -> dict:
    """Exactly the fields in `shape`, each matching its declared shape: bool, int,
    a regular expression for a string, or [shape] for a list of them."""
    def ok(v, kind):
        if kind is bool:
            return isinstance(v, bool)
        if kind is int:
            return isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2**31
        if isinstance(kind, list):
            return isinstance(v, list) and len(v) <= 1000 and all(ok(x, kind[0]) for x in v)
        return isinstance(v, str) and re.fullmatch(kind, v) is not None
    if not isinstance(value, dict) or set(value) != set(shape) or not all(
            ok(value[k], kind) for k, kind in shape.items()):
        raise EffectFailed(code)
    return dict(value)


class Target(Protocol):
    name: str
    receipts: bool  # does the receiver keep a durable receipt per key?
    request_fields: dict  # field -> shape (see dto)
    result_fields: dict

    def perform(self, key: str, request: dict, register) -> tuple[dict, list[dict]]:
        """Do it once for this key. Returns the result DTO and evidence records to keep."""

    def read_back(self, key: str) -> tuple[str | None, dict | None]:
        """('performed', result) | ('absent', None) | (None, None) when it can't tell."""

    def authority_ended(self, key: str) -> str | None:
        """A reference to proof that the old sender can no longer act, or None."""


def perform(register, target: Target, key: str, *, scope: str, workflow_id: str,
            occurrence: str, kind: str, request: dict, deadline: str | None) -> dict:
    """Claim, call, finish. Raises EffectFailed with a fixed code on every failure."""
    ledger: Ledger = register.ledger
    request = dto(request, target.request_fields)
    try:
        claim = ledger.claim(key, scope=scope, workflow_id=workflow_id, occurrence=occurrence,
                             kind=kind, target=target.name, request_digest=digest(request),
                             receipts=target.receipts, deadline=deadline, admitted=True,
                             request=request)
    except LedgerRefused as refused:
        raise EffectFailed(refused.code) from None
    if not claim.dispatch:
        if claim.last == "succeeded" or (claim.last == "resolved" and claim.code == "performed"):
            return json.loads(claim.result_ref)
        if claim.last == "failed" or (claim.last == "resolved" and claim.code == "refused"):
            raise EffectFailed(claim.code if claim.last == "failed" else "refused")
        raise EffectFailed("not_performed" if claim.code == "not_performed" else "unknown")
    try:
        result, records = target.perform(key, request, register)
    except TargetRefused as refused:
        code = refused.code if refused.code in CODES else "refused"
        ledger.finish(key, "failed", code=code)
        raise EffectFailed(code) from None
    except Exception:  # noqa: BLE001 - ambiguous: it may have happened
        if target.receipts:  # stays started; a retry asks the receiver, which remembers
            raise EffectFailed("transport", retryable=True) from None
        ledger.mark_unknown(key, "the call failed ambiguously")
        raise EffectFailed("unknown") from None
    try:
        result = dto(result, target.result_fields, "invalid_result")
    except EffectFailed:
        ledger.mark_unknown(key, "the result is outside the allowlist")
        raise EffectFailed("invalid_result") from None
    ledger.finish(key, "succeeded", result_ref=canonical_json(result).decode(), records=records)
    return result


def resolve(ledger: Ledger, target: Target, key: str) -> str:
    """Resolve an unknown effect from what its own receiver and its sender's
    authority show.

    The adapter must be the effect's recorded target. `performed` needs a
    positive read-back whose result passes the target's result shape, as
    perform's does. `not_performed` needs proof the old sender can no longer
    act, then a negative read-back; the ledger keeps that proof bound to the
    target, key and request digest. Anything less leaves it unknown.
    """
    effect = ledger.effect(key)
    if effect is None or effect.state != "unknown":
        raise LedgerRefused("not_unknown", f"{key} is not unknown")
    if getattr(target, "name", None) != effect.target:
        raise LedgerRefused("wrong_target", "only the effect's own receiver can resolve it")

    def performed(result):
        try:
            result = dto(result, target.result_fields, "invalid_result")
        except EffectFailed:
            raise LedgerRefused("invalid_result", "the read-back is not a valid result") from None
        ledger.finish(key, "succeeded", result_ref=canonical_json(result).decode())
        return "performed"

    seen, result = target.read_back(key)
    if seen == "performed":
        return performed(result)
    proof = target.authority_ended(key)
    if not proof:
        raise LedgerRefused("sender_live", "the old sender may still act; absence proves nothing yet")
    seen, result = target.read_back(key)  # negative read-back after authority ended
    if seen == "performed":
        return performed(result)
    if seen != "absent":
        raise LedgerRefused("not_proven", "the receiver can't say")
    bound = canonical_json({"target": effect.target, "key": key, "request_digest": effect.request_digest,
                            "authority_ended": digest(proof)}).decode()
    ledger.resolve_not_performed(key, authority_ended=bound, read_back=seen)
    return "not_performed"


# -- child attempts (pre-registered before the plugin may dispatch any) -------------

ATTEMPT_RECEIPTS = {
    "pending": "pending", "started": "started", "unknown": "unknown",
    "succeeded": "done", "failed": "done", "timed_out": "done",
    # The plugin writes these only for attempts it never launched.
    "cancelled": "never_dispatched", "error": "never_dispatched", "stale_check": "never_dispatched",
}


def attempt_occurrence(case_id: str, repeat: int) -> str:
    return f"attempt/{case_id}/{repeat}"


def register_attempts(ledger: Ledger, parent: str, case_ids: list[str], repeats: int) -> list[str]:
    """One intent per planned attempt, under the submission's key."""
    children = {child_key(parent, attempt_occurrence(c, r)): attempt_occurrence(c, r)
                for c in case_ids for r in range(repeats)}
    ledger.intend(parent, children, kind="attempt", target="plugin.attempt")
    return sorted(children)


def settle_unsent(ledger: Ledger, parent: str) -> None:
    """The receiver definitely refused the submission: none of its attempts can run."""
    for child in ledger.effects():
        if child.parent == parent and child.state is None:
            ledger.reconcile_child(child.key, "never_dispatched")


def reconcile_attempts(ledger: Ledger, parent: str, operation: dict) -> None:
    """Bring each child intent up to date with the plugin's attempt receipts. An
    unknown attempt may also carry `contained` (its claim was the recorded request,
    with no egress: matching sealed no-egress claim) and `late` (a result read back after it became
    unknown, which resolves it but never counts)."""
    for attempt in operation["attempts"]:
        occurrence = attempt_occurrence(attempt["case_id"], attempt["repeat"])
        receipt = ATTEMPT_RECEIPTS.get(attempt["status"], "unknown")
        if receipt == "never_dispatched" and operation["status"] not in ("succeeded", "failed",
                                                                          "cancelled"):
            continue  # only a terminal operation proves it will never run
        if receipt == "pending":
            continue
        key = child_key(parent, occurrence)
        contained = attempt.get("contained") if receipt == "unknown" else None
        if isinstance(contained, dict) and contained.get("egress") == "none":
            ledger.reconcile_child(key, "contained", canonical_json(contained).decode())
        ledger.reconcile_child(key, "late" if receipt == "unknown" and attempt.get("late") else receipt)


# -- full-case grants: a person's request, outside Temporal ---------------------------


def issue_grant(ledger: Ledger, grant: Callable[[], str], *, case_id: str, actor: str,
                request_id: str) -> str:
    """Issue a full-case grant at most once per request id.

    The ledger keeps the intent and its outcome, never the token, which goes
    straight back to the expert. A lost response is unknown and is not retried:
    the expert makes a new request, which is a new grant.
    """
    steps = grant_steps(ledger, case_id=case_id, actor=actor, request_id=request_id)
    next(steps)
    try:
        token = grant()
    except Exception as exc:
        return steps.throw(exc)
    try:
        steps.send(token)
    except StopIteration as done:
        return done.value


def grant_steps(ledger: Ledger, *, case_id: str, actor: str, request_id: str):
    """Claim and commit stay on the owner; a single yield is the issuance seam."""
    key = PREFIX + hashlib.sha256(canonical_json({"grant": request_id})).hexdigest()[:40]
    # If this process dies mid-issuance, the sweep marks it unknown after the
    # deadline; nothing ever infers it was not issued.
    deadline = timestamp(utc_now() + timedelta(seconds=GRANT_DEADLINE_S))
    claim = ledger.claim(key, scope=f"grant/{case_id}", workflow_id=OUTSIDE_TEMPORAL,
                         occurrence=f"grant/{request_id}", kind="grant_full_case",
                         target="plugin.grant_full_case",
                         request_digest=digest({"case_id": case_id, "actor": actor}),
                         receipts=False, deadline=deadline)
    if not claim.dispatch:
        raise LedgerRefused("already_requested", f"this grant request is {claim.last}; it is not retried")
    try:
        token = yield
    except Exception as exc:  # noqa: BLE001
        from .plugin import PluginRefused
        code = getattr(exc, "code", None)
        if isinstance(exc, (PluginRefused, TargetRefused)) and code not in {"unknown_result", "unknown", "transport"}:
            # Only a receiver's definite refusal is negative evidence. A local
            # authorization/cancellation error after issuance is still unknown.
            ledger.finish(key, "failed", code=code if code in CODES else "refused")
            raise
        ledger.mark_unknown(key, "the grant's response was lost")
        raise LedgerRefused("unknown", "the grant may have been issued; its response was lost") from None
    ledger.finish(key, "succeeded")
    return token
