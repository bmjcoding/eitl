"""Shared builders for register tests."""

import itertools
import uuid
from datetime import UTC, datetime, timedelta

from eitl.canonical import digest
from eitl.gates import Decision, GateResult
from eitl.identity import LocalIdentities
from eitl.register import Register
from eitl.schema import Profile

PROFILE = Profile("refunds", 1, ("region", "product"), ("rules/*.toml", "prompts/*.md"))
OTHER = Profile("other", 1, ("region",), ("rules/*.toml",))

# ana, ben: experts. lee: expert and expert lead. eng: engineer. bot: platform.
# out: an expert, but only in another profile. ana@sso is a second login for ana.
IDENTITIES = LocalIdentities(
    {
        "ana": {"refunds": ["expert"]},
        "ben": {"refunds": ["expert"]},
        "lee": {"refunds": ["expert", "expert_lead"]},
        "eng": {"refunds": ["engineer"]},
        "bot": {"refunds": ["platform"]},
        "out": {"other": ["expert"]},
    },
    aliases={"ana@sso": "ana"},
)


class SwitchGate:
    """Passes every gate unless told otherwise."""

    def __init__(self):
        self.decisions = {}

    def evaluate(self, gate, subject):
        decision = self.decisions.get(gate, Decision.PASS)
        return GateResult(decision, () if decision is Decision.PASS else (f"{gate} set to {decision}",))


class Clock:
    def __init__(self):
        self._ticks = itertools.count()

    def __call__(self):
        return datetime(2026, 10, 26, tzinfo=UTC) + timedelta(seconds=next(self._ticks))


def rid() -> str:
    return str(uuid.uuid4())


def content(statement="Refunds over the regional cap route to manual review.", **over) -> dict:
    patch_body = over.pop("patch_body", "cap = 500")
    base = {
        "statement": statement,
        "scope": {"region": ["EU"], "product": ["subscription"]},
        "triggering_case": "case_8f2c",
        "triage": {
            "verdict": "expert_correct",
            "cause": "policy_interpretation",
            "matching_rules": ["route-1"],
            "resolved_route": "ruling:rules",
        },
        "confirmation_turn": "turn_44",
        "patches": [{"kind": "rules", "path": "rules/refunds.toml", "digest": digest(patch_body)}],
        "expected_value_revisions": [],
        "conflict_review": {
            "base_commit": "c0ffee",
            "rulings_checked": [],
            "artifacts_checked": ["rules/refunds.toml"],
            "findings": [],
        },
        "dry_runs": ["dry_1"],
        "evidence": {
            "base_commit": "c0ffee",
            "candidate_manifest": digest({"candidate": patch_body}),
            "check_evidence_id": "chk_1",
            "baseline_id": "base_1",
            "candidate_evidence_id": "cand_1",
            "evaluation_context_id": "ctx_1",
            "policy_version": "policy-1",
            "grading_record_ids": [],
            "reviewer_record_ids": [],
            "adjudication_ids": [],
        },
        "supersedes": None,
    }
    base.update(over)
    return base


def new_register(path=":memory:", gate=None) -> Register:
    reg = Register(path, identities=IDENTITIES, gates=gate or SwitchGate(), clock=Clock())
    reg.add_profile(PROFILE)
    reg.add_profile(OTHER)
    return reg


def sign(reg, ruling_id, actor, capacity, decision, reason=""):
    return reg.sign(
        ruling_id,
        subject_id=reg.get(ruling_id).subject_id,
        capacity=capacity,
        decision=decision,
        actor=actor,
        request_id=rid(),
        reason=reason,
    )


def drive(reg, state, *, author="ana", validator="ben", body=None, **over) -> str:
    """Create a ruling and move it to `state` using only legal commands."""
    if state == "superseded":
        old = drive(reg, "merged", author=author, validator=validator)
        drive(reg, "merged", author=author, validator=validator, supersedes=old,
              statement="A later ruling replaces the earlier one.", body="cap = 900")
        return old
    ruling = reg.create("refunds", content(patch_body=body or rid(), **over), actor=author)
    rid_ = ruling.id
    if state == "draft":
        return rid_
    sign(reg, rid_, author, "author", "approve")
    if state == "proposed":
        return rid_
    if state == "disputed":
        sign(reg, rid_, validator, "validator", "reject", "round one")
        sign(reg, rid_, author, "author", "approve")
        sign(reg, rid_, validator, "validator", "reject", "round two")
        assert reg.get(rid_).state == "disputed"
        return rid_
    sign(reg, rid_, validator, "validator", "approve")
    if state == "validated":
        return rid_
    if state == "expedited":
        sign(reg, rid_, author, "author", "expedite")
        sign(reg, rid_, validator, "validator", "expedite")
        return rid_
    reg.build_release_candidate("refunds", "2026-W44", actor="bot")
    if state == "in_release_candidate":
        return rid_
    reg.merge(rid_, actor="eng")
    if state == "merged":
        return rid_
    if state == "reverted":
        reg.revert(rid_, actor="eng", reason="production problem")
        return rid_
    raise ValueError(state)
