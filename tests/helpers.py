"""Shared builders for register tests."""

import itertools
import uuid
from datetime import UTC, datetime, timedelta

from eitl.canonical import digest
from eitl.conformance import ConformanceReport
from eitl.evidence import record, value_report
from eitl.gates import Decision, GateResult
from eitl.identity import LocalIdentities
from eitl.plugin import PROTOCOL_VERSION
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

    def evaluate(self, gate, subject, source=None):
        decision = self.decisions.get(gate, Decision.PASS)
        return GateResult(decision, () if decision is Decision.PASS else (f"{gate} set to {decision}",))


class Clock:
    def __init__(self):
        self._ticks = itertools.count()

    def __call__(self):
        return datetime(2026, 10, 26, tzinfo=UTC) + timedelta(seconds=next(self._ticks))


def rid() -> str:
    return str(uuid.uuid4())


MEMBERSHIP = {"version": 0, "policy": "refunds-v1", "cases": [  # the triggering case is a member
    {"case_id": "case_8f2c", "strata": {"region": "EU"}, "policy_stamp": "refunds-v1", "stale": False,
     "origin": "founding"}]}
BASE = "c0ffee"  # the main tree every ruling here is evaluated on until something merges


def passing_report(profile: Profile) -> ConformanceReport:
    """A conformance report as the kit writes it for a plugin that passed."""
    return ConformanceReport("0.2", PROTOCOL_VERSION, "2", profile=profile.ref, paths_covered=["describe"])


MAIN = "c" * 40  # source control's main commit; its tree is BASE


class FakeShipping:
    """A source-control boundary for register tests: commits are names, and what a
    commit is (its tree's ref and membership) is derived here from the commit."""

    def head(self, profile):
        return MAIN

    def describe(self, profile, commit):
        return {"ref": BASE if commit == MAIN else digest(commit), "membership": MEMBERSHIP}

    def build(self, register, profile, item, parent):
        return digest(f"{parent['commit']}+{item['id']}")[7:47]

    def revert(self, register, profile, ruling_id, main):
        return digest(f"revert {ruling_id} on {main['commit']}")[7:47]

    def pr(self, register, profile, rc):
        return digest(f"pr {rc.head['commit']}")[7:47]


def next_period(reg) -> str:
    built = {p for (p,) in reg._db.execute("SELECT DISTINCT period FROM releases")}
    return next(f"2026-W{w:02d}" for w in range(1, 54) if f"2026-W{w:02d}" not in built)


def build(reg, actor="bot", period=None):
    return reg.build_release_candidate("refunds", period or next_period(reg), actor=actor)


def ship(reg, period):
    """A full run of the head, its value report and the lead's review, then the merge."""
    rc = reg.release_candidate("refunds", period)
    run = record("release_run", {"release": {"profile": "refunds", "period": period},
                                 "head": {k: rc.head[k] for k in ("commit", "ref")}})
    reg.record_evidence([run, value_report(run, reg)], request_id=rid())
    reg.review_release("refunds", period, manifest_id=digest(reg.release_review_manifest("refunds", period)),
                       actor="lee", request_id=rid())
    return reg.merge_release("refunds", period, actor="eng")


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
    reg = Register(path, identities=IDENTITIES, gates=gate or SwitchGate(), clock=Clock(),
                   shipping=FakeShipping())
    reg.add_profile(PROFILE, passing_report(PROFILE))
    reg.add_profile(OTHER, passing_report(OTHER))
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
    base = (reg.main_head("refunds") or {"ref": BASE})["ref"]
    over.setdefault("evidence", content()["evidence"] | {"base_commit": base})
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
    period = build(reg).id.split("/")[1]
    if state == "in_release_candidate":
        return rid_
    ship(reg, period)
    if state == "merged":
        return rid_
    if state == "reverted":
        reg.revert(rid_, actor="eng", reason="production problem")
        return rid_
    raise ValueError(state)
