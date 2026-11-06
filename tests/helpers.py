"""Shared builders for register tests."""

import itertools
import tomllib
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from eitl.seals import DEVELOPMENT_SEAL

from eitl.canonical import digest, digest_bytes
from eitl.conformance import ConformanceReport
from eitl.evidence import record, value_report
from eitl.gates import Decision, GateResult
from eitl.identity import DEVELOPMENT_SIGNING, LocalIdentities
from eitl.plugin import PROTOCOL_VERSION, PluginRefused
from eitl.register import Register
from eitl.schema import Profile

# The refunds target's own triage vocabulary and routing.
TARGET = Path(__file__).resolve().parents[1] / "examples" / "refunds"
TRIAGE = tomllib.loads((TARGET / "config/eitl/profile.toml").read_text())["triage"]
PROFILE = Profile("refunds", 1, ("region", "product"), ("rules/*.toml", "prompts/*.md"), triage=TRIAGE,
                  engineering_allowlist=("refunds/*.py",))
OTHER = Profile("other", 1, ("region",), ("rules/*.toml",), triage=TRIAGE)

# ana, ben: experts. lee: expert and expert lead. eng: engineer. bot: platform.
# out, oli: experts, but only in another profile. ana@sso is a second login for ana.
# lea: an engineer who is also an expert lead.
IDENTITIES = LocalIdentities(
    {
        "ana": {"refunds": ["expert"]},
        "ben": {"refunds": ["expert"]},
        "lee": {"refunds": ["expert", "expert_lead"]},
        "eng": {"refunds": ["engineer"]},
        "lea": {"refunds": ["engineer", "expert", "expert_lead"]},
        "bot": {"refunds": ["platform"]},
        "out": {"other": ["expert"]},
        "oli": {"other": ["expert"]},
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


MEMBERSHIP = {"version": 0, "policy": "refunds-v1", "cases": [  # the triggering cases are members
    {"case_id": case, "strata": {"region": region}, "policy_stamp": "refunds-v1", "stale": False,
     "origin": "founding"} for case, region in (("case_8f2c", "EU"), ("case_9a1d", "US"))]}
BASE = "c0ffee"  # the main tree every ruling here is evaluated on until something merges


def passing_report(profile: Profile) -> ConformanceReport:
    """A conformance report as the kit writes it for a plugin that passed."""
    return ConformanceReport("0.2", PROTOCOL_VERSION, "2", profile=profile.ref, paths_covered=["describe"])


MAIN = "c" * 40  # source control's main commit; its tree is BASE


class FakeShipping:
    """A source-control boundary for register tests: commits are names, and what a
    commit is (its tree's ref and membership) is derived here from the commit. An
    engineering patch's commit is the tree its full run ran."""

    def __init__(self):
        self.trees = {}

    def head(self, profile):
        return MAIN

    def describe(self, profile, commit):
        return {"ref": BASE if commit == MAIN else self.trees.get(commit, digest(commit)), "membership": MEMBERSHIP}

    def build(self, register, profile, item, parent):
        commit = digest(f"{parent['commit']}+{item['id']}")[7:47]
        if item["kind"] == "engineering_patch":
            run = register.record(register.engineering_patch(item["id"])["run_id"], "engineering_run")
            self.trees[commit] = register.record(run["candidate_check_id"], "check")["candidate_ref"]
        return commit

    def revert(self, register, profile, ruling_id, main):
        return digest(f"revert {ruling_id} on {main['commit']}")[7:47]

    def pr(self, register, profile, rc):
        return digest(f"pr {rc.head['commit']}")[7:47]


class FakePlugin:
    """The case and artifact reads a session makes, for register tests. Each
    profile's plugin holds its own cases; a person needs a role in its profile."""

    CASES = {
        "refunds": {"case_8f2c": {"region": "EU", "product": "subscription"},
                    "case_9a1d": {"region": "US", "product": "hardware"},
                    "case_7b00": {"region": "EU"},  # its view doesn't show the product
                    "case_5e00": {"region": "EU", "product": "hardware"}},  # not a golden case
        "other": {"case_0th3": {"region": "EU"}},
    }
    FILES = {"rules/refunds.toml": ("rules", "cap = 500\n"), "prompts/classify.md": ("prompt", "Classify.\n")}

    def __init__(self, profile="refunds"):
        self.profile = profile

    def close(self):
        pass

    def describe(self):
        return {"source_ref": BASE, "profile": {"name": self.profile, "version": 1}}

    def get_case(self, case_id, *, actor):
        if not IDENTITIES.resolve(actor, self.profile).roles:
            raise PluginRefused("role", "no role in this profile")
        if case_id not in self.CASES[self.profile]:
            raise PluginRefused("unknown_case", "no such case in this profile")
        return {"case_id": case_id, "view": {"case_id": case_id, **self.CASES[self.profile][case_id]},
                "redacted": ["message"], "grades": []}

    def expected_revision(self, case_id, *, ref):
        return {"rev_id": f"rev_{case_id}_1", "content_hash": digest(case_id)}

    def get_artifacts(self, ref, *, actor):
        return {path: {"digest": digest_bytes(text.encode()), "kind": kind, "text": text}
                for path, (kind, text) in self.FILES.items()}


PLUGINS = {"refunds": FakePlugin, "other": lambda: FakePlugin("other")}
# The triage the content below is classified with, as the refunds routing resolves it.
TRIAGED = {"verdict": "expert_correct", "cause": "policy_interpretation", "matching_rules": ["policy"],
           "resolved_route": "ruling:prompt,rules"}


def confirmed(reg, actor, body, *, field="decision", profile="refunds") -> dict:
    """`body` standing on `actor`'s confirmation: a session on its triggering
    case, the triage, a restatement of its statement and the actor's yes."""
    session = reg.open_session(profile, body["triggering_case"], field, run="run-1", actor=actor,
                               request_id=rid())
    triage = body.get("triage") or TRIAGED
    reg.classify(session, triage["verdict"], triage["cause"], actor=actor, request_id=rid())
    said = reg.turn(session, "assistant", "restatement", {"text": "So the ruling is:",
                                                         "statement": body["statement"]},
                    actor=actor, request_id=rid())
    yes = reg.confirm(session, restatement=said["n"], actor=actor, request_id=rid())
    return body | {"confirmation_turn": yes["id"], "triage": yes["body"]["triage"],
                   "statement": yes["body"]["statement"]}


def create(reg, body, *, actor="ana", profile="refunds"):
    """A ruling drafted by hand: the author confirms its statement in a session,
    then writes the content; the register's conflict review goes in last."""
    ruling = reg.create(profile, confirmed(reg, actor, body, profile=profile), actor=actor)
    return reg.review_conflicts(ruling.id, subject_id=reg.get(ruling.id).subject_id, actor=actor) if body.get("conflict_review") else ruling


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
        "triage": TRIAGED,
        "confirmation_turn": "turn_44",  # replaced by a real confirmation (see `confirmed`)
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


def new_register(path=":memory:", gate=None, profile=PROFILE) -> Register:
    reg = Register(path, identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=gate or SwitchGate(),
                   clock=Clock(), shipping=FakeShipping(), plugins=PLUGINS)
    reg.add_profile(profile, passing_report(profile))
    reg.add_profile(OTHER, passing_report(OTHER))
    return reg


def sign(reg, ruling_id, actor, capacity, decision, reason=""):
    if (capacity, decision) == ("author", "approve") and reg.get(ruling_id).state == "draft":
        reg.review_conflicts(ruling_id, subject_id=reg.get(ruling_id).subject_id, actor=actor)  # the author proposes with the current review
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
    rid_ = create(reg, content(patch_body=body or rid(), **over), actor=author).id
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
