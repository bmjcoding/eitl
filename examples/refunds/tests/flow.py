"""An evaluation run in-process, through the same steps ApprovalRun's activities
take (eitl.evaluation and eitl.effects), on a small golden set."""

import shutil
import sys
import tempfile
import uuid
from contextlib import closing
from dataclasses import dataclass, field, replace
from pathlib import Path

from eitl import conformance, golden
from eitl.seals import DEVELOPMENT_SEAL

from eitl.canonical import digest_bytes
from eitl.effects import effect_key, perform
from eitl.evaluation import (
    PluginCheck,
    PluginSubmit,
    drive,
    find_baseline,
    grade,
    membership_at,
    plan,
    policy_for,
    record_arm,
    record_evaluation,
    reviewer_labels,
    store_patches,
)
from eitl.evidence import (
    EvidenceGate,
    baseline_compatibility,
    candidate_repeats,
    classify_plan,
    results_by_pair,
)
from eitl.execution import ExecutionConfig, LocalExecutor
from eitl.identity import DEVELOPMENT_SIGNING, LocalIdentities
from eitl.ids import timestamp, utc_now
from eitl.register import Register
from eitl.sessions import ruling_patches
from refunds.harness import RefundsHarness
from refunds.plugin import GRADER_VERSION, RefundsPlugin

TARGET = Path(__file__).resolve().parents[1]
RULES = (TARGET / "rules/refunds.toml").read_text()
# case_002: EU subscription, changed mind. case_047: US hardware, changed mind, late.
# case_048 and case_049: US hardware, not as described, late (the experts want review).
GOLDEN = ("case_002", "case_047", "case_048", "case_049")
TRIGGERING = "case_048"
IDENTITIES = LocalIdentities({
    "ana": {"refunds": ["expert"]},
    "ben": {"refunds": ["expert"]},
    "cat": {"refunds": ["expert"]},
    "lee": {"refunds": ["expert", "expert_lead"]},
    "eng": {"refunds": ["engineer"]},
    "bot": {"refunds": ["platform"]},
}, aliases={"ana@sso": "ana"})
LATE = '[[rule]]\nid = "outside-window"'
# The ruling the planted disagreements call for.
RULING_RULES = RULES.replace(LATE, (
    '[[rule]]\nid = "late-hardware-mismatch"\n'
    'when = { product = "hardware", category = "not_as_described", outside_window = true }\n'
    'decision = "manual_review"\nreason_code = "NEEDS_REVIEW"\n\n' + LATE))
# Broader: every late hardware claim goes to review, so case_047 regresses too.
BROAD_RULES = RULES.replace(LATE, (
    '[[rule]]\nid = "late-hardware"\nwhen = { product = "hardware", outside_window = true }\n'
    'decision = "manual_review"\nreason_code = "NEEDS_REVIEW"\n\n' + LATE))
# Also sends every changed mind to review, outside the ruling's scope (case_002).
SPILL_RULES = BROAD_RULES.replace('[[rule]]\nid = "fraud-claim"', (
    '[[rule]]\nid = "changed-mind"\nwhen = { category = "changed_mind" }\n'
    'decision = "manual_review"\nreason_code = "NEEDS_REVIEW"\n\n[[rule]]\nid = "fraud-claim"'))
LOCAL = ExecutionConfig(interpreter=(sys.executable,))  # the local executor uses this host's Python
STATEMENT = "Late hardware claims that the item was not as described go to manual review."


def small_target(root: Path, *, stale=(), members=GOLDEN, old_stamps=(), min_cases=None,
                 tripwire_pct=None) -> Path:
    """A copy of the target with a small founding golden set. `stale` cases are
    flagged; `old_stamps` carry a policy stamp older than the membership's policy."""
    copy = root / "target"
    shutil.copytree(TARGET, copy, ignore=shutil.ignore_patterns("tests", "__pycache__"))
    founding = golden.parse((TARGET / "config/eitl/golden.toml").read_text())
    founding["cases"] = [c | {"stale": c["case_id"] in stale} | (
        {"policy_stamp": "refunds-v0"} if c["case_id"] in old_stamps else {})
        for c in founding["cases"] if c["case_id"] in members]
    (copy / "config/eitl/golden.toml").write_text(golden.render(founding))
    profile = copy / "config/eitl/profile.toml"
    if min_cases:
        profile.write_text(profile.read_text().replace("min_cases = 1", f"min_cases = {min_cases}"))
    if tripwire_pct:
        profile.write_text(profile.read_text().replace("tripwire_max_shift_pct = 10",
                                                       f"tripwire_max_shift_pct = {tripwire_pct}"))
    return copy


_REPORTS = {}


def conformance_report(target: Path = TARGET) -> conformance.ConformanceReport:
    """The conformance report of the refunds plugin over this target's profile,
    from one real run of the kit per distinct profile file."""
    key = (target / "config/eitl/profile.toml").read_bytes()
    if key not in _REPORTS:
        with tempfile.TemporaryDirectory() as tmp:
            plugin = RefundsPlugin(target, Path(tmp) / "kit.sqlite3", identities=IDENTITIES,
                                   executor=LocalExecutor(), execution=LOCAL)
            try:
                _REPORTS[key] = conformance.run(plugin, RefundsHarness(plugin))
            finally:
                plugin.close()
    return _REPORTS[key]


def adopt(register, membership_id, signers=("ana", "ben", "lee")) -> list[dict]:
    return [register.sign_founding(membership_id, actor=who, request_id=str(uuid.uuid4()))
            for who in signers]


@dataclass
class World:
    root: Path
    target: Path
    register: Register
    seed: int | None = None
    executor: LocalExecutor = field(default_factory=LocalExecutor)
    execution: ExecutionConfig = LOCAL
    clock: object = utc_now
    plugin_class: type = RefundsPlugin
    founding: str | None = None  # the founding membership's record id

    def plugin(self) -> RefundsPlugin:
        return self.plugin_class(self.target, self.root / "plugin.sqlite3", identities=IDENTITIES,
                                 executor=self.executor, execution=self.execution, seed=self.seed,
                                 clock=self.clock,
                             **({"provider": "fake-noisy", "model": "fake-noisy-1"}
                                if self.seed is not None else {}))

    @property
    def base(self) -> str:
        with closing(self.plugin()) as plugin:
            return plugin.describe()["source_ref"]

    def patches(self, rules: str) -> list[dict]:
        return [{"kind": "rules", "path": "rules/refunds.toml",
                 "base_digest": digest_bytes(RULES.encode()), "content": rules}]


def make_world(root: Path, *, stale=(), seed=None, gate=None, members=GOLDEN, adopted=True,
               old_stamps=(), min_cases=None, tripwire_pct=None, access=None) -> World:
    """A register, and the plugin over a small target. Its founding golden set is
    adopted by three people including the lead, unless `adopted` is false."""
    target = small_target(root, stale=stale, members=members, old_stamps=old_stamps, min_cases=min_cases,
                          tripwire_pct=tripwire_pct)
    register = Register(root / "register.sqlite3", identities=IDENTITIES,
                        signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=gate or EvidenceGate(),
                        plugins={"refunds": lambda: world.plugin()})
    world = World(root, target, register, seed)
    with closing(world.plugin()) as plugin:
        profile = plugin.profile()
        if access is not None:
            profile = replace(profile, access=access)
        register.add_profile(profile, conformance_report(target))
        world.founding = membership_at(register, plugin, "refunds", plugin.describe()["source_ref"])
    if adopted:
        adopt(register, world.founding)
    return world


def confirm(world: World, *, author="ana", statement=STATEMENT, triggering=TRIGGERING) -> str:
    """The author's session on the triggering case: triage, the ruling restated
    and the author's yes. Returns the session."""
    reg = world.register
    session = reg.open_session("refunds", triggering, "decision", run="run-1", actor=author,
                               request_id=str(uuid.uuid4()))
    reg.classify(session, "expert_correct", "policy_interpretation", actor=author, request_id=str(uuid.uuid4()))
    said = reg.turn(session, "assistant", "restatement", {"text": "So:", "statement": statement},
                    actor=author, request_id=str(uuid.uuid4()))
    reg.confirm(session, restatement=said["n"], actor=author, request_id=str(uuid.uuid4()))
    return session


def create_ruling(world: World, patches, *, author="ana", statement=STATEMENT,
                  scope=None, triggering=TRIGGERING) -> str:
    """A ruling from its author's confirmed session, its patches written by hand
    (against whatever base the test evaluates it on), then the register's
    conflict review."""
    reg = world.register
    session = confirm(world, author=author, statement=statement, triggering=triggering)
    yes = reg.session(session, actor=author)["confirmation"]
    ruling = reg.create("refunds", {
        "statement": yes["body"]["statement"], "scope": scope or {"region": ["US"], "product": ["hardware"]},
        "triggering_case": triggering, "triage": yes["body"]["triage"], "confirmation_turn": yes["id"],
        "patches": ruling_patches(patches), "expected_value_revisions": [], "conflict_review": None,
        "dry_runs": [], "evidence": None, "supersedes": None}, actor=author)
    return reg.review_conflicts(ruling.id, subject_id=reg.get(ruling.id).subject_id, actor=author).id


def evaluate(world: World, ruling_id: str, patches, *, workflow_id: str, repeats=None,
             tier="full", reviewer=None, noise_floor_id=None, candidate_cases=None, base=None) -> str:
    """check -> baseline (reused when compatible) -> candidate -> grade -> review -> record."""
    reg = world.register
    ruling = reg.get(ruling_id)
    base = base or world.base
    with closing(world.plugin()) as plugin:
        plan_ = plan(reg, plugin, profile="refunds", version=1, golden_ref=base,
                     triggering_case=ruling.content["triggering_case"])
    policy = policy_for(reg, "refunds", 1)
    repeats = repeats or plan_["repeats"]
    scope = f"approval/refunds/{ruling_id}"
    reg.ledger.reserve(scope, workflow_id)  # as start_approval_run does

    def effect(activity_id, target, request):
        key = effect_key("test", workflow_id, activity_id)
        return key, perform(reg, target, key, scope=scope,
                            workflow_id=workflow_id, occurrence=activity_id, kind=target.name,
                            request=request, deadline=None)

    checks = {}
    for name, patch_list in (("reference", []), ("candidate", patches)):
        _, checks[name] = effect(f"check/{name}", PluginCheck(world.plugin),
                                 {"base_ref": base, "patch_set_id": store_patches(reg, patch_list)})
    arms, arm_repeats = {}, repeats
    for arm, check in (("baseline", checks["reference"]), ("candidate", checks["candidate"])):
        if arm == "candidate":
            graded = [reg.record(g, "grading")
                      for g in reg.record(arms["baseline"], "baseline")["grading_ids"]]
            arm_repeats = candidate_repeats(results_by_pair(graded), plan_["cases"], plan_["criteria"],
                                            repeats)
        if arm == "baseline":
            arms[arm] = find_baseline(reg, baseline_compatibility(
                execution_digest=check["execution_digest"], case_ids=plan_["cases"], policy=policy,
                answer_key_ref=base, grader_version=GRADER_VERSION))
            if arms[arm]:
                continue
        cases = candidate_cases if arm == "candidate" and candidate_cases else plan_["cases"]
        key, submitted = effect(f"submit/{arm}/0", PluginSubmit(world.plugin), {
            "kind": "baseline" if arm == "baseline" else "dry_run", "check_id": check["check_id"],
            "case_ids": cases, "repeats": arm_repeats, "tier": tier})
        with closing(world.plugin()) as plugin:
            op = drive(reg, plugin, parent_key=key, operation_id=submitted["operation_id"])
            graded = grade(reg, plugin, operation_id=submitted["operation_id"], answer_key_ref=base)
        arms[arm] = record_arm(reg, arm, check_id=check["check_id"],
                               operation_record_ids=[op["operation_record_id"]],
                               grading_ids=[graded["grading_id"]], policy=policy, case_ids=plan_["cases"])
    reviewer_ids = []
    regressions = regressed(reg, arms["baseline"], arms["candidate"], plan_)
    if reviewer and regressions:
        with closing(world.plugin()) as plugin:
            reviewer_ids.append(reviewer_labels(
                reg, plugin, reviewer, ruling_id=ruling_id, version=ruling.version,
                regressions=regressions, baseline_id=arms["baseline"],
                candidate_id=arms["candidate"], actor="ana")["reviewer_record_id"])
    request = {"profile": "refunds", "profile_version": 1, "ruling_id": ruling_id,
               "ruling_version": ruling.version, "base_ref": base, "golden_ref": base,
               "triggering_case": ruling.content["triggering_case"], "tier": tier}
    evaluation = record_evaluation(reg, workflow_id=workflow_id, request=request, plan_=plan_,
                             check_ids={k: v["check_id"] for k, v in checks.items()},
                             baseline_id=arms["baseline"], candidate_id=arms["candidate"],
                             reviewer_record_ids=reviewer_ids, noise_floor_id=noise_floor_id,
                             created_at=timestamp(utc_now()).replace("Z", "+00:00"))
    reg.ledger.release(workflow_id)  # the run has closed; released once everything settled
    return evaluation


def regressed(reg, baseline_id, candidate_id, plan_) -> dict[str, list[str]]:
    base = [reg.record(g, "grading") for g in reg.record(baseline_id, "baseline")["grading_ids"]]
    cand = [reg.record(g, "grading") for g in reg.record(candidate_id, "candidate")["grading_ids"]]
    out = {}
    for (case, crit), (cls, _) in classify_plan(plan_["cases"], plan_["criteria"],
                                                results_by_pair(base), results_by_pair(cand)).items():
        if cls == "regression":
            out.setdefault(case, []).append(crit)
    return out


def pin(world: World, ruling_id: str, evaluation_id: str, *, actor=None) -> str:
    """The author pins an evaluation's evidence into the ruling: a new subject."""
    reg = world.register
    ctx = reg.record(evaluation_id, "evaluation")
    ruling = reg.get(ruling_id)
    check = reg.record(ctx["check_evidence_id"], "check")
    evidence = {
        "base_commit": ctx["base_ref"],
        "candidate_manifest": check["execution_digest"],
        "check_evidence_id": ctx["check_evidence_id"],
        "baseline_id": ctx["baseline_id"],
        "candidate_evidence_id": ctx["candidate_evidence_id"],
        "evaluation_context_id": evaluation_id,
        "policy_version": ctx["policy"]["version"],
        "grading_record_ids": sorted(ctx["grading"]["baseline"] + ctx["grading"]["candidate"]),
        "reviewer_record_ids": ctx["reviewer_record_ids"],
        "adjudication_ids": [],
    }
    content = ruling.content | {"evidence": evidence, "dry_runs": [evaluation_id],
                                "expected_value_revisions": ctx["expected_value_revisions"]}
    return reg.edit(ruling_id, content, actor=actor or ruling.author).subject_id
