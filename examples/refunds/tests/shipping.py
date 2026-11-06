"""Shipping in-process: the target's repository, the branch builder, the release's
full run, an engineering patch's full run, drained deploys and expedites, through
the same steps the ReleaseCandidate, EngineeringRun, Deploy and Expedite
workflows take."""

import uuid
from contextlib import closing
from datetime import timedelta

from eitl import golden
from eitl.seals import DEVELOPMENT_SEAL

from eitl.deploy import CoordinatorDeploy, LocalCoordinator
from eitl.effects import OUTSIDE_TEMPORAL, effect_key, perform
from eitl.evaluation import (
    PluginCheck,
    PluginSubmit,
    drive,
    grade,
    policy_for,
    record_arm,
    store_patches,
)
from eitl.evidence import candidate_repeats, results_by_pair
from eitl.git import Repo
from eitl.identity import DEVELOPMENT_SIGNING
from eitl.ids import timestamp, utc_now
from eitl.register import Register
from eitl.release import MAIN, GitRef, GitShipping, branch, move, record_engineering_run, record_release_run
from eitl.canonical import digest
from flow import IDENTITIES, World

PROFILE = {"name": "refunds", "version": 1}


def rid() -> str:
    return str(uuid.uuid4())


class Shop:
    """The target's repository (created by the platform, which is its only writer)
    seeded with the plugin's tree as main; the register reopened with that
    repository as its source-control boundary; a git adapter; and the target's
    deploy coordinator serving main."""

    def __init__(self, world: World, *, drain_timeout=timedelta(seconds=2), shipping=GitShipping,
                 workers=("w1",)):
        self.world = world
        self.repo = Repo.init(world.root / "target.git")
        with closing(world.plugin()) as plugin:
            tree = plugin.export_tree(world.base, self.repo)
        self.repo.update(MAIN, self.repo.commit(tree, None, "the target\n"), None, "seed")
        self.shipping = shipping(self.repo, world.plugin)
        gates = world.register._gates
        world.register.close()
        world.register = self.reg = Register(world.root / "register.sqlite3", identities=IDENTITIES,
                                             signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True,
                                             gates=gates, shipping=self.shipping,
                                             plugins={"refunds": world.plugin})
        self.git = GitRef(self.repo, self.reg.ledger)
        self.coordinator = LocalCoordinator(world.root / "coordinator.sqlite3", drain_timeout=drain_timeout)
        self.coordinator.install("refunds", self.repo.ref(MAIN), world.base)
        self.workers = workers  # in-process deploys report for them while draining
        for worker in workers:
            self.coordinator.add_worker("refunds", worker)
        self.reg.observe_main("refunds")

    def base(self) -> str:
        """The release base a new dry run starts from."""
        return self.reg.release_base("refunds")["ref"]

    def move(self, ref: str):
        return move(self.reg, self.git, "refunds", ref)

    # -- the release ------------------------------------------------------------------

    def build(self, period: str):
        rc = self.reg.build_release_candidate("refunds", period, actor="bot")
        self.move(branch("refunds", period))
        return rc

    def drop(self, item_id: str, reason="breaks billing"):
        rc = self.reg.drop(item_id, actor="eng", reason=reason)
        self.move(branch("refunds", rc.id.split("/")[1]))
        return rc

    def merge(self, period: str):
        rc = self.reg.merge_release("refunds", period, actor="eng")
        self.move(MAIN)
        return rc

    def review(self, period: str):
        manifest = self.reg.release_review_manifest("refunds", period)
        self.reg.review_release("refunds", period, manifest_id=digest(manifest), actor="lee", request_id=rid())
        return manifest

    def full_run(self, period: str) -> str:
        """The head against the release reference (main), both graded against the
        head's answer key, over the head's governed membership."""
        reg = self.reg
        rc = reg.release_candidate("refunds", period)
        head, main = rc.head, rc.main
        workflow_id = f"release-run/{period}/{head['commit']}"
        reg.ledger.reserve(f"release/refunds/{period}", workflow_id)
        cases = golden.split(reg.record(head["membership"], "golden")["membership"])[0]
        checks, arms = self._compare(workflow_id, f"release/refunds/{period}", cases, head["ref"],
                                     {"reference": (main["ref"], []), "candidate": (head["ref"], [])})
        run = record_release_run(
            reg, profile=PROFILE, period=period, workflow_id=workflow_id,
            head={"commit": head["commit"], "ref": head["ref"]}, checks=checks, baseline_id=arms["baseline"],
            candidate_id=arms["candidate"], created_at=timestamp(utc_now()).replace("Z", "+00:00"))
        reg.ledger.release(workflow_id)
        return run

    def engineering_run(self, patch_id: str) -> str:
        """An engineering patch's full run, as the EngineeringRun workflow takes it:
        the release base against the patch on it, over the base's governed
        membership, both graded against the base's answer key."""
        reg = self.reg
        base = reg.release_base("refunds")
        workflow_id = f"engineering-run/{patch_id}/{base['ref']}"
        scope = f"engineering/refunds/{patch_id}"
        reg.ledger.reserve(scope, workflow_id)
        checks, arms = self._compare(workflow_id, scope, golden.split(base["membership"])[0], base["ref"], {
            "reference": (base["ref"], []),
            "candidate": (base["ref"], reg.record(patch_id, "engineering_patch")["patches"])})
        run = record_engineering_run(
            reg, patch_id=patch_id, workflow_id=workflow_id, base=base, checks=checks,
            baseline_id=arms["baseline"], candidate_id=arms["candidate"],
            created_at=timestamp(utc_now()).replace("Z", "+00:00"))
        reg.ledger.release(workflow_id)
        return run

    def _compare(self, workflow_id, scope, cases, answer_key_ref, trees) -> tuple[dict, dict]:
        """Both checks (base and patches), then the baseline and candidate arms, each
        submitted, driven and graded against `answer_key_ref`, as _Run._compare does."""
        reg, world = self.reg, self.world
        policy = policy_for(reg, "refunds", 1)
        crits = [c["id"] for c in policy.required]

        def effect(activity_id, target, request):
            key = effect_key("test", workflow_id, activity_id)
            return key, perform(reg, target, key, scope=scope, workflow_id=workflow_id, occurrence=activity_id,
                                kind=target.name, request=request, deadline=None)

        checks = {name: effect(f"check/{name}", PluginCheck(world.plugin),
                               {"base_ref": ref, "patch_set_id": store_patches(reg, patches)})[1]
                  for name, (ref, patches) in trees.items()}
        arms = {}
        for arm, check, kind in (("baseline", checks["reference"], "baseline"),
                                 ("candidate", checks["candidate"], "dry_run")):
            repeats = policy.start_repeats() if arm == "baseline" else candidate_repeats(
                results_by_pair([reg.record(g, "grading") for g in reg.record(arms["baseline"], "baseline")
                                 ["grading_ids"]]), cases, crits, policy.start_repeats())
            key, submitted = effect(f"submit/{arm}/0", PluginSubmit(world.plugin), {
                "kind": kind, "check_id": check["check_id"], "case_ids": cases, "repeats": repeats,
                "tier": "full"})
            with closing(world.plugin()) as plugin:
                op = drive(reg, plugin, parent_key=key, operation_id=submitted["operation_id"])
                graded = grade(reg, plugin, operation_id=submitted["operation_id"], answer_key_ref=answer_key_ref)
            arms[arm] = record_arm(reg, arm, check_id=check["check_id"], operation_record_ids=[
                op["operation_record_id"]], grading_ids=[graded["grading_id"]], policy=policy, case_ids=cases)
        return {k: v["check_id"] for k, v in checks.items()}, arms

    def ship(self, period: str):
        self.full_run(period)
        self.review(period)
        return self.merge(period)

    # -- deploys and expedites -----------------------------------------------------------

    def deploy(self, to: dict, *, command: str | None = None) -> tuple[dict, str]:
        """One drained deploy of `to` ({commit, ref}), from the build the coordinator
        serves. The worker reports while the drain runs."""
        request = {"profile": "refunds", "from_build": self.coordinator.active("refunds")["build"],
                   "to_build": to["commit"], "ruleset": to["ref"]}
        workflow_id = f"{OUTSIDE_TEMPORAL}/deploy/{command or digest(request)}"
        self.reg.ledger.reserve("deploy/refunds", workflow_id)
        key = effect_key("deploy", workflow_id, "deploy")
        try:
            return perform(self.reg, CoordinatorDeploy(self.coordinator, self._reports),
                           key, scope="deploy/refunds", workflow_id=workflow_id, occurrence="deploy",
                           kind="deploy", request=request, deadline=None), key
        finally:
            self.reg.ledger.release(workflow_id)

    def _reports(self):
        for worker in self.workers:
            self.coordinator.report(worker)

    def plan(self, ruling_id: str) -> dict:
        return self.reg.check_expedite(ruling_id, actor="bot", serving=self.coordinator.active("refunds")["build"])

    def dispatch(self, ruling_id: str) -> tuple[dict | None, str]:
        """The plan's deploy: authorized and claimed by the register, then drained by
        the coordinator, which refuses a from-build it isn't serving."""
        workflow_id = f"{OUTSIDE_TEMPORAL}/expedite/{self.reg.get(ruling_id).subject_id}"
        self.reg.ledger.reserve("deploy/refunds", workflow_id)
        key = effect_key("deploy", workflow_id, "deploy")
        try:
            authorized = self.reg.dispatch_expedite(ruling_id, actor="bot", key=key, scope="deploy/refunds",
                                                    workflow_id=workflow_id)
            if not authorized["passed"]:
                return None, key
            return perform(self.reg, CoordinatorDeploy(self.coordinator, self._reports), key,
                           scope="deploy/refunds", workflow_id=workflow_id, occurrence="deploy", kind="deploy",
                           request=authorized["request"], deadline=None), key
        finally:
            self.reg.ledger.release(workflow_id)

    def expedite(self, ruling_id: str) -> str:
        """The expedited path: the gate and one receipted plan; the plan's deploy,
        authorized again where its command is claimed; completion of that plan only."""
        reg = self.reg
        if not self.plan(ruling_id)["passed"]:
            return reg.get(ruling_id).state
        result, key = self.dispatch(ruling_id)
        if result is None or result["status"] != "switched":
            return reg.get(ruling_id).state
        reg.complete_expedited(ruling_id, actor="bot", deploy_key=key)
        self.move(MAIN)
        return reg.get(ruling_id).state

    def rollback(self, ruling_id: str, reason="production problem") -> str:
        """The same drained deploy of the prior build, plus a revert of the ruling's commit."""
        reg = self.reg
        prior = self.repo.parent(reg.commit_of(ruling_id))
        self.deploy({"commit": prior, "ref": self.shipping.describe("refunds", prior)["ref"]})
        reg.revert(ruling_id, actor="eng", reason=reason)
        self.move(MAIN)
        return reg.get(ruling_id).state


def independent_arm(shop, check_id: str, cases, kind: str, repeats: int, answer_key_ref: str) -> str:
    """A genuine arm recorded outside any release run: its own submission, real
    executions, graded against `answer_key_ref`."""
    reg = shop.reg
    workflow_id = "independent/" + rid()
    scope = "independent/" + workflow_id
    reg.ledger.reserve(scope, workflow_id)
    key = effect_key("test", workflow_id, "submit")
    submitted = perform(reg, PluginSubmit(shop.world.plugin), key, scope=scope, workflow_id=workflow_id,
                        occurrence="submit", kind="submit", deadline=None, request={
                            "kind": "baseline" if kind == "baseline" else "dry_run", "check_id": check_id,
                            "case_ids": list(cases), "repeats": repeats, "tier": "full"})
    with closing(shop.world.plugin()) as plugin:
        op = drive(reg, plugin, parent_key=key, operation_id=submitted["operation_id"])
        graded = grade(reg, plugin, operation_id=submitted["operation_id"], answer_key_ref=answer_key_ref)
    arm = record_arm(reg, kind, check_id=check_id, operation_record_ids=[op["operation_record_id"]],
                     grading_ids=[graded["grading_id"]], policy=policy_for(reg, "refunds", 1), case_ids=cases)
    reg.ledger.release(workflow_id)
    return arm


def paused_sender(db, repo_path, ref, reached, go):
    """A sender in its own process: claims its move of `ref`, then stops before git
    until `go` (or until it is killed)."""
    from eitl.gates import NoEvidence
    repo = Repo(repo_path)
    reg = Register(db, identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=NoEvidence())

    class Paused(GitRef):
        def perform(self, key, request, register):
            reached.set()
            go.wait(60)
            return super().perform(key, request, register)
    move(reg, Paused(repo, reg.ledger), "refunds", ref)
