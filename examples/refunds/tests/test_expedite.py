"""Step 4: the expedited path (EITL-30), drained deploys and rollback, end to end
on the refunds target with a local repository and the local coordinator."""

from contextlib import closing

import pytest

from eitl.effects import effect_key, perform
from eitl.evaluation import PluginCheck, keep, materialise, regrade, store_patches
from eitl.evidence import EvidenceGate, record
from eitl.ids import timestamp, utc_now
from eitl.effects import EffectFailed
from eitl.ledger import LedgerRefused
from eitl.register import Refused
from eitl.release import MAIN
from flow import BROAD_RULES, RULES, RULING_RULES, create_ruling, make_world, pin
from shipping import Shop
from test_evidence import VALUE, Switch, clear, evaluated, manifest_for, qualified, sign, sign_revision

# End-to-end on the refunds target with real sandboxed attempts: the deep tier
# (`uv run --group temporal pytest -m deep`); step acceptance needs all three tiers.
pytestmark = pytest.mark.deep

LOOSE = 80  # a tripwire this profile sets wide enough for a four-case golden set


def expedited(reg, ruling_id, *, cleared=True):
    sign(reg, ruling_id, "ana", "author")
    if cleared:
        clear(reg, ruling_id)
    sign(reg, ruling_id, "ben", "validator")
    sign(reg, ruling_id, "ana", "author", "expedite")
    sign(reg, ruling_id, "ben", "validator", "expedite")
    assert reg.get(ruling_id).state == "expedited"


def test_an_expedited_ruling_ships_alone_through_a_drained_deploy(tmp_path):
    world = make_world(tmp_path, tripwire_pct=LOOSE)
    shop = Shop(world)
    reg, repo = shop.reg, shop.repo
    ruling_id, _ = evaluated(world, RULING_RULES)
    expedited(reg, ruling_id)
    before = repo.ref(MAIN)
    assert shop.expedite(ruling_id) == "merged"
    head = reg.main_head("refunds")
    assert repo.ref(MAIN) == head["commit"] and repo.parent(head["commit"]) == before
    changed = {p for p, sha in repo.files(head["commit"]).items() if repo.files(before).get(p) != sha}
    assert changed == {"rules/refunds.toml"}  # alone: only this ruling's change
    assert repo.message(head["commit"]).startswith(ruling_id)
    assert shop.coordinator.active("refunds") == {"build": head["commit"], "ruleset": head["ref"],
                                                  "held_by": None}
    assert shop.coordinator.begin_run("refunds", "w1")["build"] == head["commit"]


def test_only_a_drained_deploy_of_the_planned_build_completes_an_expedite(tmp_path):
    """A genuine deploy of something else (here, unchanged main) completes nothing:
    without a plan there's nothing to complete, and with one only a switched
    deploy of exactly its build and ruleset does. A completion is receipted: a
    retry returns the original result, a different one is refused."""
    world = make_world(tmp_path, tripwire_pct=LOOSE)
    shop = Shop(world)
    reg, repo = shop.reg, shop.repo
    ruling_id, _ = evaluated(world, RULING_RULES)
    expedited(reg, ruling_id)
    main = repo.ref(MAIN)
    _, unrelated = shop.deploy({"commit": main, "ref": world.base})  # genuine, switched, the wrong build
    with pytest.raises(Refused, match="no_plan"):
        reg.complete_expedited(ruling_id, actor="bot", deploy_key=unrelated)
    plan = shop.plan(ruling_id)
    assert plan["passed"] and plan["build"]["commit"] != main and plan["base"]["commit"] == main
    assert shop.plan(ruling_id) == plan  # the same plan, from its receipt
    with pytest.raises(Refused, match="not_deployed"):
        reg.complete_expedited(ruling_id, actor="bot", deploy_key=unrelated)
    assert reg.get(ruling_id).state == "expedited" and reg.main_head("refunds")["commit"] == main
    _, planned = shop.dispatch(ruling_id)
    first = reg.complete_expedited(ruling_id, actor="bot", deploy_key=planned)
    assert first == {"state": "merged", "main": plan["build"]["commit"]}
    assert reg.complete_expedited(ruling_id, actor="bot", deploy_key=planned) == first  # a lost answer, retried
    with pytest.raises(LedgerRefused, match="changed_request"):
        reg.complete_expedited(ruling_id, actor="bot", deploy_key=unrelated)


def failing_invariant(world, reg):
    """A ruling whose check fails an invariant, beside otherwise complete evidence."""
    good, evaluation = evaluated(world, RULING_RULES)
    bad = world.patches(RULES.replace('when = { account_status = "closed" }', 'when = { account_status = "x" }'))
    reg.ledger.reserve("s", "wf-bad")
    check = perform(reg, PluginCheck(world.plugin), effect_key("test", "wf-bad", "check"), scope="s",
                    workflow_id="wf-bad", occurrence="check", kind="check", deadline=None,
                    request={"base_ref": world.base, "patch_set_id": store_patches(reg, bad)})
    ruling_id = create_ruling(world, bad)
    forged = record("evaluation", {**reg.record(evaluation, "evaluation"), "ruling": {"id": ruling_id, "version": 1},
                                   "check_evidence_id": check["check_id"]})
    keep(reg, [forged])
    pin(world, ruling_id, forged["id"])
    return ruling_id


@pytest.mark.parametrize("flaw", ["failing_invariant", "undecided", "tripped_and_cleared"])
def test_expedite_with_a_failing_gate_returns_to_validated_and_ships_nothing(tmp_path, flaw):
    """EITL-30: a failing invariant, an undecided required result, or a tripwire the
    lead cleared for the normal route: the expedited gate refuses, the ruling
    returns to validated, and nothing is deployed or merged."""
    switch = Switch()  # every gate passes until the expedited deploy checks for real
    world = make_world(tmp_path, gate=switch)
    shop, reg = Shop(world), world.register
    if flaw == "failing_invariant":
        ruling_id = failing_invariant(world, reg)
    else:
        ruling_id, _ = evaluated(world, RULING_RULES, repeats=1 if flaw == "undecided" else None)
    expedited(reg, ruling_id, cleared=flaw == "tripped_and_cleared")
    before = (shop.repo.ref(MAIN), shop.coordinator.active("refunds"))
    switch.real = EvidenceGate()
    assert shop.plan(ruling_id) == {"passed": False}  # the gate refuses before any plan exists
    assert shop.expedite(ruling_id) == "validated"
    last = reg.get(ruling_id).history[-1]
    assert (last.kind, last.to_state) == ("expedite_gate_failed", "validated")
    assert {"failing_invariant": "a check or invariant failed", "undecided": "case_048: decision undecided",
            "tripped_and_cleared": "the tripwire tripped; an expedited ruling can't ship past it"}[flaw] in last.reason
    assert (shop.repo.ref(MAIN), shop.coordinator.active("refunds")) == before
    assert shop.coordinator.receipt("anything") is None and not [
        e for e in reg.ledger.effects() if e.target == "coordinator.deploy"]


def test_an_expedited_ruling_must_ship_onto_main_as_it_is(tmp_path):
    """Its evidence base must be main: one evaluated elsewhere returns to validated."""
    world = make_world(tmp_path, tripwire_pct=LOOSE)
    shop, reg = Shop(world), world.register
    first, _ = evaluated(world, RULING_RULES)
    second, _ = evaluated(world, RULING_RULES, statement="Late hardware mismatches get a person.")
    expedited(reg, first)
    expedited(reg, second)
    assert shop.expedite(first) == "merged"  # main moved under the second one
    assert shop.expedite(second) == "validated"
    assert "it doesn't ship alone onto main" in reg.get(second).history[-1].reason


def test_rollback_redeploys_the_prior_build_reverts_the_commit_and_drops_its_rewrites(tmp_path):
    world = make_world(tmp_path, tripwire_pct=LOOSE)
    shop, reg, repo = Shop(world), world.register, None
    repo = shop.repo
    # A ruling with a signed golden rewrite of case_047, through the layered order.
    ruling_id, evaluation = evaluated(world, BROAD_RULES, reviewer=qualified(world))
    manifest = manifest_for(world, evaluation, "case_047")
    sign_revision(reg, manifest, "ana", "author")
    sign_revision(reg, manifest, "ben", "validator")
    with closing(world.plugin()) as plugin:
        made = materialise(reg, plugin, manifest["id"], VALUE, answer_key_ref=world.base, request_id="m-1")
        pin(world, ruling_id, regrade(reg, plugin, evaluation, answer_key_ref=made["answer_key_ref"],
                                      created_at=timestamp(utc_now())))
    expedited(reg, ruling_id)
    prior = repo.ref(MAIN)
    assert shop.expedite(ruling_id) == "merged"
    rewrite = {"rev_id": made["rev_id"], "content_hash": made["content_hash"]}
    assert reg.active_rewrites("refunds") == [rewrite]
    shipped = reg.main_head("refunds")
    assert {p for p, sha in repo.files(shipped["commit"]).items() if repo.files(prior).get(p) != sha} == {
        "rules/refunds.toml", "expected/answer_key.jsonl"}  # the rewrite rides in the ruling's commit

    assert shop.rollback(ruling_id) == "reverted"
    assert shop.coordinator.active("refunds")["build"] == prior  # the prior build, drained
    assert reg.active_rewrites("refunds") == []
    reverted = reg.main_head("refunds")
    assert repo.ref(MAIN) == reverted["commit"] and repo.parent(reverted["commit"]) == shipped["commit"]
    assert reverted["ref"] == world.base  # the revert restores the tree, answer key included
    assert repo.message(reverted["commit"]).startswith(f"Revert {ruling_id}")


def test_a_plan_holds_main_from_planning_to_completion(tmp_path):
    """The reviewer's stale plan: plan A, then try to ship B and come back to A.
    While A's plan holds main, B can't be planned, nor can a merge or revert move
    main; once A completes, B's base isn't main any more and it returns to
    validated, so A's old-base build can never be deployed over B's."""
    world = make_world(tmp_path, tripwire_pct=LOOSE)
    shop = Shop(world)
    reg = shop.reg
    first, _ = evaluated(world, RULING_RULES)
    second, _ = evaluated(world, RULING_RULES.replace('id = "late-hardware-mismatch"', 'id = "late-hardware-v2"'),
                          statement="Late hardware mismatches go to manual review, second ruling.")
    expedited(reg, first)
    expedited(reg, second)
    plan = shop.plan(first)
    assert plan["passed"] and plan["from_build"] == shop.repo.ref(MAIN)
    with pytest.raises(Refused, match="expedite_in_flight"):
        shop.expedite(second)
    assert reg.get(second).state == "expedited" and shop.coordinator.active("refunds")["build"] == plan["from_build"]
    assert shop.expedite(first) == "merged"
    assert shop.expedite(second) == "validated"  # its evidence base is no longer main
    assert shop.coordinator.active("refunds")["build"] == reg.main_head("refunds")["commit"] == plan["build"]["commit"]


def test_dispatch_authorizes_again_and_the_coordinator_fences_the_from_build(tmp_path):
    world = make_world(tmp_path, tripwire_pct=LOOSE)
    shop = Shop(world)
    reg = shop.reg
    ruling_id, evaluation = evaluated(world, RULING_RULES)
    expedited(reg, ruling_id)
    plan = shop.plan(ruling_id)
    # Something else is deployed meanwhile: the coordinator now serves another build.
    shop.deploy({"commit": shop.repo.ref(MAIN), "ref": world.base}, command="hotfix")
    other = shop.repo.commit(shop.repo.git("rev-parse", f"{shop.repo.ref(MAIN)}^{{tree}}"), shop.repo.ref(MAIN),
                             "a build the platform didn't plan\n")
    shop.deploy({"commit": other, "ref": world.base})
    assert shop.plan(ruling_id) == plan  # a retry never refreshes the plan's from-build
    with pytest.raises(EffectFailed, match="refused"):  # the coordinator refuses: it serves `other`
        shop.dispatch(ruling_id)
    assert shop.coordinator.active("refunds")["build"] == other and reg.get(ruling_id).state == "expedited"

    # And the gate is asked again where the command is claimed: an unsettled effect
    # behind the evidence now makes it undecided, so nothing is claimed.
    world2 = make_world(tmp_path / "two", tripwire_pct=LOOSE)
    shop2 = Shop(world2)
    ruling_id, evaluation = evaluated(world2, RULING_RULES)
    expedited(shop2.reg, ruling_id)
    assert shop2.plan(ruling_id)["passed"]
    workflow_id = shop2.reg.record(evaluation, "evaluation")["workflow_id"]
    shop2.reg.ledger.claim("eitl-late", scope="s", workflow_id=workflow_id, occurrence="late", kind="k",
                           target="t", request_digest="d", receipts=False, deadline=None)
    assert shop2.dispatch(ruling_id)[0] is None
    assert shop2.reg.get(ruling_id).state == "validated"
    assert not [e for e in shop2.reg.ledger.effects() if e.target == "coordinator.deploy"]
