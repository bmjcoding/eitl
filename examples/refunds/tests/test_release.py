"""Step 4: the release candidate, end to end on the refunds target, a local bare
repository standing in for source control, and the real EvidenceGate
(EITL-29; EITL-14 and EITL-25's shipping as a patch; the release base).

Tests that only read share one completed candidate (`completed`), which they must
not change; the fixture checks that at the end. Tests that drop, merge or forge
build their own world."""

from contextlib import closing
from types import SimpleNamespace

import pytest

from eitl.canonical import digest
from eitl.evaluation import membership_at, policy_for, record_arm
from eitl.evidence import _resources, record, value_report
from eitl.register import Refused, StaleSubject
from eitl.release import MAIN, GitShipping, branch, pr_message
from flow import RULING_RULES, STATEMENT, create_ruling, evaluate, make_world, pin
from shipping import Shop, independent_arm, rid
from test_evidence import clear, sign

# End-to-end on the refunds target with real sandboxed attempts: the deep tier
# (`uv run --group temporal pytest -m deep`); step acceptance needs all three tiers.
pytestmark = pytest.mark.deep

MEMBERS = ("case_002", "case_047", "case_049")  # the triggering case_048 isn't a member yet
US_HW = {"region": "US", "product": "hardware"}


@pytest.fixture
def shop(tmp_path):
    world = make_world(tmp_path, members=MEMBERS)
    shop = Shop(world)
    yield shop
    shop.reg.close()


def add_case(shop, case_id, *, proposer="ana", validator="ben") -> str:
    """A membership change from the release base: proposed, then validated by another expert."""
    reg = shop.reg
    with closing(shop.world.plugin()) as plugin:
        membership = membership_at(reg, plugin, "refunds", shop.base())
    change = reg.propose_golden_change(membership, op="add", case_id=case_id, strata=US_HW,
                                       actor=proposer, request_id=rid())
    reg.sign_golden_change(change, actor=validator, request_id=rid())
    return change


def validated_ruling(shop, *, base=None) -> str:
    """The ruling the answer key calls for, evaluated on the release base and validated."""
    world, reg = shop.world, shop.reg
    patches = world.patches(RULING_RULES)
    ruling_id = create_ruling(world, patches)
    evaluation = evaluate(world, ruling_id, patches, workflow_id=f"wf-{ruling_id}", base=base or shop.base())
    pin(world, ruling_id, evaluation)
    sign(reg, ruling_id, "ana", "author")
    clear(reg, ruling_id)
    sign(reg, ruling_id, "ben", "validator")
    assert reg.get(ruling_id).state == "validated"
    return ruling_id


@pytest.fixture(scope="module")
def completed(tmp_path_factory):
    """One candidate, built and fully run, for tests that only read it."""
    world = make_world(tmp_path_factory.mktemp("completed"), members=MEMBERS)
    shop = Shop(world)
    ruling_id = validated_ruling(shop)
    preview = shop.reg.release_base("refunds")  # the derived base before the cutoff...
    rc = shop.build("2026-W45")
    assert {k: rc.head[k] for k in ("commit", "ref")} == {k: preview[k] for k in ("commit", "ref")}  # ...is it
    run_id = shop.full_run("2026-W45")
    before = list(shop.reg._db.iterdump())
    yield SimpleNamespace(shop=shop, reg=shop.reg, ruling_id=ruling_id, rc=rc, run_id=run_id)
    assert list(shop.reg._db.iterdump()) == before, "a read-only test changed the shared candidate"
    shop.reg.close()


def test_merge_needs_the_latest_full_run_to_match_the_head(shop):
    """EITL-29: drop a commit and merge without a rerun: refused."""
    reg, repo = shop.reg, shop.repo
    change = add_case(shop, "case_050")
    ruling_id = validated_ruling(shop)  # evaluated on main plus the approved change
    rc = shop.build("2026-W45")
    assert rc.included == (change, ruling_id)
    assert repo.ref(branch("refunds", "2026-W45")) == rc.head["commit"]
    message = repo.message(rc.head["commit"])
    assert message.startswith(f"{ruling_id}: {STATEMENT}")  # one commit per item, id and statement
    assert repo.parent(rc.head["commit"]) == rc.items[0]["commit"]
    assert repo.parent(rc.items[0]["commit"]) == rc.main["commit"]

    with pytest.raises(Refused, match="no_full_run"):  # no run yet
        reg.merge_release("refunds", "2026-W45", actor="eng")
    shop.full_run("2026-W45")
    with pytest.raises(Refused, match="review"):  # the run, but no final review of it
        reg.merge_release("refunds", "2026-W45", actor="eng")
    reviewed = shop.review("2026-W45")
    assert reviewed["head"] == rc.head and [i["id"] for i in reviewed["items"]] == [change, ruling_id]

    # Engineering drops the ruling's commit: the head moves down to the change's commit.
    joined = reg.record(rc.items[1]["membership"], "golden")["digest"]
    assert reg.golden_governed("refunds", joined)
    dropped = shop.drop(ruling_id)
    assert not reg.golden_governed("refunds", joined)  # its join stands only while the ruling does
    assert reg.get(ruling_id).state == "draft"
    assert reg.get(ruling_id).history[-1].reason == "breaks billing"
    assert dropped.included == (change,) and dropped.head["commit"] == rc.items[0]["commit"]
    assert repo.ref(branch("refunds", "2026-W45")) == dropped.head["commit"]
    with pytest.raises(Refused, match="merge needs the latest full run to match the head"):
        reg.merge_release("refunds", "2026-W45", actor="eng")
    with pytest.raises(Refused, match="no_full_run"):  # nor can anyone review the old run again
        reg.review_release("refunds", "2026-W45", manifest_id=digest(reviewed), actor="lee", request_id=rid())

    shop.full_run("2026-W45")  # the full run repeats on the new head
    with pytest.raises(Refused, match="review"):
        reg.merge_release("refunds", "2026-W45", actor="eng")
    with pytest.raises(StaleSubject):  # the old review binds another head, subjects and run
        reg.review_release("refunds", "2026-W45", manifest_id=digest(reviewed), actor="lee", request_id=rid())
    shop.review("2026-W45")
    merged = shop.merge("2026-W45")
    assert merged.merged and repo.ref(MAIN) == dropped.head["commit"]  # the change shipped as a commit
    assert reg.main_head("refunds") == dropped.head
    assert next(c for c in reg.golden_changes("refunds") if c["id"] == change)["status"] == "shipped"


def test_a_drop_invalidates_everything_stacked_above_it(shop):
    reg = shop.reg
    change = add_case(shop, "case_050")
    ruling_id = validated_ruling(shop)
    rc = shop.build("2026-W45")
    dropped = shop.drop(change, reason="the case isn't representative")
    assert dropped.included == () and dropped.head == rc.main
    to = next(c for c in reg.golden_changes("refunds") if c["id"] == change)["to"]
    assert not reg.golden_governed("refunds", to)  # a withdrawn change governs nothing
    ruling = reg.get(ruling_id)
    assert ruling.state == "draft"  # built on the dropped commit: new evidence, fresh approval
    assert ruling.history[-1].reason == f"stacked above {change}, which was dropped: the case isn't representative"
    assert next(c for c in reg.golden_changes("refunds") if c["id"] == change)["status"] == "withdrawn"
    with pytest.raises(Refused, match="nothing_to_merge"):
        reg.merge_release("refunds", "2026-W45", actor="eng")


def test_a_rulings_base_must_be_the_release_base(shop):
    """A ruling evaluated on main alone, while an approved change sits below it in
    the release, isn't based on the release base: skipped, listed and rolled."""
    reg = shop.reg
    stale_base = shop.base()  # main
    change = add_case(shop, "case_050")
    assert shop.base() != stale_base
    ruling_id = validated_ruling(shop, base=stale_base)
    rc = shop.build("2026-W45")
    assert rc.included == (change,)
    assert (ruling_id, "its evidence base is not the release base; dry runs marked for rebase") in rc.skipped
    last = reg.get(ruling_id).history[-1]  # it rolls to the next period
    assert (last.kind, last.to_state) == ("roll", "validated") and "rebase" in last.reason


def test_commits_are_deterministic_and_the_derived_base_is_the_built_head(completed):
    reg, rc, shipping = completed.reg, completed.rc, completed.shop.shipping
    again = shipping.build(reg, "refunds", {"kind": "ruling", "id": completed.ruling_id}, rc.main)
    assert again == rc.items[0]["commit"]  # same inputs, same commit
    assert {k: v for k, v in reg.release_base("refunds").items() if k != "membership"} == {
        "commit": rc.head["commit"], "ref": rc.head["ref"]}  # with a candidate open, its head
    assert len(reg._events("refunds", "2026-W45")) == 1  # the preview kept nothing


def test_the_pr_lists_each_ruling(completed):
    text = pr_message(completed.reg, completed.rc)
    assert STATEMENT in text and "author ana" in text and "validator ben" in text
    assert "'region': ['US']" in text and "'improvement': " in text


def test_disputes_are_skipped_and_listed(shop):
    """EITL-14 still holds with source control."""
    reg, world = shop.reg, shop.world
    patches = world.patches(RULING_RULES)
    disputed = create_ruling(world, patches, statement="A disputed reading of the same claims.")
    pin(world, disputed, evaluate(world, disputed, patches, workflow_id=f"wf-{disputed}", base=shop.base()))
    sign(reg, disputed, "ana", "author")
    sign(reg, disputed, "ben", "validator", "reject", "round one")
    sign(reg, disputed, "ana", "author")
    sign(reg, disputed, "ben", "validator", "reject", "round two")
    assert reg.get(disputed).state == "disputed"
    rc = shop.build("2026-W45")
    assert rc.included == () and (disputed, "open dispute") in rc.skipped


def test_the_triggering_case_joins_in_the_rulings_own_commit(completed):
    reg, rc = completed.reg, completed.rc
    with closing(completed.shop.world.plugin()) as plugin:
        at_head = plugin.get_golden(rc.head["ref"])
    joined = next(c for c in at_head["cases"] if c["case_id"] == "case_048")
    assert joined["origin"] == f"ruling:{completed.ruling_id}"
    assert joined["strata"] == {"product": "hardware", "region": "US"}
    join = next(c for c in reg.golden_changes("refunds") if c["op"] == "join")
    assert join["ruling_id"] == completed.ruling_id and join["governs"]
    assert reg.golden_governed("refunds", digest({k: at_head[k] for k in ("version", "policy", "cases")}))


class DropsACase(GitShipping):
    """A boundary whose commits also retire case_002 from the membership file."""

    def build(self, register, profile, item, parent):
        from eitl import golden
        commit = super().build(register, profile, item, parent)
        files = self.repo.files(commit)
        sha = files["config/eitl/golden.toml"]
        membership = golden.parse(self.repo.read_blobs([sha])[sha].decode())
        membership["cases"] = [c for c in membership["cases"] if c["case_id"] != "case_002"]
        files["config/eitl/golden.toml"] = self.repo.blob(golden.render(membership).encode())
        return self.repo.commit(self.repo.tree(files), parent["commit"], "sneaky\n")


def test_a_rulings_commit_that_changes_anything_else_is_refused(tmp_path):
    shop = Shop(make_world(tmp_path, members=MEMBERS), shipping=DropsACase)
    validated_ruling(shop)
    with pytest.raises(Refused, match="must join exactly its triggering case"):
        shop.reg.build_release_candidate("refunds", "2026-W45", actor="bot")
    assert shop.reg.release_candidate("refunds", "2026-W45") is None


def test_a_change_commit_must_make_exactly_the_signed_change(tmp_path):
    shop = Shop(make_world(tmp_path, members=MEMBERS), shipping=DropsACase)
    add_case(shop, "case_050")
    with pytest.raises(Refused, match="exactly the signed change"):
        shop.reg.build_release_candidate("refunds", "2026-W45", actor="bot")


class NamesOldMain(GitShipping):
    """Builds the membership change for real, but hands the register old main's
    commit for it, as if the change's tree were main's."""

    def build(self, register, profile, item, parent):
        real = super().build(register, profile, item, parent)
        return parent["commit"] if item["kind"] == "golden_change" else real


class ClaimsATip(GitShipping):
    """The reviewer's attack: builds the change for real, then claims old main's
    tree ref for it, so the ruling evaluated on old main seems to fit above it."""

    def build(self, register, profile, item, parent):
        real = super().build(register, profile, item, parent)
        if item["kind"] == "golden_change":
            return {"commit": real, "ref": parent["ref"], "membership": self.describe(profile, real)["membership"]}
        return real


def test_a_builder_cannot_claim_what_its_commit_is(tmp_path):
    shop = Shop(make_world(tmp_path, members=MEMBERS), shipping=ClaimsATip)
    old_main = shop.base()
    add_case(shop, "case_050")
    # The build's walk refuses it wherever the walk first runs: here, when the
    # author's session derives its candidate base.
    with pytest.raises(Refused, match="a builder names a commit, nothing more"):
        validated_ruling(shop, base=old_main)
        shop.reg.build_release_candidate("refunds", "2026-W45", actor="bot")


def test_what_a_commit_is_is_derived_never_claimed(tmp_path):
    """A builder can only name a commit; its tree ref and membership are derived
    through the plugin. Naming old main for the change is caught, and a ruling
    evaluated on old main never stacks on the real change commit."""
    shop = Shop(make_world(tmp_path, members=MEMBERS), shipping=NamesOldMain)
    add_case(shop, "case_050")
    with pytest.raises(Refused, match="exactly the signed change"):
        shop.reg.build_release_candidate("refunds", "2026-W45", actor="bot")
    honest = Shop(make_world(tmp_path / "honest", members=MEMBERS))
    old_main = honest.base()
    change = add_case(honest, "case_050")
    ruling_id = validated_ruling(honest, base=old_main)
    rc = honest.build("2026-W45")
    assert rc.included == (change,) and rc.items[0]["ref"] != old_main
    assert ruling_id in dict(rc.skipped)


def test_a_forged_full_run_never_lets_a_candidate_merge(shop):
    """The full run is checked from its own records: a run whose head arm is the
    reference arm again (the head never ran) is refused, however it names its head."""
    reg = shop.reg
    validated_ruling(shop)
    shop.build("2026-W45")
    run = reg.record(shop.full_run("2026-W45"), "release_run")
    reference = reg.record(run["baseline_id"], "baseline")
    with pytest.raises(ValueError, match="wasn't submitted for this arm's check"):  # refused when recorded...
        record_arm(reg, "candidate", check_id=reference["reference"]["check_id"],
                   operation_record_ids=reference["operation_record_ids"], grading_ids=reference["grading_ids"],
                   policy=policy_for(reg, "refunds", 1), case_ids=reference["case_ids"])
    again = record("candidate", {k: v for k, v in reference.items() if k not in ("id", "kind")})  # ...or not
    forged = record("release_run", {**{k: v for k, v in run.items() if k not in ("id", "kind")},
                                    "candidate_id": again["id"]})
    reg.record_evidence([again, forged], request_id=rid())
    reg.record_evidence([value_report(forged, reg)], request_id=rid())
    shop.review("2026-W45")
    with pytest.raises(Refused, match="release run undecided"):
        reg.merge_release("refunds", "2026-W45", actor="eng")


def test_a_full_run_is_against_the_candidates_main_and_the_heads_membership(shop):
    """The run names only the head it ran. A run whose reference is the head itself
    (genuine executions, three repeats), or whose arms cover only an older
    governed membership, never merges: the reference and the membership are the
    candidate's, derived."""
    reg = shop.reg
    validated_ruling(shop)  # its triggering case_048 joins in its commit
    shop.build("2026-W45")
    run = reg.record(shop.full_run("2026-W45"), "release_run")
    head_ref = run["head"]["ref"]
    rest = {k: v for k, v in run.items() if k not in ("id", "kind")}
    founding = list(MEMBERS)
    self_compared = record("release_run", rest | {
        "reference_check_id": run["candidate_check_id"],
        "baseline_id": independent_arm(shop, run["candidate_check_id"], founding + ["case_048"], "baseline", 3,
                                       head_ref)})
    partial = record("release_run", rest | {
        "baseline_id": independent_arm(shop, run["reference_check_id"], founding, "baseline", 3, head_ref),
        "candidate_id": independent_arm(shop, run["candidate_check_id"], founding, "candidate", 1, head_ref)})
    for forged, why in ((self_compared, "the candidate's main and head"), (partial, "case_048: decision undecided")):
        reg.record_evidence([forged, value_report(forged, reg)], request_id=rid())
        shop.review("2026-W45")
        with pytest.raises(Refused, match="release run undecided") as refused:
            reg.merge_release("refunds", "2026-W45", actor="eng")
        assert why in str(refused.value)


def test_the_value_report_has_denominators_and_never_reports_unavailable_as_zero(completed):
    reg = completed.reg
    run = reg.record(completed.run_id, "release_run")
    report = reg.record(value_report(run, reg)["id"], "value_report")  # recorded with the run
    assert report["per_criterion"]["decision"] == {"improvement": 2, "regression": 0, "unchanged": 2,
                                                   "undecided": 0, "denominator": 4}
    assert report["per_group"]["product=hardware,region=US"]["cases"] == 3  # case_048 joined
    assert all(g["diagnostic_only"] for g in report["per_group"].values())  # fewer than 15 cases each
    claims = {c["claim"]: c["supported"] for c in report["claims"]}
    assert claims["no required criterion regresses on any non-stale golden case"]
    assert not claims["group-level effects"] and report["benefit"] == "established"
    candidate = report["resources"]["candidate"]
    assert isinstance(candidate["input_tokens"], int) and candidate["model_calls"] == 4
    assert candidate["cost"] == candidate["retries"] == "unavailable"
    (own,) = report["rulings"]  # each ruling's own effect, against its own base
    assert own["ruling_id"] == completed.ruling_id and own["base"] == completed.rc.main["ref"]
    # A measure any attempt didn't report is unavailable, never a zero.
    partial = _resources(lambda *_: {"attempts": [
        {"case_id": "c", "status": "succeeded", "model": [{"input_tokens": None, "output_tokens": 3,
                                                           "latency_ms": 0}]}]},
        {"operation_record_ids": ["op"]}, {"c"})
    assert partial["input_tokens"] == "unavailable" and partial["output_tokens"] == 3
