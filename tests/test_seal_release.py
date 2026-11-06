"""Release history cannot replace presently verifiable item approvals."""

import inspect
import json

import pytest
from helpers import MEMBERSHIP, FakeShipping, SwitchGate, build, new_register, rid
from test_approvals import golden
from test_seals import poison
from test_signing_identity import attest
from test_triage_artifacts import confirmed

from eitl.canonical import digest
from eitl.evidence import record, value_report
from eitl.identity import signing_intent
from eitl.register import Refused, Register
from eitl.seals import SealKeys


KEYS = {"stable": b"synthetic stable release receipt key", "retire": b"synthetic retired release receipt key"}


def signed(reg, name, actor, *args, **kwargs):
    method = getattr(reg, name)
    bound = inspect.signature(method).bind(*args, **kwargs, actor=actor, request_id=rid())
    bound.apply_defaults()
    intent = signing_intent(name, {k: v for k, v in bound.arguments.items() if k not in ("actor", "request_id")})
    reg._identities.attestation = reg.signing_policy.add(id=rid(), sub=f"sub-{actor}", intent=intent)
    return method(*bound.args, **bound.kwargs)


class MembershipShipping(FakeShipping):
    """A fake commit derives the exact membership the signed change describes."""

    def __init__(self):
        super().__init__()
        self.memberships = {}

    def build(self, register, profile, item, parent):
        commit = super().build(register, profile, item, parent)
        membership = self.describe(profile, parent["commit"])["membership"]
        if item["kind"] == "golden_change":
            change = register.record(item["id"], "golden_change")
            membership = register.record(register.find_record("golden", "digest", change["to"]), "golden")["membership"]
        self.memberships[commit] = membership
        return commit

    def describe(self, profile, commit):
        return super().describe(profile, commit) | {"membership": self.memberships.get(commit, MEMBERSHIP)}


def test_an_unsigned_release_event_never_grants_membership_governance(reg):
    membership = golden(reg)
    for person in ("ana", "ben", "lee"):
        reg.sign_founding(membership, actor=person, request_id=rid())
    item = reg.propose_golden_change(membership, op="add", case_id="case_5e00", strata={"region": "EU"},
                                     actor="ana", request_id=rid())
    poison(reg, "golden_change", item, "ben", "validator")
    assert build(reg, period="2026-W45").included == ()
    triggers = reg._db.execute("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall()
    reg._db.execute("INSERT INTO releases VALUES (?, ?, ?, ?, ?)", (
        "refunds/2026-W45/999999", "refunds", "2026-W45",
        json.dumps({"event": "built", "items": [{"id": item, "kind": "golden_change"}]}), "now"))
    change = reg.golden_changes("refunds")[0]
    assert change["status"] == "in_candidate" and change["approved_at"] is None
    assert not change["governs"] and not reg.golden_governed("refunds", change["to"])
    after = reg.find_record("golden", "digest", change["to"])
    with pytest.raises(Refused, match="governed membership"):
        reg.propose_golden_change(after, op="restamp", case_id="case_5e00", strata=None,
                                 actor="ana", request_id=rid())
    reg.sign_golden_change(item, actor="ben", request_id=rid())
    assert reg.golden_governed("refunds", change["to"])
    reg.propose_golden_change(after, op="restamp", case_id="case_5e00", strata=None,
                             actor="ana", request_id=rid())
    assert triggers == reg._db.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' ORDER BY name").fetchall()


@pytest.mark.parametrize("kind", ["membership", "correction"])
@pytest.mark.parametrize("retired_capacity", ["author", "validator"])
def test_merge_rechecks_both_item_approvals_after_restart(tmp_path, kind, retired_capacity):
    path = tmp_path / "register.sqlite3"
    reg = new_register(path)
    shipping = reg._shipping = MembershipShipping()
    adapter, policy = attest(reg)
    reg._seals = SealKeys("stable", KEYS)
    membership = golden(reg)
    for person in ("ana", "ben", "lee"):
        signed(reg, "sign_founding", person, membership)
    reg._seals = SealKeys("retire" if retired_capacity == "author" else "stable", KEYS)
    if kind == "membership":
        item = signed(reg, "propose_golden_change", "ana", membership, op="add", case_id="case_5e00",
                      strata={"region": "EU"})
        approve = "sign_golden_change"
    else:
        item = signed(reg, "correct_answer_key", "ana", confirmed(reg, "target_correct"),
                      expected={"decision": "manual_review", "reason_code": "NEEDS_REVIEW"})
        approve = "validate_correction"
    reg._seals = SealKeys("retire" if retired_capacity == "validator" else "stable", KEYS)
    signed(reg, approve, "ben", item)
    reg._seals = SealKeys("stable", KEYS)
    rc = build(reg, period="2026-W45")
    assert rc.included == (item,)
    run = record("release_run", {"release": {"profile": "refunds", "period": "2026-W45"},
                                 "head": {k: rc.head[k] for k in ("commit", "ref")}})
    reg.record_evidence([run, value_report(run, reg)], request_id=rid())
    signed(reg, "review_release", "lee", "refunds", "2026-W45",
           manifest_id=digest(reg.release_review_manifest("refunds", "2026-W45")))
    original_main = reg.main_head("refunds")
    reg.close()
    # Keep founding/release authority, selectively retire just one item's receipt.
    reg = Register(path, identities=adapter, signing=policy,
                   seals=SealKeys("stable", {"stable": KEYS["stable"]}), gates=SwitchGate(), shipping=shipping)
    try:
        assert reg.founding("refunds") == reg.record(membership, "golden")["digest"]
        if kind == "membership":
            change = reg.golden_changes("refunds")[0]
            assert change["status"] == "in_candidate" and not change["governs"]
            assert not reg.golden_governed("refunds", change["to"])
        with pytest.raises(Refused, match="unverified"):
            reg.merge_release("refunds", "2026-W45", actor="eng")  # passing evidence can't replace this quorum
        assert reg.main_head("refunds") == original_main
        assert not reg.release_candidate("refunds", "2026-W45").merged
        if retired_capacity == "validator":
            signed(reg, approve, "ben", item)
        else:
            # Retained author keys restore their receipts; a validator can't replace an author.
            reg._seals = SealKeys("stable", KEYS)
        assert reg.merge_release("refunds", "2026-W45", actor="eng").merged
    finally:
        reg.close()
