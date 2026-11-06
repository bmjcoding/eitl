"""The ruling schema, canonical JSON, and the register's own safety checks."""

import pytest

from eitl import lifecycle
from eitl.seals import DEVELOPMENT_SEAL

from eitl.canonical import canonical_json, digest
from eitl.gates import NoEvidence
from eitl.identity import DEVELOPMENT_SIGNING
from eitl.register import Refused, Register
from eitl.schema import readiness_errors
from helpers import IDENTITIES, PLUGINS, PROFILE, confirmed, content, create, drive, new_register, passing_report, \
    rid, ship, sign


def test_canonical_json_is_order_independent_and_refuses_floats():
    assert canonical_json({"b": 1, "a": [True, None]}) == b'{"a":[true,null],"b":1}'
    assert digest({"a": 1, "b": 2}) == digest({"b": 2, "a": 1})
    with pytest.raises(TypeError):
        canonical_json({"amount": 1.5})


@pytest.mark.parametrize(
    "field", ["statement", "scope", "triggering_case", "triage", "patches",
              "expected_value_revisions", "conflict_review", "dry_runs", "evidence"],
)
def test_a_ruling_missing_any_required_field_cannot_leave_draft(reg, field):
    incomplete = confirmed(reg, "ana", content())
    del incomplete[field]
    if field in ("statement", "triggering_case", "triage", "patches"):  # what the yes binds is never missing
        with pytest.raises(Refused, match="confirmation|no_patch"):
            reg.create("refunds", incomplete, actor="ana")
        return
    ruling = reg.create("refunds", incomplete, actor="ana")
    with pytest.raises(Refused, match="schema"):
        reg.sign(ruling.id, subject_id=ruling.subject_id, capacity="author", decision="approve", actor="ana",
                 request_id=rid())
    assert reg.get(ruling.id).state == "draft"


@pytest.mark.parametrize(
    "change",
    [
        {"values": {"case_1": "approve"}},  # unknown field: no smuggled values
        {"expected_value_revisions": [{"rev_id": "r", "content_hash": digest("x"), "value": 1}]},
        {"patches": [{"kind": "rules", "path": "../etc/passwd", "digest": digest("x")}]},
        {"patches": [{"kind": "shell", "path": "rules/a.toml", "digest": digest("x")}]},
        {"patches": [{"kind": "rules", "path": "rules/a.toml", "digest": "md5:abc"}]},
        {"scope": {"region": "EU"}},
    ],
)
def test_malformed_content_is_refused_on_write(reg, change):
    with pytest.raises(Refused, match="schema"):
        reg.create("refunds", content() | change, actor="ana")


@pytest.mark.parametrize(
    "change, error",
    [
        ({"patches": [{"kind": "code", "path": "src/app.py", "digest": digest("x")}]},
         "allowlist"),
        ({"patches": [{"kind": "rules", "path": "rules/sub/a.toml", "digest": digest("x")}]},
         "allowlist"),
        ({"scope": {"channel": ["web"]}}, "scope dimension"),
        ({"confirmation_turn": None}, "confirmation turn"),
        ({"dry_runs": []}, "no dry run"),
    ],
)
def test_readiness_enforces_profile_allowlist_scope_confirmation_and_dry_run(change, error):
    assert any(error in e for e in readiness_errors(content() | change, PROFILE))


def test_with_no_evidence_source_nothing_leaves_draft():
    reg = Register(":memory:", identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=NoEvidence(), plugins=PLUGINS)
    reg.add_profile(PROFILE, passing_report(PROFILE))
    ruling = create(reg, content())
    with pytest.raises(Refused, match="undecided"):
        sign(reg, ruling.id, "ana", "author", "approve")


def test_a_register_refuses_to_open_under_a_different_lifecycle(tmp_path):
    path = tmp_path / "r.sqlite3"
    new_register(path).close()
    altered = lifecycle.parse("draft:\n  proposed: anyone says so\nproposed: terminal\n")
    with pytest.raises(lifecycle.LifecycleError):
        Register(path, identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=NoEvidence(), lifecycle=altered)


def test_profile_versions_are_immutable(reg):
    from eitl.schema import Profile
    with pytest.raises(Refused, match="profile_immutable"):
        reg.add_profile(Profile("refunds", 1, ("region",), ("**",)), passing_report(PROFILE))


def test_engineers_cannot_author(reg):
    with pytest.raises(Refused, match="role"):
        reg.create("refunds", content(), actor="eng")


def test_merging_requires_engineering_and_the_merge_gate(reg, gate):
    from eitl.gates import Decision
    ruling_id = drive(reg, "in_release_candidate")
    with pytest.raises(Refused, match="role"):
        reg.merge_release("refunds", "2026-W01", actor="lee")
    gate.decisions["merge"] = Decision.UNDECIDED
    with pytest.raises(Refused, match="gate"):
        ship(reg, "2026-W01")
    gate.decisions["merge"] = Decision.PASS
    reg.merge_release("refunds", "2026-W01", actor="eng")
    assert reg.get(ruling_id).state == "merged"
