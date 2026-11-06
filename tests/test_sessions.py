"""EITL-01, 02, 04 to 09 at the register: sessions anchored to one case, field and
expert; the start trace; triage and routing; confirmation before code; conflict
review. The session assistant and the real plugin are in
examples/refunds/tests/test_session_assistant.py."""

import json
import sqlite3

import pytest

from eitl.seals import DEVELOPMENT_SEAL

from eitl.canonical import canonical_json, digest, digest_bytes
from eitl.identity import DEVELOPMENT_SIGNING
from eitl.register import Refused
from eitl.schema import subject_manifest
from eitl.sessions import triage
from helpers import (
    PLUGINS,
    TRIAGE,
    FakePlugin,
    content,
    create,
    drive,
    new_register,
    rid,
    sign,
)

RULES = FakePlugin.FILES["rules/refunds.toml"][1]
EU, US = {"region": ["EU"], "product": ["subscription"]}, {"region": ["US"], "product": ["hardware"]}


def opened(reg, case="case_8f2c", actor="ana", field="decision", profile="refunds", run="run-1"):
    return reg.open_session(profile, case, field, run=run, actor=actor, request_id=rid())


def triaged(reg, session, actor="ana", verdict="expert_correct", cause="policy_interpretation"):
    return reg.classify(session, verdict, cause, actor=actor, request_id=rid())


def restated(reg, session, statement="Late hardware claims are denied.", actor="ana"):
    return reg.turn(session, "assistant", "restatement", {"text": "So:", "statement": statement},
                    actor=actor, request_id=rid())


def drafted(reg, session, text="cap = 900\n", actor="ana", kind="rules", path="rules/refunds.toml"):
    base = FakePlugin.FILES[path][1]
    return reg.turn(session, "assistant", "draft", {"patches": [
        {"kind": kind, "path": path, "base_digest": digest_bytes(base.encode()), "content": text}]},
        actor=actor, request_id=rid())


def yes(reg, session, actor="ana"):
    said = [t for t in reg.session(session, actor=actor)["turns"] if t["kind"] == "restatement"][-1]
    return reg.confirm(session, restatement=said["n"], actor=actor, request_id=rid())


def count(reg, table):
    return reg._db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


# -- EITL-01: a session opens only from a case and field ---------------------------------


class Sloppy(FakePlugin):
    """A plugin that answers for any case id it is given, even none."""

    def get_case(self, case_id, *, actor):
        return {"case_id": case_id, "view": {"case_id": case_id, "region": "EU", "product": "subscription"},
                "redacted": [], "grades": []}


@pytest.mark.parametrize("profile, case, actor, field", [
    ("refunds", None, "ana", "decision"),           # no case id
    ("refunds", "", "ana", "decision"),
    ("refunds", "case_missing", "ana", "decision"),  # a case the profile doesn't hold
    ("refunds", "case_0th3", "ana", "decision"),     # another profile's case, under this profile
    ("other", "case_0th3", "ana", "decision"),       # another profile's case, by its name
    ("refunds", "case_8f2c", "out", "decision"),     # an expert of another profile only
    ("refunds", "case_8f2c", "eng", "decision"),     # not an expert
    ("refunds", "case_8f2c", "ana", "message"),      # a field the profile doesn't grade
])
def test_eitl_01_a_session_opens_only_from_a_case_and_field(reg, profile, case, actor, field):
    reg._plugins["refunds"] = lambda: Sloppy() if case in (None, "") else FakePlugin()
    with pytest.raises(Refused):
        opened(reg, case, actor, field, profile)
    assert count(reg, "sessions") == 0
    reg._plugins["refunds"] = PLUGINS["refunds"]
    session = reg.session(opened(reg), actor="ana")
    assert (session["profile"], session["case_id"], session["field"], session["expert"]) == (
        "refunds", "case_8f2c", "decision", "ana")


# -- EITL-02: start loads the redacted view, the expert's verdicts, in-scope approved rulings


def test_eitl_02_the_start_trace_holds_exactly_what_covers_the_case(reg):
    for state in ("reverted", "draft", "proposed", "disputed"):                       # not in force
        drive(reg, state, scope=EU, body=f"e-{state}")
    in_scope = {"merged": drive(reg, "merged", scope={"region": ["EU"]}, body="b"),
                "validated": drive(reg, "validated", scope=EU, body="a")}
    drive(reg, "validated", scope=US, triggering_case="case_9a1d", body="c")         # excludes the case
    drive(reg, "validated", scope={"region": ["EU"], "product": ["hardware"]}, body="d")
    other = create(reg, content(triggering_case="case_0th3", scope={"region": ["EU"]}), actor="out",
                   profile="other").id
    sign(reg, other, "out", "author", "approve")
    sign(reg, other, "oli", "validator", "approve")  # another profile's rulings never count
    assert reg.get(other).state == "validated"
    for actor, case, run, field, verdict in (("ana", "case_8f2c", "run-1", "decision", "wrong"),
                                             ("ana", "case_8f2c", "run-1", "reason_code", "right"),
                                             ("ana", "case_8f2c", "run-2", "decision", "right"),  # another run
                                             ("ben", "case_8f2c", "run-1", "decision", "right"),  # another expert
                                             ("ana", "case_9a1d", "run-1", "decision", "wrong")):  # another case
        reg.record_verdict("refunds", case, field, verdict, run=run, actor=actor, request_id=rid())

    start = reg.session(opened(reg), actor="ana")["turns"][0]
    assert (start["role"], start["kind"]) == ("platform", "start")
    assert start["body"]["view"] == FakePlugin().get_case("case_8f2c", actor="ana")
    assert [(v["field"], v["verdict"]) for v in start["body"]["verdicts"]] == [("decision", "wrong"),
                                                                               ("reason_code", "right")]
    assert {r["id"]: r["state"] for r in start["body"]["rulings"]} == {v: k for k, v in in_scope.items()}
    second = reg.session(opened(reg, run="run-2"), actor="ana")["turns"][0]["body"]["verdicts"]
    assert [(v["field"], v["verdict"]) for v in second] == [("decision", "right")]  # that run's only


def test_eitl_02_a_view_that_hides_a_scope_dimension_never_starts(reg):
    """Rulings in scope can't be told for a case whose product the view hides."""
    with pytest.raises(Refused, match="view"):
        opened(reg, "case_7b00")
    assert count(reg, "sessions") == 0


def test_verdicts_are_the_experts_grades_of_a_real_case_field_and_run(reg):
    for case, field, verdict, actor, run in (("case_missing", "decision", "wrong", "ana", "run-1"),
                                             ("case_8f2c", "message", "wrong", "ana", "run-1"),
                                             ("case_8f2c", "decision", "expert_correct", "ana", "run-1"),
                                             ("case_8f2c", "decision", "wrong", "eng", "run-1"),
                                             ("case_8f2c", "decision", "wrong", "ana", ""),
                                             ("case_8f2c", "decision", "wrong", "ana", None)):
        with pytest.raises(Refused):
            reg.record_verdict("refunds", case, field, verdict, run=run, actor=actor, request_id=rid())
    with pytest.raises(Refused, match="run"):
        opened(reg, run="")


# -- EITL-04: one expert per session ------------------------------------------------------


def test_eitl_04_a_second_expert_cannot_join_but_opens_their_own(reg):
    mine = opened(reg)
    triaged(reg, mine)
    restated(reg, mine)
    before = reg.session(mine, actor="ana")
    joins = [lambda: reg.say(mine, "Let me in.", actor="ben", request_id=rid()),
             lambda: triaged(reg, mine, actor="ben"),
             lambda: restated(reg, mine, actor="ben"),
             lambda: drafted(reg, mine, actor="ben"),
             lambda: reg.confirm(mine, restatement=3, actor="ben", request_id=rid()),
             lambda: reg.draft_ruling(mine, scope=EU, actor="ben", request_id=rid()),
             lambda: reg.workspace(mine, actor="ben"),
             lambda: reg.grant_full_case(mine, actor="ben", request_id=rid())]
    for join in joins:
        with pytest.raises(Refused, match="one_expert"):
            join()
    assert reg.session(mine, actor="ana") == before  # a validator may read it; nothing was added
    theirs = opened(reg, actor="ben")
    assert theirs != mine and reg.session(theirs, actor="ben")["expert"] == "ben"
    reg.say(mine, "Still mine.", actor="ana@sso", request_id=rid())  # the same person, another login


# -- EITL-05: a session is its stored turns; a new connection restores it ----------------


def test_eitl_05_a_session_reopens_from_storage_byte_for_byte(tmp_path):
    path = tmp_path / "register.sqlite3"
    reg = new_register(path)
    session = opened(reg)
    triaged(reg, session)
    restated(reg, session)
    yes(reg, session)
    drafted(reg, session)
    before = canonical_json(reg.session(session, actor="ana"))
    files = reg.workspace(session, actor="ana").files()
    reg.close()
    again = new_register(path)
    found = again.session(session, actor="ana")
    assert canonical_json(found) == before
    assert again.workspace(session, actor="ana").files() == files == {
        "rules/refunds.toml": "cap = 900\n", "prompts/classify.md": "Classify.\n"}
    assert found["base"] == {"commit": "c" * 40, "ref": "c0ffee"} and found["patches"][0]["content"] == "cap = 900\n"


# -- EITL-06: triage with the profile's vocabulary before any proposal ---------------------


def test_eitl_06_nothing_is_proposed_or_patched_before_triage(reg):
    session = opened(reg)
    for attempt in (lambda: drafted(reg, session), lambda: restated(reg, session),
                    lambda: reg.confirm(session, restatement=2, actor="ana", request_id=rid()),
                    lambda: reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid())):
        with pytest.raises(Refused, match="triage_first|stale_restatement|unconfirmed"):
            attempt()
    for kind, body in (("draft", {}), ("restatement", {"text": "So:", "statement": "Proposed early."})):
        with pytest.raises(sqlite3.DatabaseError, match="triage"):  # and the database, for any writer
            reg._db.execute("INSERT INTO turns VALUES (?, 2, 'assistant', ?, ?, 'now')",
                            (session, kind, canonical_json(body).decode()))
    for verdict, cause in (("wrong", "policy_interpretation"), ("expert_correct", "typo")):
        with pytest.raises(Refused, match="vocabulary"):
            triaged(reg, session, verdict=verdict, cause=cause)
    triaged(reg, session, verdict="target_correct", cause="other")  # an answer key correction: no patch
    with pytest.raises(Refused, match="triage_first"):
        drafted(reg, session)
    triaged(reg, session, cause="input_extraction")
    reg.resolve_route(session, "ruling:prompt", actor="ana", request_id=rid())
    restated(reg, session)
    yes(reg, session)
    with pytest.raises(Refused, match="doesn't patch rules"):  # outside the route's patch kinds
        drafted(reg, session)
    with pytest.raises(sqlite3.DatabaseError, match="then code"):  # for any writer too
        reg._db.execute("INSERT INTO turns VALUES (?, 7, 'assistant', 'draft', ?, 'now')", (session, canonical_json(
            {"patches": [{"kind": "rules", "path": "rules/refunds.toml", "base_digest": "x", "content": "y"}]}
        ).decode()))
    assert [t["kind"] for t in reg.session(session, actor="ana")["turns"]] == [
        "start", "triage", "triage", "triage", "restatement", "confirmation"]


def test_eitl_08_confirmation_before_code_no_draft_before_the_yes(reg):
    """Triaged and restated, a draft still waits for the expert's yes; a new
    triage or restatement takes the yes back, and the drafts after it."""
    session = opened(reg)
    triaged(reg, session)
    restated(reg, session)
    with pytest.raises(Refused, match="confirm_first"):
        drafted(reg, session)
    with pytest.raises(sqlite3.DatabaseError, match="then code"):
        reg._db.execute("INSERT INTO turns VALUES (?, 4, 'assistant', 'draft', ?, 'now')", (session, canonical_json(
            {"patches": []}).decode()))
    yes(reg, session)
    drafted(reg, session)
    assert reg.session(session, actor="ana")["patches"][0]["content"] == "cap = 900\n"
    restated(reg, session, "Late hardware claims go to review.")
    assert reg.session(session, actor="ana")["patches"] == []  # superseded with the yes it followed
    with pytest.raises(Refused, match="confirm_first"):
        drafted(reg, session)


def test_eitl_06_every_ruling_records_the_verdict_and_cause_it_was_triaged_with(reg):
    session = opened(reg)
    triaged(reg, session)
    restated(reg, session)
    yes(reg, session)
    drafted(reg, session)
    ruling = reg.get(reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid()))
    assert ruling.content["triage"] == {"verdict": "expert_correct", "cause": "policy_interpretation",
                                        "matching_rules": ["policy"], "resolved_route": "ruling:prompt,rules"}
    with pytest.raises(Refused, match="confirmation"):  # a cause the expert didn't triage with
        reg.edit(ruling.id, ruling.content | {"triage": {**ruling.content["triage"], "cause": "calculation"}},
                 actor="ana")
    with pytest.raises(Refused, match="schema"):  # no verdict
        reg.edit(ruling.id, ruling.content | {"triage": {k: v for k, v in ruling.content["triage"].items()
                                                         if k != "verdict"}}, actor="ana")
    # The database refuses it too: a well-formed next version, its own subject, another cause.
    other = ruling.content | {"triage": {**ruling.content["triage"], "cause": "calculation"}}
    manifest = subject_manifest(ruling.id, ruling.version + 1, "ana", ruling.profile, other)
    reg._db.execute("INSERT INTO subjects VALUES (?, ?)", (digest(manifest), canonical_json(manifest).decode()))
    with pytest.raises(sqlite3.DatabaseError, match="confirmation"):
        reg._db.execute("INSERT INTO versions VALUES (?, ?, 'ana', ?, ?, 'now')", (
            ruling.id, ruling.version + 1, canonical_json(other).decode(), digest(manifest)))


# -- EITL-07: every matching rule; different routes need the expert -------------------------


def test_eitl_07_rules_routing_to_different_artifacts_wait_for_the_expert(reg):
    session = opened(reg)
    clarifying = triaged(reg, session, cause="input_extraction")["body"]
    assert clarifying["triage"]["matching_rules"] == ["classification", "extraction-intake"]
    assert clarifying["candidate_routes"] == ["engineering_ticket", "ruling:prompt"]
    assert clarifying["triage"]["resolved_route"] is None
    rulings = count(reg, "rulings")
    for attempt in (lambda: restated(reg, session), lambda: drafted(reg, session, kind="prompt",
                                                                     path="prompts/classify.md"),
                    lambda: reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid()),
                    lambda: reg.resolve_route(session, "ruling:prompt,rules", actor="ana", request_id=rid())):
        with pytest.raises(Refused):
            attempt()
    assert count(reg, "rulings") == rulings  # no artifact until the expert resolves it
    resolved = reg.resolve_route(session, "ruling:prompt", actor="ana", request_id=rid())["body"]
    assert resolved["triage"] == {**clarifying["triage"], "resolved_route": "ruling:prompt"}
    with pytest.raises(Refused, match="not_clarifying"):  # resolved once; reclassify to change it
        reg.resolve_route(session, "engineering_ticket", actor="ana", request_id=rid())
    restated(reg, session)
    yes(reg, session)
    drafted(reg, session, kind="prompt", path="prompts/classify.md", text="Classify carefully.\n")
    ruling = reg.get(reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid()))
    assert ruling.content["triage"]["resolved_route"] == "ruling:prompt"
    assert [p["kind"] for p in ruling.content["patches"]] == ["prompt"]


def test_eitl_07_no_match_needs_a_reclassification_and_identical_routes_coalesce(reg):
    session = opened(reg)
    none = triaged(reg, session, cause="other")["body"]
    assert none["candidate_routes"] == [] and none["triage"]["resolved_route"] is None
    with pytest.raises(Refused, match="route"):
        reg.resolve_route(session, "ruling:prompt,rules", actor="ana", request_id=rid())
    twice = {**TRIAGE, "routing": TRIAGE["routing"] + [{**TRIAGE["routing"][0], "id": "policy-again"}]}
    same = triage(twice, "expert_correct", "calculation")
    assert same["triage"]["matching_rules"] == ["policy", "policy-again"]
    assert same["triage"]["resolved_route"] == "ruling:prompt,rules"


# -- EITL-08: no patch without a recorded confirmation turn --------------------------------


def test_eitl_08_a_patch_never_attaches_without_the_experts_yes_first(reg):
    session = opened(reg)
    triaged(reg, session)
    said = restated(reg, session)
    with pytest.raises(Refused, match="unconfirmed"):  # restated, but no yes
        reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid())
    patched = content() | {"triage": reg.session(session, actor="ana")["turns"][1]["body"]["triage"],
                           "statement": "Late hardware claims are denied.", "triggering_case": "case_8f2c"}
    for turn in ("turn_44", said["id"], f"{session}/1", f"{session}/999"):  # a placeholder, the restatement...
        with pytest.raises(Refused, match="confirmation"):
            reg.create("refunds", patched | {"confirmation_turn": turn}, actor="ana")
    triage_ = reg.session(session, actor="ana")["turns"][1]["body"]["triage"]
    forged = {"restatement": said["n"], "statement": "Something never restated.", "triage": triage_}
    with pytest.raises(Refused, match="turn"):  # a confirmation only through the expert's own command
        reg.turn(session, "expert", "confirmation", forged, actor="ana", request_id=rid())
    with pytest.raises(sqlite3.DatabaseError, match="restatement, confirmation"):  # for any writer
        reg._db.execute("INSERT INTO turns VALUES (?, ?, 'expert', 'confirmation', ?, 'now')",
                        (session, said["n"] + 1, canonical_json(forged).decode()))
    newer = restated(reg, session, "Late hardware claims go to manual review.")
    with pytest.raises(Refused, match="stale_restatement"):  # a yes to what the expert saw, and it's stale
        reg.confirm(session, restatement=said["n"], actor="ana", request_id=rid())
    confirmation = reg.confirm(session, restatement=newer["n"], actor="ana", request_id=rid())
    drafted(reg, session)
    ruling = reg.get(reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid()))
    assert ruling.content["confirmation_turn"] == confirmation["id"]
    assert ruling.content["statement"] == "Late hardware claims go to manual review."
    assert ruling.content["patches"][0]["path"] == "rules/refunds.toml"
    # The yes is the author's own: another expert can't stand a ruling on it.
    with pytest.raises(Refused, match="confirmation"):
        reg.create("refunds", ruling.content, actor="ben")
    # A later restatement or triage needs a new yes before the next ruling.
    restated(reg, session, "Something else entirely.")
    with pytest.raises(Refused, match="unconfirmed"):
        reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid())


# -- EITL-09: conflict review against approved rulings at the candidate base -------------------


def test_eitl_09_a_validated_but_unshipped_contradicting_ruling_surfaces(reg):
    ben = drive(reg, "validated", author="ben", validator="lee", scope=US, triggering_case="case_9a1d",
                statement="Late hardware claims go to manual review.", body="late = review")
    prompt_only = drive(reg, "validated", author="ben", validator="lee", scope=US, triggering_case="case_9a1d",
                        statement="Hardware requests are read carefully.", body="careful",
                        patches=[{"kind": "prompt", "path": "prompts/classify.md", "digest": "sha256:" + "1" * 64}])
    eu = drive(reg, "validated", author="ben", validator="lee", body="eu")  # EU: doesn't overlap
    assert reg.get(ben).state == "validated"  # approved, not shipped

    session = opened(reg, "case_9a1d")
    found = reg.session(session, actor="ana")
    assert found["base"]["ref"] == reg.release_base("refunds")["ref"] != reg.observe_main("refunds")["ref"]
    triaged(reg, session)
    restated(reg, session)
    yes(reg, session)
    drafted(reg, session, "late = deny\n")
    ruling = reg.get(reg.draft_ruling(session, scope=US, actor="ana", request_id=rid()))
    review = ruling.content["conflict_review"]
    assert review["base_commit"] == found["base"]["ref"]
    assert set(review["rulings_checked"]) == {ben, prompt_only, eu}  # every approved ruling is checked
    # Every artifact read at the pinned base, with its digest: what the review actually saw.
    assert review["artifacts_checked"] == [f"{path} {digest_bytes(text.encode())}"
                                           for path, (_, text) in sorted(FakePlugin.FILES.items())]
    # Every overlapping ruling is a possible conflict, named and stated, whichever file it changed.
    same_file, other_file = review["findings"]
    assert same_file.startswith(f"{ben} (validated, not yet shipped) says “Late hardware claims go to manual "
                                "review.” for product hardware; region US (it changes rules/refunds.toml)")
    assert other_file.startswith(f"{prompt_only} (validated, not yet shipped) says “Hardware requests are read "
                                 "carefully.”") and "prompts/classify.md" in other_file

    # The review is the register's: an emptied one never proposes.
    reg.edit(ruling.id, ruling.content | {"conflict_review": review | {"findings": []}}
             | {k: content()[k] for k in ("evidence", "dry_runs")}, actor="ana")
    with pytest.raises(Refused, match="conflict_review"):
        reg.sign(ruling.id, subject_id=reg.get(ruling.id).subject_id, capacity="author", decision="approve",
                 actor="ana", request_id=rid())
    reg.review_conflicts(ruling.id, subject_id=reg.get(ruling.id).subject_id, actor="ana")
    assert reg.get(ruling.id).content["conflict_review"] == review


def test_eitl_09_a_ruling_approved_after_the_review_makes_it_stale_before_proposing(reg):
    session = opened(reg, "case_9a1d")
    triaged(reg, session)
    restated(reg, session)
    yes(reg, session)
    drafted(reg, session, "late = deny\n")
    mine = reg.draft_ruling(session, scope=US, actor="ana", request_id=rid())
    reg.edit(mine, reg.get(mine).content | {k: content()[k] for k in ("evidence", "dry_runs")}, actor="ana")
    assert reg.get(mine).content["conflict_review"]["findings"] == []
    later = drive(reg, "validated", author="ben", validator="lee", scope={"product": ["hardware"]},
                  triggering_case="case_9a1d", statement="Hardware claims go to manual review.", body="hw")
    with pytest.raises(Refused, match="conflict_review"):
        reg.sign(mine, subject_id=reg.get(mine).subject_id, capacity="author", decision="approve",
                 actor="ana", request_id=rid())
    findings = reg.review_conflicts(mine, subject_id=reg.get(mine).subject_id, actor="ana").content["conflict_review"]["findings"]
    assert len(findings) == 1 and findings[0].startswith(later)
    sign(reg, mine, "ana", "author", "approve")
    assert reg.get(mine).state == "proposed"  # diagnosis, not a gate: findings don't block


def test_receipts_make_session_commands_exactly_once(reg):
    request = rid()
    first = reg.open_session("refunds", "case_8f2c", "decision", run="run-1", actor="ana", request_id=request)
    assert reg.open_session("refunds", "case_8f2c", "decision", run="run-1", actor="ana", request_id=request) == first
    assert count(reg, "sessions") == 1
    with pytest.raises(Exception, match="changed_request"):
        reg.open_session("refunds", "case_9a1d", "decision", run="run-1", actor="ana", request_id=request)
    said = reg.say(first, "Hello.", actor="ana", request_id="say-1")
    assert reg.say(first, "Hello.", actor="ana", request_id="say-1") == said
    assert json.loads(canonical_json(reg.session(first, actor="ana")["turns"][-1]["body"])) == {"text": "Hello."}


def test_eitl_09_a_contradiction_in_another_file_is_still_a_possible_conflict(reg):
    """A validated rules ruling says over-cap refunds are approved; a prompt draft
    says they're denied. Different files, same scope: it surfaces, stated."""
    other = drive(reg, "validated", author="ben", validator="lee", scope=EU,
                  statement="Refunds over the regional cap are approved.", body="approve")
    session = opened(reg)
    triaged(reg, session, cause="input_extraction")
    reg.resolve_route(session, "ruling:prompt", actor="ana", request_id=rid())
    restated(reg, session, "Refunds over the regional cap are denied.")
    yes(reg, session)
    drafted(reg, session, kind="prompt", path="prompts/classify.md", text="Deny refunds over the regional cap.\n")
    review = reg.get(reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid())).content["conflict_review"]
    (finding,) = review["findings"]
    assert finding.startswith(f"{other} (validated, not yet shipped) says “Refunds over the regional cap are "
                              "approved.”") and "rules/refunds.toml" in finding


# -- Route, triage and confirmation: one policy for every writer ----------------------------


def prompt_route_confirmation(reg, actor="ana", statement="Hardware requests are read carefully."):
    """A real yes under the prompt-only route."""
    session = opened(reg, actor=actor)
    triaged(reg, session, actor=actor, cause="input_extraction")
    reg.resolve_route(session, "ruling:prompt", actor=actor, request_id=rid())
    restated(reg, session, statement, actor=actor)
    return session, yes(reg, session, actor=actor)


def test_a_patch_never_escapes_its_confirmed_route_through_any_writer(reg):
    session, confirmation = prompt_route_confirmation(reg)
    rules_patch = content()["patches"]  # a rules patch
    body = content() | {"statement": confirmation["body"]["statement"], "triage": confirmation["body"]["triage"],
                        "confirmation_turn": confirmation["id"]}
    with pytest.raises(Refused, match="doesn't patch rules"):  # by hand
        reg.create("refunds", body, actor="ana")
    drafted(reg, session, kind="prompt", path="prompts/classify.md", text="Read carefully.\n")
    ruling = reg.get(reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid()))
    with pytest.raises(Refused, match="doesn't patch rules"):  # by an edit
        reg.edit(ruling.id, ruling.content | {"patches": rules_patch}, actor="ana")
    # By a validator's revision, on the reviser's own real yes under the prompt route.
    proposed = drive(reg, "proposed")
    _, theirs = prompt_route_confirmation(reg, actor="ben", statement="Ben's careful wording.")
    revision = reg.get(proposed).content | {"statement": theirs["body"]["statement"],
                                           "triage": theirs["body"]["triage"], "confirmation_turn": theirs["id"]}
    with pytest.raises(Refused, match="doesn't patch rules"):
        reg.revise(proposed, revision, subject_id=reg.get(proposed).subject_id, actor="ben", request_id=rid())
    # And for any writer: a well-formed next version carrying the rules patch.
    escaped = ruling.content | {"patches": rules_patch}
    manifest = subject_manifest(ruling.id, ruling.version + 1, "ana", ruling.profile, escaped)
    reg._db.execute("INSERT INTO subjects VALUES (?, ?)", (digest(manifest), canonical_json(manifest).decode()))
    with pytest.raises(sqlite3.DatabaseError, match="route"):
        reg._db.execute("INSERT INTO versions VALUES (?, ?, 'ana', ?, ?, 'now')", (
            ruling.id, ruling.version + 1, canonical_json(escaped).decode(), digest(manifest)))


def test_a_reclassification_never_carries_an_old_draft_into_a_new_route(reg):
    session = opened(reg)
    triaged(reg, session)
    restated(reg, session)
    yes(reg, session)
    confirmation = yes(reg, session)
    draft = drafted(reg, session)  # rules, under the policy route
    # A real reclassification takes back the yes and the draft, says so, and records it.
    moved = triaged(reg, session, cause="input_extraction")
    taken = {"by": moved["id"], "confirmation": confirmation["id"], "drafts": [draft["id"]]}
    assert moved["superseded"] == taken
    assert [t["body"] for t in reg.session(session, actor="ana")["turns"] if t["kind"] == "superseded"] == [taken]
    reg.resolve_route(session, "ruling:prompt", actor="ana", request_id=rid())
    restated(reg, session)
    yes(reg, session)
    assert reg.session(session, actor="ana")["patches"] == []
    with pytest.raises(Refused, match="no_patch"):  # nothing carried over, and no empty ruling either
        reg.draft_ruling(session, scope=EU, actor="ana", request_id=rid())


def test_a_stored_triage_is_what_the_profiles_routing_gives(reg):
    """Every writer: an invented vocabulary or route, wrong matching rules, a route
    picked without the clarification it answers, or a route for a word outside
    the vocabulary are refused by the database."""
    session = opened(reg)

    def stored(body, n=2):
        reg._db.execute("INSERT INTO turns VALUES (?, ?, 'expert', 'triage', ?, 'now')",
                        (session, n, canonical_json(body).decode()))
    good = {"profile_version": 1, "candidate_routes": ["ruling:prompt,rules"], "triage": {
        "verdict": "expert_correct", "cause": "policy_interpretation", "matching_rules": ["policy"],
        "resolved_route": "ruling:prompt,rules"}}
    for bad in ({**good, "candidate_routes": ["ruling:rules"], "triage": {
                    "verdict": "outside_vocabulary", "cause": "also_outside", "matching_rules": [],
                    "resolved_route": "ruling:rules"}},
                {**good, "triage": {**good["triage"], "matching_rules": []}},
                {**good, "candidate_routes": ["ruling:rules"], "triage": {**good["triage"], "resolved_route": "ruling:rules"}},
                {**good, "triage": {**good["triage"], "resolved_route": None}},
                {**good, "candidate_routes": ["engineering_ticket", "ruling:prompt"], "triage": {
                    "verdict": "expert_correct", "cause": "input_extraction",
                    "matching_rules": ["classification", "extraction-intake"], "resolved_route": "ruling:prompt"}},
                {**good, "note": "extra"}):
        with pytest.raises(sqlite3.DatabaseError, match="profile's routing"):
            stored(bad)
    stored(good)  # the routing's own answer goes in
    with pytest.raises(sqlite3.DatabaseError, match="vocabulary"):
        reg._db.execute("INSERT INTO triage_routes VALUES ('refunds', 1, 'invented', 'other', '[]', '[]')")


def test_a_confirmation_follows_the_triage_and_stays_current(reg):
    session = opened(reg)
    triaged(reg, session)
    said = restated(reg, session)
    triaged(reg, session, cause="input_extraction")
    resolved = reg.resolve_route(session, "ruling:prompt", actor="ana", request_id=rid())
    stale = {"restatement": said["n"], "statement": said["body"]["statement"], "triage": resolved["body"]["triage"]}
    with pytest.raises(sqlite3.DatabaseError, match="restatement, confirmation"):  # a yes older than its triage
        reg._db.execute("INSERT INTO turns VALUES (?, ?, 'expert', 'confirmation', ?, 'now')",
                        (session, resolved["n"] + 1, canonical_json(stale).decode()))
    # A yes that a later restatement superseded backs no new version, by hand or edit.
    restated(reg, session)
    confirmation = yes(reg, session)
    body = content() | {"statement": confirmation["body"]["statement"], "triage": confirmation["body"]["triage"],
                        "confirmation_turn": confirmation["id"],
                        "patches": [{"kind": "prompt", "path": "prompts/classify.md", "digest": "sha256:" + "3" * 64}]}
    prior = reg.create("refunds", body, actor="ana")
    restated(reg, session, "A different statement needs confirmation.")
    with pytest.raises(Refused, match="unconfirmed"):
        reg.create("refunds", body, actor="ana")
    with pytest.raises(Refused, match="unconfirmed"):
        reg.edit(prior.id, body | {"dry_runs": ["another"]}, actor="ana")
    changed = prior.content | {"dry_runs": ["another"]}
    manifest = subject_manifest(prior.id, prior.version + 1, "ana", prior.profile, changed)
    reg._db.execute("INSERT INTO subjects VALUES (?, ?)", (digest(manifest), canonical_json(manifest).decode()))
    with pytest.raises(sqlite3.DatabaseError, match="current confirmation"):
        reg._db.execute("INSERT INTO versions VALUES (?, ?, 'ana', ?, ?, 'now')", (
            prior.id, prior.version + 1, canonical_json(changed).decode(), digest(manifest)))


def test_a_statement_is_one_bounded_line_ending_in_terminal_punctuation(reg):
    session = opened(reg)
    triaged(reg, session)
    said = restated(reg, session, "Refunds  over 500.50 EUR in the U.S. go to review.")
    assert said["body"]["statement"] == "Refunds over 500.50 EUR in the U.S. go to review."  # no sentence counting
    for bad in ("Two lines\nare not one.", "No terminal punctuation", "x" * 500 + ".", "", "."):
        with pytest.raises(Refused, match="statement"):
            restated(reg, session, bad)


# -- Repeated and superseding decisions -------------------------------------------------------


def test_the_same_restatement_confirmation_or_classification_again_changes_nothing(reg):
    session = opened(reg)
    triaged(reg, session)
    said = restated(reg, session)
    first = yes(reg, session)
    drafted(reg, session)
    again = restated(reg, session, said["body"]["statement"])  # the model repeats itself
    assert (again["kind"], again["same_as"]) == ("message", said["id"]) and "superseded" not in again
    assert reg.confirm(session, restatement=said["n"], actor="ana", request_id=rid()) == first  # a second yes
    assert triaged(reg, session) == reg.session(session, actor="ana")["turns"][1]  # the same classification
    found = reg.session(session, actor="ana")
    assert found["confirmation"]["id"] == first["id"] and found["patches"][0]["content"] == "cap = 900\n"
    assert "superseded" not in [t["kind"] for t in found["turns"]]


def test_a_new_restatement_reports_what_it_takes_back(reg):
    session = opened(reg)
    triaged(reg, session)
    restated(reg, session)
    confirmation = yes(reg, session)
    draft = drafted(reg, session)
    changed = restated(reg, session, "Late hardware claims go to manual review.")
    assert changed["superseded"] == {"by": changed["id"], "confirmation": confirmation["id"], "drafts": [draft["id"]]}
    recovered = next(t for t in reg.session(session, actor="ana")["turns"] if t["id"] == draft["id"])
    assert recovered["body"]["patches"][0]["content"] == "cap = 900\n"  # recoverable by its id


def test_the_database_uses_the_same_current_yes_and_wants_a_patch(reg):
    """Any later confirmation makes an earlier one stale, for the code and for the
    database alike; and no version on a ruling route goes without a patch."""
    session = opened(reg)
    triaged(reg, session)
    said = restated(reg, session)
    first = yes(reg, session)
    body = content() | {k: first["body"][k] for k in ("statement", "triage")} | {"confirmation_turn": first["id"]}
    ruling = reg.create("refunds", body, actor="ana")
    reg._db.execute("INSERT INTO turns VALUES (?, ?, 'expert', 'confirmation', ?, 'now')",  # a second yes
                    (session, said["n"] + 2, canonical_json(first["body"]).decode()))
    with pytest.raises(Refused, match="unconfirmed"):
        reg.edit(ruling.id, body | {"dry_runs": ["changed"]}, actor="ana")
    for changed, why in ((ruling.content | {"dry_runs": ["changed"]}, "current confirmation"),):
        manifest = subject_manifest(ruling.id, ruling.version + 1, "ana", ruling.profile, changed)
        reg._db.execute("INSERT INTO subjects VALUES (?, ?)", (digest(manifest), canonical_json(manifest).decode()))
        with pytest.raises(sqlite3.DatabaseError, match=why):
            reg._db.execute("INSERT INTO versions VALUES (?, ?, 'ana', ?, ?, 'now')", (
                ruling.id, ruling.version + 1, canonical_json(changed).decode(), digest(manifest)))
    other = opened(reg)
    triaged(reg, other)
    restated(reg, other)
    current = yes(reg, other)
    empty = content() | {k: current["body"][k] for k in ("statement", "triage")} | {
        "confirmation_turn": current["id"], "patches": []}
    with pytest.raises(Refused, match="no_patch"):
        reg.create("refunds", empty, actor="ana")
    mine = reg.create("refunds", empty | {"patches": content()["patches"]}, actor="ana")
    manifest = subject_manifest(mine.id, mine.version + 1, "ana", mine.profile, mine.content | {"patches": []})
    reg._db.execute("INSERT INTO subjects VALUES (?, ?)", (digest(manifest), canonical_json(manifest).decode()))
    with pytest.raises(sqlite3.DatabaseError, match="current confirmation"):
        reg._db.execute("INSERT INTO versions VALUES (?, ?, 'ana', ?, ?, 'now')", (
            mine.id, mine.version + 1, canonical_json(mine.content | {"patches": []}).decode(), digest(manifest)))


# -- Routing rows: derived, never trusted ----------------------------------------------------


def _second_version(tmp_path, rows):
    """A register on disk, and the refunds profile's document inserted as version 2
    by an ordinary SQL connection before registration, with `rows` as its routes."""
    import copy

    from eitl.schema import Profile
    from helpers import PROFILE
    path = tmp_path / "register.sqlite3"
    reg = new_register(path)
    document = copy.deepcopy(PROFILE.document()) | {"version": 2}
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO profiles VALUES ('refunds', 2, ?)", (canonical_json(document).decode(),))
        for verdict in TRIAGE["verdicts"]:
            for cause in TRIAGE["causes"]:
                if rows == "poisoned":
                    db.execute("INSERT INTO triage_routes VALUES ('refunds', 2, ?, ?, '[]', '[\"ruling:rules\"]')",
                               (verdict, cause))
    return path, reg, Profile.from_document(document)


@pytest.mark.parametrize("rows", ["poisoned", "missing"])
def test_routing_rows_written_before_registration_are_never_trusted(tmp_path, rows):
    from helpers import passing_report
    path, reg, profile = _second_version(tmp_path, rows)
    with pytest.raises(Refused, match="triage routes"):  # registration recomputes and compares them all
        reg.add_profile(profile, passing_report(profile))
    reg.close()
    from eitl.register import Register
    from helpers import IDENTITIES, SwitchGate
    with pytest.raises(Refused, match="triage routes"):  # and so does every open, before anything else
        Register(path, identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=SwitchGate())


def test_a_poisoned_route_backs_no_yes_and_no_ruling(tmp_path):
    """Even inside a register already open (so neither check has run yet), a triage
    following a poisoned row is re-derived from the profile where it matters."""
    path, reg, _ = _second_version(tmp_path, "poisoned")
    session = opened(reg)  # the latest profile is now the injected version 2
    bogus = {"profile_version": 2, "candidate_routes": ["ruling:rules"], "triage": {
        "verdict": "target_correct", "cause": "other", "matching_rules": [], "resolved_route": "ruling:rules"}}
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO turns VALUES (?, 2, 'expert', 'triage', ?, 'now')", (session, canonical_json(bogus).decode()))
    said = restated(reg, session)
    with pytest.raises(Refused, match="routing gives"):
        reg.confirm(session, restatement=said["n"], actor="ana", request_id=rid())
    # A yes written by SQL instead: the ruling's boundary re-derives the triage too.
    forged = {"restatement": said["n"], "statement": said["body"]["statement"], "triage": bogus["triage"]}
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO turns VALUES (?, ?, 'expert', 'confirmation', ?, 'now')",
                   (session, said["n"] + 1, canonical_json(forged).decode()))
    body = content() | {"statement": forged["statement"], "triage": forged["triage"],
                        "confirmation_turn": f"{session}/{said['n'] + 1}"}
    with pytest.raises(Refused, match="routing gives"):
        reg.create("refunds", body, actor="ana")
    reg.close()
