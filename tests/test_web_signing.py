"""Signing through the web service: a fresh sign-in at every signature, people
(not accounts) counted, and the signature recording how its signer signed in."""

import pytest
from eitl.evidence import TRIPWIRE_REVIEW_REQUIRED, EvidenceGate
from eitl.gates import Decision, GateResult
from helpers import build, drive, rid
from web_support import ISSUER, LEAD, Web


@pytest.fixture
def web(tmp_path):
    w = Web(tmp_path)
    yield w
    w.close()


def _sign(web, b, ruling_id, capacity, decision, *, sub, reason="", view=True, **claims):
    if view:
        assert b.get(f"/rulings/{ruling_id}").status == 200
    subject = web.seed.get(ruling_id).subject_id
    return web.step_up(b, f"/rulings/{ruling_id}/sign", {"subject_id": subject, "capacity": capacity,
                                                          "decision": decision, "reason": reason}, sub=sub, **claims)


def test_a_validator_signs_with_a_fresh_sign_in_and_the_signature_keeps_it(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    done = _sign(web, b, ruling_id, "validator", "approve", sub="sub-ben")
    assert done.status == 200, done.text
    ruling = web.seed.get(ruling_id)
    assert ruling.state == "validated"
    signature = ruling.signatures[-1]
    assert signature.signer == "ben"
    audit = signature.authentication
    assert {k: audit[k] for k in ("iss", "sub", "auth_time", "acr", "amr", "levels", "level")} == {
        "iss": ISSUER, "sub": "sub-ben", "auth_time": int(web.now()), "acr": "phr", "amr": ["pwd", "hwk"],
        "levels": ["approve"], "level": "approve"}
    assert audit["translation"] == web.config.providers["corp"].translation
    assert audit["id"].startswith("att_") and set(audit) == {
        "id", "session", "iss", "sub", "auth_time", "acr", "amr", "levels", "translation", "level"}
    # the step-up asked the provider for a new sign-in at the profile's level
    assert web.idp.authorizations[-1] | {"prompt": "login", "max_age": "0", "acr_values": "phr"} \
        == web.idp.authorizations[-1]


def test_two_accounts_of_one_person_are_one_person_to_the_two_person_rule(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ana-admin")  # ana's second account
    done = _sign(web, b, ruling_id, "validator", "approve", sub="sub-ana-admin")
    assert (done.status, done.json()["error"]) == (403, "self_validation")
    assert web.seed.get(ruling_id).state == "proposed"


def test_an_account_in_no_people_row_views_but_never_signs(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-zed")
    assert b.get("/api/profiles/refunds").status == 200
    assert b.get(f"/api/rulings/{ruling_id}").status == 200
    done = _sign(web, b, ruling_id, "validator", "approve", sub="sub-zed")
    assert (done.status, done.json()["error"]) == (403, "unmapped")
    assert web.seed.get(ruling_id).state == "proposed"


def test_the_adapter_resolves_nobody_without_a_person():
    from eitl.identity import UnknownIdentity
    from eitl.web.auth import Acting, WebIdentities, acting
    identities = WebIdentities(Web.config_only())
    with acting(Acting("corp", None, frozenset({"refunds-experts"}), "ses", "att")):
        with pytest.raises(UnknownIdentity):
            identities.resolve(None, "refunds")
    with pytest.raises(UnknownIdentity):  # nobody acting
        identities.resolve("ben", "refunds")


@pytest.mark.parametrize("claims, why", [
    ({"auth_time": "old"}, "a sign-in over five minutes old"),
    ({"claims": {"auth_time": None}}, "no auth_time"),
    ({"acr": None}, "no acr"),
    ({"acr": "pwd"}, "an acr below the profile's level"),
])
def test_a_step_up_that_is_old_or_below_the_level_signs_nothing(web, claims, why):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    if claims.get("auth_time") == "old":
        claims["auth_time"] = int(web.now()) - 301
    done = _sign(web, b, ruling_id, "validator", "approve", sub="sub-ben", **claims)
    assert (done.status, done.json()["error"]) == (403, "step_up"), why
    assert web.seed.get(ruling_id).state == "proposed"


def test_a_step_up_goes_stale_if_the_signature_waits(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    b.get(f"/rulings/{ruling_id}")
    b.post(f"/api/rulings/{ruling_id}/sign", {"subject_id": web.seed.get(ruling_id).subject_id,
                                             "capacity": "validator", "decision": "approve"})
    waiting = b.get("/api/signing").json()
    b.get(web.idp.login(waiting["step_up_url"], sub="sub-ben"))
    web.now.t += 300
    done = b.post("/api/signing", {"intent": waiting["intent"]["id"]})
    assert (done.status, done.json()["error"]) == (403, "step_up")
    assert web.seed.get(ruling_id).state == "proposed"


def test_the_step_up_must_be_the_account_that_started_the_signature(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    done = _sign(web, b, ruling_id, "validator", "approve", sub="sub-lee", groups=LEAD)
    assert done.status == 403 and "the account that started the signature" in done.text
    assert b.post("/api/signing").json()["error"] == "nothing_to_sign"  # the intent is gone too


def test_one_step_up_signs_once(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    assert _sign(web, b, ruling_id, "validator", "approve", sub="sub-ben").status == 200
    again = b.post("/api/signing")
    assert (again.status, again.json()["error"]) == (404, "nothing_to_sign")


def test_a_new_signature_needs_its_own_step_up(web):
    first, second = drive(web.seed, "proposed", author="ana"), drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    for ruling_id in (first, second):
        b.get(f"/rulings/{ruling_id}")
    form = {"capacity": "validator", "decision": "approve"}
    b.post(f"/api/rulings/{first}/sign", form | {"subject_id": web.seed.get(first).subject_id})
    b.get(web.idp.login(b.get("/api/signing").json()["step_up_url"], sub="sub-ben"))
    b.post(f"/api/rulings/{second}/sign", form | {"subject_id": web.seed.get(second).subject_id})
    waiting = b.get("/api/signing").json()
    assert "step_up_url" in waiting  # the first step-up doesn't carry over
    assert b.post("/api/signing", {"intent": waiting["intent"]["id"]}).json()["error"] == "step_up"


def test_a_signature_names_a_subject_this_session_was_shown(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    done = _sign(web, b, ruling_id, "validator", "approve", sub="sub-ben", view=False)
    assert (done.status, done.json()["error"]) == (409, "not_seen")
    other = web.sign_in("sub-ben")  # another session of the same account saw it; this one didn't
    other.get(f"/rulings/{ruling_id}")
    assert _sign(web, b, ruling_id, "validator", "approve", sub="sub-ben", view=False).status == 409


def test_a_subject_that_changed_after_it_was_seen_is_refused(web):
    ruling_id = drive(web.seed, "draft", author="ana")
    b = web.sign_in("sub-ana")
    b.get(f"/rulings/{ruling_id}")
    seen = web.seed.get(ruling_id).subject_id
    content = web.seed.get(ruling_id).content
    web.seed.edit(ruling_id, content | {"scope": content["scope"] | {"region": ["EU", "US"]}}, actor="ana")
    done = web.step_up(b, f"/rulings/{ruling_id}/sign", {"subject_id": seen, "capacity": "author",
                                                          "decision": "approve"}, sub="sub-ana")
    assert (done.status, done.json()["error"]) == (409, "stale_subject")


def test_the_lead_settles_a_dispute_and_clears_a_tripwire_with_step_ups(web):
    disputed = drive(web.seed, "disputed", author="ana", validator="ben")
    lead = web.sign_in("sub-lee", groups=LEAD)
    assert [r["id"] for r in lead.get("/api/profiles/refunds").json()["disputes"]] == [disputed]
    assert _sign(web, lead, disputed, "lead", "approve", sub="sub-lee", groups=LEAD).status == 200
    assert web.seed.get(disputed).state == "validated"

    tripped = drive(web.seed, "proposed", author="ana")
    web.gate.results["validate"] = GateResult(Decision.UNDECIDED, (TRIPWIRE_REVIEW_REQUIRED,))
    assert [r["id"] for r in lead.get("/api/profiles/refunds").json()["tripwire_reviews"]] == [tripped]
    lead.get(f"/rulings/{tripped}")
    subject = web.seed.get(tripped).subject_id
    done = web.step_up(lead, f"/rulings/{tripped}/clear-tripwire", {"subject_id": subject, "reason": "expected"},
                       sub="sub-lee", groups=LEAD)
    assert done.status == 200, done.text
    (clearance,) = web.seed.decisions_on(subject)
    assert (clearance["kind"], clearance["person"]) == ("tripwire_clearance", "lee")
    assert clearance["authentication"]["sub"] == "sub-lee"


@pytest.mark.deep
def test_the_tripwire_queue_reads_the_evidence_gate(tmp_path):
    from contextlib import closing
    from dataclasses import replace

    from fake_idp import FakeIdP
    from flow import IDENTITIES, RULING_RULES, create_ruling, evaluate, make_world, pin
    from web_support import ACCESS, Browser, Now

    from eitl.identity import DEVELOPMENT_SIGNING
    from eitl.register import Register
    from eitl.seals import DEVELOPMENT_SEAL
    from eitl.web.app import App

    world = make_world(tmp_path, access=ACCESS)
    with closing(world.register) as seed:
        patches = world.patches(RULING_RULES)
        ruling_id = create_ruling(world, patches)
        pin(world, ruling_id, evaluate(world, ruling_id, patches, workflow_id=f"wf-{ruling_id}"))
        subject = seed.get(ruling_id).subject_id
        seed.sign(ruling_id, subject_id=subject, capacity="author", decision="approve", actor="ana",
                  request_id=rid())
        assert seed.gate_result(ruling_id, "validate").decision is Decision.UNDECIDED

        now = Now()
        idp = FakeIdP(now)
        config = replace(Web.config_only(), development=True, seals=DEVELOPMENT_SEAL)

        def open_register(_identities, _signing, seals):
            # Verify the founding approvals with the same local identities that signed them.
            return Register(tmp_path / "register.sqlite3", identities=IDENTITIES, signing=DEVELOPMENT_SIGNING,
                            seals=seals, development=True, gates=EvidenceGate())

        app = App(config, open_register, http=idp, clock=now, monotonic=now)
        try:
            browser = Browser(app)
            start = browser.get("/login/corp")
            assert start.status == 303
            assert browser.get(idp.login(start.location, sub="sub-lee", groups=LEAD)).status == 200
            queue = browser.get("/api/profiles/refunds").json()["tripwire_reviews"]
            assert [row["id"] for row in queue] == [ruling_id]
            seed.clear_tripwire(ruling_id, subject_id=subject, actor="lee", reason="expected", request_id=rid())
            assert seed.gate_result(ruling_id, "validate").decision is Decision.PASS
            assert browser.get("/api/profiles/refunds").json()["tripwire_reviews"] == []
        finally:
            app._pool.submit(app.close).result()


def test_the_lead_decides_an_invariant_proposal_with_a_step_up(web):
    drive(web.seed, "validated", author="ana", validator="ben")
    lead = web.sign_in("sub-lee", groups=LEAD)
    (proposal,) = lead.get("/api/profiles/refunds").json()["invariant_proposals"]
    done = web.step_up(lead, f"/invariants/{proposal['id']}/decide", {"decision": "accept", "reason": "a cap"},
                       sub="sub-lee", groups=LEAD)
    assert done.status == 200, done.text
    (decision,) = web.seed.decisions_on(proposal["id"])
    assert (decision["decision"], decision["authentication"]["acr"]) == ("accept", "phr")


def test_a_decision_needs_a_fresh_step_up_too(web):
    drive(web.seed, "validated", author="ana", validator="ben")
    lead = web.sign_in("sub-lee", groups=LEAD)
    (proposal,) = lead.get("/api/profiles/refunds").json()["invariant_proposals"]
    done = web.step_up(lead, f"/invariants/{proposal['id']}/decide", {"decision": "accept", "reason": "a cap"},
                       sub="sub-lee", groups=LEAD, auth_time=int(web.now()) - 301)
    assert (done.status, done.json()["error"]) == (403, "step_up")
    assert web.seed.decisions_on(proposal["id"]) == []


def test_the_lead_reviews_the_release_candidate_it_was_shown(web):
    from eitl.canonical import digest
    from eitl.evidence import record, value_report
    drive(web.seed, "validated", author="ana", validator="ben")
    rc = build(web.seed)
    period = rc.id.split("/")[1]
    run = record("release_run", {"release": {"profile": "refunds", "period": period},
                                 "head": {k: rc.head[k] for k in ("commit", "ref")}})
    web.seed.record_evidence([run, value_report(run, web.seed)], request_id=rid())
    lead = web.sign_in("sub-lee", groups=LEAD)
    shown = lead.get("/api/profiles/refunds/release").json()["review"]
    assert shown["manifest_id"] == digest(web.seed.release_review_manifest("refunds", period))
    done = web.step_up(lead, "/profiles/refunds/release/review", {"period": period,
                                                                  "manifest_id": shown["manifest_id"]},
                       sub="sub-lee", groups=LEAD)
    assert done.status == 200, done.text
    assert [d["kind"] for d in web.seed.decisions_on(shown["manifest_id"])] == ["release_review"]


def test_a_second_expert_validates_a_golden_change_with_a_step_up(web):
    membership = web.seed.observe_main("refunds")["membership"]
    for person in ("ana", "ben", "lee"):
        web.seed.sign_founding(membership, actor=person, request_id=rid())
    change = web.seed.propose_golden_change(membership, op="retire", case_id="case_9a1d", strata=None,
                                            actor="ana", request_id=rid())
    b = web.sign_in("sub-ben")
    assert [c["id"] for c in b.get("/api/profiles/refunds").json()["golden_changes"]] == [change]
    done = web.step_up(b, f"/golden/{change}/sign", {}, sub="sub-ben")
    assert done.status == 200, done.text
    assert [(d["capacity"], d["person"]) for d in web.seed.decisions_on(change)] == [
        ("proposer", "ana"), ("validator", "ben")]
    assert web.seed.decisions_on(change)[1]["authentication"]["sub"] == "sub-ben"


def _ready(web, b, ruling_id):
    """A signature on ruling_id, stepped up: the intent id its confirmation names."""
    b.get(f"/rulings/{ruling_id}")
    b.post(f"/api/rulings/{ruling_id}/sign", {"subject_id": web.seed.get(ruling_id).subject_id,
                                             "capacity": "validator", "decision": "approve"})
    waiting = b.get("/api/signing").json()
    assert b.get(web.idp.login(waiting["step_up_url"], sub="sub-ben")).status == 200
    return waiting["intent"]["id"]


def test_a_confirmation_signs_only_the_intent_it_was_shown_for(web):
    first, second = drive(web.seed, "proposed", author="ana"), drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    _ready(web, b, first)
    page = b.get("/signing")
    assert 'name="intent"' in page.text
    _ready(web, b, second)  # another tab replaces it, with its own sign-in
    import re
    old = {k: re.search(rf'name="{k}" value="([^"]+)"', page.text).group(1) for k in ("csrf", "intent")}
    done = b.post("/api/signing", old, csrf=False)
    assert (done.status, done.json()["error"]) == (409, "stale_intent")
    assert web.seed.get(first).state == "proposed" and web.seed.get(second).state == "proposed"


def test_a_sign_in_for_a_replaced_intent_authorizes_nothing(web):
    first, second = drive(web.seed, "proposed", author="ana"), drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    b.get(f"/rulings/{first}")
    b.post(f"/api/rulings/{first}/sign", {"subject_id": web.seed.get(first).subject_id, "capacity": "validator",
                                          "decision": "approve"})
    callback = web.idp.login(b.get("/api/signing").json()["step_up_url"], sub="sub-ben")
    b.get(f"/rulings/{second}")
    begun = b.post(f"/api/rulings/{second}/sign", {"subject_id": web.seed.get(second).subject_id,
                                                   "capacity": "validator", "decision": "approve"}).json()
    assert not any(f.intent and f.intent != begun["intent"] for f in web.app.sessions._flows.values())
    assert b.get(callback).status == 400  # the first intent's flow ended with it
    assert b.post("/api/signing", {"intent": begun["intent"]}).json()["error"] == "step_up"
    assert web.seed.get(first).state == "proposed" and web.seed.get(second).state == "proposed"


def test_a_cancelled_signature_takes_its_attestation_with_it(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    intent = _ready(web, b, ruling_id)
    (attestation,) = web.app.attestations._issued
    assert b.post("/api/signing/cancel").status == 200
    assert attestation not in web.app.attestations._issued
    assert b.post("/api/signing", {"intent": intent}).json()["error"] == "nothing_to_sign"


def test_a_spent_attestation_signs_nothing_through_the_register_directly(web):
    first, second = drive(web.seed, "proposed", author="ana"), drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    intent = _ready(web, b, first)
    _, session = web.app.sessions.get(b.jar["__Host-eitl"])
    step_up = dict(session.step_up)
    assert b.post("/api/signing", {"intent": intent}).status == 200

    def again(reg):
        with web.app.acting(session, step_up):
            return reg.sign(second, subject_id=reg.get(second).subject_id, capacity="validator",
                            decision="approve", actor="ben", request_id=rid())
    from eitl.register import Refused
    with pytest.raises(Refused, match="step_up"):
        web.run(again)
    assert web.seed.get(second).state == "proposed"


def test_a_fractional_auth_time_signs_and_is_kept_exactly(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    done = _sign(web, b, ruling_id, "validator", "approve", sub="sub-ben", auth_time=web.now() - 0.5)
    assert done.status == 200, done.text
    assert web.seed.get(ruling_id).signatures[-1].authentication["auth_time"] == web.now() - 0.5


def test_roles_and_the_level_come_from_the_governed_profile_not_the_service(web):
    from dataclasses import replace

    from helpers import passing_report
    from web_support import WEB_PROFILE
    ruling_id = drive(web.seed, "proposed", author="ana")
    later = replace(WEB_PROFILE, version=2, access={"roles": {"expert": ["new-experts"]}})
    web.seed.add_profile(later, passing_report(later))  # a new version: other groups, no level
    b = web.sign_in("sub-ben", groups=("new-experts",))
    assert b.get("/api/profiles/refunds").status == 200  # pages follow the latest version
    done = _sign(web, b, ruling_id, "validator", "approve", sub="sub-ben", groups=("new-experts",), acr="pwd")
    assert (done.status, done.json()["error"]) == (403, "role")  # the subject is version 1's
    done = _sign(web, b, ruling_id, "validator", "approve", sub="sub-ben", acr="pwd")
    assert (done.status, done.json()["error"]) == (403, "step_up")  # version 1 needs "approve"
    assert web.seed.get(ruling_id).state == "proposed"


def test_a_callback_whose_flow_outlived_its_intent_is_still_refused(web, monkeypatch):
    first, second = drive(web.seed, "proposed", author="ana"), drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    monkeypatch.setattr(web.app.sessions, "drop_flows", lambda intent: None)  # as if a flow survived
    b.get(f"/rulings/{first}")
    b.post(f"/api/rulings/{first}/sign", {"subject_id": web.seed.get(first).subject_id, "capacity": "validator",
                                          "decision": "approve"})
    callback = web.idp.login(b.get("/api/signing").json()["step_up_url"], sub="sub-ben")
    flow_cookie = b.jar["__Host-eitl-flow"]
    b.get(f"/rulings/{second}")
    b.post(f"/api/rulings/{second}/sign", {"subject_id": web.seed.get(second).subject_id,
                                           "capacity": "validator", "decision": "approve"})
    b.jar["__Host-eitl-flow"] = flow_cookie
    assert b.get(callback).status == 400
    _, session = web.app.sessions.get(b.jar["__Host-eitl"])
    assert session.step_up is None


def test_a_confirmation_needs_the_step_up_for_its_own_intent(web):
    ruling_id = drive(web.seed, "proposed", author="ana")
    b = web.sign_in("sub-ben")
    intent = _ready(web, b, ruling_id)
    _, session = web.app.sessions.get(b.jar["__Host-eitl"])
    session.step_up["intent"] = "another"  # a step-up that isn't this intent's
    done = b.post("/api/signing", {"intent": intent})
    assert (done.status, done.json()["error"]) == (403, "step_up")
    assert web.seed.get(ruling_id).state == "proposed"


def test_an_attestation_is_handed_out_once_and_not_after_it_expires():
    from eitl.web.auth import STEP_UP_AGE, Attestations
    from web_support import Now
    now = Now()
    attestations = Attestations(now)
    provider = Web.config_only().providers["corp"]
    claims = {"iss": ISSUER, "sub": "sub-ben", "auth_time": now(), "acr": "phr", "amr": ["hwk"]}
    issued = attestations.issue(session="s", intent="i", profile="refunds", provider=provider, claims=claims)
    assert attestations.consume(issued)["levels"] == ["approve"]
    assert attestations.consume(issued) is None
    late = attestations.issue(session="s", intent="i", profile="refunds", provider=provider, claims=claims)
    now.t += STEP_UP_AGE
    assert attestations.consume(late) is None
    assert attestations.issue(session="s", intent="i", profile="refunds", provider=provider,
                              claims=claims | {"auth_time": True}) is None


def test_a_step_up_asks_for_the_level_of_the_version_the_subject_is_under(web):
    from dataclasses import replace
    from urllib.parse import parse_qs, urlsplit

    from helpers import passing_report
    from web_support import WEB_PROFILE

    from eitl.web.config import Level
    ruling_id = drive(web.seed, "proposed", author="ana")
    web.config.providers["corp"].levels["newlevel"] = Level(acr=frozenset({"new-acr"}))
    later = replace(WEB_PROFILE, version=2, access={"roles": WEB_PROFILE.access["roles"], "sign_level": "newlevel"})
    web.seed.add_profile(later, passing_report(later))
    b = web.sign_in("sub-ben")
    b.get(f"/rulings/{ruling_id}")
    b.post(f"/api/rulings/{ruling_id}/sign", {"subject_id": web.seed.get(ruling_id).subject_id,
                                             "capacity": "validator", "decision": "approve"})
    waiting = b.get("/api/signing").json()
    assert waiting["intent"]["profile"] == {"name": "refunds", "version": 1}
    asked = parse_qs(urlsplit(waiting["step_up_url"]).query)["acr_values"]
    assert asked == ["phr"]  # version 1's level, which the register will require
    b.get(web.idp.login(waiting["step_up_url"], sub="sub-ben", acr=asked[0]))
    assert b.post("/api/signing", {"intent": waiting["intent"]["id"]}).status == 200
    assert web.seed.get(ruling_id).signatures[-1].authentication["level"] == "approve"


def test_a_command_governed_by_the_current_profile_signs_under_its_latest_version(web):
    from dataclasses import replace

    from helpers import passing_report
    from web_support import WEB_PROFILE
    membership = web.seed.observe_main("refunds")["membership"]
    for person in ("ana", "ben", "lee"):
        web.seed.sign_founding(membership, actor=person, request_id=rid())
    change = web.seed.propose_golden_change(membership, op="retire", case_id="case_9a1d", strata=None,
                                            actor="ana", request_id=rid())
    later = replace(WEB_PROFILE, version=2)
    web.seed.add_profile(later, passing_report(later))
    b = web.sign_in("sub-ben")
    b.get("/profiles/refunds")
    b.post(f"/api/golden/{change}/sign", {})
    assert b.get("/api/signing").json()["intent"]["profile"] == {"name": "refunds", "version": 2}


def test_the_service_refuses_a_register_that_signs_some_other_way(tmp_path):
    import asyncio

    from eitl.identity import DEVELOPMENT_SIGNING
    from eitl.register import Register
    from test_signing_identity import TEST_SEALS
    from eitl.seals import DEVELOPMENT_SEAL
    from web_support import PEOPLE, SERVICE

    from eitl.web.app import App
    from eitl.web.config import parse
    from fake_idp import SECRET

    def started(signing, development):
        local = signing(None) is DEVELOPMENT_SIGNING
        config = parse(SERVICE | ({"development": True} if development else {}), PEOPLE, secrets={"corp": SECRET},
                       seals=DEVELOPMENT_SEAL if local else TEST_SEALS)
        app = App(config, lambda identities, _, seals: Register(
            tmp_path / "r.sqlite3", identities=identities, signing=signing(_), seals=seals, development=local, gates=None), http=None)
        sent = []

        async def run():
            messages = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])

            async def receive():
                return next(messages)

            async def send(message):
                sent.append(message["type"])
            await app(({"type": "lifespan"}), receive, send)
        asyncio.run(run())
        app._pool.submit(app.close).result()
        return sent[0]
    assert started(lambda given: given, False) == "lifespan.startup.complete"
    for development in (False, True):  # a factory that drops the service's attestations
        assert started(lambda given: None, development) == "lifespan.startup.failed"
    assert started(lambda given: DEVELOPMENT_SIGNING, False) == "lifespan.startup.failed"
    assert started(lambda given: DEVELOPMENT_SIGNING, True) == "lifespan.startup.complete"
