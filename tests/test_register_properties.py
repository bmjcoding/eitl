"""Random command sequences against the register.

Whatever order commands arrive in, and whoever sends them:
- every recorded transition is in lifecycle.yaml and continues from the last (EITL-10)
- a refused command writes nothing
- no ruling is validated by its own author (EITL-12)
- a disputed ruling never enters a release candidate (EITL-14)
- every approving transition is backed by a signature on that exact subject,
  given in that same state (EITL-15)
"""

import uuid

from hypothesis import event, settings
from hypothesis import strategies as st
from hypothesis.stateful import Bundle, RuleBasedStateMachine, invariant, rule

from eitl import lifecycle
from eitl.gates import Decision
from eitl.register import Refused
from helpers import SwitchGate, build, confirmed, content, create, new_register, ship

LC = lifecycle.load()
ACTORS = st.sampled_from(["ana", "ben", "lee", "eng", "bot", "out", "ana@sso", "nobody"])
TABLES = ("rulings", "versions", "subjects", "transitions", "signatures", "releases")


class RegisterMachine(RuleBasedStateMachine):
    rulings = Bundle("rulings")

    def __init__(self):
        super().__init__()
        self.gate = SwitchGate()
        self.reg = new_register(gate=self.gate)
        self.seen_requests = []

    def teardown(self):
        self.reg.close()

    def _counts(self):
        return tuple(
            self.reg._db.execute(f"SELECT count(*) FROM {t}").fetchone()[0] for t in TABLES
        )

    def _try(self, command):
        before = self._counts()
        try:
            command()
        except Refused:
            assert self._counts() == before, "a refused command wrote something"

    def _confirmed(self, actor, body):
        """The body on the actor's own confirmation, when they can give one."""
        try:
            return confirmed(self.reg, actor, body)
        except Refused:
            return body  # not an expert here: the command itself must refuse

    @rule(target=rulings, actor=ACTORS)
    def create(self, actor):
        try:
            return create(self.reg, content(), actor=actor).id
        except Refused:
            return create(self.reg, content(), actor="ana").id

    @rule(target=rulings, old=rulings)
    def create_superseding(self, old):
        return create(self.reg, content(statement="This replaces an earlier ruling.", supersedes=old)).id

    @rule(ruling=rulings, actor=ACTORS, variant=st.integers(0, 2))
    def edit(self, ruling, actor, variant):
        body = self._confirmed(actor, content(statement=f"Statement {variant}."))
        self._try(lambda: self.reg.edit(ruling, body, actor=actor))

    @rule(ruling=rulings, actor=ACTORS, variant=st.integers(0, 2), stale=st.booleans())
    def revise(self, ruling, actor, variant, stale):
        subject = "sha256:" + "0" * 64 if stale else self.reg.get(ruling).subject_id
        body = self._confirmed(actor, content(statement=f"Revision {variant}."))
        self._try(lambda: self.reg.revise(
            ruling, body, subject_id=subject, actor=actor, request_id=str(uuid.uuid4())))

    @rule(
        ruling=rulings,
        actor=ACTORS,
        capacity=st.sampled_from(["author", "validator", "lead"]),
        decision=st.sampled_from(["approve", "reject", "return", "expedite"]),
        stale=st.booleans(),
        replay=st.booleans(),
    )
    def sign(self, ruling, actor, capacity, decision, stale, replay):
        subject = "sha256:" + "0" * 64 if stale else self.reg.get(ruling).subject_id
        request = self.seen_requests[0] if replay and self.seen_requests else str(uuid.uuid4())
        self.seen_requests.append(request)
        self._try(lambda: self.reg.sign(
            ruling, subject_id=subject, capacity=capacity, decision=decision, actor=actor,
            request_id=request, reason="because"))

    @rule(actor=ACTORS)
    def build(self, actor):
        self._try(lambda: build(self.reg, actor=actor))

    @rule(actor=ACTORS)
    def roll(self, actor):
        self._try(lambda: self.reg.roll_cutoff("refunds", actor=actor))

    @rule(ruling=rulings, actor=ACTORS,
          action=st.sampled_from(["drop", "merge", "check_expedite", "complete_expedited", "revert"]))
    def ship(self, ruling, actor, action):
        calls = {
            "drop": lambda: self.reg.drop(ruling, actor=actor, reason="because"),
            "merge": lambda: self.reg.merge_release("refunds", self._open() or "2026-W01", actor=actor),
            "check_expedite": lambda: self.reg.check_expedite(ruling, actor=actor, serving="c" * 40),
            "complete_expedited": lambda: self.reg.complete_expedited(ruling, actor=actor,
                                                                      deploy_key="eitl-none"),
            "revert": lambda: self.reg.revert(ruling, actor=actor, reason="because"),
        }
        self._try(calls[action])

    def _open(self):
        for (period,) in self.reg._db.execute("SELECT DISTINCT period FROM releases WHERE period <> 'main'"):
            rc = self.reg.release_candidate("refunds", period)
            if rc.items and not rc.merged:
                return period
        return None

    @rule(ruling=rulings, validator=st.sampled_from(["ben", "lee"]),
          steps=st.lists(st.sampled_from(["approve", "reject", "expedite"]), min_size=1, max_size=8))
    def advance(self, ruling, validator, steps):
        """Cooperative steps, so the adversarial rules get to act in every state."""
        for step in steps:
            self._advance_once(ruling, validator, step)
        event(f"reached {self.reg.get(ruling).state}")

    def _advance_once(self, ruling, validator, step):
        r = self.reg.get(ruling)
        if r.author == validator:
            validator = "ana" if r.author != "ana" else "ben"
        acts = {
            "draft": lambda: self.reg.sign(ruling, subject_id=r.subject_id, capacity="author",
                                           decision="approve", actor=r.author,
                                           request_id=str(uuid.uuid4())),
            "proposed": lambda: self.reg.sign(
                ruling, subject_id=r.subject_id, capacity="validator",
                decision="approve" if step != "reject" else "reject", actor=validator,
                request_id=str(uuid.uuid4()), reason="because"),
            "disputed": lambda: self.reg.sign(
                ruling, subject_id=r.subject_id, capacity="lead",
                decision="approve" if step == "approve" else "return", actor="lee",
                request_id=str(uuid.uuid4()), reason="because"),
            "validated": lambda: build(self.reg),
            "expedited": lambda: self.reg.check_expedite(ruling, actor="bot", serving="c" * 40),
            "in_release_candidate": lambda: ship(self.reg, self._open()),
            "merged": lambda: self.reg.revert(ruling, actor="eng", reason="because"),
        }
        if r.state == "validated" and step == "expedite":
            for capacity, actor in (("author", r.author), ("validator", self.reg._validator_of(r))):
                self._try(lambda capacity=capacity, actor=actor: self.reg.sign(
                    ruling, subject_id=r.subject_id, capacity=capacity, decision="expedite",
                    actor=actor, request_id=str(uuid.uuid4())))
        elif r.state in acts:
            self._try(acts[r.state])

    @rule(gate=st.sampled_from(["propose", "validate", "expedite", "release", "merge"]),
          decision=st.sampled_from(list(Decision)))
    def set_gate(self, gate, decision):
        self.gate.decisions[gate] = decision

    @invariant()
    def history_follows_the_file(self):
        for ruling in self.reg.rulings("refunds"):
            state = "draft"
            for t in ruling.history:
                assert t.from_state == state
                assert (t.from_state, t.to_state) in LC.edges
                assert not (t.from_state == "disputed" and t.to_state == "in_release_candidate")
                state = t.to_state
            assert state == ruling.state

    @invariant()
    def nobody_validates_their_own_ruling(self):
        for ruling in self.reg.rulings("refunds"):
            authors = {
                row[0]: row[1] for row in self.reg._db.execute(
                    "SELECT subject_id, author FROM versions WHERE ruling_id = ?", (ruling.id,))
            }
            for s in ruling.signatures:
                if s.decision == "approve" and s.capacity in ("validator", "lead"):
                    assert s.signer != authors[s.subject_id]

    @invariant()
    def every_approving_transition_is_backed_by_a_signature_on_that_subject(self):
        needs = {"propose": {"approve"}, "validate": {"approve"}, "lead_approve": {"approve"},
                 "expedite": {"expedite"}}
        for ruling in self.reg.rulings("refunds"):
            previous = 0
            for t in ruling.history:
                if t.kind in needs:
                    backing = [s for s in ruling.signatures
                               if s.epoch == previous and s.subject_id == t.subject_id
                               and s.decision in needs[t.kind]]
                    assert backing, f"{t.kind} without a signature on {t.subject_id}"
                    if t.kind == "expedite":
                        assert {s.capacity for s in backing} == {"author", "validator"}
                previous = t.seq


RegisterMachine.TestCase.settings = settings(
    max_examples=150, stateful_step_count=40, deadline=None
)
test_register_command_sequences = RegisterMachine.TestCase
