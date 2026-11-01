"""The classification rule exactly as the spec states it, the noise floor, the
tripwire, and the evaluation policy (EITL-19, 20, 21)."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from eitl import evidence
from eitl.evidence import (
    IMPROVEMENT,
    candidate_repeats,
    REGRESSION,
    UNCHANGED,
    UNDECIDED,
    Policy,
    classify,
    noise_floor,
    tripwire,
)

T, F, X = True, False, None  # pass, fail, counts neither way (error, timeout, unknown)


def arm(passes, k, extra=()):
    return [True] * passes + [False] * (k - passes) + list(extra)


def test_the_thresholds_are_the_spec_rule():
    assert (evidence.K_RULE, evidence.DETERMINISM_REPEATS) == ("eitl-v0.1", 3)
    assert (evidence.K_START, evidence.K_EXTENDED) == (5, 10)
    assert evidence.CLASSIFIES_AT == {5: 3, 10: 4}
    assert evidence.UNCHANGED_HIGH == {5: 4, 10: 9} and evidence.UNCHANGED_LOW == 1
    assert evidence.UNCHANGED_MAX_DIFF == 1


@pytest.mark.parametrize("base, cand, expected", [
    ([T, T, T], [F], REGRESSION),
    ([T, T, T], [T], UNCHANGED),
    ([F, F, F], [T], IMPROVEMENT),
    ([F, F, F, F], [T, T, T], IMPROVEMENT),
    ([T, T], [T], UNDECIDED),  # two repeats don't prove determinism
    ([T, T, F], [T], UNDECIDED),  # not identical: the k = 5 rule applies
])
def test_k_equals_one_only_after_three_identical_baseline_repeats(base, cand, expected):
    assert classify(base, cand)[0] == expected


def spec_k5(b, c):
    """The rule restated independently, for k = 5."""
    if abs(c - b) >= 3:
        return IMPROVEMENT if c > b else REGRESSION
    if abs(c - b) <= 1 and ((b >= 4 and c >= 4) or (b <= 1 and c <= 1)):
        return UNCHANGED
    return "extend"


def spec_k10(b, c):
    if abs(c - b) >= 4:
        return IMPROVEMENT if c > b else REGRESSION
    if abs(c - b) <= 1 and ((b >= 9 and c >= 9) or (b <= 1 and c <= 1)):
        return UNCHANGED
    return UNDECIDED


@pytest.mark.parametrize("b", range(6))
@pytest.mark.parametrize("c", range(6))
def test_every_k5_outcome_follows_the_rule(b, c):
    base, cand = arm(b, 5), arm(c, 5)
    if len(set(base)) == 1 and len(set(cand)) == 1:  # identical arms: the k = 1 rule
        expected = UNCHANGED if b == c else (IMPROVEMENT if c > b else REGRESSION)
        assert classify(base, cand)[0] == expected
        return
    expected = spec_k5(b, c)
    got, extend_to = classify(base, cand)
    assert (got, extend_to) == ((UNDECIDED, 10) if expected == "extend" else (expected, None))


@given(b=st.integers(0, 10), c=st.integers(0, 10))
def test_every_k10_outcome_follows_the_rule(b, c):
    base, cand = [False] + arm(b, 10)[:-1], [False] + arm(c, 10)[:-1]  # never all-identical
    b5, c5 = sum(base[:5]), sum(cand[:5])
    if spec_k5(b5, c5) != "extend":
        return
    assert classify(base, cand)[0] == spec_k10(sum(base), sum(cand))


def test_insufficient_repeats_are_undecided_and_say_how_far_to_extend():
    assert classify(arm(4, 4), arm(1, 4)) == (UNDECIDED, 5)  # the candidate isn't deterministic
    assert classify([T, F, T], [F, T, F]) == (UNDECIDED, 5)
    assert classify(arm(3, 5), arm(2, 5)) == (UNDECIDED, 10)
    assert classify(arm(3, 5) + arm(2, 4), arm(2, 5) + arm(3, 4)) == (UNDECIDED, 10)  # 9 each


@given(base=st.lists(st.sampled_from([T, F, X]), max_size=12),
       cand=st.lists(st.sampled_from([T, F, X]), max_size=12))
def test_unchanged_needs_positive_evidence(base, cand):
    b = [r for r in base if r is not None]
    c = [r for r in cand if r is not None]
    deterministic = len(b) >= 3 and len(set(b)) == 1 and len(c) >= 1 and len(set(c)) == 1
    if classify(base, cand)[0] == UNCHANGED:
        assert deterministic or (len(b) >= 5 and len(c) >= 5)


@pytest.mark.parametrize("base, cand", [
    ([], []),  # zero repeats
    ([T, T, T, T, T], []),
    ([T, T, T, T, T], [X, X, X, X, X]),  # every candidate attempt errored or was lost
    ([X, X, X], [T]),
    ([T, T, T, T, F, X], [T, T, T, T, X, X]),  # unknowns count neither way: 4 counted
])
def test_zero_repeats_or_failed_runs_never_classify_unchanged(base, cand):
    assert classify(base, cand)[0] == UNDECIDED


def test_instability_never_removes_a_regression():
    flaky = [T, F, T, T, F, T, F, T, T, F]
    base = [T] * 5
    cand = [F, T, F, F, T]
    assert classify(base, cand)[0] == REGRESSION
    floor = noise_floor({("c1", "decision"): flaky[:5]}, {("c1", "decision"): flaky[5:]}, ["decision"])
    assert floor["decision"]["unstable"] is False  # 3 vs 3 isn't a flip...
    floor = noise_floor({("c1", "decision"): [T] * 5}, {("c1", "decision"): [F, F, T, F, T]},
                        ["decision"])
    assert floor["decision"] == {"cases": 1, "flips": 1, "undecided": 0, "unstable": True}
    assert classify(base, cand)[0] == REGRESSION  # ...and a flagged criterion still regresses


def test_the_noise_floor_flags_a_criterion_that_flips_beyond_the_rule_against_itself():
    stable = {("c1", "decision"): [T] * 5, ("c2", "decision"): [F] * 5}
    assert noise_floor(stable, stable, ["decision"])["decision"]["unstable"] is False
    flipping = {("c1", "decision"): [T, T, T, T, F], ("c2", "decision"): [F] * 5}
    other = {("c1", "decision"): [T, F, F, F, F], ("c2", "decision"): [F] * 5}
    assert noise_floor(flipping, other, ["decision"])["decision"]["flips"] == 1


def test_the_tripwire_measures_outcome_mix_movement_per_matched_case():
    deny = {"c1": {"deny": 1}, "c2": {"deny": 1}, "c3": {"deny": 1}, "c4": {"deny": 1}}
    assert tripwire(deny, deny, 10) == {"cases": 4, "shift_bp": 0, "tripped": False}
    moved = deny | {"c1": {"approve": 1}}
    assert tripwire(deny, moved, 30) == {"cases": 4, "shift_bp": 2500, "tripped": False}
    assert tripwire(deny, moved, 10)["tripped"] is True
    assert tripwire({}, {"c1": {"deny": 1}}, 10)["tripped"] is True  # nothing to compare: a person looks


def test_every_matched_case_weighs_the_same_however_many_repeats_it_ran():
    # c1 ran ten repeats in the candidate arm (extended), c2..c4 one each. Pooling
    # attempts would make c1's movement 10/13 of the mix; per case it is 1/4.
    base = {"c1": {"deny": 3}, "c2": {"deny": 1}, "c3": {"deny": 1}, "c4": {"deny": 1}}
    cand = {"c1": {"approve": 10}, "c2": {"deny": 1}, "c3": {"deny": 1}, "c4": {"deny": 1}}
    assert tripwire(base, cand, 30) == {"cases": 4, "shift_bp": 2500, "tripped": False}
    # Cases missing from either arm aren't matched, so they don't dilute the share.
    assert tripwire(base, cand | {"c5": {"approve": 1}}, 30)["cases"] == 4


def policy_doc(**over):
    criterion = {"id": "decision", "role": "required", "definition": "expected_answer",
                 "evidence": "final_answer", "scope": "case", "acceptance": "equal", "repeats": 3,
                 "min_cases": 1}
    doc = {"version": "p1", "k_rule": "eitl-v0.1", "tripwire_outcome": "decision",
           "tripwire_max_shift_pct": 10,
           "max_evidence_age_days": 30, "criteria": [criterion | over.pop("criterion", {})]}
    return doc | over


def test_placeholders_cannot_establish_readiness():
    assert Policy.from_document(policy_doc()).readiness_errors() == []
    pending = Policy.from_document(policy_doc(criterion={"definition": "pending: rubric not written"}))
    assert pending.readiness_errors() == ["criterion decision: definition is a placeholder"]
    other_rule = Policy.from_document(policy_doc(k_rule="k=3 always"))
    assert other_rule.readiness_errors()
    diagnostic_only = Policy.from_document(policy_doc(criterion={"role": "diagnostic"}))
    assert diagnostic_only.readiness_errors() == ["no required criterion"]
    with pytest.raises(ValueError):
        Policy.from_document(policy_doc(criterion={"role": "nice_to_have"}))
    with pytest.raises(ValueError):
        Policy.from_document(policy_doc(criterion={"extra": 1}))


def test_the_candidate_starts_at_k1_only_when_every_planned_pair_is_proven_deterministic():
    proven = {("c1", "decision"): [T, T, T], ("c2", "decision"): [F, F, F]}
    assert candidate_repeats(proven, ["c1", "c2"], ["decision"], 3) == 1
    assert candidate_repeats(proven | {("c2", "decision"): [F, F, T]}, ["c1", "c2"], ["decision"], 3) == 3
    assert candidate_repeats(proven | {("c2", "decision"): [F, F, X]}, ["c1", "c2"], ["decision"], 3) == 3
    assert candidate_repeats(proven, ["c1", "c2", "c3"], ["decision"], 3) == 3  # c3 never ran
