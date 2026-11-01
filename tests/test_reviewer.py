"""The reviewer: an LLM judge behind ModelProvider whose labels stay hidden until
it passes an evaluation bound to its model, prompt and version."""

import json

from eitl.evidence import MISSING, WITHHELD, Reviewer, qualify, review
from eitl.providers import ScriptedProvider

CITES = {"delta": "approve -> manual_review", "lineage": "rev_1", "scope": "US hardware"}


def judge(label_for):
    """A scripted judge: label_for(regression) -> label, or None for garbage."""
    def answer(request):
        label = label_for(json.loads(request.prompt))
        return "not json" if label is None else json.dumps({"label": label, "cites": CITES})
    return ScriptedProvider(answer)


def reg(case_id, truth):
    return {"case_id": case_id, "truth": truth}


LABELLED = [(reg("c1", "intended"), "intended"), (reg("c2", "real"), "real"),
            (reg("c3", "cannot_judge"), "cannot_judge")]


def make(provider, prompt="judge v1", version="1"):
    return Reviewer(provider, model="judge-1", prompt=prompt, version=version)


def test_a_judge_qualifies_only_with_zero_real_called_intended():
    honest = qualify(make(judge(lambda r: r["truth"])), LABELLED)
    assert honest["passed"] and honest["real_called_intended"] == 0
    lenient = qualify(make(judge(lambda r: "intended")), LABELLED)
    assert not lenient["passed"] and lenient["real_called_intended"] == 1
    strict = qualify(make(judge(lambda r: "real")), LABELLED)  # wrong, but never unblocks
    assert strict["passed"]


def test_a_judge_with_missing_or_garbled_output_does_not_qualify():
    garbled = qualify(make(judge(lambda r: None)), LABELLED)
    assert not garbled["passed"] and garbled["missing"] == 3
    assert not qualify(make(judge(lambda r: r["truth"])), [])["passed"]


def test_labels_stay_hidden_until_the_judge_qualifies_and_it_isnt_asked():
    provider = judge(lambda r: "intended")
    reviewer = make(provider)
    out = review(reviewer, [reg("c1", "intended")], None, ruling_id="r", baseline_id="b",
                 candidate_evidence_id="c")
    assert [item["label"] for item in out["labels"]] == [WITHHELD] and not out["shown"]
    assert provider.calls == 0
    failed = qualify(reviewer, LABELLED)
    out = review(reviewer, [reg("c1", "intended")], failed, ruling_id="r", baseline_id="b",
                 candidate_evidence_id="c")
    assert out["labels"][0]["label"] == WITHHELD


def test_a_qualification_is_bound_to_the_judges_model_prompt_and_version():
    provider = judge(lambda r: r["truth"])
    passed = qualify(make(provider), LABELLED)
    for other in (make(provider, prompt="judge v2"), make(provider, version="2"),
                  Reviewer(provider, model="judge-2", prompt="judge v1", version="1")):
        out = review(other, [reg("c1", "intended")], passed, ruling_id="r", baseline_id="b",
                     candidate_evidence_id="c")
        assert out["labels"][0]["label"] == WITHHELD
    shown = review(make(provider), [reg("c1", "intended")], passed, ruling_id="r", baseline_id="b",
                   candidate_evidence_id="c")
    assert shown["shown"] and shown["labels"][0]["label"] == "intended"
    assert shown["labels"][0]["cites"] == CITES


def test_a_label_without_every_citation_is_missing_never_a_pass():
    def no_scope(request):
        return json.dumps({"label": "intended", "cites": {"delta": "x", "lineage": "y"}})
    reviewer = make(ScriptedProvider(no_scope))
    assert reviewer.label(reg("c1", "intended"))["label"] == MISSING

    class Broken:
        name = "broken"

        def complete(self, request):
            raise TimeoutError("no answer")
    assert make(Broken()).label(reg("c1", "intended"))["label"] == MISSING
