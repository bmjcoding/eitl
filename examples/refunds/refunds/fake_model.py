"""Stand-ins for models: keyword classification, a seeded noisy variant, and a
reviewer judge.

Like a real model, the classifier's summary repeats some of the customer's
words, so the plugin's redaction has to cover model output too.
"""

import json
import random

from eitl.providers import ModelRequest, ModelResponse

from .agent import CLOSE, OPEN

KEYWORDS = (
    ("fraud_claim", ("didn't authorize", "did not authorize", "unauthorized", "not me", "fraud")),
    ("defective", ("broken", "defect", "stopped working", "won't turn on", "faulty")),
    ("not_as_described", ("not as described", "different from", "wrong item", "not what")),
    ("changed_mind", ("changed my mind", "no longer need", "don't need", "do not need")),
)


class KeywordModel:
    name = "fake-keyword"
    model = "fake-keyword-1"

    def __init__(self, draw: str = ""):
        self.calls = 0

    def complete(self, request: ModelRequest) -> ModelResponse:
        self.calls += 1
        prompt = request.prompt
        message = prompt[prompt.index(OPEN) + len(OPEN): prompt.index(CLOSE)].strip()
        lowered = message.lower()
        category = next(
            (name for name, words in KEYWORDS if any(w in lowered for w in words)), "unclear"
        )
        summary = f"Customer says: {message[:60]}"
        return ModelResponse(
            text=json.dumps({"category": category, "summary": summary}),
            model=self.model,
            provider="fake",
            transport="in-process",
            input_tokens=len(prompt.split()),
            output_tokens=len(summary.split()) + 4,
            latency_ms=0,
        )


class NoisyKeywordModel(KeywordModel):
    """Seeded nondeterminism: each attempt draws from its own named stream, and
    with probability FLIP_PERCENT answers 'unclear' instead. The same seed and
    draw always give the same answer, so a noise-floor run is reproducible."""

    name = "fake-noisy"
    model = "fake-noisy-1"
    FLIP_PERCENT = 50

    def __init__(self, draw: str = ""):
        super().__init__()
        self._rng = random.Random(draw)

    def complete(self, request: ModelRequest) -> ModelResponse:
        response = super().complete(request)
        if self._rng.randrange(100) >= self.FLIP_PERCENT:
            return response
        answer = json.loads(response.text) | {"category": "unclear"}
        return ModelResponse(**{**response.__dict__, "text": json.dumps(answer)})


class FakeJudge:
    """A reviewer judge for tests. It labels a regression intended when the
    case is inside the ruling's scope and the candidate now gives the value the
    ruling's statement names; real when the case is outside the scope; and
    cannot_judge when the statement names no value it can check."""

    name = "fake-judge"
    model = "fake-judge-1"

    def __init__(self):
        self.calls = 0

    def complete(self, request: ModelRequest) -> ModelResponse:
        self.calls += 1
        r = json.loads(request.prompt)
        in_scope = all(r["strata"].get(dim) in values for dim, values in r["scope"].items())
        named = [v for d in r["delta"].values() for v in [d["candidate"]]
                 if str(v).replace("_", " ") in r["statement"].lower()]
        label = "real" if not in_scope else "intended" if named else "cannot_judge"
        cites = {"delta": ", ".join(f"{k}: {d['expected']} -> {d['candidate']}"
                                    for k, d in sorted(r["delta"].items())),
                 "lineage": f"{r['rev_id']} overturned by {r['ruling_id']}",
                 "scope": f"{r['strata']} within {r['scope']}: {in_scope}"}
        return ModelResponse(json.dumps({"label": label, "cites": cites}), self.model, "fake",
                             "in-process", input_tokens=None, output_tokens=None)


PROVIDERS = {"fake-keyword": KeywordModel, "fake-noisy": NoisyKeywordModel}
