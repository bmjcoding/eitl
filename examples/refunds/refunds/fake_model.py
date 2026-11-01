"""A deterministic stand-in for a model: keyword classification.

Like a real model, its summary repeats some of the customer's words, so the
plugin's redaction has to cover model output too.
"""

import json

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

    def __init__(self):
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


PROVIDERS = {"fake-keyword": KeywordModel}
