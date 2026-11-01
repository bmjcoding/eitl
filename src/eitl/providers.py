"""Model provider interface.

A target never imports a vendor SDK directly; it calls a ModelProvider. An
adapter for the Claude Agent SDK, the OpenAI Agents SDK, a gateway or a local
model wraps that SDK's run call and returns a ModelResponse, including what was
actually used (returned model id, transport, route), because evidence must
record that, not what was asked for.
"""

from dataclasses import asdict, dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class ModelRequest:
    model: str  # the model asked for; the response says what answered
    system: str
    prompt: str
    max_output_tokens: int = 512
    metadata: dict[str, str] = field(default_factory=dict)  # e.g. case and attempt ids


@dataclass(frozen=True)
class ModelResponse:
    text: str
    model: str  # model id the provider reported
    provider: str  # e.g. "fake", "anthropic", "openai", "bedrock", "local"
    transport: str  # e.g. "in-process", "https", "agent-sdk"
    route: str = ""  # gateway, region or proxy actually used; "" when direct
    input_tokens: int | None = None  # None means unavailable, never zero
    output_tokens: int | None = None
    latency_ms: int | None = None

    def usage_record(self) -> dict:
        """Everything except the text, for evidence."""
        record = asdict(self)
        del record["text"]
        return record


class ModelProvider(Protocol):
    name: str

    def complete(self, request: ModelRequest) -> ModelResponse: ...


class ScriptedProvider:
    """Deterministic provider for tests: answers with a function of the request."""

    name = "scripted"

    def __init__(self, answer, model: str = "scripted-1"):
        self._answer = answer
        self._model = model
        self.calls = 0

    def complete(self, request: ModelRequest) -> ModelResponse:
        self.calls += 1
        return ModelResponse(self._answer(request), self._model, "scripted", "in-process")
