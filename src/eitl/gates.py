"""Evidence gates: the register asks, the evidence layer answers.

The register enforces that a gate passed; whether it passed is decided by
evidence (checks, invariants, dry runs, classifications) that lives outside the
register. Only an explicit pass proceeds: fail and undecided both block.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

# propose: check passed, every invariant passes
# validate: as propose, plus nothing required undecided (also used by the lead)
# expedite: the expedited evidence gate
# release: evidence for inclusion in a release candidate is present and unexpired
# merge: the latest full run matches the release head
GATES = ("propose", "validate", "expedite", "release", "merge")


class Decision(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    UNDECIDED = "undecided"


@dataclass(frozen=True)
class GateResult:
    decision: Decision
    reasons: tuple[str, ...] = ()

    @property
    def passed(self) -> bool:
        return self.decision is Decision.PASS


class EvidenceGate(Protocol):
    def evaluate(self, gate: str, subject: Mapping) -> GateResult: ...


class NoEvidence:
    """The default: with no evidence source, every gate is undecided."""

    def evaluate(self, gate: str, subject: Mapping) -> GateResult:
        return GateResult(Decision.UNDECIDED, ("no evidence source is configured",))
