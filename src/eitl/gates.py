"""Evidence gates: the register asks, the evidence layer answers.

The register enforces that a gate passed; whether it passed is decided by
evidence (checks, invariants, dry runs, classifications), read through the
register inside the command's transaction. eitl.evidence.EvidenceGate is the
real one. Only an explicit pass proceeds: fail and undecided both block.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

# propose: check passed, every invariant passes
# validate: as propose, plus nothing required undecided (also used by the lead)
# expedite: the expedited evidence gate
# release: evidence for inclusion in a release candidate is present and unexpired
# merge: each ruling's evidence still passes when its candidate merges (that the
#   latest full run is of the head, and passes, the register checks itself)
GATES = ("propose", "validate", "expedite", "release", "merge")
# A release's full run against the release reference, asked at merge: the subject
# is the run record, not a ruling's.
FULL_RUN = "full_run"
# An engineering patch's full run on the base it ships on, asked when it is queued,
# built and merged: the subject is {patch, run, base}. Who saw each outcome it
# moves, the register checks itself.
ENGINEERING = "engineering"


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
    def evaluate(self, gate: str, subject: Mapping, source) -> GateResult:
        """`source` reads evidence inside the register's transaction (eitl.evidence.EvidenceSource)."""


class NoEvidence:
    """The default: with no evidence source, every gate is undecided."""

    def evaluate(self, gate: str, subject: Mapping, source=None) -> GateResult:
        return GateResult(Decision.UNDECIDED, ("no evidence source is configured",))
