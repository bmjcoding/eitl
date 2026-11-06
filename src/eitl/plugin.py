"""The plugin protocol: the only route to target data and target execution.

The platform sees redacted views, ids and digests. Every operation returns
plain JSON-compatible data, so the same protocol can later travel over any
wire format. Refusals raise PluginRefused with a code and a message that names
ids only, never case values.
"""

from collections.abc import Callable
from typing import Protocol

PROTOCOL_VERSION = "0.1"

OPERATIONS = (
    "describe",
    "get_case",
    "grant_full_case",
    "get_full_case",
    "check",
    "submit_run",
    "get_operation",
    "cancel",
    "grade",
    "get_golden",
    "get_artifacts",
)
TERMINAL = frozenset({"succeeded", "failed", "cancelled"})


class SourceRefused(ValueError):
    """The plugin refused to read its target's source: a file or directory that
    isn't a single-linked regular file or a real directory beneath the trusted
    target root. The conformance kit counts only this as a source refusal."""


class PluginRefused(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


class Plugin(Protocol):
    def describe(self) -> dict:
        """Profile ref, protocol version, capabilities. Static per build."""

    def get_case(self, case_id: str, *, actor: str) -> dict:
        """Redacted case view and its grades. Redaction happens inside the plugin."""

    def grant_full_case(self, case_id: str, *, actor: str) -> str:
        """A token bound to one expert and one case."""

    def get_full_case(self, case_id: str, *, token: str, actor: str) -> dict:
        """Unredacted values; refused for any other case, person or a non-expert."""

    def check(self, patches: list[dict], *, base_ref: str, idempotency_key: str | None = None) -> dict:
        """Check evidence: patch applies, fast tests, each invariant by name, footprint, tiers."""

    def submit_run(self, request: dict, *, idempotency_key: str) -> str:
        """Operation id for a baseline or dry run. Same key, changed request: refused."""

    def get_operation(self, operation_id: str) -> dict:
        """Status, evidence ids, attempt records, reuse decisions."""

    def cancel(self, operation_id: str) -> dict:
        """'cancelling' until owned work stops, then 'cancelled'. Durable."""

    def grade(self, operation_id: str, *, answer_key_ref: str | None = None) -> dict:
        """A new grading record over retained artifacts. Never alters source runs."""

    def get_golden(self, ref: str) -> dict:
        """Golden membership at a ref. Read only."""

    def get_artifacts(self, ref: str, *, actor: str) -> dict:
        """The behaviour-defining files at a ref that a session may read and patch
        (those the profile's patch allowlist covers): {path: {digest, kind, text}}.
        Read only, and never case data."""


class CheckReceipts(Protocol):
    """Optional check recovery. A missing claim must remain unknown; this API
    never prepares or dispatches. Full request bytes stay with the plugin."""

    def read_check(self, *, idempotency_key: str, request_digest: str, budget_s: float) -> dict: ...

    def recover_receipts(self, *operation_ids: str, check_keys: tuple[str, ...],
                         limit: int, budget_s: float) -> int: ...


class ConformanceHarness(Protocol):
    """What the conformance kit needs from a target besides the operations.

    Fixtures go in through a route that exists for the kit; they never enter
    golden membership, and the kit checks that.
    """

    expert: str
    second_expert: str
    non_expert: str  # holds some role in the profile, but not expert
    sensitive_fields: tuple[str, ...]  # dotted paths into a full case

    def make_fixture(self, case_id: str, canaries: dict[str, str]) -> dict:
        """A synthetic case with canaries[path] planted in each sensitive field."""

    def load_fixtures(self, cases: list[dict]) -> None: ...

    def remove_fixtures(self) -> dict:
        """Remove fixtures and report what was cleaned up."""

    def broken_patch(self, base_ref: str) -> list[dict]:
        """A patch set that does not apply."""

    def model_calls(self) -> int:
        """Model calls made so far, to prove a broken patch makes none."""

    def advance(self) -> None:
        """Let queued work make progress (a worker step, or a wait for a remote plugin)."""

    def sinks(self) -> dict[str, str]:
        """Text written to any output the plugin uses beyond Python logging and the
        process's stdout and stderr (log files, trace exporters), for scanning."""

    # Optional. Without it the kit reports source ingestion as untested.
    def source_variant(self, kind: str, canary: str):
        """A context manager yielding a callable that builds the real plugin, through
        its normal ingestion, over an isolated copy of the target's source prepared as
        `kind` (one of conformance.SOURCE_VARIANTS): the regular source, or one whose
        prompt file is a symlink, whose prompt directory is a symlink, whose root is a
        symlink, or whose prompt file is a hard link, each to protected text holding
        `canary` outside the source. Cleans up on exit."""


class LocalDriver(Protocol):
    """Explicit local development capability; never offered by a remote binding."""

    local_driver: Callable[..., int]
