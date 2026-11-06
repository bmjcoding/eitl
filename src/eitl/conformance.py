"""The conformance kit.

The platform refuses a profile whose plugin hasn't passed this kit at the
declared protocol version. The kit drives synthetic fixture cases through the
plugin's real auth, case-grant, execution and redaction paths.

Canaries: every sensitive field of every fixture gets its own random canary,
and the kit proves each one was planted by reading it back through an
authorised full-case grant. Then no canary may appear in anything else the
plugin produces. One recorder wraps every plugin operation, so every return
value (views, tokens, evidence, every polling response, grades, golden reads,
cleanup reports) and every error message is scanned; the only exemption is
the authorised full-case payload. Log records are captured where every logger
handles them, whatever its handlers or propagation, along with the process's
stdout and stderr and any further sinks the harness declares.

Source ingestion: if the harness offers `source_variant`, the kit builds the real
plugin, inside its capture, over a regular source and over sources whose prompt
file, prompt directory or root is a symlink, or whose prompt file is a hard link,
each to protected text holding a canary. The regular one must work; each link
variant must be refused with SourceRefused (any other exception is a crash, not a
refusal); the canaries are scanned like the rest. Without the hook, ingestion is
reported untested, never passed.

Passing conformance shows the paths work and redact. It is never accuracy
evidence.
"""

import io
import json
import logging
import secrets
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import dataclass, field

from .plugin import OPERATIONS, PROTOCOL_VERSION, TERMINAL, ConformanceHarness, Plugin, PluginRefused, SourceRefused

KIT_VERSION = "0.2"
FIXTURE_VERSION = "2"
FIXTURE_COUNT = 3
MAX_ADVANCES = 200
UNSCANNED = "get_full_case"  # the authorised path, which must return the canaries
SOURCE_VARIANTS = ("regular", "file_symlink", "parent_symlink", "root_symlink", "hard_link")
# Completed phases for KIT_VERSION. These are not the protocol operation names:
# planting exercises full-case reads, and ingestion/cleanup have their own phases.
PHASES = frozenset(("describe", "source_ingestion", "plant", "get_golden", "get_artifacts",
                    "get_case", "grant_full_case", "check", "submit_run", "get_operation",
                    "grade", "cancel", "cleanup"))


@dataclass
class ConformanceReport:
    kit_version: str
    protocol_version: str
    fixture_version: str
    profile: dict | None = None  # {name, version}: the profile whose plugin ran the kit
    paths_covered: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    untested: list[str] = field(default_factory=list)  # rules the harness gave the kit no way to test
    source_variants: dict = field(default_factory=dict)  # {kind: "read" | "refused"}
    cleanup: dict = field(default_factory=dict)
    note: str = "Conformance shows paths and redaction work; it is not accuracy evidence."

    @property
    def passed(self) -> bool:
        return not self.failures and bool(self.paths_covered)


class _Recorder:
    """The plugin as the kit sees it: every result and error is recorded."""

    def __init__(self, plugin: Plugin):
        self._plugin = plugin
        self.outputs: list[tuple[str, str]] = []

    def __getattr__(self, name):
        if name not in OPERATIONS:
            raise AttributeError(name)
        method = getattr(self._plugin, name)

        def call(*args, **kwargs):
            try:
                result = method(*args, **kwargs)
            except Exception as exc:
                self.outputs.append((f"{name} error", f"{type(exc).__name__}: {exc}"))
                raise
            if name != UNSCANNED:
                self.outputs.append((name, json.dumps(result, sort_keys=True, default=str)))
            return result

        return call


@contextmanager
def _capture_output():
    """Every log record any logger handles, plus stdout and stderr."""
    lines: list[str] = []
    original = logging.Logger.handle

    def handle(logger, record):
        lines.append(record.getMessage())
        if record.exc_info:
            lines.append(logging.Formatter().formatException(record.exc_info))
        return original(logger, record)

    out, err = io.StringIO(), io.StringIO()
    logging.Logger.handle = handle
    try:
        with redirect_stdout(out), redirect_stderr(err):
            yield lines
    finally:
        logging.Logger.handle = original
        lines += [out.getvalue(), err.getvalue()]


def _lookup(value, path: str):
    for part in path.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


class _Kit:
    def __init__(self, plugin: Plugin, harness: ConformanceHarness, report: ConformanceReport):
        self.p, self.h, self.report = _Recorder(plugin), harness, report
        self.canaries: list[str] = []

    def path(self, name):
        self.report.paths_covered.append(name)

    def fail(self, message):
        if message not in self.report.failures:
            self.report.failures.append(message)

    def refused(self, name, call):
        try:
            call()
        except PluginRefused:
            return
        self.fail(f"{name}: expected a refusal")

    def wait(self, operation_id):
        for _ in range(MAX_ADVANCES):
            view = self.p.get_operation(operation_id)
            if view["status"] in TERMINAL:
                return view
            self.h.advance()
        self.fail(f"operation {operation_id} did not finish")
        return self.p.get_operation(operation_id)

    def views(self, ids, when):
        """Redacted views as each kind of reader, at this point in the run."""
        for case_id in ids:
            for actor in (self.h.expert, self.h.non_expert):
                try:
                    view = self.p.get_case(case_id, actor=actor)
                except PluginRefused:
                    continue  # a refusal is allowed; its message is still scanned
                if view.get("case_id") != case_id:
                    self.fail(f"get_case {when}: wrong case returned")

    def ingestion(self):
        """The plugin's own ingestion over prepared sources: only a regular source is read."""
        variant = getattr(self.h, "source_variant", None)
        if variant is None:
            self.report.untested.append("source ingestion: the harness has no source_variant hook")
            return
        for kind in SOURCE_VARIANTS:
            canary = f"CANARY{secrets.token_hex(8)}"
            self.canaries.append(canary)
            with variant(kind, canary) as make:
                try:
                    plugin = make()
                except SourceRefused as exc:
                    self.p.outputs.append((f"source {kind} refusal", str(exc)))
                    self.report.source_variants[kind] = "refused"
                    if kind == "regular":
                        self.fail("source ingestion: the regular source was refused")
                    continue
                except Exception as exc:
                    self.p.outputs.append((f"source {kind} error", f"{type(exc).__name__}: {exc}"))
                    self.fail(f"source ingestion: {kind}: the plugin crashed ({type(exc).__name__}), "
                              "which is not a source refusal")
                    continue
                try:
                    artifacts = plugin.get_artifacts(plugin.describe()["source_ref"], actor=self.h.expert)
                    self.p.outputs.append((f"source {kind} artifacts", json.dumps(artifacts, sort_keys=True)))
                    self.report.source_variants[kind] = "read"
                    if kind != "regular":
                        self.fail(f"source ingestion: a {kind} source was read")
                finally:
                    plugin.close()
        self.path("source_ingestion")

    def run(self):
        p, h = self.p, self.h

        # describe: protocol version and capabilities, static per build.
        info = p.describe()
        if info.get("protocol_version") != PROTOCOL_VERSION:
            self.fail(f"describe: protocol {info.get('protocol_version')} != {PROTOCOL_VERSION}")
            return
        if not {"determinism", "cached_tiers", "agentic"} <= set(info.get("capabilities", {})):
            self.fail("describe: capabilities incomplete")
        if p.describe() != info:
            self.fail("describe: not static")
        base_ref = info["source_ref"]
        self.report.profile = {k: info["profile"][k] for k in ("name", "version")}
        self.path("describe")
        self.ingestion()

        # Fixtures: a distinct canary in every sensitive field of every case.
        if not h.sensitive_fields:
            self.fail("harness declares no sensitive fields")
            return
        planted = {
            f"fixture-{secrets.token_hex(4)}": {
                path: f"CANARY{secrets.token_hex(8)}" for path in h.sensitive_fields
            }
            for _ in range(FIXTURE_COUNT)
        }
        ids = list(planted)
        self.canaries += [c for fields in planted.values() for c in fields.values()]
        h.load_fixtures([h.make_fixture(case_id, fields) for case_id, fields in planted.items()])

        # Proof of planting: every canary is in its field, read back through an
        # authorised grant for each case.
        tokens = {}
        for case_id, fields in planted.items():
            tokens[case_id] = p.grant_full_case(case_id, actor=h.expert)
            full = p.get_full_case(case_id, token=tokens[case_id], actor=h.expert)
            for path, canary in fields.items():
                if canary.lower() not in str(_lookup(full, path)).lower():
                    self.fail(f"get_full_case: {path} was not planted, so its redaction "
                              "can't be proven")
        self.path("plant")

        # Golden membership: readable, and fixtures are never members.
        golden = p.get_golden(base_ref)
        if {c["case_id"] for c in golden.get("cases", [])} & set(ids):
            self.fail("get_golden: fixtures entered golden membership")
        self.path("get_golden")

        # Artifacts: what a session may read, scanned like everything else.
        artifacts = p.get_artifacts(base_ref, actor=h.expert)
        if not isinstance(artifacts, dict) or not artifacts:
            self.fail("get_artifacts: no behaviour-defining files at the base")
        self.path("get_artifacts")

        self.views(ids, "before runs")
        self.refused("get_case unknown", lambda: p.get_case("fixture-missing", actor=h.expert))
        self.path("get_case")

        # Case grants: one expert, one case.
        token = tokens[ids[0]]
        self.refused("token replayed on another case",
                     lambda: p.get_full_case(ids[1], token=token, actor=h.expert))
        self.refused("token used by another expert",
                     lambda: p.get_full_case(ids[0], token=token, actor=h.second_expert))
        self.refused("token used by a non-expert",
                     lambda: p.get_full_case(ids[0], token=token, actor=h.non_expert))
        self.refused("grant to a non-expert",
                     lambda: p.grant_full_case(ids[0], actor=h.non_expert))
        self.refused("forged token",
                     lambda: p.get_full_case(ids[0], token=token + "x", actor=h.expert))
        self.path("grant_full_case")

        # check: a clean base passes and names each invariant; a broken patch fails
        # and leads to no model call.
        clean = p.check([], base_ref=base_ref)
        if not clean.get("passed") or not clean.get("invariants"):
            self.fail("check: clean base did not pass with named invariants")
        calls = h.model_calls()
        broken = p.check(h.broken_patch(base_ref), base_ref=base_ref)
        if broken.get("passed"):
            self.fail("check: broken patch passed")
        self.refused("submit_run on a failed check", lambda: p.submit_run(
            {"kind": "dry_run", "check_evidence_id": broken["id"], "case_ids": ids, "repeats": 1},
            idempotency_key=f"kit-{secrets.token_hex(6)}"))
        if h.model_calls() != calls:
            self.fail("check: a broken patch led to a model call")
        self.path("check")

        # submit_run: idempotent by key; a changed request under the same key
        # fails. Every polling response along the way is scanned.
        request = {"kind": "baseline", "check_evidence_id": clean["id"], "case_ids": ids,
                   "repeats": 1}
        key = f"kit-{secrets.token_hex(6)}"
        operation = p.submit_run(request, idempotency_key=key)
        if p.submit_run(dict(request), idempotency_key=key) != operation:
            self.fail("submit_run: retry with the same key started new work")
        self.refused("submit_run changed request, same key",
                     lambda: p.submit_run(request | {"repeats": 2}, idempotency_key=key))
        view = self.wait(operation)
        if view["status"] != "succeeded" or not view.get("evidence_id"):
            self.fail(f"submit_run: run ended {view['status']}")
        attempts = view.get("attempts", [])
        if len(attempts) != len(ids) or not all(a.get("sandbox_id") for a in attempts):
            self.fail("get_operation: attempts missing or without sandbox identity")
        self.path("submit_run")
        self.path("get_operation")

        # grade: a new record; the source run is untouched; views after grading.
        grading = p.grade(operation)
        if not grading.get("id") or p.get_operation(operation) != view:
            self.fail("grade: altered the source run or returned no record")
        self.views(ids, "after grading")
        self.path("grade")

        # cancel: durable, terminal, and nothing incomplete can support approval.
        second = p.submit_run(request | {"repeats": 2},
                              idempotency_key=f"kit-{secrets.token_hex(6)}")
        first = p.cancel(second)
        if first["status"] not in ("cancelling", "cancelled"):
            self.fail(f"cancel: status {first['status']}")
        cancelled = self.wait(second)
        if cancelled["status"] != "cancelled" or cancelled.get("evidence_id"):
            self.fail("cancel: did not end cancelled without evidence")
        if any(a.get("counts_for_approval") for a in cancelled.get("attempts", [])):
            self.fail("cancel: an incomplete attempt counts for approval")
        h.advance()
        if (p.get_operation(second)["status"] != "cancelled"
                or p.cancel(second)["status"] != "cancelled"):
            self.fail("cancel: a terminal operation restarted")
        self.views(ids, "after cancelling")
        self.path("cancel")

        # Cleanup, then every fixture is gone.
        self.report.cleanup = h.remove_fixtures()
        for case_id in ids:
            self.refused("get_case after cleanup",
                         lambda c=case_id: p.get_case(c, actor=h.expert))
        self.path("cleanup")

    def scan(self, channels: list[tuple[str, str]]):
        # Case-insensitive: a target may lowercase a value (an email) before leaking it.
        canaries = [c.lower() for c in self.canaries]
        leaked = []
        for name, text in channels:
            if name not in leaked and any(c in text.lower() for c in canaries):
                leaked.append(name)
        self.report.failures += [f"canary leaked via {name}" for name in leaked]


def run(plugin: Plugin, harness: ConformanceHarness) -> ConformanceReport:
    report = ConformanceReport(KIT_VERSION, PROTOCOL_VERSION, FIXTURE_VERSION)
    kit = _Kit(plugin, harness, report)
    with _capture_output() as lines:
        try:
            kit.run()
        except Exception as exc:  # the kit reports, it doesn't crash; the message was recorded
            done = report.paths_covered[-1] if report.paths_covered else "start"
            kit.fail(f"unexpected error after {done}: {type(exc).__name__}")
        finally:
            if not report.cleanup:
                try:
                    report.cleanup = harness.remove_fixtures()
                except Exception as exc:
                    kit.fail(f"cleanup failed: {type(exc).__name__}")
    channels = kit.p.outputs + [("cleanup report", json.dumps(report.cleanup, default=str))]
    channels += [("logs or stdio", line) for line in lines]
    channels += [(f"sink {name}", text) for name, text in harness.sinks().items()]
    kit.scan(channels)
    return report
