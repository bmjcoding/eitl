"""The refunds target's plugin: the only thing that reads its data or runs it.

The platform gets redacted views, ids and digests. Case values, model output
and captured files stay in the plugin's own store.

Versions of the target are trees: {path: blob digest} manifests, addressed by
their own digest (a "ref"). A tree holds everything that executes (the target's
code, the provider interface it imports, rules and prompt) as well as its data.
A candidate is a base tree with patches applied. Checks and attempts run from a
staged copy of the stored tree, never from files on the host, and a check is
bound to the tree, the runtime, the execution configuration (interpreter, image,
egress allowlist) and the model route, so changing any of them makes the check
stale.

An attempt's full run request is recorded before it is dispatched. If its
result is lost, the executor's receipt is read back with exactly that request:
the dispatcher stores the original result; anyone later appends it as a late
result to an attempt that is already unknown, which never counts. An unknown
attempt whose claim is that recorded request, made with no egress, is marked
contained: it still never counts, but no longer holds back
successor work.
"""

import hashlib
import json
import logging
import os
import secrets
import sqlite3
import stat
import time
import tomllib
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

from eitl import golden
from eitl.canonical import canonical_json, digest, digest_bytes
from eitl.evidence import REUSE_UNAVAILABLE
from eitl.execution import ExecutionConfig, ExecutionError, Executor, RunRecord, RunRequest
from eitl.identity import EXPERTS, IdentityAdapter, UnknownIdentity
from eitl.ids import new_id, timestamp, utc_now
from eitl.plugin import PROTOCOL_VERSION, PluginRefused, SourceRefused
from eitl.schema import Profile

from .policy import DECISIONS, PUBLIC_FIELDS, SENSITIVE_FIELDS, CaseError, RulesError, load_rules, validate_case

log = logging.getLogger("refunds.plugin")

EITL_PACKAGE = Path(__import__("eitl").__file__).resolve().parent
DATA_FILES = ("rules/refunds.toml", "prompts/classify.md", "cases/cases.jsonl",
              "expected/answer_key.jsonl", "config/eitl/profile.toml", "config/eitl/golden.toml")
# The one platform module the target's code imports, vendored into the tree.
VENDORED = {"vendor/eitl/__init__.py": "__init__.py", "vendor/eitl/providers.py": "providers.py"}
PATCH_KINDS = {"rules/": "rules", "prompts/": "prompt", "refunds/": "code"}
MAX_PATCH_BYTES = 64 * 1024
MAX_REPEATS = 10
GRADED_FIELDS = ("decision", "reason_code")
GRADER_VERSION = "exact-match-1"
# Every check and attempt runs with this timeout.
ATTEMPT_TIMEOUT_S = 60
# An attempt's claim belongs to the worker that claimed it for the request's
# timeout plus the executor's runner allowance (runner_allowance_s: the time
# its runner may take around the command); executors that don't say get this.
# After that a claim without a receipt is unknown to everyone, and its owner can
# no longer store a result as the receipt: a result then is a late one.
DEFAULT_RUNNER_ALLOWANCE_S = 60
# Reading a lost result back (status, then an explicit receipt-only read)
# takes at most this long, cancellation included; within a
# sweep, at most what is left of the sweep's own budget.
READBACK_BUDGET_S = 60.0
MIN_READ_S = 0.5  # less than this left: don't start a read
# The sweep asks an unknown attempt's receipt again after this, doubling each
# time up to the maximum, so old unknowns don't crowd out new ones.
RECOVERY_BACKOFF_S, RECOVERY_BACKOFF_MAX_S = 60, 6 * 3600
TIERS = ("full", "cached")
INVALID = "invalid_output"  # exported in place of a target value outside its enum
# What each configured provider reports about itself: model metadata an attempt
# writes is exported only when it is exactly this (with the configured model).
ROUTES = {"fake-keyword": {"provider": "fake", "transport": "in-process", "route": ""},
          "fake-noisy": {"provider": "fake", "transport": "in-process", "route": ""}}
RUN_FIELDS = {"kind", "check_evidence_id", "case_ids", "repeats"}

_SCHEMA = (
    "CREATE TABLE blobs (digest TEXT PRIMARY KEY, data BLOB NOT NULL)",
    "CREATE TABLE trees (ref TEXT PRIMARY KEY, manifest TEXT NOT NULL)",
    "CREATE TABLE records (id TEXT PRIMARY KEY, kind TEXT NOT NULL, body TEXT NOT NULL)",
    # Operations, attempts and attempt events are WITHOUT ROWID: a hidden rowid
    # would let INSERT OR REPLACE with an existing rowid and a new key delete a
    # row without any key colliding (as in the register).
    """CREATE TABLE operations (
         id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, request_digest TEXT NOT NULL,
         request TEXT NOT NULL, status TEXT NOT NULL, evidence_id TEXT, created_at TEXT NOT NULL)
         WITHOUT ROWID""",
    # An attempt's claim (status 'started', owner, lease) and its receipt (the
    # record) are durable: a restarted worker neither reruns a claimed attempt
    # nor loses a recorded result. A claim with no receipt is 'unknown'.
    """CREATE TABLE attempts (
         operation_id TEXT NOT NULL, case_id TEXT NOT NULL, repeat INTEGER NOT NULL,
         status TEXT NOT NULL, record TEXT, owner TEXT, lease_until TEXT,
         PRIMARY KEY (operation_id, case_id, repeat)) WITHOUT ROWID""",
    # What happened to an attempt besides its claim and receipt, insert-only:
    # 'requested', the full run request, before it is dispatched; 'contained', an
    # unknown attempt whose claim is that request with no egress; 'resolved', a
    # late result for an unknown attempt. Inputs are blob digests.
    """CREATE TABLE attempt_events (
         operation_id TEXT NOT NULL, case_id TEXT NOT NULL, repeat INTEGER NOT NULL,
         event TEXT NOT NULL CHECK (event IN ('requested', 'contained', 'resolved')),
         body TEXT NOT NULL, at TEXT NOT NULL,
         PRIMARY KEY (operation_id, case_id, repeat, event)) WITHOUT ROWID""",
    # When the sweep last asked an unknown attempt's receipt, and how often:
    # bookkeeping for its backoff, not history.
    """CREATE TABLE attempt_polls (
         operation_id TEXT NOT NULL, case_id TEXT NOT NULL, repeat INTEGER NOT NULL,
         polls INTEGER NOT NULL, next_at TEXT NOT NULL,
         PRIMARY KEY (operation_id, case_id, repeat)) WITHOUT ROWID""",
    """CREATE TRIGGER attempt_events_follow_the_attempt BEFORE INSERT ON attempt_events
         WHEN (SELECT status FROM attempts WHERE operation_id = NEW.operation_id
               AND case_id = NEW.case_id AND repeat = NEW.repeat)
              IS NOT (CASE NEW.event WHEN 'requested' THEN 'started' ELSE 'unknown' END)
         BEGIN SELECT RAISE(ABORT, 'a request is recorded while claimed; the rest only once unknown'); END""",
    """CREATE TRIGGER attempt_events_are_never_changed BEFORE UPDATE ON attempt_events
         BEGIN SELECT RAISE(ABORT, 'attempt events are insert-only'); END""",
    """CREATE TRIGGER attempt_events_are_never_deleted BEFORE DELETE ON attempt_events
         BEGIN SELECT RAISE(ABORT, 'attempt events are insert-only'); END""",
    # A receipt, or unknown, is final: a late result is an event, never a rewrite.
    """CREATE TRIGGER settled_attempts_stay_settled BEFORE UPDATE OF status, record ON attempts
         WHEN OLD.status NOT IN ('pending', 'started')
         BEGIN SELECT RAISE(ABORT, 'a settled or unknown attempt never changes'); END""",
    # No row of these is ever replaced: an insert that collides with an existing
    # key is refused before INSERT OR REPLACE could delete the row (a fresh
    # connection's recursive_triggers is off, so no DELETE trigger would fire).
    *(f"""CREATE TRIGGER {table}_are_never_replaced BEFORE INSERT ON {table}
         WHEN EXISTS (SELECT 1 FROM {table} WHERE {" AND ".join(f"{c} = NEW.{c}" for c in key)})
         BEGIN SELECT RAISE(ABORT, '{table} rows are never replaced'); END"""
      for table, key in (("operations", ("id",)), ("attempts", ("operation_id", "case_id", "repeat")),
                         ("attempt_events", ("operation_id", "case_id", "repeat", "event")))),
    """CREATE TRIGGER operations_keys_are_never_replaced BEFORE INSERT ON operations
         WHEN EXISTS (SELECT 1 FROM operations WHERE idempotency_key = NEW.idempotency_key)
         BEGIN SELECT RAISE(ABORT, 'operations rows are never replaced'); END""",
    # The same for checks submitted with an idempotency key.
    """CREATE TABLE check_receipts (
         idempotency_key TEXT PRIMARY KEY, request_digest TEXT NOT NULL,
         context TEXT NOT NULL, run_request TEXT, owner TEXT NOT NULL, lease_until TEXT NOT NULL,
         status TEXT NOT NULL CHECK (status IN ('started', 'unknown', 'complete')), record_id TEXT,
         polls INTEGER NOT NULL DEFAULT 0, next_at TEXT NOT NULL,
         CHECK ((status = 'complete') = (record_id IS NOT NULL))) WITHOUT ROWID""",
    """CREATE TRIGGER check_context_is_immutable
         BEFORE UPDATE OF idempotency_key, request_digest, context, run_request, owner, lease_until
         ON check_receipts BEGIN SELECT RAISE(ABORT, 'check context is immutable'); END""",
    """CREATE TRIGGER completed_checks_stay_complete BEFORE UPDATE ON check_receipts
         WHEN OLD.record_id IS NOT NULL
         BEGIN SELECT RAISE(ABORT, 'completed checks never change'); END""",
    """CREATE TRIGGER check_receipts_are_never_deleted BEFORE DELETE ON check_receipts
         BEGIN SELECT RAISE(ABORT, 'check claims are permanent'); END""",
    """CREATE TRIGGER check_receipts_are_never_replaced BEFORE INSERT ON check_receipts
         WHEN EXISTS (SELECT 1 FROM check_receipts WHERE idempotency_key = NEW.idempotency_key)
         BEGIN SELECT RAISE(ABORT, 'check claims are never replaced'); END""",
    """CREATE TABLE grants (
         token_hash TEXT PRIMARY KEY, person TEXT NOT NULL, case_id TEXT NOT NULL,
         expires_at TEXT NOT NULL)""",
    """CREATE TABLE fixtures (
         case_id TEXT PRIMARY KEY, body TEXT NOT NULL, expected TEXT NOT NULL)""",
    # Terminal operations never restart, whatever the code above does.
    """CREATE TRIGGER terminal_operations_stay_terminal
         BEFORE UPDATE OF status ON operations
         WHEN OLD.status IN ('succeeded', 'failed', 'cancelled')
         BEGIN SELECT RAISE(ABORT, 'terminal operations never restart'); END""",
)


# The store's schema version, kept in SQLite's user_version. A store with any
# other version (an earlier one, which never set it, or one this code doesn't
# know) is refused: stores aren't migrated, they're recreated (README).
STORE_VERSION = 3


def _open_store(path) -> sqlite3.Connection:
    """Open the plugin's store, creating it if new, and check it on every open,
    before anything is written: its schema version is this code's, and its
    tables and triggers are exactly the ones above, or it refuses to open (the
    register's approach). An object with an expected name but other SQL is a
    mismatch, never blessed by name."""
    db = sqlite3.connect(path, isolation_level=None, timeout=10, check_same_thread=False)
    db.execute("BEGIN IMMEDIATE")
    try:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if not db.execute("SELECT 1 FROM sqlite_master").fetchone():  # a new, empty store
            for statement in _SCHEMA:
                db.execute(statement)
            db.execute(f"PRAGMA user_version = {STORE_VERSION}")
        elif version != STORE_VERSION:
            raise PluginRefused("outdated_store", (
                "this store was made by an earlier version and isn't migrated; recreate it"
                if version < STORE_VERSION else
                f"this store has schema version {version}, which this version doesn't know; recreate it"))
        stored = {sql for (sql,) in db.execute(
            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name <> 'sqlite_sequence'")}
        if stored != set(_SCHEMA):
            raise PluginRefused("corrupt_store", "the plugin store's schema or triggers were altered")
    except BaseException:
        db.execute("ROLLBACK")
        db.close()
        raise
    db.execute("COMMIT")
    return db


class RefundsPlugin:
    def __init__(
        self,
        target_dir,
        store_path,
        *,
        identities: IdentityAdapter,
        executor: Executor,
        execution: ExecutionConfig,
        provider: str = "fake-keyword",
        model: str = "fake-keyword-1",
        seed: int | None = None,
        clock=utc_now,
        grant_ttl: timedelta = timedelta(minutes=15),
    ):
        self.local_driver = self.run_pending  # explicit local capability, absent from HTTPS bindings
        self._identities = identities
        self._executor = executor
        if not isinstance(execution, ExecutionConfig):
            raise TypeError("execution is an ExecutionConfig")
        self._config = execution
        # The model route; a seed selects the fake model's reproducible nondeterminism.
        self._provider = {"provider": provider, "model": model} | (
            {"seed": seed} if seed is not None else {})
        self._owner = secrets.token_hex(8)  # this worker, for attempt claims
        self._clock = clock
        self._grant_ttl = grant_ttl
        self._db = _open_store(store_path)
        files = read_source(target_dir)
        files |= {path: (EITL_PACKAGE / name).read_bytes() for path, name in VENDORED.items()}
        self._source_ref = self._put_tree(files)
        raw_profile = tomllib.loads(self._file(self._source_ref, "config/eitl/profile.toml").decode())
        self._profile = Profile.from_document(raw_profile)
        self._invariants = self._profile.invariants
        self._describe = {
            "profile": {**self._profile.ref,
                        "digest": digest_bytes(self._file(self._source_ref,
                                                          "config/eitl/profile.toml"))},
            "protocol_version": PROTOCOL_VERSION,
            "source_ref": self._source_ref,
            "capabilities": {"determinism": "unproven", "cached_tiers": [], "agentic": False},
            "executor": executor.describe(),
            "execution": execution.as_dict(),
            "model": dict(self._provider),
            "grader_version": GRADER_VERSION,
        }

    def close(self):
        self._db.close()

    # -- storage helpers ---------------------------------------------------

    @contextmanager
    def _tx(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def _put_blob(self, data: bytes) -> str:
        key = digest_bytes(data)
        self._db.execute("INSERT OR IGNORE INTO blobs VALUES (?, ?)", (key, data))
        return key

    def _blob(self, key: str) -> bytes:
        row = self._db.execute("SELECT data FROM blobs WHERE digest = ?", (key,)).fetchone()
        if not row:
            raise PluginRefused("missing_artifact", f"{key} is not retained")
        return row[0]

    def _put_tree(self, files: dict[str, bytes]) -> str:
        manifest = {path: self._put_blob(data) for path, data in sorted(files.items())}
        ref = digest(manifest)
        self._db.execute("INSERT OR IGNORE INTO trees VALUES (?, ?)", (ref, json.dumps(manifest)))
        return ref

    def _tree(self, ref: str) -> dict:
        row = self._db.execute("SELECT manifest FROM trees WHERE ref = ?", (ref,)).fetchone()
        if not row:
            raise PluginRefused("unknown_ref", "no such ref")
        return json.loads(row[0])

    def _file(self, ref: str, path: str) -> bytes:
        return self._blob(self._tree(ref)[path])

    def _put_record(self, kind: str, body: dict) -> dict:
        body = {"kind": kind, **body}
        record = {"id": digest(body), **body}
        self._db.execute("INSERT OR IGNORE INTO records VALUES (?, ?, ?)",
                         (record["id"], kind, canonical_json(record).decode()))
        return record

    def _record(self, record_id: str, kind: str) -> dict:
        row = self._db.execute("SELECT body FROM records WHERE id = ? AND kind = ?",
                               (record_id, kind)).fetchone()
        if not row:
            raise PluginRefused("unknown_record", f"no {kind} record {record_id}")
        return json.loads(row[0])

    def _cases(self, ref: str) -> dict[str, dict]:
        lines = self._file(ref, "cases/cases.jsonl").decode().splitlines()
        cases = {c["case_id"]: c for c in (validate_case(json.loads(line)) for line in lines)}
        for case_id, body in self._db.execute("SELECT case_id, body FROM fixtures"):
            cases[case_id] = json.loads(body)
        return cases

    def _answer_key(self, ref: str) -> dict[str, dict]:
        lines = self._file(ref, "expected/answer_key.jsonl").decode().splitlines()
        key = {}
        for line in lines:
            entry = json.loads(line)
            key[entry["case_id"]] = {"rev_id": entry["rev_id"], "content_hash": entry["content_hash"],
                                     "expected": entry["expected"]}
        for case_id, expected in self._db.execute("SELECT case_id, expected FROM fixtures"):
            key[case_id] = {"rev_id": f"fixture:{case_id}", "content_hash": digest(json.loads(expected)),
                            "expected": json.loads(expected)}
        return key

    def _case(self, case_id: str) -> dict:
        case = self._cases(self._source_ref).get(case_id) if isinstance(case_id, str) else None
        if case is None:
            raise PluginRefused("unknown_case", "no such case in this profile")
        return case

    def _who(self, actor: str):
        try:
            return self._identities.resolve(actor, self._profile.name)
        except UnknownIdentity:
            raise PluginRefused("identity", "unknown identity") from None

    # -- describe, cases and grants -----------------------------------------

    def describe(self) -> dict:
        return json.loads(json.dumps(self._describe))

    def profile(self) -> Profile:
        """The profile as the target's repo declares it, for registration."""
        return self._profile

    def get_case(self, case_id: str, *, actor: str) -> dict:
        if not self._who(actor).roles:
            raise PluginRefused("role", "no role in this profile")
        case = self._case(case_id)
        return {
            "case_id": case_id,
            "view": {name: case[name] for name in PUBLIC_FIELDS},
            "redacted": list(SENSITIVE_FIELDS),
            "grades": self._latest_grades(case_id),
        }

    def grant_full_case(self, case_id: str, *, actor: str) -> str:
        who = self._who(actor)
        if not who.has(*EXPERTS):
            raise PluginRefused("role", "full case values are for experts")
        self._case(case_id)
        token = secrets.token_urlsafe(32)
        expires = timestamp(self._clock() + self._grant_ttl)
        self._db.execute("INSERT INTO grants VALUES (?, ?, ?, ?)",
                         (_token_hash(token), who.person, case_id, expires))
        log.info("granted full case %s", case_id)
        return token

    def get_full_case(self, case_id: str, *, token: str, actor: str) -> dict:
        who = self._who(actor)
        row = self._db.execute(
            "SELECT person, case_id, expires_at FROM grants WHERE token_hash = ?",
            (_token_hash(token) if isinstance(token, str) else "",),
        ).fetchone()
        if (not row or not who.has(*EXPERTS) or row[0] != who.person or row[1] != case_id
                or row[2] <= timestamp(self._clock())):
            raise PluginRefused("grant", "the grant does not cover this case for this expert")
        return dict(self._case(case_id))

    # -- check ---------------------------------------------------------------

    def check(self, patches: list[dict], *, base_ref: str, idempotency_key: str | None = None) -> dict:
        """One durable owner under check/<original key>. A retry can only read;
        even a missing executor claim never authorizes another dispatch."""
        if idempotency_key is None:
            return self._check(patches, base_ref, new_id("check"))
        key = idempotency_key
        _require_key(key)
        try:
            request_digest = digest({"patches": patches, "base_ref": base_ref})
        except TypeError:
            raise PluginRefused("request", "patches are plain JSON") from None
        with self._tx():
            row = self._db.execute("SELECT request_digest FROM check_receipts WHERE idempotency_key = ?",
                                   (key,)).fetchone()
            if row is None:
                context, run = self._prepare_check(patches, base_ref, f"check/{key}")
                lease = self._lease_until(run.timeout_s if run else ATTEMPT_TIMEOUT_S)
                self._db.execute(
                    "INSERT INTO check_receipts (idempotency_key, request_digest, context, run_request, "
                    "owner, lease_until, status, next_at) VALUES (?, ?, ?, ?, ?, ?, 'started', ?)",
                    (key, request_digest, canonical_json(context).decode(),
                     canonical_json(self._request_body(run)).decode() if run else None,
                     self._owner, lease, timestamp(self._clock())))
                if run is None:  # invalid patches: negative record and reference in this transaction
                    return self._finish_check(key, context, None)
        if row:
            return self.read_check(idempotency_key=key, request_digest=request_digest)
        # No write transaction crosses runner I/O. The owner is never transferred,
        # including if it dies here before dispatch: absence remains unknown.
        try:
            result = self._dispatch_check(key, run)
        except Exception:  # noqa: BLE001 - transport ambiguity is never a definite refusal
            self._db.execute("UPDATE check_receipts SET status = 'unknown' WHERE idempotency_key = ? "
                             "AND record_id IS NULL", (key,))
            return self.read_check(idempotency_key=key, request_digest=request_digest)
        return self._commit_check(key, result)

    def _check(self, patches, base_ref, run_key):
        # Unkeyed development checks retain their original one-shot semantics.
        with self._tx():
            context, run = self._prepare_check(patches, base_ref, run_key)
        result = self._executor.run(run) if run else None
        with self._tx():
            return self._finish_check(None, context, result)

    def _dispatch_check(self, key, run):
        row = self._db.execute("SELECT owner, lease_until, status FROM check_receipts "
                               "WHERE idempotency_key = ?", (key,)).fetchone()
        if not row or row[0] != self._owner or row[2] != 'started' or row[1] <= timestamp(self._clock()):
            raise PluginRefused("unknown_result", "the original dispatch claim is no longer live")
        return self._executor.run(run)

    def _prepare_check(self, patches, base_ref, run_key):
        base = self._tree(base_ref)
        errors, files, patch_digests, kinds = [], {}, [], set()
        for patch in patches if isinstance(patches, list) else [None]:
            problem = self._patch_problem(patch, base)
            if problem:
                errors.append(problem)
                continue
            files[patch["path"]] = patch["content"].encode()
            kinds.add(patch["kind"])
            patch_digests.append(digest({k: patch[k] for k in ("path", "base_digest", "content")}))
        body = {
            "base_ref": base_ref, "patch_digests": patch_digests,
            "applies": not errors, "errors": errors,
            "footprint": {"files": sorted(files), "kinds": sorted(kinds)}, "valid_tiers": ["full"],
        }
        if errors:
            return body | {"candidate_ref": None}, None
        candidate_ref = self._put_tree({p: self._blob(d) for p, d in base.items()} | files)
        body |= {"candidate_ref": candidate_ref, **self._execution(candidate_ref)}
        # Store the invariant names from the original profile too. Today's profile
        # is irrelevant to parsing an old receipt.
        return {"body": body, "invariants": list(self._invariants)}, self._check_request(candidate_ref, run_key)

    def _finish_check(self, key, context, result):
        body = context["body"] if "body" in context else context
        fast, invariants = self._parse_check(result) if result else ({}, {})
        passed = bool(result) and bool(fast) and all(fast.values()) and (
            set(invariants) == set(context.get("invariants", []))) and all(
                r["passed"] for r in invariants.values())
        record = self._put_record("check", body | {
            "fast_tests": fast, "invariants": invariants, "passed": passed})
        if key is not None:
            self._db.execute("UPDATE check_receipts SET status = 'complete', record_id = ? "
                             "WHERE idempotency_key = ? AND record_id IS NULL", (record["id"], key))
        return record

    def _commit_check(self, key, result):
        with self._tx():
            context, record_id = self._db.execute(
                "SELECT context, record_id FROM check_receipts WHERE idempotency_key = ?", (key,)).fetchone()
            if record_id:
                return self._record(record_id, "check")
            return self._finish_check(key, json.loads(context), result)

    def read_check(self, *, idempotency_key: str, request_digest: str,
                   budget_s: float = READBACK_BUDGET_S) -> dict:
        """Read only, even if our claim/store or the receiver receipt is missing.
        A zero budget reads only our committed result, without executor I/O."""
        row = self._db.execute("SELECT request_digest, run_request, record_id FROM check_receipts "
                               "WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
        if row and row[0] != request_digest:
            raise PluginRefused("idempotency_key_reused", "this key was used for a different request")
        if row and row[2]:
            return self._record(row[2], "check")
        if row and row[1] and budget_s >= MIN_READ_S:
            try:
                body = json.loads(row[1])
            except (ValueError, TypeError):
                body = None
            run = self._request_from_body(body, f"check/{idempotency_key}")
            _, result = self._read_back(run, time.monotonic() + budget_s,
                                        binding=body.get("executor") if isinstance(body, dict) else None)
            if result:
                return self._commit_check(idempotency_key, result)
        raise PluginRefused("unknown_result", "this check has no matching completed receipt")

    def _execution(self, ref: str) -> dict:
        """Everything that decides behaviour: the tree, the runtime, the execution
        configuration (interpreter, image, egress) and the model route."""
        execution = {"tree": ref, "runtime": self._executor.describe(), "config": self._config.as_dict(),
                     "model": self._provider}
        return {"execution": execution, "execution_digest": digest(execution)}

    def _run_request(self, run_key: str, script: str, inputs: dict[str, bytes],
                     labels: dict | None = None) -> RunRequest:
        """A run of one of the tree's scripts, as the bound execution configuration says:
        its interpreter (in the runtime, never this host's), image and allowlist."""
        config = self._config
        return RunRequest(run_key=run_key, command=(*config.interpreter, "-I", "-B", script), inputs=inputs,
                          image=config.image, timeout_s=ATTEMPT_TIMEOUT_S, labels=labels or {},
                          allow=config.allow, allow_private=config.allow_private)

    def _staged_code(self, ref: str) -> dict[str, bytes]:
        tree = self._tree(ref)
        return {path: self._blob(key) for path, key in tree.items()
                if path.startswith(("refunds/", "vendor/")) and path.endswith(".py")}

    def _check_request(self, ref: str, run_key: str):
        """Prepare from the candidate's bytes, before dispatch."""
        cases = [{k: c[k] for k in PUBLIC_FIELDS} for c in self._cases(ref).values()]
        return self._run_request(run_key, "inputs/refunds/check_main.py", self._staged_code(ref) | {
            "rules.toml": self._file(ref, "rules/refunds.toml"),
            "prompt.md": self._file(ref, "prompts/classify.md"), "cases.json": canonical_json(cases)})

    @staticmethod
    def _parse_check(result):
        record, files = result
        if record.status != "succeeded":
            return {"check_ran": False}, {}
        try:
            output = json.loads(files["out/check.json"])
            fast, invariants = output["fast_tests"], output["invariants"]
            if (not isinstance(fast, dict) or not fast or not all(type(v) is bool for v in fast.values())
                    or not {"rules_file_valid", "prompt_has_placeholders"} <= set(fast)
                    or not isinstance(invariants, dict) or not all(
                        isinstance(v, dict) and {"passed", "violations"} <= set(v)
                        and type(v["passed"]) is bool and type(v["violations"]) is int
                        and v["violations"] >= 0 and v["passed"] == (v["violations"] == 0)
                        for v in invariants.values())):
                raise ValueError("invalid check output")
        except (KeyError, ValueError, TypeError, UnicodeError):
            return {"check_ran": False}, {}
        return {"check_ran": True, **fast}, invariants

    def _patch_problem(self, patch, base) -> str | None:
        if not isinstance(patch, dict) or set(patch) != {"kind", "path", "base_digest", "content"}:
            return "a patch has kind, path, base_digest and content"
        path = patch["path"]
        # A ruling's paths (the experts' allowlist) or an engineering patch's: which
        # one a patch set may use is the register's to decide (rulings: their
        # route's kinds; engineering patches: code only).
        if not isinstance(path, str) or not (self._profile.allows_path(path) or (
                self._profile.engineering_allows(path) and path not in DATA_FILES)):
            return "patch path is outside the profile allowlist"
        if path not in base:
            return f"{path}: patches change existing files only"
        if PATCH_KINDS.get(path.split("/")[0] + "/") != patch["kind"]:
            return f"{path}: kind does not match the path"
        if patch["base_digest"] != base[path]:
            return f"{path}: patch does not apply to this base"
        if not isinstance(patch["content"], str) or len(patch["content"].encode()) > MAX_PATCH_BYTES:
            return f"{path}: content must be text up to {MAX_PATCH_BYTES} bytes"
        return None

    # -- runs ----------------------------------------------------------------

    def submit_run(self, request: dict, *, idempotency_key: str) -> str:
        _require_key(idempotency_key)
        if not isinstance(request, dict) or set(request) not in (RUN_FIELDS, RUN_FIELDS | {"tier"}):
            raise PluginRefused("request", "request has kind, check_evidence_id, case_ids, repeats "
                                           "and optionally tier")
        request_digest = digest(request)
        with self._tx():
            existing = self._db.execute(
                "SELECT id, request_digest FROM operations WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing:
                if existing[1] != request_digest:
                    raise PluginRefused("idempotency_key_reused",
                                        "this key was used for a different request")
                return existing[0]
            self._validate_run(request)
            operation_id = new_id("op")
            self._db.execute(
                "INSERT INTO operations VALUES (?, ?, ?, ?, 'queued', NULL, ?)",
                (operation_id, idempotency_key, request_digest, canonical_json(request).decode(),
                 timestamp(self._clock())),
            )
            self._db.executemany(
                "INSERT INTO attempts VALUES (?, ?, ?, 'pending', NULL, NULL, NULL)",
                [(operation_id, case_id, repeat)
                 for case_id in request["case_ids"] for repeat in range(request["repeats"])],
            )
        log.info("submitted %s", operation_id)
        return operation_id

    def _validate_run(self, request):
        if request["kind"] not in ("baseline", "dry_run"):
            raise PluginRefused("request", "kind is baseline or dry_run")
        if request.get("tier", "full") not in TIERS:
            raise PluginRefused("request", f"tier is one of {TIERS}")
        repeats = request["repeats"]
        if not isinstance(repeats, int) or isinstance(repeats, bool) or not 1 <= repeats <= MAX_REPEATS:
            raise PluginRefused("request", f"repeats is 1 to {MAX_REPEATS}")
        case_ids = request["case_ids"]
        if (not isinstance(case_ids, list) or not case_ids
                or len(set(map(str, case_ids))) != len(case_ids)):
            raise PluginRefused("request", "case_ids is a non-empty list without duplicates")
        check = self._record(request["check_evidence_id"], "check") if isinstance(
            request["check_evidence_id"], str) else None
        if not check or not check["passed"]:
            raise PluginRefused("check_failed", "runs need a passing check; no model call is made")
        if self._execution(check["candidate_ref"])["execution_digest"] != check["execution_digest"]:
            raise PluginRefused("stale_check", "the runtime or model route changed since the check")
        if request["kind"] == "baseline" and check["patch_digests"]:
            raise PluginRefused("request", "a baseline runs the reference without patches")
        known = self._cases(check["candidate_ref"])
        if not all(isinstance(c, str) and c in known for c in case_ids):
            raise PluginRefused("unknown_case", "a requested case does not exist")

    def run_pending(self, limit: int | None = None, *, operation_id: str | None = None) -> int:
        """Worker step: run up to `limit` attempts (of one operation, if given).

        Each attempt is claimed atomically before it runs, so two workers never
        run the same one. A claim this worker left without a receipt, or any
        claim whose lease has passed, becomes 'unknown' and is never run again.
        Claims another live worker holds are left alone. Returns attempts run.
        """
        ran = 0
        while limit is None or ran < limit:
            step = self._next_step(operation_id)
            if step is None:
                break
            action, op, attempt = step
            if action == "cancel":
                self._finish_cancel(op)
            elif action == "finish":
                self._finish(op)
            elif action == "lost":
                # Claimed earlier, but its result was never stored: it may have
                # run, so it is never run again. Unknown, and its receipt is read
                # back (a result found now is late and doesn't count).
                self._settle(op, *attempt, dispatcher=False)
            elif self._claim(op, *attempt):
                try:
                    self._run_attempt(op, *attempt)
                except Exception as exc:
                    if self._executor.launched(_run_key(op, *attempt)):
                        # Its answer was lost: read the receipt back with the
                        # recorded request, else unknown.
                        self._settle(op, *attempt, dispatcher=True)
                    else:
                        # Nothing ran (a full disk while preparing, say): a visible,
                        # retryable failure, so this operation ends and the queue
                        # moves on. If that can't be written either, the claim stays
                        # and becomes unknown on the next pass.
                        self._attempt_error(op, *attempt, _describe_error(exc))
                ran += 1
        return ran

    def _next_step(self, operation_id):
        now = timestamp(self._clock())
        sql = ("SELECT id, status FROM operations WHERE status IN ('queued', 'running', 'cancelling')"
               + (" AND id = ?" if operation_id else "") + " ORDER BY created_at, id")
        for op, status in self._db.execute(sql, (operation_id,) if operation_id else ()).fetchall():
            open_attempts = self._db.execute(
                "SELECT case_id, repeat, status, owner, lease_until FROM attempts "
                "WHERE operation_id = ? AND status IN ('pending', 'started') ORDER BY case_id, repeat",
                (op,)).fetchall()
            live = [a for a in open_attempts if a[2] == "started" and a[3] != self._owner and a[4] > now]
            if status == "cancelling":
                if not live:
                    return "cancel", op, None
                continue
            for case_id, repeat, attempt_status, *_ in open_attempts:
                if attempt_status == "pending":
                    return "run", op, (case_id, repeat)
                if (case_id, repeat, attempt_status) not in [a[:3] for a in live]:
                    return "lost", op, (case_id, repeat)
            if not open_attempts:
                return "finish", op, None
        return None

    def _lease_until(self, timeout_s: int) -> str:
        return timestamp(self._clock() + attempt_lease(self._executor, timeout_s))

    def _claim(self, operation_id, case_id, repeat) -> bool:
        """Durably claim a pending attempt before anything can run it."""
        lease = self._lease_until(ATTEMPT_TIMEOUT_S)
        with self._tx():
            self._db.execute("UPDATE operations SET status = 'running' WHERE id = ? "
                             "AND status = 'queued'", (operation_id,))
            return self._db.execute(
                "UPDATE attempts SET status = 'started', owner = ?, lease_until = ? "
                "WHERE operation_id = ? AND case_id = ? AND repeat = ? AND status = 'pending'",
                (self._owner, lease, operation_id, case_id, repeat)).rowcount == 1

    def _run_attempt(self, operation_id, case_id, repeat):
        request = json.loads(self._db.execute(
            "SELECT request FROM operations WHERE id = ?", (operation_id,)).fetchone()[0])
        check = self._record(request["check_evidence_id"], "check")
        ref = check["candidate_ref"]
        if self._execution(ref)["execution_digest"] != check["execution_digest"]:
            # Never run under a different runtime or model route than was checked.
            self._store_attempt(operation_id, case_id, repeat, "stale_check", {
                "case_id": case_id, "repeat": repeat, "status": "stale_check", "files": {},
                "model": [], "counts_for_approval": False})
            return
        case = self._cases(ref)[case_id]
        run_key = _run_key(operation_id, case_id, repeat)
        idempotency_key = self._db.execute(
            "SELECT idempotency_key FROM operations WHERE id = ?", (operation_id,)).fetchone()[0]
        run = self._run_request(
            run_key, "inputs/refunds/attempt.py",
            self._staged_code(ref) | {
                "case.json": canonical_json(case),
                "rules.toml": self._file(ref, "rules/refunds.toml"),
                "prompt.md": self._file(ref, "prompts/classify.md"),
                # A seeded model draws per attempt, reproducibly: the draw is named
                # by the submission's idempotency key, the case and the repeat.
                "run.json": canonical_json(self._provider | (
                    {"draw": f"{idempotency_key}/{case_id}/{repeat}"} if "seed" in self._provider
                    else {})),
            },
            {"operation": operation_id, "case": case_id, "repeat": str(repeat)},
        )
        if not self._record_request(operation_id, case_id, repeat, run):
            return  # no longer this worker's claim: nothing was dispatched
        record, files = self._executor.run(run)
        if not self._store_result(operation_id, case_id, repeat, record, files):
            # Its claim became unknown while it ran (past its lease): a late result.
            self._close_unknown(operation_id, case_id, repeat, result=(record, files))
        log.info("attempt %s %s", run.run_key, record.status)

    def _store_result(self, operation_id, case_id, repeat, record: RunRecord, files: dict) -> bool:
        """The receipt: captured files, run record and result together, on this
        worker's live claim only. Whether it was stored."""
        with self._tx():
            return self._store_attempt(operation_id, case_id, repeat, record.status,
                                       self._result(case_id, repeat, record, files))

    def _result(self, case_id, repeat, record: RunRecord, files: dict) -> dict:
        """An attempt's result, its files and run record kept (inside a transaction)."""
        usage = json.loads(files.get("out/model_calls.json", b"[]"))
        stored = {path: self._put_blob(data) for path, data in files.items()}
        run_record = self._put_record("run_record", record.as_dict())
        return {
            "case_id": case_id,
            "repeat": repeat,
            "status": record.status,
            "sandbox_id": record.sandbox_id,
            "substrate": record.substrate,
            "per_run_isolation": record.per_run_isolation,
            "run_record_id": run_record["id"],
            "inputs_digest": digest(record.input_digests),
            "output_digest": stored.get("out/decision.json"),
            "effects_digest": record.effects_digest,
            "files": stored,
            "model": [self._usage(u) for u in usage if isinstance(u, dict)],
            "counts_for_approval": record.status == "succeeded",
        }

    def _store_attempt(self, operation_id, case_id, repeat, status, attempt) -> bool:
        # Only this worker's live claim, its lease unexpired, takes the receipt.
        # Past the lease the attempt already reads as unknown to everyone, so a
        # result then is late: the caller appends it as an event, never counted.
        return self._db.execute(
            "UPDATE attempts SET status = ?, record = ? WHERE operation_id = ? AND case_id = ? "
            "AND repeat = ? AND status = 'started' AND owner = ? AND lease_until > ?",
            (status, canonical_json(attempt).decode(), operation_id, case_id, repeat, self._owner,
             timestamp(self._clock()))
        ).rowcount == 1

    # -- lost results: the recorded request, read-back and containment ---------

    def _record_request(self, operation_id, case_id, repeat, run: RunRequest) -> bool:
        """Durably record the full run request before it is dispatched, on this
        worker's live, unexpired claim only, and set its lease from the request's
        own timeout. Whether it was recorded."""
        with self._tx():
            if self._db.execute(
                    "UPDATE attempts SET lease_until = ? WHERE operation_id = ? AND case_id = ? AND repeat = ? "
                    "AND status = 'started' AND owner = ? AND lease_until > ?",
                    (self._lease_until(run.timeout_s), operation_id, case_id, repeat, self._owner,
                     timestamp(self._clock()))).rowcount != 1:
                return False
            self._event(operation_id, case_id, repeat, "requested", self._request_body(run))
            return True

    def _event(self, operation_id, case_id, repeat, event: str, body: dict) -> None:
        self._db.execute("INSERT INTO attempt_events VALUES (?, ?, ?, ?, ?, ?)",
                         (operation_id, case_id, repeat, event, canonical_json(body).decode(),
                          timestamp(self._clock())))

    def _events(self, operation_id, case_id, repeat) -> dict[str, dict]:
        return {event: json.loads(body) for event, body in self._db.execute(
            "SELECT event, body FROM attempt_events WHERE operation_id = ? AND case_id = ? AND repeat = ?",
            (operation_id, case_id, repeat))}

    def _recorded_request(self, operation_id, case_id, repeat) -> RunRequest | None:
        """The run request recorded before dispatch, exactly, or None if there is
        none or it can't be rebuilt byte for byte."""
        body = self._events(operation_id, case_id, repeat).get("requested")
        return self._request_from_body(body, _run_key(operation_id, case_id, repeat))

    def _request_body(self, run):
        return {"run_key": run.run_key, "command": list(run.command),
                "inputs": {name: self._put_blob(data) for name, data in sorted(run.inputs.items())},
                "image": run.image, "timeout_s": run.timeout_s, "labels": dict(run.labels),
                "allow": list(run.allow), "allow_private": list(run.allow_private),
                "digest": run.digest(), "executor": self._executor.describe()}

    def _request_from_body(self, body, run_key):
        if body is None:
            return None
        try:
            if not isinstance(body["executor"], dict):
                return None
            request = RunRequest(
                run_key=body["run_key"], command=tuple(body["command"]),
                inputs={name: self._blob(key) for name, key in body["inputs"].items()},
                image=body["image"], timeout_s=body["timeout_s"], labels=body["labels"],
                allow=tuple(body["allow"]), allow_private=tuple(body["allow_private"]))
            if (request.digest() != body["digest"] or request.run_key != run_key
                    or any(digest_bytes(request.inputs[n]) != d for n, d in body["inputs"].items())):
                return None
            return request
        except (PluginRefused, KeyError, TypeError, AttributeError, ValueError):
            return None

    def _read_back(self, recorded: RunRequest | None, until: float | None = None, *, binding=None):
        """Status is useful only for attempt containment. Only the explicit
        read_receipt capability can return a result; never call ordinary run.
        Status and replay share one monotonic deadline, cancellation included."""
        if recorded is None:
            return None, None
        until = min(until if until is not None else float("inf"), time.monotonic() + READBACK_BUDGET_S)
        status = None
        if until - time.monotonic() < MIN_READ_S:
            return None, None
        status_of = getattr(self._executor, "status", None)
        if status_of:
            try:
                status = status_of(recorded.run_key, budget_s=until - time.monotonic())
            except Exception:  # noqa: BLE001 - unreadable, no evidence of containment
                return None, None
        read = getattr(self._executor, "read_receipt", None)
        if read is None or (status is not None and status.state != "completed") or (
                until - time.monotonic() < MIN_READ_S):
            return status, None
        try:
            return status, read(recorded, budget_s=until - time.monotonic(), binding=binding)
        except Exception:  # noqa: BLE001 - unknown, including an older flag-rejecting CLI
            return status, None

    def _contained(self, status, recorded: RunRequest | None) -> dict | None:
        """the key's claim is exactly the recorded request, and that
        request granted no egress. Anything it can't show is None (blocking)."""
        if status is None or recorded is None or status.request_sha256 is None:
            return None
        try:
            if (status.request_sha256 != self._executor.substrate_request_digest(recorded)
                    or self._executor.request_egress(recorded) != "none"):
                return None
        except (ExecutionError, AttributeError):
            return None
        return {"request_sha256": status.request_sha256, "egress": "none"}

    def _settle(self, operation_id, case_id, repeat, *, dispatcher: bool, until: float | None = None) -> None:
        """A launched attempt with no stored result. The dispatcher, still holding
        its claim, stores the original result if its receipt can be read back.
        Otherwise the attempt is unknown: a result read back now is appended as a
        late result, never counted; with none, it may be contained."""
        recorded = self._recorded_request(operation_id, case_id, repeat)
        body = self._events(operation_id, case_id, repeat).get("requested", {})
        status, result = self._read_back(recorded, until, binding=body.get("executor"))
        if result and dispatcher and self._store_result(operation_id, case_id, repeat, *result):
            log.info("attempt %s read back from its receipt", recorded.run_key)
            return
        self._close_unknown(operation_id, case_id, repeat, result=result,
                            contained=None if result else self._contained(status, recorded))

    def _close_unknown(self, operation_id, case_id, repeat, *, result=None, contained=None) -> None:
        """Make a launched attempt unknown if it isn't settled yet, then append a
        late result (never counted) or, failing that, containment. Each once."""
        self._attempt_unknown(operation_id, case_id, repeat)
        with self._tx():
            row = self._db.execute(
                "SELECT status FROM attempts WHERE operation_id = ? AND case_id = ? AND repeat = ?",
                (operation_id, case_id, repeat)).fetchone()
            events = self._events(operation_id, case_id, repeat)
            if not row or row[0] != "unknown" or "resolved" in events:
                return
            if result:
                self._event(operation_id, case_id, repeat, "resolved",
                            self._result(case_id, repeat, *result) | {"counts_for_approval": False})
            elif contained and "contained" not in events:
                self._event(operation_id, case_id, repeat, "contained", contained)

    def recover_attempts(self, *operation_ids: str, limit: int | None = None,
                         budget_s: float | None = None) -> int:
        """Compatibility entry point for explicit attempt recovery."""
        return self.recover_receipts(*operation_ids, limit=limit, budget_s=budget_s)

    def recover_receipts(self, *operation_ids: str, check_keys: tuple[str, ...] = (),
                         limit: int | None = None, budget_s: float | None = None) -> int:
        """One fair queue and budget for check and attempt receipts. The oldest
        due item goes first across both kinds; backoff is committed before I/O.
        No dispatch, owner transfer, new generation or workflow restart."""
        now = timestamp(self._clock())
        marks = ",".join("?" * len(operation_ids))
        attempts = self._db.execute(
            "SELECT a.operation_id, a.case_id, a.repeat, coalesce(p.next_at, CASE WHEN a.status = 'started' "
            "THEN a.lease_until END, ?), coalesce(p.polls, 0) "
            f"FROM attempts a LEFT JOIN attempt_polls p USING (operation_id, case_id, repeat) "
            f"WHERE a.operation_id IN ({marks}) AND (a.status = 'unknown' OR (a.status = 'started' "
            "AND a.lease_until <= ?)) AND NOT EXISTS (SELECT 1 FROM attempt_events e "
            "WHERE e.operation_id = a.operation_id AND e.case_id = a.case_id AND e.repeat = a.repeat "
            "AND e.event = 'resolved')", (now, *operation_ids, now)).fetchall()
        rows = [(due, "attempt", (op, case, repeat), polls) for op, case, repeat, due, polls in attempts]
        marks = ",".join("?" * len(check_keys))
        rows += [(due, "check", (key,), polls) for key, due, polls in self._db.execute(
            f"SELECT idempotency_key, next_at, polls FROM check_receipts WHERE idempotency_key IN ({marks}) "
            "AND record_id IS NULL", check_keys)]
        rows.sort()
        if limit is not None:
            rows = [r for r in rows if r[0] <= now][:limit]
        until, asked = None if budget_s is None else time.monotonic() + budget_s, 0
        for _, kind, ids, polls in rows:
            if until is not None and until - time.monotonic() < MIN_READ_S:
                break
            backoff = min(RECOVERY_BACKOFF_S * 2 ** min(polls, 20), RECOVERY_BACKOFF_MAX_S)
            next_at = timestamp(self._clock() + timedelta(seconds=backoff))
            if kind == "attempt":
                self._db.execute(
                    "INSERT INTO attempt_polls VALUES (?, ?, ?, 1, ?) ON CONFLICT DO UPDATE SET "
                    "polls = polls + 1, next_at = excluded.next_at", (*ids, next_at))
                self._settle(*ids, dispatcher=False, until=until)
            else:
                self._db.execute("UPDATE check_receipts SET polls = polls + 1, next_at = ? "
                                 "WHERE idempotency_key = ? AND record_id IS NULL", (next_at, *ids))
                request_digest = self._db.execute("SELECT request_digest FROM check_receipts "
                                                  "WHERE idempotency_key = ?", ids).fetchone()[0]
                try:
                    self.read_check(idempotency_key=ids[0], request_digest=request_digest,
                                    budget_s=READBACK_BUDGET_S if until is None else until - time.monotonic())
                except PluginRefused:
                    pass  # absence never resolves a check or grants containment
            asked += 1
        return asked

    def _attempt_error(self, operation_id, case_id, repeat, error: str):
        self._close_attempt(operation_id, case_id, repeat, "error", error, True)

    def _attempt_unknown(self, operation_id, case_id, repeat):
        self._close_attempt(operation_id, case_id, repeat, "unknown", "started; result unavailable",
                            False)

    def _close_attempt(self, operation_id, case_id, repeat, status, error, retryable):
        record = {"case_id": case_id, "repeat": repeat, "status": status, "error": error,
                  "retryable": retryable, "files": {}, "model": [], "counts_for_approval": False}
        with self._tx():
            closed = self._db.execute(
                "UPDATE attempts SET status = ?, record = ? WHERE operation_id = ? "
                "AND case_id = ? AND repeat = ? AND status IN ('pending', 'started')",
                (status, canonical_json(record).decode(), operation_id, case_id, repeat)).rowcount
            if closed and status == "unknown":  # due for a read-back from now
                self._db.execute("INSERT OR IGNORE INTO attempt_polls VALUES (?, ?, ?, 0, ?)",
                                 (operation_id, case_id, repeat, timestamp(self._clock())))
        log.warning("attempt %s/%s/%s %s: %s", operation_id, case_id, repeat, status, error)

    def _finish(self, operation_id):
        request = json.loads(self._db.execute(
            "SELECT request FROM operations WHERE id = ?", (operation_id,)).fetchone()[0])
        check = self._record(request["check_evidence_id"], "check")
        attempts = self._attempts(operation_id)
        evidence = self._put_record("run_evidence", {
            "operation_id": operation_id,
            "run_kind": request["kind"],
            "base_ref": check["base_ref"],
            "source_ref": check["candidate_ref"],
            "patch_digests": check["patch_digests"],
            "check_evidence_id": check["id"],
            "execution_digest": check["execution_digest"],
            "executor": self._executor.describe(),
            "model_requested": self._provider,
            "reuse": _reuse(request),
            "attempts": attempts,
        })
        status = "succeeded" if all(a["status"] == "succeeded" for a in attempts) else "failed"
        with self._tx():
            self._db.execute("UPDATE operations SET status = ?, evidence_id = ? WHERE id = ? "
                             "AND status = 'running'", (status, evidence["id"], operation_id))
        log.info("operation %s %s", operation_id, status)

    def _finish_cancel(self, operation_id):
        with self._tx():
            # Claims this worker left without a receipt may have run: unknown, not cancelled,
            # and due for a read-back from now.
            self._db.execute("INSERT OR IGNORE INTO attempt_polls SELECT operation_id, case_id, repeat, 0, ? "
                             "FROM attempts WHERE operation_id = ? AND status = 'started'",
                             (timestamp(self._clock()), operation_id))
            self._db.execute("UPDATE attempts SET status = 'unknown' WHERE operation_id = ? "
                             "AND status = 'started'", (operation_id,))
            self._db.execute("UPDATE attempts SET status = 'cancelled' WHERE operation_id = ? "
                             "AND status = 'pending'", (operation_id,))
            self._db.execute("UPDATE operations SET status = 'cancelled' WHERE id = ? "
                             "AND status = 'cancelling'", (operation_id,))
        log.info("operation %s cancelled", operation_id)

    def _attempts(self, operation_id) -> list[dict]:
        """Attempt receipts. A claim whose lease has passed with no receipt reads
        as unknown, to everyone, before any worker records it so."""
        now, out = timestamp(self._clock()), []
        for case_id, repeat, status, record, lease_until in self._db.execute(
            "SELECT case_id, repeat, status, record, lease_until FROM attempts WHERE operation_id = ? "
            "ORDER BY case_id, repeat", (operation_id,),
        ):
            if status == "started" and lease_until and lease_until <= now:
                status = "unknown"
            attempt = json.loads(record) if record else {
                "case_id": case_id, "repeat": repeat, "status": status,
                "counts_for_approval": False}
            if status == "unknown":
                events = self._events(operation_id, case_id, repeat)
                if "contained" in events:
                    attempt["contained"] = events["contained"]
                if "resolved" in events:  # what the late result was; it never counts
                    late = events["resolved"]
                    attempt["late"] = {"status": late["status"], "run_record_id": late["run_record_id"]}
            out.append(attempt)
        return out

    def get_operation(self, operation_id: str) -> dict:
        row = self._db.execute(
            "SELECT status, evidence_id, request_digest, request FROM operations WHERE id = ?",
            (operation_id,),
        ).fetchone()
        if not row:
            raise PluginRefused("unknown_operation", "no such operation")
        attempts = [{k: v for k, v in a.items() if k != "files"}
                    for a in self._attempts(operation_id)]
        return {
            "id": operation_id,
            "status": row[0],
            "evidence_id": row[1],
            "request_digest": row[2],
            "attempts": attempts,
            "reuse": _reuse(json.loads(row[3])),
        }

    def cancel(self, operation_id: str) -> dict:
        with self._tx():
            row = self._db.execute("SELECT status FROM operations WHERE id = ?",
                                   (operation_id,)).fetchone()
            if not row:
                raise PluginRefused("unknown_operation", "no such operation")
            if row[0] in ("queued", "running"):
                self._db.execute("UPDATE operations SET status = 'cancelling' WHERE id = ?",
                                 (operation_id,))
        return self.get_operation(operation_id)

    # -- grading and golden -------------------------------------------------

    def grade(self, operation_id: str, *, answer_key_ref: str | None = None) -> dict:
        operation = self.get_operation(operation_id)
        if operation["status"] not in ("succeeded", "failed"):
            raise PluginRefused("not_gradable", "only finished runs are graded")
        evidence = self._record(operation["evidence_id"], "run_evidence")
        ref = answer_key_ref or evidence["base_ref"]
        key = self._answer_key(ref)
        results = []
        for attempt in evidence["attempts"]:
            expected = key.get(attempt["case_id"])
            output = attempt.get("output_digest")
            actual = json.loads(self._blob(output)) if output else None
            for name in GRADED_FIELDS:
                if expected is None or actual is None:
                    outcome = "undecided"
                else:
                    outcome = "pass" if actual.get(name) == expected["expected"][name] else "fail"
                # Graded fields are enum codes, so the delta can travel with the grade.
                results.append({"case_id": attempt["case_id"], "repeat": attempt["repeat"],
                                "field": name, "result": outcome,
                                "rev_id": expected["rev_id"] if expected else None,
                                "expected_value": expected["expected"][name] if expected else None,
                                "actual_value": self._export(evidence["source_ref"], name, actual)})
        record = self._put_record("grading", {
            "operation_id": operation_id,
            "evidence_id": evidence["id"],
            "answer_key_ref": ref,
            "answer_key_digest": digest({c: v["expected"] for c, v in sorted(key.items())}),
            "grader_version": GRADER_VERSION,
            "expected_revisions": {
                c: {"rev_id": key[c]["rev_id"], "content_hash": key[c]["content_hash"]}
                for c in sorted({a["case_id"] for a in evidence["attempts"]}) if c in key},
            "results": results,
        })
        log.info("graded %s as %s", operation_id, record["id"])
        return record

    def _latest_grades(self, case_id: str) -> list[dict]:
        rows = self._db.execute("SELECT body FROM records WHERE kind = 'grading' ORDER BY rowid DESC")
        for (body,) in rows:
            record = json.loads(body)
            mine = [r for r in record["results"] if r["case_id"] == case_id]
            if mine:
                return [{"grading_id": record["id"], **r} for r in mine]
        return []

    def materialise_revision(self, manifest: dict, value: dict, *, answer_key_ref: str,
                             signatures: list[dict]) -> dict:
        """Write exactly one signed expected-value revision into the answer key.

        The result is a new tree that differs from `answer_key_ref` only in that
        case's answer key line, stamped with the ruling and policy version. It is
        digest-addressed, so materialising again returns the same ref, and a value
        whose hash isn't the one signed is refused. Reverting the line returns the
        original tree, so the case grades against its previous expected value.

        It is refused without the author's and a different expert's signatures,
        and unless the value is a complete expected answer: every graded field,
        each a value the target can produce.
        """
        regressions = manifest.get("regressions") if isinstance(manifest, dict) else None
        if not isinstance(regressions, list) or len(regressions) != 1:
            raise PluginRefused("batch", "one regression per revision")
        signers = {}
        for sig in signatures if isinstance(signatures, list) else []:
            try:
                expert = self._who(sig["person"]).has(*EXPERTS)
            except (PluginRefused, KeyError, TypeError):
                expert = False
            if expert:
                signers[sig["capacity"]] = sig["person"]
        if set(signers) != {"author", "validator"} or signers["author"] == signers["validator"]:
            raise PluginRefused("unsigned_revision", "an expected value changes only after two signatures")
        if not isinstance(value, dict) or set(value) != set(GRADED_FIELDS) or not (
                self._valid(answer_key_ref, "decision", value["decision"])
                and self._valid(answer_key_ref, "reason_code", value["reason_code"])):
            raise PluginRefused("incomplete_revision", "a revision is one complete expected answer")
        if not isinstance(value, dict) or digest(value) != manifest["new_content_hash"]:
            raise PluginRefused("changed_revision", "the value is not the one that was signed")
        case_id = regressions[0]["case_id"]
        rev_id = "rev_" + manifest["id"].removeprefix("sha256:")[:16]
        tree = self._tree(answer_key_ref)
        lines = self._blob(tree["expected/answer_key.jsonl"]).decode().splitlines()
        entries = [json.loads(line) for line in lines]
        (entry,) = [e for e in entries if e["case_id"] == case_id] or [None]
        if entry is None or entry["rev_id"] != manifest["old"]["rev_id"] or (
                entry["content_hash"] != manifest["old"]["content_hash"]):
            raise PluginRefused("stale_revision", "the answer key moved since the revision was proposed")
        new = {"case_id": case_id, "rev_id": rev_id, "content_hash": digest(value), "expected": value,
               "ruling_id": manifest["ruling_id"], "policy_version": manifest["policy_version"],
               "supersedes": entry["rev_id"]} | (
                   {"correction_id": manifest["correction_id"]} if manifest.get("correction_id") else {})
        text = "".join(json.dumps(new if e is entry else e, sort_keys=True) + "\n" for e in entries)
        ref = self._put_tree({p: self._blob(d) for p, d in tree.items()}
                             | {"expected/answer_key.jsonl": text.encode()})
        log.info("materialised %s", rev_id)
        return {"rev_id": rev_id, "content_hash": new["content_hash"], "answer_key_ref": ref,
                "reverts_to": answer_key_ref}

    def restore_revision(self, manifest: dict, *, answer_key_ref: str, from_ref: str) -> dict:
        """Undo one materialised revision on `answer_key_ref`: that case's line goes
        back to what it was at `from_ref` (the tree the revision was written on),
        and every other line stays. Refused unless the case still holds exactly the
        revision the manifest made, and `from_ref` held exactly what it replaced."""
        regressions = manifest.get("regressions") if isinstance(manifest, dict) else None
        if not isinstance(regressions, list) or len(regressions) != 1:
            raise PluginRefused("batch", "one revision at a time")
        case_id = regressions[0]["case_id"]
        rev_id = "rev_" + manifest["id"].removeprefix("sha256:")[:16]
        tree = self._tree(answer_key_ref)
        entries = [json.loads(line) for line in self._blob(tree["expected/answer_key.jsonl"]).decode().splitlines()]
        old = {e["case_id"]: e for e in (json.loads(line) for line in self._file(
            from_ref, "expected/answer_key.jsonl").decode().splitlines())}.get(case_id)
        current = [e for e in entries if e["case_id"] == case_id]
        if (len(current) != 1 or (current[0]["rev_id"], current[0]["content_hash"]) != (
                rev_id, manifest["new_content_hash"]) or old is None
                or {"rev_id": old["rev_id"], "content_hash": old["content_hash"]} != manifest["old"]):
            raise PluginRefused("stale_revision", "the case's answer changed since; it can't be restored alone")
        text = "".join(json.dumps(old if e is current[0] else e, sort_keys=True) + "\n" for e in entries)
        ref = self._put_tree({p: self._blob(d) for p, d in tree.items()} | {"expected/answer_key.jsonl": text.encode()})
        return {"answer_key_ref": ref}

    def expected_revision(self, case_id: str, *, ref: str) -> dict | None:
        """Which expected answer a case has at a ref: its revision id and content
        hash, never the value. What an answer key correction says it replaces."""
        entry = self._answer_key(ref).get(case_id) if isinstance(case_id, str) else None
        return {"rev_id": entry["rev_id"], "content_hash": entry["content_hash"]} if entry else None

    def _usage(self, u: dict) -> dict:
        """Model usage an attempt reported. The target wrote it, so each id is
        exported only if it is exactly the route this plugin configured; counts
        only if they are counts. Anything else is INVALID here (the raw file stays
        in the plugin's captured artifacts)."""
        expected = ROUTES.get(self._provider["provider"], {}) | {"model": self._provider["model"]}
        out = {k: u.get(k) if k in expected and u.get(k) == expected[k] else INVALID
               for k in ("provider", "model", "transport", "route")}
        for k in ("input_tokens", "output_tokens", "latency_ms"):
            v = u.get(k)
            out[k] = v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 2**31 else None
        return out

    def _valid(self, ref: str, field: str, value) -> bool:
        if field == "decision":
            return value in DECISIONS
        try:
            return value in load_rules(self._file(ref, "rules/refunds.toml").decode()).reason_codes
        except (RulesError, UnicodeDecodeError):
            return False

    def _export(self, ref: str, field: str, actual):
        """A graded field leaves the plugin only as a value the target's own rules
        allow; anything else is exported as INVALID (the raw output stays in the
        plugin's captured files, referenced by the attempt's output digest)."""
        if actual is None:
            return None
        value = actual.get(field) if isinstance(actual, dict) else None
        return value if self._valid(ref, field, value) else INVALID

    def get_golden(self, ref: str) -> dict:
        """Membership at a ref. Read only: no operation here writes it; it changes
        only by a commit in the target's repo."""
        try:
            membership = golden.parse(self._file(ref, "config/eitl/golden.toml").decode())
        except (ValueError, UnicodeDecodeError):
            raise PluginRefused("golden", "the membership file is malformed") from None
        return {"ref": ref, **membership}

    def get_artifacts(self, ref: str, *, actor: str) -> dict:
        """The files a session may read and patch at a ref: exactly those the
        profile's patch allowlist covers (rules and prompts). Cases, the answer key
        and the golden membership never leave through here."""
        if not self._who(actor).roles:
            raise PluginRefused("role", "no role in this profile")
        return {path: {"digest": key, "kind": PATCH_KINDS[path.split("/")[0] + "/"],
                       "text": self._blob(key).decode()}
                for path, key in self._tree(ref).items() if self._profile.allows_path(path)}

    # -- source control ------------------------------------------------------
    # Trees move between this store and the target's repository as git objects.
    # Writing objects changes nothing: only a ref moving does, and the platform
    # does that, through a governed release.

    def export_tree(self, ref: str, repo) -> str:
        """Write a tree's files into the repository's object store; its git tree id."""
        return repo.tree({path: repo.blob(self._blob(key)) for path, key in self._tree(ref).items()})

    def import_tree(self, repo, commit: str) -> str:
        """The ref of a commit's tree, stored here so checks and runs can use it."""
        files = repo.files(commit)
        blobs = repo.read_blobs(files.values())
        with self._tx():
            return self._put_tree({path: blobs[sha] for path, sha in files.items()})

    # -- conformance fixtures (used only by the conformance kit's harness) ----

    def conformance_load_fixtures(self, cases: list[dict]) -> None:
        with self._tx():
            for fixture in cases:
                case = dict(fixture)
                expected = case.pop("expected")
                try:
                    validate_case(case)
                except CaseError as exc:
                    raise PluginRefused("fixture", str(exc)) from None
                if not case["case_id"].startswith("fixture-"):
                    raise PluginRefused("fixture", "fixture ids start with 'fixture-'")
                self._db.execute("INSERT INTO fixtures VALUES (?, ?, ?)", (
                    case["case_id"], json.dumps(case), json.dumps(expected)))

    def conformance_remove_fixtures(self) -> dict:
        with self._tx():
            ids = {r[0] for r in self._db.execute("SELECT case_id FROM fixtures")}
            marks = ",".join("?" * len(ids))
            # Blobs are shared by content, so purge only what nothing else references.
            fixture_files, kept = set(), set()
            for case_id, record in self._db.execute(
                    "SELECT case_id, record FROM attempts WHERE record IS NOT NULL"):
                files = json.loads(record)["files"].values()
                (fixture_files if case_id in ids else kept).update(files)
            # Recorded requests' inputs and late results' files, likewise.
            for case_id, event, body in self._db.execute("SELECT case_id, event, body FROM attempt_events"):
                body = json.loads(body)
                files = {"requested": body.get("inputs"), "resolved": body.get("files")}.get(event) or {}
                (fixture_files if case_id in ids else kept).update(files.values())
            for (manifest,) in self._db.execute("SELECT manifest FROM trees"):
                kept.update(json.loads(manifest).values())
            purged = sum(
                self._db.execute("DELETE FROM blobs WHERE digest = ?", (key,)).rowcount
                for key in fixture_files - kept
            )
            grants = self._db.execute(f"DELETE FROM grants WHERE case_id IN ({marks})",
                                      sorted(ids)).rowcount
            self._db.execute("DELETE FROM fixtures")
        return {"fixture_cases_removed": len(ids), "grants_revoked": grants,
                "captured_files_purged": purged, "attempt_workspaces": "removed after each run",
                "run_records": "kept: ids and digests only"}

    @property
    def model_calls(self) -> int:
        count = 0
        for (record,) in self._db.execute("SELECT record FROM attempts WHERE record IS NOT NULL"):
            count += len(json.loads(record)["model"])
        return count


def read_source(target_dir) -> dict[str, bytes]:
    """The target's files, each a single-linked regular file beneath the trusted
    target root.

    The root is the trust boundary: it is opened without following a link and must
    be a real directory (the directories above it are the operator's). Every path
    is walked from the root's descriptor, one component at a time, with O_NOFOLLOW:
    a symlinked file or a symlinked directory on the way is refused, not followed,
    and a swap during the walk can't redirect it. On the open descriptor the file
    must be regular with exactly one link: a hard link would make an allowlisted
    name another name for a file elsewhere (a case export, say). Anything else is
    SourceRefused.
    """
    try:
        root = os.open(target_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise SourceRefused(f"source: the target root is not a real directory ({exc.strerror})") from None
    try:
        files = {path: _read_beneath(root, path) for path in DATA_FILES}
        code = _open_beneath(root, "refunds", directory=True)
        try:
            for name in sorted(os.listdir(code)):
                if name.endswith(".py"):
                    files[f"refunds/{name}"] = _read_beneath(code, name)
        finally:
            os.close(code)
        return files
    finally:
        os.close(root)


def _open_beneath(root: int, path: str, *, directory=False) -> int:
    parts, fd = path.split("/"), root
    try:
        for i, part in enumerate(parts):
            last = i == len(parts) - 1
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (
                os.O_DIRECTORY if directory or not last else 0)
            try:
                child = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                raise SourceRefused(f"source: {path} is not a regular file beneath the target root "
                                    f"({exc.strerror})") from None
            if fd != root:
                os.close(fd)
            fd = child
        found = os.fstat(fd)
        if not (stat.S_ISDIR(found.st_mode) if directory else stat.S_ISREG(found.st_mode)):
            raise SourceRefused(f"source: {path} is not a regular file beneath the target root")
        if not directory and found.st_nlink != 1:
            raise SourceRefused(f"source: {path} is not a regular file beneath the target root "
                                f"(it has {found.st_nlink} links)")
        return fd
    except BaseException:
        if fd != root:
            os.close(fd)
        raise


def _read_beneath(root: int, path: str) -> bytes:
    fd = _open_beneath(root, path)
    with os.fdopen(fd, "rb") as f:
        return f.read()


def _reuse(request: dict) -> list[dict]:
    """Every tier runs full here: this plugin never demonstrates valid reuse."""
    tier = request.get("tier", "full")
    return [{"tier_requested": tier, "tier_run": "full",
             "decision": "no reuse: every attempt ran" if tier == "full" else REUSE_UNAVAILABLE}]


def attempt_lease(executor, timeout_s: int = ATTEMPT_TIMEOUT_S) -> timedelta:
    """How long a claim lasts: the request's timeout plus the executor's runner allowance."""
    return timedelta(seconds=timeout_s + getattr(executor, "runner_allowance_s", DEFAULT_RUNNER_ALLOWANCE_S))


def _run_key(operation_id, case_id, repeat) -> str:
    return f"{operation_id}/{case_id}/{repeat}"


def _require_key(key):
    if not isinstance(key, str) or not 0 < len(key) <= 128:
        raise PluginRefused("idempotency_key", "an idempotency key is required")


def _describe_error(exc: Exception) -> str:
    return type(exc).__name__ + (f" errno {exc.errno}" if getattr(exc, "errno", None) else "")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

