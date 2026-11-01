"""The refunds target's plugin: the only thing that reads its data or runs it.

The platform gets redacted views, ids and digests. Case values, model output
and captured files stay in the plugin's own store.

Versions of the target are trees: {path: blob digest} manifests, addressed by
their own digest (a "ref"). A tree holds everything that executes (the target's
code, the provider interface it imports, rules and prompt) as well as its data.
A candidate is a base tree with patches applied. Checks and attempts run from a
staged copy of the stored tree, never from files on the host, and a check is
bound to the tree, the runtime and the model route, so changing any of them
makes the check stale.
"""

import hashlib
import json
import logging
import secrets
import sqlite3
import sys
import tomllib
from contextlib import contextmanager
from datetime import timedelta
from pathlib import Path

from eitl.canonical import canonical_json, digest, digest_bytes
from eitl.execution import Executor, RunRequest
from eitl.identity import EXPERTS, IdentityAdapter, UnknownIdentity
from eitl.ids import new_id, timestamp, utc_now
from eitl.plugin import PROTOCOL_VERSION, PluginRefused
from eitl.schema import Profile

from .policy import PUBLIC_FIELDS, SENSITIVE_FIELDS, CaseError, validate_case

log = logging.getLogger("refunds.plugin")

EITL_PACKAGE = Path(__import__("eitl").__file__).resolve().parent
DATA_FILES = ("rules/refunds.toml", "prompts/classify.md", "cases/cases.jsonl",
              "expected/answer_key.jsonl", "config/eitl/profile.toml", "config/eitl/golden.toml")
# The one platform module the target's code imports, vendored into the tree.
VENDORED = {"vendor/eitl/__init__.py": "__init__.py", "vendor/eitl/providers.py": "providers.py"}
PATCH_KINDS = {"rules/": "rules", "prompts/": "prompt"}
MAX_PATCH_BYTES = 64 * 1024
MAX_REPEATS = 10
GRADED_FIELDS = ("decision", "reason_code")
GRADER_VERSION = "exact-match-1"

_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS blobs (digest TEXT PRIMARY KEY, data BLOB NOT NULL)",
    "CREATE TABLE IF NOT EXISTS trees (ref TEXT PRIMARY KEY, manifest TEXT NOT NULL)",
    "CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, kind TEXT NOT NULL, body TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS operations (
         id TEXT PRIMARY KEY, idempotency_key TEXT NOT NULL UNIQUE, request_digest TEXT NOT NULL,
         request TEXT NOT NULL, status TEXT NOT NULL, evidence_id TEXT, created_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS attempts (
         operation_id TEXT NOT NULL, case_id TEXT NOT NULL, repeat INTEGER NOT NULL,
         status TEXT NOT NULL, record TEXT, PRIMARY KEY (operation_id, case_id, repeat))""",
    """CREATE TABLE IF NOT EXISTS grants (
         token_hash TEXT PRIMARY KEY, person TEXT NOT NULL, case_id TEXT NOT NULL,
         expires_at TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS fixtures (
         case_id TEXT PRIMARY KEY, body TEXT NOT NULL, expected TEXT NOT NULL)""",
    # Terminal operations never restart, whatever the code above does.
    """CREATE TRIGGER IF NOT EXISTS terminal_operations_stay_terminal
         BEFORE UPDATE OF status ON operations
         WHEN OLD.status IN ('succeeded', 'failed', 'cancelled')
         BEGIN SELECT RAISE(ABORT, 'terminal operations never restart'); END""",
)


class RefundsPlugin:
    def __init__(
        self,
        target_dir,
        store_path,
        *,
        identities: IdentityAdapter,
        executor: Executor,
        provider: str = "fake-keyword",
        model: str = "fake-keyword-1",
        clock=utc_now,
        grant_ttl: timedelta = timedelta(minutes=15),
    ):
        self._identities = identities
        self._executor = executor
        self._provider = {"provider": provider, "model": model}
        self._clock = clock
        self._grant_ttl = grant_ttl
        self._db = sqlite3.connect(store_path, isolation_level=None, timeout=10,
                                   check_same_thread=False)
        for statement in _SCHEMA:
            self._db.execute(statement)
        target = Path(target_dir)
        files = {p: (target / p).read_bytes() for p in DATA_FILES}
        files |= {f"refunds/{f.name}": f.read_bytes() for f in sorted((target / "refunds").glob("*.py"))}
        files |= {path: (EITL_PACKAGE / name).read_bytes() for path, name in VENDORED.items()}
        self._source_ref = self._put_tree(files)
        raw_profile = tomllib.loads(self._file(self._source_ref, "config/eitl/profile.toml").decode())
        self._profile = Profile(raw_profile["name"], raw_profile["version"],
                                tuple(raw_profile["scope_dimensions"]),
                                tuple(raw_profile["patch_allowlist"]))
        self._invariants = tuple(raw_profile["invariants"])
        self._describe = {
            "profile": {**self._profile.ref,
                        "digest": digest_bytes(self._file(self._source_ref,
                                                          "config/eitl/profile.toml"))},
            "protocol_version": PROTOCOL_VERSION,
            "source_ref": self._source_ref,
            "capabilities": {"determinism": "unproven", "cached_tiers": [], "agentic": False},
            "executor": executor.describe(),
            "model": dict(self._provider),
        }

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
            key[entry["case_id"]] = {"rev_id": entry["rev_id"], "expected": entry["expected"]}
        for case_id, expected in self._db.execute("SELECT case_id, expected FROM fixtures"):
            key[case_id] = {"rev_id": f"fixture:{case_id}", "expected": json.loads(expected)}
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

    def check(self, patches: list[dict], *, base_ref: str) -> dict:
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
            "base_ref": base_ref,
            "patch_digests": patch_digests,
            "applies": not errors,
            "errors": errors,
            "footprint": {"files": sorted(files), "kinds": sorted(kinds)},
            "valid_tiers": ["full"],
        }
        if errors:
            body |= {"candidate_ref": None, "fast_tests": {}, "invariants": {}, "passed": False}
            return self._put_record("check", body)
        candidate = {p: self._blob(d) for p, d in base.items()} | files
        candidate_ref = self._put_tree(candidate)
        fast, results = self._run_check(candidate_ref)
        passed = all(fast.values()) and set(results) == set(self._invariants) and all(
            r["passed"] for r in results.values())
        body |= {"candidate_ref": candidate_ref, "fast_tests": fast, "invariants": results,
                 **self._execution(candidate_ref), "passed": passed}
        record = self._put_record("check", body)
        log.info("check %s passed=%s", record["id"], passed)
        return record

    def _execution(self, ref: str) -> dict:
        """Everything that decides behaviour: the tree, the runtime and the model route."""
        execution = {"tree": ref, "runtime": self._executor.describe(), "model": self._provider}
        return {"execution": execution, "execution_digest": digest(execution)}

    def _staged_code(self, ref: str) -> dict[str, bytes]:
        tree = self._tree(ref)
        return {path: self._blob(key) for path, key in tree.items()
                if path.startswith(("refunds/", "vendor/")) and path.endswith(".py")}

    def _run_check(self, ref: str):
        """Fast tests and invariants, run from the candidate's own code in the sandbox."""
        cases = [{k: c[k] for k in PUBLIC_FIELDS} for c in self._cases(ref).values()]
        record, files = self._executor.run(RunRequest(
            run_key=new_id("check"),
            command=(sys.executable, "-I", "inputs/refunds/check_main.py"),
            inputs=self._staged_code(ref) | {
                "rules.toml": self._file(ref, "rules/refunds.toml"),
                "prompt.md": self._file(ref, "prompts/classify.md"),
                "cases.json": canonical_json(cases),
            },
        ))
        if record.status != "succeeded" or "out/check.json" not in files:
            return {"check_ran": False}, {}
        result = json.loads(files["out/check.json"])
        return {"check_ran": True, **result["fast_tests"]}, result["invariants"]

    def _patch_problem(self, patch, base) -> str | None:
        if not isinstance(patch, dict) or set(patch) != {"kind", "path", "base_digest", "content"}:
            return "a patch has kind, path, base_digest and content"
        path = patch["path"]
        if not isinstance(path, str) or not self._profile.allows_path(path):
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
        if not isinstance(idempotency_key, str) or not 0 < len(idempotency_key) <= 128:
            raise PluginRefused("idempotency_key", "an idempotency key is required")
        if not isinstance(request, dict) or set(request) != {"kind", "check_evidence_id",
                                                             "case_ids", "repeats"}:
            raise PluginRefused("request", "request has kind, check_evidence_id, case_ids, repeats")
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
                "INSERT INTO attempts VALUES (?, ?, ?, 'pending', NULL)",
                [(operation_id, case_id, repeat)
                 for case_id in request["case_ids"] for repeat in range(request["repeats"])],
            )
        log.info("submitted %s", operation_id)
        return operation_id

    def _validate_run(self, request):
        if request["kind"] not in ("baseline", "dry_run"):
            raise PluginRefused("request", "kind is baseline or dry_run")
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

    def run_pending(self, limit: int | None = None) -> int:
        """Worker step: run up to `limit` attempts. Returns how many ran."""
        ran = 0
        while limit is None or ran < limit:
            row = self._db.execute(
                "SELECT id, status FROM operations WHERE status IN ('queued', 'running', 'cancelling') "
                "ORDER BY created_at, id LIMIT 1"
            ).fetchone()
            if not row:
                break
            operation_id, status = row
            if status == "cancelling":
                self._finish_cancel(operation_id)
                continue
            attempt = self._db.execute(
                "SELECT case_id, repeat, status FROM attempts WHERE operation_id = ? "
                "AND status IN ('pending', 'started') "
                "ORDER BY case_id, repeat LIMIT 1", (operation_id,),
            ).fetchone()
            if attempt is None:
                self._finish(operation_id)
                continue
            self._db.execute("UPDATE operations SET status = 'running' WHERE id = ? "
                             "AND status = 'queued'", (operation_id,))
            case_id, repeat, attempt_status = attempt
            if attempt_status == "started":
                # Handed to the executor earlier, but its result was never stored:
                # it may have run, so it is never run again.
                self._attempt_error(operation_id, case_id, repeat, "started; result unavailable")
                continue
            try:
                self._run_attempt(operation_id, case_id, repeat)
            except Exception as exc:
                # Infrastructure failure (a full disk, say): record it as a visible,
                # retryable failure so this operation ends and the queue moves on.
                # If that record can't be written either, the attempt stays
                # 'started' and the next worker pass records it as above.
                self._attempt_error(operation_id, case_id, repeat, _describe_error(exc))
            ran += 1
        return ran

    def _run_attempt(self, operation_id, case_id, repeat):
        request = json.loads(self._db.execute(
            "SELECT request FROM operations WHERE id = ?", (operation_id,)).fetchone()[0])
        check = self._record(request["check_evidence_id"], "check")
        ref = check["candidate_ref"]
        if self._execution(ref)["execution_digest"] != check["execution_digest"]:
            # Never run under a different runtime or model route than was checked.
            self._db.execute(
                "UPDATE attempts SET status = 'failed', record = ? WHERE operation_id = ? "
                "AND case_id = ? AND repeat = ?",
                (canonical_json({"case_id": case_id, "repeat": repeat, "status": "stale_check",
                                 "files": {}, "model": [], "counts_for_approval": False}).decode(),
                 operation_id, case_id, repeat))
            return
        case = self._cases(ref)[case_id]
        run = RunRequest(
            run_key=f"{operation_id}/{case_id}/{repeat}",
            command=(sys.executable, "-I", "inputs/refunds/attempt.py"),
            inputs=self._staged_code(ref) | {
                "case.json": canonical_json(case),
                "rules.toml": self._file(ref, "rules/refunds.toml"),
                "prompt.md": self._file(ref, "prompts/classify.md"),
                "run.json": canonical_json(self._provider),
            },
            labels={"operation": operation_id, "case": case_id, "repeat": str(repeat)},
        )
        # Durably mark the attempt started before it can run, so a lost result
        # is never mistaken for work that hasn't happened.
        self._db.execute("UPDATE attempts SET status = 'started' WHERE operation_id = ? "
                         "AND case_id = ? AND repeat = ? AND status = 'pending'",
                         (operation_id, case_id, repeat))
        record, files = self._executor.run(run)
        stored = {path: self._put_blob(data) for path, data in files.items()}
        run_record = self._put_record("run_record", record.as_dict())
        usage = json.loads(files.get("out/model_calls.json", b"[]"))
        attempt = {
            "case_id": case_id,
            "repeat": repeat,
            "status": record.status,
            "sandbox_id": record.sandbox_id,
            "substrate": record.substrate,
            "per_run_isolation": record.per_run_isolation,
            "run_record_id": run_record["id"],
            "output_digest": stored.get("out/decision.json"),
            "effects_digest": record.effects_digest,
            "files": stored,
            "model": [{k: u.get(k) for k in ("provider", "model", "transport", "route",
                                             "input_tokens", "output_tokens", "latency_ms")}
                      for u in usage],
            "counts_for_approval": record.status == "succeeded",
        }
        self._db.execute(
            "UPDATE attempts SET status = ?, record = ? WHERE operation_id = ? AND case_id = ? "
            "AND repeat = ?",
            (record.status, canonical_json(attempt).decode(), operation_id, case_id, repeat),
        )
        log.info("attempt %s %s", run.run_key, record.status)

    def _attempt_error(self, operation_id, case_id, repeat, error: str):
        record = {"case_id": case_id, "repeat": repeat, "status": "error", "error": error,
                  "retryable": True, "files": {}, "model": [], "counts_for_approval": False}
        self._db.execute(
            "UPDATE attempts SET status = 'error', record = ? WHERE operation_id = ? "
            "AND case_id = ? AND repeat = ? AND status IN ('pending', 'started')",
            (canonical_json(record).decode(), operation_id, case_id, repeat))
        log.warning("attempt %s/%s/%s failed: %s", operation_id, case_id, repeat, error)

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
            "attempts": attempts,
        })
        status = "succeeded" if all(a["status"] == "succeeded" for a in attempts) else "failed"
        with self._tx():
            self._db.execute("UPDATE operations SET status = ?, evidence_id = ? WHERE id = ? "
                             "AND status = 'running'", (status, evidence["id"], operation_id))
        log.info("operation %s %s", operation_id, status)

    def _finish_cancel(self, operation_id):
        with self._tx():
            self._db.execute("UPDATE attempts SET status = 'cancelled' WHERE operation_id = ? "
                             "AND status IN ('pending', 'started')", (operation_id,))
            self._db.execute("UPDATE operations SET status = 'cancelled' WHERE id = ? "
                             "AND status = 'cancelling'", (operation_id,))
        log.info("operation %s cancelled", operation_id)

    def _attempts(self, operation_id) -> list[dict]:
        out = []
        for case_id, repeat, status, record in self._db.execute(
            "SELECT case_id, repeat, status, record FROM attempts WHERE operation_id = ? "
            "ORDER BY case_id, repeat", (operation_id,),
        ):
            out.append(json.loads(record) if record else {
                "case_id": case_id, "repeat": repeat, "status": status,
                "counts_for_approval": False})
        return out

    def get_operation(self, operation_id: str) -> dict:
        row = self._db.execute(
            "SELECT status, evidence_id, request_digest FROM operations WHERE id = ?",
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
            "reuse": [{"tier": "full", "decision": "no reuse: every attempt ran"}],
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
                results.append({"case_id": attempt["case_id"], "repeat": attempt["repeat"],
                                "field": name, "result": outcome,
                                "rev_id": expected["rev_id"] if expected else None})
        record = self._put_record("grading", {
            "operation_id": operation_id,
            "evidence_id": evidence["id"],
            "answer_key_ref": ref,
            "answer_key_digest": digest({c: v["expected"] for c, v in sorted(key.items())}),
            "grader_version": GRADER_VERSION,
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

    def get_golden(self, ref: str) -> dict:
        golden = tomllib.loads(self._file(ref, "config/eitl/golden.toml").decode())
        return {"ref": ref, "version": golden["version"], "status": golden["status"],
                "cases": golden["cases"]}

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


def _describe_error(exc: Exception) -> str:
    return type(exc).__name__ + (f" errno {exc.errno}" if getattr(exc, "errno", None) else "")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

