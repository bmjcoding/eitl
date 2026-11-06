"""Authenticated closed plugin/source resource; durable bounded operator runner.

The trusted factory opens a fresh plugin/SQLite connection on the calling thread.
No live connection crosses a thread, and queue transactions end before runner/git
I/O. Running checks recovered after restart are read only, never re-dispatched.
"""

import fcntl
import os
import sqlite3
import threading
from contextlib import closing, contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from .. import golden
from ..canonical import digest
from ..git import GitError, RevertConflict
from ..plugin import PluginRefused
from ..remote import REFUSALS
from ..remote_contract import (KEY, MAX_ATTEMPTS, MAX_GRADE_ROWS, PAGE_ROWS, SCHEMA,
                              SOURCE_INPUTS, SOURCE_OUTPUTS, obj, request_id, validate)
from ..service_client import MAX_BYTES, ServiceError, json_bytes, json_value
from .auth import Unauthorized


class Resource:
    def __init__(self, *, plugin_factory, contract, queue_path, repository, repo,
                 plugin_auth, source_auth, actors, case_grants, source_actors,
                 source_refs, max_jobs=1024, coordinator_factory=None, coordinator_auth=None, coordinator_actors=()):
        self.plugin_factory, self.contract, self.queue_path = plugin_factory, contract, queue_path
        self.repository, self.repo = repository, repo
        self.plugin_auth, self.source_auth = plugin_auth, source_auth
        self.actors, self.case_grants, self.source_actors = frozenset(actors), case_grants, frozenset(source_actors)
        self.source_refs = frozenset(source_refs)  # exact configured main/release/PR refs, no wildcard repository
        if not 1 <= max_jobs <= 10000:
            raise ValueError("invalid operator admission")
        if (coordinator_factory is None) != (coordinator_auth is None):
            raise ValueError("coordinator requires explicit authentication and factory")
        self.coordinator_factory, self.coordinator_auth = coordinator_factory, coordinator_auth
        self.coordinator_actors = frozenset(coordinator_actors)
        self.max_jobs = max_jobs
        self._stop, self._threads = threading.Event(), []
        with self.db() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS checks (
                  key TEXT PRIMARY KEY, actor TEXT NOT NULL, digest TEXT NOT NULL, request BLOB NOT NULL,
                  state TEXT NOT NULL, code TEXT);
                CREATE TABLE IF NOT EXISTS submissions (
                  key TEXT PRIMARY KEY, actor TEXT NOT NULL, digest TEXT NOT NULL, request BLOB NOT NULL,
                  operation TEXT UNIQUE);
                CREATE TABLE IF NOT EXISTS moves (
                  key TEXT PRIMARY KEY, actor TEXT NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS source_paths (
                  path TEXT NOT NULL, blob TEXT NOT NULL, PRIMARY KEY(path, blob));
                CREATE TABLE IF NOT EXISTS source_state (initialized INTEGER PRIMARY KEY CHECK(initialized=1));
            """)
            initialized = db.execute("SELECT 1 FROM source_state").fetchone()
        # Only configured operator-owned refs seed trust. Reading arbitrary object
        # metadata over RPC never grants a blob authority at a different path.
        heads = [head for ref in sorted(self.source_refs) if (head := repo.ref(ref))] if not initialized else []
        if heads:
            commits = repo.git("rev-list", "--max-count=1025", *heads).splitlines()
            if len(commits) > 1024:
                raise ValueError("source bootstrap exceeds retained history bound")
            for commit in commits:
                self._remember_source(repo.files(commit))
        if not initialized:
            with self.db() as db:
                db.execute("INSERT OR IGNORE INTO source_state VALUES (1)")

    @contextmanager
    def db(self):
        db = sqlite3.connect(self.queue_path, timeout=2, isolation_level=None)
        try:
            yield db
        finally:
            db.close()

    @staticmethod
    def _tx(db):
        @contextmanager
        def transaction():
            db.execute("BEGIN IMMEDIATE")
            try:
                yield
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        return transaction()

    def _cases(self, actor, cases, claims):
        grant = self.case_grants.get(actor, frozenset())
        if any(c not in grant or ("cases" in claims and c not in claims["cases"]) for c in cases):
            raise PluginRefused("grant", "refused")

    def _remember_source(self, files):
        validate(files, SOURCE_OUTPUTS["files"])
        with self.db() as db, self._tx(db):
            db.executemany("INSERT OR IGNORE INTO source_paths VALUES (?,?)", files.items())

    def _authorize_source(self, files):
        validate(files, SOURCE_OUTPUTS["files"])
        with self.db() as db:
            if any(not db.execute("SELECT 1 FROM source_paths WHERE path=? AND blob=?", (path, blob)).fetchone()
                   for path, blob in files.items()):
                raise PluginRefused("grant", "refused")

    def dispatch(self, path, authorization, document):
        if path.startswith("/coordinator/v1/"):
            return self._coordinator(path.removeprefix("/coordinator/v1/"), authorization, document)
        source = path.startswith("/source/v1/")
        prefix = "/source/v1/" if source else "/v1/"
        if not path.startswith(prefix):
            raise ServiceError("protocol")
        op = path[len(prefix):]
        inputs = SOURCE_INPUTS if source else self.contract.inputs()
        if op not in inputs:
            raise ServiceError("protocol")
        claims = (self.source_auth if source else self.plugin_auth).verify(authorization)
        fields = {"schema": ("enum", (SCHEMA,)), "actor": KEY, "request_id": KEY} | inputs[op][1]
        if source:
            fields["repository"] = KEY
        validate(document, obj(fields, inputs[op][2]))
        actor, rid = document["actor"], document["request_id"]
        args = {k: v for k, v in document.items() if k not in {"schema", "actor", "request_id"}}
        name = "source." + op if source else op
        if rid != request_id(name, actor, args):
            raise ServiceError("protocol")
        if actor not in self.actors or ("actors" in claims and actor not in claims["actors"]):
            raise PluginRefused("role", "refused")
        result = self._source(op, actor, args) if source else self._plugin(op, actor, args, claims)
        if op == "get_operation" and not source:
            # Failures are facts/codes, never arbitrary target exception text.
            for attempt in result["attempts"]:
                if result["status"] in {"cancelling", "cancelled"}:
                    attempt["counts_for_approval"] = False
                if "error" in attempt:
                    attempt["error"] = "unavailable"
        validate(result, SOURCE_OUTPUTS[op] if source else self.contract.outputs()[op])
        return {"schema": SCHEMA, "operation": name, "request_id": rid, "result": result}

    def _coordinator(self, op, authorization, document):
        from ..runtime.coordinator import INPUTS, OUTPUTS
        from ..deploy import CoordinatorRefused
        if self.coordinator_factory is None or op not in INPUTS:
            raise ServiceError("protocol")
        claims = self.coordinator_auth.verify(authorization)
        validate(document, obj({"schema": ("enum", (SCHEMA,)), "actor": KEY, "request_id": KEY} | INPUTS[op][1]))
        actor, rid = document["actor"], document["request_id"]
        a = {k: v for k, v in document.items() if k not in {"schema", "actor", "request_id"}}
        if (actor not in self.coordinator_actors or ("actors" in claims and actor not in claims["actors"])
                or rid != request_id("coordinator." + op, actor, a)
                or (a.get("profile", a.get("request", {}).get("profile", self.contract.profile)) != self.contract.profile)):
            raise PluginRefused("grant", "refused")
        with closing(self.coordinator_factory()) as coordinator:
            try:
                if op == "active":
                    result = coordinator.active(a["profile"])
                elif op == "receipt":
                    result = coordinator.receipt(a["command"], profile=self.contract.profile)
                else:
                    result = coordinator.deploy(a["command"], a["request"])
            except CoordinatorRefused:
                raise PluginRefused("refused", "refused") from None
        validate(result, OUTPUTS[op])
        return {"schema": SCHEMA, "operation": "coordinator." + op, "request_id": rid, "result": result}

    def _plugin(self, op, actor, a, claims):
        cases = ([a["case_id"]] if "case_id" in a else
                 a["request"]["case_ids"] if op == "submit_run" else
                 [r["case_id"] for r in a["manifest"]["regressions"]] if "manifest" in a else [])
        self._cases(actor, cases, claims)
        with closing(self.plugin_factory()) as p:
            for c in cases:
                p.get_case(c, actor=actor)  # target profile/identity authorization, not just service ACL
            if op == "describe":
                return p.describe()
            if op == "get_case":
                return self._page(p.get_case(a["case_id"], actor=actor), "grades", a.get("cursor", 0))
            if op == "grant_full_case":
                return p.grant_full_case(a["case_id"], actor=actor)
            if op == "get_full_case":
                return p.get_full_case(a["case_id"], actor=actor, token=a["token"])
            if op in {"check", "check_status"}:
                return self._check(op, actor, a, p)
            if op == "read_check":
                self._check_owner(actor, a)
                return p.read_check(**a, budget_s=0)  # never runner/recovery I/O or dispatch
            if op == "submit_run":
                return self._submit(actor, a, p)
            if op in {"get_operation", "get_model_usage", "cancel", "grade"}:
                with self.db() as db:
                    row = db.execute("SELECT actor,request FROM submissions WHERE operation=?", (a["operation_id"],)).fetchone()
                if not row or row[0] != actor:
                    raise PluginRefused("grant", "refused")
                self._cases(actor, json_value(row[1])["case_ids"], claims)
                if op == "get_operation":
                    return self._page(p.get_operation(a["operation_id"]), "attempts", a.get("cursor", 0),
                                      project=self._usage_ref)
                if op == "get_model_usage":
                    attempts = p.get_operation(a["operation_id"])["attempts"]
                    found = next((r for r in attempts if (r["case_id"], r["repeat"]) ==
                                  (a["case_id"], a["repeat"])), None)
                    if found is None or "model" not in found:
                        raise PluginRefused("unknown_record", "refused")
                    result = {"operation_id": a["operation_id"], "case_id": a["case_id"],
                        "repeat": a["repeat"], "model_digest": digest(found["model"]), "records": found["model"]}
                    return self._page(result, "records", a.get("cursor", 0))
                if op == "cancel":
                    status = p.cancel(a["operation_id"])
                    return {"id": status["id"], "status": status["status"]}
                grading = p.grade(a["operation_id"], answer_key_ref=a["answer_key_ref"])
                return self._page(grading, "results", a.get("cursor", 0))
            if op == "get_golden":
                result = p.get_golden(a["ref"])
                self._cases(actor, [c["case_id"] for c in result["cases"]], claims)
                return result
            if op == "get_artifacts":
                return p.get_artifacts(a["ref"], actor=actor)
            if op == "expected_revision":
                return p.expected_revision(**a)
            if op == "materialise_revision":
                return p.materialise_revision(a["manifest"], a["value"], answer_key_ref=a["answer_key_ref"], signatures=a["signatures"])
            if op == "restore_revision":
                return p.restore_revision(**a)
            if op in {"import_tree", "export_tree"}:
                if a["repository"] != self.repository or actor not in self.source_actors:
                    raise PluginRefused("grant", "refused")
                if op == "import_tree":
                    self._authorize_source(self.repo.files(a["commit"]))
                    return p.import_tree(self.repo, a["commit"])
                tree = p.export_tree(a["ref"], self.repo)
                self._remember_source(self.repo.files(tree))
                return tree
        raise ServiceError("protocol")

    @staticmethod
    def _usage_ref(attempt):
        if "model" not in attempt or len(attempt["model"]) <= 16:
            return attempt
        result = {k: v for k, v in attempt.items() if k != "model"}
        return result | {"model_count": len(attempt["model"]), "model_digest": digest(attempt["model"])}

    @staticmethod
    def _page(result, key, cursor, *, project=None):
        rows = result[key]
        if cursor > len(rows):
            raise ServiceError("protocol")
        end = min(len(rows), cursor + PAGE_ROWS)
        selected = [project(r) if project else r for r in rows[cursor:end]]
        while True:
            page = result | {key: selected, "offset": cursor, "total": len(rows),
                "next_cursor": end if end < len(rows) else None}
            if len(json_bytes(page)) <= MAX_BYTES - 2048:  # reserve envelope overhead
                return page
            if end <= cursor + 1:
                raise ServiceError("protocol")
            end = cursor + (end - cursor) // 2
            selected = selected[:end - cursor]

    def _check_owner(self, actor, a):
        with self.db() as db:
            row = db.execute("SELECT actor,digest,state,code FROM checks WHERE key=?", (a["idempotency_key"],)).fetchone()
        if row and (row[0] != actor or row[1] != a["request_digest"]):
            raise PluginRefused("idempotency_key_reused", "refused")
        return row

    def _check(self, op, actor, a, p):
        key = a["idempotency_key"]
        rd = digest({"patches": a["patches"], "base_ref": a["base_ref"]}) if op == "check" else a["request_digest"]
        if op == "check":
            with self.db() as db, self._tx(db):
                row = db.execute("SELECT actor,digest FROM checks WHERE key=?", (key,)).fetchone()
                if row and row != (actor, rd):
                    raise PluginRefused("idempotency_key_reused", "refused")
                if not row:
                    if db.execute("SELECT count(*) FROM checks").fetchone()[0] >= self.max_jobs:
                        raise ServiceError("admission")
                    db.execute("INSERT INTO checks VALUES (?,?,?,?,?,NULL)",
                               (key, actor, rd, json_bytes({"patches": a["patches"], "base_ref": a["base_ref"]}), "queued"))
        row = self._check_owner(actor, {"idempotency_key": key, "request_digest": rd})
        if not row:
            return {"state": "unknown", "check": None}
        if row[2] == "refused":
            raise PluginRefused(row[3], "refused")
        try:
            check = p.read_check(idempotency_key=key, request_digest=rd, budget_s=0)
        except PluginRefused as exc:
            if exc.code != "unknown_result":
                raise
            return {"state": row[2] if row[2] in {"queued", "running"} else "unknown", "check": None}
        return {"state": "complete", "check": check}

    def _submit(self, actor, a, p):
        key, rd = a["idempotency_key"], digest(a["request"])
        with self.db() as db, self._tx(db):
            row = db.execute("SELECT actor,digest,operation FROM submissions WHERE key=?", (key,)).fetchone()
            if row and row[:2] != (actor, rd):
                raise PluginRefused("idempotency_key_reused", "refused")
            if row and row[2]:
                return row[2]
            if not row:
                request = a["request"]
                attempts = len(request["case_ids"]) * request["repeats"]
                if (not request["case_ids"] or len(set(request["case_ids"])) != len(request["case_ids"])
                        or not 1 <= attempts <= MAX_ATTEMPTS
                        or attempts * len(self.contract.graded) > MAX_GRADE_ROWS):
                    raise PluginRefused("request", "refused")
                if db.execute("SELECT count(*) FROM submissions").fetchone()[0] >= self.max_jobs:
                    raise ServiceError("admission")
                db.execute("INSERT INTO submissions VALUES (?,?,?,?,NULL)", (key, actor, rd, json_bytes(a["request"])))
        operation = p.submit_run(a["request"], idempotency_key=key)
        with self.db() as db:
            db.execute("UPDATE submissions SET operation=? WHERE key=?", (operation, key))
        return operation

    @contextmanager
    def _move_lock(self):
        fd = os.open(self.repo.path / "eitl-move.lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            # finite admission; never tie up HTTP workers waiting behind git
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ServiceError("admission") from None
            yield fd
        finally:
            os.close(fd)

    def _source(self, op, actor, a):
        if a.pop("repository") != self.repository or actor not in self.source_actors:
            raise PluginRefused("grant", "refused")
        ref = a.get("ref", a.get("name"))
        if ref is not None and ref not in self.source_refs:
            raise PluginRefused("grant", "refused")
        repo = self.repo
        try:
            if op == "ref":
                return repo.ref(a["name"])
            if op == "files":
                return repo.files(a["treeish"])
            if op == "tree_id":
                return repo.tree_id(a["commit"])
            if op == "blob":
                blob = repo.blob(golden.render(a["membership"]).encode())
                self._remember_source({"config/eitl/golden.toml": blob})
                return blob
            if op == "tree":
                if any(p.startswith("/") or any(x in {".", "..", ""} for x in p.split("/")) for p in a["files"]):
                    raise PluginRefused("request", "refused")
                self._authorize_source(a["files"])
                return repo.tree(a["files"])
            if op == "commit":
                self._authorize_source(repo.files(a["tree"]))
                return repo.commit(**a)
            if op == "parent":
                return repo.parent(a["commit"])
            if op == "message":
                return repo.message(a["commit"])
            if op == "undo":
                for blob in (a["before"], a["mine"], a["now"]):
                    if blob is not None:
                        self._authorize_source({a["path"]: blob})
                blob = repo.undo(**a)
                if blob is not None:
                    self._remember_source({a["path"]: blob})
                return blob
            if op == "read_move":
                return {"ref": a["ref"], "new": a["new"]} if repo.logged(a["ref"], a["key"]) == a["new"] else None
            if op == "move":
                rd = digest(a)
                self._authorize_source(repo.files(a["new"]))
                with self._move_lock() as fd:
                    with self.db() as db, self._tx(db):
                        row = db.execute("SELECT actor,digest,state FROM moves WHERE key=?", (a["key"],)).fetchone()
                        if row and row[:2] != (actor, rd):
                            raise PluginRefused("idempotency_key_reused", "refused")
                        if row:
                            if repo.logged(a["ref"], a["key"]) == a["new"]:
                                return {"ref": a["ref"], "new": a["new"]}
                            raise ServiceError()  # absent cannot dispatch a second time
                        if db.execute("SELECT count(*) FROM moves").fetchone()[0] >= self.max_jobs:
                            raise ServiceError("admission")
                        db.execute("INSERT INTO moves VALUES (?,?,?,?)", (a["key"], actor, rd, "started"))
                    # original key, local operator lock inherited by git, no DB tx
                    repo.update(a["ref"], a["new"], a["old"], a["key"], hold_fd=fd)
                    with self.db() as db:
                        db.execute("UPDATE moves SET state='complete' WHERE key=?", (a["key"],))
                    return {"ref": a["ref"], "new": a["new"]}
        except GitError:
            raise PluginRefused("refused", "refused") from None
        except RevertConflict:
            raise PluginRefused("refused", "refused") from None
        raise ServiceError("protocol")

    def start(self, *, tick_s=0.1, recovery_s=60):
        if self._threads:
            raise ValueError("runner already started")
        with self.db() as db:
            db.execute("UPDATE checks SET state='unknown' WHERE state='running'")
        def checks():
            while not self._stop.is_set():
                with self.db() as db, self._tx(db):
                    row = db.execute("SELECT key,request FROM checks WHERE state='queued' ORDER BY rowid LIMIT 1").fetchone()
                    if row:
                        db.execute("UPDATE checks SET state='running' WHERE key=?", (row[0],))
                if row:
                    state, code = "complete", None
                    try:
                        with closing(self.plugin_factory()) as p:
                            a = json_value(row[1])
                            p.check(a["patches"], base_ref=a["base_ref"], idempotency_key=row[0])
                    except PluginRefused as exc:
                        state, code = ("refused", exc.code) if exc.code in REFUSALS else ("unknown", None)
                    except Exception:
                        state = "unknown"
                    with self.db() as db:
                        db.execute("UPDATE checks SET state=?,code=? WHERE key=?", (state, code, row[0]))
                self._stop.wait(tick_s)
        def attempts():
            while not self._stop.is_set():
                try:
                    with closing(self.plugin_factory()) as p:
                        p.run_pending(limit=1)
                except Exception:
                    pass  # no target exception text in service output
                self._stop.wait(tick_s)
        def recovery():
            while not self._stop.is_set():
                try:
                    with closing(self.plugin_factory()) as p:
                        with self.db() as db:
                            operations = tuple(r[0] for r in db.execute(
                                "SELECT operation FROM submissions WHERE operation IS NOT NULL"))
                            keys = tuple(r[0] for r in db.execute("SELECT key FROM checks WHERE state!='refused'"))
                        p.recover_receipts(*operations, check_keys=keys, limit=8, budget_s=30)
                except Exception:
                    pass
                self._stop.wait(recovery_s)
        for task in (checks, attempts, recovery):
            t = threading.Thread(target=task, daemon=True)
            self._threads.append(t)
            t.start()

    def stop(self):
        self._stop.set()
        for t in self._threads:
            t.join(timeout=1)


class ResourceServer(ThreadingMixIn, HTTPServer):
    """Finite accepted sockets/threads; TLS handshake and request trickles share a
    finite socket-owner watchdog. Connections close after exactly one request."""
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, address, *, resource, tls, authority, concurrency=4, request_s=10):
        if not 1 <= concurrency <= 32 or not 0 < request_s <= 120:
            raise ValueError("invalid resource bounds")
        self.resource, self.tls, self.authority, self.request_s = resource, tls, authority, request_s
        self._slots = threading.BoundedSemaphore(concurrency)
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            request.close()
            raise

    def process_request_thread(self, request, client_address):
        # One timer per admitted socket, bounded by concurrency (no unbounded pool).
        # Closing the FD alone needn't interrupt a blocked read on all systems.
        def abort():
            try:
                request.shutdown(2)
            except OSError:
                pass
        timer = threading.Timer(self.request_s, abort)
        timer.daemon = True
        timer.start()
        try:
            request.settimeout(self.request_s)
            secure = self.tls.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
            request = secure
            secure.do_handshake()
            self.finish_request(secure, client_address)
        except Exception:
            pass
        finally:
            timer.cancel()
            request.close()
            self._slots.release()

    def handle_error(self, request, client_address):
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_error(self, *args, **kwargs):
        self.answer(400, {"code": "request"})

    def answer(self, status, body):
        raw = json_bytes(body)
        if len(raw) > MAX_BYTES:
            status, raw = 503, b'{"code":"unavailable"}'
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection = True

    def parse_request(self):
        if not super().parse_request():
            return False
        try:
            target = self.raw_requestline.split()[1].decode("ascii")
        except (IndexError, UnicodeError):
            self.send_error(400)
            return False
        if target != self.path or not target.startswith("/") or target.startswith("//"):
            self.send_error(400)
            return False
        return True

    def do_POST(self):
        d = None
        try:
            if (self.headers.get("Host") != self.server.authority
                    or any(len(self.headers.get_all(k)) != 1 for k in self.headers)
                    or self.headers.get("Content-Type", "").lower() != "application/json"
                    or self.headers.get("Transfer-Encoding") or "?" in self.path):
                raise ServiceError("protocol")
            length = self.headers.get("Content-Length", "")
            if not length.isascii() or not length.isdecimal() or len(length) > 7 or not 0 < int(length) <= MAX_BYTES:
                raise ServiceError("protocol")
            raw = self.rfile.read(int(length))
            # Bounded request consumption permits a clean TLS error response;
            # authenticate before JSON interpretation, plugin/store access or invoke.
            source = self.path.startswith("/source/v1/")
            authority = (self.server.resource.coordinator_auth if self.path.startswith("/coordinator/v1/") else
                         self.server.resource.source_auth if source else self.server.resource.plugin_auth)
            if authority is None:
                raise Unauthorized()
            authority.verify(self.headers.get("Authorization"))
            d = json_value(raw)
            result = self.server.resource.dispatch(self.path, self.headers.get("Authorization"), d)
            self.answer(200, result)
        except Unauthorized:
            self.answer(401, {"code": "unauthorized"})
        except PluginRefused as exc:
            code = exc.code if exc.code in REFUSALS | {"unknown_result"} else "refused"
            name = self.path.removeprefix("/source/v1/").removeprefix("/v1/")
            name = ("coordinator." + self.path.removeprefix("/coordinator/v1/")
                    if self.path.startswith("/coordinator/v1/") else
                    "source." + name if self.path.startswith("/source/v1/") else name)
            # d has already passed closed schema/request-id validation before invoke.
            if isinstance(d, dict) and isinstance(d.get("request_id"), str) and len(d["request_id"]) <= 256:
                self.answer(409, {"schema": SCHEMA, "operation": name, "request_id": d["request_id"], "code": code})
            else:
                self.answer(403, {"code": "refused"})
        except Exception:
            self.answer(503, {"code": "unavailable"})
