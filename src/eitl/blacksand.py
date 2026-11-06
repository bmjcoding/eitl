"""Attempts on the Blacksand Kubernetes substrate (design §5, D9).

BlacksandExecutor runs each attempt as one `blacksand k8s run --agent command`
call from the operator-side runner: a process outside the cluster with the
operator's kubeconfig, never EITL's own Pod. The argv goes over as one JSON
list (never parsed by a shell), the inputs as files mounted read-only at
inputs/, the image by digest, and the run key as `--key`, which makes the run's
output directory under the receipts root its durable receipt.

The whole EITL request is bound into that receipt. One reserved input,
inputs/eitl_request.json, carries the canonical request (key, command, input
digests, image as asked and as run, timeout, labels, egress), so the
substrate's own request digest covers it. The same key with any other request
(labels, timeout or image identity included) is refused by the substrate, and
nothing about a past run is ever rebuilt from today's request.

What a receipt means here:

- A record is a terminal outcome only if it is consistent and the run is
  provably quiescent. It must match the immutable claim.json (key, run id,
  request digest, deadline) and the request (argv, input and manifest digests,
  image, the request's allowlist). It must be internally consistent (the
  command adapter, no model route, the resolved image is the pinned one, frozen
  with nothing left running, complete evidence if it says complete). And its
  cleanup must be `verified-absent`, with nothing remaining and nothing foreign.
  Anything less raises RunUnknown. A failed record whose objects may still
  exist is not a failure: its command may still act.
- A claim with no record is unknown (RunUnknown), never relaunched.
- A changed request under a used key is refused (RequestChanged).
- If the CLI's answer can't be read, the outcome is unknown. A record file
  found on disk is not taken in its place.

status() reports facts only: the receipt's state and, for a claimed run, its
run id, deadline and the objects a census found. It deliberately never says
that the run's authority has ended. The runner can't fence its own earlier
CLI process. A `blacksand k8s run` paused after its durable claim (stopped,
swapped out, on a suspended laptop) can resume after its deadline on the
runner's clock, and only then create its proxy and Sandbox. A census taken
during the pause is empty and proves nothing. Neither does the runner's clock,
which isn't the cluster's. "Not performed" needs a fence the substrate doesn't
have yet; until then a claimed attempt stays unknown (design §11 R2).

Egress, per key. The allowlist is part of each RunRequest (allow,
allow_private), never this executor's configuration, so whether a key's run had
any way out of its sandbox is a fact about the request its claim binds.
status() returns the claim's request digest; substrate_request_digest()
computes, without I/O, the digest the substrate gives this exact request
(manifest included), and request_egress() says whether that request grants any
egress ("none": no allowlist, no model route). A caller may treat an unknown
attempt as unable to affect anything outside only when it holds the request it
recorded before dispatch, the claim's digest equals that request's substrate
digest, and the request's egress is "none". No claim.json, an unreadable root
or any mismatch keeps it blocking.

per_run_isolation is True only when the record shows the gVisor runtime class,
gVisor's own kernel message, and the node's egress floor in effect. A returned
record's sandbox dict also carries `egress` ("none" or "allowlist"), read off
its own validated policy.
"""

import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from .canonical import canonical_json, digest, digest_bytes
from .execution import ExecutionError, RunRecord, RunRequest
from .ids import timestamp

RUN_SCHEMA = "blacksand.run/1"
CLAIM_SCHEMA = "blacksand.claim/1"
RECEIPT_SCHEMA = "blacksand.receipt/1"
ERROR_SCHEMA = "blacksand.error/1"
# The RuntimeClass (and containerd handler) Blacksand's Kubernetes substrate gives sandboxes: runsc.
SANDBOX_RUNTIME = "blacksand-sandbox"
# The reserved input that binds the whole EITL request into the substrate's claim.
REQUEST_INPUT = "eitl_request.json"
# The attempt runtime by default: python:3.14-slim-trixie (Python 3.14.10), the
# official image's multi-platform index. Checked from the registry on 2026-11-01:
# the index's own sha256 is this digest; its linux/amd64 and linux/arm64 manifests'
# layers hold /usr/local/bin/python3 (-> python3.14), /usr/bin/sh (dash), cat
# (coreutils 9.7) and GNU tar 1.35, all Essential packages of Debian 13. The
# substrate's steps need sh, cat and GNU tar in the attempt's image.
RUNTIME_IMAGE = ("docker.io/library/python@sha256:"
                 "cd89c30eda26ee911a4611b18680086e0ea42e6f5f8cbe653d07fa7958c9cec8")
# The interpreter inside RUNTIME_IMAGE, by absolute path (no PATH lookup).
RUNTIME_PYTHON = ("/usr/local/bin/python3",)
# The substrate's proxy image (its default at Blacksand ff76485), passed explicitly
# so every part of the substrate's request digest is this executor's own.
PROXY_IMAGE = ("docker.io/library/node@sha256:"
               "8a32c8cf649a49915a66e81e7a609223c708d0adabf288ee3f4077d765542f85")
# Parts of the substrate's request digest no option of ours sets (run.ts requestDigest).
SUBSTRATE_MODEL_REQUESTS = 2000  # DEFAULT_LIMITS.requests_total, the --max-model-requests default
SUBSTRATE_SLACK_S = 300
# The only names the runner gets from the caller's environment: how to find
# node, kubectl and the cluster. Provider keys, tokens and the rest stay out.
ENV_NAMES = ("PATH", "HOME", "KUBECONFIG", "BLACKSAND_KUBECTL", "LIMA_HOME")
# The runner's own steps around the command (preflight, image pull, export,
# teardown) take time beyond the attempt's limit.
RUNNER_MARGIN_S = 1800
# After the margin the runner gets SIGTERM (its cancel), and this long to tear down.
TERMINATE_GRACE_S = 300
# How long `k8s status` may take by default, all included.
STATUS_TIMEOUT_S = 600
# A read (status, or the replay of a completed key) is cancelled with a short
# grace: it has no teardown to finish. After SIGKILL, the wait for its pipes to
# close is bounded too (a child it left may still hold them).
READ_GRACE_S, KILL_WAIT_S = 2.0, 2.0
# The substrate's admission limits (substrates/kubernetes/src/run.ts checkSpec), checked here first so a
# request it would refuse never reaches it.
MIN_TIMEOUT_S, MAX_TIMEOUT_S = 10, 24 * 3600
MAX_ARGV_BYTES = 64 * 1024
MAX_INPUT_BYTES = 768 * 1024
MAX_INPUT_FILES = 1000
_SEGMENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+-]*$")

_PINNED = re.compile(r"^[a-z0-9][a-z0-9._/:-]*@sha256:[0-9a-f]{64}$")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class RunUnknown(ExecutionError):
    """The run may have acted and there's no consistent, quiescent outcome: never relaunched."""


class RequestChanged(ExecutionError):
    """The key was used for a different request: a changed request needs a new key."""


@dataclass(frozen=True)
class BlacksandRunRecord(RunRecord):
    # What the substrate observed: the sandbox, its Pod and node, the image as
    # resolved, the effective network policy, egress (none or allowlist), cleanup.
    sandbox: dict = field(default_factory=dict)


@dataclass(frozen=True)
class ReceiptStatus:
    """Facts about a key's receipt. Never a finding that the run's authority ended."""
    run_key: str
    state: str  # completed | claimed | unclaimed
    run_id: str | None = None  # a claimed run's, from its claim
    deadline: str | None = None  # a claimed run's, on the runner's clock
    objects: tuple[str, ...] | None = None  # what a census found of it; None: no answer
    foreign: tuple[str, ...] | None = None  # objects wearing its label it didn't create
    # The claim's request digest (any state with a readable claim.json; else None):
    # compare it with substrate_request_digest() of the request recorded before dispatch.
    request_sha256: str | None = None


class BlacksandExecutor:
    substrate = "blacksand-k8s"
    version = "0.3"
    # The longest run() takes beyond the request's timeout: the runner's margin,
    # then its SIGTERM teardown. A caller's claim on an attempt lasts at least this.
    runner_allowance_s = RUNNER_MARGIN_S + TERMINATE_GRACE_S

    def __init__(self, blacksand: Sequence[str], receipts: str | os.PathLike, image: str = RUNTIME_IMAGE, *,
                 proxy_image: str = PROXY_IMAGE, env: Mapping[str, str] | None = None):
        """`blacksand`: the CLI as an argv prefix (["./blacksand"]). `receipts`: the
        root `blacksand k8s setup --receipts` provisioned on this runner. `image`:
        the attempt runtime, pinned by digest, unless a request names its own.
        Egress comes with each request (RunRequest.allow, .allow_private)."""
        if not blacksand or not all(isinstance(a, str) and a for a in blacksand):
            raise ValueError("blacksand is an argv prefix of one or more strings")
        _pinned(image)
        _pinned(proxy_image)
        self._proxy_image = proxy_image
        self._blacksand = list(blacksand)
        self._receipts = os.path.realpath(receipts)
        self._image = image
        source = os.environ if env is None else env
        self._env = {name: source[name] for name in ENV_NAMES if name in source} | {"LC_ALL": "C.UTF-8"}

    def describe(self) -> dict:
        return {
            "substrate": self.substrate,
            "adapter_version": self.version,
            # Claimed by the substrate; each run's record must show it (see _isolated).
            "per_run_isolation": True,
            # Each request's own exact allowlist through the proxy (none if empty).
            "network_policy": "proxy allowlist per request; no model route",
            "runtime": self._image,
            "proxy_image": self._proxy_image,
        }

    def launched(self, run_key: str) -> bool:
        """Whether the key is claimed: then the run may have acted. When the
        receipts root can't be read, the answer is yes (absence isn't proof)."""
        try:
            name = _key_digest(run_key)
        except ExecutionError:
            return False  # refused before any launch: no receipt can have this name
        try:
            os.lstat(os.path.join(self._receipts, "READY"))
        except OSError:
            return True  # a root it can't read can't show the key unclaimed
        try:
            os.lstat(os.path.join(self._receipts, name))
        except FileNotFoundError:
            return False
        except OSError:
            return True
        return True

    def run(self, request: RunRequest, *, budget_s: float | None = None) -> tuple[RunRecord, dict[str, bytes]]:
        """Dispatch under the request's key. A budget bounds the call but does
        not prohibit dispatch. Receipt recovery must use read_receipt."""
        return self._run(request, budget_s=budget_s, replay_only=False)

    def read_receipt(self, request: RunRequest, *, budget_s: float,
                     binding: dict | None = None) -> tuple[RunRecord, dict[str, bytes]]:
        """Bounded, explicitly non-dispatching lookup. Never falls back to run,
        including with an older CLI that rejects --replay-only. Rebuild the
        original executor's immutable image settings, never today's defaults."""
        reader = self
        if binding is not None and binding != self.describe():
            if binding.get("substrate") != self.substrate or binding.get("adapter_version") != self.version:
                raise RunUnknown("the recorded executor binding is unsupported")
            reader = BlacksandExecutor(self._blacksand, self._receipts, binding["runtime"],
                                       proxy_image=binding["proxy_image"], env=self._env)
        return reader._run(request, budget_s=budget_s, replay_only=True)

    def _run(self, request, *, budget_s, replay_only):
        image, inputs, argv_json = self._admitted(request)
        with tempfile.TemporaryDirectory(prefix="eitl-blacksand-") as stage:
            cli = self.run_args(request, stage)
            if replay_only:
                cli.append("--replay-only")
            cwd = os.path.join(stage, "cwd")  # the runner starts in an empty directory
            os.mkdir(cwd)
            if budget_s is None:  # a dispatch: the runner's margin, then SIGTERM and its teardown
                exit_code, stdout = self._call([*self._blacksand, *cli], cwd, request.timeout_s + RUNNER_MARGIN_S)
            else:
                exit_code, stdout = self._call([*self._blacksand, *cli], cwd, *_read_waits(budget_s))
        answer = _json(stdout)
        error = answer.get("error") if answer.get("schema") == ERROR_SCHEMA else None
        refused = error.get("code") if isinstance(error, dict) else None
        if refused == "request-changed":
            raise RequestChanged("this run key was used for a different request")
        if answer.get("schema") == RUN_SCHEMA:
            return self._from_receipt(request, image, argv_json, inputs, answer)
        if replay_only:
            raise RunUnknown("no matching readable receipt; execution remains unknown")
        if self.launched(request.run_key):
            raise RunUnknown("the run key is claimed, or its receipt can't be read, and there is "
                             "no readable record: its outcome is unknown")
        raise ExecutionError(f"blacksand did not start the run (exit {exit_code}, {refused or 'no answer'})")

    def run_args(self, request: RunRequest, stage: str) -> list[str]:
        """The `k8s run` arguments for `request`, its inputs staged in `stage`
        under neutral names (an input's name is never a host path). Every option
        is one --name=value token, so no key, argv or name is read as an option."""
        image, inputs, argv_json = self._admitted(request)
        allow, allow_private = _egress(request)
        options = []
        for i, name in enumerate(sorted(inputs)):
            staged = os.path.join(stage, f"input.{i}")
            fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as out:
                out.write(inputs[name])
            options.append(f"--input={name}={staged}")
        return ["k8s", "run", "--agent=command", f"--argv={argv_json}", *options, f"--image={image}",
                f"--proxy-image={self._proxy_image}", f"--timeout={request.timeout_s}", *(f"--allow={a}" for a in allow),
                *(f"--allow-private={a}" for a in allow_private),
                f"--key={request.run_key}", f"--receipts={self._receipts}", "--json"]

    def substrate_request_digest(self, request: RunRequest) -> str:
        """The request digest the substrate computes for this exact request under
        this executor (run.ts requestDigest over the spec runSpec builds from
        run_args), the reserved manifest included. No I/O."""
        image, inputs, _ = self._admitted(request)
        spec = {
            "repo": None, "agent": "command", "model": None, "models": [], "routes": [],
            "allow": _allow_records(request),
            "image": image, "toolsImage": None, "proxyImage": self._proxy_image,
            "timeoutSeconds": request.timeout_s,
            "maxModelRequests": SUBSTRATE_MODEL_REQUESTS, "slackSeconds": SUBSTRATE_SLACK_S,
            "prompt_sha256": hashlib.sha256(b"").hexdigest(),
            "command": {"argv": list(request.command),
                        "inputs": {n: hashlib.sha256(d).hexdigest() for n, d in inputs.items()}},
        }
        # policy.ts canonical: sorted keys, JSON.stringify values (keys here are ASCII).
        text = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(text.encode()).hexdigest()

    def request_egress(self, request: RunRequest) -> str:
        """What this request grants its sandbox: "none" only for an empty allowlist
        and no model route (this executor never passes one), else "allowlist"."""
        self._admitted(request)
        return "allowlist" if request.allow or request.allow_private else "none"

    def status(self, run_key: str, *, budget_s: float = STATUS_TIMEOUT_S) -> ReceiptStatus:
        """The key's receipt, from `k8s status`, as facts (see the module notes:
        nothing here shows that a claimed run's authority has ended). The whole
        call, its cancellation included, takes at most `budget_s`."""
        _key_digest(run_key)
        cli = [*self._blacksand, "k8s", "status", f"--key={run_key}", f"--receipts={self._receipts}",
               "--json"]
        with tempfile.TemporaryDirectory(prefix="eitl-blacksand-") as cwd:
            exit_code, stdout = self._call(cli, cwd, *_read_waits(budget_s))
        answer = _json(stdout)
        state = answer.get("state")
        if (exit_code != 0 or answer.get("schema") != RECEIPT_SCHEMA or answer.get("key") != run_key
                or state not in ("completed", "claimed", "unclaimed")):
            raise ExecutionError("blacksand k8s status gave no usable answer")
        claim = answer.get("claim")
        authority = answer.get("authority") if state == "claimed" else None
        claim = claim if isinstance(claim, dict) else {}
        authority = authority if isinstance(authority, dict) else {}
        listed = {name: tuple(authority[name]) if isinstance(authority.get(name), list) else None
                  for name in ("objects", "foreign")}
        digest = claim.get("request_sha256") if claim.get("key") == run_key else None
        return ReceiptStatus(run_key, state, _str(claim.get("run_id")), _str(claim.get("deadline")),
                             listed["objects"], listed["foreign"],
                             digest if isinstance(digest, str) and _HEX64.fullmatch(digest) else None)

    def _admitted(self, request: RunRequest):
        """The image, the inputs with the request manifest, and the argv as JSON,
        refused here (before any claim) if the substrate would refuse them."""
        image = request.image or self._image
        _pinned(image)
        allow, allow_private = _egress(request)
        if REQUEST_INPUT in request.inputs:
            raise ExecutionError(f"{REQUEST_INPUT} is reserved for the request itself")
        _key_digest(request.run_key)
        manifest = canonical_json({
            "schema": "eitl.run-request/1",
            "run_key": request.run_key,
            "request_digest": request.digest(),
            "command": list(request.command),
            "inputs": {n: digest_bytes(d) for n, d in sorted(request.inputs.items())},
            "image": request.image,  # as asked: None means this executor's default
            "runtime_image": image,
            "timeout_s": request.timeout_s,
            "labels": dict(request.labels),
            "egress": {"allow": allow, "allow_private": allow_private, "route": None},
        })
        inputs = {**request.inputs, REQUEST_INPUT: manifest}
        return image, inputs, _admit(request.command, inputs, request.timeout_s)

    def _call(self, cli: list[str], cwd: str, timeout_s: float, grace_s: float = TERMINATE_GRACE_S,
              kill_wait_s: float = KILL_WAIT_S) -> tuple[int | None, bytes]:
        """At most timeout_s + grace_s + kill_wait_s: every wait is bounded. An
        answer cut short reads as none (b"")."""
        process = subprocess.Popen(cli, cwd=cwd, env=self._env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            stdout, _ = process.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            # SIGTERM cancels the run: its teardown still runs and its record says cancelled.
            process.terminate()
            try:
                stdout, _ = process.communicate(timeout=grace_s)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.communicate(timeout=kill_wait_s)
                except subprocess.TimeoutExpired:
                    pass  # something it started still holds its output: stop reading
                return process.returncode, b""  # killed: whatever it printed is not an answer
        return process.returncode, stdout

    def _from_receipt(self, request, image, argv_json, inputs, answer):
        # Launched either way: anything short of a consistent, quiescent record is unknown.
        try:
            receipt = _open_receipt(self._receipts, _key_digest(request.run_key))
            try:
                claim = json.loads(_read_at(receipt, "claim.json"))
                raw = _read_at(receipt, "record.json")
                r = json.loads(raw)
                problem = (_claim_problem(r, claim, request.run_key)
                           or ("the CLI's answer isn't the receipt's record" if r != answer else None)
                           or self._request_problem(r, request, image, argv_json, inputs)
                           or _native_problem(r)
                           or _terminal_problem(r))
                if problem:
                    raise RunUnknown(f"the receipt's record isn't a known outcome of this request ({problem})")
                return self._record(request, image, receipt, raw, r, inputs)
            finally:
                os.close(receipt)
        except RunUnknown:
            raise
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, ExecutionError) as error:
            raise RunUnknown(f"the receipt's record is unreadable ({type(error).__name__})") from None

    def _request_problem(self, r, request, image, argv_json, inputs) -> str | None:
        """Why the record isn't this request's run under this executor, if it isn't."""
        command, policy = r["command"], r["policy"]
        wanted_allow = _allow_records(request)
        checks = [
            lambda: r["run"]["request_sha256"] == self.substrate_request_digest(request) or "request digest",
            lambda: isinstance(command, dict) or "not a command run",
            lambda: (command["argv_sha256"] == hashlib.sha256(argv_json.encode()).hexdigest()
                     and command["argc"] == len(request.command)) or "argv",
            lambda: command["inputs"] == {n: hashlib.sha256(d).hexdigest() for n, d in inputs.items()} or "inputs",
            lambda: r["image"]["requested"] == image or "image",
            lambda: r["proxy"]["image"] == self._proxy_image or "proxy image",
            lambda: sorted(policy["allow"], key=json.dumps) == sorted(wanted_allow, key=json.dumps) or "allowlist",
        ]
        return _first_problem(checks)

    def _record(self, request, image, receipt, raw, r, inputs):
        files = {}
        if r["result"]["files"]:
            files_dir = os.open("files", _DIR, dir_fd=receipt)
            try:
                for entry in r["result"]["files"]:
                    files[entry["path"]] = _read_checked(files_dir, entry["path"], entry["sha256"],
                                                         entry["bytes"])
            finally:
                os.close(files_dir)
        # Streams are captured like any other output, as the local executor does.
        for artifact in r["artifacts"]:
            stream = {"agent.stdout": "logs/stdout", "agent.stderr": "logs/stderr"}.get(artifact["file"])
            if stream:
                files[stream] = _read_checked(receipt, artifact["file"], artifact["sha256"],
                                              artifact["bytes"])
        sandbox, exit_status = r["sandbox"], r["agent"]["exit_status"]
        status = {"completed": "succeeded" if r["run"]["complete"] and exit_status == 0 else "failed",
                  "timed_out": "timed_out"}.get(r["run"]["status"], "failed")
        effects = {name: digest_bytes(data) for name, data in sorted(files.items())}
        policy = r["policy"]
        record = BlacksandRunRecord(
            run_key=request.run_key,
            request_digest=request.digest(),  # bound into the claim by the request manifest
            labels=dict(request.labels),
            substrate=self.substrate,
            adapter_version=self.version,
            sandbox_id=f"blacksand:{r['run']['id']}:pod/{sandbox['pod_uid']}",
            per_run_isolation=_isolated(r),
            image=image,
            input_digests={n: digest_bytes(d) for n, d in sorted(request.inputs.items())},
            started_at=timestamp(_parse_time(r["times"]["started"])),
            ended_at=timestamp(_parse_time(r["times"]["ended"])),
            status=status,
            exit_code=exit_status,
            effects=effects,
            effects_digest=digest(effects),
            cleanup="removed",  # verified-absent with nothing remaining or foreign, checked above
            sandbox={
                "run_id": r["run"]["id"],
                "record_sha256": hashlib.sha256(raw).hexdigest(),
                "request_sha256": r["run"]["request_sha256"],
                "request_manifest": digest_bytes(inputs[REQUEST_INPUT]),
                "run_status": r["run"]["status"],
                "complete": r["run"]["complete"],
                "error": r["run"]["error"],
                "deadline": r["times"]["deadline"],
                "sandbox": f"{sandbox['namespace']}/{sandbox['name']}",
                "sandbox_uid": sandbox["uid"],
                "pod_uid": sandbox["pod_uid"],
                "runtime_class": sandbox["runtime_class"],
                "runtime_handler": sandbox["runtime_handler"],
                "kernel": sandbox["observed"]["dmesg"],
                "node": r["cluster"]["node"]["name"],
                "floor": sandbox["floor"]["node_label"],
                "canary_reached": sandbox["floor"]["canary_reached"],
                "image": r["image"]["requested"],
                "image_resolved": r["image"]["resolved"],
                "policy_sha256": policy["effective_sha256"],
                "policy_inputs_sha256": policy["inputs_sha256"],
                "allow": policy["allow"],
                "route": policy["route"],
                # "none": no allowlist and no model route, so the run had no way out of its sandbox.
                "egress": "none" if not policy["allow"] and policy["route"] is None else "allowlist",
                "egress_counts": {"allowed": r["egress"]["allowed"], "denied": r["egress"]["denied"]},
                "skipped_entries": r["result"]["skipped_entries"],
                "cleanup": r["cleanup"],
            },
        )
        return record, files


def _claim_problem(r, claim, run_key) -> str | None:
    """The record must belong to the immutable claim taken before the run touched the cluster."""
    checks = [
        lambda: claim["schema"] == CLAIM_SCHEMA and claim["key"] == run_key or "claim",
        lambda: r["schema"] == RUN_SCHEMA and r["run"]["key"] == run_key or "key",
        lambda: r["run"]["id"] == claim["run_id"] or "run id",
        lambda: r["run"]["request_sha256"] == claim["request_sha256"] or "request digest",
        lambda: r["times"]["deadline"] == claim["deadline"] or "deadline",
    ]
    return _first_problem(checks)


def _native_problem(r) -> str | None:
    """record.ts recordProblems (Blacksand ff76485), all of it: a record the
    substrate itself would call malformed, or complete without its evidence."""
    run, times, image, proxy, policy, agent = r["run"], r["times"], r["image"], r["proxy"], r["policy"], r["agent"]
    sandbox, result, command, audit = r["sandbox"], r["result"], r["command"], r["egress"]["audit"]
    pinned = re.compile(r".*@sha256:[0-9a-f]{64}")
    hex64 = lambda value: isinstance(value, str) and bool(_HEX64.fullmatch(value))  # noqa: E731
    checks = [
        lambda: r["schema"] == RUN_SCHEMA or "schema",
        lambda: (isinstance(run["id"], str) and bool(re.fullmatch(r"[0-9a-f]{12}", run["id"]))) or "run id",
        lambda: run["status"] in ("completed", "failed", "timed_out", "cancelled") or "status",
        lambda: _parse_time(times["ended"]) >= _parse_time(times["started"]) or "times",
        lambda: (isinstance(image["requested"], str) and bool(pinned.fullmatch(image["requested"]))
                 and isinstance(proxy["image"], str) and bool(pinned.fullmatch(proxy["image"]))) or "images pinned",
        lambda: image["tools"] is None or (isinstance(image["tools"], str) and bool(pinned.fullmatch(image["tools"])))
        or "tools image",
        lambda: (hex64(proxy["source_sha256"]) and hex64(policy["inputs_sha256"]) and hex64(run["request_sha256"]))
        or "source digests",
        lambda: ((policy["route"] is None) == (agent["route"] is None) == (len(policy["models"]) == 0)) or "route",
        lambda: command is None or (
            hex64(command["argv_sha256"]) and type(command["argc"]) is int and command["argc"] > 0
            and all(hex64(d) for d in command["inputs"].values())
            and r["source"]["kind"] == "none" and result["patch"] is None) or "command digests",
        lambda: all(hex64(f["sha256"]) and type(f["bytes"]) is int and not f["path"].startswith("/")
                    and ".." not in f["path"].split("/") for f in result["files"] or []) or "output files",
        lambda: run["status"] == "completed" or run["error"] is not None or "no reason given",
        lambda: all(hex64(a["sha256"]) and type(a["bytes"]) is int
                    for a in [*r["artifacts"], *([result["patch"]] if result["patch"] else [])]) or "artifacts",
        lambda: (isinstance(agent["settings"], dict) and all(isinstance(v, str) for v in agent["settings"].values()))
        or "agent settings",
        lambda: all(isinstance(n, str) and bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", n))
                    for n in agent["env_names"]) or "env names",
        # complete is earned, never asserted: every piece of evidence must be there.
        lambda: run["complete"] is False or run["complete"] is True and (
            run["status"] == "completed"
            and sandbox["uid"] is not None and sandbox["pod_uid"] is not None and proxy["pod_uid"] is not None
            and image["resolved"] is not None and image["matches"] is True
            and proxy["resolved"] is not None and proxy["matches"] is True
            and sandbox["floor"]["node_label"] is not None and sandbox["floor"]["canary_reached"] is False
            and sandbox["left_running"] == 0
            and hex64(policy["effective_sha256"])
            and (result["files"] is not None if command is not None
                 else isinstance(r["source"]["base"], str) and bool(re.fullmatch(r"[0-9a-f]{40}", r["source"]["base"]))
                 and result["patch"] is not None)
            and agent["exit_status"] is not None
            and audit is not None and audit["sealed"] is True and audit["problems"] == []
            and times["sandbox_ready"] is not None and times["agent_started"] is not None
            and times["agent_ended"] is not None) or "complete without its evidence",
    ]
    return _first_problem(checks)


def _terminal_problem(r) -> str | None:
    """What this executor needs beyond the substrate's own checks for a terminal
    outcome: quiescence (cleanup verified, nothing remaining or foreign), the
    command adapter with no model, a resolved image that is the pinned one,
    nothing left running, and a reason whenever it's incomplete."""
    run, agent, policy, image, sandbox, cleanup = (r["run"], r["agent"], r["policy"], r["image"], r["sandbox"],
                                                   r["cleanup"])
    checks = [
        lambda: (cleanup["status"] == "verified-absent" and cleanup["remaining"] == []
                 and cleanup["foreign"] == []) or "not quiescent: cleanup isn't verified",
        lambda: (agent["name"] == "command" and agent["route"] is None and agent["model"] is None) or "agent",
        lambda: (policy["route"] is None and policy["models"] == []) or "model route",
        lambda: image["resolved"] is None or (image["matches"] is True and _digest_of(image["resolved"])
                                              == _digest_of(image["requested"])) or "resolved image",
        lambda: sandbox["left_running"] in (None, 0) or "left running",
        lambda: run["complete"] is True or (run["complete"] is False and isinstance(run["error"], str))
        or "incomplete without a reason",
        lambda: run["complete"] is False or run["error"] is None or "complete, yet with an error",
    ]
    return _first_problem(checks)


def _first_problem(checks) -> str | None:
    for check in checks:
        result = check()
        if result is not True:
            return result if isinstance(result, str) else "malformed"
    return None


def _isolated(r) -> bool:
    """gVisor (its runtime class, and its own first kernel message, seen from
    inside before the command ran) and the node's egress floor in effect."""
    sandbox = r["sandbox"]
    return (sandbox["runtime_class"] == SANDBOX_RUNTIME
            and sandbox["runtime_handler"] == SANDBOX_RUNTIME
            and "gVisor" in (sandbox["observed"]["dmesg"] or "")
            and isinstance(sandbox["floor"]["node_label"], str) and bool(sandbox["floor"]["node_label"])
            and sandbox["floor"]["canary_reached"] is False)


def _open_receipt(root: str, name: str) -> int:
    """The receipt directory, opened without following a symlink at the root or the receipt."""
    root_fd = os.open(root, _DIR)
    try:
        return os.open(name, _DIR, dir_fd=root_fd)
    finally:
        os.close(root_fd)


def _read_at(dir_fd: int, name: str) -> bytes:
    """A regular file under `dir_fd`: each directory on the way, and the file,
    opened with O_NOFOLLOW relative to its already-opened parent."""
    parts = name.split("/")
    if name.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise ExecutionError("the record names a file outside the receipt")
    current = dir_fd
    try:
        for part in parts[:-1]:
            parent, current = current, os.open(part, _DIR, dir_fd=current)
            if parent != dir_fd:
                os.close(parent)
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=current)
    finally:
        if current != dir_fd:
            os.close(current)
    with os.fdopen(fd, "rb") as file:
        if not stat.S_ISREG(os.fstat(file.fileno()).st_mode):
            raise ExecutionError("the record names something that isn't a file")
        return file.read()


def _read_checked(dir_fd: int, name: str, sha256: str, size: int) -> bytes:
    data = _read_at(dir_fd, name)
    if len(data) != size or hashlib.sha256(data).hexdigest() != sha256:
        raise ExecutionError("an output file doesn't match its digest in the record")
    return data


def _admit(command: Sequence[str], inputs: Mapping[str, bytes], timeout_s) -> str:
    """The substrate's admission rules for a command (run.ts checkSpec), checked
    before the CLI is called so a refusal never claims a key. Returns the argv
    as JSON.stringify writes it, so the record's argv digest can be checked."""
    if not command or not all(isinstance(a, str) and "\0" not in a for a in command):
        raise ExecutionError("a command is one or more strings without NUL")
    try:
        argv_bytes = sum(len(a.encode()) for a in command)
    except UnicodeEncodeError:
        raise ExecutionError("a command is valid Unicode") from None
    if argv_bytes > MAX_ARGV_BYTES:
        raise ExecutionError(f"a command's argv is over {MAX_ARGV_BYTES} bytes")
    if type(timeout_s) is not int or not MIN_TIMEOUT_S <= timeout_s <= MAX_TIMEOUT_S:
        raise ExecutionError(f"a timeout is {MIN_TIMEOUT_S} s to {MAX_TIMEOUT_S} s, in whole seconds")
    names = list(inputs)
    if len(names) > MAX_INPUT_FILES or sum(len(d) for d in inputs.values()) > MAX_INPUT_BYTES:
        raise ExecutionError(f"inputs are at most {MAX_INPUT_FILES} files and {MAX_INPUT_BYTES} bytes")
    for name in names:
        if not isinstance(name, str) or len(name) > 255 or not all(
                _SEGMENT.fullmatch(part) for part in name.split("/")):
            raise ExecutionError("an input name is a relative path of plain segments")
        if any(other.startswith(name + "/") for other in names):
            raise ExecutionError("an input name is both a file and a directory")
    return json.dumps(list(command), ensure_ascii=False, separators=(",", ":"))


def _key_digest(run_key: str) -> str:
    """The receipt's name: sha256 of the key, so any key is a safe name."""
    if not isinstance(run_key, str) or not run_key or "\0" in run_key:
        raise ExecutionError("a run key is a non-empty string without NUL")
    try:
        return hashlib.sha256(run_key.encode()).hexdigest()
    except UnicodeEncodeError:
        raise ExecutionError("a run key is valid Unicode") from None


def _pinned(image: str) -> None:
    if not isinstance(image, str) or not _PINNED.fullmatch(image):
        raise ExecutionError("an image is pinned by digest (name@sha256:…)")


def _digest_of(image) -> str | None:
    found = re.search(r"@(sha256:[0-9a-f]{64})$", image) if isinstance(image, str) else None
    return found.group(1) if found else None


def _allow_entry(entry: str) -> str:
    """An exact HOST:PORT: a lowercase DNS name (no wildcard, no IP literal) and a port."""
    host, _, port = entry.rpartition(":") if isinstance(entry, str) else ("", "", "")
    if not _HOST.fullmatch(host) or re.fullmatch(r"[0-9.]+", host) or not re.fullmatch(r"[1-9][0-9]{0,4}", port) \
            or int(port) > 65535:
        raise ValueError(f"allowlist entry {entry!r} isn't an exact host:port")
    return entry


def _read_waits(budget_s: float) -> tuple[float, float, float]:
    """A read's waits (answer, grace after SIGTERM, after SIGKILL), summing to budget_s."""
    budget_s = max(float(budget_s), 0.01)
    grace, kill_wait = min(READ_GRACE_S, budget_s / 4), min(KILL_WAIT_S, budget_s / 4)
    return budget_s - grace - kill_wait, grace, kill_wait


def _egress(request: RunRequest) -> tuple[list[str], list[str]]:
    """The request's allowlist, each entry an exact HOST:PORT given once."""
    if not isinstance(request.allow, tuple) or not isinstance(request.allow_private, tuple):
        raise ExecutionError("an allowlist is a tuple of HOST:PORT entries")
    try:
        allow = [_allow_entry(a) for a in request.allow]
        allow_private = [_allow_entry(a) for a in request.allow_private]
    except ValueError:
        raise ExecutionError("an allowlist entry isn't an exact host:port") from None
    if len(set(allow + allow_private)) != len(allow) + len(allow_private):
        raise ExecutionError("allowlist entries are given once")
    return allow, allow_private


def _allow_records(request: RunRequest) -> list[dict]:
    """The allowlist as the substrate's policy lists it."""
    allow, allow_private = _egress(request)
    return [_allow_record(a, False) for a in allow] + [_allow_record(a, True) for a in allow_private]


def _allow_record(entry: str, private: bool) -> dict:
    host, _, port = entry.rpartition(":")
    return {"host": host, "port": int(port), "private": private}


def _json(stdout: bytes) -> dict:
    try:
        answer = json.loads(stdout)
    except ValueError:
        return {}
    return answer if isinstance(answer, dict) else {}


def _str(value) -> str | None:
    return value if isinstance(value, str) else None


def _parse_time(text: str) -> datetime:
    moment = datetime.fromisoformat(text)
    if moment.tzinfo is None:
        raise ValueError("timestamps carry their zone")
    return moment
