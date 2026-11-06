"""BlacksandExecutor: attempts on the Blacksand Kubernetes substrate.

Most tests drive a stand-in `blacksand` CLI (blacksand_fixtures/fake_blacksand.py)
that keeps Blacksand's substrates/kubernetes command-adapter and receipt contract with the cluster
replaced by a local subprocess. Its records are fixture data: they exercise the
adapter's plumbing and checks, not isolation. The boundary tests (node, and
EITL_BLACKSAND pointing at the Blacksand worktree's ./blacksand) hold the fake
to the real admission and receipt code, and replay real substrate failures
through the real CLI. The deep test runs a refunds attempt on a real cluster.
"""

import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from dataclasses import fields, replace
from pathlib import Path

import pytest

from eitl.blacksand import (
    PROXY_IMAGE,
    REQUEST_INPUT,
    RUNTIME_IMAGE,
    RUNTIME_PYTHON,
    BlacksandExecutor,
    ReceiptStatus,
    RequestChanged,
    RunUnknown,
    _admit,
)
from eitl.canonical import digest_bytes
from eitl.execution import ExecutionConfig, ExecutionError, RunRequest
from eitl.identity import LocalIdentities

FIXTURES = Path(__file__).resolve().parent / "blacksand_fixtures"
FAKE = FIXTURES / "fake_blacksand.py"
IMAGE = "registry.example/attempt-runtime@sha256:" + "a" * 64
# The command under test: records its argv and every input it can see, then writes a result.
PROG = b"""import json, pathlib, sys
out = pathlib.Path("out")
out.mkdir()
(out / "argv.json").write_text(json.dumps(sys.argv[1:]))
seen = {p.relative_to("inputs").as_posix(): p.read_text() for p in sorted(pathlib.Path("inputs").rglob("*"))
        if p.is_file()}
(out / "seen.json").write_text(json.dumps(seen))
print("done")
sys.exit(int(seen.get("exit", "0")))
"""
SECRETS = {"ANTHROPIC_API_KEY": "sk-ant-secret", "AWS_SECRET_ACCESS_KEY": "aws-secret",
           "GITHUB_TOKEN": "ghp-secret", "BLACKSAND_RECEIPTS": "/elsewhere"}
KEY = "op_1/case_001/0"


class Lab:
    """A receipts root provisioned by `k8s setup`, the fake's controls and its logs."""

    def __init__(self, tmp_path: Path):
        self.dir = tmp_path
        self.receipts = tmp_path / "receipts"
        subprocess.run([sys.executable, "-I", "-B", str(FAKE), "k8s", "setup", f"--receipts={self.receipts}"],
                       check=True)

    def executor(self, **kwargs) -> BlacksandExecutor:
        return BlacksandExecutor([sys.executable, "-I", "-B", str(FAKE)], self.receipts, IMAGE, **kwargs)

    def control(self, **values):
        (self.dir / "control.json").write_text(json.dumps(values))

    def calls(self) -> list[dict]:
        path = self.dir / "calls.jsonl"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def launches(self) -> int:
        path = self.dir / "launches.jsonl"
        return len(path.read_text().splitlines()) if path.exists() else 0

    def receipt(self, key=KEY) -> Path:
        return self.receipts / hashlib.sha256(key.encode()).hexdigest()

    def edit_record(self, change, key=KEY):
        path = self.receipt(key) / "record.json"
        record = json.loads(path.read_text())
        change(record)
        path.write_text(json.dumps(record))


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def request(key=KEY, *args, inputs=None, **kwargs) -> RunRequest:
    return RunRequest(run_key=key, command=(sys.executable, "-I", "-B", "inputs/prog.py", *args),
                      inputs={"prog.py": PROG, **(inputs or {})}, **kwargs)


def test_an_attempt_runs_once_and_its_record_names_the_sandbox(lab):
    executor = lab.executor()
    req = request(inputs={"case.json": b'{"id": 1}', "refunds/rules.toml": b"x = 1"},
                  labels={"operation": "op_1", "case": "case_001", "repeat": "0"})
    record, files = executor.run(req)

    assert record.status == "succeeded" and record.exit_code == 0
    assert record.per_run_isolation is True
    assert record.run_key == req.run_key and record.request_digest == req.digest()
    assert record.substrate == "blacksand-k8s" and record.image == IMAGE
    assert record.sandbox_id == f"blacksand:{record.sandbox['run_id']}:pod/{record.sandbox['pod_uid']}"
    assert record.input_digests == {n: digest_bytes(d) for n, d in req.inputs.items()}
    seen = json.loads(files["out/seen.json"])
    # The request itself rides along as one reserved, read-only input: it binds the claim.
    manifest = json.loads(seen.pop(REQUEST_INPUT))
    assert seen == {n: d.decode() for n, d in req.inputs.items()}
    assert manifest["request_digest"] == req.digest() and manifest["labels"] == dict(req.labels)
    assert manifest["timeout_s"] == 60 and manifest["image"] is None and manifest["runtime_image"] == IMAGE
    assert files["logs/stdout"] == b"done\n"
    assert record.effects == {n: digest_bytes(d) for n, d in files.items()}
    assert record.cleanup == "removed"
    sandbox = record.sandbox
    assert sandbox["runtime_class"] == "blacksand-sandbox" and "gVisor" in sandbox["kernel"]
    assert sandbox["node"] == "lab-node" and sandbox["floor"] and sandbox["canary_reached"] is False
    assert sandbox["policy_sha256"] == "e" * 64 and sandbox["route"] is None
    assert sandbox["egress"] == "none" and executor.request_egress(req) == "none"
    assert len(sandbox["record_sha256"]) == 64
    assert record.as_dict()["sandbox"] == sandbox  # what the plugin stores as the run record
    assert executor.launched(req.run_key) and executor.status(req.run_key).state == "completed"


def test_a_completed_key_returns_its_record_without_launching(lab):
    executor = lab.executor()
    first = executor.run(request())
    # Another executor on the same runner, as after a worker restart: the receipt answers.
    again = lab.executor().run(request())
    assert again == first and lab.launches() == 1


def test_a_failed_run_after_verified_cleanup_is_final_for_its_key(lab):
    record, _ = lab.executor().run(request(inputs={"exit": b"3"}))
    assert record.status == "failed" and record.exit_code == 3
    assert lab.executor().run(request(inputs={"exit": b"3"}))[0] == record and lab.launches() == 1


def test_a_run_past_its_timeout_is_timed_out(lab):
    lab.control(force_timeout=True)
    record, _ = lab.executor().run(request(timeout_s=10))
    assert record.status == "timed_out" and record.exit_code is None and record.cleanup == "removed"


def test_a_changed_request_under_a_used_key_is_refused(lab):
    executor = lab.executor()
    executor.run(request())
    with pytest.raises(RequestChanged):
        executor.run(request(inputs={"case.json": b"changed"}))
    with pytest.raises(RequestChanged):
        executor.run(request(KEY, "--extra"))
    assert lab.launches() == 1 and executor.launched(KEY)


# -- F3: the whole EITL request is bound into the substrate's claim -----------------

@pytest.mark.parametrize("change", [
    {"labels": {"operation": "other"}},  # labels never reached the substrate before
    {"timeout_s": 120},
    {"image": IMAGE},  # the default image named explicitly is a different request
])
def test_any_change_to_the_eitl_request_under_a_used_key_is_refused(lab, change):
    executor = lab.executor()
    original = request(labels={"operation": "first"})
    record, _ = executor.run(original)
    with pytest.raises(RequestChanged):
        executor.run(replace(original, **change))
    assert lab.launches() == 1
    assert executor.run(original)[0] == record  # the original still answers, unchanged


@pytest.mark.parametrize("change", [{}, {"timeout_s": 120}])
def test_an_unreadable_cli_answer_is_unknown_even_with_a_record_on_disk(lab, change):
    """A runner that dies before answering: nothing is rebuilt from today's request."""
    executor = lab.executor()
    original = request()
    executor.run(original)
    executor._call = lambda *args: (137, b"")
    with pytest.raises(RunUnknown):
        executor.run(replace(original, **change))


# -- F2: a terminal outcome needs proven quiescence ---------------------------------

@pytest.mark.parametrize("controls", [
    {"cleanup": {"status": "incomplete", "remaining": ["blacksand-runs/Pod/sabc"], "foreign": []}},
    {"cleanup": {"status": "verified-absent", "remaining": [], "foreign": ["blacksand-runs/Pod/other"]}},
    {"cleanup": {"status": "not-run", "remaining": [], "foreign": []}},
    {"lost_api": True, "cleanup": {"status": "incomplete", "remaining": ["a", "b"], "foreign": []}},
])
def test_a_run_without_verified_cleanup_is_unknown_not_failed(lab, controls):
    executor = lab.executor()
    lab.control(**controls)
    with pytest.raises(RunUnknown):
        executor.run(request())
    assert executor.launched(KEY)
    lab.control()
    with pytest.raises(RunUnknown):  # and stays unknown: the receipt is final, never relaunched
        executor.run(request())
    assert lab.launches() == 1


# -- F4: the record must match the immutable claim and be consistent ----------------

def _set(path, value):
    def change(record):
        target = record
        for part in path[:-1]:
            target = target[part]
        target[path[-1]] = value
    return change


@pytest.mark.parametrize("path, value", [
    (("run", "id"), "0" * 12),
    (("run", "request_sha256"), "0" * 64),
    (("run", "key"), "another"),
    (("times", "deadline"), "2099-01-01T00:00:00.000Z"),
    (("image", "resolved"), "registry.example/other@sha256:" + "b" * 64),
    (("image", "matches"), False),
    (("agent", "route"), "anthropic"),
    (("agent", "model"), "claude-sonnet-5-5"),
    (("agent", "name"), "claude"),
    (("policy", "models"), ["claude-sonnet-5-5"]),
    (("sandbox", "left_running"), 7),
    (("egress", "audit"), {"entries": 1, "sealed": False, "problems": ["unsealed"]}),
    (("run", "error"), "complete, yet with an error"),
    (("cleanup", "remaining"), ["blacksand-runs/Sandbox/sabc"]),
    # The rest of the native completeness list (record.ts recordProblems).
    (("proxy", "matches"), False),
    (("proxy", "resolved"), None),
    (("proxy", "pod_uid"), None),
    (("proxy", "image"), "registry.example/other-proxy@sha256:" + "c" * 64),
    (("times", "sandbox_ready"), None),
    (("times", "agent_started"), None),
    (("times", "agent_ended"), None),
    (("sandbox", "floor", "canary_reached"), True),
    (("sandbox", "floor", "node_label"), None),
    (("sandbox", "uid"), None),
    (("policy", "effective_sha256"), None),
    (("agent", "exit_status"), None),
    (("result", "files"), None),
    (("egress", "audit"), None),
    (("run", "status"), "failed"),
    (("times", "ended"), "2000-01-01T00:00:00.000Z"),
    (("agent", "env_names"), ["BAD NAME"]),
])
def test_a_record_that_disagrees_with_its_claim_or_itself_is_unknown(lab, path, value):
    executor = lab.executor()
    executor.run(request())
    lab.edit_record(_set(path, value))
    with pytest.raises(RunUnknown):
        executor.run(request())


@pytest.mark.parametrize("tamper", ["argv", "route", "file"])
def test_a_record_that_does_not_match_the_request_is_not_trusted(lab, tamper):
    executor = lab.executor()
    lab.control(tamper=tamper)
    with pytest.raises(RunUnknown):
        executor.run(request())
    assert executor.launched(KEY)  # it ran: the caller records unknown


# -- F7: no symlink anywhere on the way into the receipt ----------------------------

def test_symlinks_inside_or_at_the_receipt_are_not_followed(lab, tmp_path):
    executor = lab.executor()
    executor.run(request())
    receipt = lab.receipt()
    # A directory on the way to an output, swapped for a link to an identical copy elsewhere.
    outside = tmp_path / "outside"
    shutil.copytree(receipt / "files" / "out", outside)
    shutil.rmtree(receipt / "files" / "out")
    (receipt / "files" / "out").symlink_to(outside, target_is_directory=True)
    with pytest.raises(RunUnknown):
        executor.run(request())
    # The receipt directory itself, swapped for a link to a copy.
    executor.run(request("other"))
    other = lab.receipt("other")
    shutil.move(other, tmp_path / "moved")
    other.symlink_to(tmp_path / "moved", target_is_directory=True)
    with pytest.raises(RunUnknown):
        executor.run(request("other"))


# -- claims, and F1: status reports facts, never that authority ended ---------------

def test_a_crash_between_claim_and_record_is_unknown_and_never_relaunched(lab):
    executor = lab.executor()
    lab.control(crash_after_claim=True)
    with pytest.raises(RunUnknown):
        executor.run(request())
    assert executor.launched(KEY)
    lab.control()  # the runner is healthy again: the key still never runs
    with pytest.raises(RunUnknown):
        executor.run(request())
    with pytest.raises(RequestChanged):  # nor does a changed request under it
        executor.run(request(inputs={"case.json": b"changed"}))
    assert lab.launches() == 0
    assert executor.status(KEY).state == "claimed"


def test_status_reports_facts_and_never_that_authority_ended(lab):
    """Past the deadline with nothing left in the cluster, a paused sender could
    still create its objects: the executor passes on facts only."""
    executor = lab.executor()
    lab.control(crash_after_claim=True, deadline_offset_s=-60, objects=[])
    with pytest.raises(RunUnknown):
        executor.run(request())
    status = executor.status(KEY)
    assert {f.name for f in fields(ReceiptStatus)} == {
        "run_key", "state", "run_id", "deadline", "objects", "foreign", "request_sha256"}
    assert status.state == "claimed" and status.objects == () and status.foreign == ()
    assert status.run_id and status.deadline
    lab.control(crash_after_claim=True, objects=None)  # the cluster didn't answer
    assert executor.status(KEY).objects is None


def test_an_unclaimed_key_and_a_refusal_before_any_claim_are_not_launched(lab):
    executor = lab.executor()
    assert executor.status("never").state == "unclaimed" and not executor.launched("never")
    # The substrate refuses a request it can't run (inputs over 768 KiB) before claiming;
    # the executor refuses it first.
    with pytest.raises(ExecutionError) as refused:
        executor.run(request(inputs={"big.bin": b"x" * (800 * 1024)}))
    assert not isinstance(refused.value, RunUnknown) and not executor.launched(KEY)
    # A root without READY (an unfinished setup, or a receipts disk not mounted) can't
    # show a key unclaimed, so the executor doesn't say so: the error is unknown.
    (lab.receipts / "READY").unlink()
    with pytest.raises(RunUnknown):
        executor.run(request())
    assert executor.launched(KEY) and lab.launches() == 0


@pytest.mark.parametrize("controls", [
    {"runtime_class": "runc"},
    {"dmesg": "[    0.000000] Linux version 6.8.0"},
])
def test_without_gvisor_there_is_no_per_run_isolation(lab, controls):
    lab.control(**controls)
    record, _ = lab.executor().run(request())
    assert record.status == "succeeded" and record.per_run_isolation is False


def test_a_complete_record_without_the_floor_is_unknown(lab):
    """The substrate never calls a run complete without its floor (recordProblems)."""
    lab.control(floor=None)
    with pytest.raises(RunUnknown):
        lab.executor().run(request())


# -- argv, keys and input names as data; F5: the substrate's admission limits ---------

HOSTILE_ARGV = ["$(id)", "`id`", "; rm -rf ~", "a b", "", "two\nlines\n", '"quoted" \\', "--json", "-h",
                "--help", "--key=other", "--receipts=/tmp", "--route=anthropic=https://x@k", "é ✓  ",
                "\x1f\x7f"]


@pytest.mark.skipif(not shutil.which("node"), reason="needs node, whose JSON.stringify the substrate digests")
def test_the_argv_digest_is_the_substrates():
    """The record's argv digest is sha256(JSON.stringify(argv)), computed by node:
    the executor's encoding must be byte-identical for it to check the record."""
    argv = [sys.executable, *HOSTILE_ARGV, "  ", "\t\b\f\r", "\U0001f600"]
    script = ("const a = JSON.parse(process.argv[1]); process.stdout.write(require('crypto')"
              ".createHash('sha256').update(JSON.stringify(a)).digest('hex'))")
    text = _admit(argv, {}, 60)
    node = subprocess.run(["node", "-e", script, text], capture_output=True, text=True, check=True)
    assert node.stdout == hashlib.sha256(text.encode()).hexdigest()


def test_hostile_argv_and_keys_are_kept_as_data(lab):
    executor = lab.executor()
    keys = ("--json", "-h", "op/../../etc", "a\nb")
    for key in keys:
        record, files = executor.run(request(key, *HOSTILE_ARGV))
        assert record.run_key == key and record.status == "succeeded"
        assert json.loads(files["out/argv.json"]) == HOSTILE_ARGV
    # Each key got its own receipt, named by its digest, inside the root.
    assert sorted(p.name for p in lab.receipts.iterdir()) == sorted(
        ["READY"] + [hashlib.sha256(k.encode()).hexdigest() for k in keys])


# What the substrate admits (run.ts checkSpec), each case as (argv, input names → sizes, timeout).
ADMITTED = [
    (["true"], {"a_b/c+d-1.json": 1, "__proto__": 1, "x/y.z": 1, "A" * 255: 1}, 10),
    (["true", "x" * (64 * 1024 - 4)], {}, 86400),
]
REFUSED = [
    (["true"], {"a b/$(id).json": 1}, 60),  # a space and shell characters
    (["true"], {"-h": 1}, 60),
    (["true"], {"--json": 1}, 60),
    (["true"], {"x/--key": 1}, 60),
    (["true"], {".hidden": 1}, 60),
    (["true"], {"../escape": 1}, 60),
    (["true"], {"/etc/passwd": 1}, 60),
    (["true"], {"a//b": 1}, 60),
    (["true"], {"a=b": 1}, 60),
    (["true"], {"é.json": 1}, 60),
    (["true"], {"A" * 256: 1}, 60),
    (["true"], {"a": 1, "a/b": 1}, 60),  # both a file and a directory
    (["true"], {"big.bin": 768 * 1024 + 1}, 60),
    (["true", "x" * (64 * 1024 - 3)], {}, 60),  # argv over 64 KiB
    (["a\0b"], {}, 60),
    (["true"], {}, 9),
    (["true"], {}, 86401),
    (["true"], {"a\n": 1}, 60),  # Python's $ matches before a final newline; JavaScript's doesn't
]


def _fake_module():
    spec = importlib.util.spec_from_file_location("fake_blacksand", FAKE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _admits(check, argv, inputs, timeout) -> bool:
    try:
        check(argv, {name: b"\0" * size for name, size in inputs.items()}, timeout)
        return True
    except Exception:
        return False


@pytest.mark.parametrize("argv, inputs, timeout", ADMITTED + REFUSED)
def test_the_executor_and_the_fake_admit_what_the_substrate_admits(argv, inputs, timeout):
    expected = (argv, inputs, timeout) in ADMITTED
    assert _admits(_admit, argv, inputs, timeout) is expected
    assert _admits(_fake_module().admit, argv, inputs, timeout) is expected


def test_hostile_input_names_are_data_or_refused_before_launch(lab):
    executor = lab.executor()
    odd = {"a_b/c+d-1.json": b"one", "__proto__": b"two", "x/y.z": b"three"}
    _, files = executor.run(request(inputs=odd))
    seen = json.loads(files["out/seen.json"])
    seen.pop(REQUEST_INPUT)
    assert seen == {"prog.py": PROG.decode()} | {n: d.decode() for n, d in odd.items()}
    for argv, inputs, timeout in REFUSED:
        req = RunRequest(run_key="other", command=tuple(argv), timeout_s=timeout,
                         inputs={name: b"x" * size for name, size in inputs.items()})
        with pytest.raises(ExecutionError):
            executor.run(req)
        assert not executor.launched("other")
    with pytest.raises(ExecutionError):
        executor.run(request("other", inputs={REQUEST_INPUT: b"{}"}))  # reserved
    with pytest.raises(ExecutionError):
        executor.run(RunRequest(run_key="img", command=("true",), inputs={}, image="python:3.14"))
    assert lab.launches() == 1 and len(lab.calls()) == 1  # every refusal came before the CLI


def test_the_request_path_carries_nothing_beyond_the_request_and_the_profile(lab, monkeypatch):
    """Design §5: no extra mounts, no secrets, no model route unless asked, only the
    profile's allowlist, private targets only as exact entries."""
    for name, value in SECRETS.items():
        monkeypatch.setenv(name, value)
    executor = lab.executor()
    req = request(inputs={"case.json": b"{}", "refunds/attempt.py": b"print(1)"}, timeout_s=90,
                  allow=("api.example.com:443",), allow_private=("ledger.internal:8443",))
    record, files = executor.run(req)

    (call,) = lab.calls()
    argv = call["argv"]
    assert argv[:2] == ["k8s", "run"]
    options = [a.partition("=")[0] for a in argv[2:]]
    assert sorted(set(options)) == ["--agent", "--allow", "--allow-private", "--argv", "--image", "--input",
                                    "--json", "--key", "--proxy-image", "--receipts", "--timeout"]
    assert all(a.startswith("--") and ("=" in a or a == "--json") for a in argv[2:])
    values = {}
    for arg in argv[2:]:
        name, _, value = arg.partition("=")
        values.setdefault(name, []).append(value)
    assert values["--agent"] == ["command"] and values["--image"] == [IMAGE]
    assert values["--proxy-image"] == [PROXY_IMAGE]
    assert values["--timeout"] == ["90"] and values["--key"] == [req.run_key]
    assert values["--receipts"] == [str(lab.receipts.resolve())]
    assert json.loads(values["--argv"][0]) == list(req.command)
    # The only things mounted are the request's inputs, byte for byte, and the request itself.
    manifest = json.loads(json.loads(files["out/seen.json"])[REQUEST_INPUT])
    assert manifest["egress"] == {"allow": ["api.example.com:443"], "allow_private": ["ledger.internal:8443"],
                                  "route": None}
    mounted = {n: hashlib.sha256(d).hexdigest() for n, d in req.inputs.items()}
    assert call["inputs"] == mounted | {
        REQUEST_INPUT: hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":"),
                                                 ensure_ascii=False).encode()).hexdigest()}
    # Only the request's exact entries; the private one only as --allow-private.
    assert values["--allow"] == ["api.example.com:443"]
    assert values["--allow-private"] == ["ledger.internal:8443"]
    # No secret reaches the runner, and the receipts root is the configured one only.
    env = call["env"]
    assert set(env) - {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"} <= {
        "PATH", "HOME", "KUBECONFIG", "BLACKSAND_KUBECTL", "LIMA_HOME", "LC_ALL"}
    assert not any(secret in json.dumps(call) for secret in SECRETS.values())
    assert record.sandbox["route"] is None and record.sandbox["egress"] == "allowlist"
    assert record.sandbox["allow"] == [{"host": "api.example.com", "port": 443, "private": False},
                                       {"host": "ledger.internal", "port": 8443, "private": True}]
    assert executor.request_egress(req) == "allowlist"
    # Egress is the request's alone: the executor's description names none.
    assert not {"allow", "allow_private", "egress"} & set(executor.describe())


@pytest.mark.parametrize("entry", ["*.example.com:443", "10.0.0.1:443", "[::1]:443", "example.com",
                                   "example.com:0", "example.com:65536", "Example.com:443", "a b:443",
                                   "example.com:443/path", "-x.com:443"])
def test_allowlist_entries_are_exact_hosts_and_ports(lab, entry):
    executor = lab.executor()
    for req in (request(allow=(entry,)), request(allow_private=(entry,))):
        with pytest.raises(ExecutionError):
            executor.run(req)
        with pytest.raises(ExecutionError):
            executor.substrate_request_digest(req)
    with pytest.raises(ExecutionError):  # each entry once, public or private
        executor.run(request(allow=("a.example.com:443",), allow_private=("a.example.com:443",)))
    assert lab.calls() == [] and not executor.launched(KEY)


def test_images_are_pinned_by_digest(lab):
    with pytest.raises(ExecutionError):
        BlacksandExecutor([sys.executable, "-I", "-B", str(FAKE)], lab.receipts, "python:3.14")


# -- egress provenance, per key -------------------------------------------------------

def non_blocking(executor: BlacksandExecutor, recorded: RunRequest) -> bool:
    """The rule the plugin will apply to an unknown attempt: it holds the request it
    recorded before dispatch, the key's claim is that request's, and it grants no
    egress. Anything it can't show (no claim, unreadable root, mismatch) blocks."""
    try:
        status = executor.status(recorded.run_key)
    except ExecutionError:
        return False
    return (status.request_sha256 is not None
            and status.request_sha256 == executor.substrate_request_digest(recorded)
            and executor.request_egress(recorded) == "none")


def test_a_claim_made_with_an_allowlist_stays_blocking_under_an_empty_policy(lab):
    executor = lab.executor()
    allowed = request(allow=("api.example.com:443",))
    lab.control(crash_after_claim=True)
    with pytest.raises(RunUnknown):
        executor.run(allowed)
    status = executor.status(KEY)
    assert status.state == "claimed" and status.request_sha256 == executor.substrate_request_digest(allowed)
    # The same request without the allowlist grants "none", but this claim isn't it.
    assert executor.request_egress(request()) == "none"
    assert executor.substrate_request_digest(request()) != status.request_sha256
    assert not non_blocking(executor, request())
    assert executor.request_egress(allowed) == "allowlist" and not non_blocking(executor, allowed)


def test_a_matching_claim_with_no_egress_is_non_blocking_and_nothing_else_is(lab):
    executor = lab.executor()
    lab.control(crash_after_claim=True)
    with pytest.raises(RunUnknown):
        executor.run(request())
    assert executor.status(KEY).request_sha256 == executor.substrate_request_digest(request())
    assert non_blocking(executor, request())
    assert not non_blocking(executor, request(labels={"operation": "other"}))  # not the recorded request
    assert not non_blocking(executor, request("never"))  # unclaimed: no claim digest
    # A claim whose runner stopped before claim.json: no digest, so blocking.
    lab.receipt("bare").mkdir()
    assert executor.status("bare").state == "claimed" and executor.status("bare").request_sha256 is None
    assert not non_blocking(executor, request("bare"))
    # An unreadable (unprovisioned) root: blocking.
    lost = BlacksandExecutor([sys.executable, "-I", "-B", str(FAKE)], lab.dir / "elsewhere", IMAGE)
    assert lost.launched(KEY) and not non_blocking(lost, request())


def test_a_completed_records_digest_is_the_requests_substrate_digest(lab):
    executor = lab.executor()
    record, _ = executor.run(request())
    assert record.sandbox["request_sha256"] == executor.substrate_request_digest(request())
    assert executor.status(KEY).request_sha256 == record.sandbox["request_sha256"]


# -- the refunds plugin on this executor ------------------------------------------

TARGET = Path(__file__).resolve().parents[1] / "examples" / "refunds"
# The fake runs commands on this host, so the attempt interpreter is this host's.
FAKE_EXECUTION = ExecutionConfig(interpreter=(sys.executable,), image=IMAGE)
IDENTITIES = LocalIdentities({"ana": {"refunds": ["expert"]}, "eng": {"refunds": ["engineer"]}})


def _attempt(plugin, key):
    clean = plugin.check([], base_ref=plugin.describe()["source_ref"])
    return plugin.submit_run({"kind": "baseline", "check_evidence_id": clean["id"],
                              "case_ids": ["case_001"], "repeats": 1}, idempotency_key=key)


def test_the_refunds_plugin_runs_attempts_on_the_substrate(lab, tmp_path):
    from refunds.plugin import RefundsPlugin
    plugin = RefundsPlugin(TARGET, tmp_path / "plugin.sqlite3", identities=IDENTITIES,
                           executor=lab.executor(), execution=FAKE_EXECUTION)
    operation = _attempt(plugin, "k1")
    plugin.run_pending()
    (attempt,) = plugin.get_operation(operation)["attempts"]
    assert attempt["status"] == "succeeded" and attempt["per_run_isolation"] is True
    assert attempt["sandbox_id"].startswith("blacksand:") and attempt["counts_for_approval"]


@pytest.mark.parametrize("controls", [
    {"crash_after_claim": True},
    {"cleanup": {"status": "incomplete", "remaining": ["blacksand-runs/Pod/sabc"], "foreign": []}},
])
def test_a_lost_runner_or_a_live_run_leaves_the_plugin_attempt_unknown(lab, tmp_path, controls):
    from refunds.plugin import RefundsPlugin
    plugin = RefundsPlugin(TARGET, tmp_path / "plugin.sqlite3", identities=IDENTITIES,
                           executor=lab.executor(), execution=FAKE_EXECUTION)
    operation = _attempt(plugin, "k1")
    lab.control(**controls)
    plugin.run_pending()
    (attempt,) = plugin.get_operation(operation)["attempts"]
    assert attempt["status"] == "unknown" and not attempt["counts_for_approval"]


# -- boundary: the real substrate code (node, and EITL_BLACKSAND) --------------------

BLACKSAND = os.environ.get("EITL_BLACKSAND")
WORKTREE = Path(BLACKSAND).resolve().parent if BLACKSAND else None
REAL_IMAGE = ("docker.io/library/node@sha256:"
              "e7add2a490bb17d97b485b8641bd88455fff7839ade0f5eba493c3508124d413")
boundary = pytest.mark.skipif(not (BLACKSAND and shutil.which("node")),
                              reason="EITL_BLACKSAND (the Blacksand worktree's ./blacksand) and node")


def _real(mode, payload):
    done = subprocess.run(["node", str(FIXTURES / "substrate_boundary.mjs"), str(WORKTREE), mode,
                           json.dumps(payload)], capture_output=True, text=True, check=True)
    return json.loads(done.stdout)


@boundary
def test_the_fakes_admission_is_the_real_substrates():
    cases = ADMITTED + REFUSED
    real = _real("admission", [{"argv": a, "inputs": i, "timeout": t} for a, i, t in cases])
    assert real == [case in ADMITTED for case in cases]


@boundary
def test_receipt_names_are_the_real_substrates(tmp_path):
    keys = [KEY, "--json", "-h", "op/../../etc", "a\nb", "é ✓", "__proto__"]
    names = _real("receipt-names", {"root": str(tmp_path), "keys": keys})
    assert names == [hashlib.sha256(k.encode()).hexdigest() for k in keys]


@boundary
def test_the_substrate_request_digest_is_the_real_one(lab, tmp_path):
    """substrate_request_digest() against the real requestDigest(runSpec(run_args))."""
    cases = [
        (lab.executor(), request()),
        (lab.executor(), request(labels={"operation": "first"}, timeout_s=120, image=IMAGE)),
        (lab.executor(), request(allow=("api.example.com:443",))),
        (lab.executor(), request("k", *HOSTILE_ARGV, allow=("api.example.com:443", "b.example.org:8443"),
                                 allow_private=("ledger.internal:8443",))),
        (lab.executor(), request(inputs={"a_b/c+d-1.json": b"\0\xff", "__proto__": b"x"},
                                 allow_private=("ledger.internal:8443",))),
    ]
    args = []
    for i, (executor, req) in enumerate(cases):
        stage = tmp_path / f"stage{i}"
        stage.mkdir()
        args.append(executor.run_args(req, str(stage))[2:])
    assert _real("request-digest", args) == [e.substrate_request_digest(r) for e, r in cases]


@boundary
def test_a_real_claim_made_with_an_allowlist_is_not_an_empty_policys(lab, tmp_path):
    """The reviewer's case on the real substrate: a durable claim made under an
    allowlist, its runner stopped before any API call, no record."""
    executor, allowed = lab.executor(), request(allow=("api.example.com:443",))
    stage = tmp_path / "stage"
    stage.mkdir()
    claim = _real("claim", {"args": executor.run_args(allowed, str(stage))[2:]})
    assert claim["key"] == KEY and claim["request_sha256"] == executor.substrate_request_digest(allowed)
    assert claim["request_sha256"] != executor.substrate_request_digest(request())


@boundary
def test_a_paused_sender_is_never_reported_ended(lab, tmp_path):
    """The real runOnce paused after its claim, the runner's clock past the deadline,
    an empty cluster: everything a status can see says the run is over, yet the
    sender then creates its objects and completes. The executor passes on only the
    facts. (Blacksand's status said `ended: true` here until ff76485.)"""
    answer = _real("paused", {"dir": str(tmp_path)})
    authority = answer["status"]["authority"]
    assert authority == {"deadline": authority["deadline"], "past_deadline": True, "objects": [],
                         "foreign": [], "error": None}  # facts only, the contract since ff76485
    assert answer["after"] == {"complete": True, "status": "completed", "creates": 2}
    executor = lab.executor()
    executor._call = lambda *args: (0, json.dumps(answer["status"]).encode())
    status = executor.status("paused")
    assert status.state == "claimed" and status.objects == ()
    assert not any("ended" in f.name or "authority" in f.name for f in fields(status))


@boundary
def test_a_real_run_that_lost_its_api_after_dispatch_is_unknown(tmp_path):
    """The real substrate publishes a failed record with its objects still there;
    replayed through the real CLI, the executor reports unknown, not failed."""
    receipts = tmp_path / "receipts"
    subprocess.run([sys.executable, "-I", "-B", str(FAKE), "k8s", "setup", f"--receipts={receipts}"], check=True)
    executor = BlacksandExecutor([shutil.which("node"), str(WORKTREE / "src" / "main.ts")], receipts, REAL_IMAGE)
    req = RunRequest(run_key="lost-api", command=("true",), inputs={})
    stage = tmp_path / "stage"
    stage.mkdir()
    lost = _real("lost-api", {"args": executor.run_args(req, str(stage))[2:]})
    assert lost == {"status": "failed", "complete": False, "cleanup": "incomplete", "objects_left": 7}
    with pytest.raises(RunUnknown):
        executor.run(req)
    assert executor.launched("lost-api")


# -- deep: a real cluster ----------------------------------------------------------

# The shared lab cluster's in-use marker, held by whoever runs this test.
LAB_MARKER = Path(os.environ["EITL_LAB_MARKER"]) if os.environ.get("EITL_LAB_MARKER") else None
# The attempt runtime: the pinned Python image the executor defaults to.
DEEP_IMAGE = os.environ.get("EITL_BLACKSAND_IMAGE", RUNTIME_IMAGE)


@pytest.mark.deep
@pytest.mark.skipif(not (BLACKSAND and os.environ.get("BLACKSAND_KUBECTL")),
                    reason="EITL_BLACKSAND (the Blacksand worktree's ./blacksand) and BLACKSAND_KUBECTL")
def test_the_refunds_plugin_on_a_real_cluster(tmp_path):
    """Needs the lab cluster to itself: the caller holds its marker ($EITL_LAB_MARKER).
    The receipts root is provisioned here with `k8s setup --receipts`. The plugin
    runs its check and an attempt in the pinned Python runtime, with the configured
    interpreter, then loses an attempt's answer and reads it back from its receipt."""
    if LAB_MARKER is None or not LAB_MARKER.exists() or os.environ.get("EITL_LAB_HELD") != "1":
        pytest.skip("hold the lab VM's marker, name it in EITL_LAB_MARKER, and set EITL_LAB_HELD=1")
    from refunds.plugin import RefundsPlugin
    receipts = tmp_path / "receipts"
    subprocess.run([BLACKSAND, "k8s", "setup", f"--receipts={receipts}"], check=True,
                   env={k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "KUBECONFIG",
                                                                     "BLACKSAND_KUBECTL", "LIMA_HOME")})
    executor = BlacksandExecutor([BLACKSAND], receipts, DEEP_IMAGE)
    plugin = RefundsPlugin(TARGET, tmp_path / "plugin.sqlite3", identities=IDENTITIES, executor=executor,
                           execution=ExecutionConfig(interpreter=RUNTIME_PYTHON))
    check = plugin.check([], base_ref=plugin.describe()["source_ref"], idempotency_key=f"deep-{os.getpid()}")
    assert check["passed"], check["fast_tests"]
    assert check["execution"]["config"]["interpreter"] == list(RUNTIME_PYTHON)

    def attempt(key, cases=("case_001",)):
        op = plugin.submit_run({"kind": "baseline", "check_evidence_id": check["id"], "case_ids": list(cases),
                                "repeats": 1}, idempotency_key=f"{key}-{os.getpid()}")
        plugin.run_pending()
        (result,) = plugin.get_operation(op)["attempts"]
        return op, result

    op, result = attempt("deep")
    record = plugin._record(result["run_record_id"], "run_record")
    assert result["status"] == "succeeded" and result["counts_for_approval"], record["sandbox"]["error"]
    assert result["per_run_isolation"] is True and record["cleanup"] == "removed"
    assert record["sandbox"]["egress"] == "none" and record["sandbox"]["route"] is None
    assert record["image"] == DEEP_IMAGE and record["sandbox"]["image_resolved"] == DEEP_IMAGE
    assert result["output_digest"] and "out/decision.json" in record["effects"]
    assert executor.status(f"{op}/case_001/0").state == "completed"

    # The runner finishes, but its answer never arrives: read back, stored, counted.
    real, lost = executor._call, []

    def lose_first_run_answer(cli, *args):
        answer = real(cli, *args)
        if "run" in cli and not lost:
            lost.append(answer[0])
            return None, b""
        return answer
    executor._call = lose_first_run_answer
    op, result = attempt("deep-lost", ("case_002",))
    assert lost and result["status"] == "succeeded" and result["counts_for_approval"]
    record = plugin._record(result["run_record_id"], "run_record")
    assert record["request_digest"] == plugin._recorded_request(op, "case_002", 0).digest()


@pytest.mark.deep
@pytest.mark.skipif(not (BLACKSAND and os.environ.get("BLACKSAND_KUBECTL")),
                    reason="EITL_BLACKSAND and BLACKSAND_KUBECTL")
def test_native_check_loss_and_receipt_disappearance_are_read_only(tmp_path):
    """Real check result loss, immutable recovery and removal race, with the
    existing gVisor/floor boundary and full writable workspace access."""
    if LAB_MARKER is None or not LAB_MARKER.exists() or os.environ.get("EITL_LAB_HELD") != "1":
        pytest.skip("hold EITL_LAB_MARKER and set EITL_LAB_HELD=1")
    from refunds.plugin import RefundsPlugin
    receipts = tmp_path / "receipts"
    subprocess.run([BLACKSAND, "k8s", "setup", f"--receipts={receipts}"], check=True)
    executor = BlacksandExecutor([BLACKSAND], receipts, DEEP_IMAGE)
    target = tmp_path / "target"
    shutil.copytree(TARGET, target, ignore=shutil.ignore_patterns("tests", "__pycache__"))
    source = (target / "refunds/check_main.py").read_text()
    probe = '''
import socket
probe_socket = socket.socket()
probe_socket.settimeout(1)
try:
    probe_socket.connect(("10.43.0.10", 53))
    reached = True
except OSError:
    reached = False
finally:
    probe_socket.close()
Path("out").mkdir(exist_ok=True)
Path("out/workspace-access").write_text("full workspace access")
Path("out/lockdown.json").write_text(json.dumps({"direct_dns_reached": reached}))
'''
    source = source.replace('Path("out").mkdir()', 'Path("out").mkdir(exist_ok=True)')
    source = source.replace('if __name__ == "__main__":', probe + '\nif __name__ == "__main__":')
    (target / "refunds/check_main.py").write_text(source)
    p = RefundsPlugin(target, tmp_path / "plugin.sqlite3", identities=IDENTITIES, executor=executor,
                      execution=ExecutionConfig(interpreter=RUNTIME_PYTHON))
    base, patches = p.describe()["source_ref"], []
    real, calls = executor._call, []
    def lost(cli, *args):
        answer = real(cli, *args)
        calls.append(cli)
        if "run" in cli and "--replay-only" not in cli:
            return None, b""  # actual successful native check answer lost in transit
        return answer
    executor._call = lost
    result = p.check(patches, base_ref=base, idempotency_key="native-check")
    assert result["passed"]
    assert len([c for c in calls if "run" in c and "--replay-only" not in c]) == 1
    assert len([c for c in calls if "--replay-only" in c]) == 1
    body = json.loads(p._db.execute("SELECT run_request FROM check_receipts").fetchone()[0])
    req = p._request_from_body(body, "check/native-check")
    record, files = executor.read_receipt(req, budget_s=10, binding=body["executor"])
    assert record.per_run_isolation and record.cleanup == "removed"
    assert record.sandbox["egress"] == "none" and record.sandbox["canary_reached"] is False
    assert "gVisor" in record.sandbox["kernel"] and record.sandbox["floor"]
    assert files["out/workspace-access"] == b"full workspace access"
    assert json.loads(files["out/lockdown.json"]) == {"direct_dns_reached": False}
    # A copy of only this isolated receipt models deletion after status; the
    # original native receipt and plugin result remain retained.
    copied = tmp_path / "removed-receipts"
    shutil.copytree(receipts, copied)
    reader = BlacksandExecutor([BLACKSAND], copied, DEEP_IMAGE,
                               env={"PATH": os.environ["PATH"],
                                    "BLACKSAND_KUBECTL": '["/forbidden/no-kubernetes-during-read"]'})
    assert reader.status(req.run_key, budget_s=10).state == "completed"
    shutil.rmtree(copied / hashlib.sha256(req.run_key.encode()).hexdigest())
    with pytest.raises(RunUnknown):
        reader.read_receipt(req, budget_s=10, binding=body["executor"])
    assert sorted(x.name for x in copied.iterdir()) == ["READY"]
    assert p.check(patches, base_ref=base, idempotency_key="native-check") == result
    # A real plugin process dies after the native runner completed and before
    # its check record can commit. Recovery under changed settings is read-only.
    crash = tmp_path / "native-crash.py"
    crash.write_text("""import os, sys
from pathlib import Path
root, target, store, receipts, cli, image, base = sys.argv[1:]
sys.path[:0] = [str(Path(root)/"src"), str(Path(root)/"examples/refunds")]
from eitl.blacksand import BlacksandExecutor, RUNTIME_PYTHON
from eitl.execution import ExecutionConfig
from eitl.identity import LocalIdentities
from refunds.plugin import RefundsPlugin
p = RefundsPlugin(target, store, identities=LocalIdentities({}),
                  executor=BlacksandExecutor([cli], receipts, image),
                  execution=ExecutionConfig(interpreter=RUNTIME_PYTHON))
p._commit_check = lambda *args: os._exit(73)
p.check([], base_ref=base, idempotency_key="native-crashed-check")
""")
    died = subprocess.run([sys.executable, "-I", "-B", str(crash), str(Path(__file__).resolve().parents[1]),
                           str(target), str(tmp_path / "plugin.sqlite3"), str(receipts), BLACKSAND,
                           DEEP_IMAGE, base], capture_output=True, timeout=2400)
    assert died.returncode == 73, died.stderr.decode()
    changed = BlacksandExecutor([BLACKSAND], receipts, "registry.example/new@sha256:" + "b" * 64,
                                env={"PATH": os.environ["PATH"],
                                     "BLACKSAND_KUBECTL": '["/forbidden/no-dispatch-during-recovery"]'})
    changed.run = lambda *a, **k: pytest.fail("recovery called ordinary dispatch")
    recovered = RefundsPlugin(target, tmp_path / "plugin.sqlite3", identities=IDENTITIES, executor=changed,
                              execution=ExecutionConfig(interpreter=("/never/new/python",),
                                                        allow=("new.example:443",)), model="new-model")
    assert recovered.check([], base_ref=base, idempotency_key="native-crashed-check") == result
    assert recovered.check([], base_ref=base, idempotency_key="native-crashed-check") == result
    recovered.close()
    (tmp_path / "native-evidence.json").write_text(json.dumps({
        "check_id": result["id"], "run": record.as_dict(), "dispatches": 1,
        "check_replays": len([c for c in calls if "--replay-only" in c]),
        "lockdown": json.loads(files["out/lockdown.json"]), "removed_copy_relaunched": False,
        "native_process_death_exit": died.returncode, "crashed_check_recovered": True}, indent=2))
    p.close()
