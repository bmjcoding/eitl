"""A stand-in for `blacksand k8s` (Blacksand's substrates/kubernetes: its command
adapter and receipts, as of Blacksand main ff76485).

It keeps the CLI contract the executor relies on, with the cluster replaced by
a local subprocess: the global CLI dropping `--json`, `--help` and `-h` from
anywhere in the arguments; `--name=value` and `--name value` options, unknown
ones refused; a receipts root that must carry READY; the claim as one mkdir of
<receipts>/<sha256(key)>, claim.json before anything runs, record.json renamed
in last; the same key and request answered from the receipt, a claim with no
record refused as `claimed`, a changed request as `request-changed` (exit 4,
error envelope); and `status --key` with the claimed run's facts (deadline,
past_deadline, objects, foreign, error), never whether its authority ended.

Test controls live in control.json beside the receipts root; every call is
logged to calls.jsonl there, and every launch to launches.jsonl.
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

GLOBAL = {"--json", "--help", "-h"}
RUN_OPTIONS = {"agent", "argv", "input", "image", "timeout", "allow", "allow-private", "key", "receipts",
               "out", "route", "model", "grant-model", "repo", "prompt", "prompt-file", "tools-image",
               "proxy-image", "max-model-requests", "replay-only"}
MULTIPLE = {"input", "allow", "allow-private", "route", "grant-model"}
SANDBOX_RUNTIME = "blacksand-sandbox"
PROXY_IMAGE = "docker.io/library/node@sha256:8a32c8cf649a49915a66e81e7a609223c708d0adabf288ee3f4077d765542f85"
# run.ts's admission limits (checkCommand, checkSpec); the boundary test holds them to the real ones.
INPUT_SEGMENT = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._+-]*$")
MAX_ARGV_BYTES, MAX_INPUT_BYTES, MAX_INPUT_FILES = 64 * 1024, 768 * 1024, 1000


class Refused(Exception):
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def iso(moment):
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def sha256(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode()).hexdigest()


def parse(args, known):
    """node:util parseArgs, strict: string options only, no positionals."""
    values, rest = {}, list(args)
    while rest:
        arg = rest.pop(0)
        if not arg.startswith("--"):
            raise Refused("failed", f"Unexpected argument '{arg}'")
        name, eq, value = arg[2:].partition("=")
        if name not in known:
            raise Refused("failed", f"Unknown option '--{name}'")
        if name == "replay-only":
            if eq:
                raise Refused("usage", "--replay-only is boolean")
            values[name] = True
            continue
        if not eq:
            if not rest:
                raise Refused("failed", f"Option '--{name}' needs a value")
            value = rest.pop(0)
        if name in MULTIPLE:
            values.setdefault(name, []).append(value)
        elif name in values:
            raise Refused("failed", f"--{name} given twice")
        else:
            values[name] = value
    return values


def admit(argv, inputs, timeout):
    """run.ts checkSpec for a command: refused before anything is claimed."""
    if not argv or any(not isinstance(a, str) or "\0" in a for a in argv):
        raise Refused("failed", "a command needs an argv: one or more arguments, none with a NUL")
    if len("".join(argv).encode()) > MAX_ARGV_BYTES:
        raise Refused("failed", f"a command's argv is over {MAX_ARGV_BYTES} bytes")
    if len(inputs) > MAX_INPUT_FILES:
        raise Refused("failed", f"a command takes at most {MAX_INPUT_FILES} input files")
    if sum(len(d) for d in inputs.values()) > MAX_INPUT_BYTES:
        raise Refused("failed", f"a command's input files are over {MAX_INPUT_BYTES} bytes in all")
    for name in inputs:
        if len(name) > 255 or not all(INPUT_SEGMENT.fullmatch(part) for part in name.split("/")):
            raise Refused("failed", f"input {name!r}: a relative path of plain segments")
        if any(other.startswith(name + "/") for other in inputs):
            raise Refused("failed", f"input {name!r} is both a file and a directory")
    if not isinstance(timeout, int) or not 10 <= timeout <= 24 * 3600:
        raise Refused("failed", "timeout must be 10 s to 24 h")


def root_of(values):
    return Path(values.get("receipts") or os.environ.get("BLACKSAND_RECEIPTS") or "/nonexistent").resolve()


def control(root):
    path = root.parent / "control.json"
    return json.loads(path.read_text()) if path.exists() else {}


def publish(path, data):
    tmp = path.with_name(path.name + ".partial")
    tmp.write_bytes(data)
    tmp.rename(path)


def read_json(path):
    return json.loads(path.read_text()) if path.exists() else None


def run(values, as_json):
    root = root_of(values)
    ctl = control(root)
    if values.get("out") is not None and values.get("key") is not None:
        raise Refused("usage", "give --key or --out, not both")
    if values.get("agent") != "command" or "key" not in values:
        raise Refused("usage", "this fake runs --agent command --key only")
    argv = json.loads(values.get("argv", "null"))
    if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
        raise Refused("usage", "--argv needs a JSON list of one or more strings")
    image = values.get("image", "")
    if "@sha256:" not in image:
        raise Refused("failed", "an image isn't pinned by digest")
    inputs, staged = {}, {}
    for value in values.get("input", []):
        at = value.find("=")
        name, file = value[:at], value[at + 1:]
        if at < 1 or not file:
            raise Refused("usage", "--input needs PATH=FILE")
        if name in inputs:
            raise Refused("usage", f"--input {name} is given twice")
        inputs[name] = Path(file).read_bytes()
        staged[name] = sha256(inputs[name])
    text = values.get("timeout", "1800")
    timeout = int(text) if re.fullmatch(r"[0-9]+", text) else None
    admit(argv, inputs, timeout)
    if values.get("route") or values.get("model") or values.get("grant-model"):
        raise Refused("usage", "this fake runs commands without a model route")
    proxy_image = values.get("proxy-image", PROXY_IMAGE)
    allow = ([{"host": a.rpartition(":")[0], "port": int(a.rpartition(":")[2]), "private": False}
              for a in values.get("allow", [])]
             + [{"host": a.rpartition(":")[0], "port": int(a.rpartition(":")[2]), "private": True}
                for a in values.get("allow-private", [])])
    # run.ts requestDigest over the spec command.ts runSpec builds (a command with no route).
    request = sha256(json.dumps({
        "repo": None, "agent": "command", "model": None, "models": [], "routes": [], "allow": allow,
        "image": image, "toolsImage": None, "proxyImage": proxy_image, "timeoutSeconds": timeout,
        "maxModelRequests": int(values.get("max-model-requests", "2000")), "slackSeconds": 300,
        "prompt_sha256": sha256(""), "command": {"argv": argv, "inputs": staged},
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    if not (root / "READY").exists():
        raise Refused("failed", f"the receipts root {root} isn't provisioned (no READY marker)")
    key = values["key"]
    out = root / sha256(key)
    if values.get("replay-only"):
        if ctl.get("reject_replay"):
            raise Refused("usage", "Unknown option '--replay-only'")
        try:
            claim, record = read_json(out / "claim.json"), read_json(out / "record.json")
            if not isinstance(claim, dict) or claim.get("schema") != "blacksand.claim/1" or claim.get("key") != key:
                raise Refused("claimed", "no matching claim")
            if claim.get("request_sha256") != request:
                raise Refused("request-changed", "claimed for a different request")
            if (not isinstance(record, dict) or record.get("schema") != "blacksand.run/1"
                    or record["run"]["key"] != key or record["run"]["id"] != claim["run_id"]
                    or record["run"]["request_sha256"] != request
                    or record["times"]["deadline"] != claim["deadline"]):
                raise Refused("claimed", "no matching record")
            return finish(record, as_json)
        except (OSError, ValueError, KeyError, TypeError):
            raise Refused("claimed", "unreadable receipt") from None
    try:
        out.mkdir(mode=0o700)
    except FileExistsError:
        claim, record = read_json(out / "claim.json"), read_json(out / "record.json")
        if claim and claim["request_sha256"] != request:
            raise Refused("request-changed", "claimed for a different request") from None
        if not record or not claim:
            raise Refused("claimed", "claimed with no record: its outcome is unknown") from None
        return finish(record, as_json)
    started = datetime.now(UTC)
    run_id = os.urandom(6).hex()
    deadline = started + timedelta(seconds=ctl.get("deadline_offset_s", timeout + 300))
    publish(out / "claim.json", json.dumps({
        "schema": "blacksand.claim/1", "key": key, "request_sha256": request, "run_id": run_id,
        "claimed_at": iso(started), "deadline": iso(deadline)}).encode())
    if ctl.get("crash_after_claim"):
        os._exit(137)  # the runner dies between its claim and its record

    with (root.parent / "launches.jsonl").open("a") as log:
        log.write(json.dumps({"key": key}) + "\n")
    with tempfile.TemporaryDirectory() as tmp:
        workspace, home = Path(tmp, "workspace"), Path(tmp, "home")
        home.mkdir()
        for name, data in inputs.items():
            target = workspace / "inputs" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        (workspace / "inputs").mkdir(parents=True, exist_ok=True)
        for path in sorted((workspace / "inputs").rglob("*"), reverse=True):
            path.chmod(0o555 if path.is_dir() else 0o444)
        (workspace / "inputs").chmod(0o555)
        env = {"PATH": os.defpath, "HOME": str(home), "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
        try:
            if ctl.get("force_timeout"):  # the command runs past its limit, without the wait
                raise subprocess.TimeoutExpired(argv, timeout)
            done = subprocess.run(argv, cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=timeout, check=False)
            status, exit_status, stdout, stderr = "completed", done.returncode, done.stdout, done.stderr
        except subprocess.TimeoutExpired as expired:
            status, exit_status = "timed_out", None
            stdout, stderr = expired.stdout or b"", expired.stderr or b""
        files = []
        (out / "files").mkdir()
        for path in sorted(workspace.rglob("*")):
            rel = path.relative_to(workspace).as_posix()
            if rel == "inputs" or rel.startswith("inputs/") or not path.is_file() or path.is_symlink():
                continue
            data = path.read_bytes()
            target = out / "files" / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            files.append({"path": rel, "sha256": sha256(data), "bytes": len(data)})
        for path in sorted((workspace / "inputs").rglob("*"), reverse=True):
            path.chmod(0o755 if path.is_dir() else 0o644)
        (workspace / "inputs").chmod(0o755)
    artifacts = []
    for name, data in (("agent.stderr", stderr), ("agent.stdout", stdout)):
        (out / name).write_bytes(data)
        artifacts.append({"file": name, "sha256": sha256(data), "bytes": len(data)})
    runtime = ctl.get("runtime_class", SANDBOX_RUNTIME)
    record = {
        "schema": "blacksand.run/1",
        "blacksand": {"version": "0.0.0-fake", "commit": None},
        "run": {"id": run_id, "key": key, "request_sha256": request, "status": status,
                "complete": status == "completed", "error": None if status == "completed" else "timed out"},
        "substrate": {"kind": "kubernetes", "adapter": "substrate-k8s", "mode": "per-run"},
        "times": {"started": iso(started), "sandbox_ready": iso(started), "agent_started": iso(started),
                  "agent_ended": iso(datetime.now(UTC)), "ended": iso(datetime.now(UTC)),
                  "deadline": iso(deadline)},
        "cluster": {"server_version": "v1.34.1+k3s1", "node": {
            "name": "lab-node", "os_image": "fake", "kernel": "6.8", "container_runtime": "containerd",
            "architecture": "arm64"}},
        "sandbox": {
            "namespace": "blacksand-runs", "name": f"s{run_id}", "uid": f"sbx-{run_id}",
            "pod_uid": f"pod-{run_id}", "runtime_class": runtime, "runtime_handler": runtime,
            "observed": {"uid": "1000", "kernel": "4.4.0",
                         "dmesg": ctl.get("dmesg", "[    0.000000] Starting gVisor...")},
            "controller_image": None,
            "floor": {"node_label": ctl.get("floor", "floor-abc123"), "canary": "10.43.0.10:53",
                      "canary_reached": False},
            "left_running": 0},
        "image": {"requested": image, "resolved": image, "matches": True, "tools": None},
        "proxy": {"pod": f"p{run_id}", "pod_uid": f"proxy-{run_id}", "image": proxy_image, "resolved": proxy_image,
                  "matches": True, "source_sha256": "0" * 64},
        "policy": {"allow": allow, "route": None, "models": [], "limits": {},
                   "effective_sha256": "e" * 64, "inputs_sha256": "f" * 64},
        "source": {"repo": None, "kind": "none", "base": None},
        "agent": {"name": "command", "model": None, "route": None, "settings": {},
                  "exit_status": exit_status, "env_names": ["HOME", "PATH"]},
        "command": {"argv_sha256": sha256(json.dumps(argv, ensure_ascii=False, separators=(",", ":"))),
                    "argc": len(argv), "inputs": staged},
        "egress": {"allowed": 0, "denied": 0, "denied_hosts": {}, "model_calls": [],
                   "audit": {"entries": 2, "sealed": True, "problems": []}},
        "result": {"patch": None, "patch_files": None, "ignored_files": None, "skipped_entries": 0,
                   "files": files},
        "artifacts": artifacts,
        "cleanup": ctl.get("cleanup", {"status": "verified-absent", "remaining": [], "foreign": []}),
    }
    if ctl.get("lost_api"):  # the API went away after dispatch: nothing frozen, sealed or removed
        record["run"].update(status="failed", complete=False, error="API unavailable after dispatch")
        record["sandbox"]["left_running"] = None
    tamper = ctl.get("tamper")
    if tamper == "argv":
        record["command"]["argv_sha256"] = "0" * 64
    elif tamper == "route":
        record["policy"]["route"] = {"kind": "anthropic", "origin": "https://api.anthropic.com",
                                     "base_path": "", "secret": "anthropic-key"}
    elif tamper == "file" and files:
        (out / "files" / files[0]["path"]).write_bytes(b"not what the record says")
    if ctl.get("hold_record"):
        # The runner pauses after its command, before publishing: a test releases
        # record.held into record.json later, as the resumed sender would.
        publish(out / "record.held", json.dumps(record, indent=2).encode())
        os._exit(137)
    publish(out / "record.json", json.dumps(record, indent=2).encode())
    return finish(record, as_json)


def finish(record, as_json):
    if as_json:
        sys.stdout.write(json.dumps(record, indent=2) + "\n")
    passed = (record["run"]["complete"] and record["agent"]["exit_status"] == 0
              and record["cleanup"]["status"] == "verified-absent")
    return 0 if passed else 4


def status(values):
    root = root_of(values)
    ctl = control(root)
    key = values["key"]
    out = root / sha256(key)
    claim, record = read_json(out / "claim.json"), read_json(out / "record.json")
    state = "unclaimed" if not out.exists() else "completed" if record else "claimed"
    authority = None
    if state == "claimed" and claim:
        past = datetime.fromisoformat(claim["deadline"]) <= datetime.now(UTC)
        objects = ctl.get("objects", [])
        if objects is None:
            authority = {"deadline": claim["deadline"], "past_deadline": past, "objects": None,
                         "foreign": None, "error": "the cluster didn't answer"}
        else:
            authority = {"deadline": claim["deadline"], "past_deadline": past, "objects": objects,
                         "foreign": [], "error": None}
    sys.stdout.write(json.dumps({"schema": "blacksand.receipt/1", "key": key, "receipt": str(out),
                                 "state": state, "claim": claim, "record": record,
                                 "authority": authority}) + "\n")
    return 0


def main(args):
    as_json = "--json" in args
    args = [a for a in args if a not in GLOBAL]  # src/cli.ts, for every non-passthrough command
    if args[:1] != ["k8s"] or len(args) < 2:
        raise Refused("usage", "usage: blacksand k8s run|status|setup")
    verb, rest = args[1], args[2:]
    if verb == "setup":
        root = root_of(parse(rest, {"receipts"}))
        root.mkdir(parents=True, exist_ok=True)
        (root / "READY").write_text("ready\n")
        return 0
    values = parse(rest, RUN_OPTIONS if verb == "run" else {"key", "receipts"})
    root = root_of(values)
    if root.parent.exists():
        with (root.parent / "calls.jsonl").open("a") as log:
            log.write(json.dumps({"argv": sys.argv[1:], "env": dict(os.environ),
                                  "inputs": {v[:v.find("=")]: sha256(Path(v[v.find("=") + 1:]).read_bytes())
                                             for v in values.get("input", [])}}) + "\n")
    if verb == "run":
        return run(values, as_json)
    if verb == "status" and "key" in values:
        return status(values)
    raise Refused("usage", "usage: blacksand k8s run|status|setup")


if __name__ == "__main__":
    try:
        code = main(sys.argv[1:])
    except Refused as refused:
        if "--json" in sys.argv:
            sys.stdout.write(json.dumps({"schema": "blacksand.error/1",
                                         "blacksand": {"version": "0.0.0-fake", "commit": None},
                                         "error": {"code": refused.code, "text": str(refused)}}) + "\n")
        sys.stderr.write(f"blacksand: {refused}\n")
        code = 2 if refused.code == "usage" else 4
    sys.exit(code)
