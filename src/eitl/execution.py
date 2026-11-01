"""Execution interface: where one case attempt runs.

Per-run mode, as a sandbox substrate provides it: each attempt gets its own
writable workspace; frozen inputs are mounted read-only and listed with
digests; everything the attempt writes is captured as its effects; and the run
record names the sandbox that actually ran it. The caller (a target's plugin)
stays outside the sandbox and holds the results.

LocalExecutor is the development stub: a scrubbed subprocess in a fresh
temporary directory. It is honest about what it is not: one user account, no
network policy, so it declares per_run_isolation False. A Kubernetes or VM
substrate implements the same run() with create, wait, capture and destroy.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from .canonical import digest, digest_bytes
from .ids import timestamp, utc_now


@dataclass(frozen=True)
class RunRequest:
    run_key: str  # the caller's idempotency key for this attempt
    command: tuple[str, ...]  # run with the workspace as the working directory
    inputs: Mapping[str, bytes]  # frozen inputs, mounted read-only under inputs/
    image: str | None = None  # image digest, for substrates that use one
    timeout_s: int = 60
    labels: Mapping[str, str] = field(default_factory=dict)  # caller ids: operation, case, repeat

    def digest(self) -> str:
        return digest({
            "command": list(self.command),
            "inputs": {name: digest_bytes(data) for name, data in sorted(self.inputs.items())},
            "image": self.image,
            "timeout_s": self.timeout_s,
            "labels": dict(self.labels),
        })


@dataclass(frozen=True)
class RunRecord:
    run_key: str
    request_digest: str
    labels: dict
    substrate: str
    adapter_version: str
    sandbox_id: str
    per_run_isolation: bool
    image: str | None
    input_digests: dict
    started_at: str
    ended_at: str
    status: str  # succeeded | failed | timed_out
    exit_code: int | None
    effects: dict  # path -> digest of every file the attempt wrote
    effects_digest: str
    cleanup: str

    def as_dict(self) -> dict:
        return dict(self.__dict__)


class ExecutionError(Exception):
    pass


class Executor(Protocol):
    def describe(self) -> dict: ...

    def run(self, request: RunRequest) -> tuple[RunRecord, dict[str, bytes]]:
        """Run once per run_key; returns the record and the captured files."""
        ...

    def launched(self, run_key: str) -> bool:
        """Whether this run key was launched, so an error may follow real effects."""
        ...


class LocalExecutor:
    substrate = "local-subprocess"
    version = "0.1"

    def __init__(self, root: str | os.PathLike | None = None):
        self._root = Path(root) if root else None
        # Run keys only: captured files go to the caller and are not kept here.
        # Durable claims and receipts are the caller's (the plugin's store).
        self._used_keys: set[str] = set()

    def describe(self) -> dict:
        return {
            "substrate": self.substrate,
            "adapter_version": self.version,
            "per_run_isolation": False,  # same user account; separate directories only
            "network_policy": "none",
            # The runtime that executes attempts; a container substrate reports an image digest.
            "runtime": f"{sys.implementation.name} {sys.version}",
        }

    def launched(self, run_key: str) -> bool:
        return run_key in self._used_keys

    def run(self, request: RunRequest) -> tuple[RunRecord, dict[str, bytes]]:
        """A run key executes at most once.

        The key is consumed when the process is launched. A failure before that
        (a full disk while preparing the workspace, say) leaves it free to retry.
        Once launched, the key stays consumed even if capturing the result fails,
        because the attempt may have had effects; a repeat is refused, never rerun.
        """
        if request.run_key in self._used_keys:
            raise ExecutionError("run key already used")
        request_digest = request.digest()
        workspace = Path(tempfile.mkdtemp(prefix="eitl-run-", dir=self._root))
        try:
            record, files = self._run_in(workspace, request, request_digest)
        finally:
            _make_removable(workspace)
            shutil.rmtree(workspace, ignore_errors=True)
        record = RunRecord(**{**record.as_dict(),
                              "cleanup": "removed" if not workspace.exists() else "left"})
        return record, files

    def _run_in(self, workspace: Path, request: RunRequest, request_digest: str):
        inputs = workspace / "inputs"
        inputs.mkdir()
        for name, data in request.inputs.items():
            parts = name.split("/")
            if name.startswith("/") or any(p in ("", ".", "..") or p.startswith(".") for p in parts):
                raise ExecutionError("input names are relative paths without dot segments")
            target = inputs.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        # Frozen inputs: read-only files in read-only directories.
        for path in sorted(inputs.rglob("*"), reverse=True):
            path.chmod(0o555 if path.is_dir() else 0o444)
        inputs.chmod(0o555)
        (workspace / "tmp").mkdir()
        # A scrubbed environment: no credentials or tokens from the caller leak in.
        env = {"PATH": os.defpath, "HOME": str(workspace), "TMPDIR": str(workspace / "tmp"),
               "LC_ALL": "C.UTF-8"}
        started = utc_now()
        self._used_keys.add(request.run_key)  # execution starts now
        try:
            done = subprocess.run(
                list(request.command), cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                capture_output=True, timeout=request.timeout_s, check=False,
            )
            status = "succeeded" if done.returncode == 0 else "failed"
            exit_code, stdout, stderr = done.returncode, done.stdout, done.stderr
        except subprocess.TimeoutExpired as expired:
            status, exit_code = "timed_out", None
            stdout, stderr = expired.stdout or b"", expired.stderr or b""
        # Streams are captured like any other output, so they stay with the caller.
        (workspace / "logs").mkdir(exist_ok=True)
        (workspace / "logs" / "stdout").write_bytes(stdout)
        (workspace / "logs" / "stderr").write_bytes(stderr)
        ended = utc_now()
        _make_removable(inputs)
        files = {
            str(path.relative_to(workspace)): path.read_bytes()
            for path in sorted(workspace.rglob("*"))
            if path.is_file() and inputs not in path.parents
        }
        effects = {name: digest_bytes(data) for name, data in files.items()}
        record = RunRecord(
            run_key=request.run_key,
            request_digest=request_digest,
            labels=dict(request.labels),
            substrate=self.substrate,
            adapter_version=self.version,
            sandbox_id=f"local:{workspace.name}",
            per_run_isolation=False,
            image=request.image,
            input_digests={n: digest_bytes(d) for n, d in sorted(request.inputs.items())},
            started_at=timestamp(started),
            ended_at=timestamp(ended),
            status=status,
            exit_code=exit_code,
            effects=effects,
            effects_digest=digest(effects),
            cleanup="pending",
        )
        return record, files


def _make_removable(path: Path) -> None:
    for item in [path, *path.rglob("*")] if path.exists() else []:
        if item.is_dir():
            item.chmod(0o755)
