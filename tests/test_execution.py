"""The local execution stub keeps the per-run contract it can keep, and says
which part it can't (per-run isolation)."""

import sys
from pathlib import Path

import pytest

from eitl.canonical import digest_bytes
from eitl.execution import ExecutionError, LocalExecutor, RunRequest

PY = (sys.executable, "-I", "-B", "-c")


def request(code, key="run-1", **kwargs):
    return RunRequest(run_key=key, command=(*PY, code), inputs={"in.txt": b"frozen"}, **kwargs)


def test_the_caller_environment_does_not_leak_into_an_attempt(monkeypatch):
    monkeypatch.setenv("PROVIDER_API_KEY", "secret-value")
    record, files = LocalExecutor().run(request(
        "import os, pathlib; pathlib.Path('env.txt').write_text(repr(dict(os.environ)))"))
    assert record.status == "succeeded"
    assert b"secret-value" not in files["env.txt"]


def test_frozen_inputs_are_read_only_and_listed_with_digests():
    record, files = LocalExecutor().run(request("open('inputs/in.txt', 'w').write('changed')"))
    assert record.status == "failed"
    assert record.input_digests == {"in.txt": digest_bytes(b"frozen")}
    assert b"PermissionError" in files["logs/stderr"]


def test_everything_an_attempt_writes_is_captured_as_effects():
    record, files = LocalExecutor().run(request(
        "import pathlib; pathlib.Path('outbox').mkdir(); "
        "pathlib.Path('outbox/refunds.jsonl').write_text('{}')"))
    assert files["outbox/refunds.jsonl"] == b"{}"
    assert record.effects["outbox/refunds.jsonl"] == digest_bytes(b"{}")


def test_each_attempt_gets_a_fresh_workspace_that_is_removed_after_capture():
    executor = LocalExecutor()
    first, _ = executor.run(request("open('state', 'w').write('1')", key="a"))
    second, files = executor.run(request("import os; print(os.path.exists('state'))", key="b"))
    assert first.sandbox_id != second.sandbox_id
    assert files["logs/stdout"].strip() == b"False"
    assert first.cleanup == second.cleanup == "removed"


def test_a_run_key_runs_at_most_once_and_no_payload_is_kept():
    executor = LocalExecutor()
    executor.run(request("open('out', 'w').write('sensitive')"))
    with pytest.raises(ExecutionError):
        executor.run(request("open('out', 'w').write('sensitive')"))
    assert not any(isinstance(v, (bytes, dict)) for v in vars(executor).values())


def test_a_run_key_is_not_consumed_when_setup_fails(monkeypatch):
    executor = LocalExecutor()
    with monkeypatch.context() as m:
        m.setattr("eitl.execution.tempfile.mkdtemp",
                  lambda **_: (_ for _ in ()).throw(OSError(28, "No space left on device")))
        with pytest.raises(OSError):
            executor.run(request("print(1)"))
    record, _ = executor.run(request("print(1)"))  # same key, now with space
    assert record.status == "succeeded"
    with pytest.raises(ExecutionError):
        executor.run(request("print(1)"))


def test_a_run_key_stays_consumed_when_capture_fails_after_the_process_ran(tmp_path, monkeypatch):
    marker = tmp_path / "ran.txt"
    req = request(f"open({str(marker)!r}, 'a').write('ran\\n')")
    real_write = Path.write_bytes

    def stdout_full(path, data):
        if path.parts[-2:] == ("logs", "stdout"):
            raise OSError(28, "No space left on device")
        return real_write(path, data)

    executor = LocalExecutor()
    with monkeypatch.context() as m:
        m.setattr(Path, "write_bytes", stdout_full)
        with pytest.raises(OSError):
            executor.run(req)
    with pytest.raises(ExecutionError):
        executor.run(req)  # it may have had effects, so it is never rerun
    assert marker.read_text().splitlines() == ["ran"]


def test_nested_inputs_are_read_only_too():
    req = RunRequest(run_key="n", command=(*PY, "open('inputs/code/mod.py', 'a').write('x')"),
                     inputs={"code/mod.py": b"print(1)"})
    record, files = LocalExecutor().run(req)
    assert record.status == "failed" and b"PermissionError" in files["logs/stderr"]
    with pytest.raises(ExecutionError):
        LocalExecutor().run(RunRequest(run_key="m", command=(*PY, "pass"),
                                       inputs={"../escape.py": b""}))


def test_a_hung_attempt_times_out():
    record, _ = LocalExecutor().run(request("import time; time.sleep(5)", timeout_s=1))
    assert record.status == "timed_out"


def test_the_stub_declares_it_does_not_isolate_runs_from_each_other():
    executor = LocalExecutor()
    assert executor.describe()["per_run_isolation"] is False
    record, _ = executor.run(request("pass"))
    assert record.per_run_isolation is False and record.sandbox_id.startswith("local:")


def test_the_local_executor_refuses_an_allowlist_it_cannot_enforce():
    """A subprocess has the host account's whole network: an allowlist would be a
    promise nothing keeps, so the request is refused before anything runs."""
    executor = LocalExecutor()
    for egress in ({"allow": ("api.example.com:443",)}, {"allow_private": ("ledger.internal:8443",)}):
        with pytest.raises(ExecutionError, match="no network policy"):
            executor.run(request("open('ran', 'w')", **egress))
        assert not executor.launched("run-1")
    assert LocalExecutor().describe()["network_policy"] == "unrestricted"
