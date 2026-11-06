"""An explicit receipt read is never dispatch, including removal races."""

import hashlib
import os
import json
import shutil
from dataclasses import replace

import pytest

from eitl.blacksand import BlacksandExecutor, RequestChanged, RunUnknown
from test_blacksand_executor import BLACKSAND, REAL_IMAGE, Lab, _real, boundary, request


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


@pytest.mark.parametrize("damage", ["root", "key", "claim", "record", "incomplete", "malformed",
                                    "identity", "artifact", "older"])
def test_explicit_read_cannot_dispatch_when_receipt_is_unavailable(damage, lab):
    executor, req = lab.executor(), request()
    if damage not in ("root", "key"):
        executor.run(req)
    receipt = lab.receipt(req.run_key)
    if damage == "root":
        shutil.rmtree(lab.receipts)
    elif damage == "claim":
        (receipt / "claim.json").unlink()
    elif damage in ("record", "incomplete"):
        (receipt / "record.json").unlink()
    elif damage == "malformed":
        (receipt / "record.json").write_text("{")
    elif damage == "identity":
        path = receipt / "record.json"
        body = json.loads(path.read_text())
        body["run"]["id"] = "b" * 12
        path.write_text(json.dumps(body))
    elif damage == "artifact":
        path = receipt / "files" / "out" / "argv.json"
        path.write_bytes(b"changed")
    elif damage == "older":
        lab.control(reject_replay=True)
    before = {str(p.relative_to(lab.receipts)): p.read_bytes() for p in lab.receipts.rglob("*") if p.is_file()}
    launches = lab.launches()
    with pytest.raises(RunUnknown):
        executor.read_receipt(req, budget_s=5)
    assert lab.launches() == launches
    assert {str(p.relative_to(lab.receipts)): p.read_bytes() for p in lab.receipts.rglob("*") if p.is_file()} == before
    if damage == "root":
        assert not lab.receipts.exists()
    if damage == "key":
        assert not receipt.exists()
    assert "--replay-only" in lab.calls()[-1]["argv"]


def test_completed_status_does_not_authorize_dispatch_after_receipt_disappears(lab):
    executor, req = lab.executor(), request()
    executor.run(req)
    assert executor.status(req.run_key).state == "completed"
    shutil.rmtree(lab.receipt(req.run_key))
    with pytest.raises(RunUnknown):
        executor.read_receipt(req, budget_s=5)
    assert not lab.receipt(req.run_key).exists() and lab.launches() == 1


@boundary
@pytest.mark.parametrize("failed", [False, True])
def test_real_receiver_protocol_digest_and_cli_replay(tmp_path, failed):
    receipts = tmp_path / "receipts"
    receipts.mkdir()
    (receipts / "READY").write_text("ready\n")
    executor = BlacksandExecutor([BLACKSAND], receipts, REAL_IMAGE,
                                 env={"PATH": os.environ['PATH'],
                                      "BLACKSAND_KUBECTL": '["/missing/forbidden-kubectl"]'})
    req = request(image=REAL_IMAGE)
    stage = tmp_path / "stage"
    stage.mkdir()
    args = executor.run_args(req, str(stage))[2:]
    proof = _real("receipt-replay", {"args": args, "failed": failed})
    assert proof["digest"] == executor.substrate_request_digest(req) == proof["replay_digest"]
    assert proof["replayed"] == proof["record"] and proof["forbidden_calls"] == 0
    original = executor.read_receipt(req, budget_s=10)
    assert original[0].status == ("failed" if failed else "succeeded")
    assert executor.read_receipt(req, budget_s=10) == original
    with pytest.raises(RequestChanged):
        executor.read_receipt(replace(req, labels={"changed": "yes"}), budget_s=10)
    shutil.rmtree(receipts / hashlib.sha256(req.run_key.encode()).hexdigest())
    with pytest.raises(RunUnknown):
        executor.read_receipt(req, budget_s=10)
    assert list(receipts.iterdir()) == [receipts / "READY"]


def test_explicit_read_bounds_termination_and_kill_wait(lab, monkeypatch):
    import subprocess
    waits = []
    class Stalled:
        returncode = -9
        def __init__(self, *args, **kwargs):
            pass
        def communicate(self, timeout=None):
            waits.append(timeout)
            raise subprocess.TimeoutExpired("receipt", timeout)
        terminate = kill = lambda self: None
    monkeypatch.setattr("eitl.blacksand.subprocess.Popen", Stalled)
    with pytest.raises(RunUnknown):
        lab.executor().read_receipt(request(), budget_s=10)
    assert len(waits) == 3 and all(t is not None and t > 0 for t in waits)
    assert abs(sum(waits) - 10) < 1e-9 and waits[1] <= 2 and waits[2] <= 2
