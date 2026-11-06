"""Kill/restart the production operator process with retained queued work."""

import json
import os
import select
import subprocess
import sys
import time
from eitl.canonical import digest
from eitl.remote_contract import SCHEMA, request_id
from remote_support import Lab, ROOT, IDENTITIES, TARGET
from refunds.plugin import RefundsPlugin
from test_attempt_recovery import Lab as ReceiptLab, FAKE_EXECUTION


def test_operator_process_death_retains_original_queue_and_receipts(tmp_path):
    operator = tmp_path / "operator"
    operator.mkdir()
    receipt = ReceiptLab(operator)
    def factory():
        return RefundsPlugin(TARGET, operator / "plugin.sqlite3", identities=IDENTITIES,
                             executor=receipt.executor(), execution=FAKE_EXECUTION)
    lab = Lab(tmp_path / "https", factory=factory)
    child = None
    try:
        lab.resource.stop()
        args = {"patches": [], "base_ref": lab.base, "idempotency_key": "persisted-original"}
        body = {"schema": SCHEMA, "actor": "bot", "request_id": request_id("check", "bot", args), **args}
        status, result = lab.client.call("check", body)
        assert status == 200 and result["result"]["state"] == "queued"
        assert receipt.launches() == 0
        lab.server.shutdown()
        lab.server.server_close()
        script = tmp_path / "operator.py"
        public = tmp_path / "public.json"
        public.write_text(json.dumps({"keys": lab.public_keys, "cases": {k: sorted(v) for k, v in lab.case_grants.items()}}))
        script.write_text(f'''
import json,sys,ssl
from pathlib import Path
sys.path[:0]={[str(ROOT/'src'),str(ROOT/'examples/refunds'),str(ROOT/'tests'),str(ROOT/'examples/refunds/tests')]!r}
from remote_support import IDENTITIES,TARGET
from test_attempt_recovery import Lab as ReceiptLab,FAKE_EXECUTION
from refunds.plugin import RefundsPlugin
from refunds.service import contract
from eitl.operator.auth import ResourceAuthority
from eitl.operator.resource import Resource,ResourceServer
from eitl.git import Repo
v=json.loads(Path({str(public)!r}).read_text())
receipt=ReceiptLab.__new__(ReceiptLab);receipt.dir=Path({str(operator)!r});receipt.receipts=receipt.dir/'receipts'
def plugin():return RefundsPlugin(TARGET,receipt.dir/'plugin.sqlite3',identities=IDENTITIES,executor=receipt.executor(),execution=FAKE_EXECUTION)
def auth(n,s):return ResourceAuthority({lab.issuer!r},'urn:run.blacksand:'+n,'eitl',frozenset([s]),v['keys'])
r=Resource(plugin_factory=plugin,contract=contract(),queue_path={str(lab.resource.queue_path)!r},repository='configured/repository',
 repo=Repo({str(lab.repo.path)!r}),plugin_auth=auth('plugin','plugin.call'),source_auth=auth('source','source.write'),
 actors=v['cases'],case_grants={{k:set(x) for k,x in v['cases'].items()}},source_actors={{'bot'}},source_refs={{'refs/heads/main'}})
tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);tls.load_cert_chain({str(lab.ca)!r},{str(lab.key)!r})
s=ResourceServer(('127.0.0.1',{lab.resource_port}),resource=r,tls=tls,authority='localhost:{lab.resource_port}')
r.start(tick_s=.01,recovery_s=.1)
print('ready',flush=True)
s.serve_forever(poll_interval=.05)
''')
        log = (tmp_path / "operator.log").open("wb")
        def start():
            p = subprocess.Popen([sys.executable, "-I", "-B", str(script)], stdout=subprocess.PIPE, stderr=log,
                env={k: v for k, v in os.environ.items() if k in {"PATH", "TMPDIR", "LANG"}})
            assert select.select([p.stdout], [], [], 10)[0]
            assert p.stdout.readline() == b"ready\n"
            return p
        child = start()
        check = lab.plugin.check([], base_ref=lab.base, idempotency_key="persisted-original")
        assert check["passed"] and receipt.launches() == 1
        child.kill()
        child.wait(timeout=5)
        child = start()
        assert lab.plugin.read_check(idempotency_key="persisted-original", request_digest=digest({
            "patches": [], "base_ref": lab.base})) == check
        assert lab.plugin.check([], base_ref=lab.base, idempotency_key="persisted-original") == check
        request = {"kind": "baseline", "check_evidence_id": check["id"], "case_ids": ["case_002"], "repeats": 1}
        op = lab.plugin.submit_run(request, idempotency_key="persisted-submit")
        until = time.monotonic() + 10
        while lab.plugin.get_operation(op)["status"] not in {"succeeded", "failed"}:
            assert time.monotonic() < until
            time.sleep(.02)
        child.kill()
        child.wait(timeout=5)
        child = start()
        assert lab.plugin.submit_run(request, idempotency_key="persisted-submit") == op
        assert lab.plugin.get_operation(op)["status"] == "succeeded"
        assert receipt.launches() == 2
        child.kill()
        child.wait(timeout=5)
        log.close()
        assert b"Traceback" not in (tmp_path / "operator.log").read_bytes()
    finally:
        if child and child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        lab.close()
