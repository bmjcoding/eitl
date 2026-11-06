"""Native partial boundary: credential-free client Pod -> real proxy -> production
operator resource/runner -> Blacksand gVisor sandbox. Full platform deployment,
Temporal mTLS, CNI/backup gate are separate; this fixture is deliberately narrow."""

import ast
import json
import os
import secrets
import subprocess
import time
from pathlib import Path

import pytest

from eitl.blacksand import RUNTIME_IMAGE, RUNTIME_PYTHON, BlacksandExecutor
from eitl.execution import ExecutionConfig
from refunds.plugin import RefundsPlugin
from remote_support import Lab, ROOT, IDENTITIES, TARGET

pytestmark = pytest.mark.deep


def test_remote_client_pod_operator_sandbox_and_receipt_path(tmp_path):
    marker = os.environ.get("EITL_LAB_MARKER")
    if not marker or not Path(marker).exists() or os.environ.get("EITL_LAB_HELD") != "1":
        pytest.skip("requires explicitly owned native lab")
    cli, kubectl = os.environ.get("EITL_BLACKSAND"), os.environ.get("BLACKSAND_KUBECTL")
    if not cli or not kubectl:
        pytest.skip("requires actual Blacksand executable and lab kubectl")
    kube_argv = json.loads(kubectl)
    def k(*args, data=None, timeout=45):
        done = subprocess.run([*kube_argv, *args], input=json.dumps(data).encode() if data else None,
                              capture_output=True, timeout=timeout)
        assert done.returncode == 0, done.stderr.decode()[:300]
        return done.stdout
    env = {v: os.environ[v] for v in ("PATH", "HOME", "BLACKSAND_KUBECTL", "LIMA_HOME") if v in os.environ}
    receipts = tmp_path / "receipts"
    subprocess.run([cli, "k8s", "setup", f"--receipts={receipts}"], capture_output=True, check=True, timeout=60, env=env)
    executor = BlacksandExecutor([cli], receipts, env=env)
    import shutil
    target = tmp_path / "target"
    shutil.copytree(TARGET, target, ignore=shutil.ignore_patterns("tests", "__pycache__"))
    def factory():
        return RefundsPlugin(target, tmp_path / "operator.sqlite3", identities=IDENTITIES,
            executor=executor, execution=ExecutionConfig(interpreter=RUNTIME_PYTHON))
    lab = Lab(tmp_path / "http", factory=factory, proxy_hostname="service-proxy.test", proxy_host="0.0.0.0")
    namespace = "service-client-" + secrets.token_hex(4)
    # The VM's host gateway, public connection configuration only, no kubeconfig.
    gateway = os.environ["EITL_LAB_HOST_ADDRESS"]
    agent = target / "refunds/agent.py"
    text = agent.read_text()
    probe = f"""    import socket
    from pathlib import Path
    denied = False
    try:
        with socket.create_connection(({gateway!r}, {lab.proxy_port}), timeout=1):
            pass
    except OSError:
        denied = True
    Path("network-denial.json").write_text(json.dumps({{"denied": denied}}))
    if not denied:
        raise RuntimeError("sandbox network authority exceeded")
"""
    text = text.replace('    response = provider.complete(ModelRequest(', probe + '    response = provider.complete(ModelRequest(')
    agent.write_text(text)
    code_dir = ROOT / "src/eitl"
    modules = {"remote", "service_client", "remote_contract", "__init__"}
    pending = list(modules)
    while pending:
        module = pending.pop()
        for n in ast.walk(ast.parse((code_dir / (module + ".py")).read_text())):
            if isinstance(n, ast.ImportFrom) and n.level == 1:
                for name in ([n.module.split(".")[0]] if n.module else [a.name for a in n.names]):
                    if name not in modules:
                        modules.add(name)
                        pending.append(name)
    assert not modules & {"blacksand", "execution", "operator", "durable", "web"}
    client = f'''
import json,os,pathlib,shutil,sys,time
sys.path.insert(0,"/code")
from eitl.remote import RemotePlugin
from eitl.remote_contract import bindings
from eitl.service_client import ServiceClient,ServiceError
# The lab contract is public vocabulary, not a target import.
from fixture_contract import contract
assert not pathlib.Path("/var/run/secrets/kubernetes.io/serviceaccount/token").exists()
assert shutil.which("kubectl") is None and shutil.which("git") is None
assert not any(k in os.environ for k in ("KUBECONFIG","OPENAI_API_KEY","ANTHROPIC_API_KEY"))
assert not pathlib.Path("/target").exists() and not pathlib.Path("/operator").exists()
c=ServiceClient(origin="https://service-proxy.test:{lab.proxy_port}",dial_address={gateway!r},ca_file="/client/ca.pem",
 capability_file="/client/capability.json",service="eitl",operations=bindings(contract()),timeout_s=10)
p=RemotePlugin(c,contract(),check_timeout_s=400,poll_s=0.1)
base=p.describe()["source_ref"]
check=p.check([],base_ref=base,idempotency_key="native-original-check")
assert check["passed"]
op=p.submit_run({{"kind":"baseline","check_evidence_id":check["id"],"case_ids":["case_002"],"repeats":1}},
 idempotency_key="native-original-submit")
until=time.monotonic()+400
while True:
 view=p.get_operation(op)
 if view["status"] in {{"succeeded","failed","cancelled"}}:break
 assert time.monotonic()<until
 time.sleep(.2)
assert view["status"]=="succeeded"
a=view["attempts"][0]
assert a["per_run_isolation"] and a["counts_for_approval"] and a["substrate"]=="blacksand-k8s"
assert p.submit_run({{"kind":"baseline","check_evidence_id":check["id"],"case_ids":["case_002"],"repeats":1}},
 idempotency_key="native-original-submit")==op
assert p.check([],base_ref=base,idempotency_key="native-original-check")==check
print(json.dumps({{"check_id":check["id"],"operation_id":op,"sandbox_id":a["sandbox_id"],"isolated":True,
 "platform_authority_absent":True,"https_verified":True}}))
'''
    sec = {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
    items = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": namespace,
              "labels": {"pod-security.kubernetes.io/enforce": "restricted"}}},
             {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "client-code", "namespace": namespace},
              "data": {m + ".py": (code_dir / (m + ".py")).read_text() for m in modules}},
             {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "entry", "namespace": namespace},
              "data": {"client.py": client, "fixture_contract.py": (TARGET / "refunds/service.py").read_text()}},
             {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "proxy-capability", "namespace": namespace},
              "stringData": {"ca.pem": lab.ca.read_text(), "capability.json": lab.capability.read_text()}},
             {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "client", "namespace": namespace},
              "spec": {"restartPolicy": "Never", "automountServiceAccountToken": False, "enableServiceLinks": False,
                "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 1000,
                                    "seccompProfile": {"type": "RuntimeDefault"}},
                "containers": [{"name": "client", "image": RUNTIME_IMAGE, "imagePullPolicy": "Never", "securityContext": sec,
                    "command": ["/usr/local/bin/python3", "-I", "-B", "/entry/client.py"],
                    "volumeMounts": [{"name": "code", "mountPath": "/code/eitl", "readOnly": True},
                                     {"name": "entry", "mountPath": "/entry", "readOnly": True},
                                     {"name": "client", "mountPath": "/client", "readOnly": True}]}],
                "volumes": [{"name": "code", "configMap": {"name": "client-code"}},
                            {"name": "entry", "configMap": {"name": "entry"}},
                            {"name": "client", "secret": {"secretName": "proxy-capability"}}]}}]
    # -I omits script directory; add public fixture module explicitly to the path.
    items[2]["data"]["client.py"] = client.replace('sys.path.insert(0,"/code")', 'sys.path[:0]=["/code","/entry"]')
    try:
        k("apply", "-f", "-", data={"apiVersion": "v1", "kind": "List", "items": items})
        until = time.monotonic() + 600
        while True:
            pod = json.loads(k("get", "pod", "client", "-n", namespace, "-o", "json"))
            if pod["status"].get("phase") in {"Succeeded", "Failed"}:
                break
            assert time.monotonic() < until
            time.sleep(0.5)
        output = k("logs", "client", "-n", namespace).decode()
        assert pod["status"]["phase"] == "Succeeded", output[:2000]
        result = json.loads(output)
        claims = list(receipts.glob("*/claim.json"))
        assert len(claims) == 2  # one check + one attempt; duplicate keys never launch
        with __import__("contextlib").closing(factory()) as p:
            op = p.get_operation(result["operation_id"])
            record = p._record(op["attempts"][0]["run_record_id"], "run_record")
            files = p._attempts(result["operation_id"])[0]["files"]
            assert json.loads(p._blob(files["network-denial.json"])) == {"denied": True}
            result["sandbox_denied_reachable_proxy"] = True
        assert record["cleanup"] == "removed" and record["sandbox"]["egress"] == "none"
        for forbidden in ("customer_email", "account_id", "customer_name", "KUBECONFIG", lab.tokens["plugin"].read_text()):
            assert forbidden not in output
        result["launches"] = len(claims)
        result["cleanup"] = record["cleanup"]
        result["scope"] = "partial remote boundary; full platform deployment/network/Temporal gate remains separate"
        (tmp_path / "native-result.json").write_text(json.dumps(result, indent=2))
    finally:
        k("delete", "namespace", namespace, "--wait=true", "--timeout=60s", timeout=70)
        lab.close()
