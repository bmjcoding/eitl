import asyncio
import json
import socket
from pathlib import Path
from datetime import timedelta
from temporalio.client import Client
from temporalio.service import TLSConfig, RPCError, RPCStatusCode
from temporalio.api.workflowservice.v1 import RegisterNamespaceRequest, DescribeNamespaceRequest

root = Path("/control")
addr = "10.53.100.11:7233"


async def main():
    with socket.create_connection(("10.53.100.11", 7233), timeout=3):
        pass
    good = {
        "server_root_ca_cert": (root / "frontend-ca.pem").read_bytes(),
        "domain": "eitl-temporal",
        "client_cert": (root / "client.pem").read_bytes(),
        "client_private_key": (root / "client-key.pem").read_bytes(),
    }
    outcomes = {}
    for name, kwargs in [
        ("valid", good),
        ("no-client", good | {"client_cert": None, "client_private_key": None}),
        (
            "wrong-client",
            good
            | {
                "client_cert": (root / "wrong-client.pem").read_bytes(),
                "client_private_key": (root / "wrong-client-key.pem").read_bytes(),
            },
        ),
        ("wrong-ca", good | {"server_root_ca_cert": (root / "wrong-ca.pem").read_bytes()}),
        ("wrong-host", good | {"domain": "wrong.example.test"}),
    ]:
        try:
            c = await asyncio.wait_for(Client.connect(addr, namespace="eitl", tls=TLSConfig(**kwargs)), 8)
            if name == "valid":
                try:
                    await c.workflow_service.register_namespace(
                        RegisterNamespaceRequest(
                            namespace="eitl", workflow_execution_retention_period=timedelta(days=30)
                        ),
                        timeout=timedelta(seconds=4),
                    )
                except RPCError as e:
                    if e.status != RPCStatusCode.ALREADY_EXISTS:
                        raise
            result = await c.workflow_service.describe_namespace(
                DescribeNamespaceRequest(namespace="eitl"), timeout=timedelta(seconds=4)
            )
            outcomes[name] = "accepted"
            if name == "valid":
                assert result.config.workflow_execution_retention_ttl.seconds == 30 * 86400
        except Exception:
            if name == "valid":
                raise
            outcomes[name] = "rejected"
    assert outcomes == {
        "valid": "accepted",
        "no-client": "rejected",
        "wrong-client": "rejected",
        "wrong-ca": "rejected",
        "wrong-host": "rejected",
    }, outcomes
    print(
        json.dumps(
            {
                "reachable_listener": True,
                "controls": outcomes,
                "retention_days": 30,
                "server": "1.32.1-postgresql",
            }
        )
    )


asyncio.run(main())
