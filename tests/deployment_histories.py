import asyncio
import json
from pathlib import Path
from temporalio.client import Client
from temporalio.service import TLSConfig


async def main():
    root = Path("/control")
    c = await Client.connect(
        "10.53.100.11:7233",
        namespace="eitl",
        tls=TLSConfig(
            domain="eitl-temporal",
            server_root_ca_cert=(root / "frontend-ca.pem").read_bytes(),
            client_cert=(root / "client.pem").read_bytes(),
            client_private_key=(root / "client-key.pem").read_bytes(),
        ),
    )
    out = []
    async for w in c.list_workflows():
        h = c.get_workflow_handle(w.id, run_id=w.run_id)
        out.append(
            {
                "workflow_id": w.id,
                "run_id": w.run_id,
                "status": w.status.name,
                "history": json.loads((await h.fetch_history()).to_json()),
            }
        )
    print(json.dumps(out))


asyncio.run(main())
