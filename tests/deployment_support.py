"""Generated public deployment facts and private file fixtures, never seed authority."""

import json
import os
import time
from pathlib import Path

from eitl.runtime.config import SCHEMA, contract_document
from eitl.web.auth import ReplayStore
from refunds.service import contract


def write_config(
    root,
    *,
    lab,
    register,
    origin="https://eitl.test",
    web_port=8443,
    temporal_address="127.0.0.1:7233",
    key_paths=None,
    proxy_address="127.0.0.1",
    proxy_origin=None,
):
    root.mkdir(exist_ok=True, parents=True)
    proxy_origin = proxy_origin or f"https://localhost:{lab.proxy_port}"
    paths = {
        "ca.pem": str(lab.ca),
        "web.pem": str(lab.ca),
        "web-key.pem": str(lab.key),
        "client.pem": str(lab.ca),
        "client-key.pem": str(lab.key),
        "capability.json": str(lab.capability),
    } | (key_paths or {})

    def q(s):
        return json.dumps(str(s))

    (root / "contract.json").write_text(json.dumps(contract_document(contract())))
    (root / "engineers.json").write_text(json.dumps({"profile": "refunds", "engineers": ["eng"]}))
    (root / "reviewer.txt").write_text(
        "Review the redacted regression. Return label and cites for delta, lineage and scope."
    )
    seal = root / "seal-key"
    seal.write_bytes(os.urandom(32))
    seal.chmod(0o600)
    (root / "seals.toml").write_text('active="lab"\n[keys]\nlab="seal-key"\n')
    (root / "seals.toml").chmod(0o600)
    issuer = lab.upstream.idp.issuer if lab.upstream else "https://issuer.test"
    (root / "people.toml").write_text(
        "\n".join(
            f'[[principal]]\nissuer={q(issuer)}\nsubject="sub-{p}"\nperson="{p}"'
            for p in ("ana", "ben", "lee", "eng")
        )
    )
    (root / "web.toml").write_text(f"""public_origin={q(origin)}
people="people.toml"
seal_keys_file="seals.toml"
[providers.local]
issuer={q(issuer)}
client_id="eitl"
[providers.local.levels.approve]
acr=["phr"]
[providers.local.proxy]
origin={q(proxy_origin)}
dial_address={q(proxy_address)}
ca_file={q(paths["ca.pem"])}
capability_file={q(paths["capability.json"])}
service="eitl"
authorization_endpoint={q(issuer + "/authorize")}
token_endpoint={q(issuer + "/token")}
jwks_uri={q(issuer + "/jwks")}
discovery_path="/intranet/public-idp/discovery"
jwks_path="/intranet/public-idp/jwks"
exchange_path="/intranet/idp/token"
""")
    (root / "deployment.toml").write_text(f"""schema={q(SCHEMA)}
register={q(register)}
web_file="web.toml"
contract_file="contract.json"
reader="bot"
engineering_directory_file="engineers.json"
[proxy]
origin={q(proxy_origin)}
dial_address={q(proxy_address)}
ca_file={q(paths["ca.pem"])}
capability_file={q(paths["capability.json"])}
service="eitl"
[source]
backend="remote-reference"
repository="configured/repository"
[coordinator]
backend="remote-reference"
[model]
backend="responses-proxy"
assistant="requested-model"
reviewer="requested-model"
reviewer_prompt_file="reviewer.txt"
reviewer_version="1"
[temporal]
topology="dedicated-postgresql-1.32.1"
address={q(temporal_address)}
server_name="eitl-temporal"
namespace="eitl"
ca_file={q(paths.get("temporal-ca.pem", paths["ca.pem"]))}
cert_file={q(paths["client.pem"])}
key_file={q(paths["client-key.pem"])}
[tls]
port={web_port}
ca_file={q(paths.get("web-ca.pem", paths["ca.pem"]))}
cert_file={q(paths["web.pem"])}
key_file={q(paths["web-key.pem"])}
""")
    state = Path(register)
    state.parent.chmod(0o700)
    state.chmod(0o600)
    store = ReplayStore(str(state) + ".web-logout.sqlite3")
    store.remember("local", issuer, "retained-replay", time.time() + 300, time.time())
    store.close()
    Path(str(state) + ".web-logout.sqlite3").chmod(0o600)
    return root / "deployment.toml"
