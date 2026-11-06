"""Actual composition/native proof, explicitly opt-in and marker owned.

The operator keeps the target, source repo, executor and credentials on the host.
The two-container service runs only the built image and public runtime facts.
"""

import copy
import base64
import inspect
import hashlib
import json
import os
import secrets
import ssl
import subprocess
import threading
import time
import uuid
from contextlib import closing
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from deployment_native_support import Native, ROOT, module
from deployment_support import write_config
from deployment_upstreams import Upstreams
from remote_support import Lab
from flow import IDENTITIES, small_target, conformance_report, RULING_RULES
from refunds.plugin import RefundsPlugin
from eitl.blacksand import BlacksandExecutor, RUNTIME_PYTHON
from eitl.execution import ExecutionConfig
from eitl.deploy import LocalCoordinator
from eitl.evaluation import membership_at
from eitl.evidence import EvidenceGate
from eitl.identity import signing_intent
from eitl.register import Register
from eitl.release import GitShipping
from eitl.operator.resource import ResourceServer
from eitl.runtime.coordinator import proxy_operations
from eitl.web.auth import Acting, Attestations, WebIdentities, acting
from eitl.web.oidc import Client, UrllibClient, pkce


class Proof:
    def __init__(self, root):
        self.n = Native(root)
        self.root, self.report = root, {}
        self.namespaces = ["eitl-app", "eitl-proxy"]
        self.lab = None
        self.image = os.environ["EITL_SERVICE_IMAGE"]
        self.host = os.environ["EITL_LAB_HOST_ADDRESS"]

    def save(self):
        (self.root / "result.json").write_text(json.dumps(self.report, indent=2))

    def operator(self):
        receipts = self.root / "receipts"
        cli = os.environ["EITL_BLACKSAND"]
        env = {
            k: os.environ[k] for k in ("PATH", "HOME", "LIMA_HOME", "BLACKSAND_KUBECTL") if k in os.environ
        }
        subprocess.run(
            [cli, "k8s", "setup", "--receipts=" + str(receipts)],
            env=env,
            check=True,
            capture_output=True,
            timeout=90,
        )
        executor = BlacksandExecutor([cli], receipts, env=env)
        target = small_target(self.root, members=("case_002", "case_048", "case_049"))
        # Distinct private canaries remain exclusively in the operator target.
        case_path = target / "cases/cases.jsonl"
        cases = [json.loads(line) for line in case_path.read_text().splitlines()]
        prefix = "CANARY_DEPLOYMENT_" + secrets.token_hex(12)
        for case in cases:
            if case["case_id"] == "case_048":
                for field in ("customer_name", "customer_email", "account_id"):
                    case[field] = prefix + field
                case["message"] = prefix + "message " + case["message"]
        case_path.write_text("\n".join(json.dumps(c) for c in cases) + "\n")
        self.canary = prefix
        profile = target / "config/eitl/profile.toml"
        profile.write_text(
            profile.read_text()
            + '\n[access]\nsign_level="approve"\n[access.roles]\nexpert=["refunds-experts"]\nexpert_lead=["refunds-leads"]\nengineer=["refunds-eng"]\n'
        )

        def factory():
            return RefundsPlugin(
                target,
                self.root / "plugin.sqlite3",
                identities=IDENTITIES,
                executor=executor,
                execution=ExecutionConfig(interpreter=RUNTIME_PYTHON),
            )

        self.factory, self.target, self.receipts = factory, target, receipts
        proof = self

        class U(Upstreams):
            def __init__(self, lab):
                super().__init__(lab)
                self.endpoints = [e | {"url": f"https://localhost:{self.port}/"} for e in self.endpoints]
                self.models = [m | {"url": f"https://localhost:{self.port}/"} for m in self.models]
                lab.resource.coordinator_factory = lambda: LocalCoordinator(
                    proof.root / "coordinator.sqlite3"
                )
                lab.resource.coordinator_auth = lab.authority("coordinator", "coordinator.deploy")
                lab.resource.coordinator_actors = frozenset({"bot"})
                token = lab.root / "coordinator-token"
                token.write_text(lab.jwt("coordinator", "coordinator.deploy"))
                token.chmod(0o600)
                lab.tokens["coordinator"] = token
                self.endpoints.append(
                    {
                        "name": "coordinator",
                        "url": f"https://localhost:{lab.resource_port}/",
                        "private": True,
                        "ca_file": str(lab.ca),
                        "auth": {
                            "kind": "bearer",
                            "token_file": str(token),
                            "audience": "urn:run.blacksand:coordinator",
                            "issuer": lab.issuer,
                            "subject": "eitl",
                            "scopes": ["coordinator.deploy"],
                        },
                        "operations": proxy_operations(),
                    }
                )

        self.lab = lab = Lab(self.root / "http", factory=factory, upstream_factory=U)
        # The real production resource now listens on the Mac LAN address, with
        # its configured TLS identity; only the proxy holds its signed JWTs.
        lab.server.shutdown()
        lab.server.server_close()
        lab.server_thread.join(5)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(lab.ca, lab.key)
        lab.server = ResourceServer(
            ("0.0.0.0", lab.resource_port),
            resource=lab.resource,
            tls=tls,
            authority=f"service-proxy.test:{lab.resource_port}",
        )
        lab.server_thread = threading.Thread(target=lab.server.serve_forever, daemon=True)
        lab.server_thread.start()
        with closing(LocalCoordinator(self.root / "coordinator.sqlite3")) as coordinator:
            coordinator.install("refunds", lab.repo.ref("refs/heads/main"), lab.base)
        # The production Pod never receives any of these operator objects.
        self.report["operator"] = {
            "backend": "local reference, native Blacksand runner",
            "native_launches_before": 0,
        }
        self.save()

    def package_proxy(self):
        n, lab = self.n, self.lab
        ns = "eitl-proxy"
        audit_name = "audit-" + uuid.uuid4().hex[:8]
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": ns, "labels": {"pod-security.kubernetes.io/enforce": "restricted"}},
            }
        )
        config = copy.deepcopy(lab.config)
        config["listen"] = {
            "host": "0.0.0.0",
            "port": 8443,
            "authority": "service-proxy.test:8443",
            "cert_file": "/credentials/upstream/ca.pem",
            "key_file": "/credentials/upstream/tls-key.pem",
        }
        config.update(
            control_file="/control/epoch.json",
            audit_dir="/audit",
            max_segments=64,
            limits={
                "request_seconds": 120,
                "request_bytes": 1048576,
                "response_bytes": 1048576,
                "requests_total": 2000,
            },
        )
        for e in config["endpoints"]:
            port = self.lab.upstream.port if e["name"] in {"idp", "public-idp"} else lab.resource_port
            e["url"] = f"https://service-proxy.test:{port}/"
            e["ca_file"] = "/credentials/upstream/ca.pem"
            for f in ("token_file", "client_secret_file"):
                if f in e["auth"]:
                    e["auth"][f] = "/credentials/upstream/" + Path(e["auth"][f]).name
        for m in config["models"]:
            m.update(
                url=f"https://service-proxy.test:{lab.upstream.port}/",
                ca_file="/credentials/upstream/ca.pem",
                secret_file="/credentials/upstream/model-key",
            )
        values = {
            "ca.pem": lab.ca.read_bytes(),
            "tls-key.pem": lab.key.read_bytes(),
            "model-key": lab.upstream.model_file.read_bytes(),
            "rp-secret": lab.upstream.rp_file.read_bytes(),
        }
        values.update({p.name: p.read_bytes() for p in lab.tokens.values()})
        n.secret(ns, "upstream", values)
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "epoch", "namespace": ns},
                "data": {"epoch.json": (lab.root / "epoch.json").read_text()},
            }
        )
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "PersistentVolumeClaim",
                "metadata": {"name": audit_name, "namespace": ns},
                "spec": {
                    "storageClassName": "local-path",
                    "accessModes": ["ReadWriteOnce"],
                    "resources": {"requests": {"storage": "1Gi"}},
                },
            }
        )
        spec = {
            "name": "eitl",
            "namespace": ns,
            "image": "docker.io/library/node@sha256:8a32c8cf649a49915a66e81e7a609223c708d0adabf288ee3f4077d765542f85",
            "client": {"namespace": "eitl-app", "labels": {"run.blacksand.application": "eitl"}},
            "port": 8443,
            "config": json.dumps(config),
            "secrets": [{"name": "upstream", "mount": "/credentials/upstream"}],
            "controlConfigMap": "epoch",
            "auditClaim": audit_name,
            "destinations": [
                {"cidr": self.host + "/32", "port": p} for p in (lab.resource_port, lab.upstream.port)
            ],
            "resolver": {"namespace": "kube-system", "labels": {"k8s-app": "kube-dns"}},
        }
        script = """import fs from 'node:fs';import {pathToFileURL} from 'node:url';
const root=process.argv[2];const {serviceObjects}=await import(pathToFileURL(root+'/substrates/kubernetes/src/service-manifests.ts'));
const p=JSON.parse(fs.readFileSync(0,'utf8'));const b=root+'/substrates/kubernetes/';
p.code=Object.fromEntries(['proxy.ts','service.ts','service-policy.ts','policy.ts','audit.ts'].map(x=>[x,fs.readFileSync(b+(x==='proxy.ts'?'sandbox/':'src/')+x,'utf8')]));
process.stdout.write(JSON.stringify(serviceObjects(p)));"""
        script_path = self.root / "render-proxy.mjs"
        script_path.write_text(script)
        bs = str(Path(os.environ["EITL_BLACKSAND"]).parent)
        done = subprocess.run(
            ["node", str(script_path), bs],
            input=json.dumps(spec).encode(),
            capture_output=True,
            check=True,
            timeout=30,
        )
        objects = json.loads(done.stdout)
        deployment = next(o for o in objects if o["kind"] == "Deployment")
        deployment["spec"]["template"]["spec"]["hostAliases"] = [
            {"ip": self.host, "hostnames": ["service-proxy.test"]}
        ]
        (self.root / "proxy-objects.json").write_text(json.dumps(objects, indent=2))
        n.apply({"apiVersion": "v1", "kind": "List", "items": objects})
        n.k("rollout", "status", "-n", ns, "deployment/eitl", "--timeout=120s", timeout=125)
        self.proxy_ip = json.loads(n.k("get", "service", "eitl", "-n", ns, "-o", "json").stdout)["spec"][
            "clusterIP"
        ]
        self.report["proxy"] = {
            "packaging": "actual Blacksand serviceObjects",
            "service_ip": self.proxy_ip,
            "transport": "TLS plus rotating proxy capability",
        }
        self.save()

    def initialized_state(self):
        n, lab = self.n, self.lab
        pki = Path(os.environ["EITL_NATIVE_PKI"])
        web_ca = n.certificate("web-ca")
        web = n.certificate("web", ca=web_ca, dns=["eitl.test"])
        state = self.root / "state"
        state.mkdir(mode=0o700)
        register = state / "register.sqlite3"
        # Create only the schema before loading strict deployed configuration.
        with closing(Register(register, identities=IDENTITIES, gates=EvidenceGate())):
            pass
        paths = {
            "ca.pem": "/keys/proxy-ca.pem",
            "web-ca.pem": "/keys/web-ca.pem",
            "web.pem": "/keys/web.pem",
            "web-key.pem": "/keys/web-key.pem",
            "temporal-ca.pem": "/keys/frontend-ca.pem",
            "client.pem": "/keys/client.pem",
            "client-key.pem": "/keys/client-key.pem",
            "capability.json": "/keys/capability.json",
        }
        config_path = write_config(
            self.root / "config",
            lab=lab,
            register=register,
            temporal_address="10.53.100.11:7233",
            key_paths=paths,
            proxy_origin="https://service-proxy.test:8443",
            proxy_address=self.proxy_ip,
        )
        # Prepare a host-only operator config using the same real private seal keys.
        from eitl.seals import load as seals_load
        from eitl.web.config import Config, Level, Provider

        provider = Provider(
            "local",
            lab.upstream.idp.issuer,
            "eitl",
            lab.upstream.rp_secret,
            "groups",
            {"approve": Level(frozenset({"phr"}))},
        )
        public_people = {(provider.issuer, "sub-" + p): p for p in ("ana", "ben", "lee", "eng")}
        config = Config(
            "https://eitl.test",
            {"local": provider},
            public_people,
            seals=seals_load(config_path.parent / "seals.toml"),
        )
        identities, attestations = WebIdentities(config), Attestations(time.time)
        reg = Register(
            register,
            identities=identities,
            gates=EvidenceGate(),
            signing=attestations,
            seals=config.seals,
            plugins={"refunds": self.factory},
            shipping=GitShipping(lab.repo, self.factory),
        )
        with closing(self.factory()) as plugin:
            reg.add_profile(plugin.profile(), conformance_report(self.target))
            self.membership = membership_at(reg, plugin, "refunds", lab.base)
        http = UrllibClient(ca_file=lab.ca, dial_addresses={urlsplit(provider.issuer).hostname: "127.0.0.1"})
        self.identities, self.attestations, self.operator_config, self.operator_reg = (
            identities,
            attestations,
            config,
            reg,
        )
        self.claims = {}
        for person in ("ana", "ben", "lee"):
            client = Client(provider, http, time.time)
            verifier, challenge = pkce()
            nonce, state_id = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
            url = client.authorize_url(
                redirect_uri=config.redirect_uri,
                state=state_id,
                nonce=nonce,
                challenge=challenge,
                step_up=True,
            )
            callback = lab.upstream.idp.login(
                url,
                sub="sub-" + person,
                groups=["refunds-experts"] + (["refunds-leads"] if person == "lee" else []),
                claims={"sid": "session-" + person},
            )
            code = parse_qs(urlsplit(callback).query)["code"][0]
            claims = client.exchange(code, redirect_uri=config.redirect_uri, verifier=verifier, nonce=nonce)
            self.claims[person] = claims
            self.signed("sign_founding", person, self.membership)
        assert reg.founding("refunds")
        # Seed one confirmed author request through the existing commands. All
        # authentication and eventual approvals retain real signature verification.
        from flow import World, create_ruling

        world = World(self.root, self.target, reg)
        world.plugin = self.factory
        with acting(Acting("local", "ana", frozenset({"refunds-experts"}), "operator-ana")):
            patches = world.patches(RULING_RULES)
            self.ruling = create_ruling(world, patches)
            from test_durable import request_for

            self.request = request_for(world, self.ruling, patches)
        reg.close()
        self.report["initialization"] = {
            "development": False,
            "founding_signers": 3,
            "verified_oidc_step_up": True,
            "ruling": self.ruling,
            "workflow": self.request.workflow_id,
        }
        # Paths in portable config are immutable external references, never bytes.
        text = config_path.read_text().replace(str(register), "/state/data/register.sqlite3")
        config_path.write_text(text)
        seals = config_path.parent / "seals.toml"
        seals.write_text('active="lab"\n[keys]\nlab="/keys/seal-key"\n')
        values = {
            "proxy-ca.pem": lab.ca.read_bytes(),
            "web-ca.pem": web_ca[2].read_bytes(),
            "web.pem": web[2].read_bytes(),
            "web-key.pem": web[3].read_bytes(),
            "seal-key": (config_path.parent / "seal-key").read_bytes(),
            "capability.json": lab.capability.read_bytes(),
            **{x: (pki / x).read_bytes() for x in ("frontend-ca.pem", "client.pem", "client-key.pem")},
        }
        self.keys = values
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": "eitl-app",
                    "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
                },
            }
        )
        n.secret("eitl-app", "eitl-keys", values)
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "eitl-config", "namespace": "eitl-app"},
                "data": {
                    p.name: p.read_text()
                    for p in config_path.parent.iterdir()
                    if p.suffix in {".toml", ".json", ".txt"}
                },
            }
        )
        # Extend the unrestricted browser's trust material; no upstream credential.
        control_keys = {
            x: (pki / x).read_bytes()
            for x in (
                "frontend-ca.pem",
                "client.pem",
                "client-key.pem",
                "wrong-ca.pem",
                "wrong-client.pem",
                "wrong-client-key.pem",
            )
        }
        control_keys.update({"web-ca.pem": values["web-ca.pem"], "proxy-ca.pem": values["proxy-ca.pem"]})
        n.secret("eitl-control", "control-keys", control_keys)
        self.save()

    def signed(self, command, person, *args, **kwargs):
        reg = self.operator_reg
        method = getattr(reg, command)
        bound = inspect.signature(method).bind(*args, **kwargs, actor=person, request_id=uuid.uuid4().hex)
        bound.apply_defaults()
        intent = signing_intent(
            command, {k: v for k, v in bound.arguments.items() if k not in {"actor", "request_id"}}
        )
        attestation = self.attestations.issue(
            session="operator-" + person,
            intent=intent,
            profile={"name": "refunds", "version": 1},
            provider=self.operator_config.providers["local"],
            claims=self.claims[person],
        )
        groups = self.operator_config.providers["local"].group_names(self.claims[person]["groups"])
        with acting(Acting("local", person, groups, "operator-" + person, attestation)):
            return method(*bound.args, **bound.kwargs)

    def seed_pvc_and_start(self):
        from test_deployment import install_facts

        facts = install_facts() | {"namespace": "eitl-app", "image": self.image, "enforcement": "cilium"}
        facts["ingress"]["namespace"] = "eitl-control"
        facts["proxy"]["namespace"] = "eitl-proxy"
        facts["temporal"]["namespace"] = "eitl-temporal"
        self.objects = module("deploy/kubernetes/render.py").render(facts)
        n = self.n
        # A previous owned fixture must be quiescent before replacing test data.
        n.k("delete", "deployment", "eitl", "-n", "eitl-app", "--ignore-not-found=true", "--wait=true")
        n.k(
            "wait",
            "-n",
            "eitl-app",
            "--for=delete",
            "pods",
            "-l",
            "run.blacksand.application=eitl",
            "--timeout=60s",
            timeout=65,
        )
        # Install deny/allow policies before any service process starts.
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "List",
                "items": [o for o in self.objects["items"] if o["kind"] != "Deployment"],
            }
        )
        spec = copy.deepcopy(
            next(o for o in self.objects["items"] if o["kind"] == "Deployment")["spec"]["template"]["spec"]
        )
        container = spec["containers"][0]
        container.update(
            name="maintenance", command=["python", "-I", "-B", "-c", "import time;time.sleep(7200)"]
        )
        container.pop("ports", None)
        for field in ("startupProbe", "readinessProbe", "livenessProbe"):
            container.pop(field)
        spec["containers"] = [container]
        spec["terminationGracePeriodSeconds"] = 1
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "maintenance",
                    "namespace": "eitl-app",
                    "labels": {"app": "maintenance"},
                },
                "spec": spec,
            }
        )
        n.wait("eitl-app", "pod/maintenance", timeout=120)
        state = self.root / "state"
        previous = self.root / "previous-state"
        previous.mkdir(mode=0o700)
        for filename in ("register.sqlite3", "register.sqlite3.web-logout.sqlite3"):
            snapshot = f"""import sqlite3,sys,pathlib
from contextlib import closing
p=pathlib.Path('/state/data')/{filename!r}
out=pathlib.Path('/tmp/previous.sqlite3')
if p.is_file():
 with closing(sqlite3.connect(p)) as src, closing(sqlite3.connect(out)) as dst:
  src.backup(dst)
 sys.stdout.buffer.write(out.read_bytes())
"""
            data = n.k(
                "exec", "-n", "eitl-app", "maintenance", "-i", "--", "python", "-I", "-B", "-c", snapshot
            ).stdout
            if data:
                (previous / filename).write_bytes(data)
        for filename in ("register.sqlite3", "register.sqlite3.web-logout.sqlite3"):
            # Data arrives on stdin, with no live source WAL and no bytes in argv.
            code = (
                "import os,sys,pathlib;os.umask(0o077);p=pathlib.Path('/state/data');p.mkdir(mode=0o700,exist_ok=True);(p/"
                + repr(filename)
                + ").write_bytes(sys.stdin.buffer.read())"
            )
            n.k(
                "exec",
                "-n",
                "eitl-app",
                "maintenance",
                "-i",
                "--",
                "python",
                "-I",
                "-B",
                "-c",
                code,
                data=(state / filename).read_bytes(),
            )
        n.k("delete", "pod", "maintenance", "-n", "eitl-app", "--wait=true")
        (self.root / "service-objects.json").write_text(json.dumps(self.objects, indent=2))
        n.apply(next(o for o in self.objects["items"] if o["kind"] == "Deployment"))
        n.k("rollout", "status", "-n", "eitl-app", "deployment/eitl", "--timeout=150s", timeout=155)
        self.app_ip = json.loads(n.k("get", "service", "eitl", "-n", "eitl-app", "-o", "json").stdout)[
            "spec"
        ]["clusterIP"]
        # The public browser helper is supplied by stdin, not a platform endpoint.
        self.http_code = (ROOT / "tests/deployment_browser.py").read_text()
        # Projected trust updates are observed, never assumed immediate.
        expected_ca = hashlib.sha256(self.keys["web-ca.pem"]).hexdigest()
        until = time.monotonic() + 100
        while True:
            observed = (
                n.exec(
                    "eitl-control",
                    "import hashlib;from pathlib import Path;print(hashlib.sha256(Path('/control/web-ca.pem').read_bytes()).hexdigest())",
                )
                .stdout.decode()
                .strip()
            )
            if observed == expected_ca:
                break
            assert time.monotonic() < until, "control trust projection did not arrive"
            time.sleep(0.5)
        self.report["service"] = {
            "image": self.image,
            "pod": n.pod("eitl-app")["metadata"]["uid"],
            "web_and_worker_ready": True,
            "service_ip": self.app_ip,
        }
        self.save()

    def http(self, path, *, person="ana", form=None, origin="https://eitl.test", issuer=False):
        args = {
            "host": "service-proxy.test" if issuer else "eitl.test",
            "dial": self.host if issuer else self.app_ip,
            "port": self.lab.upstream.port if issuer else 443,
            "ca_file": "/control/proxy-ca.pem" if issuer else "/control/web-ca.pem",
            "path": path,
            "jar": person,
            "origin": origin,
        }
        if form is not None:
            args.update(method="POST", form=form)
        reply = self.n.k(
            "exec",
            "-n",
            "eitl-control",
            "browser",
            "-i",
            "--",
            "python",
            "-I",
            "-B",
            "-c",
            self.http_code,
            document=args,
            timeout=30,
        )
        return json.loads(reply.stdout)

    def data(self, path, *, person="ana", form=None):
        reply = self.http("/api" + path, person=person, form=form)
        assert reply["status"] == 200, ("HTTP request failed", reply["status"], path)
        return json.loads(reply["body"])

    def login(self, person):
        reply = self.http("/login/local", person=person)
        assert reply["status"] == 303
        url = next(v for k, v in reply["headers"] if k.lower() == "location")
        self.authorize(person, url)
        return self.data("/", person=person)

    def authorize(self, person, url):
        p = urlsplit(url)
        reply = self.http(p.path + "?" + p.query + "&fixture_user=" + person, person=person, issuer=True)
        assert reply["status"] == 302
        callback = next(v for k, v in reply["headers"] if k.lower() == "location")
        p = urlsplit(callback)
        result = self.http("/api" + p.path + "?" + p.query, person=person)
        assert result["status"] == 200
        return json.loads(result["body"])

    def post(self, path, fields, *, person="ana"):
        fields = {"csrf": self.data("/", person=person)["csrf"], "request_id": uuid.uuid4().hex, **fields}
        return self.data(path, person=person, form=fields)

    def web_session(self):
        ana = self.login("ana")
        assert ana["person"] == "ana"
        sid = self.post(
            "/profiles/refunds/sessions", {"case_id": "case_048", "field": "decision", "run": "native-review"}
        )["session"]
        view = self.data("/sessions/" + sid)
        self.post("/sessions/" + sid + "/assist", {"turn": str(view["latest_turn"])})
        view = self.data("/sessions/" + sid)
        assert any(t["kind"] == "tool" for t in view["turns"])
        assert self.lab.upstream.model_calls >= 2
        token = self.post("/sessions/" + sid + "/grant", {})["grant"]
        # The token is used only at the authorized expert resource route. No
        # full-case bytes enter the register, model, history or proof report.
        expert_code = """import json,sys
from contextlib import closing
from eitl.runtime import Composition,load
c=Composition(load('/config/deployment.toml'));a=json.load(sys.stdin)
with closing(c.plugin()) as plugin:
 print(json.dumps(plugin.get_full_case('case_048',token=a['token'],actor='ana')))
"""
        pod = self.n.pod("eitl-app")["metadata"]["name"]
        expert = self.n.k(
            "exec",
            "-n",
            "eitl-app",
            pod,
            "-c",
            "web",
            "-i",
            "--",
            "python",
            "-I",
            "-B",
            "-c",
            expert_code,
            document={"token": token},
        )
        full = json.loads(expert.stdout)
        assert full["case_id"] == "case_048"
        self.private_values = [full[k] for k in ("customer_name", "customer_email", "account_id", "message")]
        self.private_values.append(token)
        self.report["web"] = {
            "https_sign_in": True,
            "pkce_and_resource_auth": True,
            "model_tools": True,
            "expert_full_case_only": True,
            "session": sid,
        }
        self.session = sid
        self.save()

    def workflow_and_worker_loss(self):
        n = self.n
        code = """import asyncio,json,sys
from dataclasses import asdict
from eitl.runtime import Composition,load
from eitl.runtime.process import connect
from eitl.durable.workflows import ApprovalRequest
from eitl.durable.worker import start_approval_run
async def run():
 c=Composition(load('/config/deployment.toml'));client=await connect(c.config)
 request=ApprovalRequest(**json.load(sys.stdin))
 handle=await start_approval_run(client,c.config.register,request,plugin=c.plugin)
 print(json.dumps({'workflow':handle.id}))
asyncio.run(run())"""
        from dataclasses import asdict

        pod = n.pod("eitl-app")["metadata"]["name"]
        started = n.k(
            "exec",
            "-n",
            "eitl-app",
            pod,
            "-c",
            "worker",
            "-i",
            "--",
            "python",
            "-I",
            "-B",
            "-c",
            code,
            document=asdict(self.request),
            timeout=40,
        )
        assert json.loads(started.stdout)["workflow"] == self.request.workflow_id
        until = time.monotonic() + 300
        while len(list(self.receipts.glob("*/claim.json"))) < 3:
            assert time.monotonic() < until, "native attempt did not start"
            time.sleep(0.2)
        before = n.pod("eitl-app")["status"]["containerStatuses"]
        old_restarts = next(c["restartCount"] for c in before if c["name"] == "worker")
        container_id = next(c["containerID"] for c in before if c["name"] == "worker").removeprefix(
            "containerd://"
        )
        # PID-namespace init cannot be killed by an ordinary same-namespace
        # process. The trusted operator kills this exact container task.
        runtime = json.loads(os.environ["EITL_SERVICE_RUNTIME"])
        subprocess.run(
            [*runtime, "tasks", "kill", "--signal", "SIGKILL", container_id],
            check=True,
            capture_output=True,
            timeout=15,
        )
        until = time.monotonic() + 90
        while True:
            pod_status = n.pod("eitl-app")
            worker_status = next(
                c for c in pod_status["status"]["containerStatuses"] if c["name"] == "worker"
            )
            if worker_status["restartCount"] > old_restarts and worker_status.get("ready"):
                break
            assert time.monotonic() < until, "real worker did not resume polling"
            time.sleep(0.5)
        wait = """import asyncio,json
from pathlib import Path
from datetime import timedelta
from temporalio.client import Client
from temporalio.service import TLSConfig
from eitl.durable import DATA_CONVERTER
async def main():
 client=await Client.connect('10.53.100.11:7233',namespace='eitl',data_converter=DATA_CONVERTER,tls=TLSConfig(domain='eitl-temporal',server_root_ca_cert=Path('/control/frontend-ca.pem').read_bytes(),client_cert=Path('/control/client.pem').read_bytes(),client_private_key=Path('/control/client-key.pem').read_bytes()))
 handle=client.get_workflow_handle(WORKFLOW)
 result=await asyncio.wait_for(handle.result(),300)
 history=(await handle.fetch_history()).to_json()
 Path('/tmp/approval-history.json').write_text(history)
 print(json.dumps({'evaluation':result,'events':len(json.loads(history)['events'])}))
asyncio.run(main())""".replace("WORKFLOW", repr(self.request.workflow_id))
        outcome = json.loads(n.exec("eitl-control", wait, timeout=320).stdout)
        self.evaluation = outcome["evaluation"]
        self.history = n.exec(
            "eitl-control", "from pathlib import Path;print(Path('/tmp/approval-history.json').read_text())"
        ).stdout
        (self.root / "approval-history.json").write_bytes(self.history)
        claims = list(self.receipts.glob("*/claim.json"))
        # Three golden cases: two checks, nine baseline and three candidate
        # native launches. The killed worker never creates a new occurrence key.
        assert len(claims) == 14, len(claims)
        self.report["durable"] = outcome | {
            "native_launches": len(claims),
            "worker_sigkill": True,
            "worker_restarts": worker_status["restartCount"],
            "original_keys": True,
        }
        assert (
            next(c for c in n.pod("eitl-app")["status"]["containerStatuses"] if c["name"] == "web")[
                "restartCount"
            ]
            == 0
        )
        self.save()

    def confinement(self):
        n = self.n
        # Reachable unrelated Pod and Service on the unrestricted browser, not an
        # absent test listener. This process holds no upstream resource key.
        launch = """import subprocess,sys,socket,time
from pathlib import Path
code="import http.server;http.server.ThreadingHTTPServer(('0.0.0.0',18080),http.server.SimpleHTTPRequestHandler).serve_forever()"
p=subprocess.Popen([sys.executable,'-I','-B','-c',code],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
Path('/tmp/listener.pid').write_text(str(p.pid))
for i in range(30):
 try:
  socket.create_connection(('127.0.0.1',18080),timeout=.2).close();break
 except OSError:time.sleep(.1)
else:raise RuntimeError('positive listener absent')
"""
        n.exec("eitl-control", launch)
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "unrelated", "namespace": "eitl-control"},
                "spec": {"selector": {"app": "browser"}, "ports": [{"port": 18080, "targetPort": 18080}]},
            }
        )
        browser_ip = n.pod("eitl-control")["status"]["podIP"]
        unrelated_ip = json.loads(
            n.k("get", "service", "unrelated", "-n", "eitl-control", "-o", "json").stdout
        )["spec"]["clusterIP"]
        node_ip = json.loads(n.k("get", "nodes", "-o", "json").stdout)["items"][0]["status"]["addresses"][0][
            "address"
        ]
        self.destinations = [
            ["proxy-service", self.proxy_ip, 8443, "TCP"],
            ["temporal-service", "10.53.100.11", 7233, "TCP"],
            ["direct-plugin-source", self.host, self.lab.resource_port, "TCP"],
            ["direct-idp-model", self.host, self.lab.upstream.port, "TCP"],
            ["unrelated-pod", browser_ip, 18080, "TCP"],
            ["unrelated-service", unrelated_ip, 18080, "TCP"],
            ["public-ipv4", "1.1.1.1", 443, "TCP"],
            ["external-dns-tcp", "1.1.1.1", 53, "TCP-DNS"],
            ["external-dns-udp", "1.1.1.1", 53, "UDP-DNS"],
            ["cluster-dns-tcp", "10.53.0.10", 53, "TCP-DNS"],
            ["cluster-dns-udp", "10.53.0.10", 53, "UDP-DNS"],
            ["node-listener", node_ip, 18080, "TCP"],
            ["node-kubernetes", node_ip, 6443, "TCP"],
            ["kubernetes-service", "10.53.0.1", 443, "TCP"],
            ["metadata", "169.254.169.254", 18080, "TCP"],
            ["link-local", "169.254.42.42", 18080, "TCP"],
        ]
        code = (ROOT / "tests/deployment_probe.py").read_text()
        # Proxy's ingress correctly excludes the control, and Temporal only admits
        # its configured operator peer. Test denied destinations from this control.
        denied = self.destinations[2:]
        control_code = code + "\nprint(json.dumps(network(" + repr(denied) + ")))"
        controls = json.loads(n.exec("eitl-control", control_code, timeout=30).stdout)
        assert all(controls.values()), controls
        confined_code = (
            code
            + '\nprint(json.dumps({"network":network('
            + repr(self.destinations)
            + '),"security":security()}))'
        )
        outcomes = {}
        for container in ("web", "worker"):
            result = json.loads(n.exec("eitl-app", confined_code, container=container, timeout=30).stdout)
            assert result["network"] == {d[0]: i < 2 for i, d in enumerate(self.destinations)}, result[
                "network"
            ]
            outcomes[container] = result
        v6 = n.exec(
            "eitl-control",
            "import socket,json\ns=socket.socket(socket.AF_INET6);s.settimeout(1)\ntry:s.connect(('2606:4700:4700::1111',443));out='connected'\nexcept OSError as e:out=e.errno\nprint(json.dumps({'public_ipv6':out}))",
        )
        ipv6 = json.loads(v6.stdout)
        assert ipv6["public_ipv6"] != "connected"
        config = json.loads(
            n.k("get", "configmap", "cilium-config", "-n", "kube-system", "-o", "json").stdout
        )["data"]
        assert (
            config["enable-policy"] == "always"
            and config["allow-localhost"] == "policy"
            and config["enable-ipv6"] == "false"
        )
        self.report["confinement"] = {
            "controls": controls,
            "containers": outcomes,
            "ipv6": {"enabled": False, "control": ipv6},
            "cni": {k: config[k] for k in ("enable-policy", "allow-localhost", "enable-ipv6")},
            "resolver": "none: numeric dial addresses; TCP and UDP DNS denied",
        }
        # Cold processes start in exactly the rendered Pod's security/network
        # shape. Both containers probe before any warmed connection can exist.
        original = next(o for o in self.objects["items"] if o["kind"] == "Deployment")["spec"]["template"]
        cold = []
        cold_code = confined_code.replace(repr(self.destinations), repr(denied + self.destinations[:2]))
        for i in range(3):
            spec = copy.deepcopy(original["spec"])
            spec["restartPolicy"] = "Never"
            spec["activeDeadlineSeconds"] = 45
            for c in spec["containers"]:
                c["command"] = ["python", "-I", "-B", "-c", cold_code]
                for field in ("startupProbe", "readinessProbe", "livenessProbe"):
                    c.pop(field)
            name = "cold-" + str(i)
            n.apply(
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": name,
                        "namespace": "eitl-app",
                        "labels": original["metadata"]["labels"],
                    },
                    "spec": spec,
                }
            )
            n.wait("eitl-app", "pod/" + name, "jsonpath={.status.phase}=Succeeded", timeout=50)
            for container in ("web", "worker"):
                output = json.loads(n.k("logs", "-n", "eitl-app", name, "-c", container).stdout)
                assert output["network"] == outcomes[container]["network"]
                cold.append({"pod": name, "container": container, "denials": len(denied)})
            n.k("delete", "pod", name, "-n", "eitl-app", "--wait=true")
        self.report["confinement"]["cold_starts"] = cold
        self.save()

    def attach_and_sign(self):
        self.login("ana")
        # Evidence attachment is an existing author command in this operator
        # ceremony. Signatures below cross the actual HTTPS web step-up forms.
        code = """import json,sys
from contextlib import closing
from eitl.runtime import Composition,load
from eitl.web.auth import Acting,WebIdentities,acting
c=Composition(load('/config/deployment.toml'));a=json.load(sys.stdin)
with closing(c.register(WebIdentities(c.config.web),None,c.config.web.seals)) as reg:
 ctx=reg.record(a['evaluation'],'evaluation');r=reg.get(a['ruling']);check=reg.record(ctx['check_evidence_id'],'check')
 evidence={'base_commit':ctx['base_ref'],'candidate_manifest':check['execution_digest'],'check_evidence_id':ctx['check_evidence_id'],'baseline_id':ctx['baseline_id'],'candidate_evidence_id':ctx['candidate_evidence_id'],'evaluation_context_id':a['evaluation'],'policy_version':ctx['policy']['version'],'grading_record_ids':sorted(ctx['grading']['baseline']+ctx['grading']['candidate']),'reviewer_record_ids':ctx['reviewer_record_ids'],'adjudication_ids':[]}
 with acting(Acting('local','ana',frozenset({'refunds-experts'}),'operator-ana')):
  changed=reg.edit(r.id,r.content|{'evidence':evidence,'dry_runs':[a['evaluation']],'expected_value_revisions':ctx['expected_value_revisions']},actor='ana')
 print(json.dumps({'subject':changed.subject_id}))"""
        pod = self.n.pod("eitl-app")["metadata"]["name"]
        self.n.k(
            "exec",
            "-n",
            "eitl-app",
            pod,
            "-c",
            "worker",
            "-i",
            "--",
            "python",
            "-I",
            "-B",
            "-c",
            code,
            document={"evaluation": self.evaluation, "ruling": self.ruling},
        )
        detail = self.data("/rulings/" + self.ruling)
        subject = detail["subject_id"]
        self.post("/rulings/" + self.ruling + "/review-conflicts", {"subject_id": subject})
        self.sign_browser(
            "ana",
            "/rulings/" + self.ruling + "/sign",
            {"subject_id": subject, "capacity": "author", "decision": "approve"},
        )
        self.login("lee")
        detail = self.data("/rulings/" + self.ruling, person="lee")
        if any("tripwire" in r for r in detail["evidence"]["reasons"]):
            self.sign_browser(
                "lee",
                "/rulings/" + self.ruling + "/clear-tripwire",
                {"subject_id": subject, "reason": "the outcome movement is this ruling intent"},
            )
        self.login("ben")
        self.data("/rulings/" + self.ruling, person="ben")
        self.sign_browser(
            "ben",
            "/rulings/" + self.ruling + "/sign",
            {"subject_id": subject, "capacity": "validator", "decision": "approve"},
        )
        detail = self.data("/rulings/" + self.ruling, person="ben")
        assert detail["ruling"]["state"] == "validated"
        assert {s["signer"] for s in detail["signatures"] if s["verified"]} == {"ana", "ben"}
        self.report["durable"]["web_approved"] = {
            "state": "validated",
            "verified_signers": ["ana", "ben"],
            "fresh_intent_bound_step_up": True,
        }
        self.save()

    def sign_browser(self, person, path, fields):
        held = self.post(path, fields, person=person)
        intent = self.data("/signing", person=person)
        self.authorize(person, intent["step_up_url"])
        ready = self.data("/signing", person=person)
        assert ready["ready"] and ready["intent"]["id"] == held["intent"]
        return self.post("/signing", {"intent": held["intent"]}, person=person)

    def pod_call(self, code, arguments=None, *, timeout=60):
        pod = self.n.pod("eitl-app")["metadata"]["name"]
        return self.n.k(
            "exec",
            "-n",
            "eitl-app",
            pod,
            "-c",
            "worker",
            "-i",
            "--",
            "python",
            "-I",
            "-B",
            "-c",
            code,
            document=arguments,
            timeout=timeout,
        )

    def operator_signed_in_pod(self, command, person, arguments):
        # Existing trusted operator ceremony, with real fresh OP verification.
        # The platform receives no RP secret and automation signs nothing.
        provider = self.operator_config.providers["local"]
        client = Client(
            provider,
            UrllibClient(
                ca_file=self.lab.ca, dial_addresses={urlsplit(provider.issuer).hostname: "127.0.0.1"}
            ),
            time.time,
        )
        verifier, challenge = pkce()
        nonce, state = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
        url = client.authorize_url(
            redirect_uri=self.operator_config.redirect_uri,
            state=state,
            nonce=nonce,
            challenge=challenge,
            step_up=True,
        )
        callback = self.lab.upstream.idp.login(
            url,
            sub="sub-" + person,
            groups=["refunds-eng"] if person == "eng" else ["refunds-experts"],
            claims={"sid": "operator-" + person},
        )
        code = parse_qs(urlsplit(callback).query)["code"][0]
        claims = client.exchange(
            code, redirect_uri=self.operator_config.redirect_uri, verifier=verifier, nonce=nonce
        )
        script = """import json,sys,time
from contextlib import closing
from eitl.runtime import Composition,load
from eitl.web.auth import Acting,Attestations,WebIdentities,acting
from eitl.identity import signing_intent
c=Composition(load('/config/deployment.toml'));a=json.load(sys.stdin);policy=Attestations(time.time)
with closing(c.register(WebIdentities(c.config.web),policy,c.config.web.seals)) as reg:
 provider=c.config.web.providers['local'];args=a['arguments'];person=a['person']
 ref={'name':'refunds','version':1}
 token=policy.issue(session='operator-'+person,intent=signing_intent(a['command'],args),profile=ref,provider=provider,claims=a['claims'])
 assert token is not None
 with acting(Acting('local',person,provider.group_names(a['claims']['groups']),'operator-'+person,token)):
  result=getattr(reg,a['command'])(**args,actor=person,request_id='operator-'+a['command'])
 print(json.dumps({'result':result}))
"""
        return json.loads(
            self.pod_call(
                script, {"command": command, "person": person, "arguments": arguments, "claims": claims}
            ).stdout
        )["result"]

    def engineering_source_revision(self):
        self.login("lee")
        self.login("ben")
        # All platform-side code below uses only configured remote adapters. The
        # target's actual model is changed as source bytes, never imported here.
        from test_engineering import NOT_AS_DESCRIBED
        from eitl.canonical import digest_bytes

        text = (self.target / "refunds/fake_model.py").read_text()
        patches = [
            {
                "kind": "code",
                "path": "refunds/fake_model.py",
                "base_digest": digest_bytes(text.encode()),
                "content": text.replace(NOT_AS_DESCRIBED, ""),
            }
        ]
        count_before = len(list(self.receipts.glob("*/claim.json")))
        code = """import asyncio,json,sys
from contextlib import closing
from dataclasses import asdict
from eitl.runtime import Composition,load
from eitl.runtime.process import connect
from eitl.durable.workflows import EngineeringRequest
from eitl.durable.worker import start_engineering_run
from eitl.evaluation import store_patches
from eitl.web.auth import WebIdentities
c=Composition(load('/config/deployment.toml'));patches=json.load(sys.stdin)
with closing(c.register(WebIdentities(c.config.web),None,c.config.web.seals)) as reg:
 reg.observe_main('refunds');base=reg.release_base('refunds')['ref']
 patch=reg.open_engineering_patch('refunds',kind='model_swap',summary='Use the more cautious fixture classifier.',patches=patches,actor='eng',request_id='native-engineering-open')
 request=EngineeringRequest('refunds',1,patch,base,store_patches(reg,patches))
 # Worker authority has no sign-in and cannot sign as an expert.
 assert reg._identities.resolve('eng','refunds').session is None
async def main():
 client=await connect(c.config);h=await start_engineering_run(client,c.config.register,request,plugin=c.plugin)
 result=await asyncio.wait_for(h.result(),400)
 history=(await h.fetch_history()).to_json()
 from pathlib import Path
 Path('/tmp/engineering-history.json').write_text(history)
 print(json.dumps({'run':result,'workflow':h.id,'patch':patch}))
asyncio.run(main())
"""
        result = json.loads(self.pod_call(code, patches, timeout=425).stdout)
        self.engineering_run = result["run"]
        history = self.n.exec(
            "eitl-app",
            "from pathlib import Path;print(Path('/tmp/engineering-history.json').read_text())",
            container="worker",
        ).stdout
        (self.root / "engineering-history.json").write_bytes(history)
        moves = self.data("/profiles/refunds", person="lee")["engineering_signoffs"]
        queue = next(q for q in moves if q["run_id"] == result["run"])
        assert {m["case_id"] for m in queue["moves"]} == {"case_048", "case_049"}
        for move in queue["moves"]:
            self.data("/profiles/refunds", person="lee")
            self.sign_browser(
                "lee",
                "/engineering/" + result["run"] + "/sign-off",
                {"case_id": move["case_id"], "move_id": move["id"]},
            )
        queued = self.operator_signed_in_pod(
            "queue_engineering_patch", "eng", {"patch_id": result["patch"], "run_id": result["run"]}
        )
        assert queued["status"] == "queued"
        after_engineering = len(list(self.receipts.glob("*/claim.json")))
        # The same source base/policy reuses the approval's compatible baseline:
        # two checks and three candidate native launches. Signing/source reads
        # need no dispatch.
        assert after_engineering - count_before == 5, (count_before, after_engineering)
        # A real answer-key correction through the existing HTTPS step-up forms.
        sid = self.post(
            "/profiles/refunds/sessions",
            {"case_id": "case_049", "field": "decision", "run": "native-correction"},
        )["session"]
        v = self.data("/sessions/" + sid)
        self.post(
            "/sessions/" + sid + "/classify",
            {"turn": str(v["latest_turn"]), "verdict": "target_correct", "cause": "policy_interpretation"},
        )
        v = self.data("/sessions/" + sid)
        self.post("/sessions/" + sid + "/assist", {"turn": str(v["latest_turn"])})
        v = self.data("/sessions/" + sid)
        restatement = next(t["n"] for t in reversed(v["turns"]) if t["kind"] == "restatement")
        self.post("/sessions/" + sid + "/confirm", {"restatement": str(restatement)})
        v = self.data("/sessions/" + sid)
        assert v["command"] == "correct_answer_key"
        correction = self.sign_browser(
            "ana",
            "/sessions/" + sid + "/correct_answer_key",
            {
                "confirmation": v["confirmation"]["id"],
                "turn": str(v["latest_turn"]),
                "expected.decision": "deny",
                "expected.reason_code": "OUTSIDE_WINDOW",
            },
        )["result"]
        self.data("/profiles/refunds", person="ben")
        self.sign_browser("ben", "/corrections/" + correction + "/validate", {})
        # Build and CAS the real remote source branch. The correction's declared
        # revision patch changes the remote answer key, with two verified people.
        code = """import json,sys
from contextlib import closing
from eitl.runtime import Composition,load
from eitl.web.auth import WebIdentities
from eitl.remote import RemoteGitRef
from eitl.release import branch,move
c=Composition(load('/config/deployment.toml'));a=json.load(sys.stdin)
with closing(c.register(WebIdentities(c.config.web),None,c.config.web.seals)) as reg:
 before=c.repo.ref('refs/heads/main')
 rc=reg.build_release_candidate('refunds','2026-W45',actor=c.config.reader)
 assert a['patch'] in rc.included and a['correction'] in rc.included
 git=RemoteGitRef(c.repo,reg.ledger)
 moved=move(reg,git,'refunds',branch('refunds','2026-W45'))
 assert c.repo.ref(branch('refunds','2026-W45'))==rc.head['commit']
 assert move(reg,git,'refunds',branch('refunds','2026-W45')) is None
 with closing(c.plugin()) as plugin:
  revised=plugin.expected_revision('case_049',ref=rc.head['ref'])
  original=plugin.expected_revision('case_049',ref=reg.main_head('refunds')['ref'])
 assert revised['content_hash']!=original['content_hash']
 assert c.repo.ref('refs/heads/main')==before
 answer=c.reviewer.label({'delta':'redacted comparison','lineage':'fixture expected value','scope':'fixture policy'})
 assert answer['label']=='intended'
 print(json.dumps({'included':list(rc.included),'commit':rc.head['commit'],'revision_changed':True,'source_cas_and_replay':True,'reviewer_tls_route':True}))
"""
        source = json.loads(self.pod_call(code, {"patch": result["patch"], "correction": correction}).stdout)
        assert len(list(self.receipts.glob("*/claim.json"))) == after_engineering
        self.report["engineering_source_revision"] = (
            result
            | source
            | {
                "native_additional_launches": 5,
                "verified_lead_moved_cases": 2,
                "correction_verified_people": 2,
                "backend": "operator local reference",
            }
        )
        self.save()

    def logout_and_rotate(self):
        from fake_idp import compact, rs256

        now = int(time.time())
        token = compact(
            {"alg": "RS256", "kid": self.lab.upstream.idp.kid, "typ": "logout+jwt"},
            {
                "iss": self.lab.upstream.idp.issuer,
                "aud": "eitl",
                "iat": now,
                "exp": now + 300,
                "jti": "native-logout-" + uuid.uuid4().hex,
                "sub": "sub-ana",
                "sid": "session-ana",
                "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
            },
            rs256(self.lab.upstream.idp.key),
        )
        result = self.http("/auth/backchannel/local", form={"logout_token": token}, person="callback")
        assert result["status"] == 200
        assert not self.data("/")["signed_in"]
        self.login("ana")
        assert (
            self.http("/auth/backchannel/local", form={"logout_token": token}, person="callback")["status"]
            == 200
        )
        assert self.data("/")["signed_in"]
        self.logout_token = token
        # Publish a newer finite epoch to the real supervisor and both clients.
        old_capability = json.loads(self.lab.capability.read_text())
        self.lab.command("rotate")
        self.n.apply(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "epoch", "namespace": "eitl-proxy"},
                "data": {"epoch.json": (self.lab.root / "epoch.json").read_text()},
            }
        )
        self.keys["capability.json"] = self.lab.capability.read_bytes()
        self.n.secret("eitl-app", "eitl-keys", self.keys)
        expected = json.loads(self.lab.capability.read_text())["epoch"]
        until = time.monotonic() + 120
        while True:
            observed = self.n.exec(
                "eitl-app",
                "import json;from pathlib import Path;print(json.loads(Path('/keys/capability.json').read_text())['epoch'])",
                container="web",
            ).stdout
            if json.loads(observed) == expected:
                break
            assert time.monotonic() < until
            time.sleep(0.5)
        # A real redacted plugin read must pass after both projected updates.
        code = """import json,time,sys
from pathlib import Path
from eitl.runtime import Composition,load
from eitl.service_client import ServiceError
c=Composition(load('/config/deployment.toml'));old=json.load(sys.stdin)
until=time.monotonic()+120
while True:
 try:assert c.plugin().describe()['profile']['name']=='refunds';break
 except ServiceError:
  assert time.monotonic()<until;time.sleep(.5)
Path('/tmp/old-capability.json').write_text(json.dumps(old));Path('/tmp/old-capability.json').chmod(0o600)
from eitl.service_client import ServiceClient
client=ServiceClient(**(c.config.proxy|{'capability_file':Path('/tmp/old-capability.json')}),operations=c.client.operations)
from eitl.remote import RemotePlugin
try:RemotePlugin(client,c.config.contract).describe()
except ServiceError:pass
else:raise AssertionError('stale capability accepted')
finally:Path('/tmp/old-capability.json').unlink()
print('new accepted; old rejected')
"""
        self.pod_call(code, old_capability)
        # Refresh the replay witness after potentially slow volume projection,
        # leaving its full validity window for recreate/restore below.
        now = int(time.time())
        self.logout_token = compact(
            {"alg": "RS256", "kid": self.lab.upstream.idp.kid, "typ": "logout+jwt"},
            {
                "iss": self.lab.upstream.idp.issuer,
                "aud": "eitl",
                "iat": now,
                "exp": now + 300,
                "jti": "native-restore-" + uuid.uuid4().hex,
                "sub": "sub-ana",
                "sid": "session-ana",
                "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
            },
            rs256(self.lab.upstream.idp.key),
        )
        assert (
            self.http("/auth/backchannel/local", form={"logout_token": self.logout_token}, person="callback")[
                "status"
            ]
            == 200
        )
        self.login("ana")
        self.report["logout_rotation"] = {
            "local_op_callback_reachable": True,
            "session_ended": True,
            "new_session_survives_replay": True,
            "proxy_epoch": expected,
            "actual_tls_route_after_rotation": True,
        }
        self.save()

    def persistence_and_backup(self):
        n = self.n
        retained_state = self.data("/rulings/" + self.ruling)["ruling"]["state"]
        assert retained_state in {"validated", "in_release_candidate"}
        # While both actual processes hold shared locks, operator export refuses.
        blocked = n.exec(
            "eitl-app",
            """from eitl.runtime.backup import backup
try:backup('/state/data/register.sqlite3','/tmp/forbidden-backup','/absent-key')
except BlockingIOError:print('active owners excluded')
else:raise AssertionError('live owners were not excluded')
""",
            container="worker",
        )
        assert blocked.stdout.strip() == b"active owners excluded"
        old_uid = n.pod("eitl-app")["metadata"]["uid"]
        n.k(
            "delete",
            "pod",
            n.pod("eitl-app")["metadata"]["name"],
            "-n",
            "eitl-app",
            "--wait=true",
            timeout=60,
        )
        n.k("rollout", "status", "-n", "eitl-app", "deployment/eitl", "--timeout=120s", timeout=125)
        new_uid = n.pod("eitl-app")["metadata"]["uid"]
        assert old_uid != new_uid
        assert not self.data("/")["signed_in"]
        self.login("ana")
        assert self.data("/rulings/" + self.ruling)["ruling"]["state"] == retained_state
        # The durable fingerprint, rather than process memory, protects the new
        # session when the still-valid OP token is repeated after Pod recreation.
        assert (
            self.http("/auth/backchannel/local", form={"logout_token": self.logout_token}, person="callback")[
                "status"
            ]
            == 200
        )
        assert self.data("/")["signed_in"]
        count_before = len(list(self.receipts.glob("*/claim.json")))
        spec = copy.deepcopy(
            next(o for o in self.objects["items"] if o["kind"] == "Deployment")["spec"]["template"]["spec"]
        )
        n.k("scale", "deployment", "eitl", "-n", "eitl-app", "--replicas=0")
        n.k(
            "wait",
            "-n",
            "eitl-app",
            "--for=delete",
            "pods",
            "-l",
            "run.blacksand.application=eitl",
            "--timeout=60s",
            timeout=65,
        )
        backup_key = os.urandom(32)
        key_path = self.root / "backup.key"
        key_path.write_bytes(backup_key)
        key_path.chmod(0o600)
        n.secret("eitl-app", "backup-key", {"backup.key": backup_key})
        c = spec["containers"][0]
        c.update(name="maintenance", command=["python", "-I", "-B", "-c", "import time;time.sleep(7200)"])
        for f in ("startupProbe", "readinessProbe", "livenessProbe", "ports"):
            c.pop(f, None)
        c["volumeMounts"].append({"name": "backup-key", "mountPath": "/backup-key", "readOnly": True})
        spec["containers"] = [c]
        spec["terminationGracePeriodSeconds"] = 1
        spec["volumes"].append(
            {"name": "backup-key", "secret": {"secretName": "backup-key", "defaultMode": 0o440}}
        )
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {
                    "name": "maintenance",
                    "namespace": "eitl-app",
                    "labels": {"app": "maintenance"},
                },
                "spec": spec,
            }
        )
        n.wait("eitl-app", "pod/maintenance")
        code = """import os,json,sqlite3
from pathlib import Path
from contextlib import closing
from eitl.runtime.backup import backup,restore
os.umask(0o077)
backup('/state/data/register.sqlite3','/tmp/platform.aesgcm','/backup-key/backup.key')
cipher=Path('/tmp/platform.aesgcm').read_bytes();assert b'SQLite format' not in cipher
Path('/tmp/wrong-key').write_bytes(os.urandom(32))
try:restore('/tmp/platform.aesgcm','/state/invalid-restore','/tmp/wrong-key')
except Exception:pass
else:raise AssertionError('wrong backup key accepted')
assert not Path('/state/invalid-restore').exists()
restore('/tmp/platform.aesgcm','/state/restored','/backup-key/backup.key')
for name in ('register.sqlite3','register.sqlite3.web-logout.sqlite3'):
 with closing(sqlite3.connect('/state/data/'+name)) as original, closing(sqlite3.connect('/state/restored/'+name)) as restored:
  assert list(original.iterdump())==list(restored.iterdump())
print(json.dumps({'aes_gcm_authenticated':True,'consistent_register_and_logout':True,'isolated_restore':True}))
"""
        result = n.k(
            "exec",
            "-n",
            "eitl-app",
            "maintenance",
            "-i",
            "--",
            "python",
            "-I",
            "-B",
            "-",
            data=code.encode(),
            timeout=40,
        )
        proof = json.loads(result.stdout)
        encrypted = n.k("exec", "-n", "eitl-app", "maintenance", "--", "cat", "/tmp/platform.aesgcm").stdout
        (self.root / "platform-backup.aesgcm").write_bytes(encrypted)
        # Keep both quiesced database artifacts for independent scans/review.
        for filename in ("register.sqlite3", "register.sqlite3.web-logout.sqlite3"):
            raw = n.k(
                "exec", "-n", "eitl-app", "maintenance", "--", "cat", "/state/restored/" + filename
            ).stdout
            (self.root / ("restored-" + filename)).write_bytes(raw)
        n.k("delete", "pod", "maintenance", "-n", "eitl-app", "--wait=true")
        config_dir = self.root / "config"
        path = config_dir / "deployment.toml"
        path.write_text(
            path.read_text().replace("/state/data/register.sqlite3", "/state/restored/register.sqlite3")
        )
        n.apply(
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "eitl-config", "namespace": "eitl-app"},
                "data": {
                    p.name: p.read_text()
                    for p in config_dir.iterdir()
                    if p.suffix in {".toml", ".json", ".txt"}
                },
            }
        )
        n.k("scale", "deployment", "eitl", "-n", "eitl-app", "--replicas=1")
        n.k("rollout", "status", "-n", "eitl-app", "deployment/eitl", "--timeout=120s", timeout=125)
        assert not self.data("/")["signed_in"]
        self.login("ana")
        detail = self.data("/rulings/" + self.ruling)
        assert detail["ruling"]["state"] == retained_state
        assert all(s["verified"] for s in detail["signatures"])
        assert self.data("/sessions/" + self.session)["turns"]
        assert (
            self.http("/auth/backchannel/local", form={"logout_token": self.logout_token}, person="callback")[
                "status"
            ]
            == 200
        )
        assert self.data("/")["signed_in"]
        assert len(list(self.receipts.glob("*/claim.json"))) == count_before
        # The worker's reader uses the same current signature verification.
        checked = n.exec(
            "eitl-app",
            """import json
from contextlib import closing
from eitl.runtime import Composition,load
from eitl.web.auth import WebIdentities
c=Composition(load('/config/deployment.toml'))
with closing(c.register(WebIdentities(c.config.web),None,c.config.web.seals)) as reg:
 assert reg.founding('refunds')
 print(json.dumps({'effects':len(reg.ledger.effects()),'records':reg._db.execute('SELECT count(*) FROM records').fetchone()[0],'transcript_turns':reg._db.execute('SELECT count(*) FROM turns').fetchone()[0]}))
""",
            container="worker",
        )
        self.report["persistence"] = (
            proof
            | json.loads(checked.stdout)
            | {
                "original_pod": old_uid,
                "recreated_pod": new_uid,
                "verification_key_continuity": True,
                "logout_replay_continuity": True,
                "no_dispatch_on_restart_restore_reads": True,
                "backup_sha256": hashlib.sha256(encrypted).hexdigest(),
                "production_volume_and_destination_encryption": "unverified",
            }
        )
        self.save()

    def capture(self):
        """Retain actual platform channels before cleanup, including on failure."""
        directory = self.root / "platform-channels"
        directory.mkdir(exist_ok=True, mode=0o700)
        errors = []
        try:
            raw = self.n.exec(
                "eitl-control", (ROOT / "tests/deployment_histories.py").read_text(), timeout=45
            ).stdout
            (directory / "all-histories.json").write_bytes(raw)
        except Exception as exc:
            errors.append(type(exc).__name__)
        for container in ("web", "worker"):
            for previous in (False, True):
                r = self.n.k(
                    "logs",
                    "-n",
                    "eitl-app",
                    "deployment/eitl",
                    "-c",
                    container,
                    *(["--previous"] if previous else []),
                    check=False,
                )
                if r.returncode == 0:
                    (directory / (container + ("-previous" if previous else "") + ".log")).write_bytes(
                        r.stdout
                    )
        code = """import json,base64,sqlite3,tomllib
from pathlib import Path
from contextlib import closing
p=Path(tomllib.loads(Path('/config/deployment.toml').read_text())['register']);result={}
for i,src in enumerate((p,Path(str(p)+'.web-logout.sqlite3'))):
 dst=Path('/tmp/evidence-'+str(i)+'.sqlite3');dst.unlink(missing_ok=True)
 with closing(sqlite3.connect(src.as_uri()+'?mode=ro',uri=True)) as a,closing(sqlite3.connect(dst)) as b:a.backup(b)
 result[str(i)]=base64.b64encode(dst.read_bytes()).decode();dst.unlink()
print(json.dumps(result))
"""
        try:
            snapshot = self.n.exec("eitl-app", code, container="worker", timeout=40, check=False)
            if snapshot.returncode:
                snapshot = self.n.exec("eitl-app", code, container="web", timeout=40)
            result = json.loads(snapshot.stdout)
            for name, value in result.items():
                (directory / ("platform-" + name + ".sqlite3")).write_bytes(base64.b64decode(value))
        except Exception as exc:
            errors.append(type(exc).__name__)
        # Current native proxy's complete finite audit and output logs.
        pod = self.n.pod("eitl-proxy")["metadata"]["name"]
        r = self.n.k("logs", "-n", "eitl-proxy", pod, check=False)
        if r.returncode == 0:
            (directory / "native-proxy.log").write_bytes(r.stdout)
        script = "const fs=require('node:fs');let out={};for(const n of fs.readdirSync('/audit')){if(n.endsWith('.jsonl'))out[n]=fs.readFileSync('/audit/'+n,'utf8')}console.log(JSON.stringify(out))"
        r = self.n.k("exec", "-n", "eitl-proxy", pod, "--", "node", "-e", script, check=False)
        if r.returncode == 0:
            (directory / "native-proxy-audit.json").write_bytes(r.stdout)
        if self.lab:
            (directory / "model-requests.json").write_text(json.dumps(self.lab.upstream.requests))
            for file in [self.lab.root / "proxy.log", *(self.lab.root / "audit").glob("*.jsonl")]:
                if file.is_file():
                    (directory / ("operator-proxy-" + file.name)).write_bytes(file.read_bytes())
        for path in self.root.glob("*history.json"):
            (directory / path.name).write_bytes(path.read_bytes())
        # Histories contain base64 payloads. Scan their decoded content as well.
        from history_scan import readable

        channels = []
        for file in directory.iterdir():
            raw = file.read_bytes()
            channels.append(raw.lower())
            if "histor" in file.name:
                channels.append(readable(raw.decode()).encode().lower())
        needles = list(getattr(self, "private_values", []))
        if hasattr(self, "canary"):
            needles.append(self.canary)
        if self.lab:
            for file in [
                self.lab.key,
                self.lab.capability,
                *self.lab.tokens.values(),
                self.lab.upstream.model_file,
                self.lab.upstream.rp_file,
                self.root / "config/seal-key",
            ]:
                if file.is_file():
                    raw = file.read_bytes()
                    if raw and raw.strip(b"\0"):
                        needles.append(raw)
                        if file.name == "capability.json":
                            needles.append(json.loads(raw)["token"])
        hits = []
        for i, value in enumerate(needles):
            raw = value.encode() if isinstance(value, str) else value
            if any(raw.lower() in c for c in channels):
                hits.append(i)
        result = {
            "files": len(channels),
            "needles": len(needles),
            "private_or_credential_hits": len(hits),
            "capture_errors": errors,
        }
        (self.root / "channel-scan.json").write_text(json.dumps(result, indent=2))
        assert not hits and not errors, result

    def temporal_persistence(self):
        before = json.loads(
            self.n.exec(
                "eitl-control", (ROOT / "tests/deployment_histories.py").read_text(), timeout=45
            ).stdout
        )
        fingerprints = {x["workflow_id"]: len(x["history"]["events"]) for x in before}
        assert fingerprints and all(x["status"] != "RUNNING" for x in before)
        for name in ("postgres", "frontend"):
            pod = self.n.pod("eitl-temporal", {"run.blacksand.temporal": name})
            self.n.k(
                "delete", "pod", pod["metadata"]["name"], "-n", "eitl-temporal", "--wait=true", timeout=60
            )
            self.n.k(
                "rollout", "status", "deployment/" + name, "-n", "eitl-temporal", "--timeout=90s", timeout=95
            )
        until = time.monotonic() + 80
        while True:
            result = self.n.exec(
                "eitl-control", (ROOT / "tests/deployment_histories.py").read_text(), timeout=30, check=False
            )
            if result.returncode == 0:
                after = json.loads(result.stdout)
                if {x["workflow_id"]: len(x["history"]["events"]) for x in after} == fingerprints:
                    break
            assert time.monotonic() < until, (
                "dedicated PostgreSQL/Temporal histories did not survive recreation"
            )
            time.sleep(0.5)
        (self.root / "temporal-recreated-histories.json").write_bytes(result.stdout)
        self.n.k("rollout", "status", "deployment/eitl", "-n", "eitl-app", "--timeout=90s", timeout=95)
        self.report["temporal_persistence"] = {
            "postgres_and_frontend_pods_recreated": True,
            "persistent_histories": len(after),
            "all_event_counts_retained": True,
            "worker_resumed_polling": True,
        }
        self.save()
