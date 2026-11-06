"""Opt-in native lab helpers. Real Pods, entry points, pinned images and TLS.

No checkout setup. Every cluster action verifies the caller-owned atomic marker.
"""

import base64
import importlib.util
import ipaddress
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[1]


def module(path):
    spec = importlib.util.spec_from_file_location("native_renderer", ROOT / path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class Native:
    def __init__(self, root):
        marker = Path(os.environ["EITL_LAB_MARKER"])
        expected = os.environ["EITL_LAB_OWNER"]
        if os.environ.get("EITL_LAB_HELD") != "1" or marker.read_text().strip() != expected:
            raise RuntimeError("owned lab marker required")
        self.marker, self.owner, self.root = marker, expected, root
        self.argv = json.loads(os.environ["EITL_SERVICE_KUBECTL"])
        root.mkdir(mode=0o700, exist_ok=True, parents=True)
        root.chmod(0o700)
        self.secrets = []

    def k(self, *args, document=None, data=None, timeout=60, check=True):
        if self.marker.read_text().strip() != self.owner:
            raise RuntimeError("lab ownership changed")
        raw = json.dumps(document).encode() if document is not None else data
        r = subprocess.run([*self.argv, *args], input=raw, capture_output=True, timeout=timeout)
        if check and r.returncode:
            # Never echo request bytes/Secret objects, exception output is bounded.
            raise RuntimeError("kubectl " + args[0] + " failed: " + r.stderr.decode()[:600])
        return r

    def apply(self, document):
        return self.k("apply", "-f", "-", document=document)

    def secret(self, namespace, name, values):
        self.apply(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": name, "namespace": namespace},
                "data": {
                    k: base64.b64encode(v if isinstance(v, bytes) else v.encode()).decode()
                    for k, v in values.items()
                },
            }
        )

    def pod(self, namespace, label=None):
        result = json.loads(self.k("get", "pods", "-n", namespace, "-o", "json").stdout)["items"]
        return next(
            x
            for x in result
            if label is None or all(x["metadata"]["labels"].get(k) == v for k, v in label.items())
        )

    def exec(self, namespace, code, *, container=None, label=None, timeout=60, check=True):
        p = self.pod(namespace, label)["metadata"]["name"]
        return self.k(
            "exec",
            "-n",
            namespace,
            p,
            *(["-c", container] if container else []),
            "-i",
            "--",
            "python",
            "-I",
            "-B",
            "-",
            data=code.encode(),
            timeout=timeout,
            check=check,
        )

    def wait(self, namespace, resource, condition="condition=Ready", timeout=120):
        return self.k(
            "wait",
            "-n",
            namespace,
            "--for=" + condition,
            resource,
            "--timeout=" + str(timeout) + "s",
            timeout=timeout + 5,
        )

    def certificate(self, name, *, ca=None, dns=(), ips=(), client=False, cn=None):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn or name)])
        now = datetime.now(timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca[1].subject if ca else subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(hours=4))
            .add_extension(
                x509.BasicConstraints(ca=ca is None, path_length=0 if ca is None else None), critical=True
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    ca[0].public_key() if ca else key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=ca is not None,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=ca is None,
                    crl_sign=ca is None,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
        )
        if ca:
            builder = builder.add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.CLIENT_AUTH if client else ExtendedKeyUsageOID.SERVER_AUTH]
                ),
                critical=False,
            )
        if dns or ips:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(
                    [x509.DNSName(x) for x in dns] + [x509.IPAddress(ipaddress.ip_address(x)) for x in ips]
                ),
                critical=False,
            )
        cert = builder.sign(ca[0] if ca else key, hashes.SHA256())
        cp, kp = self.root / (name + ".pem"), self.root / (name + "-key.pem")
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        kp.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        kp.chmod(0o600)
        self.secrets.append(kp)
        return key, cert, cp, kp

    def temporal(self):
        front = self.certificate("frontend-ca")
        db = self.certificate("db-ca")
        server = self.certificate("frontend", ca=front, dns=["eitl-temporal"])
        system = self.certificate("system-client", ca=front, client=True)
        client = self.certificate("client", ca=front, client=True)
        wrong = self.certificate("wrong-ca")
        self.certificate("wrong-client", ca=wrong, client=True)
        self.certificate("db-server", ca=db, dns=["eitl-postgres"], ips=["10.53.100.10"])
        self.certificate("db-client", ca=db, client=True, cn="temporal")
        self.apply(
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": "eitl-temporal",
                    "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
                },
            }
        )
        # Separate server and database certificates from the application clients.
        names = [
            "frontend-ca.pem",
            "frontend.pem",
            "frontend-key.pem",
            "system-client.pem",
            "system-client-key.pem",
            "db-ca.pem",
            "db-server.pem",
            "db-server-key.pem",
            "db-client.pem",
            "db-client-key.pem",
        ]
        self.secret("eitl-temporal", "temporal-keys", {n: (self.root / n).read_bytes() for n in names})
        facts = {
            "namespace": "eitl-temporal",
            "eitl_namespace": "eitl-app",
            "eitl_labels": {"run.blacksand.application": "eitl"},
            "operator_namespace": "eitl-control",
            "operator_labels": {"app": "browser"},
            "storage_class": "local-path",
            "postgres_address": "10.53.100.10",
            "frontend_address": "10.53.100.11",
            "server_name": "eitl-temporal",
            "keys_secret": "temporal-keys",
        }
        objects = module("deploy/temporal/render.py").render(facts)
        (self.root / "temporal-objects.json").write_text(json.dumps(objects, indent=2))
        # Initialize first. No schema migration runs implicitly at server startup.
        first = [
            o
            for o in objects["items"]
            if not (o["kind"] == "Deployment" and o["metadata"]["name"] == "frontend") and o["kind"] != "Job"
        ]
        self.apply({"apiVersion": "v1", "kind": "List", "items": first})
        self.k(
            "rollout", "status", "-n", "eitl-temporal", "deployment/postgres", "--timeout=120s", timeout=125
        )
        job = next(o for o in objects["items"] if o["kind"] == "Job")
        self.apply(job)
        try:
            self.wait("eitl-temporal", "job/temporal-schema", "condition=complete", timeout=180)
        finally:
            (self.root / "schema.log").write_bytes(
                self.k("logs", "-n", "eitl-temporal", "job/temporal-schema", check=False).stdout
            )
        self.apply(
            next(
                o
                for o in objects["items"]
                if o["kind"] == "Deployment" and o["metadata"]["name"] == "frontend"
            )
        )
        return {
            "address": facts["frontend_address"] + ":7233",
            "front": front,
            "server": server,
            "system": system,
            "client": client,
        }

    def control(self, image):
        """Unrestricted fixture peer, separate from the confined application."""
        ns = "eitl-control"
        self.apply(
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": ns, "labels": {"pod-security.kubernetes.io/enforce": "restricted"}},
            }
        )
        self.apply(
            {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumNetworkPolicy",
                "metadata": {"name": "control", "namespace": ns},
                "spec": {
                    "endpointSelector": {},
                    "ingress": [{"fromEntities": ["all"]}],
                    "egress": [{"toEntities": ["all"]}],
                },
            }
        )
        names = (
            "client.pem",
            "client-key.pem",
            "frontend-ca.pem",
            "wrong-ca.pem",
            "wrong-client.pem",
            "wrong-client-key.pem",
        )
        self.secret(ns, "control-keys", {x: (self.root / x).read_bytes() for x in names})
        self.apply(
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "browser", "namespace": ns, "labels": {"app": "browser"}},
                "spec": {
                    "automountServiceAccountToken": False,
                    "enableServiceLinks": False,
                    "securityContext": {
                        "runAsUser": 10001,
                        "runAsGroup": 10001,
                        "runAsNonRoot": True,
                        "fsGroup": 10001,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "browser",
                            "image": image,
                            "command": ["python", "-I", "-B", "-c", "import time;time.sleep(7200)"],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "volumeMounts": [
                                {"name": "keys", "mountPath": "/control", "readOnly": True},
                                {"name": "scratch", "mountPath": "/tmp"},
                            ],
                        }
                    ],
                    "volumes": [
                        {"name": "keys", "secret": {"secretName": "control-keys", "defaultMode": 0o440}},
                        {"name": "scratch", "emptyDir": {"sizeLimit": "64Mi"}},
                    ],
                },
            }
        )
        self.wait(ns, "pod/browser")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="One-time fixture initialization in an empty, owned Cilium lab."
    )
    parser.add_argument("--pki", required=True)
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    n = Native(Path(args.pki))
    for namespace in ("eitl-temporal", "eitl-control"):
        if n.k("get", "namespace", namespace, check=False).returncode == 0:
            raise SystemExit("refusing to initialize over an existing fixture namespace")
    n.temporal()
    n.control(args.image)
    print("dedicated PostgreSQL/Temporal schema and control installed; register namespace per docs")
