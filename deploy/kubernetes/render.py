"""Operator-side renderer; no cloud defaults or Secret values.

python -I -B deploy/kubernetes/render.py public-install.json > objects.json
"""

import copy
import json
import re
import sys
from urllib.parse import urlsplit

SCHEMA = "run.blacksand.eitl.kubernetes/1"
LABEL = "run.blacksand.application"


def require(v, fields):
    if not isinstance(v, dict) or set(v) != set(fields):
        raise ValueError("missing or unknown installation facts")


def name(v):
    if not isinstance(v, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", v):
        raise ValueError("invalid Kubernetes name")
    return v


def peer(v):
    require(v, ("namespace", "labels", "port"))
    name(v["namespace"])
    if (
        not isinstance(v["labels"], dict)
        or not v["labels"]
        or not all(
            re.fullmatch(r"[A-Za-z0-9./_-]{1,253}", k)
            and isinstance(x, str)
            and re.fullmatch(r"[A-Za-z0-9._-]{1,63}", x)
            for k, x in v["labels"].items()
        )
        or type(v["port"]) is not int
        or not 1024 <= v["port"] <= 65535
    ):
        raise ValueError("an exact namespace, Pod selector and port are required")
    return {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": v["namespace"]}},
        "podSelector": {"matchLabels": v["labels"]},
    }


def render(p):
    require(
        p,
        (
            "schema",
            "name",
            "namespace",
            "image",
            "storage_class",
            "storage_size",
            "config_map",
            "keys_secret",
            "public_origin",
            "https_port",
            "ingress",
            "proxy",
            "temporal",
            "resolver",
            "enforcement",
        ),
    )
    if p["schema"] != SCHEMA:
        raise ValueError("unsupported installation schema")
    for k in ("name", "namespace", "storage_class", "config_map", "keys_secret"):
        name(p[k])
    if not re.fullmatch(r"[a-z0-9][a-z0-9./:_-]+@sha256:[0-9a-f]{64}", p["image"]) or p["image"].endswith(
        "0" * 64
    ):
        raise ValueError("a verified image digest is required")
    if not re.fullmatch(r"[1-9][0-9]{0,2}Gi", p["storage_size"]):
        raise ValueError("finite durable storage required")
    if type(p["https_port"]) is not int or not 1024 <= p["https_port"] <= 65535:
        raise ValueError("invalid HTTPS port")
    origin = urlsplit(p["public_origin"])
    if (
        origin.scheme != "https"
        or not origin.hostname
        or origin.path
        or origin.query
        or origin.fragment
        or origin.username
        or origin.port not in (None, 443)
    ):
        raise ValueError("exact public HTTPS origin on port 443 required")
    ingress = p["ingress"]
    require(ingress, ("namespace", "labels", "port", "class", "certificate_secret", "upstream_ca_secret"))
    for k in ("class", "certificate_secret", "upstream_ca_secret"):
        name(ingress[k])
    ingress_peer = peer({k: ingress[k] for k in ("namespace", "labels", "port")})
    proxy_peer, temporal_peer = peer(p["proxy"]), peer(p["temporal"])
    if p["temporal"]["port"] != 7233:
        raise ValueError("dedicated Temporal frontend port required")
    resolver = p["resolver"]
    egress = [
        {"to": [proxy_peer], "ports": [{"protocol": "TCP", "port": p["proxy"]["port"]}]},
        {"to": [temporal_peer], "ports": [{"protocol": "TCP", "port": 7233}]},
    ]
    if resolver is not None:
        require(resolver, ("namespace", "labels", "port"))
        if resolver["port"] != 53:
            raise ValueError("resolver port must be 53")
        # peer's normal unprivileged-port rule deliberately has no DNS exception.
        resolver_peer = peer(resolver | {"port": 1053})
        egress.append({"to": [resolver_peer], "ports": [{"protocol": x, "port": 53} for x in ("UDP", "TCP")]})
    if p["enforcement"] not in ("cilium", "eks-strict"):
        raise ValueError("a verified host/CNI enforcement profile is required")
    ns, app = p["namespace"], p["name"]
    labels = {LABEL: app}
    meta = {"name": app, "namespace": ns, "labels": labels}
    sec = {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    }
    containers = []
    for process in ("web", "worker"):
        command = ["python", "-I", "-B", "-m", "eitl.runtime"]
        config = ["--config", "/config/deployment.toml"]
        health = ["python", "-I", "-B", "-m", "eitl.health", process] + config
        containers.append(
            {
                "name": process,
                "image": p["image"],
                "imagePullPolicy": "IfNotPresent",
                "command": command + [process] + config,
                "securityContext": copy.deepcopy(sec),
                "ports": [{"name": "https", "containerPort": p["https_port"]}] if process == "web" else [],
                "resources": {
                    "requests": {"cpu": "100m", "memory": "128Mi", "ephemeral-storage": "16Mi"},
                    "limits": {"cpu": "2", "memory": "768Mi", "ephemeral-storage": "128Mi"},
                },
                "startupProbe": {
                    "exec": {"command": health},
                    "periodSeconds": 3,
                    "timeoutSeconds": 5,
                    "failureThreshold": 40,
                },
                "readinessProbe": {
                    "exec": {"command": health},
                    "periodSeconds": 5,
                    "timeoutSeconds": 5,
                    "failureThreshold": 2,
                },
                "livenessProbe": {
                    "exec": {"command": health},
                    "periodSeconds": 10,
                    "timeoutSeconds": 5,
                    "failureThreshold": 3,
                },
                "volumeMounts": [
                    {"name": "state", "mountPath": "/state"},
                    {"name": "config", "mountPath": "/config", "readOnly": True},
                    {"name": "keys", "mountPath": "/keys", "readOnly": True},
                    {"name": "scratch-" + process, "mountPath": "/tmp"},
                ],
            }
        )
    items = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {
                "name": ns,
                "labels": {
                    "pod-security.kubernetes.io/enforce": "restricted",
                    "pod-security.kubernetes.io/enforce-version": "latest",
                    "pod-security.kubernetes.io/audit": "restricted",
                    "pod-security.kubernetes.io/warn": "restricted",
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": meta,
            "automountServiceAccountToken": False,
        },
        {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": meta,
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": p["storage_class"],
                "resources": {"requests": {"storage": p["storage_size"]}},
            },
        },
        {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": meta,
            "spec": {
                "replicas": 1,
                "strategy": {"type": "Recreate"},
                "selector": {"matchLabels": labels},
                "template": {
                    "metadata": {"labels": labels},
                    "spec": {
                        "serviceAccountName": app,
                        "automountServiceAccountToken": False,
                        "enableServiceLinks": False,
                        "terminationGracePeriodSeconds": 35,
                        "securityContext": {
                            "runAsNonRoot": True,
                            "runAsUser": 10001,
                            "runAsGroup": 10001,
                            "fsGroup": 10001,
                            "fsGroupChangePolicy": "OnRootMismatch",
                            "seccompProfile": {"type": "RuntimeDefault"},
                        },
                        "containers": containers,
                        "volumes": [
                            {"name": "state", "persistentVolumeClaim": {"claimName": app}},
                            {"name": "config", "configMap": {"name": p["config_map"], "defaultMode": 0o444}},
                            {
                                "name": "keys",
                                "secret": {"secretName": p["keys_secret"], "defaultMode": 0o440},
                            },
                            *(
                                {
                                    "name": "scratch-" + x,
                                    "emptyDir": {"sizeLimit": "64Mi", "medium": "Memory"},
                                }
                                for x in ("web", "worker")
                            ),
                        ],
                    },
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": meta,
            "spec": {
                "selector": labels,
                "ports": [{"name": "https", "port": 443, "targetPort": p["https_port"]}],
            },
        },
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": meta
            | {
                "annotations": {
                    "nginx.ingress.kubernetes.io/enable-access-log": "false",
                    "nginx.ingress.kubernetes.io/ssl-redirect": "true",
                    "nginx.ingress.kubernetes.io/backend-protocol": "HTTPS",
                    "nginx.ingress.kubernetes.io/proxy-ssl-verify": "on",
                    "nginx.ingress.kubernetes.io/proxy-ssl-server-name": "on",
                    "nginx.ingress.kubernetes.io/proxy-ssl-name": origin.hostname,
                    "nginx.ingress.kubernetes.io/proxy-ssl-secret": ns + "/" + ingress["upstream_ca_secret"],
                }
            },
            "spec": {
                "ingressClassName": ingress["class"],
                "tls": [{"hosts": [origin.hostname], "secretName": ingress["certificate_secret"]}],
                "rules": [
                    {
                        "host": origin.hostname,
                        "http": {
                            "paths": [
                                {
                                    "path": "/",
                                    "pathType": "Prefix",
                                    "backend": {"service": {"name": app, "port": {"number": 443}}},
                                }
                            ]
                        },
                    }
                ],
            },
        },
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "default-deny", "namespace": ns},
            "spec": {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]},
        },
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": meta,
            "spec": {
                "podSelector": {"matchLabels": labels},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [
                    {"from": [ingress_peer], "ports": [{"protocol": "TCP", "port": p["https_port"]}]}
                ],
                "egress": egress,
            },
        },
    ]
    if p["enforcement"] == "cilium":
        # Standard NetworkPolicy exempts node traffic. Explicit Cilium deny wins
        # over any allow; allow-localhost=policy and policyEnforcement=always are
        # required installation facts, verified by the native harness.
        items.append(
            {
                "apiVersion": "cilium.io/v2",
                "kind": "CiliumNetworkPolicy",
                "metadata": meta,
                "spec": {
                    "endpointSelector": {"matchLabels": labels},
                    "egressDeny": [{"toEntities": ["host", "remote-node", "world"]}],
                    "ingressDeny": [{"fromEntities": ["world"]}],
                },
            }
        )
    return {"apiVersion": "v1", "kind": "List", "items": items}


if __name__ == "__main__":
    try:
        print(json.dumps(render(json.load(open(sys.argv[1]))), indent=2))
    except (ValueError, KeyError, TypeError, IndexError):
        raise SystemExit("installation refused") from None
