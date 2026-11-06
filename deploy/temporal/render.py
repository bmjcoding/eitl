"""Dedicated Temporal 1.32.1 / PostgreSQL with certificate authentication.

A private frontend CA is dedicated to this installation. Every certificate from
it is a trusted cluster principal. This is NOT shared-namespace authorization.
No UI, password, secret value, or unpinned image is emitted.
"""

import ipaddress
import json
import re
import sys

SERVER = "temporalio/server@sha256:acecbab5b0b8ae9cf4012b508866ca97feda3709577bf157b537239f40029049"
TOOLS = "temporalio/admin-tools@sha256:9ef0dc5b063bf4ffd5c1512de72e0e73e225bd2c7006a18ce69bd592a8862a83"
POSTGRES = "postgres@sha256:f3bd19c606e442c3d7bdfa8002e03fe260a1023351e0ea4598032022b68dd6e3"


def server_config(postgres_address, server_name):
    ipaddress.ip_address(postgres_address)
    if not re.fullmatch(r"[a-z0-9.-]{1,253}", server_name):
        raise ValueError("explicit Temporal TLS name required")
    sql = {
        "pluginName": "postgres12",
        "connectAddr": postgres_address + ":5432",
        "connectProtocol": "tcp",
        "user": "temporal",
        "maxConns": 10,
        "maxIdleConns": 5,
        "maxConnLifetime": "1h",
        "tls": {
            "enabled": True,
            "certFile": "/keys/db-client.pem",
            "keyFile": "/keys/db-client-key.pem",
            "caFile": "/keys/db-ca.pem",
            "serverName": "eitl-postgres",
            "enableHostVerification": True,
        },
    }
    client = {
        "serverName": server_name,
        "disableHostVerification": False,
        "rootCaFiles": ["/keys/frontend-ca.pem"],
    }
    return {
        "log": {"stdout": True, "level": "warn"},
        "persistence": {
            "defaultStore": "default",
            "visibilityStore": "visibility",
            "numHistoryShards": 4,
            "datastores": {
                k: {"sql": sql | {"databaseName": db}}
                for k, db in (("default", "temporal"), ("visibility", "temporal_visibility"))
            },
        },
        "global": {
            "membership": {"maxJoinDuration": "30s", "broadcastAddress": "127.0.0.1"},
            "tls": {
                "frontend": {
                    "server": {
                        "certFile": "/keys/frontend.pem",
                        "keyFile": "/keys/frontend-key.pem",
                        "clientCaFiles": ["/keys/frontend-ca.pem"],
                        "requireClientAuth": True,
                    },
                    "client": client,
                },
                "systemWorker": {
                    "certFile": "/keys/system-client.pem",
                    "keyFile": "/keys/system-client-key.pem",
                    "client": client,
                },
            },
        },
        "services": {
            k: {
                "rpc": {
                    "grpcPort": grpc,
                    "membershipPort": member,
                    **({"bindOnIP": "0.0.0.0"} if k == "frontend" else {"bindOnLocalHost": True}),
                }
            }
            for k, grpc, member in [
                ("frontend", 7233, 6933),
                ("history", 7234, 6934),
                ("matching", 7235, 6935),
                ("worker", 7239, 6939),
            ]
        },
        "clusterMetadata": {
            "enableGlobalNamespace": False,
            "failoverVersionIncrement": 10,
            "masterClusterName": "active",
            "currentClusterName": "active",
            "clusterInformation": {
                "active": {
                    "enabled": True,
                    "initialFailoverVersion": 1,
                    "rpcName": "frontend",
                    "rpcAddress": "127.0.0.1:7233",
                }
            },
        },
        "publicClient": {"hostPort": "127.0.0.1:7233"},
        "dcRedirectionPolicy": {"policy": "noop"},
    }


def render(p):
    required = {
        "namespace",
        "eitl_namespace",
        "eitl_labels",
        "operator_namespace",
        "operator_labels",
        "storage_class",
        "postgres_address",
        "frontend_address",
        "server_name",
        "keys_secret",
    }
    if not isinstance(p, dict) or set(p) != required:
        raise ValueError("explicit Temporal installation facts required")
    for k in ("namespace", "eitl_namespace", "operator_namespace", "storage_class", "keys_secret"):
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", p[k]):
            raise ValueError("invalid name")
    for k in ("postgres_address", "frontend_address"):
        ipaddress.ip_address(p[k])
    for k in ("eitl_labels", "operator_labels"):
        if (
            not isinstance(p[k], dict)
            or not p[k]
            or not all(isinstance(a, str) and isinstance(b, str) and a and b for a, b in p[k].items())
        ):
            raise ValueError("exact namespace and Pod peers required")
    ns = p["namespace"]

    def meta(name):
        return {"name": name, "namespace": ns, "labels": {"run.blacksand.temporal": name}}

    def peer(ns, labels):
        return {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": ns}},
            "podSelector": {"matchLabels": labels},
        }

    sec = {
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    }

    def pod(name, image, command, uid, extra_volumes=(), extra_mounts=(), env=()):
        return {
            "serviceAccountName": "temporal",
            "automountServiceAccountToken": False,
            "enableServiceLinks": False,
            "terminationGracePeriodSeconds": 35,
            "securityContext": {
                "runAsNonRoot": True,
                "runAsUser": uid,
                "runAsGroup": uid,
                "fsGroup": uid,
                "seccompProfile": {"type": "RuntimeDefault"},
            },
            "containers": [
                {
                    "name": name,
                    "image": image,
                    "command": command,
                    "env": list(env),
                    "securityContext": sec,
                    "resources": {
                        "requests": {"cpu": "100m", "memory": "256Mi"},
                        "limits": {"cpu": "2", "memory": "1Gi", "ephemeral-storage": "128Mi"},
                    },
                    "volumeMounts": [
                        {"name": "keys", "mountPath": "/keys", "readOnly": True},
                        {"name": "scratch", "mountPath": "/tmp"},
                        *extra_mounts,
                    ],
                }
            ],
            "volumes": [
                {"name": "keys", "secret": {"secretName": p["keys_secret"], "defaultMode": 0o440}},
                {"name": "scratch", "emptyDir": {"sizeLimit": "64Mi"}},
                *extra_volumes,
            ],
        }

    config = {
        "server.json": json.dumps(server_config(p["postgres_address"], p["server_name"])),
        "pg_hba.conf": "local all all trust\nhostssl all temporal 0.0.0.0/0 cert clientcert=verify-full\nhost all all 0.0.0.0/0 reject\n",
    }
    mount = {"name": "config", "mountPath": "/config", "readOnly": True}
    cv = {"name": "config", "configMap": {"name": "temporal"}}
    pg = pod(
        "postgres",
        POSTGRES,
        [
            "docker-entrypoint.sh",
            "postgres",
            "-c",
            "ssl=on",
            "-c",
            "ssl_cert_file=/keys/db-server.pem",
            "-c",
            "ssl_key_file=/keys/db-server-key.pem",
            "-c",
            "ssl_ca_file=/keys/db-ca.pem",
            "-c",
            "hba_file=/config/pg_hba.conf",
        ],
        999,
        [
            cv,
            {"name": "data", "persistentVolumeClaim": {"claimName": "postgres"}},
            {"name": "run", "emptyDir": {"sizeLimit": "8Mi"}},
        ],
        [
            mount,
            {"name": "data", "mountPath": "/var/lib/postgresql/data"},
            {"name": "run", "mountPath": "/var/run/postgresql"},
        ],
        [
            {"name": "POSTGRES_USER", "value": "temporal"},
            {"name": "POSTGRES_HOST_AUTH_METHOD", "value": "trust"},
            {"name": "PGDATA", "value": "/var/lib/postgresql/data/database"},
        ],
    )
    server = pod(
        "frontend",
        SERVER,
        ["temporal-server", "--config-file", "/config/server.json", "--allow-no-auth", "start"],
        1000,
        [cv],
        [mount],
    )
    initialize = """set -eu
for db in temporal temporal_visibility; do
  temporal-sql-tool --plugin postgres12 --ep "$PG_ADDRESS" -p 5432 -u temporal --tls --tls-cert-file /keys/db-client.pem --tls-key-file /keys/db-client-key.pem --tls-ca-file /keys/db-ca.pem --tls-server-name eitl-postgres --db "$db" create-database
  temporal-sql-tool --plugin postgres12 --ep "$PG_ADDRESS" -p 5432 -u temporal --tls --tls-cert-file /keys/db-client.pem --tls-key-file /keys/db-client-key.pem --tls-ca-file /keys/db-ca.pem --tls-server-name eitl-postgres --db "$db" setup-schema -v 0.0
  kind=temporal; if [ "$db" = temporal_visibility ]; then kind=visibility; fi
  temporal-sql-tool --plugin postgres12 --ep "$PG_ADDRESS" -p 5432 -u temporal --tls --tls-cert-file /keys/db-client.pem --tls-key-file /keys/db-client-key.pem --tls-ca-file /keys/db-ca.pem --tls-server-name eitl-postgres --db "$db" update-schema -d "/etc/temporal/schema/postgresql/v12/$kind/versioned"
done"""
    schema_pod = pod(
        "schema",
        TOOLS,
        ["sh", "-ec", initialize],
        1000,
        env=[{"name": "PG_ADDRESS", "value": p["postgres_address"]}],
    )
    schema_pod["restartPolicy"] = "Never"
    schema_pod["activeDeadlineSeconds"] = 180
    items = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": ns, "labels": {"pod-security.kubernetes.io/enforce": "restricted"}},
        },
        {
            "apiVersion": "v1",
            "kind": "ServiceAccount",
            "metadata": meta("temporal"),
            "automountServiceAccountToken": False,
        },
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta("temporal"), "data": config},
        {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": meta("postgres"),
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "storageClassName": p["storage_class"],
                "resources": {"requests": {"storage": "2Gi"}},
            },
        },
        {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": meta("temporal-schema"),
            "spec": {
                "backoffLimit": 0,
                "template": {
                    "metadata": {"labels": {"run.blacksand.temporal": "schema"}},
                    "spec": schema_pod,
                },
            },
        },
    ]
    for name, spec in [("postgres", pg), ("frontend", server)]:
        label = {"run.blacksand.temporal": name}
        items.append(
            {
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": meta(name),
                "spec": {
                    "replicas": 1,
                    "strategy": {"type": "Recreate"},
                    "selector": {"matchLabels": label},
                    "template": {"metadata": {"labels": label}, "spec": spec},
                },
            }
        )
        port = 5432 if name == "postgres" else 7233
        items.append(
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": meta(name),
                "spec": {
                    "clusterIP": p["postgres_address" if name == "postgres" else "frontend_address"],
                    "selector": label,
                    "ports": [{"port": port, "targetPort": port}],
                },
            }
        )
    items.append(
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": meta("temporal"),
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [
                    {
                        "from": [
                            peer(p["eitl_namespace"], p["eitl_labels"]),
                            peer(p["operator_namespace"], p["operator_labels"]),
                        ],
                        "ports": [{"protocol": "TCP", "port": 7233}],
                    },
                    {
                        "from": [
                            peer(ns, {"run.blacksand.temporal": "frontend"}),
                            peer(ns, {"run.blacksand.temporal": "schema"}),
                        ],
                        "ports": [{"protocol": "TCP", "port": 5432}],
                    },
                ],
                "egress": [
                    {
                        "to": [peer(ns, {"run.blacksand.temporal": "postgres"})],
                        "ports": [{"protocol": "TCP", "port": 5432}],
                    }
                ],
            },
        }
    )
    return {"apiVersion": "v1", "kind": "List", "items": items}


if __name__ == "__main__":
    try:
        print(json.dumps(render(json.load(open(sys.argv[1]))), indent=2))
    except (ValueError, TypeError, KeyError, IndexError):
        raise SystemExit("dedicated Temporal installation refused") from None
