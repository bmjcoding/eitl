"""Deployment Interface tests; exercise real configured Adapters and rejection."""

import asyncio
import importlib.util
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from deployment_support import write_config
from eitl.identity import UnknownIdentity
from eitl.runtime import Composition, PlatformReader, load
from eitl.runtime.backup import backup, restore
from eitl.runtime.process import state_lock
from eitl.web.config import ConfigError
from eitl.providers import ModelRequest
from remote_support import Lab, Upstreams
from flow import make_world

ROOT = Path(__file__).resolve().parents[1]


def renderer(name):
    spec = importlib.util.spec_from_file_location("renderer", ROOT / "deploy" / name / "render.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def install_facts():
    return {
        "schema": "run.blacksand.eitl.kubernetes/1",
        "name": "eitl",
        "namespace": "eitl",
        "image": "eitl.local/application@sha256:" + "a" * 64,
        "storage_class": "local-path",
        "storage_size": "1Gi",
        "config_map": "eitl-config",
        "keys_secret": "eitl-keys",
        "public_origin": "https://eitl.test",
        "https_port": 8443,
        "ingress": {
            "namespace": "browser",
            "labels": {"app": "browser"},
            "port": 8443,
            "class": "nginx",
            "certificate_secret": "public-tls",
            "upstream_ca_secret": "upstream-ca",
        },
        "proxy": {"namespace": "proxy", "labels": {"run.blacksand.service": "eitl"}, "port": 8443},
        "temporal": {"namespace": "temporal", "labels": {"run.blacksand.temporal": "frontend"}, "port": 7233},
        "resolver": None,
        "enforcement": "cilium",
    }


def test_rendered_service_shape_is_exact_and_node_exceptions_are_explicit():
    facts = install_facts()
    result = renderer("kubernetes").render(facts)
    items = result["items"]
    deployment = next(x for x in items if x["kind"] == "Deployment")
    spec = deployment["spec"]
    pod = spec["template"]["spec"]
    assert spec["replicas"] == 1 and spec["strategy"] == {"type": "Recreate"}
    assert set(c["name"] for c in pod["containers"]) == {"web", "worker"}
    assert len({c["image"] for c in pod["containers"]}) == 1
    assert not pod["automountServiceAccountToken"] and not pod["enableServiceLinks"]
    assert "runtimeClassName" not in pod and not any(k.startswith("host") for k in pod)
    assert pod["securityContext"]["runAsUser"] == 10001
    assert all("hostPath" not in v for v in pod["volumes"])
    for c in pod["containers"]:
        assert c["securityContext"]["capabilities"] == {"drop": ["ALL"]}
        assert (
            c["securityContext"]["readOnlyRootFilesystem"]
            and not c["securityContext"]["allowPrivilegeEscalation"]
        )
        assert c["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
        assert c["readinessProbe"]["exec"]["command"][5] == c["name"]
        assert "env" not in c and "envFrom" not in c
    np = next(x for x in items if x["kind"] == "NetworkPolicy" and x["metadata"]["name"] == "eitl")["spec"]
    assert len(np["egress"]) == 2
    assert all(
        set(peer) == {"namespaceSelector", "podSelector"} for rule in np["egress"] for peer in rule["to"]
    )
    assert all(
        set(peer) == {"namespaceSelector", "podSelector"} for rule in np["ingress"] for peer in rule["from"]
    )
    for rule, expected in zip(np["egress"], (facts["proxy"], facts["temporal"]), strict=True):
        assert rule["to"] == [
            {
                "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": expected["namespace"]}},
                "podSelector": {"matchLabels": expected["labels"]},
            }
        ]
    deny = next(x for x in items if x["kind"] == "CiliumNetworkPolicy")
    assert set(deny["spec"]["egressDeny"][0]["toEntities"]) == {"host", "remote-node", "world"}
    assert not any(
        x["kind"] in {"Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding", "Secret"} for x in items
    )


@pytest.mark.parametrize(
    "change", ["missing", "tag", "empty-peer", "port", "broad", "extra", "unknown-cni", "zero-digest"]
)
def test_renderer_rejects_missing_or_overbroad_facts(change):
    p = install_facts()
    if change == "missing":
        del p["keys_secret"]
    elif change == "tag":
        p["image"] = "eitl:latest"
    elif change == "empty-peer":
        p["proxy"]["labels"] = {}
    elif change == "port":
        p["temporal"]["port"] = 443
    elif change == "broad":
        p["proxy"] = {"cidr": "0.0.0.0/0"}
    elif change == "extra":
        p["runtimeClassName"] = "blacksand-sandbox"
    elif change == "unknown-cni":
        p["enforcement"] = "none"
    else:
        p["image"] = "eitl.local/application@sha256:" + "0" * 64
    with pytest.raises(ValueError):
        renderer("kubernetes").render(p)


def test_configured_composition_uses_remote_adapters_private_seals_and_real_model(tmp_path):
    world = make_world(tmp_path)
    lab = Lab(tmp_path / "http", factory=world.plugin, upstream_factory=Upstreams)
    try:
        config = load(write_config(tmp_path / "config", lab=lab, register=tmp_path / "register.sqlite3"))
        composition = Composition(config)
        if importlib.util.find_spec("temporalio") is not None:
            assert composition.activities(None)._reviewer is composition.reviewer
        assert composition.plugin().describe()["source_ref"] == world.base
        assert composition.repo.ref("refs/heads/main") == lab.repo.ref("refs/heads/main")
        result = composition.provider.complete(
            ModelRequest(model="requested-model", system="test", prompt="redacted")
        )
        assert result.text == "local answer" and lab.upstream.model_calls == 1
        reader = PlatformReader("bot", "refunds")
        assert reader.resolve("bot", "refunds").roles == {"platform"}
        with pytest.raises(UnknownIdentity):
            reader.resolve("ana", "refunds")
        directory = PlatformReader(
            "bot", "refunds", directory=config.engineering_directory, people=config.web.people.values()
        )
        engineer = directory.resolve("eng", "refunds")
        assert engineer.roles == {"engineer"} and engineer.session is None and engineer.attestation is None
        with pytest.raises(UnknownIdentity):
            directory.resolve("ana", "refunds")
        config.engineering_directory.write_text('{"profile":"refunds","engineers":[]}')
        with pytest.raises(UnknownIdentity):
            directory.resolve("eng", "refunds")
        config.engineering_directory.write_text('{"profile":"refunds","engineers":["absent"]}')
        with pytest.raises(ConfigError):
            directory.resolve("eng", "refunds")
        config.engineering_directory.write_text('{"profile":"refunds","engineers":["eng"]}')
        with closing(composition.register(reader, None, config.web.seals)) as reg:
            assert not reg.development and reg.seal_keys is config.web.seals
            assert reg.signing_policy is None

        async def owner():
            app = composition.web()
            try:
                reg = await asyncio.get_running_loop().run_in_executor(app._pool, lambda: app.register)
                assert reg.signing_policy is app.attestations
            finally:
                await asyncio.get_running_loop().run_in_executor(app._pool, app.close)

        asyncio.run(owner())
        original = (tmp_path / "config/deployment.toml").read_text()
        for old, new in [
            ("responses-proxy", "fake"),
            ("remote-reference", "hosted-git"),
            ("dedicated-postgresql-1.32.1", "shared"),
            ('reader="bot"', 'reader="ana"'),
        ]:
            (tmp_path / "config/deployment.toml").write_text(original.replace(old, new))
            with pytest.raises(ConfigError):
                load(tmp_path / "config/deployment.toml")
        (tmp_path / "config/deployment.toml").write_text(original)
        (tmp_path / "config/seal-key").chmod(0o644)
        with pytest.raises(ConfigError):
            load(tmp_path / "config/deployment.toml")
    finally:
        world.register.close()
        lab.close()


def test_consistent_encrypted_backup_excludes_running_process_and_restores_logout_wal(tmp_path):
    directory = tmp_path / "state"
    directory.mkdir(mode=0o700)
    register = directory / "register.sqlite3"
    connections = []
    for path in (register, Path(str(register) + ".web-logout.sqlite3")):
        db = sqlite3.connect(path)
        connections.append(db)
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("CREATE TABLE retained (value TEXT)")
        db.execute("INSERT INTO retained VALUES (?)", ("private-canary",))
        db.commit()
        assert Path(str(path) + "-wal").stat().st_size > 0
    key = tmp_path / "key"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    out = tmp_path / "backup.aesgcm"
    with state_lock(register), pytest.raises(BlockingIOError):
        backup(register, out, key)
    backup(register, out, key)
    assert b"private-canary" not in out.read_bytes() and b"SQLite format" not in out.read_bytes()
    restored = tmp_path / "restored"
    restore(out, restored, key)
    for path in restored.glob("*.sqlite3"):
        with closing(sqlite3.connect(path)) as db:
            assert db.execute("SELECT value FROM retained").fetchone() == ("private-canary",)
    with pytest.raises(ValueError):
        restore(out, restored, key)
    wrong = tmp_path / "wrong"
    wrong.write_bytes(os.urandom(32))
    wrong.chmod(0o600)
    with pytest.raises(Exception):
        restore(out, tmp_path / "invalid", wrong)
    assert not (tmp_path / "invalid").exists()
    for db in connections:
        db.close()


def test_operator_owned_reference_coordinator_closed_authenticated_and_original_key(tmp_path):
    from eitl.deploy import LocalCoordinator
    from eitl.runtime.coordinator import RemoteCoordinator, coordinator_bindings, proxy_operations
    from eitl.service_client import ServiceError

    class CoordinatorUpstreams(Upstreams):
        def __init__(self, lab):
            super().__init__(lab)
            lab.resource.coordinator_factory = lambda: LocalCoordinator(tmp_path / "coordinator.sqlite3")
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

    with closing(LocalCoordinator(tmp_path / "coordinator.sqlite3")) as c:
        c.install("refunds", "a" * 40, "sha256:" + "a" * 64)
        c.install("other", "c" * 40, "sha256:" + "c" * 64)
        c.deploy(
            "other-command",
            {
                "profile": "other",
                "from_build": "c" * 40,
                "to_build": "d" * 40,
                "ruleset": "sha256:" + "d" * 64,
            },
        )
    lab = Lab(tmp_path / "http", upstream_factory=CoordinatorUpstreams)
    lab.client.operations.update(coordinator_bindings())
    coordinator = RemoteCoordinator(lab.client, actor="bot")
    request = {
        "profile": "refunds",
        "from_build": "a" * 40,
        "to_build": "b" * 40,
        "ruleset": "sha256:" + "b" * 64,
    }
    try:
        assert coordinator.active("refunds")["build"] == "a" * 40
        result = coordinator.deploy("original-key", request)
        assert result == {"status": "switched", "build": "b" * 40}
        assert coordinator.deploy("original-key", request) == result
        assert coordinator.receipt("original-key") == result
        with pytest.raises(ServiceError):
            coordinator.receipt("other-command")
        with pytest.raises(ServiceError):
            coordinator.deploy("original-key", request | {"to_build": "c" * 40})
        with pytest.raises(ServiceError):
            RemoteCoordinator(lab.client, actor="ana").active("refunds")
        with pytest.raises(ServiceError):
            coordinator.active("another-profile")
        assert coordinator.receipt("original-key") == result
    finally:
        lab.close()


def test_worker_probe_requires_fresh_current_process_and_successful_polling(tmp_path, monkeypatch):
    import time
    from eitl import health

    target = tmp_path / "health.json"
    monkeypatch.setattr(health, "HEALTH", target)
    current = {
        "ready": True,
        "observed": time.monotonic(),
        "pid": os.getpid(),
        "process_start": Path("/proc/self/stat").read_text().split()[21]
        if Path("/proc/self/stat").exists()
        else "host",
    }
    # macOS has no procfs; use the Linux process identity seam while retaining the
    # actual monotonic age and file reads. Native proof uses real /proc values.
    original = Path.read_text
    monkeypatch.setattr(
        Path,
        "read_text",
        lambda p, *a, **kw: (
            " ".join(["0"] * 21 + ["host"]) if str(p).startswith("/proc/") else original(p, *a, **kw)
        ),
    )
    current["process_start"] = "host"
    target.write_text(json.dumps(current))
    health.probe(None, "worker")
    for change in (
        {"ready": False},
        {"observed": time.monotonic() - 13},
        {"process_start": "previous-process"},
    ):
        target.write_text(json.dumps(current | change))
        with pytest.raises(RuntimeError):
            health.probe(None, "worker")


def test_dedicated_temporal_server_and_database_shape_has_no_password_or_web():
    r = renderer("temporal")
    config = r.server_config("10.53.100.10", "eitl-temporal")
    tls = config["global"]["tls"]
    assert tls["frontend"]["server"]["requireClientAuth"]
    assert not tls["frontend"]["client"]["disableHostVerification"]
    assert tls["systemWorker"]["certFile"]
    assert all(
        d["sql"]["tls"]["enableHostVerification"] for d in config["persistence"]["datastores"].values()
    )
    assert all("password" not in d["sql"] for d in config["persistence"]["datastores"].values())
    assert "httpPort" not in config["services"]["frontend"]["rpc"]
    assert config["services"]["history"]["rpc"]["bindOnLocalHost"]
    facts = {
        "namespace": "temporal",
        "eitl_namespace": "eitl",
        "eitl_labels": {"app": "eitl"},
        "operator_namespace": "control",
        "operator_labels": {"app": "operator"},
        "storage_class": "local-path",
        "postgres_address": "10.53.100.10",
        "frontend_address": "10.53.100.11",
        "server_name": "eitl-temporal",
        "keys_secret": "temporal-keys",
    }
    objects = r.render(facts)["items"]
    assert len([o for o in objects if o["kind"] == "Deployment"]) == 2
    assert not any("ui" in o["metadata"]["name"] for o in objects)
    facts["operator_labels"] = {}
    with pytest.raises(ValueError):
        r.render(facts)


def test_operator_initializer_creates_no_authority_and_refuses_partial_or_existing_state(tmp_path):
    from dataclasses import asdict
    from eitl import golden
    from eitl.runtime import PlatformReader
    from eitl.web.auth import WebIdentities
    from flow import conformance_report

    world = make_world(tmp_path)
    lab = Lab(tmp_path / "http", factory=world.plugin, upstream_factory=Upstreams)
    try:
        config_file = write_config(tmp_path / "config", lab=lab, register=tmp_path / "register.sqlite3")
        config = load(config_file)
        with closing(world.plugin()) as plugin:
            profile = plugin.profile()
            membership = plugin.get_golden(world.base)
        profile_file, report_file, golden_file = (
            tmp_path / name for name in ("profile.json", "conformance.json", "golden.json")
        )
        profile_file.write_text(json.dumps(profile.document()))
        report = asdict(conformance_report(world.target))
        report_file.write_text(json.dumps(report))
        golden_file.write_text(json.dumps({k: membership[k] for k in golden.FIELDS}))
        spec = importlib.util.spec_from_file_location("initialize", ROOT / "deploy/initialize.py")
        initializer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(initializer)
        directory = tmp_path / "initialized"
        result = initializer.initialize(
            directory, config_file.parent / "web.toml", profile_file, report_file, golden_file
        )
        assert result["approvals_created"] == 0
        with closing(
            __import__("eitl.register", fromlist=["Register"]).Register(
                directory / "register.sqlite3",
                identities=PlatformReader("bot", "refunds", WebIdentities(config.web)),
                gates=__import__("eitl.evidence", fromlist=["EvidenceGate"]).EvidenceGate(),
                seals=config.web.seals,
            )
        ) as reg:
            assert reg.founding("refunds") is None
            assert reg._db.execute("SELECT count(*) FROM signatures").fetchone()[0] == 0
            assert reg._db.execute("SELECT count(*) FROM decisions").fetchone()[0] == 0
        assert (directory / "register.sqlite3.web-logout.sqlite3").is_file()
        with pytest.raises(FileExistsError):
            initializer.initialize(
                directory, config_file.parent / "web.toml", profile_file, report_file, golden_file
            )
        report_file.write_text(json.dumps(report | {"paths_covered": ["describe"]}))
        with pytest.raises(ValueError):
            initializer.initialize(
                tmp_path / "partial", config_file.parent / "web.toml", profile_file, report_file, golden_file
            )
        assert not (tmp_path / "partial").exists()
    finally:
        world.register.close()
        lab.close()


@pytest.mark.temporal
def test_poll_observation_recovers_from_one_rpc_failure_after_a_long_healthy_run(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from eitl.runtime import process
    from eitl.durable import worker as durable

    real_asyncio = asyncio
    stop = real_asyncio.Event()
    clock = SimpleNamespace(now=0.0)
    calls = []
    stat = tmp_path / "stat"
    stat.write_text(" ".join(["0"] * 22))
    monkeypatch.setattr(process, "Path", lambda p: stat if str(p) == "/proc/self/stat" else Path(p))
    monkeypatch.setattr(process, "HEALTH", tmp_path / "health.json")
    monkeypatch.setattr(process, "time", SimpleNamespace(monotonic=lambda: clock.now))
    monkeypatch.setattr(process.secrets, "token_hex", lambda _: "unit")

    async def namespace(*args, **kwargs):
        calls.append(clock.now)
        if len(calls) == 2:
            raise RuntimeError("one transient observation failure")
        if len(calls) == 3:
            stop.set()
        return SimpleNamespace(
            config=SimpleNamespace(workflow_execution_retention_ttl=SimpleNamespace(seconds=30 * 86400))
        )

    async def queue(*args, **kwargs):
        return SimpleNamespace(pollers=[SimpleNamespace(identity="eitl-worker-unit")])

    async def connect(_):
        return SimpleNamespace(
            workflow_service=SimpleNamespace(describe_namespace=namespace, describe_task_queue=queue)
        )

    async def reconcile(*args, **kwargs):
        return []

    class Serving:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

    async def wait_for(awaitable, timeout):
        if timeout == 3:
            awaitable.close()
            clock.now += 100
            await real_asyncio.sleep(0)
            raise TimeoutError
        if timeout == 60:
            awaitable.close()
            began = clock.now
            while clock.now - began < 60 and not stop.is_set():
                await real_asyncio.sleep(0)
            if stop.is_set():
                return
            raise TimeoutError
        return await real_asyncio.wait_for(awaitable, timeout)

    monkeypatch.setattr(process, "connect", connect)
    monkeypatch.setattr(durable, "reconcile", reconcile)
    monkeypatch.setattr(durable, "worker", lambda *a, **kw: Serving())
    monkeypatch.setattr(
        process,
        "asyncio",
        SimpleNamespace(
            Event=lambda: stop,
            get_running_loop=real_asyncio.get_running_loop,
            wait_for=wait_for,
            create_task=real_asyncio.create_task,
            wait=real_asyncio.wait,
            FIRST_COMPLETED=real_asyncio.FIRST_COMPLETED,
            CancelledError=real_asyncio.CancelledError,
        ),
    )
    composition = SimpleNamespace(
        config=SimpleNamespace(register=tmp_path / "register.sqlite3"),
        plugin=lambda: None,
        activities=lambda _: None,
    )
    asyncio.run(process.run_worker(composition))
    assert len(calls) == 3 and calls[1] >= 100
