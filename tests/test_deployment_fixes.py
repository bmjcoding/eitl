"""Conformance completion and checked nested files at the deployment interface."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import pytest

from deployment_support import write_config
from eitl import golden
from eitl.conformance import PHASES
from eitl.runtime import load
from eitl.runtime.config import checked_file
from eitl.web.config import ConfigError
from test_deployment import install_facts, renderer
from flow import conformance_report, make_world

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def configured(tmp_path):
    world = make_world(tmp_path, adopted=False)
    for name in ("ca", "key", "capability"):
        (tmp_path / name).write_bytes(b"generated local path fixture")
        (tmp_path / name).chmod(0o600)
    lab = SimpleNamespace(ca=tmp_path / "ca", key=tmp_path / "key", capability=tmp_path / "capability",
                          proxy_port=8443, upstream=None)
    config = write_config(tmp_path / "config", lab=lab, register=tmp_path / "register.sqlite3")
    try:
        yield world, config
    finally:
        world.register.close()


def test_initializer_requires_each_real_kit_phase_and_typed_complete_report(configured, tmp_path):
    from contextlib import closing
    from dataclasses import asdict

    world, config = configured
    with closing(world.plugin()) as plugin:
        profile = plugin.profile()
        membership = plugin.get_golden(world.base)
    report = asdict(conformance_report(world.target))
    assert set(report["paths_covered"]) == PHASES
    assert "get_full_case" not in report["paths_covered"]
    profile_file, report_file, golden_file = (tmp_path / n for n in ("profile.json", "report.json", "golden.json"))
    profile_file.write_text(json.dumps(profile.document()))
    golden_file.write_text(json.dumps({k: membership[k] for k in golden.FIELDS}))
    spec = importlib.util.spec_from_file_location("initializer", ROOT / "deploy/initialize.py")
    initializer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(initializer)
    variants = [{"paths_covered": ["describe", extra]} for extra in ("source_ingestion", "plant")]
    variants += [{"paths_covered": [p for p in report["paths_covered"] if p != phase]} for phase in PHASES]
    variants += [{"paths_covered": report["paths_covered"] + ["extra"]},
                 {"paths_covered": report["paths_covered"] + ["plant"]},
                 {"paths_covered": "describe"}, {"failures": {}}, {"untested": ""},
                 {"cleanup": []}, {"source_variants": {}},
                 {"profile": {"name": profile.name, "version": True}}, {"note": []}]
    for n, change in enumerate(variants):
        report_file.write_text(json.dumps(copy.deepcopy(report) | change))
        destination = tmp_path / f"invalid-{n}"
        with pytest.raises(ValueError):
            initializer.initialize(destination, config.parent / "web.toml", profile_file, report_file, golden_file)
        assert not destination.exists()
    report_file.write_text(json.dumps(report))
    destination = tmp_path / "complete"
    assert initializer.initialize(destination, config.parent / "web.toml", profile_file, report_file,
                                  golden_file)["approvals_created"] == 0
    with sqlite3.connect(destination / "register.sqlite3") as db:
        assert db.execute("SELECT count(*) FROM signatures").fetchone() == (0,)
        assert db.execute("SELECT count(*) FROM decisions").fetchone() == (0,)


@pytest.mark.parametrize("name", ["web.toml", "people.toml", "seals.toml", "seal-key"])
def test_nested_fifo_refuses_before_read_and_regular_configuration_still_loads(configured, name):
    _, config = configured
    path = config.parent / name
    original, mode = path.read_bytes(), path.stat().st_mode & 0o777
    path.unlink()
    os.mkfifo(path, 0o600)
    code = "import sys;sys.path.insert(0,sys.argv[1]);from eitl.runtime import load;load(sys.argv[2])"
    try:
        done = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(ROOT / "src"), str(config)],
                              capture_output=True, timeout=3)
        assert done.returncode != 0 and b"ConfigError" in done.stderr
    finally:
        path.unlink()
        path.write_bytes(original)
        path.chmod(mode)
    assert load(config).web.seals is not None


@pytest.mark.parametrize("name", ["web.toml", "people.toml", "seals.toml", "seal-key"])
def test_nested_oversize_refuses_and_valid_configuration_recovers(configured, name):
    _, config = configured
    path = config.parent / name
    original = path.read_bytes()
    path.write_bytes(b"k" * 4097 if name == "seal-key" else b"#" + b"x" * 65536 + b"\n" + original)
    try:
        with pytest.raises(ConfigError):
            load(config)
    finally:
        path.write_bytes(original)
    assert load(config).web.seals is not None


@pytest.mark.parametrize("name,mode", [("seal-key", 0o644), ("seal-key", 0o660),
                                      ("seal-key", 0o604), ("people.toml", 0o660),
                                      ("seals.toml", 0o660)])
def test_runtime_applies_nested_file_permissions_before_loading(configured, name, mode):
    _, config = configured
    path = config.parent / name
    original_mode = path.stat().st_mode & 0o777
    path.chmod(mode)
    try:
        with pytest.raises(ConfigError):
            load(config)
    finally:
        path.chmod(original_mode)
    assert load(config).web.seals is not None


def test_projected_configuration_is_consumed_once_through_checked_reads(configured, monkeypatch):
    _, config = configured
    data = config.parent / "..data"
    data.mkdir(mode=0o700)
    names = ("web.toml", "people.toml", "seals.toml", "seal-key")
    key = (config.parent / "seal-key").read_bytes()
    for name in names:
        path = config.parent / name
        path.rename(data / name)
        (data / name).chmod(0o440 if name == "seal-key" else 0o444)
        path.symlink_to(Path("..data") / name)
    real_text, real_bytes = Path.read_text, Path.read_bytes

    def text(path, *a, **kw):
        if path.parent == config.parent and path.name in names:
            raise AssertionError("unchecked configuration reread")
        return real_text(path, *a, **kw)

    def raw(path, *a, **kw):
        if path.parent == config.parent and path.name in names:
            raise AssertionError("unchecked key reread")
        return real_bytes(path, *a, **kw)

    monkeypatch.setattr(Path, "read_text", text)
    monkeypatch.setattr(Path, "read_bytes", raw)
    assert load(config).web.seals.keys["lab"] == key


def test_private_policy_checks_open_descriptor_after_path_replacement(tmp_path, monkeypatch):
    path, replacement = tmp_path / "key", tmp_path / "replacement"
    path.write_bytes(os.urandom(32))
    path.chmod(0o600)
    replacement_bytes = os.urandom(32)
    replacement.write_bytes(replacement_bytes)
    replacement.chmod(0o644)
    real_open, real_read, replaced, reads = os.open, os.read, False, []

    def opened(p, flags, *a, **kw):
        nonlocal replaced
        if Path(p) == path and not replaced:
            replaced = True
            path.unlink()
            replacement.rename(path)
        return real_open(p, flags, *a, **kw)

    monkeypatch.setattr(os, "open", opened)

    def read(fd, count):
        reads.append(count)
        return real_read(fd, count)

    monkeypatch.setattr(os, "read", read)
    with pytest.raises(ConfigError):
        checked_file(path, 4096, private=True)
    assert reads == []
    path.chmod(0o600)
    assert checked_file(path, 4096, private=True) == replacement_bytes
    assert reads == [4097]


def test_ingress_disables_callback_access_logs_and_keeps_tls_checks():
    items = renderer("kubernetes").render(install_facts())["items"]
    ingress = next(o for o in items if o["kind"] == "Ingress")
    annotations = ingress["metadata"]["annotations"]
    assert annotations["nginx.ingress.kubernetes.io/enable-access-log"] == "false"
    assert annotations["nginx.ingress.kubernetes.io/proxy-ssl-verify"] == "on"
    assert annotations["nginx.ingress.kubernetes.io/backend-protocol"] == "HTTPS"
    assert ingress["spec"]["rules"][0]["http"]["paths"][0]["path"] == "/"
