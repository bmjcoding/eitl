"""Full-access commands for a confined service or unrestricted control.

No application sandbox flags. Positive controls and cold Pod launches execute the
same socket operations; only the native network/security profile differs.
"""

import errno
import importlib.util
import json
import os
import shutil
import socket
import struct
import tempfile
from pathlib import Path


def tcp(host, port):
    try:
        with socket.create_connection((host, port), timeout=0.7):
            return True
    except OSError:
        return False


def dns(host, protocol):
    query = b"\x51\x39\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    try:
        if protocol == "TCP":
            with socket.create_connection((host, 53), timeout=0.7) as peer:
                peer.sendall(struct.pack("!H", len(query)) + query)
                return len(peer.recv(512)) > 2
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
            peer.settimeout(0.7)
            peer.sendto(query, (host, 53))
            raw, _ = peer.recvfrom(512)
            return raw[:2] == query[:2] and bool(raw[2] & 0x80)
    except OSError:
        return False


def network(destinations):
    return {
        name: (dns(host, kind.removesuffix("-DNS")) if kind in ("TCP-DNS", "UDP-DNS") else tcp(host, port))
        for name, host, port, kind in destinations
    }


def security():
    status = dict(
        line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line
    )
    assert os.getuid() == 10001 and os.getgid() == 10001
    assert int(status["CapEff"], 16) == 0 and int(status["CapBnd"], 16) == 0
    assert status["NoNewPrivs"].strip() == "1" and status["Seccomp"].strip() == "2"
    absent = ["eitl.execution", "eitl.blacksand", "eitl.operator", "refunds"]
    assert all(importlib.util.find_spec(name) is None for name in absent)
    assert all(
        shutil.which(name) is None for name in ("kubectl", "git", "blacksand", "docker", "node", "runsc")
    )
    assert not any(
        k in os.environ for k in ("KUBECONFIG", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_ACCESS_KEY_ID")
    )
    assert not any(
        Path(p).exists()
        for p in (
            "/var/run/secrets/kubernetes.io/serviceaccount/token",
            "/run/containerd/containerd.sock",
            "/var/run/docker.sock",
            "/target",
            "/operator",
            "/root/.kube/config",
        )
    )
    root_mount = next(
        line for line in Path("/proc/self/mountinfo").read_text().splitlines() if line.split()[4] == "/"
    )
    assert "ro" in root_mount.split()[5].split(",")
    try:
        Path("/var/tmp/eitl-write-probe").write_text("must fail")
    except OSError as e:
        assert e.errno == errno.EROFS
    else:
        raise AssertionError("root filesystem writable")
    for directory in ("/state/data", "/tmp"):
        with tempfile.NamedTemporaryFile(dir=directory) as f:
            f.write(b"allowed")
            f.flush()
    assert Path("/state/data").stat().st_mode & 0o077 == 0
    return {
        "uid": os.getuid(),
        "gid": os.getgid(),
        "effective_and_bounding_capabilities": 0,
        "no_new_privileges": True,
        "seccomp_filter": True,
        "root_read_only": True,
        "state_scratch_writable": True,
        "target_runner_tools_absent": True,
        "service_account_and_upstream_credentials_absent": True,
        "ipv6_addresses": Path("/proc/net/if_inet6").read_text(),
        "mounts": [line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()],
    }


def emit(value):
    print(json.dumps(value))
