"""Finite stdlib-only exec probes; observe the actual owner and polling worker."""

import json
import socket
import ssl
import time
import tomllib
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

HEALTH = Path("/tmp/eitl-worker-health.json")


def probe(config, process):
    if process == "worker":
        h = json.loads(HEALTH.read_text())
        if (
            not h["ready"]
            or not 0 <= time.monotonic() - h["observed"] < 12
            or Path("/proc/" + str(h["pid"]) + "/stat").read_text().split()[21] != h["process_start"]
        ):
            raise RuntimeError("worker unavailable")
        return
    origin = urlsplit(config.web.public_origin)
    tls = ssl.create_default_context(cafile=config.tls["ca_file"])
    with socket.create_connection(("127.0.0.1", config.tls["port"]), timeout=2) as sock:
        with tls.wrap_socket(sock, server_hostname=origin.hostname) as peer:
            peer.sendall(
                ("GET / HTTP/1.1\r\nHost: " + origin.netloc + "\r\nConnection: close\r\n\r\n").encode()
            )
            if not peer.recv(256).startswith(b"HTTP/1.1 200 "):
                raise RuntimeError("web owner unavailable")


def main():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("process", choices=["web", "worker"])
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    config = None
    if args.process == "web":
        base = Path(args.config).absolute().parent
        raw = tomllib.loads(Path(args.config).read_text())
        web = tomllib.loads((base / raw["web_file"]).read_text())
        tls = raw["tls"] | {"ca_file": base / raw["tls"]["ca_file"]}
        config = SimpleNamespace(web=SimpleNamespace(public_origin=web["public_origin"]), tls=tls)
    probe(config, args.process)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("service unavailable") from None
