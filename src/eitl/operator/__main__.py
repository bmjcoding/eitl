"""Operator entry point. The configured factory is trusted deployment code, never
an RPC field. It returns Resource; only this process has target/executor/source.
"""

import argparse
import importlib
import signal
import ssl
import threading

from .resource import Resource, ResourceServer


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--factory", required=True, help="trusted module:function returning Resource")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--authority", required=True)
    parser.add_argument("--cert-file", required=True)
    parser.add_argument("--key-file", required=True)
    args = parser.parse_args()
    module, name = args.factory.split(":")
    factory = getattr(importlib.import_module(module), name)
    resource = factory()
    if not isinstance(resource, Resource):
        raise ValueError("operator factory must return Resource")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(args.cert_file, args.key_file)
    server = ResourceServer((args.host, args.port), resource=resource, tls=tls, authority=args.authority)
    def stop(*_):
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    resource.start()
    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()
        resource.stop()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("operator unavailable") from None
