"""Serve the EITL web service with uvicorn.

    python -m eitl.web --config web.toml --register package.module:open_register

`open_register(identities, signing, seals)` is the deployment's: it returns the Register
(with its gates, plugins and source control) built over the identity adapter and
the signing policy (the service's sign-in attestations) and external seal keys it is given. `--assistant package.module:make` optionally names a function returning
the session assistant. Uvicorn's access log stays off: it would write each
request's query string, and the sign-in callback's holds the authorization code.
Uvicorn's loggers are left to the process's logging configuration.
"""

import argparse
import importlib
import logging

import uvicorn

from .app import App
from .config import ConfigError, load


def _named(spec: str):
    module, _, name = spec.partition(":")
    return getattr(importlib.import_module(module), name)


def build(argv=None) -> tuple[App, argparse.Namespace]:
    parser = argparse.ArgumentParser(prog="python -m eitl.web")
    parser.add_argument("--config", required=True)
    parser.add_argument("--register", required=True, help="module:function(identities, signing, seals) -> Register")
    parser.add_argument("--assistant", help="module:function() -> Assistant")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--certfile")
    parser.add_argument("--keyfile")
    args = parser.parse_args(argv)
    config = load(args.config)
    if not config.development and any(p.proxy is None for p in config.providers.values()):
        raise ConfigError("real service mode requires proxy RP transport")
    assistant = _named(args.assistant)() if args.assistant else None
    return App(config, _named(args.register), assistant=assistant), args


def serve(app: App, *, host: str, port: int, certfile=None, keyfile=None) -> uvicorn.Server:
    return uvicorn.Server(uvicorn.Config(app, host=host, port=port, access_log=False, proxy_headers=False,
                                         server_header=False, ssl_certfile=certfile, ssl_keyfile=keyfile,
                                         log_config=None, lifespan="on", limit_concurrency=2 * app.max_pending,
                                         timeout_keep_alive=5, timeout_graceful_shutdown=5))


def main(argv=None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    app, args = build(argv)
    serve(app, host=args.host, port=args.port, certfile=args.certfile, keyfile=args.keyfile).run()


if __name__ == "__main__":
    main()
