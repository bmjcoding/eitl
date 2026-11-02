"""The web service under uvicorn on a real socket (deep tier): the headers
survive the server, and no request's query string reaches a log."""

import http.client
import logging
import threading
import time

import pytest
from web_support import Web

from eitl.web.__main__ import serve

pytestmark = pytest.mark.deep


class Collect(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(f"{record.name} {record.getMessage()}")


def test_served_by_uvicorn_the_headers_hold_and_query_strings_stay_out_of_the_logs(tmp_path):
    web = Web(tmp_path)
    collect, root = Collect(), logging.getLogger()
    root.addHandler(collect)
    old_level, root.level = root.level, logging.DEBUG
    server = serve(web.app, host="127.0.0.1", port=0)
    assert server.config.limit_concurrency == 2 * web.app.max_pending  # uvicorn admits a bounded number
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not server.started:
            assert time.monotonic() < deadline and thread.is_alive(), "uvicorn didn't start"
            time.sleep(0.02)
        port = server.servers[0].sockets[0].getsockname()[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/auth/callback?code=CODE-CANARY-41&state=STATE-CANARY-41")
        callback = conn.getresponse()
        callback.read()
        conn.request("GET", "/")
        home = conn.getresponse()
        home.read()
        conn.close()
    finally:
        server.should_exit = True
        thread.join(10)
        root.removeHandler(collect)
        root.level = old_level
        web.close()
    assert callback.status == 400 and home.status == 200
    assert home.getheader("content-security-policy").startswith("default-src 'self'")
    assert home.getheader("server") is None
    assert home.getheader("content-type") == "text/html; charset=utf-8"
    assert callback.getheader("content-type") == "text/html; charset=utf-8"
    logged = "\n".join(collect.lines)
    assert "eitl.web GET callback 400" in logged and "eitl.web GET home 200" in logged
    assert "CANARY" not in logged
