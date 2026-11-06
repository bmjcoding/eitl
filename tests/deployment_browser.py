"""Public lab HTTP client, run in the unrestricted browser control Pod.

All runtime operands/cookies arrive on stdin or live in private scratch files,
never command arguments, source configuration, or environment.
"""

import http.client
import json
import os
import socket
import ssl
import sys
from pathlib import Path
from urllib.parse import urlencode


def main():
    request = json.load(sys.stdin)
    jar = Path("/tmp/browser-" + request.get("jar", "anonymous") + ".json")
    cookies = json.loads(jar.read_text()) if jar.exists() else {}
    context = ssl.create_default_context(cafile=request["ca_file"])
    with socket.create_connection((request["dial"], request["port"]), timeout=15) as sock:
        with context.wrap_socket(sock, server_hostname=request["host"]) as tls:
            form = request.get("form")
            body = urlencode(form).encode() if form is not None else b""
            headers = {
                "Host": request["host"] + (":" + str(request["port"]) if request["port"] != 443 else ""),
                "Connection": "close",
                "Content-Length": str(len(body)),
            }
            if form is not None:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                headers["Origin"] = request.get("origin", "https://eitl.test")
            if cookies:
                headers["Cookie"] = "; ".join(k + "=" + v for k, v in cookies.items())
            method = request.get("method", "GET")
            tls.sendall(
                (
                    method
                    + " "
                    + request["path"]
                    + " HTTP/1.1\r\n"
                    + "".join(k + ": " + v + "\r\n" for k, v in headers.items())
                    + "\r\n"
                ).encode()
                + body
            )
            reply = http.client.HTTPResponse(tls)
            reply.begin()
            raw = reply.read(8 * 1024 * 1024 + 1)
            assert len(raw) <= 8 * 1024 * 1024
            received = reply.getheaders()
            for k, v in received:
                if k.lower() == "set-cookie":
                    name, value = v.split(";", 1)[0].split("=", 1)
                    if "Max-Age=0" in v:
                        cookies.pop(name, None)
                    else:
                        cookies[name] = value
            fd = os.open(jar, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(cookies, f)
            print(json.dumps({"status": reply.status, "headers": received, "body": raw.decode()}))


if __name__ == "__main__":
    main()
