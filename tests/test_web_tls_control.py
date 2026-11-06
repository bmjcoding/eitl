"""Real TLS trickles and peer-observed cancellation at the transport seam."""
import concurrent.futures
import json
import socket
import ssl
import threading
import time

import pytest

from eitl.service_client import Operation, ServiceClient, ServiceError
from eitl.web.oidc import OidcError, UrllibClient
from remote_support import certificate


class Peer:
    def __init__(self, root, mode):
        self.ca, self.key = certificate(root)
        self.mode, self.entered, self.closed = mode, threading.Event(), threading.Event()
        self.done = threading.Event()
        self.listener = socket.socket()
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.ca, self.key)
        try:
            conn, _ = self.listener.accept()
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.recv(16384)
                self.entered.set()
                if self.mode == 'held':
                    tls.settimeout(.05)
                    while not self.done.is_set():
                        try:
                            if not tls.recv(1):
                                self.closed.set()
                                return
                        except TimeoutError:
                            pass
                else:
                    if self.mode == 'body':
                        tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n')
                    elif self.mode == 'chunked':
                        tls.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n')
                    while not self.done.wait(.015):
                        tls.sendall(b'1\r\n \r\n' if self.mode == 'chunked' else b' ')
        except OSError:
            self.closed.set()

    def close(self):
        self.done.set()
        self.listener.close()
        self.thread.join(1)
        self.key.write_bytes(b'\0' * self.key.stat().st_size)
        self.key.unlink()


@pytest.mark.parametrize('mode', ['headers', 'body', 'chunked'])
def test_direct_oidc_adapter_trickle_cannot_reset_total_deadline(tmp_path, mode):
    peer = Peer(tmp_path, mode)
    client = UrllibClient(.12, dial_addresses={'localhost': '127.0.0.1'}, ca_file=peer.ca)
    try:
        start = time.monotonic()
        with pytest.raises(OidcError):
            client.get_json(f'https://localhost:{peer.port}/jwks')
        assert peer.entered.is_set() and time.monotonic() - start < .5
        assert peer.closed.wait(.3)
    finally:
        peer.close()


def test_cancellation_closes_actual_tls_socket_and_releases_admission(tmp_path):
    peer = Peer(tmp_path, 'held')
    cap = tmp_path / 'cap.json'
    cap.write_text(json.dumps({'schema': 'run.blacksand.service-capability/1', 'service': 'eitl', 'epoch': 1,
        'expires_at': int(time.time() * 1000) + 60000, 'token': 'A' * 43}))
    client = ServiceClient(origin=f'https://localhost:{peer.port}', dial_address='127.0.0.1', ca_file=peer.ca,
        capability_file=cap, service='eitl', operations={'read': Operation('GET', '/jwks')}, timeout_s=10, concurrency=1)
    cancelled = threading.Event()
    try:
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            future = pool.submit(client.call, 'read', cancelled=cancelled)
            assert peer.entered.wait(1)
            with pytest.raises(ServiceError, match='admission'):
                client.call('read')
            start = time.monotonic()
            cancelled.set()
            with pytest.raises(ServiceError, match='deadline'):
                future.result(.4)
            assert time.monotonic() - start < .4 and peer.closed.wait(.3)
            assert client._slots._value == 1
    finally:
        cancelled.set()
        peer.close()
        cap.unlink()
