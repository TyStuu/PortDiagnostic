"""Shared fixtures. Tests only ever talk to this machine."""

import socket
import threading

import pytest


@pytest.fixture(autouse=True)
def _reset_default_timeout():
    """One test's setdefaulttimeout() must not leak into the next."""
    socket.setdefaulttimeout(None)
    yield
    socket.setdefaulttimeout(None)


@pytest.fixture
def fake_service():
    """Start a local service: fake_service(b"hello") talks, fake_service(None) stays silent."""
    listeners, clients = [], []

    def start(banner: bytes | None) -> int:
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def serve():
            while True:
                try:
                    client, _ = listener.accept()
                    clients.append(client)
                    if banner:
                        client.sendall(banner)
                except OSError:  # listener closed, or the scanner hung up
                    if listener.fileno() == -1:
                        return

        threading.Thread(target=serve, daemon=True).start()
        return listener.getsockname()[1]

    yield start
    for sock in listeners + clients:
        sock.close()
