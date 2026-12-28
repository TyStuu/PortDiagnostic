"""Sequential TCP connect scan with banner grabbing.

TASK 6 (Tyler): this keeps the timeout and port-range bugs of the original
PortScan.py. tests/test_scan.py describes the behaviour we want.
"""

import socket

from portdiagnostic.models import OpenPort

HTTP_PORTS = {80, 8080}
MAX_BANNER_BYTES = 1024


class ScanError(Exception):
    """The scan could not start."""


def scan_host(
    host: str,
    lower: int = 1,
    upper: int = 65535,
    *,
    connect_timeout: float = 1.0,
    read_timeout: float = 3.0,
) -> list[OpenPort]:
    """Return every open TCP port from lower to upper."""
    try:
        address = socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise ScanError(f"could not resolve {host!r}") from exc

    found = []
    for port in range(lower, upper):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            socket.setdefaulttimeout(connect_timeout)
            if sock.connect_ex((address, port)) != 0:
                continue
            socket.setdefaulttimeout(read_timeout)
            found.append(OpenPort(port=port, banner=grab_banner(sock, port)))
    return found


def grab_banner(sock: socket.socket, port: int) -> str | None:
    """Read what the service says first, asking HTTP ports for their headers."""
    if port == 443:  # needs TLS; Milestone 1
        return None
    try:
        if port in HTTP_PORTS:
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        text = sock.recv(MAX_BANNER_BYTES).decode(errors="ignore").strip()
    except OSError:  # includes timeouts
        return None
    return text or None
