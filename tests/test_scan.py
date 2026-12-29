"""Scanner behaviour. The tests under TASK 6 fail until the bugs are fixed.

Spec:
  * lower and upper are both included.
  * An impossible range raises ValueError instead of returning "nothing open".
  * connect_timeout applies to every connection, including the first.
  * read_timeout applies to every banner read.
  * The scanner never touches the process-wide default timeout.
"""

import socket
import threading

import pytest

from portdiagnostic.scan.connect import ScanError, scan_host

FAST = {"connect_timeout": 0.5, "read_timeout": 0.25}


@pytest.fixture
def spy(monkeypatch):
    """Record the timeout in force at each connect and read, by any method."""
    log = {"ports": [], "connect": [], "read": []}

    class SpySocket(socket.socket):
        def connect_ex(self, address):
            log["ports"].append(address[1])
            log["connect"].append(self.gettimeout())
            return super().connect_ex(address)

        def connect(self, address):
            log["ports"].append(address[1])
            log["connect"].append(self.gettimeout())
            return super().connect(address)

        def recv(self, *args):
            log["read"].append(self.gettimeout())
            # Never block forever, even while the bug is there.
            if self.gettimeout() is None:
                self.settimeout(1)
            return super().recv(*args)

    def install():
        monkeypatch.setattr(socket, "socket", SpySocket)
        return log

    return install


# --- Already working -------------------------------------------------------


def test_unknown_host_raises(monkeypatch):
    def no_such_host(_):
        raise socket.gaierror

    monkeypatch.setattr(socket, "gethostbyname", no_such_host)
    with pytest.raises(ScanError):
        scan_host("nope.invalid", 1, 2)


def test_reads_banner(fake_service):
    port = fake_service(b"220 hello\r\n")
    found = {p.port: p.banner for p in scan_host("127.0.0.1", port, port + 1, **FAST)}
    assert found[port] == "220 hello"


# --- TASK 6: port range ----------------------------------------------------


def test_single_port_range_scans_that_port(fake_service):
    port = fake_service(b"hi")
    assert [p.port for p in scan_host("127.0.0.1", port, port, **FAST)] == [port]


def test_last_port_is_scanned(spy):
    log = spy()
    scan_host("127.0.0.1", 65534, 65535, **FAST)
    assert log["ports"] == [65534, 65535]


@pytest.mark.parametrize(("lower", "upper"), [(0, 10), (1, 65536), (100, 50)])
def test_impossible_range_is_an_error(lower, upper, monkeypatch):
    def must_not_connect(*_):
        pytest.fail("connected before checking the range")

    monkeypatch.setattr(socket.socket, "connect_ex", must_not_connect)
    monkeypatch.setattr(socket.socket, "connect", must_not_connect)
    with pytest.raises(ValueError):
        scan_host("127.0.0.1", lower, upper, **FAST)


# --- TASK 6: timeouts ------------------------------------------------------


def test_silent_first_port_does_not_hang(fake_service):
    port = fake_service(None)
    result = []
    worker = threading.Thread(
        target=lambda: result.extend(scan_host("127.0.0.1", port, port + 1, **FAST)),
        daemon=True,  # so a hang fails this test instead of freezing the run
    )
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive(), "scan hung on a silent service"
    assert result[0].port == port
    assert result[0].banner is None


def test_every_connection_uses_connect_timeout(fake_service, spy):
    port = fake_service(b"hi")
    log = spy()
    scan_host("127.0.0.1", port, port + 2, **FAST)
    assert len(log["connect"]) >= 2
    assert set(log["connect"]) == {FAST["connect_timeout"]}


def test_every_read_uses_read_timeout(fake_service, spy):
    port = fake_service(b"hi")
    log = spy()
    scan_host("127.0.0.1", port, port + 1, **FAST)
    assert log["read"]
    assert set(log["read"]) == {FAST["read_timeout"]}


def test_process_default_timeout_is_untouched(fake_service):
    port = fake_service(b"hi")
    scan_host("127.0.0.1", port, port + 1, **FAST)
    assert socket.getdefaulttimeout() is None
