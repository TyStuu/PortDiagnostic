import json

from portdiagnostic import cli
from portdiagnostic.models import OpenPort


def test_unidentified_services_are_still_listed(monkeypatch, capsys):
    ports = [OpenPort(port=22, banner="SSH-2.0-OpenSSH_9.6"), OpenPort(port=5900, banner="RFB")]
    monkeypatch.setattr(cli, "scan_host", lambda *_: ports)
    assert cli.main(["127.0.0.1", "--json"]) == 0
    found = json.loads(capsys.readouterr().out)
    assert [s["open_port"]["port"] for s in found] == [22, 5900]
    assert found[1]["identification"] is None


def test_banner_control_characters_are_escaped(monkeypatch, capsys):
    monkeypatch.setattr(cli, "scan_host", lambda *_: [OpenPort(port=21, banner="\x1b[2Jhi")])
    cli.main(["127.0.0.1"])
    assert "\x1b" not in capsys.readouterr().out
