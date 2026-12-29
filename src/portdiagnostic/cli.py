"""Command line entry point."""

import argparse
import json
import sys

from portdiagnostic.identify.banner import identify
from portdiagnostic.models import Service
from portdiagnostic.scan.connect import ScanError, scan_host


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portdiagnostic",
        description="Scan a host and identify its services. "
        "Only scan hosts you own or have permission to test.",
    )
    parser.add_argument("host", help="hostname or IPv4 address")
    parser.add_argument("-l", "--lower", type=int, default=1, help="first port (default 1)")
    parser.add_argument("-u", "--upper", type=int, default=65535, help="last port (default 65535)")
    parser.add_argument("--json", action="store_true", help="print JSON instead of text")
    return parser


def _describe(service: Service) -> str:
    found = service.identification
    # repr() escapes control characters, so a hostile banner can't drive the terminal.
    label = f"{found.product} {found.version}" if found else "unidentified"
    return f"{service.open_port.port}/tcp  {label}  {service.open_port.banner!r}"


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        ports = scan_host(args.host, args.lower, args.upper)
    except (ScanError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("scan interrupted", file=sys.stderr)
        return 130

    services = [Service(open_port=p, identification=identify(p.banner)) for p in ports]
    if args.json:
        print(json.dumps([s.model_dump(mode="json") for s in services], indent=2))
    else:
        for service in services:
            print(_describe(service))
        print(f"{len(services)} open port(s)")
    return 0
