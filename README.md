# NetScan Toolkit
Two Python scripts for port scanning and CVE lookups. `PortScan.py` scans and grabs banners. `VulnScan.py` runs a scan, matches banners to CVEs via the NVD, and can output an HTML report.

Requires Python 3.8+ and `requests` (`pip install requests`, only needed for VulnScan).

### PortScan.py
`python PortScan.py <hostname> [-l LOWER] [-u UPPER] [-v]`

- `-l/--lower`, `-u/--upper` - port range to scan, default 1–65535.
- `-v/--verbose` - show every port checked, not just open ones.

Resolves hostname, then TCP-connects to each port in range. Open ports on 80/8080 get a `HEAD /` request to pull a banner; 443 is skipped (no TLS); everything else just reads whatever the service sends unprompted. Open ports and banners print as they're found.

### VulnScan.py
`python VulnScan.py <hostname> [-l LOWER] [-u UPPER] [-v] [-r] [--keywordsearch] [--cvssV2Sev/V3Sev/V4Sev SEV] [-d | --localrep]`

Runs a port scan, then for each open port tries to identify the service from its banner (currently recognizes OpenSSH, Apache, and nginx by name, plus generic fallback for any `Server:` header). Known services are queried against NVD by CPE name; everything else falls back to a keyword search — `--keywordsearch` forces keyword search always.

Other flags:
- `-r/--recent` — only CVEs published in the last 120 days.
- `--cvssV2Sev/V3Sev/V4Sev {LOW,MEDIUM,HIGH,CRITICAL}` — filter by severity (pick one).
- `-d/--report` — write findings to `report_<hostname>_<timestamp>.html`, color-coded by severity.
- `--localrep` — meant to give a local/offline AI summary of findings. Not built yet, currently just prints a placeholder line. Still writes the report file.

(`-d` and `--localrep` are mutually exclusive.)

## Limitations
- Service ID only handles OpenSSH/Apache/nginx by name right now. Everything else relies on a weaker keyword match, improvememtn planned.
- No TLS handshake, so HTTPS-only services on 443 won't get identified. To be implemented.
- `--localrep`'s AI diagnosis isn't implemented yet.
- No NVD rate-limit handling — wide port ranges can hit request limits. Please use with care.

REMINDER: Only scan hosts you own or have permission to test.
