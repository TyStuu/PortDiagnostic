from PortScan import Scan
from datetime import datetime, timedelta, timezone
import sys
import socket
import argparse
import requests
import re
import html

KNOWN_SERVICES = {
    "openssh": ("openbsd", "openssh"),
    "apache":  ("apache", "http_server"),
    "nginx":   ("nginx", "nginx"),
    "vsftpd":  ("vsftpd_project", "vsftpd"),  # example, verify real vendor when you add it
}

parser = argparse.ArgumentParser(prog="VulnerabilityScanner",
    description="Tool for port scanning, banner grabbing, vulnerability diagnosing and report generating. Extended functionality of PortScan.py",
    epilog="TEMP")

parser.add_argument('hostname', type=str, default="127.0.0.1", help="Hostname or IP to scan")
parser.add_argument('-l', '--lower', type=int, default=1, help="Lower bound for port scan.")
parser.add_argument('-v', '--verbose', action='store_true', help="Verbose mode.")
parser.add_argument('-u', '--upper', type=int, default=65535, help="Upper bound for port scan.")
parser.add_argument('-r', '--recent', action='store_true', help="Returns only the CVEs that were added to the NVD in the most recent 120 days.")
parser.add_argument('--keywordsearch', action='store_true', help="Search the NVD using the keywords found in banner of each open port as opposed to a CPE search. By default uses CPE.")

SEVERITY_GROUPING = parser.add_mutually_exclusive_group()
SEVERITY_GROUPING.add_argument('--cvssV2Sev', type=str, choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Returns only the CVEs that match the provided CVSSv2 qualitative severity rating. None compatible with ofther CVS Severity versions.")
SEVERITY_GROUPING.add_argument('--cvssV3Sev', type=str, choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Returns only the CVEs that match the provided CVSSv3 qualitative severity rating. None compatible with ofther CVS Severity versions")
SEVERITY_GROUPING.add_argument('--cvssV4Sev', type=str, choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Returns only the CVEs that match the provided CVSSv4 qualitative severity rating. None compatible with ofther CVS Severity versions") 

REPORT_TYPE = parser.add_mutually_exclusive_group()
REPORT_TYPE.add_argument('-d', '--report', action= 'store_true', help="Generates a HTML report based of found vulnerabilities.")
REPORT_TYPE.add_argument('--localrep', action='store_true', help= "Gives a short Edge-AI diagnosis of found vulnerabilities.")

def ParseBanner(port, banner):
    """Grabs terms vendor, product and version for cpeName construction.
    Aditionally grabs a 'clean' version of the raw banner to use for keywordsearch in CVE call should cpe construction fail.
    
    """

    if banner == None:
        return None, None

    # SSH: "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13" -> "OpenSSH 6.6.1"
    man_search = re.search(r'OpenSSH[_-]?(\d+\.\d+(?:\.\d+)?)', banner, re.IGNORECASE)
    if man_search:
        vendor, product = KNOWN_SERVICES["openssh"]
        return f"OpenSSH {man_search.group(1)}", (vendor, product, man_search.group(1))

    #apache
    man_search = re.search(r'^Server:\s*Apache/(\d+\.\d+(?:\.\d+)?)', banner, re.IGNORECASE | re.MULTILINE)
    if man_search:
        vendor, product = KNOWN_SERVICES["apache"]
        return f"Apache {man_search.group(1)}", (vendor, product, man_search.group(1))

    #nginx
    man_search = re.search(r'^Server:\s*nginx/(\d+\.\d+(?:\.\d+)?)', banner, re.IGNORECASE | re.MULTILINE)
    if man_search:
        vendor, product = KNOWN_SERVICES["nginx"]
        return f"nginx {man_search.group(1)}", (vendor, product, man_search.group(1))

    # other HTTP: pull the Server: header specifically, e.g. "Apache/2.4.7 (Ubuntu)" -> "Apache 2.4.7"
    man_search = re.search(r'^Server:\s*([A-Za-z0-9._-]+)/(\d+\.\d+(?:\.\d+)?)', banner, re.IGNORECASE | re.MULTILINE)
    if man_search:
        product, version = man_search.group(1), man_search.group(2)
        return f"{product} {version}", None

    return None, None

def BuildCPE(cpe_term):
    vendor, product, version = cpe_term
    return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"

def ExtractCVEData(cve_entry):
    cve = cve_entry.get("cve", {})
    cve_id = cve.get("id", "UNKNOWN")

    description = ""
    for desc in cve.get("descriptions", []):
        if desc.get("lang") == "en":
            description = desc.get("value", "")
            break

    if len(description) > 200:
        description = description[:200].rstrip() + "..."

    severity = "UNKNOWN"
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if key in metrics and metrics[key]:
            severity = metrics[key][0].get("cvssData", {}).get("baseSeverity") or metrics[key][0].get("baseSeverity", "UNKNOWN")
            break

    references = cve.get("references", [])
    ref_url = references[0].get("url") if references else None

    cve_link = f"https://nvd.nist.gov/vuln/detail/{cve_id}"

    return {
        "cve_id": cve_id,
        "cve_link": cve_link,
        "severity": severity,
        "description": description,
        "ref_url": ref_url,
    }

def GenerateHTMLReport(hostname, findings, output_path):
    rows = []
    for finding in findings:
        port = finding["port"]
        for cve_entry in finding["cves"]:
            data = ExtractCVEData(cve_entry)
            rows.append({"port": port, **data})

    severity_class = {
        "CRITICAL": "sev-critical",
        "HIGH": "sev-high",
        "MEDIUM": "sev-medium",
        "LOW": "sev-low",
    }

    row_html = ""
    for r in rows:
        sev_cls = severity_class.get(r["severity"], "")
        ref_cell = f'<a href="{html.escape(r["ref_url"])}">Link</a>' if r["ref_url"] else "-"
        row_html += f"""
        <tr class="{sev_cls}">
            <td>{r['port']}</td>
            <td>{html.escape(r['severity'])}</td>
            <td><a href="{r['cve_link']}">{html.escape(r['cve_id'])}</a></td>
            <td>{html.escape(r['description'])}</td>
            <td>{ref_cell}</td>
        </tr>"""

    if not rows:
        row_html = '<tr><td colspan="5">No CVEs found for the scanned services.</td></tr>'

    html_doc = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>Vulnerability Report - {html.escape(hostname)}</title>
<style>
    body {{ font-family: Arial, sans-serif; margin: 2em; background: #f7f7f7; }}
    h1 {{ color: #222; }}
    table {{ border-collapse: collapse; width: 100%; background: #fff; }}
    th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; vertical-align: top; }}
    th {{ background: #333; color: #fff; }}
    tr:nth-child(even) {{ background: #f2f2f2; }}
    .sev-critical {{ border-left: 5px solid #b30000; }}
    .sev-high {{ border-left: 5px solid #e67300; }}
    .sev-medium {{ border-left: 5px solid #e6b800; }}
    .sev-low {{ border-left: 5px solid #4CAF50; }}
    .meta {{ color: #555; margin-bottom: 1.5em; }}
</style>
</head>
<body>
    <h1>Vulnerability Scan Report</h1>
    <p class="meta">
        Target: <strong>{html.escape(hostname)}</strong><br>
        Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}<br>
        Total findings: {len(rows)}
    </p>
    <table>
        <tr>
            <th>Port</th>
            <th>Severity</th>
            <th>CVE ID</th>
            <th>Description</th>
            <th>Reference</th>
        </tr>
        {row_html}
    </table>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html_doc)

    print("-" * 20)
    print(f"Report written to {output_path}")
    return output_path

if __name__ == "__main__":
    params= {"cpeName": None,
            "keywordSearch": None,
            "pubStartDate": None,
            "pubEndDate": None,
            "cvssV2Severity": None,
            "cvssV3Severity": None,
            "cvssV4Severity": None,
            "noRejected": "", #Remove CVE records with REJECTED status
            } #To query NVD

    args = parser.parse_args()    
    if args.recent:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=120)
        params["pubStartDate"] = start.strftime('%Y-%m-%dT%H:%M:%S.000')
        params["pubEndDate"] = end.strftime('%Y-%m-%dT%H:%M:%S.000')

    if args.cvssV2Sev:
        params["cvssV2Severity"] = args.cvssV2Sev
    if args.cvssV3Sev:
        params["cvssV3Severity"] = args.cvssV3Sev
    if args.cvssV4Sev:
        params["cvssV4Severity"] = args.cvssV4Sev

    findings = []

    scan_results = Scan(args.hostname, args.lower, args.upper, args.verbose)
    if args.verbose: print(f"Results: {scan_results}")
    for entry in scan_results:

        NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        
        ks_term, cpe_term = ParseBanner(entry["port"], entry["banner"])
        cpe = BuildCPE(cpe_term) if cpe_term else None

        if ks_term:
            print("/" * 15)
            query = dict(params)
            if args.keywordsearch:
                query["keywordSearch"] = entry["banner"]
            elif cpe:
                query["cpeName"] = cpe
            else:
                query["keywordSearch"] = ks_term

            f_query = {k: v for k, v in query.items() if v is not None}
            response = requests.get(NVD_URL, params = f_query)
            if args.verbose: print(f"responseURL:{response.url}")

            if args.verbose: print(f"Status code: {response.status_code}")
            #print(f"Response body: {response.text[:500]}")

            if response.status_code != 200:
                print(f"NVD request failed with status {response.status_code}") #Getting 404 here. Idk why, fix tmo. Mybesomething to do with the norejected...
            else:
                data = response.json()
                findings.append({"port" : entry["port"], "search_term": ks_term, "cves": data.get("vulnerabilities", [])})

    if args.report or args.localrep:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        output_path = f"report_{args.hostname}_{timestamp}.html"
        GenerateHTMLReport(args.hostname, findings, output_path)

    if args.localrep:
        print("Hi I AI lol.")