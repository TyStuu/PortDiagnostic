from PortScan import Scan
from datetime import datetime
import sys
import socket
import argparse
import requests


parser = argparse.ArgumentParser(prog="VulnerabilityScanner",
    description="Tool for port scanning, banner grabbing, vulnerability diagnosing and report generating. Extended functionality of PortScan.py",
    epilog="TEMP")

parser.add_argument('hostname', type=str, default="127.0.0.1", help="Hostname or IP to scan")
parser.add_argument('-l', '--lower', type=int, default=1, help="Lower bound for port scan.")
parser.add_argument('-v', '--verbose', action='store_true', help="Verbose mode.")
parser.add_argument('-u', '--upper', type=int, default=65535, help="Upper bound for port scan.")
parser.add_argument('-r', '--recent', action='store_true', help="Returns only the CVEs that were added to the NVD in the most recent 120 days.")

SEVERITY_GROUPING = parser.add_mutually_exclusive_group()
SEVERITY_GROUPING.add_argument('--cvssV2Sev', type=str, choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Returns only the CVEs that match the provided CVSSv2 qualitative severity rating. None compatible with ofther CVS Severity versions.")
SEVERITY_GROUPING.add_argument('--cvssV3Sev', type=str, choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Returns only the CVEs that match the provided CVSSv3 qualitative severity rating. None compatible with ofther CVS Severity versions")
SEVERITY_GROUPING.add_argument('--cvssV4Sev', type=str, choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
                    help="Returns only the CVEs that match the provided CVSSv4 qualitative severity rating. None compatible with ofther CVS Severity versions") 


if __name__ == "__main__":
    params= {"keywordSearch": None,
            "pubStartDate": None,
            "pubEndDate": None,
            "cpeName": None,
            "cvssV2Severity": None,
            "cvssV3Severity": None,
            "cvssV4Severity": None,
            "noRejected": "noRejected", #Remove CVE records with REJECTED status
            } #To query NVD

    args = parser.parse_args()    
    if args.recent:
        end = datetime.now(datetime.timezone.utc)
        start = end - datetime.timedelta(days=120)
        params["pubStartDate"] = start.strftime('%Y-%m-%dT%H:%M:%S.000')
        params["pubEndDate"] = end.strftime('%Y-%m-%dT%H:%M:%S.000')

    if args.cvssV2Sev:
        params["cvssV2Severity"] = str("cvssV2Severity=" + args.cvssV2Sev)
    if args.cvssV3Sev:
        params["cvssV3Severity"] = str("cvssV3Severity=" + args.cvssV3Sev)
    if args.cvssV4Sev:
        params["cvssV4Severity"] = str("cvssV4Severity=" + args.cvssV4Sev)

    scan_results = Scan(args.hostname, args.lower, args.upper, args.verbose)
    print(f"Results: {scan_results}")
    for entry in scan_results:
        BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        NVD_URL = BASE_URL
        MOD_URL = BASE_URL

        if entry["banner"]:
            print("/" * 25)
            query = dict(params)
            query["keywordSearch"] = entry["banner"]

            """for option in query:#Test
                tag = query[option]
                print(f"Key: {option}, Value: {tag}")
                if tag != None:
                    MOD_URL += str("?" + tag)"""


            #create url here using ?variable= concatenation

            f_query = {k: v for k, v in query.items() if v is not None}
            response = requests.get(NVD_URL, params = f_query)
            print(f"responseURL:{response.url}")

            print(f"Status code: {response.status_code}")
            print(f"Response body: {response.text[:500]}")

            if response.status_code != 200:
                print(f"NVD request failed with status {response.status_code}") #Getting 404 here. Idk why, fix tmo. Mybesomething to do with the norejected...
            else:
                data = response.json()
            #print(f"madeURL: {NVD_URL}")
        #response = requests.get(url)
        #print(f"Response for port with banner{entry["banner"]}:\n{"-"*15}\n{response.json()}\n{"-"*15}")
