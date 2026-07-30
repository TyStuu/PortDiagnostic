import sys
import socket
import datetime
import argparse

def Scan(hostname, l_bound=1, u_bound=65535):
    try: 
        target = socket.gethostbyname(hostname)
    except socket.gaierror: #get address info error
        print("\n gaierror, hostname could not be resolved. Closing PortDiagnostc")
        sys.exit()

    print(f"Scanning {hostname} ({target}) from ports {l_bound} to {u_bound}.")

    try:

        for port in range(l_bound, u_bound):
            address = (target, port)
            sokt = socket.socket(socket.AF_INET, socket.SOCK_STREAM) #IPv4 and TCP
            socket.setdefaulttimeout(1)

            response = sokt.connect_ex(address)
            if response == 0: #Response of 0 = sys-ack successful, no error
                print(f"Port {port} is open.")
            sokt.close()

    except KeyboardInterrupt:
        print("\n Scan Interrupted. Closing PortDiagnostic")
        sys.exit()
    except socket.error:
        print("\n Server not repsonding... Closing PortDiagnostic")
        sys.exit()


parser = argparse.ArgumentParser(
    prog="PortDiagnostic",
    description="Tool for port scanning and vulnerability diagnosing",
    epilog="TEMP")

parser.add_argument('hostname', type=str, help="Hostname or IP to scan")
parser.add_argument('-l', '--lower', type=int, help="Lower bound for port scan. Default 1.")
parser.add_argument('-u', '--upper', type=int, help="Upper bound for port scan. Default 65,535.")

args = parser.parse_args()

Scan(args.target, args.lower, args.upper)









