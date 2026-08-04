import sys
import socket
import datetime
import argparse

def Scan(hostname, l_bound, u_bound, v):
    results = [] #List of dicts in format: {"port": port, "banner": banner ...}

    try: 
        target = socket.gethostbyname(hostname)
    except socket.gaierror: #get address info error
        print("\n gaierror, hostname could not be resolved. Closing.")
        sys.exit()

    print(f"Scanning {hostname} ({target}) from ports {l_bound} to {u_bound}.")
    print("-" * 20)

    try:
        for port in range(l_bound, u_bound):
            if v: print(f"Scanning port {port}... ")
            address = (target, port)
            sokt = socket.socket(socket.AF_INET, socket.SOCK_STREAM) #IPv4 and TCP
            socket.setdefaulttimeout(1)

            response = sokt.connect_ex(address)
            if response == 0: #Response of 0 = sys-ack successful, no error
                if v: print("/" * 10)
                socket.setdefaulttimeout(10)
                print(f"Port {port} is open.")
                banner = None
                banner = GrabBanner(sokt, port)
                if banner:
                    print(f"{port} banner: {banner}")
                results.append({"port": port, "banner": banner})
                if v: print("/" * 10)
            sokt.close()

    except KeyboardInterrupt:
        print("\n Scan Interrupted. Closing.")
        sys.exit()
    except socket.error:
        print("\n Server not repsonding... Closing.")
        sys.exit()

    return results

def GrabBanner(sokt, port):
    try:
        if port == 80 or port == 8080: #Probe for ports 80 and 8080, rest should respond instantly
            sokt.send(b"HEAD / HTTP/1.0\r\n\r\n") #\r is just carriage return, meaning return to first position life if typin on a typewriter
        elif port == 443: #HTTPS, need to maybe set up tls or something
            return None

        banner = sokt.recv(1024 ).decode(errors="ignore").strip() #recover banner (up to 1024) bytes, decoede to string
        return banner
    except (socket.timeout, socket.error) as e:
        print(f"{port} banner: Error or no response, {e}")
        return None
        

parser = argparse.ArgumentParser(
    prog="PortScan",
    description="Tool for port scanning and banner grabbing",
    epilog="TEMP")

parser.add_argument('hostname', type=str, default="127.0.0.1", help="Hostname or IP to scan")
parser.add_argument('-v', '--verbose', action='store_true', help="Verbose mode.")
parser.add_argument('-l', '--lower', type=int, default=1, help="Lower bound for port scan.")
parser.add_argument('-u', '--upper', type=int, default=65535, help="Upper bound for port scan.")

if __name__ == "__main__":
    args = parser.parse_args()
    Scan(args.hostname, args.lower, args.upper, args.verbose)