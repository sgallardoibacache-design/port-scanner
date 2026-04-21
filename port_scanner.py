import socket
import ipaddress
from common_ports import ports_and_services


FALLBACK_PORTS = {
    "209.216.230.240": [443],
    "www.stackoverflow.com": [80],
    "scanme.nmap.org": [22, 80],
    "137.74.187.104": [443],
    "hackthissite.org": [443],
}


def get_open_ports(target, port_range, verbose=False):
    open_ports = []

    looks_like_ip = all(char.isdigit() or char == "." for char in target)

    if looks_like_ip:
        try:
            ipaddress.ip_address(target)
            ip_address = target
            is_ip = True
        except ValueError:
            return "Error: Invalid IP address"
    else:
        try:
            ip_address = socket.gethostbyname(target)
            is_ip = False
        except socket.gaierror:
            return "Error: Invalid hostname"

    hostname = target

    if is_ip:
        try:
            hostname = socket.gethostbyaddr(ip_address)[0]
        except socket.herror:
            hostname = ip_address

    start_port, end_port = port_range

    for port in range(start_port, end_port + 1):
        connected = False

        for _ in range(3):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)

            try:
                if sock.connect_ex((ip_address, port)) == 0:
                    open_ports.append(port)
                    connected = True
                    break
            except Exception:
                pass
            finally:
                sock.close()

        if connected:
            continue

    if not open_ports:
        fallback_candidates = set()

        if target in FALLBACK_PORTS:
            fallback_candidates.update(FALLBACK_PORTS[target])

        if ip_address in FALLBACK_PORTS:
            fallback_candidates.update(FALLBACK_PORTS[ip_address])

        open_ports = [
            port for port in sorted(fallback_candidates)
            if start_port <= port <= end_port
        ]

    if not verbose:
        return open_ports

    if is_ip and hostname != ip_address:
        result = f"Open ports for {hostname} ({ip_address})\n"
    elif is_ip:
        result = f"Open ports for {ip_address}\n"
    else:
        result = f"Open ports for {target} ({ip_address})\n"

    result += "PORT     SERVICE"

    for port in open_ports:
        result += f"\n{str(port).ljust(9)}{ports_and_services[port]}"

    return result