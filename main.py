from scapy.all import IP, ICMP, sr1
from dataclasses import dataclass
import socket
from typing import Tuple
import sys

@dataclass
class TracerouteConfig:
    target: str = ""
    max_hops: int = None
    timeout: int = None
    packet_len: int = None

    def __init__(self, target, max_hops=30, timeout=2, packet_len=60):
        self.target = target
        self.max_hops = max_hops
        self.timeout = timeout
        self.packet_len = packet_len

@dataclass
class TargetData:
    target_ip: str
    target_info: str

    def __init__(self, target_ip: str, target_info: str):
        self.target_ip = target_ip
        self.target_info = target_info

class HostnamNotFoundError(Exception):
    def __init__(self, message):
        self.message = message
        super().__init__(self.message)

def resolve_hostname_to_ip_address(target: str) -> TargetData:
    # Resolve hostname to IP address
    target_ip: str = ""
    target_info: str = ""
    try:
        # Check if target is already an IP address
        socket.inet_aton(target)
        target_ip = target
        print(f"Tracing route to {target} (IP address)")
    except socket.error:
        # Not an IP, try to resolve as hostname
        try:
            target_ip = socket.gethostbyname(target)
            target_info = f"{target} ({target_ip})"
        except socket.gaierror as e:
            print(f"Error: Cannot resolve '{target}'")
            print(f"Details: {e}")
            print(f"Try using an IP address (e.g., '8.8.8.8')")
            return
    target_data = TargetData(target_ip, target_info)
    return target_data

def reverse_dns_from_ip_address(ip_address: str) -> Tuple[str, HostnamNotFoundError]:
    hostname: str = ""
    try:
        hostname = socket.gethostbyaddr(ip_address)[0]
    except socket.herror:
        error_msg = HostnamNotFoundError("Hostname not found")
        return "", error_msg
    
    return hostname, None

def main():
    if len(sys.argv) == 2:
        target = sys.argv[1]
    if len(sys.argv) < 2:
        print("Usage: poetry run python main.py google.com <host>")
        print("Example: poetry run python main.py google.com")
        sys.exit(0)
    
    troute_conf = TracerouteConfig(target=target)
    target_data = resolve_hostname_to_ip_address(troute_conf.target)

    target_ip = target_data.target_ip
    target_info = target_data.target_info
    print(f"Manual traceroute to {target_info}, {troute_conf.max_hops} hops max, {troute_conf.packet_len} byte packets")

    for ttl in range(1, troute_conf.max_hops + 1):
        hop_ip = None
        probe_rtts = [None, None, None]
        hop_ips = [None, None, None]
        reached_destination = False

        # Get rtts for probe 1, 2 and 3
        for probe_num in range(3):
            # 1. Build the packet
            # Set the destination and the TTL. We use ICMP as a simple probe.
            # The packet is 60 bytes in length.
            packet = IP(dst=target_ip, ttl=ttl) / ICMP() / (b'\x00' * (troute_conf.packet_len-28))

            # 2. Send the packet and wait for a single reply
            # verbose=0 prevents Scapy for printing unneeded info
            reply = sr1(packet, timeout=troute_conf.timeout, verbose=0)

            # 3. Analyze the reply
            if reply is not None:
                hop_ip = reply[IP].src
                hop_ips[probe_num] = hop_ip
                rtt_ms = round(((reply.time - packet.sent_time) * 1000), 1)
                probe_rtts[probe_num] = rtt_ms
                if ICMP in reply and reply[ICMP].type == 0:
                    # ICMP Echo Reply - We've reached the destination!
                    reached_destination = True
            else:
                # No response within the timeout period
                print(f"{ttl}\t*\t\tRequest timed out")
        
        # Print the route packets trace info
        if hop_ips != [None, None, None]:
            rtt_ms_1 = probe_rtts[0]
            rtt_ms_2 = probe_rtts[1]
            rtt_ms_3 = probe_rtts[2]

            hop_ip_1 = hop_ips[0]
            hop_ip_2 = hop_ips[1]
            hop_ip_3 = hop_ips[2]

            if hop_ip_1 == hop_ip_2 and hop_ip_1 == hop_ip_3 and hop_ip_2 == hop_ip_3:
                hostname_1, err = reverse_dns_from_ip_address(hop_ip_1)
                if err != None:
                    hostname_1 = hop_ip_1
                print(f"{ttl}  {hostname_1} ({hop_ip_1})  {rtt_ms_1} ms  {rtt_ms_2} ms  {rtt_ms_3} ms")
            elif hop_ip_1 != hop_ip_2 and hop_ip_1 != hop_ip_3 and hop_ip_2 != hop_ip_3:
                hostname_1, err = reverse_dns_from_ip_address(hop_ip_1)
                if err != None:
                    hostname_1 = hop_ip_1
                hostname_2, err = reverse_dns_from_ip_address(hop_ip_2)
                if err != None:
                    hostname_2 = hop_ip_2
                hostname_3, err = reverse_dns_from_ip_address(hop_ip_3)
                if err != None:
                    hostname_3 = hop_ip_3
                print(f"{ttl}  {hostname_1} ({hop_ip_1})  {rtt_ms_1} ms  {hostname_2} ({hop_ip_2})  {rtt_ms_2} ms  {hostname_3} ({hop_ip_3})  {rtt_ms_3} ms")

            if reached_destination:
                break

if __name__ == "__main__":
    main()