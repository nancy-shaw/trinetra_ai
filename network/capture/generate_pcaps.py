"""Generate safe, synthetic .pcap files for testing and demo backup replay.

Creates three files in capture/recordings/:
  1. normal_traffic.pcap       - Normal browsing, DNS, HTTPS downloads (must raise 0 alerts)
  2. synthetic_arp_spoof.pcap  - Legitimate ARP + fake ARP replies claiming gateway & victim IP
  3. demo_backup.pcap          - Full demo scenario (normal + port scan + ARP spoofing + non-IP/ICMP)
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, wrpcap  # type: ignore

RECORDINGS_DIR = Path(__file__).parent / "recordings"

GATEWAY_MAC = "3c:22:fb:00:00:01"
GATEWAY_IP = "192.168.137.1"

PHONE_MAC = "a4:83:e7:11:22:33"
PHONE_IP = "192.168.137.10"

ATTACKER_MAC = "08:00:27:aa:bb:cc"
ATTACKER_IP = "192.168.137.25"

EXTERNAL_WEB_IP = "93.184.216.34"
DNS_IP = "8.8.8.8"


def _stamp(pkt: Any, ts: float) -> Any:
    pkt.time = ts
    return pkt


def build_normal_packets(base_ts: float) -> list[Any]:
    """Simulate normal browsing, DNS lookups, and a multi-connection HTTPS download."""
    pkts: list[Any] = []
    t = base_ts

    # Legitimate ARP replies establishing baseline device bindings
    pkts.append(_stamp(Ether(src=GATEWAY_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=GATEWAY_MAC, psrc=GATEWAY_IP, pdst=PHONE_IP), t))
    pkts.append(_stamp(Ether(src=PHONE_MAC, dst=GATEWAY_MAC) / ARP(op=2, hwsrc=PHONE_MAC, psrc=PHONE_IP, pdst=GATEWAY_IP), t + 0.2))
    pkts.append(_stamp(Ether(src=ATTACKER_MAC, dst=GATEWAY_MAC) / ARP(op=2, hwsrc=ATTACKER_MAC, psrc=ATTACKER_IP, pdst=GATEWAY_IP), t + 0.4))

    # DNS query & response (well-known server port 53 replying to ephemeral port)
    for i in range(5):
        ephem = 51000 + i
        pkts.append(_stamp(Ether(src=PHONE_MAC, dst=GATEWAY_MAC) / IP(src=PHONE_IP, dst=DNS_IP) / UDP(sport=ephem, dport=53), t + 0.5 + i * 0.8))
        pkts.append(_stamp(Ether(src=GATEWAY_MAC, dst=PHONE_MAC) / IP(src=DNS_IP, dst=PHONE_IP) / UDP(sport=53, dport=ephem), t + 0.55 + i * 0.8))

    # 30 normal HTTPS connections & server download replies to 30 distinct ephemeral ports on phone.
    # Must NOT trigger a false-positive port_scan alert!
    for i in range(30):
        ephem = 52000 + i
        ts_req = t + 1.0 + i * 0.15
        # Client SYN -> port 443 only
        pkts.append(_stamp(Ether(src=PHONE_MAC, dst=GATEWAY_MAC) / IP(src=PHONE_IP, dst=EXTERNAL_WEB_IP) / TCP(sport=ephem, dport=443, flags="S"), ts_req))
        # Server SYN-ACK -> ephemeral port
        pkts.append(_stamp(Ether(src=GATEWAY_MAC, dst=PHONE_MAC) / IP(src=EXTERNAL_WEB_IP, dst=PHONE_IP) / TCP(sport=443, dport=ephem, flags="SA"), ts_req + 0.02))
        # Server download data ACK/PSH -> ephemeral port
        pkts.append(_stamp(Ether(src=GATEWAY_MAC, dst=PHONE_MAC) / IP(src=EXTERNAL_WEB_IP, dst=PHONE_IP) / TCP(sport=443, dport=ephem, flags="PA") / (b"x" * 1200), ts_req + 0.04))

    # A couple of ICMP pings (no ports) and a non-IP Ethernet frame
    pkts.append(_stamp(Ether(src=PHONE_MAC, dst=GATEWAY_MAC) / IP(src=PHONE_IP, dst=GATEWAY_IP) / ICMP(), t + 6.0))
    pkts.append(_stamp(Ether(src=PHONE_MAC, dst="ff:ff:ff:ff:ff:ff", type=0x0806), t + 6.1))
    pkts.append(_stamp(Ether(src=PHONE_MAC, dst="01:80:c2:00:00:00", type=0x88cc), t + 6.2))  # LLDP non-IP

    return pkts


def build_arp_spoof_packets(base_ts: float) -> list[Any]:
    """Simulate legitimate bindings followed by fake ARP replies claiming gateway & phone IPs."""
    pkts: list[Any] = []
    t = base_ts

    # Legitimate baseline
    pkts.append(_stamp(Ether(src=GATEWAY_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=GATEWAY_MAC, psrc=GATEWAY_IP, pdst=PHONE_IP), t))
    pkts.append(_stamp(Ether(src=PHONE_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=PHONE_MAC, psrc=PHONE_IP, pdst=GATEWAY_IP), t + 0.5))

    # Fake ARP replies from ATTACKER_MAC claiming the GATEWAY_IP (burst to test 10s cooldown!)
    for offset in (2.0, 3.0, 4.0):
        pkts.append(
            _stamp(
                Ether(src=ATTACKER_MAC, dst=PHONE_MAC)
                / ARP(op=2, hwsrc=ATTACKER_MAC, psrc=GATEWAY_IP, hwdst=PHONE_MAC, pdst=PHONE_IP),
                t + offset,
            )
        )

    # Another fake ARP reply 12 seconds later (past cooldown -> should trigger a 2nd alert)
    pkts.append(
        _stamp(
            Ether(src=ATTACKER_MAC, dst=PHONE_MAC)
            / ARP(op=2, hwsrc=ATTACKER_MAC, psrc=GATEWAY_IP, hwdst=PHONE_MAC, pdst=PHONE_IP),
            t + 14.5,
        )
    )

    # Fake ARP reply claiming PHONE_IP (IP->MAC change)
    pkts.append(
        _stamp(
            Ether(src=ATTACKER_MAC, dst=GATEWAY_MAC)
            / ARP(op=2, hwsrc=ATTACKER_MAC, psrc=PHONE_IP, hwdst=GATEWAY_MAC, pdst=GATEWAY_IP),
            t + 6.0,
        )
    )
    return pkts


def build_port_scan_packets(base_ts: float) -> list[Any]:
    """Simulate an Nmap-style TCP SYN scan against 25 distinct ports on the gateway."""
    ports = [
        21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
        993, 995, 1723, 3306, 3389, 5432, 5900, 8000, 8080, 8443, 8888, 9090,
    ]
    pkts: list[Any] = []
    for i, port in enumerate(ports):
        pkts.append(
            _stamp(
                Ether(src=ATTACKER_MAC, dst=GATEWAY_MAC)
                / IP(src=ATTACKER_IP, dst=GATEWAY_IP)
                / TCP(sport=40000 + i, dport=port, flags="S"),
                base_ts + i * 0.12,
            )
        )
    return pkts


def generate_all(output_dir: str | Path | None = None) -> dict[str, Path]:
    out = Path(output_dir) if output_dir else RECORDINGS_DIR
    out.mkdir(parents=True, exist_ok=True)
    # Use a timestamp in the past (1 hour ago) so replay tests prove detection uses packet times
    # while sent timestamps use current UTC time!
    base_ts = time.time() - 3600.0

    normal_path = out / "normal_traffic.pcap"
    spoof_path = out / "synthetic_arp_spoof.pcap"
    demo_path = out / "demo_backup.pcap"

    normal_pkts = build_normal_packets(base_ts)
    spoof_pkts = build_arp_spoof_packets(base_ts)
    demo_pkts = sorted(
        normal_pkts
        + build_port_scan_packets(base_ts + 7.0)
        + build_arp_spoof_packets(base_ts + 11.0),
        key=lambda p: float(p.time),
    )

    wrpcap(str(normal_path), normal_pkts)
    wrpcap(str(spoof_path), spoof_pkts)
    wrpcap(str(demo_path), demo_pkts)

    return {
        "normal": normal_path,
        "arp_spoof": spoof_path,
        "demo": demo_path,
    }


if __name__ == "__main__":
    paths = generate_all()
    for name, p in paths.items():
        print(f"Generated {name}: {p}")
