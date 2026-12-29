"""Export .pcap/.pcapng recordings to the common 20-column TRINETRA traffic CSV contract.

Columns (exact requested order):
  timestamp, device_id, source_ip, destination_ip, source_port,
  destination_port, protocol, flow_duration, packets_sent, packets_received,
  bytes_sent, bytes_received, syn_count, ack_count, connection_count,
  unique_destination_ports, unique_destination_ips, failed_connection_count,
  label, attack_type

Compatibility notes (intentional so teammates' current code does NOT break):
- Includes all 14 columns required by Nancy's current preprocessing.py.
- Keeps 0 (not null) for ARP/ICMP source_port & destination_port because Nancy's
  current clean_traffic_data() runs dropna(subset=numeric_columns) and would drop
  all ARP spoofing rows if those ports were null.
- Keeps attack_type="none" for normal rows to match Nancy's test_preprocessing.py.
- Leaves non-observable fields null (empty CSV cell): syn_count/ack_count on non-TCP
  flows, unique_destination_ports when a device sent only ARP/ICMP, and
  failed_connection_count (cannot be observed accurately without estimation in a
  passive/short capture).
"""

from __future__ import annotations

import csv
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .pipeline import extract_packet_info
from .rules import TCP_ACK, TCP_SYN, AlertCooldown, ArpSpoofDetector, PortScanDetector
from .utils import epoch_to_utc_iso, is_valid_unicast_ip, normalize_mac

COMMON_CSV_COLUMNS = [
    "timestamp",
    "device_id",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol",
    "flow_duration",
    "packets_sent",
    "packets_received",
    "bytes_sent",
    "bytes_received",
    "syn_count",
    "ack_count",
    "connection_count",
    "unique_destination_ports",
    "unique_destination_ips",
    "failed_connection_count",
    "label",
    "attack_type",
]

# Backward-compatible alias for existing imports/tests
NANCY_REQUIRED_COLUMNS = COMMON_CSV_COLUMNS


@dataclass
class _FlowRecord:
    first_ts: float
    last_ts: float
    device_id: str
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: int
    destination_port: int
    packets_sent: int = 0
    packets_received: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    syn_count: int = 0
    ack_count: int = 0
    label: str = "normal"
    attack_type: str = "none"


def export_pcap_to_csv(
    pcap_path: str | Path,
    csv_path: str | Path,
    gateway_ip: str = "192.168.137.1",
    gateway_mac: str = "",
) -> int:
    """Parse a .pcap/.pcapng file into the 20-column common traffic flow CSV.

    Automatically labels detected port_scan and arp_spoofing flows.
    Returns the number of flow rows written.
    """
    from scapy.all import PcapReader  # type: ignore

    in_path = Path(pcap_path)
    out_path = Path(csv_path)
    if not in_path.exists():
        raise FileNotFoundError(f"PCAP file not found: {in_path}")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    cooldown = AlertCooldown(10.0)
    port_scan_det = PortScanDetector(port_threshold=20, window_seconds=10.0, cooldown=cooldown)
    arp_spoof_det = ArpSpoofDetector(gateway_ip=gateway_ip, gateway_mac=gateway_mac, cooldown=cooldown)

    flows: dict[tuple[str, ...], _FlowRecord] = {}
    port_scan_pairs: set[tuple[str, str]] = set()  # (src_mac, dst_ip)

    with PcapReader(str(in_path)) as reader:
        for pkt in reader:
            info = extract_packet_info(pkt)
            kind = info["kind"]
            if kind == "non_ip":
                continue

            ts = info["event_ts"]
            pkt_len = int(info["packet_len"])
            src_mac = normalize_mac(info["src_mac"])
            src_ip = str(info.get("src_ip") or "")
            dst_ip = str(info.get("dst_ip") or "")
            if not is_valid_unicast_ip(src_ip) or not is_valid_unicast_ip(dst_ip):
                continue

            tcp_flags = info.get("tcp_flags")
            if kind == "arp":
                alert = arp_spoof_det.process_arp(
                    event_ts=ts,
                    op=info["op"],
                    src_mac=src_mac,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                )
                is_spoof = bool(alert) or arp_spoof_det.last_was_spoof
                protocol = "ARP"
                src_port = 0
                dst_port = 0
            else:
                protocol = str(info["protocol"])
                src_port = int(info["src_port"]) if info["src_port"] is not None else 0
                dst_port = int(info["dst_port"]) if info["dst_port"] is not None else 0
                is_spoof = False
                alert = port_scan_det.process_packet(
                    event_ts=ts,
                    src_mac=src_mac,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    protocol=protocol,
                    src_port=info["src_port"],
                    dst_port=info["dst_port"],
                    tcp_flags=tcp_flags,
                )
                if alert:
                    port_scan_pairs.add((src_mac, dst_ip))

            # Clamp ports safely to 0..65535 for Nancy's current clean_traffic_data()
            src_port = max(0, min(65535, src_port))
            dst_port = max(0, min(65535, dst_port))

            if kind == "arp":
                # Keep ARP flows separated by source MAC AND spoof status so an attacker
                # claiming the gateway/victim IP never merges into the legitimate flow.
                fwd_key: tuple[str, ...] = (protocol, src_mac, src_ip, dst_ip, "spoof" if is_spoof else "ok")
                rev_key: tuple[str, ...] = ()
            else:
                fwd_key = (protocol, src_ip, dst_ip, str(src_port), str(dst_port))
                rev_key = (protocol, dst_ip, src_ip, str(dst_port), str(src_port))

            if fwd_key in flows:
                rec = flows[fwd_key]
                rec.last_ts = max(rec.last_ts, ts)
                rec.packets_sent += 1
                rec.bytes_sent += pkt_len
            elif rev_key and rev_key in flows:
                rec = flows[rev_key]
                rec.last_ts = max(rec.last_ts, ts)
                rec.packets_received += 1
                rec.bytes_received += pkt_len
            else:
                rec = _FlowRecord(
                    first_ts=ts,
                    last_ts=ts,
                    device_id=src_mac,
                    source_ip=src_ip,
                    destination_ip=dst_ip,
                    protocol=protocol,
                    source_port=src_port,
                    destination_port=dst_port,
                    packets_sent=1,
                    bytes_sent=pkt_len,
                )
                flows[fwd_key] = rec

            if protocol == "TCP" and tcp_flags is not None:
                if (tcp_flags & TCP_SYN) and not (tcp_flags & TCP_ACK):
                    rec.syn_count += 1
                if tcp_flags & TCP_ACK:
                    rec.ack_count += 1

            if is_spoof:
                rec.label = "attack"
                rec.attack_type = "arp_spoofing"

    # Retroactively label all flows belonging to a detected port scan pair
    for rec in flows.values():
        if rec.protocol in ("TCP", "UDP") and (rec.device_id, rec.destination_ip) in port_scan_pairs:
            rec.label = "attack"
            rec.attack_type = "port_scan"

    # Compute exact per-device behavioral features strictly from observed flows in this capture
    connection_counts: Counter[str] = Counter()
    dst_ports_by_device: dict[str, set[int]] = defaultdict(set)
    dst_ips_by_device: dict[str, set[str]] = defaultdict(set)
    for rec in flows.values():
        connection_counts[rec.device_id] += 1
        dst_ips_by_device[rec.device_id].add(rec.destination_ip)
        if rec.protocol in ("TCP", "UDP"):
            dst_ports_by_device[rec.device_id].add(rec.destination_port)

    rows: list[dict[str, Any]] = []
    for rec in sorted(flows.values(), key=lambda r: r.first_ts):
        is_tcp = rec.protocol == "TCP"
        dev_ports = dst_ports_by_device.get(rec.device_id)
        rows.append(
            {
                "timestamp": epoch_to_utc_iso(rec.first_ts),
                "device_id": rec.device_id,
                "source_ip": rec.source_ip,
                "destination_ip": rec.destination_ip,
                "source_port": rec.source_port,
                "destination_port": rec.destination_port,
                "protocol": rec.protocol,
                "flow_duration": round(max(0.0, rec.last_ts - rec.first_ts), 4),
                "packets_sent": rec.packets_sent,
                "packets_received": rec.packets_received,
                "bytes_sent": rec.bytes_sent,
                "bytes_received": rec.bytes_received,
                "syn_count": rec.syn_count if is_tcp else "",
                "ack_count": rec.ack_count if is_tcp else "",
                "connection_count": connection_counts[rec.device_id],
                "unique_destination_ports": len(dev_ports) if dev_ports else "",
                "unique_destination_ips": len(dst_ips_by_device[rec.device_id]),
                "failed_connection_count": "",  # left null: not strictly observable without estimation
                "label": rec.label,
                "attack_type": rec.attack_type,
            }
        )

    with out_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COMMON_CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    return len(rows)
