"""Detection rules for port scanning and ARP spoofing.

Rules implemented (exact contract):
1. port_scan (severity="medium", mitre_id="T1046"):
   One source probes >= port_scan_ports (default 20) distinct destination ports
   on one target IP within port_scan_window_seconds (default 10s).
   Normal browsing/downloads are protected from false positives by ignoring
   established TCP reply traffic (ACK/PSH/SYN+ACK/RST) and well-known UDP
   service responses returning to ephemeral high ports.

2. arp_spoofing (severity="high", mitre_id="T1557.002"):
   Triggers when an IP's MAC changes OR another device claims the gateway IP.
   IMPORTANT: Being listed in trusted_devices NEVER disables spoofing checks.

Deduplication:
   The same alert key (type, device_mac, target_ip) is suppressed for
   alert_cooldown_seconds (default 10s) using event time (works identically
   in live mode and fast offline replay).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .utils import epoch_to_utc_iso, is_special_mac, is_valid_unicast_ip, normalize_mac, utc_now_iso

# TCP flag bitmasks
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20

# Well-known UDP service ports whose replies to ephemeral ports shouldn't look like scans
COMMON_UDP_REPLY_PORTS = frozenset({53, 67, 68, 123, 137, 138, 161, 443, 1900, 5353})


@dataclass
class AlertCooldown:
    """Suppresses identical (type, device_mac, target_ip) alerts within cooldown_seconds."""

    cooldown_seconds: float = 10.0

    def __post_init__(self) -> None:
        self._last_sent: dict[tuple[str, str, str], float] = {}

    def allow(self, alert_type: str, device_mac: str, target_ip: str, event_ts: float) -> bool:
        key = (alert_type, normalize_mac(device_mac), target_ip)
        prev = self._last_sent.get(key)
        if prev is not None and (event_ts - prev) < self.cooldown_seconds:
            return False
        self._last_sent[key] = event_ts
        return True


def _is_tcp_probe(tcp_flags: int | None) -> bool:
    """Return True if TCP packet looks like a connection attempt or stealth scan probe."""
    if tcp_flags is None:
        return False
    # Standard SYN scan / TCP connect initiation (SYN set, ACK not set)
    if (tcp_flags & TCP_SYN) and not (tcp_flags & TCP_ACK):
        return True
    # NULL scan (no flags)
    if tcp_flags == 0:
        return True
    # FIN scan (FIN only)
    if tcp_flags == TCP_FIN:
        return True
    # Xmas scan (FIN + PSH + URG)
    if (tcp_flags & (TCP_FIN | TCP_PSH | TCP_URG)) == (TCP_FIN | TCP_PSH | TCP_URG):
        return True
    return False


def _is_udp_probe(src_port: int | None, dst_port: int | None) -> bool:
    """Return True unless UDP packet looks like a normal server reply to an ephemeral port."""
    if dst_port is None:
        return False
    if src_port is not None and src_port in COMMON_UDP_REPLY_PORTS and dst_port >= 1024:
        return False
    if src_port is not None and src_port < 1024 and dst_port >= 32768:
        return False
    return True


def _format_alert(
    alert_type: str,
    severity: str,
    mitre_id: str,
    device_mac: str,
    target_ip: str,
    evidence: str,
    send_ts: str,
) -> dict[str, Any]:
    return {
        "timestamp": send_ts,
        "device_mac": normalize_mac(device_mac),
        "type": alert_type,
        "severity": severity,
        "target_ip": target_ip,
        "evidence": evidence,
        "mitre_id": mitre_id,
    }


class PortScanDetector:
    """Detects horizontal/vertical port scanning of one target by one source."""

    def __init__(
        self,
        port_threshold: int = 20,
        window_seconds: float = 10.0,
        cooldown: AlertCooldown | None = None,
    ) -> None:
        self.port_threshold = port_threshold
        self.window_seconds = window_seconds
        self.cooldown = cooldown or AlertCooldown(10.0)
        # Key: (src_mac, dst_ip) -> {dst_port: most_recent_event_ts}
        self._ports_by_pair: dict[tuple[str, str], dict[int, float]] = {}

    def process_packet(
        self,
        event_ts: float,
        src_mac: str,
        src_ip: str | None,
        dst_ip: str | None,
        protocol: str,
        src_port: int | None,
        dst_port: int | None,
        tcp_flags: int | None = None,
        send_timestamp: str | None = None,
    ) -> dict[str, Any] | None:
        if not src_ip or not dst_ip or dst_port is None:
            return None
        if protocol == "TCP":
            if not _is_tcp_probe(tcp_flags):
                return None
        elif protocol == "UDP":
            if not _is_udp_probe(src_port, dst_port):
                return None
        else:
            return None

        norm_mac = normalize_mac(src_mac)
        key = (norm_mac, dst_ip)
        bucket = self._ports_by_pair.setdefault(key, {})

        # Evict ports outside the sliding window
        cutoff = event_ts - self.window_seconds
        stale = [p for p, ts in bucket.items() if ts < cutoff]
        for p in stale:
            del bucket[p]

        bucket[int(dst_port)] = event_ts
        distinct_count = len(bucket)

        if distinct_count >= self.port_threshold:
            if self.cooldown.allow("port_scan", norm_mac, dst_ip, event_ts):
                sample_ports = sorted(bucket.keys())[:6]
                sample_str = ", ".join(str(p) for p in sample_ports)
                evidence = (
                    f"Device {norm_mac} ({src_ip}) probed {distinct_count} distinct ports "
                    f"on {dst_ip} within {int(self.window_seconds)} seconds "
                    f"(sample ports: {sample_str})."
                )
                return _format_alert(
                    alert_type="port_scan",
                    severity="medium",
                    mitre_id="T1046",
                    device_mac=norm_mac,
                    target_ip=dst_ip,
                    evidence=evidence,
                    send_ts=send_timestamp or utc_now_iso(),
                )
        return None


class ArpSpoofDetector:
    """Detects ARP spoofing (IP->MAC change or unauthorized claim of gateway IP).

    Note: trusted_devices is intentionally NOT accepted as an exemption here.
    Even a trusted device claiming another IP or the gateway IP MUST raise an alert.
    """

    def __init__(
        self,
        gateway_ip: str = "",
        gateway_mac: str = "",
        cooldown: AlertCooldown | None = None,
    ) -> None:
        self.gateway_ip = gateway_ip.strip()
        self.gateway_mac = normalize_mac(gateway_mac) if gateway_mac.strip() else ""
        self.cooldown = cooldown or AlertCooldown(10.0)
        self.ip_to_mac: dict[str, str] = {}
        self.last_was_spoof: bool = False
        if self.gateway_ip and self.gateway_mac and not is_special_mac(self.gateway_mac):
            self.ip_to_mac[self.gateway_ip] = self.gateway_mac

    def seed_binding(self, ip: str, mac: str) -> None:
        """Seed a known legitimate IP->MAC binding (e.g., from initial config)."""
        norm_mac = normalize_mac(mac)
        if is_valid_unicast_ip(ip) and not is_special_mac(norm_mac):
            self.ip_to_mac[ip] = norm_mac
            if ip == self.gateway_ip and not self.gateway_mac:
                self.gateway_mac = norm_mac

    def process_arp(
        self,
        event_ts: float,
        op: int,
        src_mac: str,
        src_ip: str | None,
        dst_ip: str | None = None,
        send_timestamp: str | None = None,
    ) -> dict[str, Any] | None:
        self.last_was_spoof = False
        # Check ARP replies (op=2 "is-at") and gratuitous ARP requests (op=1 where psrc==pdst)
        is_reply = op == 2
        is_gratuitous = op == 1 and bool(src_ip) and src_ip == dst_ip
        if not (is_reply or is_gratuitous):
            return None

        norm_mac = normalize_mac(src_mac)
        if is_special_mac(norm_mac) or not is_valid_unicast_ip(src_ip):
            return None
        assert src_ip is not None

        # Rule 2a: Unauthorized claim of the gateway IP
        if self.gateway_ip and src_ip == self.gateway_ip:
            if not self.gateway_mac:
                self.gateway_mac = norm_mac
                self.ip_to_mac[src_ip] = norm_mac
                return None
            if norm_mac != self.gateway_mac:
                self.last_was_spoof = True
                if self.cooldown.allow("arp_spoofing", norm_mac, src_ip, event_ts):
                    evidence = (
                        f"Device {norm_mac} claimed gateway IP {src_ip}, "
                        f"which belongs to {self.gateway_mac}."
                    )
                    return _format_alert(
                        alert_type="arp_spoofing",
                        severity="high",
                        mitre_id="T1557.002",
                        device_mac=norm_mac,
                        target_ip=src_ip,
                        evidence=evidence,
                        send_ts=send_timestamp or epoch_to_utc_iso(event_ts),
                    )
                return None

        # Rule 2b: Existing IP's MAC changed to a different device
        existing_mac = self.ip_to_mac.get(src_ip)
        if existing_mac is None:
            self.ip_to_mac[src_ip] = norm_mac
            return None

        if norm_mac != existing_mac:
            self.last_was_spoof = True
            if self.cooldown.allow("arp_spoofing", norm_mac, src_ip, event_ts):
                evidence = (
                    f"Device {norm_mac} claimed IP {src_ip}, "
                    f"which was previously bound to {existing_mac}."
                )
                return _format_alert(
                    alert_type="arp_spoofing",
                    severity="high",
                    mitre_id="T1557.002",
                    device_mac=norm_mac,
                    target_ip=src_ip,
                    evidence=evidence,
                    send_ts=send_timestamp or epoch_to_utc_iso(event_ts),
                )
        return None
