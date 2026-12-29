"""Shared packet-processing pipeline used by BOTH live capture and .pcap replay.

Responsibilities:
- Extract metadata safely (handles non-IP packets, IPv6, ARP, ICMP, missing ports).
- Ignore our own backend API traffic and active discovery scan probes.
- Run port_scan and arp_spoofing detectors using packet timestamps (event_ts).
- Emit current UTC ISO 8601 timestamps to the API in BOTH live and replay modes.
- Maintain 5-second traffic summaries and device registry updates.
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any

from .aggregator import TrafficAggregator
from .api_client import ApiClient
from .config import Config
from .discovery import ArpScanner, DeviceRegistry
from .rules import AlertCooldown, ArpSpoofDetector, PortScanDetector
from .trinetra_adapter import TrinetraApiClient
from .utils import is_special_mac, is_valid_unicast_ip, normalize_mac, utc_now_iso

logger = logging.getLogger("capture.pipeline")


def extract_packet_info(pkt: Any) -> dict[str, Any]:
    """Safely parse a Scapy packet into metadata only (never reads message payloads)."""
    from scapy.all import ARP, ICMP, IP, IPv6, TCP, UDP, Ether  # type: ignore

    event_ts = float(getattr(pkt, "time", time.time()))
    packet_len = len(pkt) if pkt is not None else 0

    src_mac = "00:00:00:00:00:00"
    if pkt.haslayer(Ether):
        src_mac = normalize_mac(pkt[Ether].src)

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return {
            "kind": "arp",
            "event_ts": event_ts,
            "packet_len": packet_len,
            "src_mac": normalize_mac(getattr(arp, "hwsrc", src_mac)),
            "src_ip": str(getattr(arp, "psrc", "")),
            "dst_ip": str(getattr(arp, "pdst", "")),
            "op": int(getattr(arp, "op", 0)),
        }

    src_ip = None
    dst_ip = None
    protocol = "OTHER"
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        proto_num = int(getattr(ip_layer, "proto", 0))
        protocol = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto_num, f"IP_{proto_num}")
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src_ip = str(ip6.src)
        dst_ip = str(ip6.dst)
        protocol = "IPv6"
    else:
        return {
            "kind": "non_ip",
            "event_ts": event_ts,
            "packet_len": packet_len,
            "src_mac": src_mac,
        }

    src_port = None
    dst_port = None
    tcp_flags = None

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        protocol = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = int(tcp.flags)
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        protocol = "UDP"
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
    elif pkt.haslayer(ICMP):
        protocol = "ICMP"

    return {
        "kind": "ip",
        "event_ts": event_ts,
        "packet_len": packet_len,
        "src_mac": src_mac,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "src_port": src_port,
        "dst_port": dst_port,
        "tcp_flags": tcp_flags,
    }


class CapturePipeline:
    """Unified packet pipeline for both live sniffing and offline .pcap replay."""

    def __init__(
        self,
        config: Config,
        api_client: ApiClient | None = None,
        replay_mode: bool = False,
        scanner: ArpScanner | None = None,
    ) -> None:
        self.config = config
        self.replay_mode = replay_mode
        if api_client is not None:
            self.api_client = api_client
        elif config.api_mode == "trinetra":
            self.api_client = TrinetraApiClient(
                base_url=config.api_url,
                gateway_ip=config.gateway_ip,
                subnet=config.subnet,
                local_subnet_only=not replay_mode,
                buffer_size=config.thresholds.api_buffer_size,
                timeout_seconds=config.thresholds.api_timeout_seconds,
                retry_interval_seconds=config.thresholds.api_retry_interval_seconds,
            )
        else:
            self.api_client = ApiClient(
                base_url=config.api_url,
                buffer_size=config.thresholds.api_buffer_size,
                timeout_seconds=config.thresholds.api_timeout_seconds,
                retry_interval_seconds=config.thresholds.api_retry_interval_seconds,
            )
        self.scanner = scanner
        self.registry = DeviceRegistry(trusted_macs=config.trusted_mac_set)
        self.cooldown = AlertCooldown(config.thresholds.alert_cooldown_seconds)
        self.port_scan_detector = PortScanDetector(
            port_threshold=config.thresholds.port_scan_ports,
            window_seconds=config.thresholds.port_scan_window_seconds,
            cooldown=self.cooldown,
        )
        self.arp_spoof_detector = ArpSpoofDetector(
            gateway_ip=config.gateway_ip,
            gateway_mac=config.gateway_mac,
            cooldown=self.cooldown,
        )
        self.aggregator = TrafficAggregator(window_seconds=config.thresholds.traffic_window_seconds)
        self._api_hosts, self._api_port = config.api_host_and_port
        self.metrics = {
            "packets_seen": 0,
            "packets_ignored_api": 0,
            "packets_ignored_scan": 0,
            "packets_non_ip": 0,
            "alerts_emitted": 0,
            "traffic_rows_emitted": 0,
            "devices_emitted": 0,
        }
        self._emitted_alerts: list[dict[str, Any]] = []
        self._last_device_send: dict[str, float] = {}

    def _is_own_api_traffic(self, info: dict[str, Any]) -> bool:
        if info.get("kind") != "ip":
            return False
        src_port = info.get("src_port")
        dst_port = info.get("dst_port")
        if src_port != self._api_port and dst_port != self._api_port:
            return False
        src_ip = (info.get("src_ip") or "").lower()
        dst_ip = (info.get("dst_ip") or "").lower()
        return src_ip in self._api_hosts or dst_ip in self._api_hosts

    def _is_own_discovery_scan(self, info: dict[str, Any]) -> bool:
        if not self.scanner or info.get("kind") != "arp":
            return False
        # Ignore our own ARP who-has probes while scanning
        if info.get("op") == 1 and info.get("src_ip") != info.get("dst_ip"):
            if self.scanner.scanning.is_set():
                return True
            if self.scanner.own_scan_mac and info.get("src_mac") == self.scanner.own_scan_mac:
                return True
        return False

    def _emit_device(self, device: dict[str, Any], event_ts: float) -> None:
        mac = device["mac"]
        prev_ts = self._last_device_send.get(mac)
        # Send immediately on first sighting or every 15s (to update last_seen without spamming API)
        if prev_ts is not None and (event_ts - prev_ts) < 15.0:
            return
        self._last_device_send[mac] = event_ts
        self.metrics["devices_emitted"] += 1
        self.api_client.send_device(device)

    def _emit_alert(self, alert: dict[str, Any], offending_ip: str | None = None) -> None:
        # Always send current UTC timestamp (both live and replay contract requirement)
        alert["timestamp"] = utc_now_iso()
        self.metrics["alerts_emitted"] += 1
        self._emitted_alerts.append(alert)
        logger.warning(
            "ALERT [%s/%s] %s -> %s | %s",
            alert["severity"].upper(),
            alert["mitre_id"],
            alert["type"],
            alert["target_ip"],
            alert["evidence"],
        )
        if isinstance(self.api_client, TrinetraApiClient) and offending_ip:
            self.api_client.send_alert({**alert, "device_ip": offending_ip})
        else:
            self.api_client.send_alert(alert)

    def _emit_traffic_rows(self, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        send_ts = utc_now_iso()
        for row in rows:
            row["timestamp"] = send_ts
        self.metrics["traffic_rows_emitted"] += len(rows)
        self.api_client.send_traffic(rows)

    def process_packet(self, pkt: Any) -> list[dict[str, Any]]:
        """Process a single Scapy packet through filtering, rules, discovery, and aggregation."""
        info = extract_packet_info(pkt)
        self.metrics["packets_seen"] += 1

        if self._is_own_api_traffic(info):
            self.metrics["packets_ignored_api"] += 1
            return []
        if self._is_own_discovery_scan(info):
            self.metrics["packets_ignored_scan"] += 1
            return []

        alerts: list[dict[str, Any]] = []
        event_ts = info["event_ts"]
        kind = info["kind"]

        if kind == "non_ip":
            self.metrics["packets_non_ip"] += 1
            return alerts

        if kind == "arp":
            # Run ARP spoofing check FIRST (never skip even for trusted devices)
            alert = self.arp_spoof_detector.process_arp(
                event_ts=event_ts,
                op=info["op"],
                src_mac=info["src_mac"],
                src_ip=info["src_ip"],
                dst_ip=info["dst_ip"],
                send_timestamp=utc_now_iso(),
            )
            if alert:
                self._emit_alert(alert)
                alerts.append(alert)
            elif not self.arp_spoof_detector.last_was_spoof:
                # Register legitimate ARP replies / IP updates (handles DHCP changes)
                if info["op"] == 2 and is_valid_unicast_ip(info["src_ip"]) and not is_special_mac(info["src_mac"]):
                    dev, changed = self.registry.upsert(info["src_mac"], info["src_ip"], seen_at=utc_now_iso())
                    if dev and changed:
                        self._last_device_send.pop(dev["mac"], None)
                    if dev:
                        self._emit_device(dev, event_ts)

            # Record ARP packet summary with dst_port=None
            if is_valid_unicast_ip(info["src_ip"]) and info["dst_ip"]:
                flushed = self.aggregator.add_packet(
                    event_ts=event_ts,
                    src_mac=info["src_mac"],
                    src_ip=info["src_ip"],
                    dst_ip=info["dst_ip"],
                    dst_port=None,
                    protocol="ARP",
                    packet_len=info["packet_len"],
                    tcp_flags=None,
                )
                self._emit_traffic_rows(flushed)
            return alerts

        # IP / IPv6 packet
        src_ip = info["src_ip"]
        dst_ip = info["dst_ip"]
        src_mac = info["src_mac"]
        protocol = info["protocol"]
        src_port = info["src_port"]
        dst_port = info["dst_port"]
        tcp_flags = info["tcp_flags"]

        # Track device sightings on the local subnet for IPv4 traffic
        if is_valid_unicast_ip(src_ip) and not is_special_mac(src_mac):
            dev, _ = self.registry.upsert(src_mac, src_ip, seen_at=utc_now_iso())
            if dev:
                self._emit_device(dev, event_ts)

        # Port scan check (uses event_ts for accurate 10s window in both live and replay modes)
        alert = self.port_scan_detector.process_packet(
            event_ts=event_ts,
            src_mac=src_mac,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            src_port=src_port,
            dst_port=dst_port,
            tcp_flags=tcp_flags,
            send_timestamp=utc_now_iso(),
        )
        if alert:
            self._emit_alert(alert, offending_ip=src_ip)
            alerts.append(alert)

        # Aggregate into 5-second traffic summaries (no payload contents!)
        flushed = self.aggregator.add_packet(
            event_ts=event_ts,
            src_mac=src_mac,
            src_ip=src_ip,
            dst_ip=dst_ip,
            dst_port=dst_port,
            protocol=protocol,
            packet_len=info["packet_len"],
            tcp_flags=tcp_flags,
        )
        self._emit_traffic_rows(flushed)
        return alerts

    def flush(self) -> None:
        """Flush remaining traffic summaries and retry any buffered API requests."""
        rows = self.aggregator.flush(send_timestamp=utc_now_iso())
        self._emit_traffic_rows(rows)
        self.api_client.flush_buffer(force=True)

    def replay_pcap(self, pcap_path: str | Path) -> dict[str, Any]:
        """Replay a .pcap/.pcapng file through the exact same pipeline.

        Uses packet timestamps for detection windows/cooldowns, and sends
        current UTC ISO 8601 timestamps to the backend API.
        """
        from scapy.all import PcapReader  # type: ignore

        path = Path(pcap_path)
        if not path.exists():
            raise FileNotFoundError(f"PCAP file not found: {path}")

        logger.info("Replaying %s through NIDS pipeline -> %s", path, self.config.api_url)
        with PcapReader(str(path)) as reader:
            for pkt in reader:
                self.process_packet(pkt)

        self.flush()
        logger.info(
            "Replay complete: %d packets, %d traffic rows, %d alerts, %d buffered",
            self.metrics["packets_seen"],
            self.metrics["traffic_rows_emitted"],
            self.metrics["alerts_emitted"],
            self.api_client.buffered_count,
        )
        return {
            "metrics": dict(self.metrics),
            "alerts": list(self._emitted_alerts),
            "devices": self.registry.all_devices(),
            "buffered": self.api_client.buffered_count,
            "api_stats": dict(self.api_client.stats),
        }

    def run_live(self, interface: str, stop_event: threading.Event | None = None) -> None:
        """Capture live packets on `interface`, run periodic ARP discovery, and optionally save backup .pcap."""
        from scapy.all import PcapWriter, sniff  # type: ignore

        stop = stop_event or threading.Event()
        backup_writer = None
        if self.config.live_backup_pcap:
            backup_path = Path(self.config.live_backup_pcap)
            if not backup_path.is_absolute():
                backup_path = Path(__file__).parent / backup_path
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            backup_writer = PcapWriter(str(backup_path), append=True, sync=True)
            logger.info("Saving live backup recording to %s", backup_path)

        # Start periodic ARP discovery thread if scanner is attached
        scan_thread = None
        if self.scanner is not None:
            def _scan_loop() -> None:
                while not stop.is_set():
                    try:
                        devs = self.scanner.scan_once()  # type: ignore[union-attr]
                        logger.info("ARP discovery found %d device(s) on %s", len(devs), self.config.subnet)
                    except PermissionError as exc:
                        logger.error("%s", exc)
                        break
                    except Exception as exc:
                        logger.warning("Discovery scan error: %s", exc)

                    interval = self.config.thresholds.scan_interval_seconds
                    if interval <= 0:
                        break
                    stop.wait(interval)

            scan_thread = threading.Thread(target=_scan_loop, daemon=True, name="arp-discovery")
            scan_thread.start()

        # Periodic traffic window flusher so even quiet networks push summaries every 5s
        def _flush_loop() -> None:
            while not stop.wait(self.config.thresholds.traffic_window_seconds):
                try:
                    self.flush()
                except Exception as exc:
                    logger.warning("Flush error: %s", exc)

        flush_thread = threading.Thread(target=_flush_loop, daemon=True, name="traffic-flush")
        flush_thread.start()

        def _handle(pkt: Any) -> None:
            try:
                if backup_writer is not None:
                    backup_writer.write(pkt)
                self.process_packet(pkt)
            except Exception as exc:
                logger.warning("Packet processing error (continuing): %s", exc)

        logger.info("Starting live capture on interface '%s' -> API %s", interface, self.config.api_url)
        try:
            sniff(
                iface=interface,
                prn=_handle,
                store=False,
                stop_filter=lambda _: stop.is_set(),
            )
        except PermissionError as exc:
            raise PermissionError(
                "Live packet capture requires administrator/root privileges.\n"
                "  Linux/macOS: sudo python3 -m capture live\n"
                "  Windows:     Run PowerShell/CMD as Administrator, then python -m capture live"
            ) from exc
        except KeyboardInterrupt:
            logger.info("Stopping live capture (Ctrl+C).")
        finally:
            stop.set()
            self.flush()
            if backup_writer is not None:
                backup_writer.close()
            if scan_thread is not None:
                scan_thread.join(timeout=2)
            flush_thread.join(timeout=2)
