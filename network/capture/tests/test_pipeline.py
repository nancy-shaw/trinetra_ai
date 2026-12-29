"""Unit tests for CapturePipeline edge cases: trusted devices, API traffic filter, non-IP, wrong iface."""

from datetime import datetime, timezone

import pytest
from scapy.all import ARP, ICMP, IP, TCP, Ether  # type: ignore

from capture.api_client import ApiClient
from capture.config import Config, Thresholds, TrustedDevice, resolve_interface
from capture.pipeline import CapturePipeline


class _RecordingClient(ApiClient):
    def __init__(self) -> None:
        super().__init__("http://localhost:8000")
        self.devices: list[dict] = []
        self.traffic: list[dict] = []
        self.alerts: list[dict] = []

    def send_device(self, device):
        self.devices.append(device)
        return True

    def send_traffic(self, rows):
        self.traffic.extend(rows)
        return True

    def send_alert(self, alert):
        self.alerts.append(alert)
        return True

    def flush_buffer(self, force: bool = False) -> int:
        return 0


def test_trusted_device_still_triggers_arp_spoofing_alert():
    cfg = Config(
        gateway_ip="192.168.137.1",
        gateway_mac="3c:22:fb:00:00:01",
        trusted_devices=[TrustedDevice(mac="a4:83:e7:11:22:33", name="Tushita Phone")],
        api_url="http://localhost:8000",
    )
    client = _RecordingClient()
    pipe = CapturePipeline(config=cfg, api_client=client)

    # Trusted device tries to claim gateway IP -> MUST still alert!
    spoof = Ether(src="a4:83:e7:11:22:33", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2, hwsrc="a4:83:e7:11:22:33", psrc="192.168.137.1", pdst="192.168.137.10"
    )
    spoof.time = 1000.0
    pipe.process_packet(spoof)

    assert len(client.alerts) == 1
    assert client.alerts[0]["type"] == "arp_spoofing"
    assert client.alerts[0]["severity"] == "high"
    assert client.alerts[0]["device_mac"] == "a4:83:e7:11:22:33"


def test_own_api_traffic_is_ignored():
    cfg = Config(api_url="http://127.0.0.1:8000")
    client = _RecordingClient()
    pipe = CapturePipeline(config=cfg, api_client=client)

    pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:01") / IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=54321, dport=8000, flags="S")
    pkt.time = 1000.0
    pipe.process_packet(pkt)
    pipe.flush()

    assert pipe.metrics["packets_ignored_api"] == 1
    assert client.traffic == []
    assert client.alerts == []


def test_non_ip_and_missing_port_packets_handled_gracefully():
    cfg = Config(api_url="http://localhost:8000")
    client = _RecordingClient()
    pipe = CapturePipeline(config=cfg, api_client=client)

    # Non-IP LLDP frame
    lldp = Ether(src="a4:83:e7:11:22:33", dst="01:80:c2:00:00:00", type=0x88cc)
    lldp.time = 100.0
    pipe.process_packet(lldp)

    # ICMP (IP packet without ports)
    icmp = Ether(src="a4:83:e7:11:22:33", dst="3c:22:fb:00:00:01") / IP(src="192.168.137.10", dst="192.168.137.1") / ICMP()
    icmp.time = 101.0
    pipe.process_packet(icmp)
    pipe.flush()

    assert pipe.metrics["packets_non_ip"] == 1
    assert any(r["protocol"] == "ICMP" and r["dst_port"] is None for r in client.traffic)
    assert client.alerts == []


def test_replay_detects_with_packet_times_and_sends_current_utc_timestamp():
    cfg = Config(
        gateway_ip="192.168.137.1",
        gateway_mac="3c:22:fb:00:00:01",
        thresholds=Thresholds(port_scan_ports=20, port_scan_window_seconds=10.0, alert_cooldown_seconds=10.0),
        api_url="http://localhost:8000",
    )
    client = _RecordingClient()
    pipe = CapturePipeline(config=cfg, api_client=client, replay_mode=True)

    # Packet timestamps from year 2020
    old_ts = 1577836800.0
    for i in range(20):
        pkt = Ether(src="08:00:27:aa:bb:cc", dst="3c:22:fb:00:00:01") / IP(src="192.168.137.25", dst="192.168.137.1") / TCP(sport=40000 + i, dport=100 + i, flags="S")
        pkt.time = old_ts + i * 0.1
        pipe.process_packet(pkt)

    assert len(client.alerts) == 1
    sent_ts_str = client.alerts[0]["timestamp"]
    assert sent_ts_str.endswith("Z")
    sent_dt = datetime.fromisoformat(sent_ts_str.replace("Z", "+00:00"))
    now_dt = datetime.now(timezone.utc)
    assert abs((now_dt - sent_dt).total_seconds()) < 10.0


def test_wrong_interface_raises_clear_error():
    with pytest.raises(ValueError) as exc_info:
        resolve_interface("nonexistent_wifi99")
    msg = str(exc_info.value)
    assert "nonexistent_wifi99" in msg
    assert "Available interfaces:" in msg
