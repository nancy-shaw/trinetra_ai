"""Tests for TRINETRA backend adapter (feature/dashboard-api /api/ingest/* contract)."""

import threading
import time
from pathlib import Path

import requests
import uvicorn

from capture.config import Config
from capture.generate_pcaps import GATEWAY_IP, GATEWAY_MAC, generate_all
from capture.mock_api import create_app
from capture.pipeline import CapturePipeline
from capture.trinetra_adapter import translate_alert, translate_device


def test_translate_device_and_alert_match_trinetra_schema():
    dev_gw = translate_device({"ip": "192.168.137.1", "mac": "3C-22-FB-00-00-01", "vendor": "Apple"}, gateway_ip="192.168.137.1")
    assert dev_gw == {
        "ip_address": "192.168.137.1",
        "mac_address": "3c:22:fb:00:00:01",
        "hostname": "gateway",
        "device_type": "gateway",
    }

    dev_ext = translate_device({"ip": "93.184.216.34", "mac": None, "vendor": "unknown"})
    assert "mac_address" not in dev_ext
    assert dev_ext["ip_address"] == "93.184.216.34"

    alert_ps = translate_alert(
        {
            "timestamp": "2026-12-28T13:55:10Z",
            "device_mac": "08:00:27:aa:bb:cc",
            "type": "port_scan",
            "severity": "medium",
            "target_ip": "192.168.137.1",
            "evidence": "probed 20 ports",
            "mitre_id": "T1046",
        },
        offending_ip="192.168.137.25",
    )
    assert alert_ps["external_id"].startswith("net-")
    assert alert_ps["device_ip"] == "192.168.137.25"
    assert alert_ps["category"] == "Port Scan"
    assert alert_ps["severity"] == "medium"
    assert alert_ps["detection_source"] == "network-data"
    assert alert_ps["mitre_technique"] == "T1046"
    assert 0.0 <= alert_ps["threat_score"] <= 1.0

    alert_arp = translate_alert(
        {
            "timestamp": "2026-12-28T13:55:14Z",
            "device_mac": "08:00:27:aa:bb:cc",
            "type": "arp_spoofing",
            "severity": "high",
            "target_ip": "192.168.137.1",
            "evidence": "claimed gateway IP",
            "mitre_id": "T1557.002",
        },
        offending_ip="192.168.137.25",
    )
    assert alert_arp["category"] == "ARP Spoofing"
    assert alert_arp["severity"] == "high"
    assert alert_arp["mitre_technique"] == "T1557.002"
    assert alert_arp["threat_score"] == 0.9


def test_trinetra_replay_against_mock_ingest_endpoints(tmp_path: Path):
    port = 18771
    app = create_app()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(50):
            try:
                if requests.get(f"{base_url}/api/health", timeout=0.5).status_code == 200:
                    break
            except requests.RequestException:
                time.sleep(0.1)

        paths = generate_all(output_dir=tmp_path)
        cfg = Config(gateway_ip=GATEWAY_IP, gateway_mac=GATEWAY_MAC, api_url=base_url, api_mode="trinetra")
        pipe = CapturePipeline(config=cfg, replay_mode=True)
        summary = pipe.replay_pcap(paths["demo"])
        pipe.api_client.close()

        assert summary["buffered"] == 0
        assert summary["api_stats"]["failed_requests"] == 0

        devices = requests.get(f"{base_url}/api/devices", timeout=2).json()
        alerts = requests.get(f"{base_url}/api/alerts", timeout=2).json()
        assert len(devices) >= 3
        categories = {a["category"] for a in alerts}
        assert "Port Scan" in categories
        assert "ARP Spoofing" in categories
        # Offending device for both attacks in demo_backup.pcap is 192.168.137.25 (NOT the victim gateway!)
        assert all(a["device_ip"] == "192.168.137.25" for a in alerts)
        assert all(a["detection_source"] == "network-data" for a in alerts)
        assert all(a["external_id"].startswith("net-") for a in alerts)
    finally:
        server.should_exit = True
        thread.join(timeout=3)


def test_trinetra_filters_broadcast_and_external_ips_in_live_mode():
    from capture.trinetra_adapter import TrinetraApiClient

    client = TrinetraApiClient(
        base_url="http://127.0.0.1:8000",
        gateway_ip="192.168.137.1",
        subnet="192.168.137.0/24",
        local_subnet_only=True,
    )
    assert client._is_ignored_node_ip("255.255.255.255") is True
    assert client._is_ignored_node_ip("192.168.137.255") is True
    assert client._is_ignored_node_ip("224.0.0.251") is True
    assert client._is_ignored_node_ip("142.251.221.99") is True
    assert client._is_ignored_node_ip("192.168.137.134") is False
    assert client._is_ignored_node_ip("192.168.137.1") is False
