"""End-to-end integration tests: synthetic PCAPs replayed against the FastAPI mock backend."""

import threading
import time
from pathlib import Path

import requests
import uvicorn

from capture.config import Config
from capture.generate_pcaps import GATEWAY_IP, GATEWAY_MAC, generate_all
from capture.mock_api import create_app
from capture.pipeline import CapturePipeline


def _start_mock_server(port: int):
    app = create_app()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    for _ in range(50):
        try:
            r = requests.get(f"http://127.0.0.1:{port}/health", timeout=0.5)
            if r.status_code == 200:
                return server, thread
        except requests.RequestException:
            time.sleep(0.1)
    raise RuntimeError("Mock API server did not start in time")


def test_replay_normal_and_attacks_end_to_end(tmp_path: Path):
    port = 18765
    server, thread = _start_mock_server(port)
    base_url = f"http://127.0.0.1:{port}"
    try:
        paths = generate_all(output_dir=tmp_path)
        cfg = Config(gateway_ip=GATEWAY_IP, gateway_mac=GATEWAY_MAC, api_url=base_url, api_mode="legacy")

        # 1. Normal browsing & downloads -> ZERO alerts
        pipe_normal = CapturePipeline(config=cfg, replay_mode=True)
        pipe_normal.replay_pcap(paths["normal"])
        pipe_normal.api_client.close()

        alerts_normal = requests.get(f"{base_url}/alerts", timeout=2).json()
        assert alerts_normal == [], f"Expected 0 alerts on normal traffic, got: {alerts_normal}"
        traffic_normal = requests.get(f"{base_url}/traffic", timeout=2).json()
        assert len(traffic_normal) > 0

        # 2. Reset & replay synthetic ARP spoofing PCAP -> HIGH T1557.002 alerts with server id
        requests.post(f"{base_url}/reset", timeout=2)
        pipe_spoof = CapturePipeline(config=cfg, replay_mode=True)
        pipe_spoof.replay_pcap(paths["arp_spoof"])
        pipe_spoof.api_client.close()

        alerts_spoof = requests.get(f"{base_url}/alerts", timeout=2).json()
        assert len(alerts_spoof) == 3  # 2 gateway claims (10s apart) + 1 phone IP claim
        assert all(a["type"] == "arp_spoofing" for a in alerts_spoof)
        assert all(a["severity"] == "high" for a in alerts_spoof)
        assert all(a["mitre_id"] == "T1557.002" for a in alerts_spoof)
        assert all(isinstance(a["id"], int) for a in alerts_spoof)

        # 3. Reset & replay combined demo_backup.pcap -> BOTH port_scan and arp_spoofing alerts
        requests.post(f"{base_url}/reset", timeout=2)
        pipe_demo = CapturePipeline(config=cfg, replay_mode=True)
        pipe_demo.replay_pcap(paths["demo"])
        pipe_demo.api_client.close()

        alerts_demo = requests.get(f"{base_url}/alerts", timeout=2).json()
        types = {a["type"] for a in alerts_demo}
        assert "port_scan" in types
        assert "arp_spoofing" in types

        # Verify connection contract fields strictly
        devices = requests.get(f"{base_url}/devices", timeout=2).json()
        assert len(devices) >= 3
        dev_by_mac = {d["mac"]: d for d in devices}
        assert dev_by_mac["08:00:27:aa:bb:cc"]["ip"] == "192.168.137.25"
        for dev in devices:
            assert set(dev.keys()) == {"mac", "ip", "vendor", "first_seen", "last_seen"}
            assert dev["mac"] == dev["mac"].lower()
            assert dev["first_seen"].endswith("Z")
            assert dev["last_seen"].endswith("Z")

        traffic = requests.get(f"{base_url}/traffic", timeout=2).json()
        assert len(traffic) > 0
        for row in traffic:
            assert set(row.keys()) == {
                "timestamp", "src_mac", "src_ip", "dst_ip",
                "dst_port", "protocol", "packets", "bytes", "syn_count",
            }
            assert row["timestamp"].endswith("Z")

        for alert in alerts_demo:
            assert set(alert.keys()) == {
                "id", "timestamp", "device_mac", "type",
                "severity", "target_ip", "evidence", "mitre_id",
            }
            assert alert["timestamp"].endswith("Z")
            assert alert["device_mac"] == alert["device_mac"].lower()
    finally:
        server.should_exit = True
        thread.join(timeout=3)
