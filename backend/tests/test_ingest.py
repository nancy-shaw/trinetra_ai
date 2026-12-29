import os
import tempfile

os.environ.setdefault(
    "TRINETRA_DB_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db".replace("\\", "/"))

from fastapi.testclient import TestClient

from app.main import app


def test_live_ingest():
    with TestClient(app) as client:
        device = [{"ip_address": "10.0.0.5", "hostname": "lab-pc"}]
        assert client.post("/api/ingest/devices", json=device).json()["created"] == 1
        alert = [{"external_id": "t-1", "device_ip": "10.0.0.5", "category": "Port Scan",
                  "severity": "medium", "detection_source": "network-data"}]
        assert client.post("/api/ingest/alerts", json=alert).json()["created"] == 1
        assert client.post("/api/ingest/alerts", json=alert).json()["skipped"] == 1
        clash = [{"ip_address": "192.168.10.1"}]
        assert client.post("/api/ingest/devices", json=clash).status_code == 409
