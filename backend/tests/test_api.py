import os
import tempfile

os.environ["TRINETRA_DB_URL"] = f"sqlite:///{tempfile.mkdtemp()}/test.db".replace("\\", "/")

from fastapi.testclient import TestClient

from app.main import app


def test_phase_one_endpoints():
    with TestClient(app) as client:
        stats = client.get("/api/dashboard/stats").json()
        assert stats["total_devices"] == 7
        assert stats["high_risk_devices"] == 2
        assert stats["active_alerts"] == 5
        topo = client.get("/api/topology").json()
        assert len(topo["nodes"]) == 7 and len(topo["edges"]) == 7
        assert client.get("/api/devices/999").status_code == 404
