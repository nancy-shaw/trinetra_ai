import os
import tempfile

os.environ.setdefault(
    "TRINETRA_DB_URL", f"sqlite:///{tempfile.mkdtemp()}/test.db".replace("\\", "/"))

from fastapi.testclient import TestClient

from app.main import app


def test_review_report_and_simulated_block():
    with TestClient(app) as client:
        alert = client.get("/api/alerts", params={"severity": "critical"}).json()[0]
        url = f"/api/alerts/{alert['id']}/incident"
        first = client.post(url)
        assert first.status_code == 201
        assert client.post(url).status_code == 200
        approve = f"/api/incidents/{first.json()['id']}/approve"
        assert client.post(approve, json={"reason": "  "}).status_code == 422
        result = client.post(approve, json={"reason": "Unknown device"})
        assert result.json()["new_status"] == "simulated_blocked"
        assert client.post(approve, json={"reason": "Again"}).status_code == 409
        assert len(client.get("/api/response-actions").json()) == 1
