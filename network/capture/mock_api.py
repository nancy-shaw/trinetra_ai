"""Standalone mock backend API for testing WITHOUT teammates' servers.

Supports BOTH contracts on the same server:
  1. TRINETRA backend contract (feature/dashboard-api):
     POST /api/ingest/devices      (JSON list)
     POST /api/ingest/connections  (JSON list)
     POST /api/ingest/alerts       (JSON list)
  2. Legacy compact contract:
     POST /devices                 (single object)
     POST /traffic                 (JSON list)
     POST /alerts                  (single object; server adds sequential integer `id`)

Run alone:
  python3 -m capture mock-api --port 8000
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

logger = logging.getLogger("capture.mock_api")


class DevicePayload(BaseModel):
    mac: str
    ip: str
    vendor: str
    first_seen: str
    last_seen: str


class TrafficItem(BaseModel):
    timestamp: str
    src_mac: str
    src_ip: str
    dst_ip: str
    dst_port: int | None = None
    protocol: str
    packets: int
    bytes: int
    syn_count: int


class AlertPayload(BaseModel):
    timestamp: str
    device_mac: str
    type: str
    severity: str
    target_ip: str
    evidence: str
    mitre_id: str


class TrinetraDeviceIn(BaseModel):
    ip_address: str
    mac_address: str | None = None
    hostname: str | None = None
    device_type: str | None = None


class TrinetraConnectionIn(BaseModel):
    source_ip: str
    target_ip: str
    protocol: str


class TrinetraAlertIn(BaseModel):
    external_id: str
    device_ip: str
    category: str
    severity: str
    detection_source: str
    mitre_technique: str | None = None
    threat_score: float | None = None
    detected_at: str | None = None


def create_app() -> FastAPI:
    app = FastAPI(title="TRINETRA Mock Backend API", version="1.1.0")

    # Legacy stores
    devices: dict[str, dict[str, Any]] = {}
    traffic: list[dict[str, Any]] = []
    alerts: list[dict[str, Any]] = []
    next_alert_id = {"value": 1}

    # TRINETRA stores
    t_devices: dict[str, dict[str, Any]] = {}
    t_connections: list[dict[str, Any]] = []
    t_alerts: list[dict[str, Any]] = []
    t_ext_ids: set[str] = set()

    @app.get("/health")
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "devices": len(devices),
            "traffic_rows": len(traffic),
            "alerts": len(alerts),
            "trinetra_devices": len(t_devices),
            "trinetra_connections": len(t_connections),
            "trinetra_alerts": len(t_alerts),
        }

    # ---- Legacy contract endpoints ----
    @app.post("/devices")
    def upsert_device(device: DevicePayload) -> dict[str, Any]:
        data = device.model_dump()
        mac = data["mac"]
        if mac in devices:
            data["first_seen"] = devices[mac]["first_seen"]
        devices[mac] = data
        return {"status": "ok", "device": data}

    @app.get("/devices")
    def get_devices() -> list[dict[str, Any]]:
        return list(devices.values())

    @app.post("/traffic")
    def ingest_traffic(rows: list[TrafficItem]) -> dict[str, Any]:
        serialized = [row.model_dump() for row in rows]
        traffic.extend(serialized)
        return {"status": "ok", "count": len(serialized)}

    @app.get("/traffic")
    def get_traffic() -> list[dict[str, Any]]:
        return list(traffic)

    @app.post("/alerts")
    def create_alert(alert: AlertPayload) -> dict[str, Any]:
        record = alert.model_dump()
        record["id"] = next_alert_id["value"]
        next_alert_id["value"] += 1
        alerts.append(record)
        return record

    @app.get("/alerts")
    def get_alerts() -> list[dict[str, Any]]:
        return list(alerts)

    # ---- TRINETRA contract endpoints ----
    @app.post("/api/ingest/devices")
    def ingest_trinetra_devices(items: list[TrinetraDeviceIn]) -> dict[str, int]:
        created = updated = 0
        for item in items:
            ip = item.ip_address
            if ip in t_devices:
                t_devices[ip].update(item.model_dump(exclude_none=True))
                updated += 1
            else:
                t_devices[ip] = item.model_dump(exclude_none=True)
                created += 1
        return {"created": created, "updated": updated, "skipped": 0}

    @app.get("/api/devices")
    def get_trinetra_devices() -> list[dict[str, Any]]:
        return list(t_devices.values())

    @app.post("/api/ingest/connections")
    def ingest_trinetra_connections(items: list[TrinetraConnectionIn]) -> dict[str, int]:
        created = skipped = 0
        for item in items:
            if item.source_ip not in t_devices or item.target_ip not in t_devices:
                raise HTTPException(422, f"Unknown device in connection {item.source_ip} -> {item.target_ip}.")
            rec = item.model_dump()
            if rec in t_connections:
                skipped += 1
                continue
            t_connections.append(rec)
            created += 1
        return {"created": created, "updated": 0, "skipped": skipped}

    @app.post("/api/ingest/alerts")
    def ingest_trinetra_alerts(items: list[TrinetraAlertIn]) -> dict[str, int]:
        created = skipped = 0
        for item in items:
            if item.external_id in t_ext_ids:
                skipped += 1
                continue
            if item.device_ip not in t_devices:
                raise HTTPException(422, f"Unknown device {item.device_ip}. Send it to /api/ingest/devices first.")
            t_ext_ids.add(item.external_id)
            t_alerts.append(item.model_dump())
            created += 1
        return {"created": created, "updated": 0, "skipped": skipped}

    @app.get("/api/alerts")
    def get_trinetra_alerts() -> list[dict[str, Any]]:
        return list(t_alerts)

    @app.post("/reset")
    def reset() -> dict[str, str]:
        devices.clear()
        traffic.clear()
        alerts.clear()
        next_alert_id["value"] = 1
        t_devices.clear()
        t_connections.clear()
        t_alerts.clear()
        t_ext_ids.clear()
        return {"status": "reset"}

    return app


app = create_app()
