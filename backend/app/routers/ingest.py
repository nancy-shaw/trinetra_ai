"""Entry points for real data from the detection and network modules."""
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, IPvAnyAddress
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Alert, Connection, Device, utcnow

router = APIRouter(prefix="/api/ingest", tags=["ingest"])


class DeviceIn(BaseModel):
    ip_address: IPvAnyAddress
    mac_address: str | None = Field(None, pattern=r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
    hostname: str | None = Field(None, max_length=100)
    device_type: str | None = Field(None, max_length=30)


class ConnectionIn(BaseModel):
    source_ip: IPvAnyAddress
    target_ip: IPvAnyAddress
    protocol: str = Field(min_length=1, max_length=20)


class AlertIn(BaseModel):
    external_id: str = Field(min_length=1, max_length=64)
    device_ip: IPvAnyAddress
    category: str = Field(min_length=1, max_length=60)
    severity: Literal["low", "medium", "high", "critical"]
    detection_source: Literal["ml-detection", "network-data"]
    mitre_technique: str | None = Field(None, max_length=20)
    threat_score: float | None = Field(None, ge=0, le=1)
    detected_at: datetime | None = None


class IngestResult(BaseModel):
    created: int
    updated: int = 0
    skipped: int = 0


RANK = {"safe": 0, "suspicious": 1, "high_risk": 2}
RISK_FOR = {"low": "safe", "medium": "suspicious", "high": "high_risk", "critical": "high_risk"}


def live_device(ip: IPvAnyAddress, db: Session) -> Device | None:
    device = db.query(Device).filter_by(ip_address=str(ip)).first()
    if device and device.data_source == "simulated":
        raise HTTPException(409, f"{ip} is a simulated device. Use TRINETRA_MOCK=false "
                                 "with a fresh database for live data.")
    return device


def required_device(ip: IPvAnyAddress, db: Session) -> Device:
    device = live_device(ip, db)
    if not device:
        raise HTTPException(422, f"Unknown device {ip}. Send it to /api/ingest/devices first.")
    return device


@router.post("/devices", response_model=IngestResult)
def ingest_devices(items: list[DeviceIn], db: Session = Depends(get_db)):
    created = updated = 0
    for item in items:
        device = live_device(item.ip_address, db)
        if device:
            updated += 1
        else:
            device = Device(ip_address=str(item.ip_address), hostname=str(item.ip_address),
                            device_type="unknown", data_source="live")
            db.add(device)
            created += 1
        for key, value in item.model_dump(exclude={"ip_address"}, exclude_none=True).items():
            setattr(device, key, value)
        device.last_seen = utcnow()
        db.flush()
    db.commit()
    return IngestResult(created=created, updated=updated)


@router.post("/connections", response_model=IngestResult)
def ingest_connections(items: list[ConnectionIn], db: Session = Depends(get_db)):
    created = skipped = 0
    for item in items:
        values = dict(source_id=required_device(item.source_ip, db).id,
                      target_id=required_device(item.target_ip, db).id,
                      protocol=item.protocol)
        if db.query(Connection).filter_by(**values).first():
            skipped += 1
            continue
        db.add(Connection(**values))
        db.flush()
        created += 1
    db.commit()
    return IngestResult(created=created, skipped=skipped)


@router.post("/alerts", response_model=IngestResult)
def ingest_alerts(items: list[AlertIn], db: Session = Depends(get_db)):
    created = skipped = 0
    for item in items:
        if db.query(Alert).filter_by(external_id=item.external_id).first():
            skipped += 1
            continue
        device = required_device(item.device_ip, db)
        when = item.detected_at or utcnow()
        if when.tzinfo:
            when = when.astimezone(timezone.utc).replace(tzinfo=None)
        data = item.model_dump(exclude={"device_ip", "detected_at"})
        db.add(Alert(device_id=device.id, detected_at=when, data_source="live", **data))
        risk = RISK_FOR[item.severity]
        if RANK[risk] > RANK[device.risk_level]:  # ingest never lowers risk
            device.risk_level = risk
        db.flush()
        created += 1
    db.commit()
    return IngestResult(created=created, skipped=skipped)
