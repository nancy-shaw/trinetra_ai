from datetime import datetime, timezone

from sqlalchemy import ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    hostname: Mapped[str] = mapped_column(String(100))
    ip_address: Mapped[str] = mapped_column(String(45), unique=True)
    mac_address: Mapped[str | None] = mapped_column(String(17))
    device_type: Mapped[str] = mapped_column(String(30))
    risk_level: Mapped[str] = mapped_column(String(20), default="safe")  # safe | suspicious | high_risk
    status: Mapped[str] = mapped_column(String(20), default="active")  # active | simulated_blocked
    data_source: Mapped[str] = mapped_column(String(10), default="simulated")  # simulated | live
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    alerts: Mapped[list["Alert"]] = relationship(back_populates="device")


class Connection(Base):
    __tablename__ = "connections"
    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("devices.id"))
    target_id: Mapped[int] = mapped_column(ForeignKey("devices.id"))
    protocol: Mapped[str] = mapped_column(String(20))


class DeviceStatus(Base):
    """History of device status changes."""
    __tablename__ = "device_status"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"))
    status: Mapped[str] = mapped_column(String(20))
    changed_at: Mapped[datetime] = mapped_column(default=utcnow)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    external_id: Mapped[str | None] = mapped_column(String(64), unique=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"))
    category: Mapped[str] = mapped_column(String(60))
    severity: Mapped[str] = mapped_column(String(10))  # low | medium | high | critical
    detection_source: Mapped[str] = mapped_column(String(40))
    mitre_technique: Mapped[str | None] = mapped_column(String(20))
    threat_score: Mapped[float | None]
    status: Mapped[str] = mapped_column(String(20), default="new")  # new | reviewed | resolved
    data_source: Mapped[str] = mapped_column(String(10), default="simulated")
    detected_at: Mapped[datetime] = mapped_column(default=utcnow)
    device: Mapped[Device] = relationship(back_populates="alerts")


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id"), unique=True)
    explanation: Mapped[str] = mapped_column(Text)
    impact: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)
    response_status: Mapped[str] = mapped_column(String(20), default="pending")  # pending | approved | rejected
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    alert: Mapped[Alert] = relationship()


class ResponseAction(Base):
    __tablename__ = "response_actions"
    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"))
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id"))
    decision: Mapped[str] = mapped_column(String(10))
    reason: Mapped[str] = mapped_column(Text)
    previous_status: Mapped[str] = mapped_column(String(20))
    new_status: Mapped[str] = mapped_column(String(20))
    decided_at: Mapped[datetime] = mapped_column(default=utcnow)
