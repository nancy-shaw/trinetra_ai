from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, PlainSerializer

# Stored as UTC; the trailing Z lets browsers show local time correctly
UTCDateTime = Annotated[datetime, PlainSerializer(lambda v: v.isoformat() + "Z", when_used="json")]


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    hostname: str
    ip_address: str
    mac_address: str | None
    device_type: str
    risk_level: str
    status: str
    data_source: str
    last_seen: UTCDateTime


class EdgeOut(BaseModel):
    id: int
    source: int
    target: int
    protocol: str


class TopologyOut(BaseModel):
    nodes: list[DeviceOut]
    edges: list[EdgeOut]


class AlertOut(BaseModel):
    id: int
    device_id: int
    device_name: str
    device_ip: str
    category: str
    severity: str
    detection_source: str
    mitre_technique: str | None
    threat_score: float | None
    status: str
    data_source: str
    detected_at: UTCDateTime


class DashboardStats(BaseModel):
    total_devices: int
    safe_devices: int
    suspicious_devices: int
    high_risk_devices: int
    blocked_devices: int
    active_alerts: int
    threat_distribution: dict[str, int]
    recent_alerts: list[AlertOut]


class AlertDetail(AlertOut):
    incident_id: int | None


class IncidentOut(BaseModel):
    id: int
    code: str
    alert_id: int
    device_id: int
    device_name: str
    device_ip: str
    device_status: str
    detected_activity: str
    severity: str
    mitre_technique: str | None
    data_source: str
    detected_at: UTCDateTime
    created_at: UTCDateTime
    explanation: str
    impact: str
    recommendation: str
    response_status: str


class DecisionIn(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    reason: str = Field(min_length=3, max_length=500)


class ActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    incident_id: int
    device_id: int
    decision: str
    reason: str
    previous_status: str
    new_status: str
    decided_at: UTCDateTime
