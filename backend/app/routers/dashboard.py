from collections import Counter

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Alert, Device
from ..schemas import AlertOut, DashboardStats

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


def to_alert_out(a: Alert) -> AlertOut:
    return AlertOut(
        id=a.id, device_id=a.device_id, device_name=a.device.hostname,
        device_ip=a.device.ip_address, category=a.category, severity=a.severity,
        detection_source=a.detection_source, mitre_technique=a.mitre_technique,
        status=a.status, threat_score=a.threat_score, data_source=a.data_source, detected_at=a.detected_at,
    )


@router.get("/stats", response_model=DashboardStats)
def stats(db: Session = Depends(get_db)):
    devices = db.query(Device).all()
    risk = Counter(d.risk_level for d in devices)
    alerts = db.query(Alert).order_by(Alert.detected_at.desc()).all()
    active = [a for a in alerts if a.status != "resolved"]
    return DashboardStats(
        total_devices=len(devices),
        safe_devices=risk["safe"],
        suspicious_devices=risk["suspicious"],
        high_risk_devices=risk["high_risk"],
        blocked_devices=sum(d.status == "simulated_blocked" for d in devices),
        active_alerts=len(active),
        threat_distribution=dict(Counter(a.category for a in active)),
        recent_alerts=[to_alert_out(a) for a in alerts[:5]],
    )
