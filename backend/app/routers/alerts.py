from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import or_
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Alert, Device, Incident
from ..schemas import AlertDetail, AlertOut, IncidentOut
from ..services.reports import build_report
from .dashboard import to_alert_out
from .incidents import to_incident_out

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def find_alert(alert_id: int, db: Session) -> Alert:
    alert = db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    return alert


def detail(alert: Alert, db: Session) -> AlertDetail:
    incident = db.query(Incident).filter_by(alert_id=alert.id).first()
    return AlertDetail(**to_alert_out(alert).model_dump(),
                       incident_id=incident.id if incident else None)


@router.get("", response_model=list[AlertOut])
def list_alerts(
    severity: Literal["low", "medium", "high", "critical"] | None = None,
    status: Literal["new", "reviewed", "resolved"] | None = None,
    search: str | None = None,
    db: Session = Depends(get_db),
):
    query = db.query(Alert).join(Device)
    if severity:
        query = query.filter(Alert.severity == severity)
    if status:
        query = query.filter(Alert.status == status)
    if search:
        columns = (Alert.category, Alert.mitre_technique, Device.hostname, Device.ip_address)
        query = query.filter(or_(*(c.icontains(search, autoescape=True) for c in columns)))
    return [to_alert_out(a) for a in query.order_by(Alert.detected_at.desc()).all()]


@router.get("/{alert_id}", response_model=AlertDetail)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    return detail(find_alert(alert_id, db), db)


@router.patch("/{alert_id}/review", response_model=AlertDetail)
def review_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = find_alert(alert_id, db)
    if alert.status == "new":
        alert.status = "reviewed"
        db.commit()
    return detail(alert, db)


@router.post("/{alert_id}/incident", response_model=IncidentOut, status_code=201)
def create_incident(alert_id: int, response: Response, db: Session = Depends(get_db)):
    alert = find_alert(alert_id, db)
    incident = db.query(Incident).filter_by(alert_id=alert.id).first()
    if incident:
        response.status_code = 200
    else:
        incident = Incident(alert=alert, **build_report(alert))
        db.add(incident)
        db.commit()
    return to_incident_out(incident)
