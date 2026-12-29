"""Incident reports and SIMULATED blocking. Only database rows change here."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import DeviceStatus, Incident, ResponseAction
from ..schemas import ActionOut, DecisionIn, IncidentOut

router = APIRouter(prefix="/api", tags=["incidents"])


def to_incident_out(i: Incident) -> IncidentOut:
    a, d = i.alert, i.alert.device
    return IncidentOut(
        id=i.id, code=f"INC-{i.id:04d}", alert_id=a.id, device_id=d.id,
        device_name=d.hostname, device_ip=d.ip_address, device_status=d.status,
        detected_activity=a.category, severity=a.severity,
        mitre_technique=a.mitre_technique, data_source=a.data_source,
        detected_at=a.detected_at, created_at=i.created_at,
        explanation=i.explanation, impact=i.impact,
        recommendation=i.recommendation, response_status=i.response_status,
    )


def find_incident(incident_id: int, db: Session) -> Incident:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found")
    return incident


@router.get("/incidents", response_model=list[IncidentOut])
def list_incidents(db: Session = Depends(get_db)):
    return [to_incident_out(i) for i in db.query(Incident).order_by(Incident.id.desc())]


@router.get("/incidents/{incident_id}", response_model=IncidentOut)
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    return to_incident_out(find_incident(incident_id, db))


def decide(incident_id: int, decision: str, reason: str, db: Session) -> ResponseAction:
    incident = find_incident(incident_id, db)
    device = incident.alert.device
    previous = device.status
    if decision == "approved" and previous == "simulated_blocked":
        raise HTTPException(409, "Device is already simulated_blocked")
    # Conditional update stops the same incident being decided twice
    changed = db.query(Incident).filter_by(id=incident.id, response_status="pending").update(
        {"response_status": decision})
    if not changed:
        raise HTTPException(409, "A decision has already been recorded")
    if decision == "approved":
        device.status = "simulated_blocked"
        db.add(DeviceStatus(device_id=device.id, status=device.status))
        incident.alert.status = "resolved"
    else:
        incident.alert.status = "reviewed"
    action = ResponseAction(
        incident_id=incident.id, device_id=device.id, decision=decision, reason=reason,
        previous_status=previous, new_status=device.status)
    db.add(action)
    db.commit()
    return action


@router.post("/incidents/{incident_id}/approve", response_model=ActionOut)
def approve(incident_id: int, body: DecisionIn, db: Session = Depends(get_db)):
    return decide(incident_id, "approved", body.reason, db)


@router.post("/incidents/{incident_id}/reject", response_model=ActionOut)
def reject(incident_id: int, body: DecisionIn, db: Session = Depends(get_db)):
    return decide(incident_id, "rejected", body.reason, db)


@router.get("/response-actions", response_model=list[ActionOut])
def history(db: Session = Depends(get_db)):
    return db.query(ResponseAction).order_by(ResponseAction.id.desc()).all()
