from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import Connection, Device
from ..schemas import DeviceOut, EdgeOut, TopologyOut

router = APIRouter(prefix="/api", tags=["devices"])


@router.get("/devices", response_model=list[DeviceOut])
def list_devices(db: Session = Depends(get_db)):
    return db.query(Device).order_by(Device.id).all()


@router.get("/devices/{device_id}", response_model=DeviceOut)
def get_device(device_id: int, db: Session = Depends(get_db)):
    device = db.get(Device, device_id)
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    return device


@router.get("/topology", response_model=TopologyOut)
def topology(db: Session = Depends(get_db)):
    edges = [EdgeOut(id=c.id, source=c.source_id, target=c.target_id, protocol=c.protocol)
             for c in db.query(Connection).all()]
    return TopologyOut(nodes=db.query(Device).all(), edges=edges)
