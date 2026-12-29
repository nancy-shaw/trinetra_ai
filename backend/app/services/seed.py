"""Simulated demo data. Every row is stored with data_source='simulated'."""
from datetime import timedelta

from sqlalchemy.orm import Session

from ..models import Alert, Connection, Device, utcnow

DEVICES = [
    ("sim-gateway", "192.168.10.1", "router", "safe"),
    ("sim-file-server", "192.168.10.10", "server", "safe"),
    ("sim-web-server", "192.168.10.11", "server", "suspicious"),
    ("sim-hr-laptop", "192.168.10.21", "laptop", "safe"),
    ("sim-dev-pc", "192.168.10.22", "workstation", "high_risk"),
    ("sim-printer", "192.168.10.30", "printer", "safe"),
    ("sim-unknown", "192.168.10.99", "unknown", "high_risk"),
]

# device index, category, severity, source, MITRE ID, hours ago
ALERTS = [
    (4, "Large Upload", "high", "ml-detection", "T1048", 1),
    (6, "ARP Spoofing", "critical", "network-data", "T1557.002", 2),
    (6, "Port Scan", "medium", "network-data", "T1046", 3),
    (2, "Password Guessing", "medium", "ml-detection", "T1110.001", 5),
    (2, "SYN Flood", "high", "ml-detection", "T1498.001", 8),
]


def seed(db: Session) -> None:
    if db.query(Device).first():
        return
    devices = [
        Device(hostname=h, ip_address=ip, mac_address=f"02:00:00:00:00:{i:02X}",
               device_type=t, risk_level=r)
        for i, (h, ip, t, r) in enumerate(DEVICES, start=1)
    ]
    db.add_all(devices)
    db.flush()
    db.add_all(Connection(source_id=devices[0].id, target_id=d.id, protocol="ethernet")
               for d in devices[1:])
    db.add(Connection(source_id=devices[4].id, target_id=devices[1].id, protocol="SMB"))
    db.add_all(
        Alert(device_id=devices[i].id, category=c, severity=s, detection_source=src,
              mitre_technique=m, detected_at=utcnow() - timedelta(hours=h))
        for i, c, s, src, m, h in ALERTS
    )
    db.commit()
