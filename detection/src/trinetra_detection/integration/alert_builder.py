from datetime import datetime, timezone

from trinetra_detection.schemas import Alert
from trinetra_detection.mitre.attack_mapping import (
    attach_mitre_mapping
)


VALID_SOURCES = {
    "rule_engine",
    "ml_model",
    "hybrid"
}


def build_alert(
    detection: dict,
    device_scores: dict,
    source: str
) -> dict:

    if not isinstance(detection, dict):
        raise TypeError("Detection must be a dictionary")

    if source not in VALID_SOURCES:
        raise ValueError("Invalid detection source")

    device_id = detection.get("device_id")

    if not device_id:
        raise ValueError("device_id is required")

    threat_score = device_scores.get(device_id, 0)

    if (
        isinstance(threat_score, bool)
        or not isinstance(threat_score, int)
        or not 0 <= threat_score <= 100
    ):
        raise ValueError("Invalid device threat score")

    timestamp = (
        detection.get("timestamp")
        or detection.get("window_start")
        or datetime.now(timezone.utc).isoformat()
    )

    alert = Alert(
        device_id=device_id,
        device_ip=detection.get("device_ip"),
        source_ip=detection.get("source_ip"),
        destination_ip=detection.get("destination_ip"),
        detection_type=detection["detection_type"],
        severity=detection["severity"],
        threat_score=threat_score,
        confidence=detection["confidence"],
        description=detection["description"],
        source=source,
        timestamp=timestamp,
        mitre_attack=None,
        evidence=detection.get("evidence", {})
    )

    alert.validate()

    alert_dict = alert.to_dict()

    return attach_mitre_mapping(alert_dict)


def build_alerts(
    detections: list,
    device_scores: dict,
    source: str
) -> list:

    return [
        build_alert(detection, device_scores, source)
        for detection in detections
    ]