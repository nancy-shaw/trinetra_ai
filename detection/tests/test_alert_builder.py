import pytest

from trinetra_detection.integration.alert_builder import (
    build_alert,
    build_alerts
)


@pytest.fixture
def device_scores():
    return {
        "D1": 75,
        "D2": 30
    }


@pytest.fixture
def detection():
    return {
        "device_id": "D1",
        "device_ip": "192.168.1.10",
        "source_ip": "192.168.1.10",
        "destination_ip": "192.168.1.20",
        "detection_type": "syn_flood",
        "severity": "high",
        "confidence": 0.9,
        "description": "Suspicious SYN flood activity detected",
        "evidence": {
            "syn_count": 600
        }
    }


def test_build_single_alert(detection, device_scores):
    alert = build_alert(
        detection,
        device_scores,
        "rule_engine"
    )

    assert alert["device_id"] == "D1"
    assert alert["threat_score"] == 75
    assert alert["detection_type"] == "syn_flood"
    assert alert["source"] == "rule_engine"


def test_mitre_mapping_attached(detection, device_scores):
    alert = build_alert(
        detection,
        device_scores,
        "rule_engine"
    )

    assert alert["mitre_attack"]["technique_id"] == "T1498"


def test_same_device_gets_same_score(device_scores):
    detections = [
        {
            "device_id": "D1",
            "detection_type": "syn_flood",
            "severity": "high",
            "confidence": 0.9,
            "description": "SYN flood detected"
        },
        {
            "device_id": "D1",
            "detection_type": "large_upload",
            "severity": "high",
            "confidence": 0.8,
            "description": "Large upload detected"
        }
    ]

    alerts = build_alerts(
        detections,
        device_scores,
        "rule_engine"
    )

    assert len(alerts) == 2
    assert alerts[0]["threat_score"] == 75
    assert alerts[1]["threat_score"] == 75


def test_different_devices_get_different_scores(device_scores):
    detections = [
        {
            "device_id": "D1",
            "detection_type": "syn_flood",
            "severity": "high",
            "confidence": 0.9,
            "description": "SYN flood detected"
        },
        {
            "device_id": "D2",
            "detection_type": "password_guessing",
            "severity": "medium",
            "confidence": 0.7,
            "description": "Password guessing detected"
        }
    ]

    alerts = build_alerts(
        detections,
        device_scores,
        "rule_engine"
    )

    assert alerts[0]["threat_score"] == 75
    assert alerts[1]["threat_score"] == 30


def test_unknown_mitre_mapping(detection, device_scores):
    detection["detection_type"] = "unknown_detection"

    alert = build_alert(
        detection,
        device_scores,
        "rule_engine"
    )

    assert alert["mitre_attack"] is None


def test_invalid_source_rejected(detection, device_scores):
    with pytest.raises(ValueError):
        build_alert(
            detection,
            device_scores,
            "invalid_source"
        )


def test_missing_device_id_rejected(detection, device_scores):
    detection.pop("device_id")

    with pytest.raises(ValueError):
        build_alert(
            detection,
            device_scores,
            "rule_engine"
        )


def test_invalid_confidence_rejected(detection, device_scores):
    detection["confidence"] = 1.5

    with pytest.raises(ValueError):
        build_alert(
            detection,
            device_scores,
            "rule_engine"
        )