import pytest

from trinetra_detection.schemas import Alert, MitreAttack


def create_alert(**overrides):
    data = {
        "device_id": "D1",
        "device_ip": "192.168.1.10",
        "source_ip": "192.168.1.20",
        "destination_ip": "192.168.1.10",
        "detection_type": "syn_flood",
        "severity": "high",
        "threat_score": 75,
        "confidence": 0.95,
        "description": "Suspicious SYN activity detected.",
        "source": "rule_engine",
        "timestamp": "2026-12-29T09:30:00Z",
        "mitre_attack": MitreAttack("T1498", "Network Denial of Service"),
        "evidence": {"syn_count": 500}
    }

    data.update(overrides)
    return Alert(**data)


def test_valid_alert():
    alert = create_alert()
    assert alert.validate() is True


@pytest.mark.parametrize(
    "source",
    ["rule_engine", "ml_model", "hybrid"]
)
def test_valid_sources(source):
    assert create_alert(source=source).validate() is True


def test_invalid_source():
    with pytest.raises(ValueError):
        create_alert(source="rule_based").validate()


def test_invalid_threat_score():
    with pytest.raises(ValueError):
        create_alert(threat_score=120).validate()


def test_invalid_confidence():
    with pytest.raises(ValueError):
        create_alert(confidence=1.5).validate()


def test_invalid_severity():
    with pytest.raises(ValueError):
        create_alert(severity="extreme").validate()


def test_invalid_evidence():
    with pytest.raises(ValueError):
        create_alert(evidence="invalid").validate()


def test_alert_to_dict():
    alert = create_alert()
    result = alert.to_dict()

    assert result["device_id"] == "D1"
    assert result["source"] == "rule_engine"
    assert result["mitre_attack"]["technique_id"] == "T1498"