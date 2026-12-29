import pandas as pd
import pytest

from trinetra_detection.threat_scoring import (
    calculate_threat_scores,
    get_risk_level
)


def test_single_device_score():
    alerts = pd.DataFrame({
        "device_id": ["D1", "D1"],
        "severity": ["high", "medium"],
        "confidence": [0.9, 0.8],
        "detection_type": ["syn_flood", "large_upload"]
    })

    result = calculate_threat_scores(alerts)

    assert result.iloc[0]["threat_score"] == 43
    assert result.iloc[0]["risk_level"] == "medium"


def test_multiple_devices():
    alerts = pd.DataFrame({
        "device_id": ["D1", "D2"],
        "severity": ["high", "critical"],
        "confidence": [1.0, 1.0],
        "detection_type": ["syn_flood", "password_guessing"]
    })

    result = calculate_threat_scores(alerts)

    assert len(result) == 2
    assert result.loc[
        result["device_id"] == "D1", "threat_score"
    ].iloc[0] == 30


def test_score_capped_at_100():
    alerts = pd.DataFrame({
        "device_id": ["D1", "D1", "D1"],
        "severity": ["critical", "critical", "critical"],
        "confidence": [1.0, 1.0, 1.0],
        "detection_type": [
            "syn_flood",
            "password_guessing",
            "large_upload"
        ]
    })

    result = calculate_threat_scores(alerts)

    assert result.iloc[0]["threat_score"] == 100


def test_invalid_confidence():
    alerts = pd.DataFrame({
        "device_id": ["D1"],
        "severity": ["high"],
        "confidence": [1.5],
        "detection_type": ["syn_flood"]
    })

    with pytest.raises(ValueError):
        calculate_threat_scores(alerts)


def test_invalid_severity():
    alerts = pd.DataFrame({
        "device_id": ["D1"],
        "severity": ["extreme"],
        "confidence": [0.9],
        "detection_type": ["syn_flood"]
    })

    with pytest.raises(ValueError):
        calculate_threat_scores(alerts)


def test_empty_alerts():
    alerts = pd.DataFrame(columns=[
        "device_id",
        "severity",
        "confidence",
        "detection_type"
    ])

    result = calculate_threat_scores(alerts)

    assert result.empty


def test_risk_levels():
    assert get_risk_level(10) == "low"
    assert get_risk_level(30) == "medium"
    assert get_risk_level(60) == "high"
    assert get_risk_level(90) == "critical"