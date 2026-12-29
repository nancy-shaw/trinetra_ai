import pytest

from trinetra_detection.network_scoring import (
    calculate_network_threat_score,
    get_network_risk_level
)


def test_network_score_without_alerts():
    result = calculate_network_threat_score(
        {"D1": 80, "D2": 40},
        total_devices=5
    )

    assert result["network_threat_score"] == 68
    assert result["affected_devices"] == 2


def test_correlated_attacks_increase_score():
    scores = {"D1": 60, "D2": 50}

    alerts = [
        {"device_id": "D1", "detection_type": "syn_flood"},
        {"device_id": "D2", "detection_type": "syn_flood"}
    ]

    result = calculate_network_threat_score(
        scores,
        total_devices=2,
        alerts=alerts
    )

    assert result["correlated_attack_count"] == 1
    assert result["network_threat_score"] == 67


def test_unrelated_attacks_not_correlated():
    scores = {"D1": 60, "D2": 50}

    alerts = [
        {"device_id": "D1", "detection_type": "syn_flood"},
        {"device_id": "D2", "detection_type": "large_upload"}
    ]

    result = calculate_network_threat_score(
        scores,
        total_devices=2,
        alerts=alerts
    )

    assert result["correlated_attack_count"] == 0


def test_score_capped_at_100():
    scores = {"D1": 100, "D2": 100}

    alerts = [
        {"device_id": "D1", "detection_type": "syn_flood"},
        {"device_id": "D2", "detection_type": "syn_flood"}
    ]

    result = calculate_network_threat_score(
        scores,
        total_devices=2,
        alerts=alerts
    )

    assert result["network_threat_score"] == 100


def test_empty_device_scores():
    result = calculate_network_threat_score(
        {},
        total_devices=5
    )

    assert result["network_threat_score"] == 0
    assert result["affected_devices"] == 0


def test_invalid_device_score():
    with pytest.raises(ValueError):
        calculate_network_threat_score(
            {"D1": 120},
            total_devices=1
        )


def test_invalid_total_devices():
    with pytest.raises(ValueError):
        calculate_network_threat_score(
            {"D1": 50},
            total_devices=0
        )


@pytest.mark.parametrize(
    "score, expected",
    [
        (10, "low"),
        (30, "medium"),
        (60, "high"),
        (90, "critical")
    ]
)
def test_network_risk_levels(score, expected):
    assert get_network_risk_level(score) == expected