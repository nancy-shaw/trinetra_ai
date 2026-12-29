from typing import Optional


def get_network_risk_level(score: int) -> str:
    """Classify overall network risk."""

    if not isinstance(score, int) or isinstance(score, bool):
        raise TypeError("Network score must be an integer")

    if not 0 <= score <= 100:
        raise ValueError("Network score must be between 0 and 100")

    if score >= 75:
        return "critical"
    elif score >= 50:
        return "high"
    elif score >= 25:
        return "medium"

    return "low"


def calculate_network_threat_score(
    device_scores: dict,
    total_devices: int,
    alerts: Optional[list] = None
) -> dict:
    """
    Calculate overall network threat score.

    device_scores:
        Dictionary mapping device IDs to their threat scores.

    total_devices:
        Total number of monitored devices.

    alerts:
        List of alert dictionaries used to identify
        correlated attacks across devices.
    """

    if not isinstance(device_scores, dict):
        raise TypeError("device_scores must be a dictionary")

    if (
        not isinstance(total_devices, int)
        or isinstance(total_devices, bool)
        or total_devices < 1
    ):
        raise ValueError("total_devices must be a positive integer")

    if len(device_scores) > total_devices:
        raise ValueError(
            "Number of scored devices cannot exceed total_devices"
        )

    for device_id, score in device_scores.items():

        if not isinstance(device_id, str) or not device_id.strip():
            raise ValueError("Invalid device ID")

        if (
            not isinstance(score, int)
            or isinstance(score, bool)
            or not 0 <= score <= 100
        ):
            raise ValueError("Device scores must be integers from 0 to 100")

    if alerts is None:
        alerts = []

    if not isinstance(alerts, list):
        raise TypeError("alerts must be a list")

    affected_devices = sum(
        1 for score in device_scores.values() if score > 0
    )

    if not device_scores:
        base_score = 0
    else:
        average_score = sum(device_scores.values()) / len(device_scores)
        highest_score = max(device_scores.values())

        base_score = (
            0.6 * average_score
            + 0.4 * highest_score
        )

    attack_devices = {}

    for alert in alerts:

        if not isinstance(alert, dict):
            raise TypeError("Each alert must be a dictionary")

        device_id = alert.get("device_id")
        detection_type = alert.get("detection_type")

        if not device_id or not detection_type:
            continue

        attack_devices.setdefault(
            detection_type, set()
        ).add(device_id)

    correlated_attack_count = sum(
        1
        for devices in attack_devices.values()
        if len(devices) >= 2
    )

    correlation_bonus = min(
        correlated_attack_count * 10,
        30
    )

    network_score = round(
        min(base_score + correlation_bonus, 100)
    )

    return {
        "network_threat_score": network_score,
        "network_risk_level": get_network_risk_level(
            network_score
        ),
        "affected_devices": affected_devices,
        "total_devices": total_devices,
        "correlated_attack_count": correlated_attack_count
    }