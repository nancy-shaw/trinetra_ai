import pandas as pd
import pytest

from trinetra_detection.rules.password_guessing import (
    detect_password_guessing,
    PasswordGuessingConfig
)


def test_detect_password_guessing():
    data = pd.DataFrame({
        "timestamp": pd.date_range(
            "2026-12-28 10:00:00",
            periods=12,
            freq="5s",
            tz="UTC"
        ),
        "source_ip": ["192.168.1.10"] * 12,
        "destination_ip": ["192.168.1.20"] * 12,
        "auth_result": ["failed"] * 12
    })

    result = detect_password_guessing(data)

    assert len(result) == 1
    assert result["detection_type"].iloc[0] == "password_guessing"
    assert result["failure_count"].iloc[0] >= 10


def test_successful_logins_not_flagged():
    data = pd.DataFrame({
        "timestamp": pd.date_range(
            "2026-12-28 10:00:00",
            periods=12,
            freq="5s",
            tz="UTC"
        ),
        "source_ip": ["192.168.1.10"] * 12,
        "destination_ip": ["192.168.1.20"] * 12,
        "auth_result": ["success"] * 12
    })

    result = detect_password_guessing(data)

    assert len(result) == 0


def test_custom_threshold():
    data = pd.DataFrame({
        "timestamp": pd.date_range(
            "2026-12-28 10:00:00",
            periods=5,
            freq="5s",
            tz="UTC"
        ),
        "source_ip": ["192.168.1.10"] * 5,
        "destination_ip": ["192.168.1.20"] * 5,
        "auth_result": ["failed"] * 5
    })

    config = PasswordGuessingConfig(
        failure_threshold=5,
        window_seconds=60
    )

    result = detect_password_guessing(data, config)

    assert len(result) == 1


def test_invalid_timestamp():
    data = pd.DataFrame({
        "timestamp": ["invalid"],
        "source_ip": ["192.168.1.10"],
        "destination_ip": ["192.168.1.20"],
        "auth_result": ["failed"]
    })

    with pytest.raises(ValueError):
        detect_password_guessing(data)