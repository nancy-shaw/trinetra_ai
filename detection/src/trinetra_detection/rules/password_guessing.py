from dataclasses import dataclass
from typing import Optional

import pandas as pd


@dataclass
class PasswordGuessingConfig:
    failure_threshold: int = 10
    window_seconds: int = 60


def detect_password_guessing(
    auth_data: pd.DataFrame,
    config: Optional[PasswordGuessingConfig] = None
) -> pd.DataFrame:
    """
    Detect repeated failed authentication attempts.

    Requires authentication event logs.
    Ordinary network connection records are insufficient
    to confirm password guessing.
    """

    if config is None:
        config = PasswordGuessingConfig()

    required_columns = [
        "timestamp",
        "source_ip",
        "destination_ip",
        "auth_result"
    ]

    missing = [
        col for col in required_columns
        if col not in auth_data.columns
    ]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    if config.failure_threshold <= 0:
        raise ValueError("failure_threshold must be positive")

    if config.window_seconds <= 0:
        raise ValueError("window_seconds must be positive")

    data = auth_data.copy()

    data["timestamp"] = pd.to_datetime(
        data["timestamp"],
        errors="coerce",
        utc=True
    )

    if data["timestamp"].isna().any():
        raise ValueError("Invalid authentication timestamps found")

    data["auth_result"] = (
        data["auth_result"]
        .astype("string")
        .str.strip()
        .str.lower()
    )

    failed = data[
        data["auth_result"].isin(
            ["failed", "failure", "denied"]
        )
    ].copy()

    if failed.empty:
        return pd.DataFrame(columns=[
            "source_ip",
            "destination_ip",
            "failure_count",
            "window_start",
            "detection_type",
            "severity",
            "description",
            "evidence"
        ])

    failed = failed.sort_values("timestamp")

    alerts = []

    for (source_ip, destination_ip), group in failed.groupby(
        ["source_ip", "destination_ip"]
    ):
        timestamps = group["timestamp"].tolist()

        left = 0

        for right in range(len(timestamps)):
            while (
                timestamps[right] - timestamps[left]
            ).total_seconds() > config.window_seconds:
                left += 1

            failure_count = right - left + 1

            if failure_count >= config.failure_threshold:

                window_start = timestamps[left]
                window_end = timestamps[right]

                alerts.append({
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "failure_count": failure_count,
                    "window_start": window_start.isoformat(),
                    "detection_type": "password_guessing",
                    "severity": "high",
                    "description": (
                        "Repeated failed authentication attempts "
                        "detected within a short time window."
                    ),
                    "evidence": {
                        "failure_count": failure_count,
                        "window_seconds": config.window_seconds,
                        "window_start": window_start.isoformat(),
                        "window_end": window_end.isoformat()
                    }
                })

                # One alert per source/destination pair.
                break

    return pd.DataFrame(alerts)