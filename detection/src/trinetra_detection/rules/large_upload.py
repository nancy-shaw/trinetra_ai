from dataclasses import dataclass
from typing import Optional

import pandas as pd


@dataclass
class LargeUploadConfig:
    min_bytes_sent: int = 100_000_000  # 100 MB
    min_flow_count: int = 1


def detect_large_upload(
    window_data: pd.DataFrame,
    config: Optional[LargeUploadConfig] = None
) -> pd.DataFrame:
    """
    Detect unusually large outbound data transfers.

    bytes_sent represents outbound traffic from the monitored device.
    """

    if config is None:
        config = LargeUploadConfig()

    required_columns = [
        "device_id",
        "window_start",
        "bytes_sent",
        "flow_count"
    ]

    missing = [
        col for col in required_columns
        if col not in window_data.columns
    ]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    if config.min_bytes_sent < 0:
        raise ValueError("min_bytes_sent cannot be negative")

    if config.min_flow_count < 1:
        raise ValueError("min_flow_count must be positive")

    data = window_data.copy()

    for column in ["bytes_sent", "flow_count"]:
        data[column] = pd.to_numeric(
            data[column],
            errors="coerce"
        )

    if data[["bytes_sent", "flow_count"]].isna().any().any():
        raise ValueError("Invalid numeric values found")

    if (
        (data["bytes_sent"] < 0).any()
        or (data["flow_count"] < 0).any()
    ):
        raise ValueError("Traffic values cannot be negative")

    suspicious = data[
        (data["bytes_sent"] >= config.min_bytes_sent)
        & (data["flow_count"] >= config.min_flow_count)
    ].copy()

    suspicious["detection_type"] = "large_upload"
    suspicious["severity"] = "high"

    suspicious["description"] = (
        "Unusually large outbound data transfer detected."
    )

    suspicious["evidence"] = [
        {
            "bytes_sent": int(row["bytes_sent"]),
            "upload_mb": round(
                float(row["bytes_sent"]) / (1024 * 1024), 2
            ),
            "flow_count": int(row["flow_count"]),
            "window_start": str(row["window_start"])
        }
        for _, row in suspicious.iterrows()
    ]

    return suspicious.reset_index(drop=True)