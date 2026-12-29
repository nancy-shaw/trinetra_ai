from dataclasses import dataclass
from typing import Optional

import pandas as pd


@dataclass
class SynFloodConfig:
    min_syn_count: int = 500
    min_syn_ratio: float = 0.80
    min_flow_count: int = 100


def detect_syn_flood(
    window_data: pd.DataFrame,
    config: Optional[SynFloodConfig] = None
) -> pd.DataFrame:
    """
    Identify suspicious SYN-heavy traffic windows.

    This is a heuristic detector, not proof of a SYN flood.
    """

    if config is None:
        config = SynFloodConfig()

    required_columns = [
        "device_id",
        "window_start",
        "flow_count",
        "total_packets_sent",
        "total_packets_received",
        "syn_count"
    ]

    missing = [
        col for col in required_columns
        if col not in window_data.columns
    ]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    if not 0 <= config.min_syn_ratio <= 1:
        raise ValueError("min_syn_ratio must be between 0 and 1")

    if config.min_syn_count < 0 or config.min_flow_count < 0:
        raise ValueError("Count thresholds cannot be negative")

    data = window_data.copy()

    numeric_columns = [
        "flow_count",
        "total_packets_sent",
        "total_packets_received",
        "syn_count"
    ]

    for column in numeric_columns:
        data[column] = pd.to_numeric(
            data[column],
            errors="coerce"
        )

    if data[numeric_columns].isna().any().any():
        raise ValueError("Traffic metrics contain missing or invalid values")

    if (data[numeric_columns] < 0).any().any():
        raise ValueError("Traffic metrics cannot be negative")

    data["total_packets"] = (
        data["total_packets_sent"] +
        data["total_packets_received"]
    )

    data["syn_ratio"] = (
        data["syn_count"] /
        data["total_packets"].clip(lower=1)
    )

    suspicious = data[
        (data["syn_count"] >= config.min_syn_count)
        & (data["syn_ratio"] >= config.min_syn_ratio)
        & (data["flow_count"] >= config.min_flow_count)
    ].copy()

    suspicious["detection_type"] = "syn_flood"
    suspicious["severity"] = "high"

    suspicious["description"] = (
        "High SYN packet activity detected within a traffic window."
    )

    suspicious["evidence"] = [
    {
        "syn_count": int(row["syn_count"]),
        "total_packets": int(row["total_packets"]),
        "syn_ratio": float(row["syn_ratio"]),
        "flow_count": int(row["flow_count"]),
        "window_start": str(row["window_start"])
    }
    for _, row in suspicious.iterrows()
    ]

    return suspicious.reset_index(drop=True)