import pandas as pd


def extract_flow_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Extract numerical features from individual network flows.
    """

    features = df.copy()

    required_columns = [
        "bytes_sent",
        "bytes_received",
        "packets_sent",
        "packets_received",
        "flow_duration"
    ]

    missing = [
        col for col in required_columns
        if col not in features.columns
    ]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    features["total_packets"] = (
        features["packets_sent"] +
        features["packets_received"]
    )

    features["total_bytes"] = (
        features["bytes_sent"] +
        features["bytes_received"]
    )

    features["outbound_inbound_ratio"] = (
        features["bytes_sent"] /
        (features["bytes_received"] + 1)
    )

    features["avg_packet_size"] = (
        features["total_bytes"] /
        (features["total_packets"] + 1)
    )

    # Avoid division by zero for zero-duration flows.
    safe_duration = features["flow_duration"].replace(0, 1)

    features["packet_rate"] = (
        features["total_packets"] / safe_duration
    )

    features["byte_rate"] = (
        features["total_bytes"] / safe_duration
    )

    return features


def extract_window_features(
    df: pd.DataFrame,
    window: str = "60s"
) -> pd.DataFrame:
    """
    Aggregate network flows into time windows for each device.
    """

    required_columns = [
        "timestamp",
        "device_id",
        "source_ip",
        "destination_ip",
        "destination_port",
        "bytes_sent",
        "bytes_received",
        "packets_sent",
        "packets_received"
    ]

    data = df.copy()

    missing = [
        col for col in required_columns
        if col not in data.columns
    ]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    if data.empty:
        raise ValueError("Traffic dataset is empty")

    data["timestamp"] = pd.to_datetime(
        data["timestamp"],
        errors="raise",
        utc=True
    )

    data["window_start"] = data["timestamp"].dt.floor(window)

    grouped = data.groupby(
        ["device_id", "window_start"],
        dropna=False
    )

    result = grouped.agg(
        flow_count=("source_ip", "count"),
        total_bytes_sent=("bytes_sent", "sum"),
        total_bytes_received=("bytes_received", "sum"),
        total_packets_sent=("packets_sent", "sum"),
        total_packets_received=("packets_received", "sum"),
        unique_destination_ips=("destination_ip", "nunique"),
        unique_destination_ports=("destination_port", "nunique")
    ).reset_index()

    result["total_bytes"] = (
        result["total_bytes_sent"] +
        result["total_bytes_received"]
    )

    result["total_packets"] = (
        result["total_packets_sent"] +
        result["total_packets_received"]
    )

    result["outbound_inbound_ratio"] = (
        result["total_bytes_sent"] /
        (result["total_bytes_received"] + 1)
    )

    window_seconds = pd.Timedelta(window).total_seconds()

    if window_seconds <= 0:
        raise ValueError("Window duration must be positive")

    result["flow_rate"] = (
        result["flow_count"] / window_seconds
    )

    result["packet_rate"] = (
        result["total_packets"] / window_seconds
    )

    result["byte_rate"] = (
        result["total_bytes"] / window_seconds
    )

    if "syn_count" in data.columns:
        syn_counts = grouped["syn_count"].sum().reset_index()

        result = result.merge(
            syn_counts,
            on=["device_id", "window_start"],
            how="left"
        )

    return result