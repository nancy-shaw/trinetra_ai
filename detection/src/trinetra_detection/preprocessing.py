import pandas as pd


REQUIRED_COLUMNS = [
    "timestamp",
    "device_id",
    "source_ip",
    "destination_ip",
    "protocol",
    "source_port",
    "destination_port",
    "flow_duration",
    "packets_sent",
    "packets_received",
    "bytes_sent",
    "bytes_received",
    "label",
    "attack_type"
]


def load_traffic_data(file_path: str) -> pd.DataFrame:
    df = pd.read_csv(file_path)

    missing_columns = [
        col for col in REQUIRED_COLUMNS
        if col not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    return df


def clean_traffic_data(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        errors="coerce",
        utc=True
    )

    df["source_ip"] = df["source_ip"].astype("string")
    df["destination_ip"] = df["destination_ip"].astype("string")

    df = df.dropna(
        subset=[
            "timestamp",
            "device_id",
            "source_ip",
            "destination_ip"
        ]
    )

    numeric_columns = [
        "source_port",
        "destination_port",
        "flow_duration",
        "packets_sent",
        "packets_received",
        "bytes_sent",
        "bytes_received"
    ]

    for column in numeric_columns:
        df[column] = pd.to_numeric(
            df[column],
            errors="coerce"
        )

    df = df.dropna(subset=numeric_columns)

    df = df[
        (df["flow_duration"] >= 0)
        & (df["packets_sent"] >= 0)
        & (df["packets_received"] >= 0)
        & (df["bytes_sent"] >= 0)
        & (df["bytes_received"] >= 0)
        & df["source_port"].between(0, 65535)
        & df["destination_port"].between(0, 65535)
    ]

    df = df.drop_duplicates()

    return df.reset_index(drop=True)