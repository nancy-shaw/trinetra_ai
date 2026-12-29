import pandas as pd


SEVERITY_WEIGHTS = {
    "low": 10,
    "medium": 20,
    "high": 30,
    "critical": 40
}


def get_risk_level(score: float) -> str:
    if score < 25:
        return "low"
    elif score < 50:
        return "medium"
    elif score < 75:
        return "high"
    return "critical"


def calculate_threat_scores(alerts: pd.DataFrame) -> pd.DataFrame:
    """
    Calculate an overall threat score for each device.

    Score = Sum of (severity weight × confidence).
    Maximum score = 100.
    """

    required_columns = [
        "device_id",
        "severity",
        "confidence",
        "detection_type"
    ]

    missing = [
        col for col in required_columns
        if col not in alerts.columns
    ]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    output_columns = [
        "device_id",
        "threat_score",
        "risk_level",
        "alert_count"
    ]

    if alerts.empty:
        return pd.DataFrame(columns=output_columns)

    data = alerts.copy()

    if data["device_id"].isna().any():
        raise ValueError("device_id cannot be missing")

    data["severity"] = (
        data["severity"].astype("string").str.lower()
    )

    if not data["severity"].isin(SEVERITY_WEIGHTS).all():
        raise ValueError("Invalid severity value")

    data["confidence"] = pd.to_numeric(
        data["confidence"],
        errors="coerce"
    )

    if data["confidence"].isna().any():
        raise ValueError("Invalid confidence values")

    if not data["confidence"].between(0, 1).all():
        raise ValueError("Confidence must be between 0 and 1")

    # Remove exact duplicate alerts.
    data = data.drop_duplicates(
        subset=["device_id", "severity", "confidence", "detection_type"]
    )

    data["points"] = (
        data["severity"].map(SEVERITY_WEIGHTS)
        * data["confidence"]
    )

    scores = data.groupby("device_id").agg(
        raw_score=("points", "sum"),
        alert_count=("detection_type", "count")
    ).reset_index()

    scores["threat_score"] = (
        scores["raw_score"].clip(upper=100).round().astype(int)
    )

    scores["risk_level"] = scores["threat_score"].apply(
        get_risk_level
    )

    return scores[output_columns]