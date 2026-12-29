import pandas as pd
import pytest

from trinetra_detection.ml.anomaly_detector import (
    TrafficAnomalyDetector,
    AnomalyDetectorConfig,
    FEATURE_COLUMNS
)


def create_normal_data():

    return pd.DataFrame({
        "total_packets": [100, 110, 95, 105, 115, 98, 108, 102],
        "total_bytes": [10000, 11000, 9500, 10500, 11500, 9800, 10800, 10200],
        "outbound_inbound_ratio": [1.0, 1.1, 0.9, 1.05, 1.15, 0.95, 1.08, 1.02],
        "avg_packet_size": [100, 100, 100, 100, 100, 100, 100, 100],
        "packet_rate": [10, 11, 9, 10, 12, 9.5, 11, 10.5],
        "byte_rate": [1000, 1100, 950, 1050, 1150, 980, 1080, 1020]
    })


def test_model_training():

    data = create_normal_data()

    detector = TrafficAnomalyDetector()
    detector.fit(data)

    assert detector.is_fitted is True


def test_prediction():

    data = create_normal_data()

    detector = TrafficAnomalyDetector()
    detector.fit(data)

    result = detector.predict(data)

    assert len(result) == len(data)
    assert "anomaly_score" in result.columns
    assert "is_anomaly" in result.columns


def test_extreme_anomaly_detection():

    normal_data = create_normal_data()

    detector = TrafficAnomalyDetector(
        AnomalyDetectorConfig(contamination=0.05)
    )

    detector.fit(normal_data)

    unusual_data = pd.DataFrame({
        "total_packets": [100000],
        "total_bytes": [500000000],
        "outbound_inbound_ratio": [1000],
        "avg_packet_size": [5000],
        "packet_rate": [50000],
        "byte_rate": [50000000]
    })

    result = detector.predict(unusual_data)

    assert result["is_anomaly"].iloc[0]


def test_prediction_before_training():

    detector = TrafficAnomalyDetector()
    data = create_normal_data()

    with pytest.raises(RuntimeError):
        detector.predict(data)


def test_missing_features():

    data = create_normal_data().drop(columns=["total_bytes"])

    detector = TrafficAnomalyDetector()

    with pytest.raises(ValueError):
        detector.fit(data)


def test_invalid_contamination():

    with pytest.raises(ValueError):
        TrafficAnomalyDetector(
            AnomalyDetectorConfig(contamination=0.8)
        )


def test_insufficient_training_data():

    data = create_normal_data().iloc[:1]

    detector = TrafficAnomalyDetector()

    with pytest.raises(ValueError):
        detector.fit(data)