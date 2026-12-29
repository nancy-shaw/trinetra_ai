import pandas as pd
import pytest

from trinetra_detection.ml.anomaly_detector import (
    TrafficAnomalyDetector
)

from trinetra_detection.ml.model_io import (
    save_model,
    load_model
)


def create_training_data():

    return pd.DataFrame({
        "total_packets": [100, 110, 95, 105, 115, 98, 108, 102],
        "total_bytes": [10000, 11000, 9500, 10500, 11500, 9800, 10800, 10200],
        "outbound_inbound_ratio": [1.0, 1.1, 0.9, 1.05, 1.15, 0.95, 1.08, 1.02],
        "avg_packet_size": [100, 100, 100, 100, 100, 100, 100, 100],
        "packet_rate": [10, 11, 9, 10, 12, 9.5, 11, 10.5],
        "byte_rate": [1000, 1100, 950, 1050, 1150, 980, 1080, 1020]
    })


def test_save_and_load_model(tmp_path):

    data = create_training_data()

    detector = TrafficAnomalyDetector()
    detector.fit(data)

    model_path = tmp_path / "models" / "anomaly_detector.joblib"

    save_model(detector, str(model_path))

    loaded_detector = load_model(str(model_path))

    assert loaded_detector.is_fitted is True

    original_predictions = detector.predict(data)
    loaded_predictions = loaded_detector.predict(data)

    assert (
        original_predictions["is_anomaly"].tolist()
        == loaded_predictions["is_anomaly"].tolist()
    )


def test_save_untrained_model(tmp_path):

    detector = TrafficAnomalyDetector()

    model_path = tmp_path / "untrained.joblib"

    with pytest.raises(ValueError):
        save_model(detector, str(model_path))


def test_load_missing_model(tmp_path):

    model_path = tmp_path / "missing.joblib"

    with pytest.raises(FileNotFoundError):
        load_model(str(model_path))


def test_save_invalid_object(tmp_path):

    model_path = tmp_path / "invalid.joblib"

    with pytest.raises(TypeError):
        save_model("not a model", str(model_path))