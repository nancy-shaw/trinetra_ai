from pathlib import Path

import joblib

from trinetra_detection.ml.anomaly_detector import (
    TrafficAnomalyDetector
)


def save_model(detector: TrafficAnomalyDetector, file_path: str):
    """
    Save a trained anomaly detector to disk.
    """

    if not isinstance(detector, TrafficAnomalyDetector):
        raise TypeError("Expected a TrafficAnomalyDetector instance")

    if not detector.is_fitted:
        raise ValueError("Cannot save an untrained model")

    path = Path(file_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(detector, path)

    return str(path)


def load_model(file_path: str) -> TrafficAnomalyDetector:
    """
    Load a previously saved anomaly detector.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Model file not found: {path}")

    detector = joblib.load(path)

    if not isinstance(detector, TrafficAnomalyDetector):
        raise TypeError("Loaded file is not a valid anomaly detector")

    if not detector.is_fitted:
        raise ValueError("Loaded model is not trained")

    return detector