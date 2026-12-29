from dataclasses import dataclass
from typing import Optional

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


FEATURE_COLUMNS = [
    "total_packets",
    "total_bytes",
    "outbound_inbound_ratio",
    "avg_packet_size",
    "packet_rate",
    "byte_rate"
]


@dataclass
class AnomalyDetectorConfig:
    contamination: float = 0.05
    n_estimators: int = 200
    random_state: int = 42


class TrafficAnomalyDetector:

    def __init__(
        self,
        config: Optional[AnomalyDetectorConfig] = None
    ):
        self.config = config or AnomalyDetectorConfig()

        if not 0 < self.config.contamination <= 0.5:
            raise ValueError("Contamination must be between 0 and 0.5")

        if self.config.n_estimators < 1:
            raise ValueError("n_estimators must be positive")

        self.model = IsolationForest(
            contamination=self.config.contamination,
            n_estimators=self.config.n_estimators,
            random_state=self.config.random_state
        )

        self.is_fitted = False

    def _prepare_features(self, data: pd.DataFrame):

        missing = [
            col for col in FEATURE_COLUMNS
            if col not in data.columns
        ]

        if missing:
            raise ValueError(f"Missing features: {missing}")

        features = data[FEATURE_COLUMNS].apply(
            pd.to_numeric,
            errors="coerce"
        )

        values = features.to_numpy(dtype=float)

        if not np.isfinite(values).all():
            raise ValueError(
                "Features contain missing or non-finite values"
            )

        return features

    def fit(self, normal_data: pd.DataFrame):

        if len(normal_data) < 2:
            raise ValueError("At least two training samples are required")

        features = self._prepare_features(normal_data)

        self.model.fit(features)
        self.is_fitted = True

        return self

    def predict(self, data: pd.DataFrame) -> pd.DataFrame:

        if not self.is_fitted:
            raise RuntimeError("Model must be trained before prediction")

        features = self._prepare_features(data)

        predictions = self.model.predict(features)

        result = data.copy()

        result["anomaly_score"] = (
            -self.model.score_samples(features)
        )

        result["is_anomaly"] = predictions == -1

        result["detection_type"] = np.where(
            result["is_anomaly"],
            "ml_anomaly",
            "normal"
        )

        return result