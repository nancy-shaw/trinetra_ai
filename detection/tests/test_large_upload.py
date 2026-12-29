import pandas as pd
import pytest

from trinetra_detection.rules.large_upload import (
    detect_large_upload,
    LargeUploadConfig
)


def create_sample_data():
    return pd.DataFrame({
        "device_id": ["D1", "D2", "D3"],
        "window_start": [
            "2026-12-28 10:00:00",
            "2026-12-28 10:01:00",
            "2026-12-28 10:02:00"
        ],
        "bytes_sent": [
            2_000_000,
            8_000_000,
            150_000_000
        ],
        "flow_count": [10, 15, 20]
    })


def test_detect_large_upload():
    data = create_sample_data()

    result = detect_large_upload(data)

    assert len(result) == 1
    assert result["device_id"].iloc[0] == "D3"
    assert result["detection_type"].iloc[0] == "large_upload"


def test_normal_upload_not_flagged():
    data = create_sample_data()

    result = detect_large_upload(
        data,
        LargeUploadConfig(min_bytes_sent=200_000_000)
    )

    assert len(result) == 0


def test_custom_threshold():
    data = create_sample_data()

    config = LargeUploadConfig(
        min_bytes_sent=5_000_000,
        min_flow_count=1
    )

    result = detect_large_upload(data, config)

    assert len(result) == 2


def test_negative_bytes_rejected():
    data = create_sample_data()
    data.loc[0, "bytes_sent"] = -100

    with pytest.raises(ValueError):
        detect_large_upload(data)


def test_missing_columns_rejected():
    data = create_sample_data().drop(columns=["flow_count"])

    with pytest.raises(ValueError):
        detect_large_upload(data)