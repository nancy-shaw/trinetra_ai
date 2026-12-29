import pandas as pd
import pytest

from trinetra_detection.preprocessing import (
    load_traffic_data,
    clean_traffic_data,
    REQUIRED_COLUMNS
)


def create_sample_data():
    return pd.DataFrame({
        "timestamp": [
            "2026-12-28 10:00:00",
            "2026-12-28 10:01:00",
            "2026-12-28 10:02:00"
        ],
        "device_id": ["D1", "D2", "D3"],
        "source_ip": [
            "192.168.1.10",
            "192.168.1.11",
            "192.168.1.12"
        ],
        "destination_ip": [
            "192.168.1.20",
            "192.168.1.21",
            "192.168.1.22"
        ],
        "protocol": ["TCP", "UDP", "TCP"],
        "source_port": [5000, 5001, 5002],
        "destination_port": [80, 443, 22],
        "flow_duration": [10, 20, 30],
        "packets_sent": [100, 200, 300],
        "packets_received": [80, 150, 250],
        "bytes_sent": [1000, 2000, 3000],
        "bytes_received": [800, 1500, 2500],
        "label": ["normal", "attack", "normal"],
        "attack_type": ["none", "port_scan", "none"]
    })


def test_load_traffic_data(tmp_path):
    data = create_sample_data()
    file_path = tmp_path / "traffic.csv"

    data.to_csv(file_path, index=False)

    result = load_traffic_data(str(file_path))

    assert len(result) == 3
    assert list(result.columns) == REQUIRED_COLUMNS


def test_load_traffic_data_missing_columns(tmp_path):
    data = create_sample_data().drop(columns=["protocol"])
    file_path = tmp_path / "traffic.csv"

    data.to_csv(file_path, index=False)

    with pytest.raises(ValueError, match="Missing required columns"):
        load_traffic_data(str(file_path))


def test_clean_traffic_data_valid_rows():
    data = create_sample_data()

    result = clean_traffic_data(data)

    assert len(result) == 3
    assert result["timestamp"].notna().all()
    assert result["source_ip"].notna().all()


def test_clean_traffic_data_removes_invalid_rows():
    data = create_sample_data()

    data.loc[0, "timestamp"] = "invalid"
    data.loc[1, "source_port"] = 70000
    data.loc[2, "flow_duration"] = -10

    result = clean_traffic_data(data)

    assert len(result) == 0


def test_clean_traffic_data_removes_duplicates():
    data = create_sample_data()

    data = pd.concat(
        [data, data.iloc[[0]]],
        ignore_index=True
    )

    result = clean_traffic_data(data)

    assert len(result) == 3


def test_clean_traffic_data_converts_numeric_columns():
    data = create_sample_data()

    data["source_port"] = data["source_port"].astype(str)

    result = clean_traffic_data(data)

    assert pd.api.types.is_numeric_dtype(result["source_port"])


def test_clean_traffic_data_does_not_modify_original():
    data = create_sample_data()
    original = data.copy(deep=True)

    clean_traffic_data(data)

    pd.testing.assert_frame_equal(data, original)