import pandas as pd
import pytest

from trinetra_detection.feature_extraction import (
    extract_flow_features,
    extract_window_features
)


def test_extract_flow_features():

    data = pd.DataFrame({
        "bytes_sent": [10000],
        "bytes_received": [2000],
        "packets_sent": [100],
        "packets_received": [50],
        "flow_duration": [10.0]
    })

    result = extract_flow_features(data)

    assert result["total_bytes"].iloc[0] == 12000
    assert result["total_packets"].iloc[0] == 150

    assert result["outbound_inbound_ratio"].iloc[0] == pytest.approx(
        10000 / 2001
    )

    assert result["avg_packet_size"].iloc[0] == pytest.approx(
        12000 / 151
    )

    assert result["packet_rate"].iloc[0] == 15
    assert result["byte_rate"].iloc[0] == 1200


def test_extract_window_features():

    data = pd.DataFrame({
        "timestamp": [
            "2026-12-28T10:00:01Z",
            "2026-12-28T10:00:10Z",
            "2026-12-28T10:00:20Z"
        ],

        "device_id": ["device_1"] * 3,

        "source_ip": ["192.168.1.10"] * 3,

        "destination_ip": [
            "192.168.1.20",
            "192.168.1.21",
            "192.168.1.22"
        ],

        "destination_port": [80, 443, 8080],

        "bytes_sent": [1000, 2000, 3000],
        "bytes_received": [500, 500, 500],

        "packets_sent": [10, 20, 30],
        "packets_received": [5, 5, 5]
    })

    result = extract_window_features(data)

    assert len(result) == 1

    assert result["flow_count"].iloc[0] == 3

    assert result["unique_destination_ports"].iloc[0] == 3

    assert result["unique_destination_ips"].iloc[0] == 3

    assert result["total_bytes_sent"].iloc[0] == 6000

    assert result["total_bytes_received"].iloc[0] == 1500

    assert result["total_packets"].iloc[0] == 75