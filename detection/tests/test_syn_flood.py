import pandas as pd

from trinetra_detection.rules.syn_flood import (
    detect_syn_flood,
    SynFloodConfig
)


def test_detect_syn_flood():

    data = pd.DataFrame({
        "device_id": ["device_1"],
        "window_start": ["2026-12-28T10:00:00Z"],
        "flow_count": [150],
        "total_packets_sent": [900],
        "total_packets_received": [100],
        "syn_count": [850]
    })

    result = detect_syn_flood(data)

    assert len(result) == 1
    assert result["detection_type"].iloc[0] == "syn_flood"
    assert result["severity"].iloc[0] == "high"


def test_normal_traffic_not_flagged():

    data = pd.DataFrame({
        "device_id": ["device_1"],
        "window_start": ["2026-12-28T10:00:00Z"],
        "flow_count": [20],
        "total_packets_sent": [100],
        "total_packets_received": [200],
        "syn_count": [10]
    })

    result = detect_syn_flood(data)

    assert len(result) == 0


def test_custom_thresholds():

    data = pd.DataFrame({
        "device_id": ["device_1"],
        "window_start": ["2026-12-28T10:00:00Z"],
        "flow_count": [20],
        "total_packets_sent": [100],
        "total_packets_received": [100],
        "syn_count": [90]
    })

    config = SynFloodConfig(
        min_syn_count=80,
        min_syn_ratio=0.40,
        min_flow_count=10
    )

    result = detect_syn_flood(data, config)

    assert len(result) == 1