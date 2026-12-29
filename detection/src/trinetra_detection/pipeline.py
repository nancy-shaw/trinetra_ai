from pathlib import Path
from collections import Counter
import hashlib
import requests
import pandas as pd

from trinetra_detection.preprocessing import load_traffic_data, clean_traffic_data
from trinetra_detection.feature_extraction import extract_flow_features, extract_window_features
from trinetra_detection.rules.syn_flood import detect_syn_flood
from trinetra_detection.rules.large_upload import detect_large_upload
from trinetra_detection.ml.anomaly_detector import TrafficAnomalyDetector
from trinetra_detection.threat_scoring import calculate_threat_scores


BASE_DIR = Path(__file__).resolve().parents[3]
CSV_PATH = BASE_DIR / "network" / "capture" / "sample_data" / "sample_traffic_20col.csv"
API_URL = "http://127.0.0.1:8000/api/ingest"


def main():
    print("\n========== TRINETRA DETECTION PIPELINE ==========")

    if not CSV_PATH.exists():
        raise FileNotFoundError(f"CSV not found: {CSV_PATH}")

    # 1. Load and clean traffic
    raw = load_traffic_data(str(CSV_PATH))
    data = clean_traffic_data(raw)
    print(f"[1] Cleaned traffic: {len(data)} rows")

    # 2. Extract flow and window features
    flows = extract_flow_features(data)
    windows = extract_window_features(data, window="60s")

    print(f"[2] Flow features: {len(flows)}")
    print(f"[2] Traffic windows: {len(windows)}")

    # 3. Rule-based detection
    if "syn_count" not in windows.columns:
        windows["syn_count"] = 0

    windows["syn_count"] = windows["syn_count"].fillna(0)

    syn_alerts = detect_syn_flood(windows)

    # Large upload detector expects bytes_sent
    windows["bytes_sent"] = windows["total_bytes_sent"]
    upload_alerts = detect_large_upload(windows)

    detections = pd.concat(
        [syn_alerts, upload_alerts],
        ignore_index=True
    )

    print(f"[3] SYN Flood detections: {len(syn_alerts)}")
    print(f"[3] Large Upload detections: {len(upload_alerts)}")

    # 4. ML anomaly detection
    model = TrafficAnomalyDetector()

    labels = data["label"].astype(str).str.lower()
    normal_mask = labels.isin(["normal", "benign", "0"])

    normal_flows = flows.loc[normal_mask].copy()

    if len(normal_flows) >= 2:
        model.fit(normal_flows)
        predictions = model.predict(flows)
        anomalies = predictions[predictions["is_anomaly"] == True]
        print(f"[4] ML anomalies: {len(anomalies)}")
    else:
        anomalies = pd.DataFrame()
        print("[4] ML skipped: insufficient normal training samples")

    # 5. Prepare threat scoring
    if not detections.empty:
        detections["confidence"] = 0.90
        scores = calculate_threat_scores(detections)
        score_map = dict(zip(scores["device_id"], scores["threat_score"]))
    else:
        scores = pd.DataFrame()
        score_map = {}

    print(f"[5] Devices with rule detections: {len(score_map)}")

    # 6. Register observed source IPs
    device_ips = (
        data.groupby("device_id")["source_ip"]
        .agg(lambda x: x.mode().iloc[0] if not x.mode().empty else x.iloc[0])
        .to_dict()
    )

    devices = []
    for device_id, ip in device_ips.items():
        item = {"ip_address": str(ip), "device_type": "endpoint"}
        if isinstance(device_id, str) and len(device_id) == 17:
            item["mac_address"] = device_id
        devices.append(item)

    response = requests.post(
        f"{API_URL}/devices",
        json=devices,
        timeout=10
    )
    response.raise_for_status()
    print(f"[6] Device registration: {response.json()}")

    # 7. Send supported rule detections
    sent = 0

    for _, row in detections.iterrows():
        device_id = row["device_id"]
        device_ip = device_ips.get(device_id)

        if not device_ip:
            print(f"Skipping detection: no IP mapping for {device_id}")
            continue

        detection_type = str(row["detection_type"])
        category_map = {
            "syn_flood": "SYN Flood",
            "large_upload": "Large Upload"
        }

        category = category_map.get(detection_type)
        if not category:
            continue

        timestamp = row.get("window_start")
        if pd.isna(timestamp):
            timestamp = pd.Timestamp.now(tz="UTC")
        else:
            timestamp = pd.Timestamp(timestamp)
            if timestamp.tzinfo is None:
                timestamp = timestamp.tz_localize("UTC")
            else:
                timestamp = timestamp.tz_convert("UTC")

        identity = f"{device_id}|{detection_type}|{timestamp.isoformat()}"
        external_id = "ml-" + hashlib.sha256(identity.encode()).hexdigest()[:24]

        payload = [{
            "external_id": external_id,
            "device_ip": str(device_ip),
            "category": category,
            "severity": str(row["severity"]).lower(),
            "detection_source": "ml-detection",
            "threat_score": score_map.get(device_id, 0) / 100,
            "detected_at": timestamp.isoformat()
        }]

        result = requests.post(
            f"{API_URL}/alerts",
            json=payload,
            timeout=10
        )
        result.raise_for_status()
        sent += result.json().get("created", 0)

    # 8. Send ML anomaly alerts to backend
    ml_sent = 0

    for _, row in anomalies.iterrows():
        device_id = row["device_id"]
        device_ip = device_ips.get(device_id)

        if not device_ip:
            continue

        timestamp = pd.Timestamp(row["timestamp"])
        if timestamp.tzinfo is None:
            timestamp = timestamp.tz_localize("UTC")
        else:
            timestamp = timestamp.tz_convert("UTC")

        identity = f"{device_id}|ml_anomaly|{timestamp.isoformat()}"
        external_id = "ml-" + hashlib.sha256(identity.encode()).hexdigest()[:24]

        payload = [{
            "external_id": external_id,
            "device_ip": str(device_ip),
            "category": "ML Anomaly",
            "severity": "medium",
            "detection_source": "ml-detection",
            "detected_at": timestamp.isoformat()
        }]

        result = requests.post(
            f"{API_URL}/alerts",
            json=payload,
            timeout=10
        )
        result.raise_for_status()
        ml_sent += result.json().get("created", 0)

    print(f"[8] ML anomaly alerts created: {ml_sent}")
    print(f"[7] Alerts created in backend: {sent}")
    print(f"[7] ML anomalies retained internally: {len(anomalies)}")
    print("\n========== PIPELINE COMPLETED ==========")


if __name__ == "__main__":
    main()
