"""Tests for PCAP -> 20-column common traffic CSV exporter."""

import csv
from pathlib import Path

from capture.export_csv import COMMON_CSV_COLUMNS, export_pcap_to_csv
from capture.generate_pcaps import ATTACKER_MAC, GATEWAY_IP, GATEWAY_MAC, PHONE_MAC, generate_all


def test_export_pcap_to_nancy_csv_columns_and_labels(tmp_path: Path):
    paths = generate_all(output_dir=tmp_path)
    out_csv = tmp_path / "traffic_for_ml.csv"
    count = export_pcap_to_csv(paths["demo"], out_csv, gateway_ip=GATEWAY_IP, gateway_mac=GATEWAY_MAC)
    assert count > 0

    with out_csv.open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        assert reader.fieldnames == COMMON_CSV_COLUMNS
        assert len(COMMON_CSV_COLUMNS) == 20
        rows = list(reader)

    labels = {r["label"] for r in rows}
    attack_types = {r["attack_type"] for r in rows}
    assert "normal" in labels
    assert "attack" in labels
    assert "port_scan" in attack_types
    assert "arp_spoofing" in attack_types
    assert "none" in attack_types

    # Verify ARP spoofing rows attribute to attacker MAC, never legitimate gateway/phone
    spoof_rows = [r for r in rows if r["attack_type"] == "arp_spoofing"]
    assert len(spoof_rows) >= 2
    assert all(r["device_id"] == ATTACKER_MAC for r in spoof_rows)
    # Non-TCP rows leave syn_count and ack_count null (empty CSV cell)
    assert all(r["syn_count"] == "" and r["ack_count"] == "" for r in spoof_rows)

    legit_arp_rows = [r for r in rows if r["protocol"] == "ARP" and r["device_id"] in (GATEWAY_MAC, PHONE_MAC)]
    assert len(legit_arp_rows) >= 1
    assert all(r["label"] == "normal" and r["attack_type"] == "none" for r in legit_arp_rows)

    # Verify TCP port_scan rows record exact observable counts & leave failed_connection_count null
    scan_rows = [r for r in rows if r["attack_type"] == "port_scan"]
    assert len(scan_rows) >= 20
    assert all(int(r["syn_count"]) == 1 for r in scan_rows)
    assert all(int(r["ack_count"]) == 0 for r in scan_rows)
    assert all(int(r["unique_destination_ports"]) >= 20 for r in scan_rows)
    assert all(int(r["connection_count"]) >= 20 for r in scan_rows)
    assert all(r["failed_connection_count"] == "" for r in rows)

    # Verify normal HTTPS rows have both SYN and ACK observed
    https_rows = [r for r in rows if r["protocol"] == "TCP" and r["destination_port"] == "443" and r["label"] == "normal"]
    assert len(https_rows) >= 1
    assert all(int(r["syn_count"]) == 1 and int(r["ack_count"]) >= 2 for r in https_rows)

    # Validate numeric bounds expected by Nancy's clean_traffic_data()
    for r in rows:
        assert 0 <= int(r["source_port"]) <= 65535
        assert 0 <= int(r["destination_port"]) <= 65535
        assert float(r["flow_duration"]) >= 0
        assert int(r["packets_sent"]) >= 0
        assert int(r["packets_received"]) >= 0
        assert int(r["bytes_sent"]) >= 0
        assert int(r["bytes_received"]) >= 0
        assert int(r["connection_count"]) >= 1
        assert int(r["unique_destination_ips"]) >= 1
