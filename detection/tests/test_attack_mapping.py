import pytest

from trinetra_detection.mitre.attack_mapping import (
    get_mitre_mapping,
    get_all_mitre_mappings,
    attach_mitre_mapping
)


def test_password_guessing_mapping():

    result = get_mitre_mapping("password_guessing")

    assert result["technique_id"] == "T1110"
    assert result["technique_name"] == "Brute Force"
    assert result["tactic"] == "Credential Access"


def test_syn_flood_mapping():

    result = get_mitre_mapping("syn_flood")

    assert result["technique_id"] == "T1498"
    assert result["tactic"] == "Impact"


def test_large_upload_mapping():

    result = get_mitre_mapping("large_upload")

    assert result["technique_id"] == "T1041"
    assert result["tactic"] == "Exfiltration"


def test_unknown_detection():

    result = get_mitre_mapping("unknown_detection")

    assert result is None


def test_case_insensitive_mapping():

    result = get_mitre_mapping("PASSWORD_GUESSING")

    assert result["technique_id"] == "T1110"


def test_all_mappings():

    result = get_all_mitre_mappings()

    assert len(result) == 3
    assert "syn_flood" in result
    assert "password_guessing" in result
    assert "large_upload" in result


def test_attach_mitre_mapping():

    alert = {
        "device_id": "D1",
        "detection_type": "password_guessing",
        "severity": "high"
    }

    result = attach_mitre_mapping(alert)

    assert result["mitre_attack"]["technique_id"] == "T1110"
    assert alert.get("mitre_attack") is None


def test_attach_unknown_mapping():

    alert = {
        "device_id": "D1",
        "detection_type": "ml_anomaly"
    }

    result = attach_mitre_mapping(alert)

    assert result["mitre_attack"] is None


def test_invalid_detection_type():

    with pytest.raises(TypeError):
        get_mitre_mapping(None)