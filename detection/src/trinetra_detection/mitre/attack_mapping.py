from typing import Optional


MITRE_ATTACK_MAPPING = {
    "password_guessing": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Repeated failed authentication attempts "
            "may indicate brute-force activity."
        )
    },

    "syn_flood": {
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "tactic": "Impact",
        "description": (
            "High SYN traffic may indicate an attempt "
            "to disrupt network availability."
        )
    },

    "large_upload": {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": (
            "Unusually large outbound transfers may warrant "
            "investigation for possible data exfiltration."
        )
    }
}


def get_mitre_mapping(
    detection_type: str
) -> Optional[dict]:
    """
    Return the MITRE ATT&CK mapping for a detection type.

    Returns None when no mapping is available.
    """

    if not isinstance(detection_type, str):
        raise TypeError("detection_type must be a string")

    detection_type = detection_type.strip().lower()

    mapping = MITRE_ATTACK_MAPPING.get(detection_type)

    return mapping.copy() if mapping else None


def get_all_mitre_mappings() -> dict:
    """
    Return all available MITRE ATT&CK mappings.
    """

    return {
        detection_type: mapping.copy()
        for detection_type, mapping
        in MITRE_ATTACK_MAPPING.items()
    }


def attach_mitre_mapping(alert: dict) -> dict:
    """
    Attach MITRE ATT&CK information to an alert.
    """

    if not isinstance(alert, dict):
        raise TypeError("Alert must be a dictionary")

    result = alert.copy()

    detection_type = result.get("detection_type")

    mapping = get_mitre_mapping(detection_type)

    if mapping is None:
        result["mitre_attack"] = None
    else:
        result["mitre_attack"] = {
            "technique_id": mapping["technique_id"],
            "technique_name": mapping["technique_name"]
        }

    return result