"""Template-based plain-English incident text. No external AI service."""
from ..models import Alert

TEMPLATES = {
    "Large Upload": (
        "sent an unusually large amount of data",
        "Sensitive files may be leaving the network.",
        "Check what was sent and where, and confirm with the device owner.",
    ),
    "ARP Spoofing": (
        "appeared to claim another device's network address",
        "Traffic between other devices could be read or altered.",
        "Verify the device's MAC address and isolate it if it is not recognised.",
    ),
    "Port Scan": (
        "probed many network ports",
        "This can be reconnaissance before an attack.",
        "Confirm whether an authorised scan was running.",
    ),
    "Password Guessing": (
        "was linked to repeated failed login attempts",
        "An account could be taken over.",
        "Review login logs, reset affected passwords and enable multi-factor authentication.",
    ),
    "SYN Flood": (
        "was linked to a high volume of incomplete connection requests",
        "A service could become slow or unavailable.",
        "Check service health and identify the traffic source and target.",
    ),
}
FALLBACK = (
    "showed activity flagged as suspicious",
    "The impact is not yet known.",
    "Investigate the device before taking action.",
)


def build_report(alert: Alert) -> dict[str, str]:
    behaviour, impact, advice = TEMPLATES.get(alert.category, FALLBACK)
    note = " This is simulated sample data." if alert.data_source == "simulated" else ""
    return {
        "explanation": (
            f"{alert.device.hostname} ({alert.device.ip_address}) {behaviour}. "
            f"Reported by {alert.detection_source} as {alert.category}.{note}"
        ),
        "impact": impact,
        "recommendation": advice,
    }
