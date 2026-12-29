from dataclasses import dataclass, asdict
from typing import Optional


@dataclass
class MitreAttack:
    technique_id: Optional[str] = None
    technique_name: Optional[str] = None


@dataclass
class Alert:
    device_id: Optional[str]
    device_ip: Optional[str]
    source_ip: Optional[str]
    destination_ip: Optional[str]
    detection_type: str
    severity: str
    threat_score: int
    confidence: float
    description: str
    source: str
    timestamp: str
    mitre_attack: Optional[MitreAttack]
    evidence: dict

    def to_dict(self):
        return asdict(self)

    def validate(self):

        if not 0 <= self.threat_score <= 100:
            raise ValueError(
                "Threat score must be between 0 and 100"
            )

        if not 0 <= self.confidence <= 1:
            raise ValueError(
                "Confidence must be between 0 and 1"
            )

        if self.severity not in {
            "low", "medium", "high", "critical"
        }:
            raise ValueError("Invalid severity")

        if self.source not in {
            "rule_engine", "ml_model", "hybrid"
        }:
            raise ValueError("Invalid detection source")

        if not isinstance(self.evidence, dict):
            raise ValueError("Evidence must be a dictionary")

        return True