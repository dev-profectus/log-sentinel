"""Core data models for parsed log events and security alerts."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class Severity(StrEnum):
    """Alert severity levels."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class LogEvent:
    """Normalized representation of a single security-relevant log line."""

    source: str
    event_type: str
    src_ip: str
    target: str = ""
    status: str = ""
    raw: str = ""
    timestamp: float | None = None
    # Caddy only: request URI kept beyond the display limit of 'target' (LS009).
    uri: str = ""
    # Caddy only: requested virtual host, used to group upstream failures (LS010).
    host: str = ""
    # How many times it happened: rsyslog folds identical messages into one line.
    repeat: int = 1


@dataclass(frozen=True)
class Alert:
    """Security alert mapped to MITRE ATT&CK and EU NIS2 references."""

    rule_id: str
    severity: Severity
    source: str
    title: str
    src_ip: str
    evidence_count: int
    detail: str
    mitre_technique: str
    nis2_reference: str
    recommended_action: str
    # Affected service, for alerts scoped to a resource rather than a source IP (LS010).
    resource: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "source": self.source,
            "title": self.title,
            "src_ip": self.src_ip,
            "evidence_count": self.evidence_count,
            "detail": self.detail,
            "mitre_technique": self.mitre_technique,
            "nis2_reference": self.nis2_reference,
            "recommended_action": self.recommended_action,
        }
        if self.resource:
            data["resource"] = self.resource
        return data


@dataclass
class AnalysisReport:
    """Aggregated Mini-SIEM analysis output."""

    target: str
    events_parsed: int
    alerts: list[Alert] = field(default_factory=list)

    def has_at_least(self, threshold: Severity) -> bool:
        min_rank = SEVERITY_RANK[threshold]
        return any(SEVERITY_RANK[a.severity] >= min_rank for a in self.alerts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "events_parsed": self.events_parsed,
            "alerts_count": len(self.alerts),
            "alerts": [a.to_dict() for a in self.alerts],
        }
