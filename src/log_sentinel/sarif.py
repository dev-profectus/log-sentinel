"""SARIF 2.1.0 serializer for CI code scanning and SIEM ingestion pipelines."""

from __future__ import annotations

import hashlib
import os
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import quote

from log_sentinel import __version__
from log_sentinel.models import SEVERITY_RANK, Alert, AnalysisReport, Severity

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)
INFORMATION_URI = "https://github.com/dev-profectus/log-sentinel"
SRCROOT = "%SRCROOT%"
FINGERPRINT_KEY = "logSentinel/v1"

SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}

# GitHub Code Scanning ranks results by a numeric CVSS-like "security-severity" string.
SECURITY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}

_SEVERITY_ORDER = sorted(Severity, key=lambda s: -SEVERITY_RANK[s])


def mitre_tag(technique: str) -> str:
    """'T1595.003 (Active Scanning: ...)' -> 'mitre:T1595.003'."""
    return f"mitre:{technique.split(' ', 1)[0]}"


def nis2_tag(reference: str) -> str:
    """'NIS2 Art. 21(2)(b) - Incident handling' -> 'nis2:Art. 21(2)(b)'."""
    article = reference.removeprefix("NIS2 ").split(" - ", 1)[0].strip()
    return f"nis2:{article}"


def artifact_location(target: str, base_dir: Path | None = None) -> dict[str, str]:
    """Return a SARIF artifactLocation relative to the workspace (cwd) when possible."""
    base = Path(os.path.abspath(base_dir or Path.cwd()))
    path = Path(os.path.abspath(target))
    try:
        rel = path.relative_to(base)
    except ValueError:
        return {"uri": path.as_uri()}
    return {"uri": quote(rel.as_posix()), "uriBaseId": SRCROOT}


def _fingerprint(alert: Alert) -> str:
    """Stable identity of an alert across runs, so CI can deduplicate repeated findings."""
    key = f"{alert.rule_id}|{alert.source}|{alert.src_ip}"
    if alert.resource:
        key += f"|{alert.resource}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def _rule_descriptor(alert: Alert) -> dict[str, Any]:
    return {
        "id": alert.rule_id,
        "name": alert.rule_id,
        "shortDescription": {"text": alert.title},
        "fullDescription": {
            "text": f"{alert.title} ({alert.mitre_technique}; {alert.nis2_reference})."
        },
        "defaultConfiguration": {"level": SARIF_LEVEL[alert.severity]},
        "properties": {
            "tags": [
                "security",
                alert.source,
                mitre_tag(alert.mitre_technique),
                nis2_tag(alert.nis2_reference),
            ],
            "security-severity": SECURITY_SEVERITY[alert.severity],
            "severity": alert.severity.value,
            "mitre_technique": alert.mitre_technique,
            "nis2_reference": alert.nis2_reference,
        },
    }


def deterministic_summary(report: AnalysisReport) -> dict[str, Any]:
    """Counts-only summary (no timestamps or AI output) so identical input gives identical SARIF."""
    by_severity = Counter(a.severity for a in report.alerts)
    by_rule = Counter(a.rule_id for a in report.alerts)
    severity_counts = {s.value: by_severity.get(s, 0) for s in _SEVERITY_ORDER}
    parts = ", ".join(f"{n} {sev}" for sev, n in severity_counts.items() if n)
    text = (
        f"{len(report.alerts)} alert(s) from {report.events_parsed} parsed event(s)"
        + (f": {parts}." if parts else ".")
    )
    return {
        "text": text,
        "events_parsed": report.events_parsed,
        "alerts_count": len(report.alerts),
        "alerts_by_severity": severity_counts,
        "alerts_by_rule": dict(sorted(by_rule.items())),
    }


def report_to_sarif(report: AnalysisReport, base_dir: Path | None = None) -> dict[str, Any]:
    """Convert an AnalysisReport into a SARIF 2.1.0 log with one run."""
    descriptors: dict[str, dict[str, Any]] = {}
    for alert in report.alerts:
        descriptors.setdefault(alert.rule_id, _rule_descriptor(alert))
    rule_ids = sorted(descriptors)
    rule_index = {rule_id: idx for idx, rule_id in enumerate(rule_ids)}
    location = artifact_location(report.target, base_dir)

    results = [
        {
            "ruleId": alert.rule_id,
            "ruleIndex": rule_index[alert.rule_id],
            "level": SARIF_LEVEL[alert.severity],
            "message": {
                "text": (
                    f"[{alert.src_ip}] {alert.title}: {alert.detail} "
                    f"Action: {alert.recommended_action}"
                )
            },
            "locations": [{"physicalLocation": {"artifactLocation": dict(location)}}],
            "partialFingerprints": {FINGERPRINT_KEY: _fingerprint(alert)},
            "properties": {
                "src_ip": alert.src_ip,
                "source": alert.source,
                "evidence_count": alert.evidence_count,
                "tags": [mitre_tag(alert.mitre_technique), nis2_tag(alert.nis2_reference)],
            },
        }
        for alert in report.alerts
    ]

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "log-sentinel",
                        "version": __version__,
                        "semanticVersion": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": [descriptors[r] for r in rule_ids],
                    }
                },
                "results": results,
                "properties": {"summary": deterministic_summary(report)},
            }
        ],
    }
