"""The summary names the addresses behind the worst alerts."""

from __future__ import annotations

from log_sentinel.cli import format_text_report
from log_sentinel.models import Alert, AnalysisReport, Severity


def _alert(ip: str, severity: Severity = Severity.MEDIUM, evidence: int = 1) -> Alert:
    return Alert("LSX", severity, "ssh", "t", ip, evidence, "d", "T", "N", "a")


def test_order_is_severity_then_alerts_then_evidence() -> None:
    report = AnalysisReport(
        "x",
        1,
        [
            _alert("192.0.2.1", evidence=900),
            _alert("192.0.2.2"),
            _alert("192.0.2.2"),
            _alert("192.0.2.3", Severity.CRITICAL),
            _alert("192.0.2.3", Severity.LOW),
            _alert("local", Severity.CRITICAL),
            _alert("multiple", Severity.CRITICAL),
        ],
    )
    top = report.to_dict()["top_source_ips"]
    assert [r["src_ip"] for r in top] == ["192.0.2.3", "192.0.2.2", "192.0.2.1"]
    assert top[0] == {
        "src_ip": "192.0.2.3",
        "max_severity": "CRITICAL",
        "alerts": 2,
        "evidence_count": 2,
    }
    assert "Top source IPs: 192.0.2.3 (2 alert(s), CRITICAL), " in format_text_report(report)


def test_limit_and_no_addresses() -> None:
    many = AnalysisReport("x", 1, [_alert(f"192.0.2.{n}") for n in range(20)])
    assert len(many.top_source_ips()) == 5
    local = AnalysisReport("x", 1, [_alert("local")])
    assert local.top_source_ips() == []
    assert "Top source IPs" not in format_text_report(local)
