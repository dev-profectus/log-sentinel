"""Command-line interface for log-sentinel Mini-SIEM."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from log_sentinel import __version__
from log_sentinel.detector import detect_alerts
from log_sentinel.models import AnalysisReport, Severity
from log_sentinel.parsers import parse_log_file


def format_text_report(report: AnalysisReport) -> str:
    """Render human-readable incident summary."""
    lines = [
        f"=== log-sentinel: {report.target} ===",
        f"Events parsed: {report.events_parsed} | Alerts triggered: {len(report.alerts)}",
    ]
    if not report.alerts:
        lines.append("  [OK] No suspicious patterns detected.")
        return "\n".join(lines)

    for a in report.alerts:
        lines.append(f"  [{a.severity.value:<8}] {a.rule_id} ({a.source}) | src={a.src_ip}")
        lines.append(f"             {a.title} — {a.detail}")
        lines.append(f"             MITRE:  {a.mitre_technique} | {a.nis2_reference}")
        lines.append(f"             Action: {a.recommended_action}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-sentinel",
        description="Deterministic Mini-SIEM log analyzer (SSH, UFW, Caddy, AdGuard).",
    )
    parser.add_argument("target", type=Path, help="Path to a log file to analyze.")
    parser.add_argument(
        "--source",
        choices=("auto", "ssh", "ufw", "caddy", "adguard"),
        default="auto",
        help="Log source format (default: auto).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical", "none"),
        default="high",
        help="Exit code 1 if any alert meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target.is_file():
        print(f"Error: Log file not found: {args.target}", file=sys.stderr)
        return 2

    events = parse_log_file(args.target, source=args.source)
    alerts = detect_alerts(events)
    report = AnalysisReport(
        target=str(args.target),
        events_parsed=len(events),
        alerts=alerts,
    )

    if args.format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_text_report(report))

    if args.fail_on != "none":
        threshold = Severity(args.fail_on.upper())
        if report.has_at_least(threshold):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
