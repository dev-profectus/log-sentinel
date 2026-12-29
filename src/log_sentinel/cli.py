"""Command-line interface for log-sentinel Mini-SIEM."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

from log_sentinel import __version__
from log_sentinel.detector import DetectionThresholds, detect_alerts, validate_allowlist
from log_sentinel.html_report import report_to_html
from log_sentinel.models import AnalysisReport, Severity
from log_sentinel.ollama_client import OllamaError, summarize_alerts
from log_sentinel.parsers import parse_log_file
from log_sentinel.sarif import report_to_sarif
from log_sentinel.state import DEFAULT_STATE_WINDOW, EventWindow, StateError


def format_text_report(report: AnalysisReport, ai_summary: str | None = None) -> str:
    """Render human-readable incident summary."""
    lines = [
        f"=== log-sentinel: {report.target} ===",
        f"Events parsed: {report.events_parsed} | Alerts triggered: {len(report.alerts)}",
    ]
    if not report.alerts:
        lines.append("  [OK] No suspicious patterns detected.")
        return "\n".join(lines)

    if top := report.top_source_ips():
        shown = ", ".join(
            f"{r['src_ip']} ({r['alerts']} alert(s), {r['max_severity']})" for r in top
        )
        lines.append(f"Top source IPs: {shown}")

    for a in report.alerts:
        lines.append(f"  [{a.severity.value:<8}] {a.rule_id} ({a.source}) | src={a.src_ip}")
        lines.append(f"             {a.title} — {a.detail}")
        lines.append(f"             MITRE:  {a.mitre_technique} | {a.nis2_reference}")
        lines.append(f"             Action: {a.recommended_action}")

    if ai_summary:
        lines.append("")
        lines.append("=== Local Ollama AI Triage ===")
        lines.append(ai_summary)

    return "\n".join(lines)


# Characters that would end a table cell, start formatting or open an HTML tag.
_MARKDOWN_ESCAPES = str.maketrans(
    {c: f"\\{c}" for c in "\\`*_[]|~"} | {"&": "&amp;", "<": "&lt;", ">": "&gt;"}
)


_WWW_RE = re.compile(r"(www)\.", re.IGNORECASE)


def _one_line(text: str) -> str:
    return "".join(ch if ch.isprintable() else " " for ch in text)


def _md_escape(text: str) -> str:
    """Make log-derived text safe inside a table cell of a ticket or Job Summary."""
    # GitHub links bare URLs and "www." names; the backslash stops it and is not shown.
    escaped = _one_line(text).translate(_MARKDOWN_ESCAPES).replace("://", ":\\//")
    escaped = _WWW_RE.sub(r"\1\\.", escaped)
    # The zero-width space stops a user name such as "@someone" from notifying that account.
    return escaped.replace("@", "@​")


def _fenced(text: str) -> list[str]:
    """Quote model output verbatim: it is derived from logs, so no link or image may render."""
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return [f"{fence}text", text.strip(), fence]


def format_markdown_report(report: AnalysisReport, ai_summary: str | None = None) -> str:
    """Render a GitHub-Flavored Markdown report for incident tickets and CI summaries."""
    target = _one_line(report.target).replace("`", "'")
    counts = Counter(a.severity for a in report.alerts)
    lines = [
        f"## log-sentinel Report: `{target}`",
        "",
        f"Events parsed: **{report.events_parsed}** | Alerts: **{len(report.alerts)}**",
        "",
        " · ".join(f"**{s.value}** {counts[s]}" for s in reversed(Severity)),
        "",
    ]
    if not report.alerts:
        lines.append("No suspicious patterns detected.")
        return "\n".join(lines)

    lines.append("| Rule ID | MITRE | Severity | Count | Description |")
    lines.append("| :--- | :--- | :--- | ---: | :--- |")
    for a in report.alerts:
        resource = f", resource {a.resource}" if a.resource else ""
        description = (
            f"{a.title}: {a.detail} Source: {a.src_ip} ({a.source}){resource}. {a.nis2_reference}"
        )
        lines.append(
            f"| {a.rule_id} | {_md_escape(a.mitre_technique)} | {a.severity.value} | "
            f"{a.evidence_count} | {_md_escape(description)} |"
        )

    if ai_summary:
        lines.extend(["", "### Local Ollama AI Triage", "", *_fenced(ai_summary)])

    return "\n".join(lines)


def format_jsonl_report(report: AnalysisReport, ai_summary: str | None = None) -> str:
    """Render JSON Lines for log shippers: one object per alert, then one summary object."""
    records = [{"type": "alert", "target": report.target, **a.to_dict()} for a in report.alerts]
    summary = report.to_dict()
    del summary["alerts"]
    if ai_summary:
        summary["ai_summary"] = ai_summary
    records.append({"type": "summary", **summary})
    # ensure_ascii (the default) keeps U+2028 and friends from splitting a record.
    return "\n".join(json.dumps(record) for record in records)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-sentinel",
        description="Deterministic Mini-SIEM for SSH, UFW, Caddy, Nginx/Apache and AdGuard logs.",
    )
    parser.add_argument("target", type=Path, help="Path to a log file to analyze.")
    parser.add_argument(
        "--source",
        choices=("auto", "ssh", "ufw", "caddy", "combined", "adguard"),
        default="auto",
        help="Log source format; combined is Nginx/Apache (default: auto).",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "jsonl", "markdown", "sarif", "html"),
        default="text",
        help="Output format: text, json, jsonl, markdown, sarif (2.1.0) or html (default: text).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Optional file path to write the rendered report instead of stdout.",
    )
    parser.add_argument(
        "--allowlist",
        default="",
        help="Comma-separated trusted IPs or CIDRs to ignore (e.g. 192.0.2.10,100.64.0.0/10).",
    )
    parser.add_argument(
        "--window-seconds",
        type=int,
        default=None,
        help="Optional sliding correlation window in seconds (e.g. 300).",
    )
    parser.add_argument(
        "--state",
        type=Path,
        default=None,
        help=(
            "Remember events in this file between runs, to catch slow attacks. It holds "
            "addresses and user names."
        ),
    )
    parser.add_argument(
        "--state-window",
        type=int,
        default=DEFAULT_STATE_WINDOW,
        help=f"Seconds that --state remembers (default: {DEFAULT_STATE_WINDOW}).",
    )
    parser.add_argument(
        "--ssh-threshold",
        type=int,
        default=5,
        help="Failed SSH attempts threshold for LS001 (default: 5).",
    )
    parser.add_argument(
        "--ai",
        action="store_true",
        help="Generate an optional incident summary using a local Ollama server.",
    )
    parser.add_argument(
        "--ollama-url",
        default=os.getenv("OLLAMA_URL", "http://127.0.0.1:11434"),
        help="Local Ollama base URL (default: $OLLAMA_URL or http://127.0.0.1:11434).",
    )
    parser.add_argument(
        "--ollama-model",
        default=os.getenv("OLLAMA_MODEL", "llama3.2:3b"),
        help="Local Ollama model name (default: $OLLAMA_MODEL or llama3.2:3b).",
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
    if args.window_seconds is not None and args.window_seconds < 1:
        print("Error: --window-seconds must be >= 1", file=sys.stderr)
        return 2
    if args.ssh_threshold < 1:
        print("Error: --ssh-threshold must be >= 1", file=sys.stderr)
        return 2

    raw_allow = [i.strip() for i in args.allowlist.split(",") if i.strip()]
    try:
        allow_tuple = tuple(validate_allowlist(raw_allow))
    except ValueError as exc:
        print(f"Error: Invalid --allowlist entry: {exc}", file=sys.stderr)
        return 2

    thresholds = DetectionThresholds(
        ssh_fail_threshold=args.ssh_threshold,
        window_seconds=args.window_seconds,
        allowlist=allow_tuple,
    )

    try:
        events = parse_log_file(args.target, source=args.source)
    except OSError as exc:
        # Exit 2, not a traceback (exit 1 would read as "alerts found" under --fail-on).
        print(f"Error: Cannot read log file {args.target}: {exc.strerror or exc}", file=sys.stderr)
        return 2
    window: EventWindow | None = None
    if args.state is None:
        alerts = detect_alerts(events, thresholds=thresholds)
    else:
        # A state file named as the log or the report would be overwritten.
        others = [p.resolve() for p in (args.target, args.output) if p is not None]
        if args.state.resolve() in others:
            print("Error: --state must be a file of its own", file=sys.stderr)
            return 2
        try:
            window = EventWindow(args.state_window)
            window.load(args.state)
            alerts = window.analyze(events, thresholds)
        except StateError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    report = AnalysisReport(
        target=str(args.target),
        events_parsed=len(events),
        alerts=alerts,
    )

    ai_summary: str | None = None
    if args.ai and args.format == "sarif":
        # SARIF output stays deterministic, so the AI triage is not requested at all.
        print("Warning: --ai is ignored with --format sarif.", file=sys.stderr)
    elif args.ai and alerts:
        try:
            ai_summary = summarize_alerts(
                alerts,
                ollama_url=args.ollama_url,
                model=args.ollama_model,
            )
        except OllamaError as exc:
            print(f"Warning: {exc}", file=sys.stderr)

    if args.format == "json":
        payload = report.to_dict()
        if ai_summary:
            payload["ai_summary"] = ai_summary
        rendered = json.dumps(payload, indent=2)
    elif args.format == "jsonl":
        rendered = format_jsonl_report(report, ai_summary=ai_summary)
    elif args.format == "markdown":
        rendered = format_markdown_report(report, ai_summary=ai_summary)
    elif args.format == "sarif":
        rendered = json.dumps(report_to_sarif(report), indent=2)
    elif args.format == "html":
        rendered = report_to_html(report, ai_summary=ai_summary)
    else:
        rendered = format_text_report(report, ai_summary=ai_summary)

    if args.output is not None:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"Error: Cannot write {args.output}: {exc.strerror or exc}", file=sys.stderr)
            return 2
    else:
        print(rendered)

    if window is not None:
        # Last: what is remembered is not reported again, so the report must be out by now.
        try:
            window.save(args.state)
        except StateError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if args.fail_on != "none":
        threshold = Severity(args.fail_on.upper())
        if report.has_at_least(threshold):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
