"""Self-contained HTML incident report.

Every dynamic value goes through :func:`_e`: log lines are attacker-controlled, so
user names, URIs, hosts and even the AI summary are untrusted. The page has no
script, loads nothing and its Content-Security-Policy forbids both.
"""

from __future__ import annotations

from collections import Counter
from html import escape

from log_sentinel import __version__
from log_sentinel.models import SEVERITY_RANK, Alert, AnalysisReport, Severity

_STYLE = """
:root { color-scheme: dark; }
body { margin: 0; padding: 2rem 1rem; background: #0b101b; color: #e2e8f0;
       font: 14px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 80rem; margin: 0 auto; }
h1 { font-size: 1.5rem; margin: 0 0 .25rem; word-break: break-all; }
h2 { font-size: 1.05rem; margin: 0 0 .75rem; }
.muted { color: #94a3b8; }
section { background: #111827; border: 1px solid #1e293b; border-radius: 12px;
          padding: 1.25rem; margin-top: 1.25rem; }
.summary { display: flex; flex-wrap: wrap; gap: .75rem; margin-top: 1rem; }
.stat { border: 1px solid #1e293b; border-radius: 8px; padding: .5rem .9rem; }
.stat b { display: block; font-size: 1.35rem; }
.wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; vertical-align: top; padding: .45rem .6rem;
         border-bottom: 1px solid #1e293b; }
td { overflow-wrap: anywhere; }
th { color: #94a3b8; font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; }
pre { white-space: pre-wrap; overflow-wrap: anywhere; margin: 0; }
.CRITICAL { color: #f87171; } .HIGH { color: #fb923c; }
.MEDIUM { color: #fbbf24; } .LOW { color: #7dd3fc; }
"""

_SEVERITIES = sorted(Severity, key=SEVERITY_RANK.__getitem__, reverse=True)


def _e(value: object) -> str:
    return escape(str(value), quote=True)


def _stat(label: str, value: object, css: str = "") -> str:
    return f'<div class="stat"><b class="{css}">{_e(value)}</b>{_e(label)}</div>'


def _row(alert: Alert) -> str:
    resource = f'<br><span class="muted">{_e(alert.resource)}</span>' if alert.resource else ""
    return (
        f'<tr><td><span class="{alert.severity.value}">{_e(alert.severity.value)}</span></td>'
        f"<td><code>{_e(alert.rule_id)}</code><br>"
        f'<span class="muted">{_e(alert.source)}</span></td>'
        f"<td><code>{_e(alert.src_ip)}</code>{resource}</td>"
        f"<td>{_e(alert.title)}<br><span class=\"muted\">{_e(alert.detail)}</span><br>"
        f"<em>{_e(alert.recommended_action)}</em></td>"
        f"<td>{_e(alert.evidence_count)}</td>"
        f"<td>{_e(alert.mitre_technique)}</td><td>{_e(alert.nis2_reference)}</td></tr>"
    )


def _alerts_section(alerts: list[Alert]) -> str:
    if not alerts:
        return "<section><p>No suspicious patterns detected.</p></section>"
    columns = ("Severity", "Rule", "Source IP", "Details", "Evidence", "MITRE ATT&amp;CK", "NIS2")
    head = "".join(f"<th>{name}</th>" for name in columns)
    rows = "".join(_row(alert) for alert in alerts)
    return (
        '<section><h2>Alerts</h2><div class="wrap"><table>'
        f"<thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table></div></section>"
    )


def report_to_html(report: AnalysisReport, ai_summary: str | None = None) -> str:
    """Render the report as one standalone, ASCII-only HTML document."""
    by_severity = Counter(a.severity for a in report.alerts)
    stats = [_stat("events parsed", report.events_parsed), _stat("alerts", len(report.alerts))]
    stats += [_stat(s.value.lower(), by_severity[s], s.value) for s in _SEVERITIES]
    ai = (
        f"<section><h2>Local Ollama AI triage</h2><pre>{_e(ai_summary.strip())}</pre></section>"
        if ai_summary
        else ""
    )
    document = (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>log-sentinel incident report</title><style>{_STYLE}</style></head><body><main>"
        f"<h1>log-sentinel incident report: {_e(report.target)}</h1>"
        f'<p class="muted">Version {_e(__version__)}</p>'
        f'<div class="summary">{"".join(stats)}</div>'
        f"{_alerts_section(report.alerts)}{ai}</main></body></html>"
    )
    # Character references keep the output identical on any console encoding; lone
    # surrogates from odd input are replaced instead of crashing the write.
    return document.encode("ascii", "xmlcharrefreplace").decode("ascii")
