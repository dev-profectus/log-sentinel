"""Edge cases for ``--format markdown``: empty reports, mixed severities, odd characters."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from log_sentinel.cli import format_markdown_report, main
from log_sentinel.models import Alert, AnalysisReport, Severity

SEPARATOR = re.compile(r"(?<!\\)(?:\\\\)*\|")


def _alert(
    rule_id: str = "LS001",
    severity: Severity = Severity.HIGH,
    detail: str = "5 failed logins.",
    resource: str = "",
) -> Alert:
    return Alert(
        rule_id=rule_id,
        severity=severity,
        source="ssh",
        title="Brute force",
        src_ip="198.51.100.7",
        evidence_count=5,
        detail=detail,
        mitre_technique="T1110 (Brute Force)",
        nis2_reference="NIS2 Art. 21(2)(b)",
        recommended_action="Block",
        resource=resource,
    )


def _rows(markdown: str) -> list[str]:
    return [line for line in markdown.splitlines() if line.startswith("| LS")]


# --- zero alerts -----------------------------------------------------------------------------


def test_zero_alerts_and_zero_events() -> None:
    markdown = format_markdown_report(AnalysisReport("empty.log", 0))
    assert markdown.splitlines()[0] == "## log-sentinel Report: `empty.log`"
    assert "Events parsed: **0** | Alerts: **0**" in markdown
    assert "**CRITICAL** 0 · **HIGH** 0 · **MEDIUM** 0 · **LOW** 0" in markdown
    assert markdown.endswith("No suspicious patterns detected.")
    assert _rows(markdown) == []


def test_cli_markdown_without_alerts_exits_zero_and_writes_file(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    log.write_text("nothing to see\n", encoding="utf-8")
    target = tmp_path / "out" / "report.md"
    assert main([str(log), "--format", "markdown", "-o", str(target)]) == 0
    markdown = target.read_text(encoding="utf-8")
    assert markdown.endswith("No suspicious patterns detected.\n")
    assert "| Rule ID |" not in markdown


def test_cli_markdown_on_empty_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "auth.log"
    log.write_text("", encoding="utf-8")
    assert main([str(log), "--format", "markdown"]) == 0
    assert "Events parsed: **0** | Alerts: **0**" in capsys.readouterr().out


# --- mixed severities ------------------------------------------------------------------------


def test_mixed_severities_are_counted_in_descending_order() -> None:
    alerts = [
        _alert("LS001", Severity.LOW),
        _alert("LS002", Severity.CRITICAL),
        _alert("LS003", Severity.HIGH),
        _alert("LS004", Severity.HIGH),
        _alert("LS005", Severity.MEDIUM),
    ]
    markdown = format_markdown_report(AnalysisReport("auth.log", 42, alerts))
    assert "Events parsed: **42** | Alerts: **5**" in markdown
    assert "**CRITICAL** 1 · **HIGH** 2 · **MEDIUM** 1 · **LOW** 1" in markdown
    rows = _rows(markdown)
    # Rows keep the detector's order; the summary line carries the ranking.
    assert [row.split(" | ")[0] for row in rows] == [
        "| LS001",
        "| LS002",
        "| LS003",
        "| LS004",
        "| LS005",
    ]
    assert [row.split(" | ")[2] for row in rows] == ["LOW", "CRITICAL", "HIGH", "HIGH", "MEDIUM"]


def test_single_severity_leaves_the_others_at_zero() -> None:
    alerts = [_alert(severity=Severity.MEDIUM)] * 3
    markdown = format_markdown_report(AnalysisReport("auth.log", 3, alerts))
    assert "**CRITICAL** 0 · **HIGH** 0 · **MEDIUM** 3 · **LOW** 0" in markdown
    assert len(_rows(markdown)) == 3


# --- special characters in log-derived text --------------------------------------------------


@pytest.mark.parametrize(
    ("detail", "expected"),
    [
        ("user café ünïcødé", "user café ünïcødé"),
        ("emoji 🔥 ok", "emoji 🔥 ok"),
        ("tab\there", "tab here"),
        ("nul\x00byte", "nul byte"),
        ("ansi \x1b[31mred\x1b[0m", "ansi  \\[31mred \\[0m"),
        ("bell\x07 and del\x7f", "bell  and del "),
        ("line\u2028separator", "line separator"),
        ("path C:\\Users\\x", "path C:\\\\Users\\\\x"),
        ("snake_case *bold* ~strike~", "snake\\_case \\*bold\\* \\~strike\\~"),
        ("a & b", "a &amp; b"),
    ],
)
def test_special_characters_stay_on_one_safe_row(detail: str, expected: str) -> None:
    rows = _rows(format_markdown_report(AnalysisReport("auth.log", 1, [_alert(detail=detail)])))
    assert len(rows) == 1
    assert expected in rows[0]
    assert len(SEPARATOR.findall(rows[0])) == 6
    assert all(ch.isprintable() for ch in rows[0])


def test_very_long_detail_is_kept_on_one_row() -> None:
    detail = "x|" * 5000
    rows = _rows(format_markdown_report(AnalysisReport("auth.log", 1, [_alert(detail=detail)])))
    assert len(rows) == 1
    assert rows[0].count("x\\|") == 5000
    assert len(SEPARATOR.findall(rows[0])) == 6


def test_resource_is_included_and_escaped() -> None:
    alert = _alert(rule_id="LS010", resource="app|<svc>")
    row = _rows(format_markdown_report(AnalysisReport("caddy.log", 1, [alert])))[0]
    assert ", resource app\\|&lt;svc&gt;." in row
    assert len(SEPARATOR.findall(row)) == 6


def test_target_with_control_characters_and_backticks() -> None:
    markdown = format_markdown_report(AnalysisReport("dir\tname/`a`\r\n.log", 0))
    assert markdown.splitlines()[0] == "## log-sentinel Report: `dir name/'a'  .log`"


def test_cli_markdown_with_non_utf8_bytes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "auth.log"
    lines = [
        b"Dec 01 12:00:00 srv sshd[5]: Failed password for invalid user r\xffot "
        b"from 198.51.100.71 port 50" + str(i).encode() + b" ssh2"
        for i in range(5)
    ]
    log.write_bytes(b"\n".join(lines))
    main([str(log), "--format", "markdown"])
    markdown = capsys.readouterr().out
    assert markdown.startswith("## log-sentinel Report:")
    assert all(len(SEPARATOR.findall(row)) == 6 for row in _rows(markdown))
