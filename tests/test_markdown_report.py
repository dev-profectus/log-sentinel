"""Tests for the Markdown report used in GitHub Step Summaries and incident tickets."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from log_sentinel.cli import format_markdown_report, main
from log_sentinel.models import Alert, AnalysisReport, Severity

# A cell separator is a pipe that is not escaped by a backslash.
SEPARATOR = re.compile(r"(?<!\\)(?:\\\\)*\|")


def _alert(detail: str = "5 failed logins.", severity: Severity = Severity.HIGH) -> Alert:
    return Alert(
        rule_id="LS001",
        severity=severity,
        source="ssh",
        title="Brute force",
        src_ip="198.51.100.7",
        evidence_count=5,
        detail=detail,
        mitre_technique="T1110 (Brute Force)",
        nis2_reference="NIS2 Art. 21(2)(b)",
        recommended_action="Block",
    )


def _rows(markdown: str) -> list[str]:
    return [line for line in markdown.splitlines() if line.startswith("| LS")]


def test_clean_report() -> None:
    markdown = format_markdown_report(AnalysisReport("auth.log", 3))
    assert "**CRITICAL** 0 · **HIGH** 0 · **MEDIUM** 0 · **LOW** 0" in markdown
    assert "No suspicious patterns detected." in markdown
    assert "| Rule ID |" not in markdown


def test_alerts_are_counted_and_listed() -> None:
    alerts = [_alert(), _alert(severity=Severity.CRITICAL)]
    markdown = format_markdown_report(AnalysisReport("auth.log", 10, alerts))
    assert "**CRITICAL** 1 · **HIGH** 1 · **MEDIUM** 0 · **LOW** 0" in markdown
    assert "| Rule ID | MITRE | Severity | Count | Description |" in markdown
    assert _rows(markdown)[0].startswith("| LS001 | T1110 (Brute Force) | HIGH | 5 | Brute force:")
    assert "Source: 198.51.100.7 (ssh)" in _rows(markdown)[0]


@pytest.mark.parametrize(
    "hostile",
    ["a|b", "a\\|b", "a\nb", "a\r\n| LS999 | x", "a b", "a`b|c`", "trailing\\"],
)
def test_untrusted_text_cannot_break_the_table(hostile: str) -> None:
    rows = _rows(format_markdown_report(AnalysisReport("auth.log", 1, [_alert(hostile)])))
    assert len(rows) == 1
    assert len(SEPARATOR.findall(rows[0])) == 6


def test_html_links_and_mentions_are_neutralized() -> None:
    alert = _alert("user <img src=x> @someone ![i](http://example.com/x)")
    markdown = format_markdown_report(AnalysisReport("a`\nb.log", 1, [alert]))
    assert "<img" not in markdown
    assert "@someone" not in markdown
    assert "![i](" not in markdown
    assert "## log-sentinel Report: `a' b.log`" in markdown


def test_ai_summary_cannot_render_links_or_escape_its_block() -> None:
    summary = "```\n![x](http://example.com/leak)\n````"
    lines = format_markdown_report(
        AnalysisReport("auth.log", 1, [_alert()]), ai_summary=summary
    ).splitlines()
    assert lines[-1] == "`````"
    assert "`````text" in lines


def test_cli_markdown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log = tmp_path / "auth.log"
    log.write_text(
        "\n".join(
            "Dec 01 12:00:00 srv sshd[5]: Failed password for invalid user a|b "
            f"from 198.51.100.70 port 50{i}"
            for i in range(5)
        ),
        encoding="utf-8",
    )
    assert main([str(log), "--format", "markdown"]) == 1
    markdown = capsys.readouterr().out
    assert "a\\|b" in markdown
    assert all(len(SEPARATOR.findall(row)) == 6 for row in _rows(markdown))
