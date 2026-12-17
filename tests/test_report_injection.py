"""Anti-injection tests: log-derived payloads must stay inert in Markdown and HTML reports.

Every string an attacker can put in a log line (user names, URIs, hosts) ends up in the
report, and both formats are rendered by something that trusts them: GitHub Job Summaries
and ticket systems for Markdown, a browser for HTML.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest

from log_sentinel.cli import format_markdown_report, main
from log_sentinel.html_report import report_to_html
from log_sentinel.models import Alert, AnalysisReport, Severity

PAYLOADS = [
    "<script>alert(1)</script>",
    '"><img src=x onerror=alert(1)>',
    "'><svg/onload=alert(1)>",
    "<a href='javascript:alert(1)'>x</a>",
    "[click](javascript:alert(1))",
    "![pixel](https://attacker.example/t.gif)",
    "[ref]: https://attacker.example",
    "<https://attacker.example>",
    "<!-- hidden --> <details open>",
    "</style></title></pre></td></table>",
    "&lt;script&gt;alert(1)&lt;/script&gt;",
    "x\n# Injected heading\n| LS999 | fake | CRITICAL | 1 | row |",
    "x\r\n\r\n<iframe src=//attacker.example>",
    "``` breakout ```",
    "@admins ping",
    "\\<b>backslash</b>\\",
]

# Unescaped occurrences: the character is preceded by an even number of backslashes.
UNESCAPED = r"(?<!\\)(?:\\\\)*"
SEPARATOR = re.compile(UNESCAPED + r"\|")


def _hostile_alert(payload: str) -> Alert:
    return Alert(
        rule_id="LS001",
        severity=Severity.HIGH,
        source=payload,
        title=payload,
        src_ip=payload,
        evidence_count=1,
        detail=payload,
        mitre_technique=payload,
        nis2_reference=payload,
        recommended_action=payload,
        resource=payload,
    )


def _report(payload: str) -> AnalysisReport:
    return AnalysisReport(target=payload, events_parsed=1, alerts=[_hostile_alert(payload)])


# --- Markdown ---------------------------------------------------------------------------------


def _assert_inert_markdown(markdown: str, alerts: int) -> None:
    lines = markdown.splitlines()
    rows = [line for line in lines if line.startswith("| LS")]
    assert len(rows) == alerts
    for row in rows:
        assert len(SEPARATOR.findall(row)) == 6
        assert "<" not in row and ">" not in row
        assert not re.search(UNESCAPED + r"[\[\]`]", row)
        assert not re.search(r"@\w", row)
    headings = [line for line in lines if line.startswith("#")]
    assert headings[0].startswith("## log-sentinel Report: `")
    assert all(h == "### Local Ollama AI Triage" for h in headings[1:])
    # The title's inline code span must close on the same line and nothing may follow it.
    assert headings[0].count("`") == 2 and headings[0].endswith("`")


@pytest.mark.parametrize("payload", PAYLOADS)
def test_markdown_neutralizes_payload_in_every_field(payload: str) -> None:
    _assert_inert_markdown(format_markdown_report(_report(payload)), alerts=1)


def test_markdown_does_not_decode_entities() -> None:
    markdown = format_markdown_report(_report("&lt;script&gt;"))
    # The title is a code span, which GFM renders literally; table cells are not.
    assert markdown.splitlines()[0] == "## log-sentinel Report: `&lt;script&gt;`"
    row = next(line for line in markdown.splitlines() if line.startswith("| LS"))
    assert "&amp;lt;script&amp;gt;" in row
    assert "&lt;script&gt;" not in row.replace("&amp;", "")


@pytest.mark.parametrize("payload", PAYLOADS)
def test_markdown_ai_summary_stays_inside_one_fence(payload: str) -> None:
    summary = f"{payload}\n```\n````\n{payload}"
    lines = format_markdown_report(_report("auth.log"), ai_summary=summary).splitlines()
    start = lines.index("### Local Ollama AI Triage") + 2
    opening = lines[start]
    fence = opening.removesuffix("text")
    assert opening.endswith("text") and set(fence) == {"`"} and len(fence) >= 5
    body = lines[start + 1 : -1]
    assert lines[-1] == fence
    # No line inside the block can close it early.
    assert not any(line.strip().startswith(fence) for line in body)


# --- HTML -------------------------------------------------------------------------------------


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[str] = []
        self.attributes: set[str] = set()
        self.comments: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag)
        self.attributes.update(name for name, _ in attrs)

    def handle_comment(self, data: str) -> None:
        self.comments.append(data)


ALLOWED_TAGS = set(
    "html head meta title style body main h1 h2 p section div b table "
    "thead tbody tr th td code span br em pre".split()
)
ALLOWED_ATTRIBUTES = {"lang", "charset", "http-equiv", "content", "name", "class"}


def _assert_inert_html(document: str) -> None:
    parsed = _Collector()
    parsed.feed(document)
    assert set(parsed.tags) <= ALLOWED_TAGS
    assert parsed.attributes <= ALLOWED_ATTRIBUTES
    assert parsed.comments == []
    # Exactly the structural elements the template writes, nothing smuggled in.
    assert parsed.tags.count("style") == 1
    assert parsed.tags.count("title") == 1
    assert parsed.tags.count("meta") == 3
    assert "default-src 'none'" in document
    assert document.isascii()


@pytest.mark.parametrize("payload", PAYLOADS)
def test_html_neutralizes_payload_in_every_field(payload: str) -> None:
    _assert_inert_html(report_to_html(_report(payload), ai_summary=payload))


def test_html_escapes_quotes_in_text_and_attributes() -> None:
    document = report_to_html(_report("\"'<>&"))
    assert "&quot;&#x27;&lt;&gt;&amp;" in document


def test_html_does_not_decode_entities() -> None:
    document = report_to_html(_report("&lt;script&gt;"))
    assert "&amp;lt;script&amp;gt;" in document


def test_html_handles_lone_surrogates() -> None:
    _assert_inert_html(report_to_html(_report("bad\udcffbyte<b>")))


# --- end to end -------------------------------------------------------------------------------


def _hostile_log(path: Path) -> None:
    users = ["<script>alert(1)</script>", "[x](javascript:alert(1))", "@admins", "a|b", "`x`"]
    path.write_text(
        "\n".join(
            f"Dec 01 12:00:0{i} srv sshd[5]: Failed password for invalid user {user} "
            f"from 198.51.100.80 port 50{i} ssh2"
            for i, user in enumerate(users)
        ),
        encoding="utf-8",
    )


def test_cli_markdown_and_html_from_hostile_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "auth.log"
    _hostile_log(log)

    assert main([str(log), "--format", "markdown"]) == 1
    markdown = capsys.readouterr().out
    rows = [line for line in markdown.splitlines() if line.startswith("| LS")]
    assert rows
    _assert_inert_markdown(markdown, alerts=len(rows))

    assert main([str(log), "--format", "html"]) == 1
    _assert_inert_html(capsys.readouterr().out)
