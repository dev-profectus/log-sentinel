"""Tests for LS011 (password spraying) and the XSS-safe HTML report."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path

from log_sentinel.cli import main
from log_sentinel.detector import DetectionThresholds, detect_alerts
from log_sentinel.html_report import report_to_html
from log_sentinel.models import Alert, AnalysisReport, Severity
from log_sentinel.parsers import parse_lines
from log_sentinel.sarif import report_to_sarif

# Documentation-only addresses (RFC 5737).
ATTACKER = "203.0.113.9"
OTHER = "203.0.113.10"
START = datetime(2025, 12, 1, 12, 0, 0, tzinfo=UTC)
USERS = ["root", "admin", "deploy", "git", "postgres"]
PAYLOAD = '<script>alert("x")</script>'


def failed(user: str, seconds: int = 0, ip: str = ATTACKER) -> str:
    stamp = (START + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f"{stamp} host sshd[100]: Failed password for {user} from {ip} port 4000 ssh2"


def alerts(lines: list[str], **thresholds) -> dict[str, Alert]:
    cfg = DetectionThresholds(**thresholds)
    return {a.rule_id: a for a in detect_alerts(parse_lines(lines), thresholds=cfg)}


def test_five_distinct_users_is_spraying() -> None:
    alert = alerts([failed(u, i) for i, u in enumerate(USERS)])["LS011"]
    assert alert.severity is Severity.HIGH
    assert alert.src_ip == ATTACKER
    assert alert.evidence_count == 5
    assert alert.mitre_technique == "T1110.003 (Password Spraying)"
    assert alert.nis2_reference.startswith("NIS2 Art. 21(2)(b)")
    assert alert.detail.startswith("5 distinct usernames")


def test_one_user_hammered_is_brute_force_only() -> None:
    found = alerts([failed("root", i) for i in range(20)])
    assert "LS001" in found
    assert "LS011" not in found


def test_four_users_or_two_sources_stay_below_the_threshold() -> None:
    assert "LS011" not in alerts([failed(u, i) for i, u in enumerate(USERS[:4] * 3)])
    split = [failed(u, i, ATTACKER if i % 2 else OTHER) for i, u in enumerate(USERS)]
    assert "LS011" not in alerts(split)


def test_invalid_user_lines_count_each_account_once() -> None:
    lines = [
        f"2025-12-01T12:00:0{i}Z host sshd[1]: Invalid user {u} from {ATTACKER} port 1"
        for i, u in enumerate(USERS)
    ]
    assert alerts(lines)["LS011"].detail.startswith("5 distinct usernames")


def test_sliding_window_limits_the_accounts_counted() -> None:
    slow = [failed(u, i * 100) for i, u in enumerate(USERS)]
    assert "LS011" in alerts(slow)
    assert "LS011" not in alerts(slow, window_seconds=300)
    assert "LS011" in alerts(slow, window_seconds=400)


def test_allowlist_and_threshold_apply() -> None:
    lines = [failed(u, i) for i, u in enumerate(USERS)]
    assert "LS011" not in alerts(lines, allowlist=("203.0.113.0/24",))
    assert "LS011" not in alerts(lines, ssh_spray_user_threshold=6)


def test_ls011_in_sarif() -> None:
    events = parse_lines([failed(u, i) for i, u in enumerate(USERS)])
    report = AnalysisReport(target="auth.log", events_parsed=5, alerts=detect_alerts(events))
    run = report_to_sarif(report)["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["LS011"]["properties"]["security-severity"] == "8.0"
    assert "mitre:T1110.003" in rules["LS011"]["properties"]["tags"]
    assert {r["level"] for r in run["results"] if r["ruleId"] == "LS011"} == {"error"}


class _Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: set[str] = set()
        self.attributes: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.add(tag)
        self.attributes.update(name for name, _ in attrs)


ALLOWED_TAGS = set(
    "html head meta title style body main h1 h2 p section div b table "
    "thead tbody tr th td code span br em pre".split()
)


def assert_inert(document: str) -> None:
    parsed = _Tags()
    parsed.feed(document)
    assert parsed.tags <= ALLOWED_TAGS
    assert not {a for a in parsed.attributes if a.startswith("on") or a in ("src", "href")}


def test_html_escapes_every_dynamic_field() -> None:
    alert = Alert(
        rule_id=PAYLOAD,
        severity=Severity.HIGH,
        source=PAYLOAD,
        title=PAYLOAD,
        src_ip='"><img src=x onerror=alert(1)>',
        evidence_count=1,
        detail=PAYLOAD,
        mitre_technique=PAYLOAD,
        nis2_reference=PAYLOAD,
        recommended_action=PAYLOAD,
        resource=PAYLOAD,
    )
    report = AnalysisReport(target=PAYLOAD, events_parsed=1, alerts=[alert])
    document = report_to_html(report, ai_summary=f"</pre>{PAYLOAD}")
    assert_inert(document)
    assert "&lt;script&gt;" in document
    assert "default-src 'none'" in document


def test_cli_html_from_a_hostile_log(tmp_path: Path, capsys) -> None:
    log = tmp_path / "auth.log"
    users = [PAYLOAD.replace(" ", ""), "<img/src=x>", "a&b", "café", "root"]
    log.write_text("\n".join(failed(u, i) for i, u in enumerate(users)), encoding="utf-8")
    assert main([str(log), "--format", "html"]) == 1
    document = capsys.readouterr().out
    assert document.startswith("<!DOCTYPE html>")
    assert_inert(document)
    assert "&lt;script&gt;" in document
    assert "caf&#233;" in document
    assert document.isascii()
    assert "LS011" in document and "T1110.003" in document


def test_html_without_alerts_and_output_file(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    log.write_text("nothing to see\n", encoding="utf-8")
    target = tmp_path / "out" / "report.html"
    assert main([str(log), "--format", "html", "-o", str(target)]) == 0
    document = target.read_text(encoding="utf-8")
    assert "No suspicious patterns detected." in document
    assert "<table" not in document
