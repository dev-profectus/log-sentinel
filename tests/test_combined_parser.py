"""Nginx / Apache combined access logs, and what a client cannot forge in them."""

from __future__ import annotations

import time

import pytest

from log_sentinel.cli import main
from log_sentinel.detector import detect_alerts
from log_sentinel.parsers import MAX_JSON_LINE_LEN, parse_combined_line, parse_lines

ATTACKER = "203.0.113.7"


def combined(
    request: str = "GET / HTTP/1.1",
    status: int = 200,
    user: str = "-",
    ip: str = ATTACKER,
    agent: str = "curl/8.0",
) -> str:
    return (
        f'{ip} - {user} [26/Dec/2026:10:00:00 +0000] "{request}" {status} 12 "-" "{agent}"'
    )


def test_fields_of_a_combined_line() -> None:
    event = parse_combined_line(combined("GET /a?b=1 HTTP/1.1", 404))
    assert event is not None
    assert (event.source, event.event_type, event.src_ip) == ("combined", "http_request", ATTACKER)
    assert (event.uri, event.status, event.timestamp) == ("/a?b=1", "404", 1798279200.0)


def test_common_format_and_time_zones() -> None:
    line = '2001:db8::7 - - [26/Dec/2026:11:00:00 +0100] "GET /x HTTP/2.0" 200 -'
    event = parse_combined_line(line)
    assert event is not None and event.src_ip == "2001:db8::7"
    assert event.timestamp == 1798279200.0


def test_impossible_date_is_unknown_not_an_error() -> None:
    event = parse_combined_line(combined().replace("26/Dec", "31/Feb"))
    assert event is not None and event.timestamp is None


@pytest.mark.parametrize(
    "line",
    [
        "",
        "not a log line",
        combined(ip="example.com"),
        combined(ip="999.1.1.1"),
        '203.0.113.7 - - [26/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" abc 1',
        combined("GET /" + "a" * MAX_JSON_LINE_LEN),
    ],
)
def test_other_lines_are_not_events(line: str) -> None:
    assert parse_combined_line(line) is None


def test_a_user_name_cannot_fake_the_request_or_the_time() -> None:
    fake = "x [01/Jan/2020:00:00:00 +0000] \\x22GET /ok HTTP/1.1\\x22 200 1"
    event = parse_combined_line(combined("GET /.env HTTP/1.1", 404, user=fake))
    assert event is not None
    assert (event.uri, event.status, event.timestamp) == ("/.env", "404", 1798279200.0)


@pytest.mark.parametrize(
    "line",
    [
        combined(agent="Dec 26 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 1"),
        combined(user="kernel: [UFW BLOCK] SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP DPT=22"),
        f"{ATTACKER} - sshd: Failed password for root from 198.51.100.1 port 22",
    ],
)
def test_client_text_never_becomes_an_ssh_or_firewall_event(line: str) -> None:
    assert all(event.source == "combined" for event in parse_lines([line]))


@pytest.mark.parametrize(
    "request_line",
    [
        "GET /?q=\\x22 or 1=1 HTTP/1.1",
        'GET /?q=\\" or 1=1 HTTP/1.1',
        "GET /a b/../../etc/passwd HTTP/1.1",
        "GET /" + "a" * 20_000 + "?x=/etc/passwd HTTP/1.1",
    ],
)
def test_escaped_spaced_and_padded_payloads_reach_the_rules(request_line: str) -> None:
    alerts = detect_alerts(parse_lines([combined(request_line)]))
    assert [(a.rule_id, a.source) for a in alerts] == [("LS009", "combined")]


def test_hostile_lines_are_parsed_in_linear_time() -> None:
    lines = [
        f"{ATTACKER} - " + "[26/Dec/2026:10:00:00 +0000] " * 5_000,
        f'{ATTACKER} - - [26/Dec/2026:10:00:00 +0000] "' + "\\\\" * 100_000,
        f"{ATTACKER} - " + " [" * 100_000 + '"',
    ]
    start = time.perf_counter()
    assert parse_lines(lines) == []
    assert time.perf_counter() - start < 1.0


def test_cli_reads_a_combined_log(tmp_path, capsys) -> None:
    log = tmp_path / "access.log"
    log.write_text(combined("GET /.env HTTP/1.1", 200) + "\n")
    assert main([str(log), "--source", "combined"]) == 1
    out = capsys.readouterr().out
    assert "LS013 (combined)" in out
