"""Edge cases for malformed, truncated and hostile log lines."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from log_sentinel.parsers import (
    MAX_FIELD_LEN,
    MAX_LINE_LEN,
    _extract_text_timestamp,
    _normalize_client_ip,
    parse_json_line,
    parse_lines,
    parse_log_file,
    parse_ssh_line,
    parse_ufw_line,
)


@pytest.mark.parametrize(
    "line",
    [
        "",
        "Nov 30 10:01:02 srv sshd[1]: Failed password for",  # truncated mid-line
        "Nov 30 10:01:02 srv sshd[1]: Connection closed by 198.51.100.7 port 22",
        "garbage \x00\x01\x02",
    ],
)
def test_truncated_or_unrelated_ssh_lines_are_ignored(line: str) -> None:
    assert parse_ssh_line(line) is None


def test_control_characters_and_long_usernames_are_sanitized() -> None:
    user = "evil\x1b[31m" + "A" * 500
    line = f"Nov 30 10:01:02 srv sshd[1]: Failed password for {user} from 198.51.100.7 port 22"
    event = parse_ssh_line(line)
    assert event is not None
    assert "\x1b" not in event.target
    assert len(event.target) <= MAX_FIELD_LEN


@pytest.mark.parametrize(
    "line",
    [
        "Nov 30 11:00:00 srv kernel: [UFW BLOCK] IN=eno2 DST=192.0.2.10 PROTO=TCP DPT=22",
        "Nov 30 11:00:00 srv kernel: [UFW BLOCK] IN=eno2 SRC=203.0.113.4",  # truncated
        "Nov 30 11:00:00 srv kernel: [UFW ALLOW] SRC=203.0.113.4 DST=192.0.2.10 PROTO=TCP",
    ],
)
def test_incomplete_ufw_lines_are_ignored(line: str) -> None:
    assert parse_ufw_line(line) is None


def test_ufw_non_numeric_or_missing_port_defaults_to_zero() -> None:
    base = "Nov 30 11:00:00 srv kernel: [UFW BLOCK] SRC=203.0.113.4 DST=192.0.2.10 PROTO=ICMP"
    assert parse_ufw_line(base).target == "ICMP/0"
    assert parse_ufw_line(base + " DPT=22;rm").target == "ICMP/0"


def test_ufw_fields_before_marker_are_not_trusted() -> None:
    line = (
        "Nov 30 11:00:00 srv kernel: SRC=198.51.100.99 [UFW BLOCK] "
        "SRC=203.0.113.4 DST=192.0.2.10 PROTO=UDP DPT=53"
    )
    assert parse_ufw_line(line).src_ip == "203.0.113.4"


def test_ufw_extremely_long_line_is_bounded() -> None:
    line = "[UFW BLOCK] " + "X=1 " * 5000 + "SRC=203.0.113.4 DST=192.0.2.10 PROTO=TCP"
    assert len(line) > MAX_LINE_LEN
    assert parse_ufw_line(line) is None  # fields past the bound are never read


@pytest.mark.parametrize(
    "line",
    [
        '{"request": {"remote_ip": "198.51.100.5"',  # truncated JSON
        "[1, 2, 3]",
        '"just a string"',
        '{"request": "not-a-dict", "status": 200}',
        '{"request": {"remote_ip": "198.51.100.5"}}',  # no status
        '{"IP": "", "QH": "example.com"}',  # AdGuard without client IP
        "{" + '"pad": "' + "x" * (MAX_LINE_LEN * 4) + '"}',  # oversized
    ],
)
def test_malformed_json_lines_are_ignored(line: str) -> None:
    assert parse_json_line(line) is None


def test_adguard_result_that_is_not_an_object_counts_as_allowed() -> None:
    line = json.dumps({"IP": "192.0.2.50", "QH": "example.com", "Result": "weird"})
    event = parse_json_line(line, expected_source="adguard")
    assert event is not None and event.event_type == "dns_allowed"


def test_source_hint_prevents_cross_parsing() -> None:
    caddy = json.dumps({"request": {"remote_ip": "198.51.100.5", "uri": "/"}, "status": 200})
    assert parse_json_line(caddy, expected_source="adguard") is None
    assert parse_lines([caddy], source="ssh") == []


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("198.51.100.5:443", "198.51.100.5"),
        ("[2001:db8::1]:443", "2001:db8::1"),
        ("2001:db8::1", "2001:db8::1"),
        ("  198.51.100.5  ", "198.51.100.5"),
        ("[2001:db8::1", "[2001:db8::1"),  # unterminated bracket left untouched
    ],
)
def test_client_ip_normalization(raw: str, expected: str) -> None:
    assert _normalize_client_ip(raw) == expected


def test_syslog_timestamp_from_last_december_read_in_january() -> None:
    now = datetime(2027, 1, 1, 0, 5, tzinfo=UTC)
    ts = _extract_text_timestamp("Dec 31 23:59:00 srv sshd[1]: x", now_utc=now)
    assert datetime.fromtimestamp(ts, UTC).year == 2026


@pytest.mark.parametrize("line", ["Feb 30 10:00:00 srv x", "Foo 12 10:00:00 srv x", "no ts"])
def test_invalid_timestamps_return_none(line: str) -> None:
    assert _extract_text_timestamp(line) is None


def test_log_file_with_invalid_utf8_is_parsed_with_replacement(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    log.write_bytes(
        b"Nov 30 10:01:02 srv sshd[1]: Failed password for r\xffoot from 198.51.100.7 port 22\n"
        b"\xff\xfe\n"
    )
    events = parse_log_file(log, source="ssh")
    assert len(events) == 1
    assert events[0].src_ip == "198.51.100.7"
