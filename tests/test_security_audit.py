"""Regression tests for the findings listed in SECURITY_AUDIT.md."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from log_sentinel.api import app
from log_sentinel.detector import detect_alerts
from log_sentinel.models import Alert
from log_sentinel.parsers import MAX_FIELD_LEN, parse_lines, parse_log_file

ATTACKER = "203.0.113.50"
VICTIM = "198.51.100.20"


def _caddy(uri: str, status: int = 200, headers: dict[str, list[str]] | None = None) -> str:
    request = {"client_ip": ATTACKER, "uri": uri, "host": "app.example.com"}
    entry = {"ts": 1_760_000_000.5, "request": {**request, "headers": headers or {}}}
    # Caddy's encoder writes U+2028 as it is; so does json.dumps with ensure_ascii off.
    return json.dumps({**entry, "status": status}, ensure_ascii=False)


def _alerts(lines: list[str]) -> list[Alert]:
    return detect_alerts(parse_lines(lines))


def _rules(lines: list[str]) -> set[str]:
    return {alert.rule_id for alert in _alerts(lines)}


def _analyze(logs: str) -> dict:
    response = TestClient(app).post("/analyze", json={"logs": logs})
    assert response.status_code == 200, response.text
    return response.json()


# --- S1: a web request cannot hide from the rules -------------------------------------------


def test_the_plain_request_is_the_reference() -> None:
    assert "LS013" in _rules([_caddy("/.env")])


@pytest.mark.parametrize(
    "line",
    [
        _caddy("/.env", headers={"X-Pad": ["a" * 17_000]}),
        _caddy("/.env", headers={"X-Pad": ["a" * 400_000]}),
        _caddy("/" + "./" * 70 + ".env"),
        _caddy("/" + "a/../" * 2_000 + ".env"),
    ],
    ids=["large-header", "very-large-header", "dot-segments", "long-path"],
)
def test_padding_a_request_does_not_hide_a_served_secret(line: str) -> None:
    assert "LS013" in _rules([line])


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\x85", "\x1c", "\x0b", "\x0c"])
def test_only_a_line_feed_ends_a_log_line(separator: str, tmp_path: Path) -> None:
    line = _caddy("/.env", headers={"User-Agent": [f"a{separator}b"]})
    body = _analyze(f"{line}\r\n{_caddy('/')}\n")
    assert body["events_parsed"] == 2
    assert "LS013" in {alert["rule_id"] for alert in body["alerts"]}
    log = tmp_path / "access.log"
    log.write_bytes(f"{line}\r\n{_caddy('/')}\n".encode())
    assert len(parse_log_file(log)) == 2


@pytest.mark.parametrize(
    ("payload", "rule"),
    [("file=/etc/passwd", "LS009"), ("url=http://169.254.169.254/", "LS015")],
)
def test_a_payload_far_into_the_uri_is_still_found(payload: str, rule: str) -> None:
    assert rule in _rules([_caddy("/s?q=" + "a" * 60_000 + "&" + payload)])


def test_enumerated_paths_that_share_a_long_prefix_are_distinct() -> None:
    lines = [_caddy("/" + "./" * 80 + f"admin{i}", status=404) for i in range(20)]
    [alert] = [a for a in _alerts(lines) if a.rule_id == "LS012"]
    assert alert.detail.startswith("20 distinct paths")
    assert len(alert.detail) < 5 * MAX_FIELD_LEN


@pytest.mark.parametrize(
    "unit",
    ["../", "%2e", "<a ", "<a on", "/**/", "&=;#", "://a:", "169.254.", "' or ", "/.env."],
)
def test_the_whole_uri_is_checked_in_linear_time(unit: str) -> None:
    line = _caddy("/" + unit * (450_000 // len(unit)))
    start = time.perf_counter()
    _alerts([line])
    assert time.perf_counter() - start < 3


# --- S2: only the program that wrote the line is believed -----------------------------------

SSH_LINE = f"Dec 24 10:00:00 h sshd[1]: Accepted password for root from {VICTIM} port 22 ssh2"
UFW_TEXT = f"[UFW BLOCK] IN=eth0 SRC={VICTIM} DST=192.0.2.1 PROTO=TCP DPT="


def test_a_web_request_cannot_carry_an_ssh_line() -> None:
    agent = f"x\u2028{SSH_LINE}\u2028"
    assert _rules([_caddy("/", headers={"User-Agent": [agent]})]) == set()
    assert _analyze(_caddy("/", headers={"User-Agent": [agent]}))["alerts"] == []


@pytest.mark.parametrize("source", ["auto", "ssh", "ufw"])
def test_a_json_line_is_never_read_as_text(source: str) -> None:
    # Too long to be parsed as JSON, or broken: still not a line that sshd or the kernel wrote.
    for line in ("{" + SSH_LINE, "{" + UFW_TEXT + "22", '{"a": "' + "x" * 2_200_000 + SSH_LINE):
        assert parse_lines([line], source=source) == []


@pytest.mark.parametrize(
    "line",
    [
        f"Dec 24 10:00:00 h app[7]: {SSH_LINE}",
        f"Dec 24 10:00:00 h app: sshd[1]: Accepted password for root from {VICTIM} port 22",
        f"2026-12-24T10:00:00Z h app[7]: sshd[1]: Accepted password for root from {VICTIM} port 1",
        f"2026-12-24T10:00:00Z app[7]: sshd[1]: Accepted password for root from {VICTIM} port 1",
        f"Dec 24 10:00:00 h user x sshd[1]: Accepted password for root from {VICTIM} port 22",
        "Dec 24 10:00:00 h app[7]: sudo: bob : user NOT in sudoers",
        "Dec 24 10:00:00 h app[7]: pam_unix(sudo:auth): authentication failure; user=bob",
        f"Dec 24 10:00:00 h app[7]: {UFW_TEXT}22",
        f"Dec 24 10:00:00 h app[7]: kernel: {UFW_TEXT}22",
        f"Dec 24 10:00:00 h sshd[1]: Invalid user {UFW_TEXT}22 from {ATTACKER} port 1 kernel:",
    ],
)
def test_another_program_quoting_a_log_line_is_not_believed(line: str) -> None:
    assert VICTIM not in {event.src_ip for event in parse_lines([line])}
    assert _rules([line, line]) == set()


def test_an_ssh_user_name_cannot_fake_a_port_scan() -> None:
    lines = [
        f"Dec 24 10:00:00 h sshd[1]: Invalid user {UFW_TEXT}{port} from {ATTACKER} port 9"
        for port in range(20, 40)
    ]
    assert {alert.src_ip for alert in _alerts(lines)} == {ATTACKER}
    assert "LS003" not in _rules(lines)


@pytest.mark.parametrize(
    ("line", "event_type"),
    [
        (SSH_LINE, "ssh_accepted"),
        (SSH_LINE.replace(" h ", " "), "ssh_accepted"),
        (SSH_LINE.replace("Dec 24 10:00:00", "2026-12-24T10:00:00.123456+01:00"), "ssh_accepted"),
        (SSH_LINE.replace("Dec 24 10:00:00", "Dec 24 10:00:00.123456"), "ssh_accepted"),
        (SSH_LINE.replace("Dec 24 10:00:00", "Thu 2026-12-24 10:00:00 UTC"), "ssh_accepted"),
        (SSH_LINE.replace(" h ", " 2001:db8::1 "), "ssh_accepted"),
        (SSH_LINE.replace("sshd[1]", "/usr/sbin/sshd[1]"), "ssh_accepted"),
        (SSH_LINE.replace("sshd[1]", "sshd-session[1]"), "ssh_accepted"),
        ("<38>" + SSH_LINE, "ssh_accepted"),
        ("Dec 24 10:00:00 h sudo:      bob : user NOT in sudoers ; TTY=pts/0", "sudo_failed"),
        ("Dec 24 10:00:00 h sudo[9]: bob : 3 incorrect password attempts", "sudo_failed"),
        (
            "Dec 24 10:00:00 h sudo[9]: pam_unix(sudo:auth): authentication failure; user=b",
            "sudo_failed",
        ),
        (f"Dec 24 10:00:00 h kernel: {UFW_TEXT}22", "ufw_block"),
        (f"Dec 24 10:00:00 h kernel: [12345.678901] {UFW_TEXT}22", "ufw_block"),
        (f"[12345.678901] {UFW_TEXT}22", "ufw_block"),
        (f"{UFW_TEXT}22", "ufw_block"),
    ],
)
def test_genuine_lines_are_still_read(line: str, event_type: str) -> None:
    assert [event.event_type for event in parse_lines([line])] == [event_type]


# --- S3: failures that syslog folds into one line -------------------------------------------


def _repeated(count: object, message: str) -> str:
    return f"Dec 24 10:00:01 h sshd[1]: message repeated {count} times: [ {message}]"


FAILED = f"Failed password for root from {ATTACKER} port 22 ssh2"


def test_a_repeated_message_counts_every_failure() -> None:
    lines = [f"Dec 24 10:00:00 h sshd[1]: {FAILED}", _repeated(50, FAILED)]
    [alert] = [a for a in _alerts(lines) if a.rule_id == "LS001"]
    assert (alert.src_ip, alert.evidence_count) == (ATTACKER, 51)


def test_repeated_failures_before_a_login_are_a_compromise() -> None:
    accepted = f"Dec 24 10:00:02 h sshd[1]: Accepted password for bob from {ATTACKER} port 22 ssh2"
    assert "LS002" in _rules([_repeated(4, FAILED), accepted])


@pytest.mark.parametrize(
    "message",
    [
        f"Invalid user bob from {ATTACKER}",
        f"Invalid user bob from {ATTACKER} port 22",
        f"Failed password for invalid user x] y from {ATTACKER} port 22 ssh2",
        f"Failed password for message repeated 9 times: [ from {ATTACKER} port 22 ssh2",
    ],
)
def test_the_folded_message_is_read_like_a_plain_one(message: str) -> None:
    events = parse_lines([_repeated(3, message)])
    assert [event.src_ip for event in events] == [ATTACKER] * 3
    assert events[0].target == parse_lines([f"Dec 24 10:00:00 h sshd[1]: {message}"])[0].target


def test_an_absurd_repeat_count_is_capped() -> None:
    assert len(parse_lines([_repeated("9" * 4_000, FAILED)])) == 1_000
    started = time.perf_counter()
    events = parse_lines([_repeated(1_000, FAILED)] * 4_000)
    detect_alerts(events)
    assert len(events) < 30_000
    assert time.perf_counter() - started < 3


@pytest.mark.parametrize("count", [0, -5, "x", ""])
def test_an_odd_repeat_count_is_not_an_event(count: object) -> None:
    assert parse_lines([_repeated(count, FAILED)]) == []
