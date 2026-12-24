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
