"""LS016: refused logins piling up on one authentication endpoint."""

from __future__ import annotations

import time

import pytest

from log_sentinel.detector import auth_endpoint, detect_alerts
from log_sentinel.parsers import parse_lines

ATTACKER = "203.0.113.7"


def request(uri: str, status: int = 401, second: int = 0, ip: str = ATTACKER) -> str:
    stamp = f"26/Dec/2026:10:{second // 60:02d}:{second % 60:02d} +0000"
    return f'{ip} - - [{stamp}] "POST {uri} HTTP/1.1" {status} 5 "-" "x"'


def ls016(lines: list[str], **kwargs: object) -> list[tuple[str, str, int]]:
    alerts = detect_alerts(parse_lines(lines), **kwargs)
    return [(a.src_ip, a.resource, a.evidence_count) for a in alerts if a.rule_id == "LS016"]


@pytest.mark.parametrize("status", [401, 403])
def test_refused_logins_on_one_endpoint(status: int) -> None:
    lines = [request(f"/api/Login/?n={n}", status, n) for n in range(10)]
    assert ls016(lines) == [(ATTACKER, "/api/login", 10)]


def test_caddy_logs_count_too() -> None:
    line = '{"ts":%d,"request":{"client_ip":"%s","uri":"/oauth/token"},"status":401}'
    lines = [line % (1_798_279_200 + n, ATTACKER) for n in range(10)]
    assert ls016(lines) == [(ATTACKER, "/oauth/token", 10)]


@pytest.mark.parametrize(
    "lines",
    [
        [request("/login", second=n) for n in range(9)],
        [request("/login", 200, n) for n in range(30)],
        [request("/login", 404, n) for n in range(30)],
        [request("/private/report.pdf", second=n) for n in range(30)],
        [request("/authors/tokens-guide", second=n) for n in range(30)],
        [request(f"/app{n}/login", second=n) for n in range(30)],
        [request("/login", second=n, ip=f"192.0.2.{n}") for n in range(30)],
        [request("/login", second=n * 60) for n in range(30)],
    ],
    ids=["below", "200", "404", "not-auth", "look-alike", "many-paths", "many-ips", "slow"],
)
def test_ordinary_traffic_is_not_brute_force(lines: list[str]) -> None:
    assert ls016(lines) == []


@pytest.mark.parametrize(
    "uri",
    [
        "/" * 16_000 + "x",
        "/a" * 8_000,
        "/%2" * 5_000,
        "/login" + "?" * 16_000,
        "/" + "a" * 16_000,
    ],
)
def test_hostile_uris_are_checked_in_linear_time(uri: str) -> None:
    timings = []
    for _ in range(5):
        start = time.perf_counter()
        auth_endpoint(uri)
        timings.append(time.perf_counter() - start)
    assert min(timings) < 0.010
