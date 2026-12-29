"""Brute-force and scan rules count an IPv6 client by its /64."""

from __future__ import annotations

import pytest
from test_rules_v160 import ATTACKER, caddy

from log_sentinel.detector import DetectionThresholds, detect_alerts, source_key
from log_sentinel.parsers import parse_lines

ROTATING = [f"2001:db8:1:2::{n:x}" for n in range(1, 20)]
PREFIX = "2001:db8:1:2::/64"


def failed(second: int, ip: str = ATTACKER, user: str = "admin") -> str:
    stamp = f"2026-03-01T10:{second // 60:02d}:{second % 60:02d}+00:00"
    return f"{stamp} host sshd[1]: Failed password for {user} from {ip} port 22 ssh2"


def accepted(second: int, ip: str = ATTACKER) -> str:
    return failed(second, ip).replace("Failed password", "Accepted password")


def found(lines: list[str], allow: tuple[str, ...] = ()) -> dict[str, str]:
    thresholds = DetectionThresholds(allowlist=allow)
    alerts = detect_alerts(parse_lines(lines), thresholds)
    return {a.rule_id: a.src_ip for a in alerts}


def test_rotating_inside_a_prefix_does_not_hide_a_brute_force() -> None:
    lines = [failed(n, ip=ip) for n, ip in enumerate(ROTATING[:5])]
    assert found(lines) == {"LS001": PREFIX}


def test_a_login_after_failures_from_the_same_prefix_names_the_address() -> None:
    lines = [failed(n, ip=ip) for n, ip in enumerate(ROTATING[:3])]
    assert found([*lines, accepted(30, ip=ROTATING[9])])["LS002"] == ROTATING[9]


def test_one_address_keeps_its_own_name() -> None:
    assert found([failed(n, ip=ROTATING[0]) for n in range(5)]) == {"LS001": ROTATING[0]}


@pytest.mark.parametrize(("uri", "count", "rule"), [("/p{}", 20, "LS012"), ("/login", 12, "LS016")])
def test_web_scans_and_logins_count_by_prefix(uri: str, count: int, rule: str) -> None:
    status = 401 if rule == "LS016" else 404
    lines = [
        caddy(uri.format(n), ip=ROTATING[n % 19], status=status) for n in range(count)
    ]
    assert found(lines)[rule] == PREFIX


def test_another_prefix_is_another_client() -> None:
    lines = [failed(n, ip=f"2001:db8:1:{n}::1") for n in range(5)]
    assert found(lines) == {}


@pytest.mark.parametrize(
    "addresses",
    [
        [f"192.0.2.{n}" for n in range(1, 6)],
        [f"::ffff:192.0.2.{n}" for n in range(1, 6)],
        [f"fe80::{n}" for n in range(1, 6)],
        [f"fd00:1:2:3::{n}" for n in range(1, 6)],
        [f"64:ff9b::c000:20{n}" for n in range(1, 6)],
    ],
)
def test_addresses_of_unrelated_machines_stay_apart(addresses: list[str]) -> None:
    assert found([failed(n, ip=ip) for n, ip in enumerate(addresses)]) == {}


def test_a_mapped_address_is_the_ipv4_client_it_holds() -> None:
    lines = [failed(n, ip="192.0.2.1" if n % 2 else "::ffff:192.0.2.1") for n in range(5)]
    assert found(lines) == {"LS001": "192.0.2.1"}
    assert source_key("::FFFF:c000:201") == "192.0.2.1"


def test_the_allowlist_knows_a_mapped_address() -> None:
    lines = [failed(n, ip="::ffff:192.0.2.1") for n in range(5)]
    assert found(lines, allow=("192.0.2.0/24",)) == {}
    assert found(lines, allow=("::ffff:192.0.2.0/120",)) == {}
    assert found(lines, allow=("198.51.100.0/24",)) == {"LS001": "::ffff:192.0.2.1"}


def test_an_allowed_address_does_not_count_in_its_prefix() -> None:
    lines = [failed(n, ip=ip) for n, ip in enumerate(ROTATING[:5])]
    assert found(lines, allow=(ROTATING[0],)) == {}


@pytest.mark.parametrize("text", ["", "local", "not:an:address", "192.0.2.1"])
def test_what_is_not_an_ipv6_address_is_its_own_key(text: str) -> None:
    assert source_key(text) == text
