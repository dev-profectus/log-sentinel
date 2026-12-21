"""Tests for the rules added after v1.5.0 (LS012 onwards)."""

from __future__ import annotations

import json

import pytest

from log_sentinel.detector import DetectionThresholds, detect_alerts
from log_sentinel.models import Alert, AnalysisReport, Severity
from log_sentinel.parsers import parse_lines
from log_sentinel.sarif import report_to_sarif

# Documentation-only addresses (RFC 5737).
ATTACKER = "203.0.113.9"
OTHER = "203.0.113.10"
BASE_TS = 1_765_000_000.0


def caddy(uri: str, ts: float = BASE_TS, ip: str = ATTACKER, status: int = 404) -> str:
    request = {"client_ip": ip, "uri": uri, "host": "app.example.com"}
    return json.dumps({"ts": ts, "request": request, "status": status})


def rule_alerts(lines: list[str], rule_id: str, **thresholds) -> list[Alert]:
    cfg = DetectionThresholds(**thresholds) if thresholds else None
    return [a for a in detect_alerts(parse_lines(lines), thresholds=cfg) if a.rule_id == rule_id]


# --- LS012: web path enumeration -------------------------------------------------------------


def misses(count: int, **kwargs) -> list[str]:
    return [caddy(f"/dir{i}", BASE_TS + i, **kwargs) for i in range(count)]


def test_ls012_fires_on_fifteen_distinct_missing_paths() -> None:
    (alert,) = rule_alerts(misses(15), "LS012")
    assert alert.severity is Severity.MEDIUM
    assert alert.source == "caddy"
    assert alert.src_ip == ATTACKER
    assert alert.evidence_count == 15
    assert alert.mitre_technique.startswith("T1595.003")
    assert alert.nis2_reference.startswith("NIS2 Art. 21(2)(b)")
    assert alert.detail.startswith("15 distinct paths answered 404")


def test_ls012_stays_below_the_threshold() -> None:
    assert rule_alerts(misses(14), "LS012") == []


def test_ls012_counts_paths_not_requests() -> None:
    same = [caddy("/missing.png", BASE_TS + i) for i in range(200)]
    assert rule_alerts(same, "LS012") == []
    # The query string is not a different path.
    queries = [caddy(f"/search?q={i}", BASE_TS + i) for i in range(40)]
    assert rule_alerts(queries, "LS012") == []
    fragment = [caddy(f"/a#{i}", BASE_TS + i) for i in range(40)]
    assert rule_alerts(fragment, "LS012") == []


def test_ls012_only_counts_404_answers() -> None:
    for status in (200, 301, 401, 403, 500):
        assert rule_alerts(misses(30, status=status), "LS012") == [], status


def test_ls012_is_per_source() -> None:
    split = [caddy(f"/dir{i}", BASE_TS + i, ip=ATTACKER if i % 2 else OTHER) for i in range(28)]
    assert rule_alerts(split, "LS012") == []
    mixed = misses(15) + misses(3, ip=OTHER)
    (alert,) = rule_alerts(mixed, "LS012")
    assert alert.src_ip == ATTACKER


def test_ls012_honours_window_threshold_and_allowlist() -> None:
    slow = [caddy(f"/dir{i}", BASE_TS + i * 60) for i in range(15)]
    assert rule_alerts(slow, "LS012")
    assert rule_alerts(slow, "LS012", window_seconds=300) == []
    assert rule_alerts(slow, "LS012", window_seconds=900)
    assert rule_alerts(misses(15), "LS012", http_enum_path_threshold=16) == []
    assert rule_alerts(misses(5), "LS012", http_enum_path_threshold=5)
    assert rule_alerts(misses(15), "LS012", allowlist=("203.0.113.0/24",)) == []


def test_ls012_complements_ls004_and_survives_hostile_paths() -> None:
    found = {a.rule_id for a in detect_alerts(parse_lines(misses(20)))}
    assert {"LS004", "LS012"} <= found
    hostile = [caddy("/" + "A" * 5000 + str(i), BASE_TS + i) for i in range(20)]
    hostile += [caddy("/\x00\x1b[31m" + str(i), BASE_TS + i) for i in range(20)]
    (alert,) = rule_alerts(hostile, "LS012")
    assert "\x1b" not in alert.detail
    assert len(alert.detail) < 400


def sarif_run(lines: list[str], rule_id: str) -> dict:
    alerts = [a for a in detect_alerts(parse_lines(lines)) if a.rule_id == rule_id]
    report = AnalysisReport(target="access.log", events_parsed=len(lines), alerts=alerts)
    return report_to_sarif(report)["runs"][0]


def test_ls012_reaches_sarif() -> None:
    run = sarif_run(misses(15), "LS012")
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["LS012"]["properties"]["security-severity"] == "5.5"
    assert {r["level"] for r in run["results"]} == {"warning"}


# --- LS013: a secret path was served ---------------------------------------------------------


@pytest.mark.parametrize(
    ("uri", "path"),
    [
        ("/.env", "/.env"),
        ("/app/.env.production", "/.env"),
        ("/%2Eenv", "/.env"),
        ("/.git/config", "/.git/"),
        ("/site/.GIT/HEAD", "/.git/"),
        ("/.aws/credentials", "/.aws/credentials"),
    ],
)
@pytest.mark.parametrize("status", [200, 206])
def test_ls013_fires_once_a_secret_is_served(uri: str, path: str, status: int) -> None:
    (alert,) = rule_alerts([caddy(uri, status=status)], "LS013")
    assert alert.severity is Severity.CRITICAL
    assert alert.source == "caddy"
    assert alert.src_ip == ATTACKER
    assert alert.evidence_count == 1
    assert alert.mitre_technique.startswith("T1552.001")
    assert alert.nis2_reference.startswith("NIS2 Art. 23")
    assert path in alert.detail
    assert f"HTTP {status}" in alert.detail


@pytest.mark.parametrize("status", [301, 304, 401, 403, 404, 405, 500])
def test_ls013_ignores_answers_that_did_not_serve_the_file(status: int) -> None:
    assert rule_alerts([caddy("/.env", status=status)], "LS013") == []
    assert rule_alerts([caddy("/.git/config", status=status)], "LS013") == []


@pytest.mark.parametrize(
    "uri", ["/wp-login.php", "/xmlrpc.php", "/phpmyadmin/", "/actuator", "/server-status"]
)
def test_ls013_leaves_login_pages_to_ls007(uri: str) -> None:
    # A login page that answers 200 is normal; only files that hold secrets count here.
    assert rule_alerts([caddy(uri, status=200)] * 5, "LS013") == []


@pytest.mark.parametrize("uri", ["/environment", "/docs/env", "/envelope.git", "/app.git"])
def test_ls013_ignores_look_alikes(uri: str) -> None:
    assert rule_alerts([caddy(uri, status=200)], "LS013") == []


def test_ls013_joins_ls007_and_is_per_source() -> None:
    uris = ["/.env", "/.git/HEAD", "/.aws/credentials"]
    lines = [caddy(uri, BASE_TS + i, status=200) for i, uri in enumerate(uris)]
    found = {a.rule_id for a in detect_alerts(parse_lines(lines))}
    assert {"LS007", "LS013"} <= found
    (alert,) = rule_alerts(lines, "LS013")
    assert alert.evidence_count == 3
    assert all(p in alert.detail for p in ("/.env", "/.git/", "/.aws/credentials"))
    other = lines + [caddy("/.env", status=200, ip=OTHER)]
    assert {a.src_ip for a in rule_alerts(other, "LS013")} == {ATTACKER, OTHER}


def test_ls013_honours_window_threshold_and_allowlist() -> None:
    lines = [caddy("/.env", BASE_TS + i * 600, status=200) for i in range(3)]
    assert rule_alerts(lines, "LS013", window_seconds=300)[0].evidence_count == 1
    assert rule_alerts(lines, "LS013", window_seconds=1300)[0].evidence_count == 3
    assert rule_alerts(lines, "LS013", http_secret_served_threshold=2, window_seconds=300) == []
    assert rule_alerts(lines, "LS013", http_secret_served_threshold=3)
    assert rule_alerts(lines, "LS013", allowlist=("203.0.113.0/24",)) == []


def test_ls013_reaches_sarif_as_an_error() -> None:
    run = sarif_run([caddy("/.env", status=200)], "LS013")
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["LS013"]["properties"]["security-severity"] == "9.5"
    assert {r["level"] for r in run["results"]} == {"error"}
