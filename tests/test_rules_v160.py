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


@pytest.mark.parametrize("rule_id", ["LS012"])
def test_new_rules_reach_sarif(rule_id: str) -> None:
    alerts = [a for a in detect_alerts(parse_lines(misses(15))) if a.rule_id == rule_id]
    report = AnalysisReport(target="access.log", events_parsed=15, alerts=alerts)
    run = report_to_sarif(report)["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules[rule_id]["properties"]["security-severity"] == "5.5"
    assert {r["level"] for r in run["results"]} == {"warning"}
