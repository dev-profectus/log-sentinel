"""Per-rule alert counters in /metrics and /metrics/prometheus."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from log_sentinel.api import RULES_CATALOG, app

client = TestClient(app)

RULE_IDS = [f"LS{n:03d}" for n in range(1, 16)]
SAMPLE_RE = re.compile(r'log_sentinel_alerts_by_rule_total\{rule="(LS\d{3})"\} (\d+)')
# Documentation address (RFC 5737) and a user name that must never reach the metrics.
SOURCE_IP = "198.51.100.33"
USERNAME = "very-private-account"
BRUTE_FORCE = "\n".join(
    f"Nov 30 14:00:0{i} srv sshd[9]: Failed password for {USERNAME} from {SOURCE_IP} port 440{i}"
    for i in range(5)
)


def _json_counts() -> dict[str, int]:
    return client.get("/metrics").json()["alerts_by_rule"]


def _prometheus_counts() -> dict[str, int]:
    text = client.get("/metrics/prometheus").text
    return {m.group(1): int(m.group(2)) for m in map(SAMPLE_RE.fullmatch, text.splitlines()) if m}


def _analyze() -> list[str]:
    resp = client.post("/analyze", json={"source": "ssh", "logs": BRUTE_FORCE})
    assert resp.status_code == 200
    return [alert["rule_id"] for alert in resp.json()["alerts"]]


def test_every_catalogued_rule_is_exposed() -> None:
    assert [rule["rule_id"] for rule in RULES_CATALOG] == RULE_IDS
    assert sorted(_json_counts()) == RULE_IDS
    assert list(_prometheus_counts()) == RULE_IDS


def test_only_the_triggered_rules_increment_and_both_views_agree() -> None:
    before = _json_counts()
    triggered = _analyze()
    after = _json_counts()

    assert triggered == ["LS001"]
    assert after == {**before, "LS001": before["LS001"] + 1}
    assert _prometheus_counts() == after


def test_concurrent_requests_do_not_lose_increments() -> None:
    before = _json_counts()["LS001"]
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(lambda _: _analyze(), range(40)))
    assert _json_counts()["LS001"] == before + 40


def test_metrics_do_not_leak_log_contents() -> None:
    _analyze()
    for path in ("/metrics", "/metrics/prometheus"):
        body = client.get(path).text
        assert SOURCE_IP not in body
        assert USERNAME not in body


def test_prometheus_exposition_is_well_formed() -> None:
    resp = client.get("/metrics/prometheus")
    assert resp.headers["content-type"].startswith("text/plain; version=0.0.4")
    assert resp.text.endswith("\n")
    sample = re.compile(r'[a-zA-Z_:][a-zA-Z0-9_:]*(\{[a-z_]+="[^"\\\n]*"\})? \d+')
    typed: list[str] = []
    for line in resp.text.splitlines():
        if line.startswith("# TYPE "):
            typed.append(line.split()[2])
        elif not line.startswith("# HELP "):
            assert sample.fullmatch(line), line
            assert line.split("{")[0].split(" ")[0] in typed, line
    assert len(typed) == len(set(typed))
