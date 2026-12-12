"""Unit tests for LS007 (sensitive path probing), LS008 (DNS tunneling) and SARIF 2.1.0 export."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import jsonschema
import pytest

from log_sentinel import __version__
from log_sentinel.cli import main
from log_sentinel.detector import (
    DNS_TUNNEL_EXCLUDED_SUFFIXES,
    DetectionThresholds,
    detect_alerts,
    dns_tunnel_indicator,
    sensitive_path_probe,
    shannon_entropy,
)
from log_sentinel.models import Alert, AnalysisReport, Severity
from log_sentinel.parsers import MAX_QNAME_LEN, parse_lines
from log_sentinel.sarif import SARIF_LEVEL, report_to_sarif

# Documentation-only addresses (RFC 5737) and domains (RFC 2606).
PROBER = "203.0.113.9"
OTHER = "203.0.113.10"
CLIENT = "192.0.2.50"
BASE_TS = 1_764_590_400  # 2025-12-01T12:00:00Z


# --- helpers -------------------------------------------------------------------------------


def caddy(uri: str, ts: float, ip: str = PROBER, status: int = 404) -> str:
    return json.dumps({"ts": ts, "request": {"client_ip": ip, "uri": uri}, "status": status})


def adguard(qname: str, second: int, ip: str = CLIENT, blocked: bool = False) -> str:
    minute, sec = divmod(second, 60)
    return json.dumps(
        {
            "T": f"2025-12-01T10:{minute:02d}:{sec:02d}Z",
            "IP": ip,
            "QH": qname,
            "Result": {"IsFiltered": blocked},
        }
    )


def b32_label(i: int, length: int = 52) -> str:
    """Deterministic base32 chunk like the ones DNS tunneling tools emit."""
    digest = hashlib.sha256(f"chunk-{i}".encode()).digest()
    return base64.b32encode(digest).decode().lower().rstrip("=")[:length]


def rotated_label(i: int) -> str:
    """30-char, high-entropy (all distinct chars) label below the 45-char length rule."""
    alphabet = "abcdefghijklmnopqrstuvwxyz2345"
    return alphabet[i:] + alphabet[:i]


def rule_alerts(lines: list[str], rule_id: str, **thresholds) -> list[Alert]:
    cfg = DetectionThresholds(**thresholds) if thresholds else None
    return [a for a in detect_alerts(parse_lines(lines), thresholds=cfg) if a.rule_id == rule_id]


# --- LS007: sensitive path probing -----------------------------------------------------------


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("/.env", "/.env"),
        ("/.env.production", "/.env"),
        ("/backend/.ENV", "/.env"),
        ("/%2eenv", "/.env"),
        ("/.git/config", "/.git/"),
        ("//.git/HEAD", "/.git/"),
        ("/wp-login.php?redirect_to=%2F", "/wp-login.php"),
        ("/blog/xmlrpc.php", "/xmlrpc.php"),
        ("/phpMyAdmin/index.php", "/phpmyadmin"),
        ("/phpmyadmin5/", "/phpmyadmin"),
        ("/actuator/env", "/actuator"),
        ("/server-status?auto", "/server-status"),
        ("/.aws/credentials", "/.aws/credentials"),
        ("\\.git\\config", "/.git/"),
    ],
)
def test_sensitive_path_probe_matches(uri: str, expected: str) -> None:
    assert sensitive_path_probe(uri) == expected


@pytest.mark.parametrize(
    "uri",
    [
        "/",
        "/environment",
        "/.envoy/config",
        "/docs/actuators",
        "/git/.gitignore",
        "/.github/workflows",
        "/.aws/config",
        "/wp-login.php.bak",
        "/search?q=/.env",  # only the path is inspected, not the query string
        "/blog/server-status-page",
        "/static/app.js#/.git/",
    ],
)
def test_sensitive_path_probe_ignores_legitimate_paths(uri: str) -> None:
    assert sensitive_path_probe(uri) is None


def test_ls007_alerts_on_sensitive_path_burst() -> None:
    lines = [caddy(u, BASE_TS + i) for i, u in enumerate(["/.env", "/.git/HEAD", "/xmlrpc.php"])]
    (alert,) = rule_alerts(lines, "LS007")

    assert alert.severity is Severity.HIGH
    assert alert.source == "caddy"
    assert alert.src_ip == PROBER
    assert alert.evidence_count == 3
    assert alert.mitre_technique.startswith("T1595.003")
    assert alert.nis2_reference.startswith("NIS2 Art. 21(2)(b)")
    assert "/.env, /.git/, /xmlrpc.php" in alert.detail


def test_ls007_counts_successful_responses() -> None:
    """A 200 on /.env means a secret may have leaked: every status counts."""
    lines = [caddy("/.env", BASE_TS + i, status=200) for i in range(3)]
    assert len(rule_alerts(lines, "LS007")) == 1
    assert rule_alerts(lines, "LS004") == []  # LS004 only covers 401/403/404


def test_ls007_ignores_legitimate_traffic_and_small_counts() -> None:
    lines = [caddy(f"/assets/app-{i}.js", BASE_TS + i, status=404) for i in range(20)]
    lines += [caddy("/.env", BASE_TS + 30), caddy("/wp-login.php", BASE_TS + 31)]
    assert rule_alerts(lines, "LS007") == []


def test_ls007_does_not_mix_sources() -> None:
    lines = [caddy("/.env", BASE_TS + i, ip=PROBER) for i in range(2)]
    lines += [caddy("/.env", BASE_TS + i, ip=OTHER) for i in range(2)]
    assert rule_alerts(lines, "LS007") == []


def test_ls007_sliding_window() -> None:
    spread = [caddy("/.env", BASE_TS + i * 120) for i in range(3)]  # one probe every 2 min
    assert rule_alerts(spread, "LS007", window_seconds=60) == []
    assert len(rule_alerts(spread, "LS007", window_seconds=300)) == 1
    assert len(rule_alerts(spread, "LS007")) == 1  # no window: whole file

    dense = spread + [caddy("/.git/config", BASE_TS + 241), caddy("/actuator", BASE_TS + 242)]
    (alert,) = rule_alerts(dense, "LS007", window_seconds=60)
    assert alert.evidence_count == 3
    assert "/actuator" in alert.detail


@pytest.mark.parametrize("entry", [PROBER, "203.0.113.0/24"])
def test_ls007_respects_allowlist(entry: str) -> None:
    lines = [caddy(u, BASE_TS + i) for i, u in enumerate(["/.env", "/.git/", "/actuator"])]
    assert rule_alerts(lines, "LS007", allowlist=(entry,)) == []


def test_ls007_threshold_is_configurable() -> None:
    lines = [caddy("/server-status", BASE_TS)]
    assert len(rule_alerts(lines, "LS007", http_sensitive_path_threshold=1)) == 1


# --- LS008: DNS tunneling ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "bits"),
    [("", 0.0), ("aaaa", 0.0), ("ab", 1.0), ("abcd", 2.0), ("aabb", 1.0)],
)
def test_shannon_entropy(text: str, bits: float) -> None:
    assert shannon_entropy(text) == pytest.approx(bits)


def test_dns_tunnel_indicator_long_and_high_entropy_labels() -> None:
    assert dns_tunnel_indicator(f"{b32_label(0)}.t.example.com") == "example.com"
    # long but low-entropy hex still trips the >= 45 length rule
    hex_label = hashlib.sha256(b"x").hexdigest()[:50]
    assert dns_tunnel_indicator(f"{hex_label}.example.net.") == "example.net"
    # 30 chars is below the length rule, so only the entropy rule can match
    assert dns_tunnel_indicator(f"{rotated_label(0)}.example.org") == "example.org"
    assert dns_tunnel_indicator(f"{rotated_label(0)}.example.org", entropy_threshold=5.0) is None
    # 'co.uk'-style suffixes keep three labels as the base domain
    assert dns_tunnel_indicator(f"{b32_label(1)}.evil.co.uk") == "evil.co.uk"


@pytest.mark.parametrize(
    "qname",
    [
        "www.example.com",
        "example.com",
        f"{b32_label(0)}.com",  # no subdomain: the long label is the domain itself
        "r4---sn-apo3qvuoxuxbt-j5pe.googlevideo.com",
        f"{b32_label(2)}.cloudfront.net",
        f"myapp-{b32_label(3, 30)}.z01.azurefd.net",
        f"{b32_label(4)}.s3.eu-west-1.amazonaws.com",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
        "a1b2c3d4e5f6.short.example.com",  # high entropy but too short
        "3f2504e0-4f89-11d3-9a0c-0305e82c3301.example.com",  # UUID-style, 36 chars, low entropy
    ],
)
def test_dns_tunnel_indicator_ignores_cdns_and_normal_names(qname: str) -> None:
    assert dns_tunnel_indicator(qname) is None


def test_excluded_suffixes_cover_common_cdns() -> None:
    for suffix in ("cloudfront.net", "akamaiedge.net", "googlevideo.com", "arpa"):
        assert suffix in DNS_TUNNEL_EXCLUDED_SUFFIXES


def test_ls008_alerts_on_distinct_encoded_subdomains() -> None:
    lines = [adguard(f"{b32_label(i)}.t.example.com", i) for i in range(5)]
    (alert,) = rule_alerts(lines, "LS008")

    assert alert.severity is Severity.HIGH
    assert alert.source == "adguard"
    assert alert.src_ip == CLIENT
    assert alert.evidence_count == 5
    assert alert.mitre_technique.startswith("T1071.004")
    assert alert.nis2_reference.startswith("NIS2 Art. 21(2)(b)")
    assert "5 distinct" in alert.detail
    assert "example.com" in alert.detail
    assert "longest label 52 chars" in alert.detail


def test_ls008_entropy_only_labels_and_blocked_queries_count() -> None:
    lines = [adguard(f"{rotated_label(i)}.c2.example.org", i, blocked=i % 2 == 0) for i in range(5)]
    assert len(rule_alerts(lines, "LS008")) == 1


def test_ls008_requires_distinct_names() -> None:
    """Repeating one long marketing hostname is not tunneling."""
    name = "thisisaverylonglabelforamarketingcampaignexample.promo.example.org"
    assert rule_alerts([adguard(name, i) for i in range(30)], "LS008") == []


def test_ls008_below_threshold_and_split_domains() -> None:
    four = [adguard(f"{b32_label(i)}.a.example.com", i) for i in range(4)]
    assert rule_alerts(four, "LS008") == []
    split = four[:3] + [adguard(f"{b32_label(i)}.example.net", i) for i in range(10, 13)]
    assert rule_alerts(split, "LS008") == []


def test_ls008_does_not_flag_cdn_heavy_clients() -> None:
    lines = []
    for i in range(40):
        lines.append(adguard(f"r{i}---sn-apo3qvuoxuxbt-j5pe{b32_label(i, 20)}.googlevideo.com", i))
        lines.append(adguard(f"{b32_label(i)}.cloudfront.net", i))
        lines.append(adguard(f"{b32_label(i)}.akamaiedge.net", i))
    assert rule_alerts(lines, "LS008") == []


def test_ls008_groups_by_client() -> None:
    lines = [adguard(f"{b32_label(i)}.t.example.com", i, ip=CLIENT) for i in range(3)]
    lines += [adguard(f"{b32_label(i)}.t.example.com", i, ip="192.0.2.51") for i in range(3, 6)]
    assert rule_alerts(lines, "LS008") == []


def test_ls008_sliding_window() -> None:
    lines = [adguard(f"{b32_label(i)}.t.example.com", i * 30) for i in range(6)]  # every 30 s
    assert rule_alerts(lines, "LS008", window_seconds=60) == []
    (alert,) = rule_alerts(lines, "LS008", window_seconds=120)
    assert alert.evidence_count == 5


@pytest.mark.parametrize("entry", [CLIENT, "192.0.2.0/24"])
def test_ls008_respects_allowlist(entry: str) -> None:
    lines = [adguard(f"{b32_label(i)}.t.example.com", i) for i in range(6)]
    assert rule_alerts(lines, "LS008", allowlist=(entry,)) == []


def test_ls008_thresholds_are_configurable() -> None:
    lines = [adguard(f"{b32_label(i, 40)}.t.example.com", i) for i in range(3)]
    assert rule_alerts(lines, "LS008") == []  # 40 chars, entropy rule only
    assert len(rule_alerts(lines, "LS008", dns_tunnel_threshold=3)) == 1
    assert rule_alerts(lines, "LS008", dns_tunnel_threshold=3, dns_tunnel_entropy=5.0) == []


def test_adguard_parser_keeps_full_query_name() -> None:
    qname = ".".join([b32_label(0)] * 4) + ".t.example.com"
    (event,) = parse_lines([adguard(qname, 0)], source="adguard")
    assert len(qname) > 120
    assert event.target == qname[:MAX_QNAME_LEN]


# --- SARIF 2.1.0 ---------------------------------------------------------------------------

# Subset of the OASIS SARIF 2.1.0 schema (sarif-schema-2.1.0.json) covering every object
# log-sentinel emits, with the same required properties, enums and types.
SARIF_SUBSET_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "object",
    "required": ["version", "runs"],
    "properties": {
        "$schema": {"type": "string", "format": "uri"},
        "version": {"enum": ["2.1.0"]},
        "runs": {"type": "array", "minItems": 1, "items": {"$ref": "#/definitions/run"}},
    },
    "definitions": {
        "message": {
            "type": "object",
            "anyOf": [{"required": ["text"]}, {"required": ["id"]}],
            "properties": {"text": {"type": "string"}},
        },
        "multiformatMessageString": {
            "type": "object",
            "required": ["text"],
            "properties": {"text": {"type": "string"}},
        },
        "propertyBag": {
            "type": "object",
            "properties": {
                "tags": {"type": "array", "uniqueItems": True, "items": {"type": "string"}}
            },
        },
        "level": {"enum": ["none", "note", "warning", "error"]},
        "reportingDescriptor": {
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "string"},
                "name": {"type": "string"},
                "shortDescription": {"$ref": "#/definitions/multiformatMessageString"},
                "fullDescription": {"$ref": "#/definitions/multiformatMessageString"},
                "defaultConfiguration": {
                    "type": "object",
                    "properties": {"level": {"$ref": "#/definitions/level"}},
                },
                "properties": {"$ref": "#/definitions/propertyBag"},
            },
        },
        "artifactLocation": {
            "type": "object",
            "properties": {
                "uri": {"type": "string", "format": "uri-reference"},
                "uriBaseId": {"type": "string"},
            },
        },
        "result": {
            "type": "object",
            "required": ["message"],
            "properties": {
                "ruleId": {"type": "string"},
                "ruleIndex": {"type": "integer", "minimum": -1},
                "level": {"$ref": "#/definitions/level"},
                "message": {"$ref": "#/definitions/message"},
                "locations": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "physicalLocation": {
                                "type": "object",
                                "anyOf": [
                                    {"required": ["address"]},
                                    {"required": ["artifactLocation"]},
                                ],
                                "properties": {
                                    "artifactLocation": {"$ref": "#/definitions/artifactLocation"}
                                },
                            }
                        },
                    },
                },
                "partialFingerprints": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "properties": {"$ref": "#/definitions/propertyBag"},
            },
        },
        "run": {
            "type": "object",
            "required": ["tool"],
            "properties": {
                "tool": {
                    "type": "object",
                    "required": ["driver"],
                    "properties": {
                        "driver": {
                            "type": "object",
                            "required": ["name"],
                            "properties": {
                                "name": {"type": "string"},
                                "version": {"type": "string"},
                                "semanticVersion": {"type": "string"},
                                "informationUri": {"type": "string", "format": "uri"},
                                "rules": {
                                    "type": "array",
                                    "uniqueItems": True,
                                    "items": {"$ref": "#/definitions/reportingDescriptor"},
                                },
                            },
                        }
                    },
                },
                "results": {"type": ["array", "null"], "items": {"$ref": "#/definitions/result"}},
                "properties": {"$ref": "#/definitions/propertyBag"},
            },
        },
    },
}


def mixed_lines() -> list[str]:
    lines = [caddy(u, BASE_TS + i) for i, u in enumerate(["/.env", "/.git/", "/actuator"])]
    lines += [caddy(f"/p{i}", BASE_TS + 10 + i) for i in range(8)]  # LS004 (MEDIUM)
    lines += [adguard(f"{b32_label(i)}.t.example.com", i) for i in range(5)]
    lines += [
        f"Dec 01 10:00:0{i} srv sshd[1]: Failed password for root from 198.51.100.4 port 22"
        for i in range(5)
    ]
    return lines


def sarif_for(lines: list[str], target: str = "logs/mixed.log") -> dict:
    events = parse_lines(lines)
    report = AnalysisReport(target=target, events_parsed=len(events), alerts=detect_alerts(events))
    return report_to_sarif(report, base_dir=Path.cwd())


def make_alert(rule_id: str, severity: Severity, ip: str = PROBER) -> Alert:
    return Alert(
        rule_id=rule_id,
        severity=severity,
        source="caddy",
        title=f"{rule_id} title",
        src_ip=ip,
        evidence_count=1,
        detail="detail.",
        mitre_technique="T1595.003 (Active Scanning: Wordlist Scanning)",
        nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
        recommended_action="act.",
    )


@pytest.mark.parametrize("lines", [mixed_lines(), []], ids=["alerts", "clean"])
def test_sarif_output_matches_schema(lines: list[str]) -> None:
    sarif = sarif_for(lines)
    jsonschema.Draft7Validator.check_schema(SARIF_SUBSET_SCHEMA)
    jsonschema.validate(sarif, SARIF_SUBSET_SCHEMA, format_checker=jsonschema.FormatChecker())
    assert sarif["version"] == "2.1.0"
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "log-sentinel"
    assert driver["version"] == __version__


def test_sarif_rules_results_and_tags() -> None:
    run = sarif_for(mixed_lines())["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    rule_ids = [r["id"] for r in rules]

    assert rule_ids == sorted(set(rule_ids)) == ["LS001", "LS004", "LS007", "LS008"]
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["locations"][0]["physicalLocation"]["artifactLocation"] == {
            "uri": "logs/mixed.log",
            "uriBaseId": "%SRCROOT%",
        }

    by_id = {r["id"]: r for r in rules}
    assert by_id["LS007"]["properties"]["tags"] == [
        "security",
        "caddy",
        "mitre:T1595.003",
        "nis2:Art. 21(2)(b)",
    ]
    assert "mitre:T1071.004" in by_id["LS008"]["properties"]["tags"]
    assert by_id["LS008"]["properties"]["security-severity"] == "8.0"
    assert by_id["LS004"]["defaultConfiguration"]["level"] == "warning"
    ls007 = next(r for r in run["results"] if r["ruleId"] == "LS007")
    assert ls007["message"]["text"].startswith(f"[{PROBER}] Sensitive path probing")
    assert ls007["properties"]["src_ip"] == PROBER


@pytest.mark.parametrize(
    ("severity", "level"),
    [
        (Severity.CRITICAL, "error"),
        (Severity.HIGH, "error"),
        (Severity.MEDIUM, "warning"),
        (Severity.LOW, "note"),
    ],
)
def test_sarif_severity_to_level(severity: Severity, level: str) -> None:
    report = AnalysisReport(target="x.log", events_parsed=1, alerts=[make_alert("LS999", severity)])
    result = report_to_sarif(report)["runs"][0]["results"][0]
    assert result["level"] == level == SARIF_LEVEL[severity]


def test_sarif_fingerprints_are_stable_per_rule_and_source() -> None:
    alerts = [make_alert("LS007", Severity.HIGH, PROBER), make_alert("LS007", Severity.HIGH, OTHER)]
    report = AnalysisReport(target="x.log", events_parsed=2, alerts=alerts)
    first = [r["partialFingerprints"] for r in report_to_sarif(report)["runs"][0]["results"]]
    again = [r["partialFingerprints"] for r in report_to_sarif(report)["runs"][0]["results"]]
    assert first == again
    assert first[0] != first[1]


def test_sarif_deterministic_summary() -> None:
    sarif = sarif_for(mixed_lines())
    summary = sarif["runs"][0]["properties"]["summary"]

    assert summary["alerts_by_severity"] == {"CRITICAL": 0, "HIGH": 3, "MEDIUM": 1, "LOW": 0}
    assert summary["alerts_by_rule"] == {"LS001": 1, "LS004": 1, "LS007": 1, "LS008": 1}
    assert summary["text"] == "4 alert(s) from 21 parsed event(s): 3 HIGH, 1 MEDIUM."
    assert json.dumps(sarif, sort_keys=True) == json.dumps(sarif_for(mixed_lines()), sort_keys=True)

    clean = sarif_for([])["runs"][0]
    assert clean["results"] == []
    assert clean["properties"]["summary"]["text"] == "0 alert(s) from 0 parsed event(s)."


def test_sarif_location_outside_workspace_is_file_uri(tmp_path: Path) -> None:
    report = AnalysisReport(target=str(tmp_path / "a.log"), events_parsed=1, alerts=[])
    report.alerts.append(make_alert("LS007", Severity.HIGH))
    sarif = report_to_sarif(report, base_dir=tmp_path / "elsewhere")
    location = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"].startswith("file://")
    assert "uriBaseId" not in location["artifactLocation"]


# --- CLI --format sarif ----------------------------------------------------------------------


def write_log(tmp_path: Path) -> Path:
    log = tmp_path / "mixed.log"
    log.write_text("\n".join(mixed_lines()) + "\n", encoding="utf-8")
    return log


def test_cli_sarif_stdout_and_exit_code(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    log = write_log(tmp_path)

    rc = main([str(log), "--format", "sarif", "--fail-on", "high"])
    sarif = json.loads(capsys.readouterr().out)

    assert rc == 1
    jsonschema.validate(sarif, SARIF_SUBSET_SCHEMA)
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {
        "LS001",
        "LS004",
        "LS007",
        "LS008",
    }
    assert sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ] == {"uri": "mixed.log", "uriBaseId": "%SRCROOT%"}
    assert main([str(log), "--format", "sarif", "--fail-on", "none"]) == 0


def test_cli_sarif_output_file(tmp_path: Path, capsys) -> None:
    log = write_log(tmp_path)
    out = tmp_path / "reports" / "log-sentinel.sarif"

    rc = main([str(log), "--format", "sarif", "--fail-on", "none", "-o", str(out)])

    assert rc == 0
    assert capsys.readouterr().out == ""
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_cli_sarif_ignores_ai(tmp_path: Path, capsys, monkeypatch) -> None:
    def no_ai(*_args, **_kwargs):
        raise AssertionError("Ollama must not be called for SARIF output")

    monkeypatch.setattr("log_sentinel.cli.summarize_alerts", no_ai)
    log = write_log(tmp_path)

    rc = main([str(log), "--format", "sarif", "--ai", "--fail-on", "none"])
    captured = capsys.readouterr()

    assert rc == 0
    assert "--ai is ignored with --format sarif" in captured.err
    assert "ai_summary" not in captured.out
