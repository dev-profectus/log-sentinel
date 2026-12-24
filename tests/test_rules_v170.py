"""LS015 (cloud metadata SSRF) and the wider LS007/LS009/LS013 patterns."""

from __future__ import annotations

import time

import pytest
from test_rules_v160 import ATTACKER, BASE_TS, caddy, rule_alerts

from log_sentinel.detector import detect_alerts, sensitive_path_probe
from log_sentinel.models import AnalysisReport, Severity
from log_sentinel.parsers import parse_lines
from log_sentinel.sarif import report_to_sarif

# test_security_audit.py checks that far longer ones still take linear time.
LONG_URI = 4096


def best_time(line: str) -> float:
    """Seconds to parse and analyse one line: the best of five runs, so CI noise does not count."""
    runs = []
    for _ in range(5):
        started = time.perf_counter()
        detect_alerts(parse_lines([line]))
        runs.append(time.perf_counter() - started)
    return min(runs)


def hostile(unit: str, prefix: str = "/?q=") -> str:
    return caddy((prefix + unit * LONG_URI)[:LONG_URI])


# --- LS015: server-side request forgery against cloud metadata -------------------------------


@pytest.mark.parametrize(
    "uri",
    [
        "/fetch?url=http://169.254.169.254/latest/meta-data/",
        "/fetch?url=http%3A%2F%2F169.254.169.254%2F",
        "/fetch?url=http%253A%252F%252F169.254.169.254",
        "/proxy/http://169.254.169.254.nip.io/",
        "/fetch?url=http://[::ffff:169.254.169.254]/",
        "/fetch?url=http://169.254.170.2/v2/credentials",
        "/fetch?url=http://metadata.google.internal/computeMetadata/v1/",
        "/fetch?url=http://2852039166/",
        "/fetch?url=http://0xA9FEA9FE/",
        "/latest/meta-data/iam/security-credentials/",
        "/latest/user-data",
    ],
)
def test_ls015_flags_a_request_for_cloud_metadata(uri: str) -> None:
    (alert,) = rule_alerts([caddy(uri)], "LS015")
    assert alert.severity is Severity.HIGH
    assert alert.src_ip == ATTACKER
    assert alert.mitre_technique.startswith("T1552.005")
    assert "169.254" not in alert.detail  # payloads are not echoed into reports


@pytest.mark.parametrize(
    "uri",
    [
        "/docs/metadata",
        "/api/v1/latest",
        "/fetch?url=http://169.254.1.1/",
        "/fetch?url=http://1169.254.169.254.example.com/",
        "/search?q=169.254.169.2540",
        "/orders/2852039166",
        "/assets/a9fea9fe.js",
        "/blog/google-internal-metadata",
    ],
)
def test_ls015_ignores_lookalikes(uri: str) -> None:
    assert rule_alerts([caddy(uri)], "LS015") == []


def test_ls015_groups_by_client_and_reports_the_statuses() -> None:
    uri = "/fetch?url=http://169.254.169.254/"
    lines = [caddy(uri, status=200), caddy(uri, BASE_TS + 1, status=403)]
    (alert,) = rule_alerts(lines, "LS015")
    assert alert.evidence_count == 2 and "200, 403" in alert.detail
    assert rule_alerts(lines, "LS015", allowlist=(ATTACKER,)) == []
    assert rule_alerts(lines, "LS015", http_ssrf_threshold=3) == []


def test_ls015_reaches_sarif() -> None:
    alerts = detect_alerts(parse_lines([caddy("/?u=http://169.254.169.254/")]))
    report = report_to_sarif(AnalysisReport(target="access.log", events_parsed=1, alerts=alerts))
    rules = {r["id"]: r for r in report["runs"][0]["tool"]["driver"]["rules"]}
    assert "mitre:T1552.005" in rules["LS015"]["properties"]["tags"]


@pytest.mark.parametrize("unit", ["169.254.169.", "1", "%2", "169.254.169.254x", "/latest/"])
def test_ls015_stays_fast_on_a_hostile_line(unit: str) -> None:
    assert best_time(hostile(unit)) < 0.010


# --- LS009: local file inclusion -------------------------------------------------------------


@pytest.mark.parametrize(
    "uri, family",
    [
        ("/view?page=php://filter/convert.base64-encode/resource=index", "local file inclusion"),
        ("/view?page=PHP%3A%2F%2Finput", "local file inclusion"),
        ("/view?url=file:///etc/hostname", "local file inclusion"),
        ("/view?page=phar://upload.jpg/x", "local file inclusion"),
        ("/view?f=/proc/self/environ", "sensitive file read"),
        ("/view?f=/etc/shadow", "sensitive file read"),
        ("/view?f=c:%5Cwindows%5Cwin.ini", "sensitive file read"),
        ("/view?f=report.pdf%00.png", "null byte"),
    ],
)
def test_ls009_flags_file_inclusion(uri: str, family: str) -> None:
    (alert,) = rule_alerts([caddy(uri)], "LS009")
    assert family in alert.detail


@pytest.mark.parametrize(
    "uri",
    [
        "/docs/file-handling",
        "/u/profile:///settings",
        "/view?page=index.php",
        "/view?f=report.pdf",
        "/etc/shadows-of-war",
        "/proc/self-service",
        "/help/windows-and-win.initiative",
        "/price?q=100%25",
    ],
)
def test_ls009_ignores_harmless_file_names(uri: str) -> None:
    assert rule_alerts([caddy(uri)], "LS009") == []


@pytest.mark.parametrize("unit", ["=php:/", "=file:", "/etc/", "%00", "/windows/"])
def test_ls009_file_inclusion_stays_fast_on_a_hostile_line(unit: str) -> None:
    assert best_time(hostile(unit)) < 0.010


# --- LS009: SQL injection beyond "union select" ----------------------------------------------


@pytest.mark.parametrize(
    "uri",
    [
        "/login?user=admin'+or+'1'='1",
        "/login?user=admin%27%20OR%201%3D1--",
        "/i?id=1%22+or+1=1",
        "/i?id=1+and+sleep(5)",
        "/i?id=1'+or+pg_sleep(5)--",
        "/i?id=1';+waitfor+delay+'0:0:5'--",
        "/i?id=1+and+benchmark(5000000,md5(1))",
        "/i?id=1'/**/or/**/1=1",
        "/i?id=0+union+x+from+information_schema.tables",
        "/i?id=1';drop+table+users--",
    ],
)
def test_ls009_flags_sql_injection(uri: str) -> None:
    (alert,) = rule_alerts([caddy(uri)], "LS009")
    assert "SQL injection" in alert.detail


@pytest.mark.parametrize(
    "uri",
    [
        "/search?q=salt+or+pepper",
        "/search?q=O'Reilly+or+1+more",
        "/search?q=information_schema+tutorial",
        "/search?q=how+to+sleep(8h)",
        "/search?q=drop+table+lamp",
        "/search?q=wait+for+delay",
        "/search?q=benchmark+(2026)",
    ],
)
def test_ls009_ignores_ordinary_searches(uri: str) -> None:
    assert rule_alerts([caddy(uri)], "LS009") == []


@pytest.mark.parametrize("unit", ["' or ", "' or 1=", "and sleep", "/**/", "';"])
def test_ls009_sql_patterns_stay_fast_on_a_hostile_line(unit: str) -> None:
    assert best_time(hostile(unit)) < 0.010


# --- LS009: script injection beyond "<script" ------------------------------------------------


@pytest.mark.parametrize(
    "uri",
    [
        "/s?q=<img+src=x+onerror=alert(1)>",
        "/s?q=%3Csvg%2Fonload%3Dalert(1)%3E",
        "/s?q=<body+onload+=+go()>",
        "/s?q=%22><input+autofocus+onfocus=x()>",
        "/s?q=<iframe+src=//example.com>",
        "/go?next=javascript:alert(document.cookie)",
        "/go?next=JavaScript%3Avoid(0)",
    ],
)
def test_ls009_flags_script_injection(uri: str) -> None:
    (alert,) = rule_alerts([caddy(uri)], "LS009")
    assert "script injection" in alert.detail


@pytest.mark.parametrize(
    "uri",
    [
        "/s?onload=true",
        "/s?onerror=retry",
        "/s?q=a<b+and+online=yes",
        "/s?q=<b>bold</b>",
        "/s?q=javascript:+the+good+parts",
        "/docs/javascript:guide",
        "/s?q=iframe+sizing",
    ],
)
def test_ls009_ignores_harmless_markup_words(uri: str) -> None:
    assert rule_alerts([caddy(uri)], "LS009") == []


@pytest.mark.parametrize("unit", ["<a", "<a ", "<a on", "<a/onload ", "=javascript:"])
def test_ls009_script_patterns_stay_fast_on_a_hostile_line(unit: str) -> None:
    assert best_time(hostile(unit)) < 0.010


# --- LS007 and LS013: more files that should never be served ---------------------------------


@pytest.mark.parametrize(
    "uri, canonical",
    [
        ("/.svn/entries", "/.svn/"),
        ("/repo/.hg/store", "/.hg/"),
        ("/.htpasswd", "/.htpasswd"),
        ("/.htaccess", "/.htaccess"),
        ("/home/.ssh/authorized_keys", "/.ssh/"),
        ("/id_rsa", "/private-key"),
        ("/keys/ID_ED25519", "/private-key"),
        ("/.npmrc", "/.npmrc"),
        ("/.DS_Store", "/.ds_store"),
        ("/web.config", "/web.config"),
        ("/backup.sql", "/database-dump"),
        ("/db/dump.sql?x=1", "/database-dump"),
    ],
)
def test_ls007_recognises_more_sensitive_files(uri: str, canonical: str) -> None:
    assert sensitive_path_probe(uri) == canonical


@pytest.mark.parametrize(
    "uri",
    [
        "/id_rsa.pub",
        "/docs/htpasswd",
        "/ssh/guide",
        "/schema.sql.md",
        "/migrations/001_init.sql",
        "/web.config.example.md",
        "/.well-known/security.txt",
    ],
)
def test_ls007_ignores_files_that_only_look_alike(uri: str) -> None:
    assert sensitive_path_probe(uri) is None


@pytest.mark.parametrize("uri", ["/.htpasswd", "/id_rsa", "/.ssh/config", "/.npmrc", "/dump.sql"])
def test_ls013_fires_when_one_of_them_is_served(uri: str) -> None:
    (alert,) = rule_alerts([caddy(uri, status=200)], "LS013")
    assert alert.severity is Severity.CRITICAL
    assert rule_alerts([caddy(uri, status=404)], "LS013") == []


@pytest.mark.parametrize("uri", ["/web.config", "/.htaccess", "/.DS_Store", "/.svn/entries"])
def test_ls013_stays_quiet_for_files_that_hold_no_secret(uri: str) -> None:
    assert rule_alerts([caddy(uri, status=200)], "LS013") == []


def test_ls007_counts_the_new_files_towards_the_burst() -> None:
    lines = [caddy(u, BASE_TS + i) for i, u in enumerate(["/id_rsa", "/.htpasswd", "/dump.sql"])]
    (alert,) = rule_alerts(lines, "LS007")
    assert alert.evidence_count == 3


@pytest.mark.parametrize("unit", ["/.s", "/id_rsa.", "/a", "%2F"])
def test_ls007_stays_fast_on_a_hostile_line(unit: str) -> None:
    assert best_time(hostile(unit, prefix="/")) < 0.010
