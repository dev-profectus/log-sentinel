"""Regression tests for the findings listed in SECURITY_AUDIT.md."""

from __future__ import annotations

import asyncio
import json
import random
import threading
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from log_sentinel.api import app
from log_sentinel.cli import _md_escape
from log_sentinel.detector import _correlated_prior_failures, detect_alerts
from log_sentinel.limits import MAX_BODY_BYTES
from log_sentinel.models import Alert, LogEvent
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


# --- S4: the API checks the key and the size before it reads anything ------------------------

KEY = "k" * 32
CHUNK = b"x" * 65_536


def _post_raw(headers: dict[str, str], chunks: int) -> tuple[int, int]:
    """POST /analyze straight to the ASGI app; return the status and the bytes it read."""
    read = 0
    sent: list[dict] = []

    async def receive() -> dict:
        nonlocal read
        read += len(CHUNK)
        return {"type": "http.request", "body": CHUNK, "more_body": read < chunks * len(CHUNK)}

    async def send(message: dict) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/analyze",
        "raw_path": b"/analyze",
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("127.0.0.1", 1),
        "server": ("127.0.0.1", 8000),
    }
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    assert (b"cache-control", b"no-store") in start["headers"]
    return start["status"], read


@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "wrong"}, {"X-API-Key": ""}])
def test_no_byte_of_the_body_is_read_without_the_key(
    monkeypatch: pytest.MonkeyPatch, headers: dict[str, str]
) -> None:
    monkeypatch.setenv("LOG_SENTINEL_API_KEY", KEY)
    status, read = _post_raw({"Content-Type": "application/json", **headers}, 1_000)
    assert (status, read) == (401, 0)


@pytest.mark.parametrize("declared", [True, False])
def test_a_body_stops_at_the_limit(monkeypatch: pytest.MonkeyPatch, declared: bool) -> None:
    monkeypatch.setenv("LOG_SENTINEL_API_KEY", KEY)
    headers = {"Content-Type": "application/json", "X-API-Key": KEY}
    if declared:
        headers["Content-Length"] = str(1_000 * len(CHUNK))
    status, read = _post_raw(headers, 1_000)
    assert status == 413
    assert read <= (0 if declared else MAX_BODY_BYTES + len(CHUNK))


def test_the_largest_batch_still_fits(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_SENTINEL_API_KEY", KEY)
    headers = {"X-API-Key": KEY, "Content-Type": "application/json"}
    body = json.dumps({"logs": "\ufffd" * 500_000})  # six bytes for each character
    response = TestClient(app).post("/analyze", content=body, headers=headers)
    assert response.status_code == 200


def test_health_answers_while_analyses_pile_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LOG_SENTINEL_API_KEY", raising=False)
    lock = threading.Lock()
    running: list[int] = [0, 0]  # now, and the most at once

    def slow_analysis(*_args: object, **_kwargs: object) -> list:
        with lock:
            running[0] += 1
            running[1] = max(running)
        time.sleep(0.2)
        with lock:
            running[0] -= 1
        return []

    monkeypatch.setattr("log_sentinel.api.detect_alerts", slow_analysis)

    async def scenario() -> tuple[float, list[int]]:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://siem") as client:
            posts = [
                asyncio.create_task(client.post("/analyze", json={"logs": "x"})) for _ in range(60)
            ]
            await asyncio.sleep(0.05)
            started = time.perf_counter()
            assert (await client.get("/health")).status_code == 200
            elapsed = time.perf_counter() - started
            return elapsed, [response.status_code for response in await asyncio.gather(*posts)]

    elapsed, statuses = asyncio.run(scenario())
    assert elapsed < 0.15
    assert running[1] <= 2
    assert set(statuses) == {200, 503}  # the ones over the queue are told to come back
    assert _analyze("x")["events_parsed"] == 0  # and every place was given back


def test_a_login_after_many_failures_takes_linear_time() -> None:
    line = f"Dec 24 10:00:00 h sshd[1]: {{}} password for bob from {ATTACKER} port 22 ssh2"
    events = parse_lines([line.format("Failed"), line.format("Accepted")] * 6_000)
    started = time.perf_counter()
    alerts = detect_alerts(events)
    assert time.perf_counter() - started < 1
    [alert] = [a for a in alerts if a.rule_id == "LS002"]
    assert "after 6000 failures" in alert.detail


@pytest.mark.parametrize("window", [None, 1, 60, 3_600])
@pytest.mark.parametrize("timed", ["all", "none", "some"])
def test_prior_failures_are_counted_as_before(window: int | None, timed: str) -> None:
    rng = random.Random(f"{window}{timed}")  # noqa: S311 - reproducible, not secret
    for _ in range(50):
        entries = []
        for index in range(rng.randrange(2, 25)):
            known = timed == "all" or (timed == "some" and rng.random() < 0.6)
            stamp = float(rng.randrange(200)) if known else None
            entries.append((index, LogEvent("ssh", "", "x", timestamp=stamp), rng.random() < 0.7))
        fails = [(i, ev) for i, ev, failed in entries if failed]
        accepts = [(i, ev) for i, ev, failed in entries if not failed]
        expected = 0
        any_timed = any(ev.timestamp is not None for _, ev in fails)
        for i, accept in accepts:
            if accept.timestamp is not None and any_timed:
                gaps = [accept.timestamp - e.timestamp for _, e in fails if e.timestamp is not None]
                count = sum(0 <= gap and (window is None or gap <= window) for gap in gaps)
            else:
                count = sum(j < i for j, _ in fails)
            expected = max(expected, count)
        assert _correlated_prior_failures(fails, accepts, window) == expected


# --- S5: one broken line does not cost the batch ---------------------------------------------


@pytest.mark.parametrize(
    "broken",
    [
        '{"ts": '
        + "9" * 400
        + ', "request": {"client_ip": "192.0.2.9", "uri": "/"}, "status": 200}',
        '{"ts": 1, "request": {"client_ip": "192.0.2.9", "uri": "/\\ud800"}, "status": 200}',
        '{"ts": 1, "request": {"client_ip": "192.0.2.9", "uri": "/.env\\udfff"}, "status": 404}',
        '{"T": "2026-12-24T10:00:00Z", "IP": "192.0.2.9", "QH": "a\\ud800.example"}',
    ],
    ids=["huge-timestamp", "surrogate", "low-surrogate", "dns-surrogate"],
)
def test_a_broken_line_does_not_lose_the_others(broken: str) -> None:
    body = _analyze("\n".join([broken] * 12 + [_caddy("/.env")]))
    assert body["events_parsed"] == 13
    assert "LS013" in {alert["rule_id"] for alert in body["alerts"]}


@pytest.mark.parametrize(
    "payload",
    [b'{"logs": "secret-token \\ud800"}', b'{"logs": "x", "allowlist": ["secret-token\\ud800"]}'],
)
def test_an_invalid_request_is_a_422_that_does_not_echo_it(payload: bytes) -> None:
    client = TestClient(app, raise_server_exceptions=False)
    headers = {"Content-Type": "application/json"}
    response = client.post("/analyze", content=payload, headers=headers)
    assert response.status_code == 422
    assert response.json()["detail"][0]["loc"][0] == "body"
    assert "input" not in response.json()["detail"][0]


# --- S6: a report does not link to the attacker's site ---------------------------------------


@pytest.mark.parametrize("text", ["http://evil.example/x", "HTTPS://evil.example", "ftp://a.b"])
def test_a_url_from_the_log_is_not_a_link(text: str) -> None:
    assert "://" not in _md_escape(text)


@pytest.mark.parametrize("text", ["www.evil.example", "WWW.evil.example", "x www.evil.example"])
def test_a_www_name_from_the_log_is_not_a_link(text: str) -> None:
    assert "www." not in _md_escape(text).lower()


# --- S7: each user's sudo failures are an alert of their own ---------------------------------


def test_sudo_alerts_say_whose_failures_they_are() -> None:
    line = "Dec 24 10:00:00 h sudo: {} : 3 incorrect password attempts ; TTY=pts/0"
    alerts = _alerts([line.format("bob"), line.format("eve")] * 2)
    assert {(a.rule_id, a.src_ip, a.resource) for a in alerts} == {
        ("LS006", "local", "bob"),
        ("LS006", "local", "eve"),
    }
