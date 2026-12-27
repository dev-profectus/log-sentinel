"""Hostile access-log input: it must not hide a request, forge output or stall the parser."""

from __future__ import annotations

import json
import time

import pytest

from log_sentinel.cli import (
    format_jsonl_report,
    format_markdown_report,
    format_text_report,
)
from log_sentinel.detector import detect_alerts
from log_sentinel.models import AnalysisReport
from log_sentinel.parsers import parse_lines


def _line(uri: str = "/login", user: str = "-", second: int = 0) -> str:
    return (
        f"203.0.113.9 - {user} [27/Dec/2026:10:00:{second:02d} +0000] "
        f'"POST {uri} HTTP/1.1" 401 5 "-" "x"'
    )


def _rules(lines: list[str]) -> set[str]:
    return {a.rule_id for a in detect_alerts(parse_lines(lines))}


# Apache writes a quote inside a Basic auth user name as \" and nginx as \x22.
@pytest.mark.parametrize("user", ['a\\"b', "a\\x22b", "a\\\\", 'x\\" 200 1 \\"'])
def test_an_escaped_quote_in_the_user_name_hides_nothing(user: str) -> None:
    lines = [_line(user=user, second=i) for i in range(10)]
    assert [e.status for e in parse_lines(lines)] == ["401"] * 10
    assert "LS016" in _rules(lines)


def test_a_user_name_cannot_fake_the_time_and_request() -> None:
    fake = 'x [01/Jan/2020:00:00:00 +0000] \\"GET /ok HTTP/1.1\\" 200 1'
    (event,) = parse_lines([_line(user=fake)])
    assert (event.target, event.status) == ("/login", "401")


# Java servers ignore ";name=value" in a path segment, so it still reaches the login.
def test_path_parameters_do_not_split_the_brute_force_count() -> None:
    assert "LS016" in _rules([_line(f"/login;v={i}", second=i) for i in range(10)])


def test_ls016_needs_exactly_the_threshold() -> None:
    assert "LS016" not in _rules([_line(second=i) for i in range(9)])
    assert "LS016" in _rules([_line(second=i) for i in range(10)])


def test_decoded_paths_put_no_control_characters_in_any_report() -> None:
    uri = "/login/%0A%0D%1b%5B2J%E2%80%A8%23%23forged"
    alerts = detect_alerts(parse_lines([_line(uri, second=i) for i in range(10)]))
    report = AnalysisReport(target="access.log", events_parsed=10, alerts=alerts)
    for render in (format_text_report, format_markdown_report, format_jsonl_report):
        out = render(report)
        assert "\x1b" not in out and "\u2028" not in out and "\r" not in out, render.__name__
        assert not any(line.startswith("##forged") for line in out.splitlines())
    resources = [json.loads(r).get("resource", "") for r in format_jsonl_report(report).split("\n")]
    assert all(r.isprintable() for r in resources)


@pytest.mark.parametrize("separator", ["\u2028", "\u2029", "\x85", "\x0c", "\x1c", "\r"])
def test_a_line_separator_inside_a_request_forges_no_event(separator: str) -> None:
    forged = _line(f"/a{separator}198.51.100.1 - - [27/Dec/2026:10:00:00 +0000] /b")
    events = parse_lines([forged])
    assert [e.src_ip for e in events] == ["203.0.113.9"]


@pytest.mark.parametrize(
    "line",
    [
        "203.0.113.9 - " + "[" * 16000,
        "203.0.113.9 - x " + "[27/Dec/2026:10:00:00 +0000] " * 600,
        "203.0.113.9 - " + '\\"' * 8000,
        "203.0.113.9 " + " " * 16000,
        '203.0.113.9 - u [27/Dec/2026:10:00:00 +0000] "' + "\\\\" * 8000,
    ],
    ids=["brackets", "repeated-times", "escaped-quotes", "spaces", "unclosed-request"],
)
def test_a_16_kb_hostile_line_is_rejected_quickly(line: str) -> None:
    best = min(_seconds(line) for _ in range(5))
    assert best < 0.01


def _seconds(line: str) -> float:
    start = time.perf_counter()
    assert parse_lines([line]) == []
    return time.perf_counter() - start
