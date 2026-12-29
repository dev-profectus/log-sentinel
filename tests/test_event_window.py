"""Slow attacks spread over batches are counted, and only when a window is asked for."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from test_ipv6_prefix import accepted, failed
from test_rules_v160 import caddy

from log_sentinel import api, state
from log_sentinel.cli import main
from log_sentinel.parsers import parse_lines
from log_sentinel.state import EventWindow, StateError


def rules(window: EventWindow, *lines: str) -> list[str]:
    return [a.rule_id for a in window.analyze(parse_lines(lines))]


def test_a_slow_attack_is_counted_across_batches() -> None:
    window = EventWindow(3600)
    for minute in range(4):
        assert rules(window, failed(minute * 120)) == []
    assert rules(window, failed(600)) == ["LS001"]
    assert rules(window, accepted(700)) == ["LS002", "LS001"]


def test_what_is_older_than_the_window_is_forgotten() -> None:
    window = EventWindow(60)
    for minute in range(8):
        assert rules(window, failed(minute * 120)) == []
    assert len(window.entries) == 1


def test_the_same_lines_read_again_count_once() -> None:
    window = EventWindow()
    lines = [failed(second) for second in range(3)]
    for _ in range(4):
        assert rules(window, *lines) == []
    assert len(window.entries) == 3


def test_only_who_acted_in_the_batch_is_reported_again() -> None:
    window = EventWindow()
    assert rules(window, *(failed(second) for second in range(5))) == ["LS001"]
    assert rules(window, failed(30, ip="198.51.100.7")) == []
    assert rules(window, failed(31)) == ["LS001"]


def test_ordinary_requests_are_not_kept() -> None:
    window = EventWindow()
    window.analyze(parse_lines([caddy("/index.html", status=200)]))
    assert window.entries == []
    window.analyze(parse_lines([caddy("/.env", status=200)]))
    assert len(window.entries) == 1 and window.entries[0][1].raw == ""


def test_a_flood_from_one_source_does_not_push_others_out(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(state, "MAX_STATE_EVENTS", 20)
    window = EventWindow()
    rules(window, *(failed(second) for second in range(4)))
    rules(window, *(failed(second, ip="198.51.100.7") for second in range(4, 200)))
    assert len(window.entries) <= 20
    assert rules(window, failed(300)) == ["LS001"]


def test_a_line_from_the_future_does_not_empty_the_window() -> None:
    window = EventWindow()
    rules(window, *(failed(second) for second in range(4)))
    rules(window, failed(10, ip="198.51.100.7").replace("2026-", "2099-"))
    assert rules(window, failed(20)) == ["LS001"]


def test_the_cli_keeps_state_in_a_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    log, store = tmp_path / "auth.log", tmp_path / "state.json"
    for minute in range(5):
        log.write_text(failed(minute * 120) + "\n", encoding="utf-8")
        assert main([str(log), "--state", str(store), "--format", "json"]) == int(minute == 4)
    assert '"rule_id": "LS001"' in capsys.readouterr().out
    # Without --state nothing is remembered.
    assert main([str(log)]) == 0


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        '{"tool": "other", "version": 1, "events": []}',
        '{"tool": "log-sentinel", "version": 1, "events": [{"src_ip": 3}]}',
        '{"tool": "log-sentinel", "version": 1, "events": 5}',
        "[" * 200_000,
    ],
)
def test_a_broken_state_file_is_an_error_and_is_left_alone(tmp_path: Path, content: str) -> None:
    log, store = tmp_path / "auth.log", tmp_path / "state.json"
    log.write_text(failed(1) + "\n", encoding="utf-8")
    store.write_text(content, encoding="utf-8")
    assert main([str(log), "--state", str(store)]) == 2
    assert store.read_text(encoding="utf-8") == content


def test_a_report_that_was_not_written_is_made_again(tmp_path: Path) -> None:
    log, store = tmp_path / "auth.log", tmp_path / "state.json"
    log.write_text("\n".join(failed(n) for n in range(5)) + "\n", encoding="utf-8")
    # A folder where the report should go: the write fails.
    assert main([str(log), "--state", str(store), "--output", str(tmp_path)]) == 2
    assert main([str(log), "--state", str(store)]) == 1


def test_the_state_may_not_be_the_log(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    log.write_text(failed(1) + "\n", encoding="utf-8")
    assert main([str(log), "--state", str(log)]) == 2
    assert main([str(log), "--state", str(tmp_path / "s"), "--state-window", "0"]) == 2
    assert log.read_text(encoding="utf-8") == failed(1) + "\n"


def test_a_link_is_not_followed(tmp_path: Path) -> None:
    target, link = tmp_path / "other", tmp_path / "state.json"
    target.write_text("keep", encoding="utf-8")
    try:
        os.symlink(target, link)
    except OSError:
        pytest.skip("symbolic links need a privilege here")
    for use in (EventWindow().load, EventWindow().save):
        with pytest.raises(StateError):
            use(link)
    assert target.read_text(encoding="utf-8") == "keep"


def _post(client: TestClient, line: str) -> list[str]:
    response = client.post("/analyze", json={"logs": line})
    return [a["rule_id"] for a in response.json()["alerts"]]


@pytest.mark.parametrize(("seconds", "expected"), [("3600", ["LS001"]), ("", [])])
def test_the_api_remembers_only_when_told_to(
    monkeypatch: pytest.MonkeyPatch, seconds: str, expected: list[str]
) -> None:
    monkeypatch.delenv("LOG_SENTINEL_API_KEY", raising=False)
    monkeypatch.setenv("LOG_SENTINEL_STATE_WINDOW_SECONDS", seconds)
    monkeypatch.setattr(api, "_WINDOW", api._event_window())
    client = TestClient(api.app)
    found = [_post(client, failed(minute * 120)) for minute in range(5)]
    assert found[-1] == expected and found[0] == []


def test_a_wrong_window_setting_is_not_ignored(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LOG_SENTINEL_STATE_WINDOW_SECONDS", "forever")
    with pytest.raises(ValueError):
        api._event_window()

