"""Findings of the 2026-12-29 audit of the event window (S8, S9, S11 and S12)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from test_event_window import rules
from test_ipv6_prefix import failed
from test_rules_v160 import caddy

from log_sentinel import state
from log_sentinel.cli import main
from log_sentinel.detector import DetectionThresholds
from log_sentinel.models import Alert, LogEvent
from log_sentinel.parsers import parse_lines
from log_sentinel.state import EventWindow


@pytest.mark.parametrize("filler", ["\U0001f600", "\u00e9", '"', "a"])
def test_a_state_file_can_always_be_read_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filler: str
) -> None:
    monkeypatch.setattr(state, "MAX_STATE_BYTES", 200_000)
    window = EventWindow()
    lines = [caddy(f"/{n}/" + filler * 3000, ip=f"192.0.2.{n}") for n in range(100)]
    window.analyze(parse_lines(lines))
    window.save(tmp_path / "state.json")
    again = EventWindow()
    again.load(tmp_path / "state.json")
    # The newest events are the ones that stay.
    assert again.entries and again.entries[-1][1].src_ip == "192.0.2.99"


@pytest.mark.parametrize("filler", ["\U0001f600", "\u00e9", '"', "a", "\U0001f600" + "a" * 3000])
def test_a_remembered_request_has_a_bounded_size(filler: str) -> None:
    window = EventWindow()
    window.analyze(parse_lines([caddy(("/" + filler * 3000)[:3000])]))
    uri = window.entries[0][1].uri
    assert uri.startswith("/" + filler[0])
    assert max(len(json.dumps(uri)), sys.getsizeof(uri)) <= 2200


def test_the_past_of_other_sources_is_not_judged_again(monkeypatch: pytest.MonkeyPatch) -> None:
    window = EventWindow()
    window.analyze(parse_lines([caddy(f"/{n}", ip=f"192.0.2.{n}") for n in range(200)]))
    judged: list[int] = []
    real = state.detect_alerts

    def counting(events: list[LogEvent], **kwargs: DetectionThresholds) -> list[Alert]:
        judged.append(len(events))
        return real(events, **kwargs)

    monkeypatch.setattr(state, "detect_alerts", counting)
    window.analyze(parse_lines([caddy("/x", ip="192.0.2.7")]))
    assert judged == [2]


def test_a_server_error_burst_still_counts_every_client() -> None:
    window = EventWindow()
    lines = [caddy(f"/{n}", ip=f"192.0.2.{n}", status=502) for n in range(12)]
    assert rules(window, *lines[:9]) == []
    assert rules(window, lines[9]) == ["LS010"]


def test_an_event_dated_far_ahead_is_not_kept_for_ever() -> None:
    window = EventWindow(60)
    window.analyze(parse_lines([failed(1).replace("2026-", "2099-")]))
    assert window.entries == []


def test_a_number_too_large_in_the_state_is_an_error_not_a_crash(tmp_path: Path) -> None:
    log, store = tmp_path / "auth.log", tmp_path / "state.json"
    log.write_text(failed(1) + "\n", encoding="utf-8")
    assert main([str(log), "--state", str(store)]) == 0
    data = json.loads(store.read_text(encoding="utf-8"))
    data["events"][0]["timestamp"] = 10**400
    store.write_text(json.dumps(data), encoding="utf-8")
    assert main([str(log), "--state", str(store)]) == 2
