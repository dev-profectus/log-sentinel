"""Hostile or corrupt log lines never stop an analysis."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from log_sentinel.api import app
from log_sentinel.cli import main
from log_sentinel.parsers import MAX_LINE_LEN, parse_json_line, parse_lines

CADDY_404 = (
    '{"ts": 1700000000, "request": {"client_ip": "192.0.2.10", "uri": "/.env"}, "status": 404}'
)


@pytest.mark.parametrize(
    "line",
    [
        '{"a": ' + "[" * 5000 + "]" * 5000 + "}",
        '{"a": ' + '{"b": ' * 2000 + "1" + "}" * 2000 + "}",
    ],
    ids=["arrays", "objects"],
)
def test_deeply_nested_json_lines_are_skipped(line: str) -> None:
    assert len(line) <= MAX_LINE_LEN * 4
    assert parse_json_line(line) is None
    events = parse_lines([line, CADDY_404])
    assert [e.src_ip for e in events] == ["192.0.2.10"]


def test_cli_survives_a_deeply_nested_line(tmp_path: Path, capsys) -> None:
    log = tmp_path / "access.log"
    log.write_text('{"a": ' + "[" * 5000 + "]" * 5000 + "}\n" + CADDY_404 + "\n", "utf-8")
    assert main([str(log), "--format", "json", "--fail-on", "none"]) == 0
    assert "Traceback" not in capsys.readouterr().err


def test_api_survives_a_deeply_nested_line(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LOG_SENTINEL_API_KEY", raising=False)
    client = TestClient(app)
    logs = '{"a": ' + "[" * 5000 + "]" * 5000 + "}\n" + CADDY_404
    response = client.post("/analyze", json={"logs": logs})
    assert response.status_code == 200
