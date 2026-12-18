"""I/O failures exit with code 2 and a message, never a traceback or a false "alerts" 1."""

from __future__ import annotations

from pathlib import Path

import pytest

from log_sentinel import cli
from log_sentinel.cli import main

SSH_FAIL = "Jan  1 10:00:00 host sshd[1]: Failed password for root from 192.0.2.7 port 22 ssh2\n"


def _log(tmp_path: Path, content: str | bytes = SSH_FAIL * 10) -> Path:
    log = tmp_path / "auth.log"
    if isinstance(content, bytes):
        log.write_bytes(content)
    else:
        log.write_text(content, encoding="utf-8")
    return log


@pytest.mark.parametrize(
    "error",
    [PermissionError(13, "Permission denied"), OSError(5, "Input/output error")],
    ids=["permission", "eio"],
)
def test_unreadable_log_exits_2(tmp_path: Path, monkeypatch, capsys, error: OSError) -> None:
    def boom(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(cli, "parse_log_file", boom)
    assert main([str(_log(tmp_path)), "--fail-on", "low"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("Error: Cannot read log file") and error.strerror in err


def test_unwritable_output_exits_2(tmp_path: Path, capsys) -> None:
    target = tmp_path / "report-dir"
    target.mkdir()
    assert main([str(_log(tmp_path)), "-o", str(target), "--fail-on", "none"]) == 2
    assert capsys.readouterr().err.startswith("Error: Cannot write")


def test_output_under_a_file_exits_2(tmp_path: Path, capsys) -> None:
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    output = blocker / "report.json"
    assert main([str(_log(tmp_path)), "-o", str(output), "--format", "json"]) == 2
    assert "Traceback" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "content",
    [b"", b"\xff\xfe\x00\x01garbage\n\x00\x00", ("\xe9" * 10 + "\n").encode("latin-1")],
    ids=["empty", "binary", "latin-1"],
)
def test_empty_or_undecodable_logs_are_analysed(tmp_path: Path, capsys, content: bytes) -> None:
    assert main([str(_log(tmp_path, content)), "--format", "json", "--fail-on", "low"]) == 0
    assert '"events_parsed": 0' in capsys.readouterr().out


def test_invalid_utf8_inside_a_real_line_keeps_the_event(tmp_path: Path, capsys) -> None:
    # The invalid bytes in the user name are replaced, not fatal.
    raw = SSH_FAIL.encode().replace(b"root", b"r\xff\xfeot") * 6
    assert main([str(_log(tmp_path, raw)), "--format", "json", "--fail-on", "high"]) == 1
    assert '"src_ip": "192.0.2.7"' in capsys.readouterr().out
