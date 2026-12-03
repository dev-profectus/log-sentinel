"""Unit and CLI integration tests for log-sentinel detection rules LS001-LS005."""

from __future__ import annotations

import json
from pathlib import Path

from log_sentinel.cli import main
from log_sentinel.detector import detect_alerts
from log_sentinel.parsers import parse_lines


def test_ssh_bruteforce_and_compromise_trigger_ls001_ls002() -> None:
    lines = [
        f"Nov 30 12:00:0{i} srv sshd[10]: Failed password for root from 198.51.100.9 port 4000{i}"
        for i in range(5)
    ]
    lines.append("Nov 30 12:01:00 srv sshd[11]: Accepted publickey for root from 198.51.100.9")

    alerts = detect_alerts(parse_lines(lines))
    ids = {a.rule_id for a in alerts}

    assert "LS001" in ids
    assert "LS002" in ids


def test_ufw_port_scan_triggers_ls003() -> None:
    lines = [
        f"Nov 30 12:10:00 srv kernel: [UFW BLOCK] SRC=203.0.113.5 DST=192.0.2.1 PROTO=TCP DPT={p}"
        for p in (22, 80, 443, 3306, 8080)
    ]
    alerts = detect_alerts(parse_lines(lines))

    assert [a.rule_id for a in alerts] == ["LS003"]


def test_caddy_burst_and_adguard_spike_trigger_ls004_ls005(tmp_path: Path, capsys) -> None:
    lines = [
        json.dumps({"request": {"remote_ip": "198.51.100.77", "uri": f"/p{i}"}, "status": 403})
        for i in range(8)
    ]
    lines.extend(
        json.dumps(
            {
                "IP": "192.0.2.44",
                "QH": f"c2-{i}.bad.example",
                "Result": {"IsFiltered": True},
            }
        )
        for i in range(10)
    )
    log_file = tmp_path / "mixed.log"
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    rc = main([str(log_file), "--format", "json", "--fail-on", "high"])
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    ids = {a["rule_id"] for a in data["alerts"]}

    assert rc == 1
    assert ids == {"LS004", "LS005"}


def test_clean_log_returns_zero(tmp_path: Path, capsys) -> None:
    log_file = tmp_path / "clean.log"
    log_file.write_text(
        "Nov 30 13:00:00 srv sshd[99]: Accepted publickey for ops from 192.0.2.20 port 55555\n",
        encoding="utf-8",
    )

    rc = main([str(log_file)])
    captured = capsys.readouterr()

    assert rc == 0
    assert "No suspicious patterns detected" in captured.out


def test_ls006_detects_sudo_privilege_escalation_failures() -> None:
    lines = [
        "Dec 01 18:00:01 srv sudo: guest : user NOT in sudoers ; TTY=pts/0 ; COMMAND=/bin/sh",
        "Dec 01 18:00:05 srv sudo: guest : 3 incorrect password attempts ; TTY=pts/0",
    ]
    alerts = detect_alerts(parse_lines(lines, source="ssh"))
    assert len(alerts) == 1
    assert alerts[0].rule_id == "LS006"
    assert alerts[0].mitre_technique.startswith("T1548.003")


def test_allowlist_ignores_trusted_ip_and_cidr() -> None:
    from log_sentinel.detector import DetectionThresholds

    lines = [
        f"Dec 01 10:00:0{i} srv sshd[9]: Failed password for root from 198.51.100.25 port 400{i}"
        for i in range(6)
    ]
    cfg = DetectionThresholds(allowlist=("198.51.100.0/24",))
    alerts = detect_alerts(parse_lines(lines, source="ssh"), thresholds=cfg)
    assert alerts == []


def test_sliding_window_separates_spread_out_events() -> None:
    from log_sentinel.detector import DetectionThresholds

    spread_lines = [
        f"Dec 01 0{i}:00:00 srv sshd[9]: Failed password for root from 203.0.113.55 port 400{i}"
        for i in range(1, 6)
    ]
    cfg = DetectionThresholds(window_seconds=300)
    assert detect_alerts(parse_lines(spread_lines, source="ssh"), thresholds=cfg) == []

    burst_lines = [
        f"Dec 01 10:00:0{i} srv sshd[9]: Failed password for root from 203.0.113.55 port 400{i}"
        for i in range(1, 6)
    ]
    alerts = detect_alerts(parse_lines(burst_lines, source="ssh"), thresholds=cfg)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "LS001"


def test_cli_markdown_output_and_allowlist(tmp_path, capsys) -> None:
    from log_sentinel.cli import main

    sample = tmp_path / "auth.log"
    sample.write_text(
        "\n".join(
            f"Dec 01 12:00:0{i} srv sshd[5]: Failed password for root from 198.51.100.70 port 50{i}"
            for i in range(5)
        ),
        encoding="utf-8",
    )
    rc = main([str(sample), "--format", "markdown", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "| `HIGH` | `LS001` |" in out

    rc_allow = main([str(sample), "--allowlist", "198.51.100.70", "--fail-on", "high"])
    assert rc_allow == 0

def test_cli_writes_report_to_output_file(tmp_path: Path) -> None:
    sample = tmp_path / "auth.log"
    out_file = tmp_path / "reports" / "incident.md"
    sample.write_text(
        "\n".join(
            f"Dec 01 12:00:0{i} srv sshd[5]: Failed password for root from 198.51.100.71 port 50{i}"
            for i in range(5)
        ),
        encoding="utf-8",
    )
    rc = main([str(sample), "--format", "markdown", "--output", str(out_file), "--fail-on", "none"])
    assert rc == 0
    assert out_file.is_file()
    assert "| `HIGH` | `LS001` |" in out_file.read_text(encoding="utf-8")
