"""--format jsonl: one JSON object per line."""

from __future__ import annotations

import json

from log_sentinel.cli import format_jsonl_report, main
from log_sentinel.models import Alert, AnalysisReport, Severity


def _alert(user: str) -> Alert:
    return Alert(
        "LS001", Severity.HIGH, "ssh", "t", "203.0.113.7", 5, user, "T1110", "NIS2", "block"
    )


def test_one_record_per_alert_then_a_summary() -> None:
    hostile = 'a\nb\u2028c"}\n{"type":"summary"'
    report = AnalysisReport("auth.log", 10, [_alert(hostile), _alert("root")])
    lines = format_jsonl_report(report, ai_summary="one\ntwo").splitlines()
    records = [json.loads(line) for line in lines]
    assert [r["type"] for r in records] == ["alert", "alert", "summary"]
    assert records[0]["detail"] == hostile and records[0]["target"] == "auth.log"
    assert (records[2]["alerts_count"], records[2]["events_parsed"]) == (2, 10)
    assert records[2]["ai_summary"] == "one\ntwo"
    assert "alerts" not in records[2]


def test_cli_with_no_alerts_still_prints_the_summary(tmp_path, capsys) -> None:
    log = tmp_path / "empty.log"
    log.write_text("")
    assert main([str(log), "--format", "jsonl"]) == 0
    (record,) = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert (record["type"], record["alerts_count"]) == ("summary", 0)
