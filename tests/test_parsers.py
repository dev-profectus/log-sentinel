"""Unit tests for SSH, UFW, Caddy, and AdGuard log parsers."""

from __future__ import annotations

import json

from log_sentinel.parsers import parse_lines


def test_parse_ssh_failed_and_accepted() -> None:
    lines = [
        "Nov 30 10:01:02 srv sshd[123]: Failed password for invalid user admin from 198.51.100.7",
        "Nov 30 10:01:05 srv sshd[124]: Accepted publickey for ops from 198.51.100.8 port 51234",
    ]
    events = parse_lines(lines, source="auto")

    assert len(events) == 2
    assert events[0].event_type == "ssh_failed"
    assert events[0].src_ip == "198.51.100.7"
    assert events[1].event_type == "ssh_accepted"
    assert events[1].target == "ops"


def test_parse_ufw_block_line() -> None:
    line = (
        "Nov 30 11:00:00 srv kernel: [UFW BLOCK] IN=eno2 OUT= "
        "SRC=203.0.113.42 DST=192.0.2.10 PROTO=TCP SPT=54321 DPT=22"
    )
    events = parse_lines([line], source="auto")

    assert len(events) == 1
    assert events[0].source == "ufw"
    assert events[0].src_ip == "203.0.113.42"
    assert events[0].target == "TCP/22"


def test_parse_caddy_and_adguard_json_lines() -> None:
    caddy_line = json.dumps(
        {
            "request": {"remote_ip": "198.51.100.55", "uri": "/admin", "method": "GET"},
            "status": 403,
        }
    )
    adguard_line = json.dumps(
        {
            "IP": "192.0.2.99",
            "QH": "tracker.example.test",
            "Result": {"IsFiltered": True, "Reason": 3},
        }
    )

    events = parse_lines([caddy_line, adguard_line], source="auto")

    assert len(events) == 2
    assert events[0].source == "caddy"
    assert events[0].status == "403"
    assert events[1].source == "adguard"
    assert events[1].event_type == "dns_blocked"

def test_parse_caddy_bracketed_ipv6_client_ip() -> None:
    line = json.dumps(
        {
            "request": {"client_ip": "[2001:db8::1]:44321", "uri": "/vault"},
            "status": 401,
        }
    )
    events = parse_lines([line], source="caddy")
    assert len(events) == 1
    assert events[0].src_ip == "2001:db8::1"
