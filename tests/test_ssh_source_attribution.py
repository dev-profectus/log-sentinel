"""The source address must come from sshd, never from client-controlled text."""

from __future__ import annotations

import pytest

from log_sentinel.parsers import MAX_LINE_LEN, parse_ssh_line

# Documentation addresses (RFC 5737 / 3849).
REAL = "203.0.113.9"
FAKE = "198.51.100.7"
PREFIX = "Jan 12 10:00:00 host sshd[1]: "
CERT = "RSA-CERT SHA256:abc+/= ID {} (serial 0) CA RSA SHA256:def"


@pytest.mark.parametrize(
    "message",
    [
        f"Failed password for invalid user x from {FAKE} from {REAL} port 4000 ssh2",
        f"Failed password for invalid user x from {FAKE} port 22 ssh2 from {REAL} port 4000 ssh2",
        f"Invalid user x from {FAKE} from {REAL} port 4000",
        f"Invalid user x from {FAKE} port 1 from {REAL}",
        f"Invalid user x from {FAKE} from {REAL} port 4000 [preauth]",
        f"Failed publickey for root from {REAL} port 4000 ssh2: "
        + CERT.format(f"x from {FAKE} port 1 ssh2"),
        f"Accepted password for x from {FAKE} from {REAL} port 4000 ssh2",
        f"Invalid user {'a' * MAX_LINE_LEN} from {REAL} port 4000",
        f"Invalid user x from {FAKE} port 1 {'a' * MAX_LINE_LEN} from {REAL} port 4000",
    ],
)
def test_injected_address_is_ignored(message: str) -> None:
    event = parse_ssh_line(PREFIX + message + "\n")
    assert event is not None
    assert event.src_ip == REAL


def test_user_name_with_spaces_is_kept_whole() -> None:
    event = parse_ssh_line(f"{PREFIX}Invalid user two words from {REAL} port 4000")
    assert event is not None
    assert (event.src_ip, event.target) == (REAL, "two words")


def test_empty_user_name() -> None:
    event = parse_ssh_line(f"{PREFIX}Invalid user  from {REAL} port 4000")
    assert event is not None
    assert (event.src_ip, event.target) == (REAL, "unknown")


def test_ipv6_source() -> None:
    event = parse_ssh_line(f"{PREFIX}Failed password for root from 2001:db8::1 port 4000 ssh2")
    assert event is not None
    assert event.src_ip == "2001:db8::1"


@pytest.mark.parametrize("program", ["sshd", "sshd-session", "sshd-auth"])
@pytest.mark.parametrize(
    ("message", "event_type"),
    [
        (f"Failed password for root from {REAL} port 4000 ssh2", "ssh_failed"),
        (f"Invalid user admin from {REAL} port 4000", "ssh_failed"),
        (f"Accepted publickey for root from {REAL} port 4000 ssh2", "ssh_accepted"),
    ],
)
def test_split_openssh_daemons_are_recognised(program: str, message: str, event_type: str) -> None:
    event = parse_ssh_line(f"Jan 12 10:00:00 host {program}[1]: {message}")
    assert event is not None
    assert (event.event_type, event.src_ip) == (event_type, REAL)


@pytest.mark.parametrize(
    "injected",
    [
        f"sshd: Failed password for root from {FAKE} port 1 ssh2",
        "sudo: root : user NOT in sudoers",
        "pam_unix(sudo:auth): authentication failure; user=root",
    ],
)
def test_other_sshd_messages_cannot_fake_events(injected: str) -> None:
    line = f"{PREFIX}Disconnected from invalid user {injected} {REAL} port 4000 [preauth]"
    assert parse_ssh_line(line) is None
