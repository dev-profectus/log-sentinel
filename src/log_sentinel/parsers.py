"""Log parsers for OpenSSH/PAM, UFW, Caddy JSON access logs, and AdGuard Home query logs."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from log_sentinel.models import LogEvent

MAX_LINE_LEN = 4096
MAX_FIELD_LEN = 120
# The client decides how long a request line gets: Caddy accepts 1 MB of headers and logs them.
# A longer line than this is skipped, so the limit has to stay out of an attacker's reach.
MAX_JSON_LINE_LEN = 2 * 1024 * 1024
# RFC 1035 limit for a full domain name; LS008 needs the whole query to find the base domain.
MAX_QNAME_LEN = 253

_MONTHS: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

SYSLOG_TS_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2})"
)
ISO_TS_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)

# The user name is chosen by the client and may itself contain "from <ip> port <n>". The user group
# is greedy so that the address sshd appended (the last one) wins.
_SSH_SOURCE = r"(?P<{}>[0-9a-fA-F:.]+)(?= port \d+|\s*(?:\[preauth\])?\s*$)"
# OpenSSH 9.8 moved per-connection logging to sshd-session, and 10.0 added sshd-auth.
_SSHD = r"sshd(?:-session|-auth)?"
PROGRAM_TAG_RE = re.compile(r"\b(?P<program>" + _SSHD + r"|sudo)(?:\[\d+\])?:")
SSH_FAIL_RE = re.compile(
    _SSHD + r"(?:\[\d+\])?:\s+(?:"
    r"Failed (?:password|publickey|keyboard-interactive(?:/pam)?|none) "
    r"for (?:invalid user )?(?P<user>.*) from " + _SSH_SOURCE.format("ip")
    + r"|Invalid user (?P<inv_user>.*) from " + _SSH_SOURCE.format("inv_ip")
    + r")"
)
SSH_ACCEPT_RE = re.compile(
    _SSHD + r"(?:\[\d+\])?:\s+Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) "
    r"for (?P<user>.*) from " + _SSH_SOURCE.format("ip")
)
# A certificate's key ID is also client text, logged after the real address.
SSH_CERT_ID_RE = re.compile(
    r"(?P<keep> ssh2: [\w-]+-CERT (?:SHA256|MD5):[\w+/=:]+) ID .*"
    r"\(serial \d+\) CA [\w-]+ (?:SHA256|MD5):\S+.*$"
)
SUDO_USER_RE = re.compile(
    r"sudo:\s*(?P<user>\S+)\s*:\s*(?:user NOT in sudoers|\d+ incorrect password attempts)"
)
PAM_SUDO_RE = re.compile(r"pam_unix\(sudo:auth\): authentication failure;")
PAM_RUSER_RE = re.compile(r"\bruser=(\S+)")
PAM_USER_RE = re.compile(r"\buser=(\S+)")
UFW_KV_RE = re.compile(r"\b(SRC|DST|PROTO|DPT)=(\S+)")


def _clean_field(value: str, max_len: int | None = MAX_FIELD_LEN) -> str:
    """Strip control characters and bound untrusted log field lengths."""
    cleaned = "".join(ch if (32 <= ord(ch) < 127 or ord(ch) >= 160) else " " for ch in value)
    return " ".join(cleaned.split())[:max_len]


def _extract_text_timestamp(line: str, *, now_utc: datetime | None = None) -> float | None:
    """Parse ISO-8601 or BSD syslog timestamps into UTC epoch seconds."""
    stripped = line.lstrip()
    if m := ISO_TS_RE.match(stripped):
        try:
            dt = datetime.fromisoformat(m.group("iso").replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.timestamp()
        except ValueError:
            return None
    if m := SYSLOG_TS_RE.match(stripped):
        month = _MONTHS.get(m.group("mon"))
        if month is None:
            return None
        ref_now = now_utc or datetime.now(UTC)
        year = ref_now.year
        day = int(m.group("day"))
        hh, mm, ss = int(m.group("h")), int(m.group("m")), int(m.group("s"))
        try:
            dt = datetime(year, month, day, hh, mm, ss, tzinfo=UTC)
        except ValueError:
            # Handle Feb 29 from previous leap year when parsed in a non-leap year
            try:
                dt = datetime(year - 1, month, day, hh, mm, ss, tzinfo=UTC)
            except ValueError:
                return None
        if dt > ref_now + timedelta(days=1):
            try:
                dt = dt.replace(year=dt.year - 1)
            except ValueError:
                return None
        return dt.timestamp()
    return None


def _normalize_client_ip(raw_ip: str) -> str:
    """Strip port suffixes and IPv6 brackets from Caddy remote_ip/client_ip values."""
    cleaned = raw_ip.strip()
    if cleaned.startswith("["):
        end = cleaned.find("]")
        if end != -1:
            return cleaned[1:end]
    if cleaned.count(":") == 1:
        return cleaned.split(":", 1)[0]
    return cleaned


def _extract_json_timestamp(obj: dict[str, Any]) -> float | None:
    """Extract numeric (Caddy ts) or ISO-8601 (AdGuard T) timestamps.

    NaN, infinities and booleans are unknown: NaN never compares greater than the window,
    so a single one kept the sliding windows from ever moving on.
    """
    ts_val = obj.get("ts")
    if isinstance(ts_val, (int, float)) and not isinstance(ts_val, bool):
        return float(ts_val) if math.isfinite(ts_val) else None
    iso_val = obj.get("T")
    if isinstance(iso_val, str) and iso_val:
        try:
            dt = datetime.fromisoformat(iso_val.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def parse_ssh_line(line: str) -> LogEvent | None:
    """Parse an OpenSSH or PAM sudo auth.log line."""
    bounded = line
    if len(line) > MAX_LINE_LEN:
        # Keep both ends: a very long user name must not push the real address out of the line.
        bounded = line[: MAX_LINE_LEN // 2] + line[-MAX_LINE_LEN // 2 :]
    ts = _extract_text_timestamp(bounded)
    # Only the first program tag is genuine; later ones are text inside the message.
    tag = PROGRAM_TAG_RE.search(bounded)
    if tag and tag.group("program").startswith("sshd"):
        return _parse_sshd_message(bounded, tag.start(), ts)
    if match := SUDO_USER_RE.search(bounded):
        return LogEvent(
            source="ssh",
            event_type="sudo_failed",
            src_ip="local",
            target=_clean_field(match.group("user")),
            status="failed",
            raw=bounded.strip(),
            timestamp=ts,
        )
    if PAM_SUDO_RE.search(bounded):
        ruser_m = PAM_RUSER_RE.search(bounded)
        user_m = PAM_USER_RE.search(bounded)
        caller = (ruser_m.group(1) if ruser_m else None) or (
            user_m.group(1) if user_m else "unknown"
        )
        return LogEvent(
            source="ssh",
            event_type="sudo_failed",
            src_ip="local",
            target=_clean_field(caller),
            status="failed",
            raw=bounded.strip(),
            timestamp=ts,
        )
    return None


def _parse_sshd_message(bounded: str, start: int, ts: float | None) -> LogEvent | None:
    """Parse the sshd message that begins at the program tag."""
    message = SSH_CERT_ID_RE.sub(r"\g<keep>", bounded)
    if match := SSH_FAIL_RE.match(message, start):
        user = match.group("user") or match.group("inv_user") or "unknown"
        ip = match.group("ip") or match.group("inv_ip") or ""
        return LogEvent(
            source="ssh",
            event_type="ssh_failed",
            src_ip=_clean_field(ip, 64),
            target=_clean_field(user),
            status="failed",
            raw=bounded.strip(),
            timestamp=ts,
        )
    if match := SSH_ACCEPT_RE.match(message, start):
        return LogEvent(
            source="ssh",
            event_type="ssh_accepted",
            src_ip=_clean_field(match.group("ip"), 64),
            target=_clean_field(match.group("user")),
            status="accepted",
            raw=bounded.strip(),
            timestamp=ts,
        )
    return None


def parse_ufw_line(line: str) -> LogEvent | None:
    """Parse a Linux UFW firewall kernel log line in guaranteed O(N) time."""
    if "[UFW BLOCK]" not in line:
        return None
    bounded = line[:MAX_LINE_LEN]
    idx = bounded.find("[UFW BLOCK]")
    fields = dict(UFW_KV_RE.findall(bounded[idx:]))
    src = fields.get("SRC")
    dst = fields.get("DST")
    proto = fields.get("PROTO")
    if not (src and dst and proto):
        return None
    raw_dpt = fields.get("DPT", "0")
    port = raw_dpt if raw_dpt.isdigit() else "0"
    return LogEvent(
        source="ufw",
        event_type="ufw_block",
        src_ip=_clean_field(src, 64),
        target=f"{_clean_field(proto, 16)}/{port}",
        status="blocked",
        raw=bounded.strip(),
        timestamp=_extract_text_timestamp(bounded),
    )


def parse_json_line(line: str, expected_source: str = "auto") -> LogEvent | None:
    """Parse Caddy JSON access logs or AdGuard Home JSONL query logs."""
    stripped = line.strip()
    if not stripped.startswith("{") or len(stripped) > MAX_JSON_LINE_LEN:
        return None
    try:
        obj = json.loads(stripped)
    except (ValueError, RecursionError):
        # ValueError covers JSONDecodeError; deep nesting ("[[[[...") fits in one line.
        return None
    if not isinstance(obj, dict):
        return None

    ts = _extract_json_timestamp(obj)

    if expected_source in ("auto", "caddy") and isinstance(obj.get("request"), dict):
        req = obj["request"]
        raw_ip = str(req.get("client_ip") or req.get("remote_ip") or "").strip()
        ip = _normalize_client_ip(raw_ip)
        status = str(obj.get("status", "")).strip()
        # The rules read all of it: a payload may follow any amount of padding.
        full_uri = _clean_field(str(req.get("uri", "/")), None)
        uri = full_uri[:MAX_FIELD_LEN]
        if ip and status:
            return LogEvent(
                source="caddy",
                event_type="http_request",
                src_ip=_clean_field(ip, 64),
                target=uri,
                status=_clean_field(status, 16),
                raw=stripped[:MAX_LINE_LEN],
                timestamp=ts,
                uri=full_uri,
                host=_normalize_client_ip(_clean_field(str(req.get("host") or ""))).lower(),
            )

    if expected_source in ("auto", "adguard") and "IP" in obj and "QH" in obj:
        ip = _clean_field(str(obj.get("IP", "")), 64)
        if not ip:
            return None
        result = obj.get("Result")
        is_filtered = isinstance(result, dict) and bool(result.get("IsFiltered", False))
        return LogEvent(
            source="adguard",
            event_type="dns_blocked" if is_filtered else "dns_allowed",
            src_ip=ip,
            target=_clean_field(str(obj.get("QH", "")), MAX_QNAME_LEN),
            status="blocked" if is_filtered else "allowed",
            raw=stripped[:MAX_LINE_LEN],
            timestamp=ts,
        )

    return None


def parse_lines(lines: Iterable[str], source: str = "auto") -> list[LogEvent]:
    """Parse raw log lines for a given source (or auto-detect per line)."""
    events: list[LogEvent] = []
    for line in lines:
        event: LogEvent | None = None
        if source == "ssh":
            event = parse_ssh_line(line)
        elif source == "ufw":
            event = parse_ufw_line(line)
        elif source in ("caddy", "adguard"):
            event = parse_json_line(line, expected_source=source)
        else:
            event = (
                parse_json_line(line, expected_source="auto")
                or parse_ssh_line(line)
                or parse_ufw_line(line)
            )
        if event is not None:
            events.append(event)
    return events


def parse_log_file(path: Path, source: str = "auto") -> list[LogEvent]:
    """Stream a UTF-8 log file line-by-line and return normalized LogEvent entries."""
    with path.open("r", encoding="utf-8", errors="replace", newline="\n") as fh:
        return parse_lines(fh, source=source)
