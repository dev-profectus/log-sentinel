"""Log parsers for OpenSSH/PAM, UFW, Caddy JSON access logs, and AdGuard Home query logs."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from log_sentinel.models import LogEvent

SYSLOG_TS_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})"
)
ISO_TS_RE = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)

SSH_FAIL_RE = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)
SSH_ACCEPT_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)
SUDO_FAIL_RE = re.compile(
    r"sudo:.*?(?:\b(?P<user>\S+)\s*:\s*(?:user NOT in sudoers|\d+ incorrect password attempts))"
    r"|pam_unix\(sudo:auth\): authentication failure;.*?user=(?P<pam_user>\S+)"
)
UFW_BLOCK_RE = re.compile(
    r"\[UFW BLOCK\].*?\bSRC=(?P<src>\S+).*?\bDST=(?P<dst>\S+).*?\bPROTO=(?P<proto>\S+)"
    r"(?:.*?\bDPT=(?P<dpt>\d+))?"
)


def _extract_text_timestamp(line: str) -> float | None:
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
        year = datetime.now(UTC).year
        raw_ts = f"{year} {m.group('mon')} {int(m.group('day')):02d} {m.group('hms')}"
        try:
            dt = datetime.strptime(raw_ts, "%Y %b %d %H:%M:%S").replace(tzinfo=UTC)
            return dt.timestamp()
        except ValueError:
            return None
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
    """Extract numeric (Caddy ts) or ISO-8601 (AdGuard T) timestamps."""
    ts_val = obj.get("ts")
    if isinstance(ts_val, (int, float)):
        return float(ts_val)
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
    ts = _extract_text_timestamp(line)
    if match := SSH_FAIL_RE.search(line):
        return LogEvent(
            source="ssh",
            event_type="ssh_failed",
            src_ip=match.group("ip"),
            target=match.group("user"),
            status="failed",
            raw=line.strip(),
            timestamp=ts,
        )
    if match := SSH_ACCEPT_RE.search(line):
        return LogEvent(
            source="ssh",
            event_type="ssh_accepted",
            src_ip=match.group("ip"),
            target=match.group("user"),
            status="accepted",
            raw=line.strip(),
            timestamp=ts,
        )
    if match := SUDO_FAIL_RE.search(line):
        user = match.group("user") or match.group("pam_user") or "unknown"
        return LogEvent(
            source="ssh",
            event_type="sudo_failed",
            src_ip="local",
            target=user,
            status="failed",
            raw=line.strip(),
            timestamp=ts,
        )
    return None


def parse_ufw_line(line: str) -> LogEvent | None:
    """Parse a Linux UFW firewall kernel log line."""
    if match := UFW_BLOCK_RE.search(line):
        port = match.group("dpt") or "0"
        return LogEvent(
            source="ufw",
            event_type="ufw_block",
            src_ip=match.group("src"),
            target=f"{match.group('proto')}/{port}",
            status="blocked",
            raw=line.strip(),
            timestamp=_extract_text_timestamp(line),
        )
    return None


def parse_json_line(line: str, expected_source: str = "auto") -> LogEvent | None:
    """Parse Caddy JSON access logs or AdGuard Home JSONL query logs."""
    stripped = line.strip()
    if not stripped.startswith("{"):
        return None
    try:
        obj = json.loads(stripped)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    ts = _extract_json_timestamp(obj)

    if expected_source in ("auto", "caddy") and isinstance(obj.get("request"), dict):
        req = obj["request"]
        raw_ip = str(req.get("client_ip") or req.get("remote_ip") or "").strip()
        ip = _normalize_client_ip(raw_ip)
        status = str(obj.get("status", ""))
        uri = str(req.get("uri", "/"))
        if ip and status:
            return LogEvent(
                source="caddy",
                event_type="http_request",
                src_ip=ip,
                target=uri,
                status=status,
                raw=stripped,
                timestamp=ts,
            )

    if expected_source in ("auto", "adguard") and "IP" in obj and "QH" in obj:
        result = obj.get("Result")
        is_filtered = isinstance(result, dict) and bool(result.get("IsFiltered", False))
        return LogEvent(
            source="adguard",
            event_type="dns_blocked" if is_filtered else "dns_allowed",
            src_ip=str(obj.get("IP", "")).strip(),
            target=str(obj.get("QH", "")).strip(),
            status="blocked" if is_filtered else "allowed",
            raw=stripped,
            timestamp=ts,
        )

    return None


def parse_lines(lines: list[str], source: str = "auto") -> list[LogEvent]:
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
    """Read a UTF-8 log file and return normalized LogEvent entries."""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return parse_lines(lines, source=source)
