"""Log parsers for OpenSSH/PAM, UFW, Caddy JSON, Nginx/Apache combined and AdGuard Home logs."""

from __future__ import annotations

import ipaddress
import json
import math
import re
from collections.abc import Iterable
from dataclasses import replace
from datetime import UTC, datetime, timedelta, timezone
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
_SSHD_PROGRAMS = frozenset({"sshd", "sshd-session", "sshd-auth"})
SSH_FAIL_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive(?:/pam)?|none) "
    r"for (?:invalid user )?(?P<user>.*) from " + _SSH_SOURCE.format("ip")
    + r"|Invalid user (?P<inv_user>.*) from " + _SSH_SOURCE.format("inv_ip")
)
SSH_ACCEPT_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive(?:/pam)?) "
    r"for (?P<user>.*) from " + _SSH_SOURCE.format("ip")
)
_REPEATED_RE = re.compile(r"message repeated (\d+) times: \[ ?(.*)\]\s*$", re.ASCII)
MAX_REPEATS = 1_000
# The same for a whole batch, so that a few KB of text cannot become millions of events.
MAX_EXTRA_EVENTS = 20_000
# A certificate's key ID is also client text, logged after the real address.
SSH_CERT_ID_RE = re.compile(
    r"(?P<keep> ssh2: [\w-]+-CERT (?:SHA256|MD5):[\w+/=:]+) ID .*"
    r"\(serial \d+\) CA [\w-]+ (?:SHA256|MD5):\S+.*$"
)
SUDO_USER_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*(?:user NOT in sudoers|\d+ incorrect password attempts)"
)
_PAM_SUDO = "pam_unix(sudo:auth)"
PAM_RUSER_RE = re.compile(r"\bruser=(\S+)")
PAM_USER_RE = re.compile(r"\buser=(\S+)")
_BARE_UFW_RE = re.compile(r"\s*(?:\[\s*\d+\.\d+\]\s*)?\[UFW BLOCK\]")
# JSON can carry half of a surrogate pair ("\\ud800"), which no report can be encoded with.
_UNPRINTABLE_RE = re.compile(r"[^ -~\u00a0-\ud7ff\ue000-\U0010ffff]")
UFW_KV_RE = re.compile(r"\b(SRC|DST|PROTO|DPT)=(\S+)")


# What comes before the tag of the program that wrote a syslog line.
_PRIORITY_RE = re.compile(r"\s*(?:<\d{1,3}>)?")
_LINE_TS_RE = re.compile(
    r"(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s",
    re.ASCII,
)
_TOKEN_RE = re.compile(r"\s*(\S+)")
_PID_RE = re.compile(r"\[\d+\]$", re.ASCII)
_FACILITY_RE = re.compile(r"[a-z]+\d?\.[a-z]+", re.ASCII)


def _writer(line: str) -> tuple[str, int]:
    """Return the program that wrote a syslog line, and where its message begins.

    Only the tag right after the time and the host is genuine. The same words further on are
    text inside some program's message, and often a remote client chose them.
    """
    prefix = _PRIORITY_RE.match(line)
    position = prefix.end() if prefix else 0
    if line.startswith("{", position):  # a web or DNS log, even when it is cut or broken
        return "", 0
    timestamp = _LINE_TS_RE.match(line, position)
    # A format with a time we do not know: "Thu 2026-12-24 10:00:00 UTC host sshd[1]:".
    skipped, allowed = 0, 5
    if timestamp:
        position, allowed = timestamp.end(), 1
    while token := _TOKEN_RE.match(line, position):
        word = token.group(1)
        if word.endswith(":"):
            return _PID_RE.sub("", word[:-1]).rsplit("/", 1)[-1], token.end()
        if not _FACILITY_RE.fullmatch(word):  # BusyBox adds "auth.info" before the tag
            skipped += 1
        if skipped > allowed:
            break
        position = token.end()
    return "", 0


def _clean_field(value: str, max_len: int | None = MAX_FIELD_LEN) -> str:
    """Strip control characters and lone surrogates, and bound untrusted log field lengths."""
    return " ".join(_UNPRINTABLE_RE.sub(" ", value).split())[:max_len]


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
        try:
            seconds = float(ts_val)
        except OverflowError:  # an integer with hundreds of digits
            return None
        return seconds if math.isfinite(seconds) else None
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
    program, start = _writer(bounded)
    message = bounded[start:].lstrip()
    if program in _SSHD_PROGRAMS:
        return _parse_sshd_message(message, bounded, ts)
    if program == _PAM_SUDO:  # the line begins with the PAM module, without a program tag
        program, message = "sudo", f"{_PAM_SUDO}: {message}"
    if program != "sudo":
        return None
    if match := SUDO_USER_RE.match(message):
        return LogEvent(
            source="ssh",
            event_type="sudo_failed",
            src_ip="local",
            target=_clean_field(match.group("user")),
            status="failed",
            raw=bounded.strip(),
            timestamp=ts,
        )
    if message.startswith(f"{_PAM_SUDO}: authentication failure;"):
        ruser_m = PAM_RUSER_RE.search(message)
        user_m = PAM_USER_RE.search(message)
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


def _parse_sshd_message(message: str, raw: str, ts: float | None) -> LogEvent | None:
    """Parse the message that follows the sshd tag."""
    if folded := _REPEATED_RE.match(message):
        # Far more digits than the cap has: no need to convert them.
        times = MAX_REPEATS if len(folded.group(1)) > 9 else int(folded.group(1))
        event = _parse_sshd_message(folded.group(2), raw, ts) if times else None
        return replace(event, repeat=min(times, MAX_REPEATS)) if event else None
    message = SSH_CERT_ID_RE.sub(r"\g<keep>", message)
    if match := SSH_FAIL_RE.match(message):
        user = match.group("user") or match.group("inv_user") or "unknown"
        ip = match.group("ip") or match.group("inv_ip") or ""
        return LogEvent(
            source="ssh",
            event_type="ssh_failed",
            src_ip=_clean_field(ip, 64),
            target=_clean_field(user),
            status="failed",
            raw=raw.strip(),
            timestamp=ts,
        )
    if match := SSH_ACCEPT_RE.match(message):
        return LogEvent(
            source="ssh",
            event_type="ssh_accepted",
            src_ip=_clean_field(match.group("ip"), 64),
            target=_clean_field(match.group("user")),
            status="accepted",
            raw=raw.strip(),
            timestamp=ts,
        )
    return None


def parse_ufw_line(line: str) -> LogEvent | None:
    """Parse a Linux UFW firewall kernel log line in guaranteed O(N) time."""
    if "[UFW BLOCK]" not in line:
        return None
    bounded = line[:MAX_LINE_LEN]
    # The firewall logs through the kernel; dmesg leaves the tag out.
    if _writer(bounded)[0] != "kernel" and not _BARE_UFW_RE.match(bounded):
        return None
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


# The Nginx "combined" and Apache "common"/"combined" access log formats. The server writes the
# address first; everything the client chooses comes later. Both servers escape '"' in what a
# client sends, so the first bare quote opens the request, and the time right before it is the
# server's own, whatever a Basic auth user name pretends to be.
COMBINED_RE = re.compile(
    # The user name may hold an escaped quote (Apache writes \"), never a bare one.
    r"(?P<ip>[0-9A-Fa-f:.]{2,45}) \S+ [^\"\\]*(?:\\.[^\"\\]*)* "
    r"\[(?P<day>\d{2})/(?P<mon>[A-Z][a-z]{2})/(?P<year>\d{4}):"
    r"(?P<h>\d{2}):(?P<m>\d{2}):(?P<s>\d{2}) (?P<tz>[+-]\d{4})\] "
    r'"(?P<request>[^"\\]*(?:\\.[^"\\]*)*)" (?P<status>\d{3}) (?:\d+|-)(?=\s|$)',
    re.ASCII,
)
_LOG_ESCAPE_RE = re.compile(r'\\(?:x([0-9A-Fa-f]{2})|(["\\]))')


def _starts_with_address(line: str) -> bool:
    """True when a line begins like an access log; no syslog line begins with an address."""
    try:
        ipaddress.ip_address(line[:46].split(" ", 1)[0])
    except ValueError:
        return False
    return True


def _combined_timestamp(match: re.Match[str]) -> float | None:
    month = _MONTHS.get(match["mon"])
    if month is None:
        return None
    tz = match["tz"]
    offset = timedelta(hours=int(tz[1:3]), minutes=int(tz[3:]))
    try:
        return datetime(
            int(match["year"]),
            month,
            int(match["day"]),
            int(match["h"]),
            int(match["m"]),
            int(match["s"]),
            tzinfo=timezone(-offset if tz[0] == "-" else offset),
        ).timestamp()
    except (ValueError, OverflowError):
        return None


def parse_combined_line(line: str) -> LogEvent | None:
    """Parse one Nginx or Apache access log line (combined or common format)."""
    if len(line) > MAX_JSON_LINE_LEN or (match := COMBINED_RE.match(line)) is None:
        return None
    try:
        ipaddress.ip_address(match["ip"])
    except ValueError:
        return None
    request = _LOG_ESCAPE_RE.sub(
        lambda m: chr(int(m[1], 16)) if m[1] else m[2], match["request"]
    )
    _method, separator, target = request.partition(" ")
    if not separator:  # not a request line at all, such as a TLS handshake on port 80
        target = request
    head, _, protocol = target.rpartition(" ")
    if head and protocol.startswith("HTTP/"):
        target = head
    # As with Caddy, the rules read all of it: a payload may follow any amount of padding.
    full_uri = _clean_field(target, None)
    return LogEvent(
        source="combined",
        event_type="http_request",
        src_ip=match["ip"],
        target=full_uri[:MAX_FIELD_LEN],
        status=match["status"],
        raw=line[:MAX_LINE_LEN].strip(),
        timestamp=_combined_timestamp(match),
        uri=full_uri,
    )


def parse_lines(lines: Iterable[str], source: str = "auto") -> list[LogEvent]:
    """Parse raw log lines for a given source (or auto-detect per line)."""
    events: list[LogEvent] = []
    extra = MAX_EXTRA_EVENTS
    for line in lines:
        event: LogEvent | None = None
        if source == "ssh":
            event = parse_ssh_line(line)
        elif source == "ufw":
            event = parse_ufw_line(line)
        elif source in ("caddy", "adguard"):
            event = parse_json_line(line, expected_source=source)
        elif source == "combined":
            event = parse_combined_line(line)
        elif _starts_with_address(line):
            # Never handed to the other parsers: the client wrote much of this line.
            event = parse_combined_line(line)
        else:
            event = (
                parse_json_line(line, expected_source="auto")
                or parse_ssh_line(line)
                or parse_ufw_line(line)
            )
        if event is not None:
            repeats = min(event.repeat - 1, extra)
            extra -= repeats
            events.extend([event] * (1 + repeats))
    return events


def parse_log_file(path: Path, source: str = "auto") -> list[LogEvent]:
    """Stream a UTF-8 log file line-by-line and return normalized LogEvent entries."""
    with path.open("r", encoding="utf-8", errors="replace", newline="\n") as fh:
        return parse_lines(fh, source=source)
