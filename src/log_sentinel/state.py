"""Sliding window of past events, so that a slow attack is not forgotten between batches.

Only events that some rule counts are kept, bounded in age, per source and in total. Without
a state object nothing changes: every batch is judged on its own.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import sys
import tempfile
import time
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import asdict, fields, replace
from pathlib import Path

from log_sentinel.detector import (
    DetectionThresholds,
    detect_alerts,
    dns_tunnel_indicator,
    exploit_payload_families,
    sensitive_path_probe,
    source_key,
    targets_cloud_metadata,
)
from log_sentinel.models import Alert, LogEvent

DEFAULT_STATE_WINDOW = 3600
MAX_STATE_WINDOW = 7 * 86_400
MAX_STATE_EVENTS = 20_000
MAX_EVENTS_PER_SOURCE = 200
MAX_STATE_URI = 2048
MAX_STATE_BYTES = 64 * 1024 * 1024
# A line dated in the future must not push everything else out of the window.
MAX_CLOCK_SKEW = 300.0
# Local time read as UTC is hours ahead. Beyond a day the date is wrong, and would never expire.
MAX_FUTURE = 86_400.0
_VERSION = 1
_TEXT_FIELDS = tuple(f.name for f in fields(LogEvent) if f.name not in ("timestamp", "repeat"))


class StateError(ValueError):
    """Raised when a state file cannot be read or written."""


def _short(uri: str) -> str:
    """Cut a URI so that neither its JSON (up to 12 bytes per character) nor its memory grows."""
    uri = uri[:MAX_STATE_URI]
    while max(len(json.dumps(uri)), sys.getsizeof(uri)) > MAX_STATE_URI + 128:
        uri = uri[: len(uri) // 2]
    return uri


def _counts(event: LogEvent, cfg: DetectionThresholds) -> bool:
    """True when some rule could count this event again later."""
    if event.event_type == "dns_allowed":
        length, entropy = cfg.dns_tunnel_label_length, cfg.dns_tunnel_entropy
        return dns_tunnel_indicator(event.target, length, entropy) is not None
    if event.event_type != "http_request":
        return True
    if event.status in ("401", "403", "404") or event.status.startswith("5"):
        return True
    uri = event.uri or event.target
    return bool(
        sensitive_path_probe(uri) or exploit_payload_families(uri) or targets_cloud_metadata(uri)
    )


def _fingerprint(event: LogEvent) -> str:
    identity = json.dumps(
        [event.raw, event.timestamp, event.event_type, event.src_ip, event.target,
         event.uri, event.status]
    )
    return hashlib.sha256(identity.encode("ascii")).hexdigest()[:32]


def _group(event: LogEvent) -> tuple[str, str]:
    owner = event.target if event.event_type == "sudo_failed" else source_key(event.src_ip)
    return event.event_type, owner


def _capped(entries: list[tuple[str, LogEvent]]) -> list[tuple[str, LogEvent]]:
    """Keep the newest of each source, taking from the busiest first when the total is over."""
    groups: dict[tuple[str, str], list[int]] = defaultdict(list)
    for index, (_, event) in enumerate(entries):
        groups[_group(event)].append(index)
    limit = MAX_EVENTS_PER_SOURCE
    while limit > 1 and sum(min(len(g), limit) for g in groups.values()) > MAX_STATE_EVENTS:
        limit -= 1
    kept = sorted(index for group in groups.values() for index in group[-limit:])
    return [entries[i] for i in kept[-MAX_STATE_EVENTS:]]


class EventWindow:
    """Past events (fingerprint, event) no older than 'seconds'."""

    def __init__(self, seconds: int = DEFAULT_STATE_WINDOW) -> None:
        if not 1 <= seconds <= MAX_STATE_WINDOW:
            raise StateError(f"the state window must be 1 to {MAX_STATE_WINDOW} seconds")
        self.seconds = seconds
        self.entries: list[tuple[str, LogEvent]] = []

    def analyze(
        self, events: Sequence[LogEvent], thresholds: DetectionThresholds | None = None
    ) -> list[Alert]:
        """Judge a batch together with the past, and remember it.

        Only alerts about a source, user or host that did something in this batch are returned.
        """
        cfg = thresholds or DetectionThresholds()
        # The same lines read again (a log that grew, a batch sent twice) count only once.
        known = Counter(fingerprint for fingerprint, _ in self.entries)
        new: list[tuple[str, LogEvent]] = []
        for event in events:
            if not _counts(event, cfg):
                continue
            mark = _fingerprint(event)
            if known[mark]:
                known[mark] -= 1
            else:
                new.append((mark, event))

        wall = time.time()
        stamps = [e.timestamp for _, e in (*self.entries, *new) if e.timestamp is not None]
        now = max((s for s in stamps if s <= wall + MAX_CLOCK_SKEW), default=wall)
        oldest = now - max(self.seconds, cfg.window_seconds or 0)
        new = [
            (mark, e if e.timestamp is not None else replace(e, timestamp=now))
            for mark, e in new
        ]
        latest = wall + MAX_FUTURE
        past = [(m, e) for m, e in self.entries if oldest <= (e.timestamp or 0.0) <= latest]

        keys = {source_key(e.src_ip) for _, e in new}
        sources = {e.src_ip for _, e in new} | keys
        users = {e.target for _, e in new if e.event_type == "sudo_failed"}
        hosts = {e.host or "unknown host" for _, e in new if e.status.startswith("5")}
        # Only the past that can matter to this batch: judging all of it takes seconds when full.
        related = [e for _, e in past if source_key(e.src_ip) in keys]
        related += [
            replace(e, target="/", uri="/")  # LS010 counts errors, whatever was asked for
            for _, e in past
            if e.status.startswith("5")
            and (e.host or "unknown host") in hosts
            and source_key(e.src_ip) not in keys
        ]
        alerts = detect_alerts([*related, *(e for _, e in new)], thresholds=cfg)
        active = [
            alert
            for alert in alerts
            if (
                alert.resource in users
                if alert.rule_id == "LS006"
                else alert.resource in hosts
                if alert.rule_id == "LS010"
                else alert.src_ip in sources
            )
        ]

        small = [
            (m, replace(e, raw="", uri=_short(e.uri)))
            for m, e in new
            if oldest <= (e.timestamp or 0.0) <= latest
        ]
        self.entries = _capped([*past, *small])
        return active

    def load(self, path: Path) -> None:
        """Read a state file; a missing one is an empty state."""
        if path.is_symlink():
            raise StateError(f"will not follow a symbolic link: {path}")
        if not path.exists():
            return
        try:
            if not path.is_file() or path.stat().st_size > MAX_STATE_BYTES:
                raise StateError(f"not a state file, or too large: {path}")
            data = json.loads(path.read_text(encoding="ascii"))
            if data["tool"] != "log-sentinel" or data["version"] != _VERSION:
                raise StateError(f"not a state file of this version: {path}")
            self.entries = [_entry(item) for item in data["events"][-MAX_STATE_EVENTS:]]
        except StateError:
            raise
        except (
            OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError
        ) as exc:
            raise StateError(f"cannot read the state file {path}: {type(exc).__name__}") from exc

    def save(self, path: Path) -> None:
        """Replace the state file in one step, readable by its owner only."""
        if path.is_symlink():
            raise StateError(f"will not write through a symbolic link: {path}")
        # Newest first, and only what load() accepts: a larger file would stop every later run.
        events: list[str] = []
        room = MAX_STATE_BYTES - 1024
        for mark, event in reversed(self.entries):
            text = json.dumps({**asdict(event), "id": mark})
            room -= len(text) + 2
            if room < 0:
                break
            events.append(text)
        head = json.dumps({"tool": "log-sentinel", "version": _VERSION})[:-1]
        temporary = None
        try:
            # mkstemp creates the file with mode 0600: it holds addresses and user names.
            handle, temporary = tempfile.mkstemp(dir=path.parent, prefix=".state-")
            with os.fdopen(handle, "w", encoding="ascii") as stream:
                stream.write(f'{head}, "events": [{", ".join(reversed(events))}]}}')
            os.replace(temporary, path)
        except OSError as exc:
            if temporary and os.path.exists(temporary):
                os.unlink(temporary)
            raise StateError(f"cannot write the state file {path}: {exc.strerror}") from exc


def _entry(item: dict[str, object]) -> tuple[str, LogEvent]:
    """One stored event, with every field checked: the file could have been edited."""
    text = {name: item[name] for name in (*_TEXT_FIELDS, "id")}
    stamp, repeat = item["timestamp"], item["repeat"]
    if not all(isinstance(v, str) for v in text.values()) or type(repeat) is not int:
        raise ValueError("wrong type")
    if type(stamp) not in (int, float) or not math.isfinite(stamp):
        raise ValueError("wrong time")
    mark = text.pop("id")
    return str(mark), LogEvent(**text, timestamp=float(stamp), repeat=repeat)
