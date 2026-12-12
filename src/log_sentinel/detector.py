"""Deterministic threat detection rules mapped to MITRE ATT&CK and EU NIS2."""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote

from log_sentinel.models import SEVERITY_RANK, Alert, LogEvent, Severity

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


@dataclass(frozen=True)
class DetectionThresholds:
    """Configurable thresholds, sliding time window, and IP/CIDR allowlist."""

    ssh_fail_threshold: int = 5
    ssh_compromise_min_fails: int = 3
    ufw_port_scan_threshold: int = 5
    http_error_burst_threshold: int = 8
    dns_block_spike_threshold: int = 10
    sudo_fail_threshold: int = 2
    http_sensitive_path_threshold: int = 3
    window_seconds: int | None = None
    allowlist: tuple[str, ...] = ()


def validate_allowlist(entries: Iterable[str]) -> list[str]:
    """Validate IP/CIDR allowlist entries, raising ValueError on invalid syntax."""
    normalized: list[str] = []
    for item in entries:
        cleaned = item.strip()
        if not cleaned:
            continue
        net = ipaddress.ip_network(cleaned, strict=False)
        normalized.append(str(net))
    return normalized


def _compile_allowlist(entries: tuple[str, ...]) -> list[IPNetwork]:
    nets: list[IPNetwork] = []
    for item in entries:
        cleaned = item.strip()
        if not cleaned:
            continue
        try:
            nets.append(ipaddress.ip_network(cleaned, strict=False))
        except ValueError:
            continue
    return nets


def _is_allowlisted(ip_str: str, networks: list[IPNetwork]) -> bool:
    if not networks or ip_str in ("", "local"):
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in networks)


def sensitive_path_probe(uri: str) -> str | None:
    """Return the canonical sensitive path probed by a request URI, or None (LS007).

    Matching is per path segment after stripping the query string, decoding one level of
    percent-encoding and lower-casing, so '/%2Eenv' or '/APP/.git/HEAD' are caught while
    look-alikes such as '/environment' or '/docs/actuators' are not.
    """
    path = unquote(uri.split("?", 1)[0].split("#", 1)[0]).replace("\\", "/").lower()
    segments = [s for s in path.split("/") if s]
    for idx, seg in enumerate(segments):
        if seg == ".env" or seg.startswith(".env."):
            return "/.env"
        if seg == ".git":
            return "/.git/"
        if seg in ("wp-login.php", "xmlrpc.php", "actuator", "server-status"):
            return f"/{seg}"
        if seg.startswith("phpmyadmin"):
            return "/phpmyadmin"
        if seg == ".aws" and idx + 1 < len(segments) and segments[idx + 1] == "credentials":
            return "/.aws/credentials"
    return None


def _densest_window(events: list[LogEvent], window_seconds: int | None) -> list[LogEvent]:
    """Return the largest subset of events falling inside window_seconds."""
    if window_seconds is None or len(events) <= 1:
        return events
    timed = [e for e in events if e.timestamp is not None]
    if not timed:
        return events

    ordered = sorted(timed, key=lambda e: float(e.timestamp or 0.0))
    best_start = 0
    best_end = 0
    left = 0
    for right, ev in enumerate(ordered):
        r_ts = float(ev.timestamp or 0.0)
        while r_ts - float(ordered[left].timestamp or 0.0) > window_seconds:
            left += 1
        if right - left > best_end - best_start:
            best_start, best_end = left, right
    return ordered[best_start : best_end + 1]


def _densest_distinct_target_window(
    events: list[LogEvent],
    window_seconds: int | None,
) -> list[LogEvent]:
    """Return the window_seconds slice maximizing distinct target values (e.g. UFW ports)."""
    if window_seconds is None or len(events) <= 1:
        return events
    timed = [e for e in events if e.timestamp is not None]
    if not timed:
        return events

    ordered = sorted(timed, key=lambda e: float(e.timestamp or 0.0))
    counts: Counter[str] = Counter()
    best_start = 0
    best_end = 0
    best_distinct = 0
    left = 0
    for right, ev in enumerate(ordered):
        counts[ev.target] += 1
        r_ts = float(ev.timestamp or 0.0)
        while r_ts - float(ordered[left].timestamp or 0.0) > window_seconds:
            l_target = ordered[left].target
            counts[l_target] -= 1
            if counts[l_target] == 0:
                del counts[l_target]
            left += 1
        distinct = len(counts)
        if distinct > best_distinct or (
            distinct == best_distinct and (right - left) > (best_end - best_start)
        ):
            best_distinct = distinct
            best_start, best_end = left, right
    return ordered[best_start : best_end + 1]


def _correlated_prior_failures(
    fails: list[tuple[int, LogEvent]],
    accepts: list[tuple[int, LogEvent]],
    window_seconds: int | None,
) -> int:
    """Count maximum SSH failures occurring BEFORE an Accepted login (within window_seconds)."""
    if not fails or not accepts:
        return 0

    has_timed_fails = any(f_ev.timestamp is not None for _, f_ev in fails)
    best = 0
    for acc_idx, acc_ev in accepts:
        if acc_ev.timestamp is not None and has_timed_fails:
            prior = [
                f_ev
                for _, f_ev in fails
                if f_ev.timestamp is not None
                and f_ev.timestamp <= acc_ev.timestamp
                and (
                    window_seconds is None
                    or (acc_ev.timestamp - f_ev.timestamp) <= window_seconds
                )
            ]
            best = max(best, len(prior))
            continue
        prior_by_order = [f_ev for f_idx, f_ev in fails if f_idx < acc_idx]
        best = max(best, len(prior_by_order))
    return best


def detect_alerts(
    events: list[LogEvent],
    thresholds: DetectionThresholds | None = None,
) -> list[Alert]:
    """Run deterministic security rules LS001-LS007 against parsed log events."""
    cfg = thresholds or DetectionThresholds()
    allow_nets = _compile_allowlist(cfg.allowlist)
    alerts: list[Alert] = []

    ssh_fails: dict[str, list[tuple[int, LogEvent]]] = defaultdict(list)
    ssh_accepts: dict[str, list[tuple[int, LogEvent]]] = defaultdict(list)
    ufw_blocks: dict[str, list[LogEvent]] = defaultdict(list)
    http_errors: dict[str, list[LogEvent]] = defaultdict(list)
    dns_blocks: dict[str, list[LogEvent]] = defaultdict(list)
    sudo_fails: dict[str, list[LogEvent]] = defaultdict(list)
    path_probes: dict[str, list[tuple[str, LogEvent]]] = defaultdict(list)

    for idx, ev in enumerate(events):
        if _is_allowlisted(ev.src_ip, allow_nets):
            continue
        if ev.event_type == "ssh_failed":
            ssh_fails[ev.src_ip].append((idx, ev))
        elif ev.event_type == "ssh_accepted":
            ssh_accepts[ev.src_ip].append((idx, ev))
        elif ev.event_type == "ufw_block":
            ufw_blocks[ev.src_ip].append(ev)
        elif ev.event_type == "http_request":
            if ev.status in ("401", "403", "404"):
                http_errors[ev.src_ip].append(ev)
            # Any status counts: a 200 on /.env is worse than a 404.
            if (probed := sensitive_path_probe(ev.target)) is not None:
                path_probes[ev.src_ip].append((probed, ev))
        elif ev.event_type == "dns_blocked":
            dns_blocks[ev.src_ip].append(ev)
        elif ev.event_type == "sudo_failed":
            sudo_fails[ev.target].append(ev)

    # LS001: SSH brute-force / credential stuffing
    for ip, indexed_fails in ssh_fails.items():
        burst = _densest_window([ev for _, ev in indexed_fails], cfg.window_seconds)
        if len(burst) >= cfg.ssh_fail_threshold:
            users = sorted({e.target for e in burst})
            alerts.append(
                Alert(
                    rule_id="LS001",
                    severity=Severity.HIGH,
                    source="ssh",
                    title="SSH brute-force attempt detected",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=f"{len(burst)} failed SSH logins targeting: {', '.join(users[:5])}.",
                    mitre_technique="T1110 (Brute Force)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
                    recommended_action=f"Verify UFW SSH allowlist and block {ip} if unauthorized.",
                )
            )

    # LS002: Possible SSH compromise (repeated failures followed by Accepted)
    for ip, indexed_accepts in ssh_accepts.items():
        fail_count = _correlated_prior_failures(
            ssh_fails.get(ip, []),
            indexed_accepts,
            cfg.window_seconds,
        )
        if fail_count >= cfg.ssh_compromise_min_fails:
            users = sorted({ev.target for _, ev in indexed_accepts})
            alerts.append(
                Alert(
                    rule_id="LS002",
                    severity=Severity.CRITICAL,
                    source="ssh",
                    title="Possible SSH compromise after repeated failures",
                    src_ip=ip,
                    evidence_count=fail_count + len(indexed_accepts),
                    detail=f"Accepted login ({', '.join(users)}) after {fail_count} failures.",
                    mitre_technique="T1078 (Valid Accounts)",
                    nis2_reference="NIS2 Art. 23 - Early warning (24h)",
                    recommended_action=f"Revoke sessions, audit {ip}, and rotate SSH keys now.",
                )
            )

    # LS003: UFW multi-port reconnaissance / port scan
    for ip, blocks in ufw_blocks.items():
        burst = _densest_distinct_target_window(blocks, cfg.window_seconds)
        ports = {e.target for e in burst}
        if len(ports) >= cfg.ufw_port_scan_threshold:
            sample = ", ".join(sorted(ports)[:6])
            alerts.append(
                Alert(
                    rule_id="LS003",
                    severity=Severity.MEDIUM,
                    source="ufw",
                    title="Host firewall port scan detected",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=f"{len(ports)} distinct blocked ports probed ({sample}).",
                    mitre_technique="T1046 (Network Service Discovery)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Network monitoring",
                    recommended_action=f"Confirm {ip} is expected on LAN/VPN or isolate host.",
                )
            )

    # LS004: Reverse-proxy HTTP 401/403/404 probing burst
    for ip, errs in http_errors.items():
        burst = _densest_window(errs, cfg.window_seconds)
        if len(burst) >= cfg.http_error_burst_threshold:
            uris = sorted({e.target for e in burst})[:4]
            alerts.append(
                Alert(
                    rule_id="LS004",
                    severity=Severity.MEDIUM,
                    source="caddy",
                    title="Reverse-proxy HTTP probing or auth error burst",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=f"{len(burst)} HTTP 401/403/404 hits (e.g. {', '.join(uris)}).",
                    mitre_technique="T1595 (Active Scanning)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Access anomaly detection",
                    recommended_action=f"Inspect Caddy remote_ip allowlists for source {ip}.",
                )
            )

    # LS005: AdGuard Home excessive blocked DNS queries
    for ip, blocked in dns_blocks.items():
        burst = _densest_window(blocked, cfg.window_seconds)
        if len(burst) >= cfg.dns_block_spike_threshold:
            domains = sorted({e.target for e in burst})[:4]
            alerts.append(
                Alert(
                    rule_id="LS005",
                    severity=Severity.HIGH,
                    source="adguard",
                    title="Excessive blocked DNS queries from client",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=f"{len(burst)} blocked queries (e.g. {', '.join(domains)}).",
                    mitre_technique="T1071.004 (Application Layer Protocol: DNS)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Endpoint/DNS containment",
                    recommended_action=f"Audit client {ip} for malware, adware, or C2 beaconing.",
                )
            )

    # LS006: Repeated sudo privilege escalation failures
    for user, fails in sudo_fails.items():
        burst = _densest_window(fails, cfg.window_seconds)
        if len(burst) >= cfg.sudo_fail_threshold:
            alerts.append(
                Alert(
                    rule_id="LS006",
                    severity=Severity.HIGH,
                    source="ssh",
                    title="Repeated sudo privilege escalation failures",
                    src_ip="local",
                    evidence_count=len(burst),
                    detail=f"{len(burst)} failed sudo attempts by user '{user}'.",
                    mitre_technique="T1548.003 (Sudo and Sudo Caching)",
                    nis2_reference="NIS2 Art. 21(2)(i) - Access control policies",
                    recommended_action=f"Audit sudoers privileges and sessions for '{user}'.",
                )
            )

    # LS007: Caddy probing of sensitive paths (secrets, VCS, admin panels)
    for ip, probes in path_probes.items():
        burst = _densest_window([ev for _, ev in probes], cfg.window_seconds)
        if len(burst) >= cfg.http_sensitive_path_threshold:
            in_burst = {id(ev) for ev in burst}
            paths = sorted({p for p, ev in probes if id(ev) in in_burst})
            alerts.append(
                Alert(
                    rule_id="LS007",
                    severity=Severity.HIGH,
                    source="caddy",
                    title="Sensitive path probing on reverse proxy",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=f"{len(burst)} requests for sensitive paths ({', '.join(paths)}).",
                    mitre_technique="T1595.003 (Active Scanning: Wordlist Scanning)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
                    recommended_action=f"Block {ip} at Caddy/UFW and confirm no secret was served.",
                )
            )

    alerts.sort(key=lambda a: (-SEVERITY_RANK[a.severity], a.rule_id, a.src_ip))
    return alerts
