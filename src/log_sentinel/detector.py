"""Deterministic threat detection rules mapped to MITRE ATT&CK and EU NIS2."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from log_sentinel.models import SEVERITY_RANK, Alert, LogEvent, Severity


@dataclass(frozen=True)
class DetectionThresholds:
    """Configurable thresholds for deterministic anomaly detection."""

    ssh_fail_threshold: int = 5
    ssh_compromise_min_fails: int = 3
    ufw_port_scan_threshold: int = 5
    http_error_burst_threshold: int = 8
    dns_block_spike_threshold: int = 10
    sudo_fail_threshold: int = 2


def detect_alerts(
    events: list[LogEvent],
    thresholds: DetectionThresholds | None = None,
) -> list[Alert]:
    """Run deterministic security rules LS001-LS005 against parsed log events."""
    cfg = thresholds or DetectionThresholds()
    alerts: list[Alert] = []

    ssh_fails: dict[str, list[LogEvent]] = defaultdict(list)
    ssh_accepts: dict[str, list[LogEvent]] = defaultdict(list)
    ufw_ports: dict[str, set[str]] = defaultdict(set)
    ufw_counts: dict[str, int] = defaultdict(int)
    http_errors: dict[str, list[LogEvent]] = defaultdict(list)
    dns_blocks: dict[str, list[LogEvent]] = defaultdict(list)
    sudo_fails: dict[str, list[LogEvent]] = defaultdict(list)

    for ev in events:
        if ev.event_type == "ssh_failed":
            ssh_fails[ev.src_ip].append(ev)
        elif ev.event_type == "ssh_accepted":
            ssh_accepts[ev.src_ip].append(ev)
        elif ev.event_type == "ufw_block":
            ufw_ports[ev.src_ip].add(ev.target)
            ufw_counts[ev.src_ip] += 1
        elif ev.event_type == "http_request" and ev.status in ("401", "403", "404"):
            http_errors[ev.src_ip].append(ev)
        elif ev.event_type == "dns_blocked":
            dns_blocks[ev.src_ip].append(ev)
        elif ev.event_type == "sudo_failed":
            sudo_fails[ev.target].append(ev)

    # LS001: SSH brute-force / credential stuffing
    for ip, fails in ssh_fails.items():
        if len(fails) >= cfg.ssh_fail_threshold:
            users = sorted({e.target for e in fails})
            alerts.append(
                Alert(
                    rule_id="LS001",
                    severity=Severity.HIGH,
                    source="ssh",
                    title="SSH brute-force attempt detected",
                    src_ip=ip,
                    evidence_count=len(fails),
                    detail=f"{len(fails)} failed SSH logins targeting: {', '.join(users[:5])}.",
                    mitre_technique="T1110 (Brute Force)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
                    recommended_action=f"Verify UFW SSH allowlist and block {ip} if unauthorized.",
                )
            )

    # LS002: Possible SSH compromise (repeated failures followed by Accepted)
    for ip, accepts in ssh_accepts.items():
        fail_count = len(ssh_fails.get(ip, []))
        if fail_count >= cfg.ssh_compromise_min_fails:
            users = sorted({e.target for e in accepts})
            alerts.append(
                Alert(
                    rule_id="LS002",
                    severity=Severity.CRITICAL,
                    source="ssh",
                    title="Possible SSH compromise after repeated failures",
                    src_ip=ip,
                    evidence_count=fail_count + len(accepts),
                    detail=f"Accepted login ({', '.join(users)}) after {fail_count} failures.",
                    mitre_technique="T1078 (Valid Accounts)",
                    nis2_reference="NIS2 Art. 23 - Early warning (24h)",
                    recommended_action=f"Revoke sessions, audit {ip}, and rotate SSH keys now.",
                )
            )

    # LS003: UFW multi-port reconnaissance / port scan
    for ip, ports in ufw_ports.items():
        if len(ports) >= cfg.ufw_port_scan_threshold:
            sample = ", ".join(sorted(ports)[:6])
            alerts.append(
                Alert(
                    rule_id="LS003",
                    severity=Severity.MEDIUM,
                    source="ufw",
                    title="Host firewall port scan detected",
                    src_ip=ip,
                    evidence_count=ufw_counts[ip],
                    detail=f"{len(ports)} distinct blocked ports probed ({sample}).",
                    mitre_technique="T1046 (Network Service Discovery)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Network monitoring",
                    recommended_action=f"Confirm {ip} is expected on LAN/VPN or isolate host.",
                )
            )

    # LS004: Reverse-proxy HTTP 401/403/404 probing burst
    for ip, errs in http_errors.items():
        if len(errs) >= cfg.http_error_burst_threshold:
            uris = sorted({e.target for e in errs})[:4]
            alerts.append(
                Alert(
                    rule_id="LS004",
                    severity=Severity.MEDIUM,
                    source="caddy",
                    title="Reverse-proxy HTTP probing or auth error burst",
                    src_ip=ip,
                    evidence_count=len(errs),
                    detail=f"{len(errs)} HTTP 401/403/404 hits (e.g. {', '.join(uris)}).",
                    mitre_technique="T1595 (Active Scanning)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Access anomaly detection",
                    recommended_action=f"Inspect Caddy remote_ip allowlists for source {ip}.",
                )
            )

    # LS005: AdGuard Home excessive blocked DNS queries (potential beaconing/malware)
    for ip, blocked in dns_blocks.items():
        if len(blocked) >= cfg.dns_block_spike_threshold:
            domains = sorted({e.target for e in blocked})[:4]
            alerts.append(
                Alert(
                    rule_id="LS005",
                    severity=Severity.HIGH,
                    source="adguard",
                    title="Excessive blocked DNS queries from client",
                    src_ip=ip,
                    evidence_count=len(blocked),
                    detail=f"{len(blocked)} blocked queries (e.g. {', '.join(domains)}).",
                    mitre_technique="T1071.004 (Application Layer Protocol: DNS)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Endpoint/DNS containment",
                    recommended_action=f"Audit client {ip} for malware, adware, or C2 beaconing.",
                )
            )

    # LS006: Repeated sudo privilege escalation failures
    for user, fails in sudo_fails.items():
        if len(fails) >= cfg.sudo_fail_threshold:
            alerts.append(
                Alert(
                    rule_id="LS006",
                    severity=Severity.HIGH,
                    source="ssh",
                    title="Repeated sudo privilege escalation failures",
                    src_ip="local",
                    evidence_count=len(fails),
                    detail=f"{len(fails)} failed sudo attempts by user '{user}'.",
                    mitre_technique="T1548.003 (Sudo and Sudo Caching)",
                    nis2_reference="NIS2 Art. 21(2)(i) - Access control policies",
                    recommended_action=f"Audit sudoers privileges and sessions for '{user}'.",
                )
            )

    alerts.sort(key=lambda a: (-SEVERITY_RANK[a.severity], a.rule_id, a.src_ip))
    return alerts
