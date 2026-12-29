"""Deterministic threat detection rules mapped to MITRE ATT&CK and EU NIS2."""

from __future__ import annotations

import ipaddress
import math
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from urllib.parse import unquote

from log_sentinel.models import SEVERITY_RANK, Alert, LogEvent, Severity
from log_sentinel.parsers import MAX_FIELD_LEN, _clean_field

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
    dns_tunnel_threshold: int = 5
    dns_tunnel_label_length: int = 45
    dns_tunnel_entropy: float = 4.0
    http_exploit_threshold: int = 1
    http_5xx_threshold: int = 10
    # LS010 is about bursts, so it stays windowed even when no global window is set.
    http_5xx_window_seconds: int = 300
    ssh_spray_user_threshold: int = 5
    http_enum_path_threshold: int = 15
    http_secret_served_threshold: int = 1
    ssh_root_login_threshold: int = 1
    http_ssrf_threshold: int = 1
    http_auth_fail_threshold: int = 10
    # A burst rule like LS010: windowed even when no global window is set.
    http_auth_window_seconds: int = 300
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
    # A dual-stack service logs an IPv4 client as '::ffff:192.0.2.1'.
    mapped = getattr(addr, "ipv4_mapped", None)
    return any(addr in net or (mapped is not None and mapped in net) for net in networks)


# Ranges where one /64 holds unrelated machines: LAN and tunnel addresses stay one by one.
_UNGROUPED_V6: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.IPv6Network(net)
    for net in ("::/8", "fc00::/7", "fe80::/10", "ff00::/8", "64:ff9b::/96", "2001::/32")
)


def source_key(ip_str: str) -> str:
    """What the brute-force and scan rules count by: an IPv4 address, or an IPv6 /64.

    A client picks any address inside its own /64, so counting each one apart lets it stay
    under every threshold. An IPv4-mapped address ('::ffff:192.0.2.1') is that IPv4 client.
    """
    if ":" not in ip_str:
        return ip_str
    try:
        address = ipaddress.IPv6Address(ip_str.split("%", 1)[0])
    except ValueError:
        return ip_str
    if address.ipv4_mapped is not None:
        return str(address.ipv4_mapped)
    if any(address in net for net in _UNGROUPED_V6):
        return ip_str
    return str(ipaddress.IPv6Network((int(address) >> 64 << 64, 64)))


def _label(key: str, events: Iterable[LogEvent]) -> str:
    """The one address behind these events, or the /64 when there are several."""
    addresses = {event.src_ip for event in events}
    return addresses.pop() if len(addresses) == 1 else key


# Probed paths whose content is a secret or the source tree: a 2xx answer means it was served.
SECRET_PATHS: frozenset[str] = frozenset(
    {
        "/.env",
        "/.git/",
        "/.aws/credentials",
        "/.htpasswd",
        "/.ssh/",
        "/private-key",
        "/.npmrc",
        "/database-dump",
    }
)
# File or directory names that are sensitive wherever they are, and the name reported for them.
_SENSITIVE_NAMES: dict[str, str] = {
    ".git": "/.git/",
    ".svn": "/.svn/",
    ".hg": "/.hg/",
    ".ssh": "/.ssh/",
    ".htpasswd": "/.htpasswd",
    ".htaccess": "/.htaccess",
    ".npmrc": "/.npmrc",
    ".ds_store": "/.ds_store",
    "web.config": "/web.config",
    "id_rsa": "/private-key",
    "id_ecdsa": "/private-key",
    "id_ed25519": "/private-key",
    "backup.sql": "/database-dump",
    "database.sql": "/database-dump",
    "dump.sql": "/database-dump",
}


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
        if (name := _SENSITIVE_NAMES.get(seg)) is not None:
            return name
        if seg in ("wp-login.php", "xmlrpc.php", "actuator", "server-status"):
            return f"/{seg}"
        if seg.startswith("phpmyadmin"):
            return "/phpmyadmin"
        if seg == ".aws" and idx + 1 < len(segments) and segments[idx + 1] == "credentials":
            return "/.aws/credentials"
    return None


_URI_DELIMITERS_RE = re.compile(r"[?&=;#]")


def _decode_uri(uri: str) -> str:
    """Normalise a request URI for matching: two decoding rounds, lower case, one space."""
    path, sep, query = uri.partition("?")
    text = unquote(unquote(path + sep + query.replace("+", " ")))
    text = text.replace("\\", "/").replace("/**/", " ").lower()
    return " ".join(text.split())


# Stream wrappers in a parameter value: the application is asked to open something else.
_FILE_WRAPPERS: tuple[str, ...] = ("=php://", "=file://", "=phar://", "=data://", "=expect://")
# A letter after the name makes it another file ("/etc/shadows").
_SENSITIVE_FILE_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|/proc/self/environ|/windows/win\.ini)(?![a-z])"
)


# Markers that need SQL syntax around the words, so that searching for them in prose is not one.
_SQL_MARKERS: tuple[str, ...] = (
    "union select",
    "union all select",
    "' or '1'='1",
    "' or ''='",
    "' or 1=1",
    '" or 1=1',
    "and sleep(",
    "or sleep(",
    "pg_sleep(",
    "and benchmark(",
    "or benchmark(",
    "waitfor delay '",
    "from information_schema",
    "'; drop table ",
    "';drop table ",
)


# An event handler inside a tag, a frame, or a "javascript:" URL given as a parameter value.
# The repetition is bounded and stops at the next angle bracket.
_SCRIPT_RE = re.compile(
    r"<[a-z][^<>]{0,100}?[\s/\"']on(?:error|load|click|mouseover|focus|toggle) ?="
    r"|<script|<iframe|=javascript:(?! )"
)


def exploit_payload_families(uri: str) -> set[str]:
    """Return the exploit payload families found in a request URI (LS009).

    Substring tests and patterns whose repetitions are bounded, so the cost is linear in the
    URI length and no input can trigger catastrophic backtracking.
    """
    text = _decode_uri(uri)
    found: set[str] = set()
    # A '..' counts only as a path segment, so 'a..b' or '?q=..' are not traversal.
    if "%2e%2e" in uri.lower() or any(
        "/" in part and ".." in part.split("/") for part in _URI_DELIMITERS_RE.split(text)
    ):
        found.add("path traversal")
    if any(marker in text for marker in _SQL_MARKERS):
        found.add("SQL injection")
    if _SCRIPT_RE.search(text):
        found.add("script injection")
    if "${jndi:" in text:
        found.add("JNDI lookup")
    if _SENSITIVE_FILE_RE.search(text):
        found.add("sensitive file read")
    if any(wrapper in text for wrapper in _FILE_WRAPPERS):
        found.add("local file inclusion")
    if "\x00" in text:
        found.add("null byte")
    if any(marker in text for marker in ("?cmd=", "&cmd=", ";cmd=")):
        found.add("command parameter")
    return found


# Path segments of endpoints that check a password or a token.
_AUTH_SEGMENTS: frozenset[str] = frozenset(
    {
        "admin",
        "auth",
        "authenticate",
        "log-in",
        "login",
        "login.php",
        "oauth",
        "oauth2",
        "session",
        "sessions",
        "sign-in",
        "sign_in",
        "signin",
        "token",
        "wp-admin",
        "wp-login.php",
        "xmlrpc.php",
    }
)


def auth_endpoint(uri: str) -> str | None:
    """Return the normalised path when a request URI is an authentication endpoint (LS016).

    Whole segments only, so '/authors' and '/tokens-guide' are not. No pattern matching: the
    cost is linear in the URI length.
    """
    # Decoding brings back line breaks and escape codes, and the path is printed in reports.
    decoded = _clean_field(unquote(uri.split("?", 1)[0].split("#", 1)[0]), None)
    path = decoded.replace("\\", "/").lower()
    # Java servers drop ";name=value" from a segment before they route the request.
    segments = [name for s in path.split("/") if (name := s.split(";", 1)[0])]
    if any(s in _AUTH_SEGMENTS or s.startswith("phpmyadmin") for s in segments):
        return "/" + "/".join(segments)
    return None


# The metadata services of cloud hosts hand out credentials to whoever on the machine asks.
# A trailing '.name' still counts ("169.254.169.254.nip.io" resolves to it); a longer number
# does not. The last two are 169.254.169.254 written as one integer.
_METADATA_IP_RE = re.compile(r"(?<![\d.])169\.254\.(?:169\.254|170\.2)(?!\.?\d)")
_METADATA_MARKERS: tuple[str, ...] = (
    "metadata.google.internal",
    "/latest/meta-data",
    "/latest/user-data",
    "/latest/api/token",
    "/computemetadata/",
    "//2852039166",
    "//0xa9fea9fe",
)


def targets_cloud_metadata(uri: str) -> bool:
    """True when a request URI names a cloud metadata service (LS015)."""
    text = _decode_uri(uri)
    return any(marker in text for marker in _METADATA_MARKERS) or bool(
        _METADATA_IP_RE.search(text)
    )


# Parent domains whose hostnames are legitimately long or random (CDNs, cloud, telemetry,
# reverse DNS); LS008 ignores them to avoid false positives.
DNS_TUNNEL_EXCLUDED_SUFFIXES: tuple[str, ...] = (
    "arpa",
    "local",
    "akadns.net",
    "akamaiedge.net",
    "akamaihd.net",
    "akamaized.net",
    "edgekey.net",
    "edgesuite.net",
    "amazonaws.com",
    "cloudfront.net",
    "azureedge.net",
    "azurefd.net",
    "trafficmanager.net",
    "windows.net",
    "msedge.net",
    "cloudflare.net",
    "fastly.net",
    "fastlylb.net",
    "googlevideo.com",
    "googleusercontent.com",
    "gvt1.com",
    "1e100.net",
    "apple-dns.net",
    "aaplimg.com",
)
_SECOND_LEVEL_LABELS = frozenset({"ac", "co", "com", "edu", "gov", "net", "org"})
# Short labels cannot carry meaningful entropy; below this length only the length rule applies.
DNS_TUNNEL_MIN_ENTROPY_LABEL = 24


def shannon_entropy(text: str) -> float:
    """Shannon entropy of a string in bits per character."""
    if not text:
        return 0.0
    total = len(text)
    return -sum((n / total) * math.log2(n / total) for n in Counter(text).values())


def _base_domain(labels: list[str]) -> list[str]:
    """Registrable domain heuristic: last two labels, or three for 'co.uk'-style suffixes."""
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL_LABELS:
        return labels[-3:]
    return labels[-2:]


def dns_tunnel_indicator(
    qname: str,
    label_length: int = 45,
    entropy_threshold: float = 4.0,
) -> str | None:
    """Return the base domain when a DNS query looks like tunneling/exfiltration (LS008).

    A query is suspicious when any subdomain label is at least label_length characters long,
    or is at least DNS_TUNNEL_MIN_ENTROPY_LABEL characters with Shannon entropy at or above
    entropy_threshold. Excluded CDN/cloud/reverse-DNS suffixes never match.
    """
    name = qname.strip().rstrip(".").lower()
    labels = [label for label in name.split(".") if label]
    if len(labels) < 3:
        return None
    if any(name == s or name.endswith("." + s) for s in DNS_TUNNEL_EXCLUDED_SUFFIXES):
        return None
    base = _base_domain(labels)
    for label in labels[: len(labels) - len(base)]:
        if len(label) >= label_length:
            return ".".join(base)
        if (
            len(label) >= DNS_TUNNEL_MIN_ENTROPY_LABEL
            and shannon_entropy(label) >= entropy_threshold
        ):
            return ".".join(base)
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

    # Sorted once: an attacker decides how many failures and logins there are to compare.
    timed = sorted(ev.timestamp for _, ev in fails if ev.timestamp is not None)
    order = sorted(index for index, _ in fails)
    best = 0
    for acc_idx, acc_ev in accepts:
        if acc_ev.timestamp is not None and timed:
            earliest = -math.inf if window_seconds is None else acc_ev.timestamp - window_seconds
            count = bisect_right(timed, acc_ev.timestamp) - bisect_left(timed, earliest)
        else:
            count = bisect_left(order, acc_idx)
        best = max(best, count)
    return best


def detect_alerts(
    events: list[LogEvent],
    thresholds: DetectionThresholds | None = None,
) -> list[Alert]:
    """Run deterministic security rules LS001-LS016 against parsed log events."""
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
    exploit_hits: dict[str, list[tuple[set[str], LogEvent]]] = defaultdict(list)
    dns_tunnels: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    server_errors: dict[str, list[LogEvent]] = defaultdict(list)
    not_found_paths: dict[str, list[LogEvent]] = defaultdict(list)
    secrets_served: dict[str, list[tuple[str, LogEvent]]] = defaultdict(list)
    root_logins: dict[str, list[LogEvent]] = defaultdict(list)
    ssrf_hits: dict[str, list[LogEvent]] = defaultdict(list)
    auth_fails: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)

    for idx, ev in enumerate(events):
        if _is_allowlisted(ev.src_ip, allow_nets):
            continue
        key = source_key(ev.src_ip)
        if ev.event_type == "ssh_failed":
            ssh_fails[key].append((idx, ev))
        elif ev.event_type == "ssh_accepted":
            ssh_accepts[key].append((idx, ev))
            if ev.target.lower() == "root":
                root_logins[ev.src_ip].append(ev)
        elif ev.event_type == "ufw_block":
            ufw_blocks[key].append(ev)
        elif ev.event_type == "http_request":
            uri = ev.uri or ev.target
            if ev.status in ("401", "403", "404"):
                http_errors[key].append(ev)
                if ev.status == "404":
                    # Keyed by path alone, so that '?x=1' and '?x=2' are one resource.
                    path = uri.split("?", 1)[0].split("#", 1)[0]
                    not_found_paths[key].append(replace(ev, target=path))
            elif len(ev.status) == 3 and ev.status.startswith("5"):
                server_errors[ev.host].append(ev)
            # Any status counts: a 200 on /.env is worse than a 404.
            if (probed := sensitive_path_probe(uri)) is not None:
                path_probes[key].append((probed, ev))
                if probed in SECRET_PATHS and ev.status.startswith("2"):
                    secrets_served[ev.src_ip].append((probed, ev))
            if families := exploit_payload_families(uri):
                exploit_hits[ev.src_ip].append((families, ev))
            if targets_cloud_metadata(uri):
                ssrf_hits[ev.src_ip].append(ev)
            if ev.status in ("401", "403") and (endpoint := auth_endpoint(uri)) is not None:
                auth_fails[(key, endpoint)].append(ev)
        elif ev.event_type in ("dns_blocked", "dns_allowed"):
            if ev.event_type == "dns_blocked":
                dns_blocks[ev.src_ip].append(ev)
            # Tunnels usually resolve fine, so allowed and blocked queries both count.
            base = dns_tunnel_indicator(
                ev.target, cfg.dns_tunnel_label_length, cfg.dns_tunnel_entropy
            )
            if base is not None:
                dns_tunnels[(ev.src_ip, base)].append(ev)
        elif ev.event_type == "sudo_failed":
            sudo_fails[ev.target].append(ev)

    # LS001: SSH brute-force / credential stuffing
    for key, indexed_fails in ssh_fails.items():
        burst = _densest_window([ev for _, ev in indexed_fails], cfg.window_seconds)
        if len(burst) >= cfg.ssh_fail_threshold:
            ip = _label(key, burst)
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
    for key, indexed_accepts in ssh_accepts.items():
        fail_count = _correlated_prior_failures(
            ssh_fails.get(key, []),
            indexed_accepts,
            cfg.window_seconds,
        )
        if fail_count >= cfg.ssh_compromise_min_fails:
            # The address that got in is the one to act on.
            ip = _label(key, [ev for _, ev in indexed_accepts])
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
    for key, blocks in ufw_blocks.items():
        burst = _densest_distinct_target_window(blocks, cfg.window_seconds)
        ports = {e.target for e in burst}
        if len(ports) >= cfg.ufw_port_scan_threshold:
            ip = _label(key, burst)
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
    for key, errs in http_errors.items():
        burst = _densest_window(errs, cfg.window_seconds)
        if len(burst) >= cfg.http_error_burst_threshold:
            ip = _label(key, burst)
            uris = sorted({e.target for e in burst})[:4]
            alerts.append(
                Alert(
                    rule_id="LS004",
                    severity=Severity.MEDIUM,
                    source=burst[0].source,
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
                    # The address is always "local": without this, two users look like one alert.
                    resource=user,
                )
            )

    # LS007: Caddy probing of sensitive paths (secrets, VCS, admin panels)
    for key, probes in path_probes.items():
        burst = _densest_window([ev for _, ev in probes], cfg.window_seconds)
        if len(burst) >= cfg.http_sensitive_path_threshold:
            ip = _label(key, burst)
            in_burst = {id(ev) for ev in burst}
            paths = sorted({p for p, ev in probes if id(ev) in in_burst})
            alerts.append(
                Alert(
                    rule_id="LS007",
                    severity=Severity.HIGH,
                    source=burst[0].source,
                    title="Sensitive path probing on reverse proxy",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=f"{len(burst)} requests for sensitive paths ({', '.join(paths)}).",
                    mitre_technique="T1595.003 (Active Scanning: Wordlist Scanning)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
                    recommended_action=f"Block {ip} at Caddy/UFW and confirm no secret was served.",
                )
            )

    # LS008: AdGuard Home DNS tunneling / exfiltration (many distinct encoded subdomains)
    for (ip, base), queries in dns_tunnels.items():
        burst = _densest_distinct_target_window(queries, cfg.window_seconds)
        names = {e.target for e in burst}
        if len(names) >= cfg.dns_tunnel_threshold:
            longest = max(len(label) for n in names for label in n.split("."))
            alerts.append(
                Alert(
                    rule_id="LS008",
                    severity=Severity.HIGH,
                    source="adguard",
                    title="Possible DNS tunneling or exfiltration",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=(
                        f"{len(names)} distinct high-entropy/long subdomains of {base} "
                        f"(longest label {longest} chars)."
                    ),
                    mitre_technique="T1071.004 (Application Layer Protocol: DNS)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
                    recommended_action=f"Block {base} in AdGuard and isolate client {ip}.",
                )
            )

    # LS009: exploit payloads in requests to public-facing applications
    for ip, hits in exploit_hits.items():
        burst = _densest_window([ev for _, ev in hits], cfg.window_seconds)
        if len(burst) >= cfg.http_exploit_threshold:
            in_burst = {id(ev) for ev in burst}
            # Family names only: echoing raw payloads would carry them into reports and chats.
            kinds = sorted({k for found, ev in hits if id(ev) in in_burst for k in found})
            statuses = sorted({ev.status for ev in burst})
            alerts.append(
                Alert(
                    rule_id="LS009",
                    severity=Severity.HIGH,
                    source=burst[0].source,
                    title="Exploit payload in web request",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=(
                        f"{len(burst)} request(s) carrying {', '.join(kinds)} payloads "
                        f"(HTTP {', '.join(statuses[:5])})."
                    ),
                    mitre_technique="T1190 (Exploit Public-Facing Application)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
                    recommended_action=f"Block {ip} and check the application logs for impact.",
                )
            )

    # LS010: 5xx bursts per virtual host (upstream down or overwhelmed)
    for host, errors in server_errors.items():
        window = cfg.window_seconds or cfg.http_5xx_window_seconds
        burst = _densest_window(errors, window)
        if len(burst) >= cfg.http_5xx_threshold:
            clients = Counter(e.src_ip for e in burst)
            statuses = Counter(e.status for e in burst)
            breakdown = ", ".join(f"{n}x {code}" for code, n in sorted(statuses.items()))
            top_ip, top_count = clients.most_common(1)[0]
            service = host or "unknown host"
            alerts.append(
                Alert(
                    rule_id="LS010",
                    severity=Severity.MEDIUM,
                    source=burst[0].source,
                    title="Upstream HTTP 5xx error burst",
                    src_ip=top_ip if len(clients) == 1 else "multiple",
                    evidence_count=len(burst),
                    detail=(
                        f"{len(burst)} server errors on {service} ({breakdown}) from "
                        f"{len(clients)} client(s); busiest {top_ip} with {top_count}."
                    ),
                    mitre_technique="T1499 (Endpoint Denial of Service)",
                    nis2_reference="NIS2 Art. 21(2)(c) - Business continuity",
                    recommended_action=f"Check the upstream of {service} and its request load.",
                    resource=service,
                )
            )

    # LS011: password spraying / user enumeration (many distinct accounts from one source).
    # LS001 counts attempts; this counts accounts, so one hammered user never matches.
    for key, indexed_fails in ssh_fails.items():
        burst = _densest_distinct_target_window(
            [ev for _, ev in indexed_fails], cfg.window_seconds
        )
        users = sorted({e.target for e in burst})
        if len(users) >= cfg.ssh_spray_user_threshold:
            ip = _label(key, burst)
            alerts.append(
                Alert(
                    rule_id="LS011",
                    severity=Severity.HIGH,
                    source="ssh",
                    title="SSH password spraying or user enumeration",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=(
                        f"{len(users)} distinct usernames in failed logins "
                        f"(e.g. {', '.join(users[:5])})."
                    ),
                    mitre_technique="T1110.003 (Password Spraying)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
                    recommended_action=(
                        f"Block {ip} and confirm none of the targeted accounts allows passwords."
                    ),
                )
            )

    # LS012: path enumeration (directory brute-forcing). LS004 counts error responses; this
    # counts different missing paths, so one broken link requested often never matches.
    for key, misses in not_found_paths.items():
        burst = _densest_distinct_target_window(misses, cfg.window_seconds)
        paths = sorted({e.target for e in burst})
        if len(paths) >= cfg.http_enum_path_threshold:
            ip = _label(key, burst)
            shown = ", ".join(path[:MAX_FIELD_LEN] for path in paths[:4])
            alerts.append(
                Alert(
                    rule_id="LS012",
                    severity=Severity.MEDIUM,
                    source=burst[0].source,
                    title="Web path enumeration (directory brute-forcing)",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=(
                        f"{len(paths)} distinct paths answered 404 (e.g. {shown})."
                    ),
                    mitre_technique="T1595.003 (Active Scanning: Wordlist Scanning)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
                    recommended_action=f"Rate-limit or block {ip} at Caddy; review exposed hosts.",
                )
            )

    # LS013: a secret path was answered with 2xx. LS007 counts probes; this is the one that
    # worked, so a single request is enough.
    for ip, served in secrets_served.items():
        burst = _densest_window([ev for _, ev in served], cfg.window_seconds)
        if len(burst) >= cfg.http_secret_served_threshold:
            in_burst = {id(ev) for ev in burst}
            paths = sorted({p for p, ev in served if id(ev) in in_burst})
            statuses = sorted({ev.status for ev in burst})
            alerts.append(
                Alert(
                    rule_id="LS013",
                    severity=Severity.CRITICAL,
                    source=burst[0].source,
                    title="Secret or source file served to a web client",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=(
                        f"{len(burst)} request(s) for {', '.join(paths)} answered "
                        f"HTTP {', '.join(statuses[:5])}."
                    ),
                    mitre_technique="T1552.001 (Unsecured Credentials: Credentials In Files)",
                    nis2_reference="NIS2 Art. 23 - Early warning (24h)",
                    recommended_action=(
                        "Stop serving the file now, then rotate every secret it held "
                        f"and review what {ip} fetched."
                    ),
                )
            )

    # LS014: direct root login over SSH. Accepted logins are normally routine, so this is a
    # policy breach on its own, with or without earlier failures (LS002 covers those).
    for ip, logins in root_logins.items():
        burst = _densest_window(logins, cfg.window_seconds)
        if len(burst) >= cfg.ssh_root_login_threshold:
            alerts.append(
                Alert(
                    rule_id="LS014",
                    severity=Severity.HIGH,
                    source="ssh",
                    title="Direct root login over SSH",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=f"{len(burst)} accepted SSH login(s) as 'root'.",
                    mitre_technique="T1078.003 (Valid Accounts: Local Accounts)",
                    nis2_reference="NIS2 Art. 21(2)(i) - Access control policies",
                    recommended_action=(
                        "Set 'PermitRootLogin no', log in as a named user and use sudo; "
                        f"confirm {ip} was expected."
                    ),
                )
            )

    # LS015: a request that names a cloud metadata service is after the host's credentials.
    for ip, hits in ssrf_hits.items():
        burst = _densest_window(hits, cfg.window_seconds)
        if len(burst) >= cfg.http_ssrf_threshold:
            statuses = sorted({ev.status for ev in burst})
            alerts.append(
                Alert(
                    rule_id="LS015",
                    severity=Severity.HIGH,
                    source=burst[0].source,
                    title="Server-side request forgery against cloud metadata",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=(
                        f"{len(burst)} request(s) naming a cloud metadata service "
                        f"(HTTP {', '.join(statuses[:5])})."
                    ),
                    mitre_technique="T1552.005 (Unsecured Credentials: Cloud Instance Metadata)",
                    nis2_reference="NIS2 Art. 21(2)(b) - Incident handling",
                    recommended_action=(
                        f"Block {ip}, check that no application fetched the address for it and "
                        "rotate the host's cloud credentials if one did."
                    ),
                )
            )

    # LS016: many refused logins on one endpoint. LS004 counts errors on any path; this one
    # says which door is being tried.
    for (key, endpoint), fails in auth_fails.items():
        burst = _densest_window(fails, cfg.window_seconds or cfg.http_auth_window_seconds)
        if len(burst) >= cfg.http_auth_fail_threshold:
            ip = _label(key, burst)
            shown = endpoint[:MAX_FIELD_LEN]
            alerts.append(
                Alert(
                    rule_id="LS016",
                    severity=Severity.HIGH,
                    source=burst[0].source,
                    title="HTTP authentication brute force or credential stuffing",
                    src_ip=ip,
                    evidence_count=len(burst),
                    detail=f"{len(burst)} requests refused (401/403) on {shown}.",
                    mitre_technique="T1110 (Brute Force)",
                    nis2_reference="NIS2 Art. 21(2)(i) - Access control policies",
                    recommended_action=(
                        f"Rate-limit or block {ip}, require MFA on {shown} and check for a "
                        "later successful login."
                    ),
                    resource=shown,
                )
            )

    alerts.sort(
        key=lambda a: (-SEVERITY_RANK[a.severity], a.rule_id, a.src_ip, a.resource)
    )
    return alerts
