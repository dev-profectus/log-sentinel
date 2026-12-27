# log-sentinel

> Lightweight Python Mini-SIEM CLI & **FastAPI** service for **OpenSSH, UFW, Caddy JSON, and AdGuard Home** logs — combining **zero-GPU deterministic detection** (mapped to **MITRE ATT&CK** & **EU NIS2**) with **optional on-demand local Ollama AI triage**.

[![CI & Security](https://github.com/dev-profectus/log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/dev-profectus/log-sentinel/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Container](https://img.shields.io/badge/GHCR-Non--Root_Image-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/dev-profectus/log-sentinel/pkgs/container/log-sentinel)
[![License: MIT](https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square)](LICENSE)

---

## Architecture

```mermaid
flowchart LR
    Logs["OpenSSH / UFW / Caddy / Nginx / Apache / AdGuard Logs"] --> Parser["Normalized Log Parsers"]
    Parser --> Det["Deterministic Engine (LS001–LS016)<br/>0% GPU · MITRE ATT&CK + NIS2"]
    Det --> Out["CLI (Text / JSON / Markdown / SARIF / HTML) & FastAPI /analyze"]
    Det -. "Optional --ai / use_ai=true" .-> Ollama["Local Ollama LLM<br/>(24/7 CPU or On-Demand GPU)"]
    Ollama -. "Executive Triage & Containment" .-> Out
```

## Detection Rules (`LS001–LS016`)

| Rule | Severity | Source | Pattern | MITRE ATT&CK | NIS2 Mapping |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`LS001`** | `HIGH` | OpenSSH | Repeated failed logins from same IP | `T1110` (Brute Force) | Art. 21(2)(b) |
| **`LS002`** | `CRITICAL` | OpenSSH | Accepted login after repeated failures | `T1078` (Valid Accounts) | Art. 23 (24h Early Warning) |
| **`LS003`** | `MEDIUM` | UFW | Multi-port blocked probe scan | `T1046` (Network Discovery) | Art. 21(2)(b) |
| **`LS004`** | `MEDIUM` | Web logs | Burst of HTTP `401`/`403`/`404` probes | `T1595` (Active Scanning) | Art. 21(2)(b) |
| **`LS005`** | `HIGH` | AdGuard Home | Spike in filtered/blocked DNS queries | `T1071.004` (DNS) | Art. 21(2)(b) |
| **`LS006`** | `HIGH` | OpenSSH/PAM | Repeated `sudo` privilege escalation failures | `T1548.003` (Sudo) | Art. 21(2)(i) |
| **`LS007`** | `HIGH` | Web logs | Probing of sensitive paths (`/.env`, `/.git/`, `/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin`, `/actuator`, `/server-status`, `/.aws/credentials`, `/.svn/`, `/.hg/`, `/.ssh/`, private keys such as `id_rsa`, `/.htpasswd`, `/.htaccess`, `/.npmrc`, `/.DS_Store`, `/web.config`, `backup.sql`/`dump.sql`/`database.sql`), any status | `T1595.003` (Wordlist Scanning) | Art. 21(2)(b) |
| **`LS008`** | `HIGH` | AdGuard Home | DNS tunneling/exfiltration: distinct subdomains with labels ≥ 45 chars or high Shannon entropy, per client and base domain (CDN/cloud suffixes excluded) | `T1071.004` (DNS) | Art. 21(2)(b) |
| **`LS009`** | `HIGH` | Web logs | Exploit payloads in the URI/query: path traversal (`../`, `%2e%2e`), file inclusion (`php://`, `file://`, `phar://`, `data://` as a value), system files (`/etc/passwd`, `/etc/shadow`, `/proc/self/environ`, `win.ini`), null bytes, SQL injection (`union select`, `' or 1=1`, `sleep()`/`benchmark()`/`pg_sleep()`, `waitfor delay`, `information_schema`, `drop table`), script injection (`<script`, `<iframe`, `on…=` handlers inside a tag, `javascript:` as a value), `${jndi:`, `cmd=`; one hit is enough. Request headers and bodies are not inspected | `T1190` (Exploit Public-Facing Application) | Art. 21(2)(b) |
| **`LS010`** | `MEDIUM` | Web logs | Upstream failure burst: ≥ 10 HTTP `5xx` on the same host within the sliding window (300 s when none is set) | `T1499` (Endpoint DoS) | Art. 21(2)(c) |
| **`LS011`** | `HIGH` | OpenSSH | Password spraying / user enumeration: failed logins for ≥ 5 distinct usernames from one IP (within the sliding window when set). A single account hammered repeatedly stays with `LS001`; a spray usually raises both | `T1110.003` (Password Spraying) | Art. 21(2)(b) |
| **`LS012`** | `MEDIUM` | Web logs | Path enumeration: ≥ 15 distinct paths answered `404` by one IP (query string ignored, within the sliding window when set). `LS004` counts error responses; this counts different missing paths, so one broken link requested often never matches | `T1595.003` (Wordlist Scanning) | Art. 21(2)(b) |
| **`LS013`** | `CRITICAL` | Web logs | A secret or source file was served: `/.env`, `/.git/`, `/.aws/credentials`, `/.ssh/`, a private key, `/.htpasswd`, `/.npmrc` or a database dump answered with `2xx`; one request is enough. `LS007` counts the probes, this is the one that worked | `T1552.001` (Credentials In Files) | Art. 23 (24h Early Warning) |
| **`LS014`** | `HIGH` | OpenSSH | Accepted SSH login as `root`, with or without earlier failures (`LS002` covers those). Set `PermitRootLogin no` and use a named user with `sudo` | `T1078.003` (Local Accounts) | Art. 21(2)(i) |
| **`LS015`** | `HIGH` | Web logs | Server-side request forgery against cloud metadata: a URI that names `169.254.169.254` (also as one integer), the ECS task address, `metadata.google.internal` or a metadata path such as `/latest/meta-data`; one request is enough | `T1552.005` (Cloud Instance Metadata API) | Art. 21(2)(b) |
| **`LS016`** | `HIGH` | Web logs | Authentication brute force or credential stuffing: ≥ 10 requests answered `401`/`403` on the same login, token or admin endpoint from one IP within the sliding window (300 s when none is set) | `T1110` (Brute Force) | Art. 21(2)(i) |

---

### IPv6 clients
`LS001`–`LS004`, `LS007`, `LS011`, `LS012` and `LS016` count an IPv6 client by its `/64`, since it can pick any address inside it. An alert names the address when there is only one, and the prefix when there are several. Link-local, unique local (`fc00::/7`), IPv4-mapped, NAT64 and Teredo addresses are counted one by one, and IPv4 is unchanged.

## Quick Start

### CLI (Zero Dependencies)
```bash
pip install -e .
log-sentinel /var/log/auth.log --format json --fail-on high

# Optional local Ollama incident triage (never runs unless requested)
log-sentinel /var/log/auth.log --ai --ollama-url http://127.0.0.1:11434 --ollama-model llama3.2:3b
```

### FastAPI Service (Local or Docker GHCR)
```bash
pip install -e ".[api]"
uvicorn log_sentinel.api:app --host 127.0.0.1 --port 8000

# Or via non-root GHCR container:
docker run --rm -p 127.0.0.1:8000:8000 ghcr.io/dev-profectus/log-sentinel:latest
```

---

### JSON Lines
```bash
log-sentinel /var/log/auth.log --format jsonl --fail-on none
```
One `{"type":"alert", ...}` object per line, then one `{"type":"summary", ...}` with `events_parsed`, `alerts_count` and `top_source_ips`. The same top five addresses (worst severity first, then alerts, then evidence) are in the `json` and `text` reports.

### Nginx and Apache access logs
```bash
log-sentinel /var/log/nginx/access.log --source combined
```
The `combined` and `common` formats, also auto-detected. The client address is the first field: behind a proxy, configure the server to write the real one there. A line that begins with an address is never read as an SSH or firewall event, whatever its user name or user agent says. The HTTP rules apply as they do to Caddy; these formats carry no virtual host, so `LS010` groups them as `unknown host`.

### SARIF 2.1.0 for CI and SIEM Pipelines
```bash
# Deterministic SARIF (no timestamps or AI output): severity -> error/warning/note,
# MITRE/NIS2 tags, stable partialFingerprints and a counts-only run summary
log-sentinel /var/log/caddy/access.log --source caddy --format sarif -o log-sentinel.sarif --fail-on none
```

### Self-Contained HTML Incident Report
```bash
# Dark-theme report with severity counts and MITRE/NIS2 mapping; every value is HTML-escaped,
# there is no script and nothing is loaded from the network
log-sentinel /var/log/auth.log --format html -o incident.html --fail-on none
```

### Markdown for CI Step Summaries
```bash
log-sentinel auth.log --format markdown >> "$GITHUB_STEP_SUMMARY"
```

Output for [`examples/sample_mixed.log`](examples/sample_mixed.log) (`log-sentinel examples/sample_mixed.log --format markdown`):

```markdown
## log-sentinel Report: `examples/sample_mixed.log`

Events parsed: **10** | Alerts: **2**

**CRITICAL** 0 · **HIGH** 1 · **MEDIUM** 1 · **LOW** 0

| Rule ID | MITRE | Severity | Count | Description |
| :--- | :--- | :--- | ---: | :--- |
| LS001 | T1110 (Brute Force) | HIGH | 5 | SSH brute-force attempt detected: 5 failed SSH logins targeting: admin, deploy, root, ubuntu. Source: 198.51.100.77 (ssh). NIS2 Art. 21(2)(b) - Incident handling |
| LS003 | T1046 (Network Service Discovery) | MEDIUM | 5 | Host firewall port scan detected: 5 distinct blocked ports probed (TCP/22, TCP/3306, TCP/443, TCP/80, TCP/8080). Source: 203.0.113.42 (ufw). NIS2 Art. 21(2)(b) - Network monitoring |
```

With no alerts the table is replaced by `No suspicious patterns detected.` and every count is 0.
Counts per severity and one table row per alert (rule, MITRE ATT&CK, severity, evidence count and description). Text taken from the logs is escaped, so it cannot break the table, add HTML or links, or mention accounts. Control characters become spaces, so a log line cannot add rows or headings; the AI triage is quoted in a code block that it cannot close. The exit code follows `--fail-on`, and the summary is written even when the step fails.

### Sliding Time Windows, Allowlists & Optional API Key
```bash
# Correlate bursts within a 5-minute window, ignore a trusted VPN CIDR, export Markdown
log-sentinel /var/log/auth.log --window-seconds 300 --allowlist 10.8.0.0/24 --format markdown

# Optional API Key enforcement on POST /analyze
LOG_SENTINEL_API_KEY="your-random-secret" uvicorn log_sentinel.api:app --host 127.0.0.1 --port 8000
```

---

### Slow attacks across batches
By default every batch is judged on its own. To count what is spread over many:

```bash
# Run it from cron or a timer: the file remembers the last hour
log-sentinel /var/log/auth.log --state /var/lib/log-sentinel/state.json --state-window 3600
# API: keep the window in memory
LOG_SENTINEL_STATE_WINDOW_SECONDS=3600 uvicorn log_sentinel.api:app --host 127.0.0.1
```

- The thresholds apply to everything inside the window (`--window-seconds` still narrows each rule), so a longer window also reports more ordinary noise.
- An alert is returned while its source keeps acting; lines read again count once.
- Kept: only events a rule can count, at most 200 per source and 20 000 in all. A flood from very many sources can still push out the oldest.
- The state file holds addresses, user names and request paths; it is written with owner-only permissions where the system supports them. Two runs at the same time on one file lose one of the batches.
- The API window is per process, shared by every client of it, and empty after a restart.

### API Limits

`POST /analyze` checks the key and the size before it reads the body. Two analyses run at a time and up to ten requests are accepted at once.

| Status | Meaning |
| :--- | :--- |
| `401` | Missing or wrong `X-API-Key` (only when a key is configured) |
| `413` | Body over 4 MiB |
| `422` | Invalid request, or `logs` over 500 000 characters. The answer does not repeat the logs |
| `503` | Too many analyses at once: try again after `Retry-After` seconds |

A line ends only at a line feed, and web log lines are read up to 2 MiB. SSH, `sudo` and firewall events count only when the program that writes them is the one named right after the time and the host. The reviewed limits are in [SECURITY_AUDIT.md](SECURITY_AUDIT.md).

### Metrics

`GET /metrics` returns JSON counters and `GET /metrics/prometheus` the same values in Prometheus text format. Both include one alert counter per rule, `LS001` to `LS016`, starting at 0 and reset when the service restarts:

```text
log_sentinel_alerts_by_rule_total{rule="LS001"} 3
```

The counters hold no addresses, user names or log lines. The two endpoints do not require the API key.

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
ruff check src/ tests/
bandit -r src/ -ll
```

The Markdown and HTML reports have their own suites: `tests/test_markdown_report.py`, `tests/test_markdown_edge_cases.py` (empty reports, mixed severities, control and non-UTF-8 characters) and `tests/test_report_injection.py` (HTML, links, images, mentions, entities and fence breakouts in every log-derived field, for both formats).
