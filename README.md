# log-sentinel

> Lightweight, zero-dependency Python Mini-SIEM log analyzer for **OpenSSH, UFW, Caddy JSON, and AdGuard Home** — with deterministic anomaly detection mapped to **MITRE ATT&CK** and **EU NIS2** references.

[![CI & Security](https://github.com/dev-profectus/log-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/dev-profectus/log-sentinel/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square)](LICENSE)

---

## Detection Rules (`LS001–LS005`)

| Rule | Severity | Source | Pattern | MITRE ATT&CK | NIS2 Mapping |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`LS001`** | `HIGH` | OpenSSH | Repeated failed logins from same IP | `T1110` (Brute Force) | Art. 21(2)(b) |
| **`LS002`** | `CRITICAL` | OpenSSH | Accepted login after repeated failures | `T1078` (Valid Accounts) | Art. 23 (24h Early Warning) |
| **`LS003`** | `MEDIUM` | UFW | Multi-port blocked probe scan | `T1046` (Network Discovery) | Art. 21(2)(b) |
| **`LS004`** | `MEDIUM` | Caddy JSON | Burst of HTTP `401`/`403`/`404` probes | `T1595` (Active Scanning) | Art. 21(2)(b) |
| **`LS005`** | `HIGH` | AdGuard Home | Spike in filtered/blocked DNS queries | `T1071.004` (DNS) | Art. 21(2)(b) |

---

## Quick Start

```bash
pip install -e .

# Auto-detect log source and print incident report
log-sentinel /var/log/auth.log

# Output JSON for SIEM / automation pipelines
log-sentinel /var/log/ufw.log --source ufw --format json --fail-on high
```

## Roadmap

- **`v0.2.0`:** FastAPI REST API + optional on-demand local **Ollama** incident triage (24/7 CPU or GPU offload) + non-root GHCR container image.
