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
    Logs["OpenSSH / UFW / Caddy / AdGuard Logs"] --> Parser["Normalized Log Parsers"]
    Parser --> Det["Deterministic Engine (LS001–LS006)<br/>0% GPU · MITRE ATT&CK + NIS2"]
    Det --> Out["CLI (Text / JSON) & FastAPI /analyze"]
    Det -. "Optional --ai / use_ai=true" .-> Ollama["Local Ollama LLM<br/>(24/7 CPU or On-Demand GPU)"]
    Ollama -. "Executive Triage & Containment" .-> Out
```

## Detection Rules (`LS001–LS006`)

| Rule | Severity | Source | Pattern | MITRE ATT&CK | NIS2 Mapping |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`LS001`** | `HIGH` | OpenSSH | Repeated failed logins from same IP | `T1110` (Brute Force) | Art. 21(2)(b) |
| **`LS002`** | `CRITICAL` | OpenSSH | Accepted login after repeated failures | `T1078` (Valid Accounts) | Art. 23 (24h Early Warning) |
| **`LS003`** | `MEDIUM` | UFW | Multi-port blocked probe scan | `T1046` (Network Discovery) | Art. 21(2)(b) |
| **`LS004`** | `MEDIUM` | Caddy JSON | Burst of HTTP `401`/`403`/`404` probes | `T1595` (Active Scanning) | Art. 21(2)(b) |
| **`LS005`** | `HIGH` | AdGuard Home | Spike in filtered/blocked DNS queries | `T1071.004` (DNS) | Art. 21(2)(b) |
| **`LS006`** | `HIGH` | OpenSSH/PAM | Repeated `sudo` privilege escalation failures | `T1548.003` (Sudo) | Art. 21(2)(i) |

---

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

### Sliding Time Windows, Allowlists & Optional API Key
```bash
# Correlate bursts within a 5-minute window, ignore trusted VPN CIDR, export Markdown
log-sentinel /var/log/auth.log --window-seconds 300 --allowlist 100.64.0.0/10 --format markdown

# Optional API Key enforcement on POST /analyze
LOG_SENTINEL_API_KEY="your-random-secret" uvicorn log_sentinel.api:app --host 127.0.0.1 --port 8000
```

---

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
ruff check src/ tests/
bandit -r src/ -ll
```
