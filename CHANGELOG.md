# Changelog

## Unreleased
- Added GET /metrics/prometheus Prometheus plaintext exposition endpoint.
- Added -o/--output CLI option to write reports cleanly to disk.
- **Security:** Removed client-supplied ollama_url from POST /analyze (SSRF prevention), synchronized _METRICS with a thread lock, sanitized 502 responses, and added SHA-256 verification for CI Gitleaks downloads.
- **Fixed:** Normalized bracketed IPv6 client_ip values in Caddy JSON logs and made GHCR semver tags immutable.

## v1.0.0 (2026-12-01)
- Added BSD syslog, ISO-8601, Caddy, and AdGuard timestamp parsing with **sliding correlation time windows** (`--window-seconds` / `window_seconds`).
- Added **IP & CIDR allowlist** support (`--allowlist` / `allowlist`) and configurable `--ssh-threshold`.
- Added optional constant-time **`X-API-Key`** authentication (`LOG_SENTINEL_API_KEY`) on `POST /analyze`.
- Added **`--format markdown`** CLI report output for incident tickets and CI summaries.

## v0.3.0 (2026-12-01)
- Added **LS006** rule for repeated `sudo` privilege escalation failures (`MITRE T1548.003` / `NIS2 Art. 21(2)(i)`).
- Added `GET /rules` structured catalog endpoint.

## v0.2.1 (2026-11-30)
- Added `GET /metrics` runtime counters, RFC 5737 sample logs, and `SECURITY.md`.

## v0.2.0 (2026-11-30)
- Added FastAPI REST API, optional local Ollama triage, non-root `Dockerfile`, and GHCR publishing.
