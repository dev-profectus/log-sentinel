# Changelog

## v1.1.0 (2026-12-04)
- **Security (P0):** Eliminated quadratic ReDoS in UFW parser via linear `KEY=VAL` extraction and per-line length bounds.
- **Security:** Hardened Ollama triage against prompt injection (`/api/chat` role separation, `<alerts_json>` delimiters, control-char sanitization), restricted client `ollama_model` override to server allowlist, validated `allowlist` CIDRs (`422` in API / exit `2` in CLI), removed client-supplied `ollama_url` (SSRF prevention), synchronized `_METRICS` with a thread lock, sanitized 502 responses, and added SHA-256 verification for CI Gitleaks downloads.
- **Fixed:** `LS002` now requires failed attempts chronologically before `Accepted` within `window_seconds`; `_densest_window` no longer disables windowing on a single untimed line; `LS003` maximizes distinct ports per window; BSD syslog parsing is locale-independent with Dec→Jan year rollover; `pam_unix(sudo:auth)` extracts `ruser=`; `SSH_FAIL_RE` anchors to `sshd` and detects `Invalid user`; `/metrics/prometheus` reads under `_METRICS_LOCK`; normalized bracketed IPv6 `client_ip` in Caddy JSON logs; CLI streams log files and escapes Markdown cells.
- **Added:** `GET /metrics/prometheus` Prometheus plaintext exposition endpoint, `-o`/`--output` CLI flag, `Dockerfile` `HEALTHCHECK`, live FastAPI `/health` container smoke-test in CI, and immutable GHCR semver tags.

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