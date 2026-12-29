# Changelog

## [Unreleased]

## [1.8.1] — 2026-12-29
### Security
Findings of the 2026-12-29 review in [SECURITY_AUDIT.md](SECURITY_AUDIT.md). S8 to S12 only matter with `--state` or `LOG_SENTINEL_STATE_WINDOW_SECONDS`.
- **S8:** requests with long non-ASCII paths could make the state file larger than the limit it is read with, and every later run failed. What is remembered of a path is bounded by its written size, and the file never passes the limit.
- **S9:** with a full window every batch took seconds, however small. Only the past of the sources, users and hosts in the batch is judged again.
- **S10:** the state is saved after the report. A report that could not be written used to lose its alerts for good.
- **S11:** an event dated more than a day ahead is judged but no longer remembered; it never expired.
- **S12:** an absurdly large number in the state file is an error (exit code 2) instead of a crash.
- **S13:** an IPv4-mapped address (`::ffff:192.0.2.1`) counts as the IPv4 client it holds, and an IPv4 allowlist entry covers it.

## [1.8.0] - 2026-12-27
### Added
- `--state` and `--state-window` (default 3600 s): the CLI remembers events between runs, so that a slow attack spread over batches is counted. `LOG_SENTINEL_STATE_WINDOW_SECONDS` does the same in the API, in memory. Without them nothing changes.

### Changed
- The brute-force and scan rules (`LS001`–`LS004`, `LS007`, `LS011`, `LS012`, `LS016`) count an IPv6 client by its `/64`; `src_ip` is the prefix when several of its addresses are behind an alert. IPv4 is unchanged.
### Security
- An access-log line whose user name holds an escaped quote, as Apache writes it, was dropped, so those requests escaped every rule.
- **LS016** counts a login path with and without `;parameters` as one, and a decoded path can no longer put line breaks or terminal escapes into a report.

## [1.7.0] - 2026-12-26
### Added
- Nginx / Apache `combined` and `common` access logs (`--source combined`, also auto-detected). A line that begins with an address is never read as an SSH or firewall event.
- **LS016** (`HIGH`, `MITRE T1110` / `NIS2 Art. 21(2)(i)`): `http_auth_fail_threshold` (default 10) requests answered `401`/`403` on one authentication endpoint by one address within `http_auth_window_seconds` (default 300).
- `--format jsonl`: one object per alert, then a summary object.
- `top_source_ips` in the JSON and JSON Lines reports, and a line for them in the text report.

## [1.6.1] - 2026-12-24
### Security
Findings of the audit in [SECURITY_AUDIT.md](SECURITY_AUDIT.md).
- **S1:** a client could hide its own web request from the rules with a very long line, a special character or a padded path. Lines end only at a line feed, web log lines are read up to 2 MiB and the rules check the whole URI. `LS012` also compares whole paths.
- **S2:** text inside a log line no longer passes for an SSH, `sudo` or firewall event: only the program that wrote the line counts.
- **S3:** `message repeated N times` counts N failed logins, up to 1000.
- **S4:** `POST /analyze` checks the key and the size (4 MiB, `413`) before it reads the body, runs two analyses at a time and answers `503` over ten requests. `/health` no longer waits for them, and `LS002` takes linear time.
- **S5:** a huge `ts` or half of a surrogate pair no longer makes the API fail. `422` answers do not repeat the input.
- **S6:** URLs from the logs are plain text in the Markdown report.
- **S7:** `LS006` carries the user in `resource`, so the failures of two users are two alerts, also in SARIF.

## [1.6.0] - 2026-12-24
### Added
- **LS012** (`MEDIUM`, `MITRE T1595.003` / `NIS2 Art. 21(2)(b)`): web path enumeration, `http_enum_path_threshold` (default 15) or more distinct paths answered `404` by one address; the query string is not part of the path.
- **LS013** (`CRITICAL`, `MITRE T1552.001` / `NIS2 Art. 23`): `/.env`, `/.git/` or `/.aws/credentials` answered with `2xx`, `http_secret_served_threshold` (default 1) requests. Login pages such as `/wp-login.php` are left to `LS007`.
- **LS014** (`HIGH`, `MITRE T1078.003` / `NIS2 Art. 21(2)(i)`): an accepted SSH login as `root`, `ssh_root_login_threshold` (default 1).
- **LS015** (`HIGH`, `MITRE T1552.005` / `NIS2 Art. 21(2)(b)`): a request URI that names a cloud metadata service, `http_ssrf_threshold` (default 1).
- `/metrics`, `/metrics/prometheus` and `GET /rules` list `LS001` to `LS015`; the tests are in `tests/test_rules_v160.py` and `tests/test_rules_v170.py`.

### Changed
- **LS009** also flags file inclusion (`php://`, `file://`, `phar://`, `data://`), more system files, null bytes, boolean, time-based and schema SQL injection, event handlers, frames and `javascript:` URLs.
- **LS007** and **LS013** cover `.svn`, `.hg`, `.ssh`, private keys, `.htpasswd`, `.npmrc` and database dumps (`LS007` also `.htaccess`, `.DS_Store` and `web.config`).

## [1.5.0] - 2026-12-18
### Security
- Every API response, 401/404/422 included, carries `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cross-Origin-Resource-Policy: same-origin`.
### Changed
- **`--format markdown`:** adds counts per severity, and the table columns are now `Rule ID`, `MITRE`, `Severity`, `Count` and `Description` (with the evidence detail, source and NIS2 reference).
### Fixed
- **One deeply nested JSON line** (`[[[[…`, within the 16 KiB line limit) aborted the whole analysis with `RecursionError` (CLI traceback, API 500); it is now skipped.
- **`NaN`, `Infinity` and boolean Caddy `ts` values** became timestamps; `NaN` stopped the sliding windows from moving on, so unrelated events counted as one burst. They are now unknown.
- **`X-API-Key` with non-ASCII bytes** made `/analyze` fail with 500 instead of 401; keys are compared as bytes, and a non-ASCII configured key works.
- **CLI I/O errors:** an unreadable log or an unwritable `-o` path raised a traceback (exit 1, read as "alerts found" by `--fail-on`); both now print an error and exit 2.
- **Markdown injection (security):** log-derived text (user names, paths, domains) and the AI summary can no longer add HTML, links, images or mentions to the report.
### Tests
- Robustness: deeply nested JSON, odd and future timestamps in every report format, linear-time parsing of hostile SSH/sudo/PAM lines, a 20 MB line, empty/binary/Latin-1 logs, unreadable files, API key encodings and security headers.
- `--format markdown` edge cases: no alerts or events, all four severities mixed, Unicode, tabs, NUL, ANSI escapes, Unicode line separators, non-UTF-8 bytes, very long details and the `resource` field.
- Injection suite for the Markdown and HTML reports: 16 payloads (script, event handlers, `javascript:` and image links, autolinks, comments, closing tags, encoded entities, newline row/heading injection, fence breakouts, mentions) in every log-derived field and the AI summary, plus an end-to-end run from a hostile log.
### Docs
- README shows the real `--format markdown` output for `examples/sample_mixed.log`; the allowlist example uses a private CIDR.

## [1.4.0] - 2026-12-14
### Added
- **Per-rule metrics:** `/metrics` and `/metrics/prometheus` report all of `LS001`-`LS011` from the start, including rules that have not fired.
- **LS011** (`HIGH`, `MITRE T1110.003` / `NIS2 Art. 21(2)(b)`): OpenSSH password spraying or user enumeration, `ssh_spray_user_threshold` (default 5) or more distinct usernames in failed logins from one IP, honouring `window_seconds` and the allowlist. `LS001` is unchanged.
- **`--format html`:** self-contained incident report with severity counts, alerts, MITRE ATT&CK and NIS2 mapping and the optional AI triage. All values are HTML-escaped and a restrictive Content-Security-Policy is set.
### Changed
- `GET /rules` lists 11 rules.
- **Breaking for dashboards:** the Prometheus label of `log_sentinel_alerts_by_rule_total` is now `rule` (was `rule_id`). Update queries and alert rules that filter or group by it.
- Version bumped to 1.4.0.
### Fixed
- **SSH source attribution (security):** a user name such as `x from 198.51.100.7` made a failed login count against that address, allowing another host to be framed or an allowlisted address to be impersonated (`LS001`, `LS002`, `LS011`). The address is now the one sshd appends, only the first program tag of a line is honoured, certificate key IDs are ignored and user names containing spaces are parsed.
- **OpenSSH 9.8+:** lines logged by `sshd-session` and `sshd-auth` were ignored, so SSH rules saw no events on recent distributions.

## [1.3.0] - 2026-12-13
### Added
- **LS009** (`HIGH`, `MITRE T1190` / `NIS2 Art. 21(2)(b)`): exploit payloads in Caddy request URIs (path traversal, SQL `union select`, `<script`, `${jndi:`, `/etc/passwd`, `cmd=`) after up to two rounds of percent-decoding. Matching uses substring tests only (no backtracking), alerts name the payload family without echoing it, and `http_exploit_threshold` (default 1), the sliding window and the allowlist apply. Headers and bodies are not inspected.
- **LS010** (`MEDIUM`, `MITRE T1499` / `NIS2 Art. 21(2)(c)`): `http_5xx_threshold` (default 10) or more HTTP 5xx responses from the same virtual host within `window_seconds` (300 s by default). The alert carries a `resource` field with the host; SARIF fingerprints include it.
- **Tests:** 47 new cases for LS009 and LS010 (payload families, legitimate URIs, hostile long inputs, allowlist, windows and SARIF).
### Changed
- Caddy request URIs are kept up to 4096 characters for LS009 (the displayed target is still 120).
- `GET /rules` lists 10 rules; version bumped to 1.3.0 (`pyproject.toml`, `__version__`, `/health`).

## [1.2.0] - 2026-12-12
### Added
- **LS007** (`HIGH`, `MITRE T1595.003` / `NIS2 Art. 21(2)(b)`): Caddy JSON requests probing sensitive paths (`/.env*`, `/.git/`, `/wp-login.php`, `/xmlrpc.php`, `/phpmyadmin*`, `/actuator`, `/server-status`, `/.aws/credentials`). Matching is per path segment after removing the query string, one level of percent-decoding and lower-casing; every HTTP status counts. Honours `window_seconds`, the IP/CIDR allowlist and `http_sensitive_path_threshold` (default 3).
- **LS008** (`HIGH`, `MITRE T1071.004` / `NIS2 Art. 21(2)(b)`): AdGuard Home DNS tunneling/exfiltration. A query is suspicious when a subdomain label is ≥ 45 characters, or ≥ 24 characters with Shannon entropy ≥ 4.0 bits/char; the alert needs `dns_tunnel_threshold` (default 5) distinct suspicious names from the same client to the same base domain inside the window. Common CDN/cloud/telemetry suffixes and `.arpa` are excluded; allowed and blocked queries both count.
- **`--format sarif`**: SARIF 2.1.0 output (`error`/`warning`/`note`, numeric `security-severity`, `mitre:`/`nis2:` tags, stable `partialFingerprints`, workspace-relative `artifactLocation` and a deterministic counts-only run summary). `--ai` is ignored with SARIF so the output stays reproducible.
- **Tests:** 74 new cases for LS007, LS008 and SARIF (positives, CDN/legitimate-path false positives, sliding windows, allowlists and JSON-schema validation); `jsonschema` added to the `dev` extra.
### Changed
- AdGuard query names are kept up to 253 characters (RFC 1035) instead of 120, so LS008 sees the full name.
- `GET /rules` lists 8 rules; version bumped to 1.2.0 (`pyproject.toml`, `__version__`, `/health`).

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