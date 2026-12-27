# Security audit, 2026-12-24

Internal red-team review of the parsers, the detection rules, the API and the reports, starting from version 1.6.0. It looked for ways
to hide an attack from the rules, to forge events, to exhaust the service, and to inject content into the reports.

**Versions up to and including 1.6.0 are affected by the findings below.** All of them are fixed in 1.6.1, each
with a test that fails without the fix (`tests/test_security_audit.py`).

| Id | Severity | Finding | Fix |
| :- | :------: | :------ | :-- |
| S1 | P1 | A client could hide its own web request from every rule | The whole line and the whole URI are read |
| S2 | P2 | Text inside one log line passed for an event of another program | Only the program that wrote the line is believed |
| S3 | P2 | Failed logins folded by syslog counted as none | Each repetition counts |
| S4 | P2 | The API read any body before checking the key, and heavy analyses stopped it | Checks come first, and analyses are bounded |
| S5 | P3 | One broken line made the API fail and lost the batch | The line is read without the broken value |
| S6 | P3 | The Markdown report turned text from the logs into links | URLs are shown as plain text |
| S7 | P3 | The sudo failures of two users looked like the same alert | The alert names the user |

## Findings

### S1 · P1 · A client could hide its own web request from every rule
- **Where:** `src/log_sentinel/parsers.py`, `src/log_sentinel/api.py`, `src/log_sentinel/detector.py`.
- **Effect:** a request that would raise a critical alert raised none when the client made its log line very long, added one special
  character to a header, or padded the path. The line was skipped or split, or the rules saw only the beginning of the URI.
- **Fix:** a line ends only at a line feed, web log lines are read up to 2 MiB, and the rules check the whole URI. What is shown in an
  alert is still short. A test keeps the cost linear in the size of the line.

### S2 · P2 · Text inside one log line passed for an event of another program
- **Where:** `src/log_sentinel/parsers.py`.
- **Effect:** a client could put a copy of an SSH or firewall log line in a header or in a user name, and raise an alert about an
  address of its choice. The alert suggests blocking that address.
- **Fix:** a line that starts as JSON is never read as text, and SSH, `sudo` and firewall events count only when the tag right after
  the time and the host names the program that writes them.

### S3 · P2 · Failed logins folded by syslog counted as none
- **Where:** `src/log_sentinel/parsers.py`.
- **Effect:** `rsyslog` can write identical messages as `message repeated N times`. Those lines were not recognised, so a brute-force
  attack could stay under every threshold.
- **Fix:** the line counts N times, up to 1000, with a limit for the whole batch.

### S4 · P2 · The API read any body before checking the key, and heavy analyses stopped it
- **Where:** `src/log_sentinel/api.py`, `src/log_sentinel/limits.py` (new), `src/log_sentinel/detector.py`.
- **Effect:** without the key, a 60 MB body took 330 MB of memory, more than a small container has. A dozen heavy analyses at once made
  `/health` take over 6 s, enough for the container to be restarted. LS002 compared every login with every failure.
- **Fix:** the key and the size (4 MiB) are checked before the body is read. Two analyses run at a time, ten requests may wait, and the
  next ones get `503` with `Retry-After`. `/health` does not depend on them, and LS002 uses a binary search.

### S5 · P3 · One broken line made the API fail and lost the batch
- **Where:** `src/log_sentinel/parsers.py`, `src/log_sentinel/api.py`.
- **Effect:** an absurdly large time or half of a surrogate pair ended in a 500, without a result for the other lines. Caddy and
  AdGuard Home do not write such values.
- **Fix:** the line is read without its time, or with the character removed. Answers to invalid requests no longer repeat the input.

### S6 · P3 · The Markdown report turned text from the logs into links
- **Where:** `src/log_sentinel/cli.py`.
- **Effect:** GitHub links bare URLs, so a request path or a user name chosen by an attacker became a link in the incident ticket.
- **Fix:** they are escaped and read the same.

### S7 · P3 · The sudo failures of two users looked like the same alert
- **Where:** `src/log_sentinel/detector.py`.
- **Effect:** LS006 has no address, so a tool that groups or silences alerts by rule and address treated a second user as a repetition.
- **Fix:** the alert carries the user in `resource`, which is also part of the SARIF fingerprint.

## Checked, without findings

- Regular expressions: no input made any of them take more than linear time.
- The HTML and SARIF reports, the API key comparison and the prompt sent to the local model.

## Known limits

- Unless a window is asked for (`--state`, `LOG_SENTINEL_STATE_WINDOW_SECONDS`), counts start again with every batch. An attacker slower than the window, or with very many sources to push events out of it, is still not reported.
- IPv6 clients are counted by `/64` (since 1.8.0): one that holds a larger prefix can still look like many clients, and different people inside one `/64` count as one.
- `/rules`, `/metrics` and `/health` need no key. They hold no addresses, user names or log lines.
