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

A second review on 2026-12-29 covered what 1.8.0 added: the state file, the window in the API and the IPv6 `/64` grouping. **Version 1.8.0
is affected by S8 to S13**, and S8 to S12 only when a window is asked for. All of them are fixed in 1.8.1,
each with a test that fails without the fix.

| Id | Severity | Finding | Fix |
| :- | :------: | :------ | :-- |
| S8 | P1 | A web client could make the state file unreadable, which stopped every later run | What is kept is bounded by its written size |
| S9 | P2 | A full window made every batch take seconds | Only the past that matters to the batch is judged |
| S10 | P2 | Alerts were lost when the report could not be written | The state is saved last |
| S11 | P3 | An event dated far ahead was remembered for ever | It is judged, not remembered |
| S12 | P3 | A huge number in the state file ended in a crash | Clean error, exit code 2 |
| S13 | P3 | An IPv4 client counted twice when logged as `::ffff:` | The mapped address is the IPv4 one |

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

### S8 · P1 · A web client could make the state file unreadable
- **Where:** `src/log_sentinel/state.py`.
- **Effect:** the window kept up to 2048 characters of each path, but a character outside ASCII takes 6 or 12 bytes in the file. A few
  thousand failed requests with long paths, from some 15 addresses or one IPv6 range, made a file over the 64 MiB that `load` accepts. From then on every
  run ended with exit code 2 and no report until someone deleted the file. In the API the same requests took about three times the memory.
- **Fix:** a remembered path is cut by the size it takes when written and in memory, and `save` keeps the newest events that fit the limit.

### S9 · P2 · A full window made every batch take seconds
- **Where:** `src/log_sentinel/state.py`.
- **Effect:** each batch judged all the remembered events again. With 20 000 long paths, a batch of one line took 2 to 9 s, and the API
  handles its batches one at a time.
- **Fix:** only the past of the sources, users and hosts that appear in the batch is judged. The alerts are the same.

### S10 · P2 · Alerts were lost when the report could not be written
- **Where:** `src/log_sentinel/cli.py`.
- **Effect:** the events were saved as seen before the report was written. If writing failed, the next run took those lines for old ones and
  reported nothing.
- **Fix:** the state is saved after the report. If saving fails, the same alerts are reported again.

### S11 · P3 · An event dated far ahead was remembered for ever
- **Where:** `src/log_sentinel/state.py`.
- **Effect:** events from a machine with a wrong date never left the window and took the place of others.
- **Fix:** beyond one day ahead they are judged with their batch and not kept. Local time read as UTC stays within that day.

### S12 · P3 · A huge number in the state file ended in a crash
- **Where:** `src/log_sentinel/state.py`.
- **Effect:** a time with hundreds of digits gave a traceback and exit code 1, which means "alerts found".
- **Fix:** it is a damaged state file like any other: a message and exit code 2.

### S13 · P3 · An IPv4 client counted twice when logged as `::ffff:`
- **Where:** `src/log_sentinel/detector.py`.
- **Effect:** a service listening on IPv6 logs IPv4 clients as `::ffff:192.0.2.1`. Together with a service that logs the plain address, one
  client had twice the attempts below every threshold, and an allowlist with its IPv4 network did not apply to it.
- **Fix:** both are the same client for the counting and for the allowlist.

## Checked, without findings

- Regular expressions: no input made any of them take more than linear time.
- State files that are empty, cut, of another type, nested too deeply or a symbolic link: refused and left as they were.
- The HTML and SARIF reports, the API key comparison and the prompt sent to the local model.

## Known limits

- Unless a window is asked for (`--state`, `LOG_SENTINEL_STATE_WINDOW_SECONDS`), counts start again with every batch. An attacker slower than the window, or with very many sources to push events out of it, is still not reported.
- IPv6 clients are counted by `/64` (since 1.8.0): one that holds a larger prefix can still look like many clients, and different people inside one `/64` count as one.
- `/rules`, `/metrics` and `/health` need no key. They hold no addresses, user names or log lines.
