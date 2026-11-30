# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

Please report security issues privately via **GitHub Security Advisories** (`Security -> Advisories -> Report a vulnerability`).

- **Container posture:** `log-sentinel` runs strictly non-root (`UID 10001`), read-only rootfs compatible, with zero outbound calls unless local Ollama triage (`use_ai: true`) is explicitly requested.