"""Optional on-demand local Ollama client for incident triage and mitigation summaries."""

from __future__ import annotations

import http.client
import json
from urllib.parse import urlparse

from log_sentinel.models import Alert


class OllamaError(RuntimeError):
    """Raised when the local Ollama endpoint cannot be reached or returns an error."""


def build_triage_prompt(alerts: list[Alert]) -> str:
    """Build a concise security triage prompt from deterministic alerts."""
    lines = [
        "You are a SOC analyst. Summarize these alerts concisely in bullet points,",
        "rank immediate containment steps, and reference the MITRE/NIS2 mappings:",
        "",
    ]
    for a in alerts[:10]:
        lines.append(
            f"- [{a.severity.value}] {a.rule_id} ({a.source}) src={a.src_ip}: "
            f"{a.title} ({a.detail}) | {a.mitre_technique} | {a.nis2_reference}"
        )
    return "\n".join(lines)


def summarize_alerts(
    alerts: list[Alert],
    ollama_url: str = "http://127.0.0.1:11434",
    model: str = "llama3.2:3b",
    timeout: int = 30,
) -> str:
    """Request an on-demand triage summary from a local Ollama server."""
    if not alerts:
        return "No security alerts require triage."

    parsed = urlparse(ollama_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise OllamaError(f"Invalid Ollama URL: {ollama_url}")

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn_cls = (
        http.client.HTTPSConnection
        if parsed.scheme == "https"
        else http.client.HTTPConnection
    )
    payload = json.dumps(
        {
            "model": model,
            "prompt": build_triage_prompt(alerts),
            "stream": False,
        }
    ).encode("utf-8")

    conn = conn_cls(parsed.hostname, port, timeout=timeout)
    try:
        conn.request(
            "POST",
            "/api/generate",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        if resp.status != 200:
            raise OllamaError(f"Ollama returned HTTP {resp.status}: {body[:200]}")
        data = json.loads(body)
        return str(data.get("response", "")).strip()
    except (OSError, json.JSONDecodeError, http.client.HTTPException) as exc:
        raise OllamaError(f"Failed to query Ollama at {ollama_url}: {exc}") from exc
    finally:
        conn.close()
