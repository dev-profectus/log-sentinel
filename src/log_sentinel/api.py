"""FastAPI REST interface for log-sentinel Mini-SIEM."""

from __future__ import annotations

import os
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from log_sentinel import __version__
from log_sentinel.detector import detect_alerts
from log_sentinel.ollama_client import OllamaError, summarize_alerts
from log_sentinel.parsers import parse_lines

DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
DEFAULT_OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")

app = FastAPI(
    title="log-sentinel Mini-SIEM API",
    version=__version__,
    description="Deterministic log analysis (SSH, UFW, Caddy, AdGuard) with optional Ollama AI.",
)


class AnalyzeRequest(BaseModel):
    """Payload accepted by POST /analyze."""

    source: Literal["auto", "ssh", "ufw", "caddy", "adguard"] = "auto"
    logs: str = Field(..., min_length=1, max_length=500_000)
    use_ai: bool = False
    ollama_url: str | None = None
    ollama_model: str | None = None


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness endpoint for container healthchecks and Uptime Kuma."""
    return {"status": "ok", "version": __version__}


@app.post("/analyze")
def analyze(req: AnalyzeRequest) -> dict[str, Any]:
    """Parse raw logs, run deterministic rules LS001-LS005, and optionally triage via Ollama."""
    events = parse_lines(req.logs.splitlines(), source=req.source)
    alerts = detect_alerts(events)
    response: dict[str, Any] = {
        "source": req.source,
        "events_parsed": len(events),
        "alerts_count": len(alerts),
        "alerts": [a.to_dict() for a in alerts],
    }

    if req.use_ai and alerts:
        target_url = req.ollama_url or DEFAULT_OLLAMA_URL
        target_model = req.ollama_model or DEFAULT_OLLAMA_MODEL
        try:
            response["ai_summary"] = summarize_alerts(
                alerts,
                ollama_url=target_url,
                model=target_model,
            )
        except OllamaError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

    return response
