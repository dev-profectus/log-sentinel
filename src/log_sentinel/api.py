"""FastAPI REST interface for log-sentinel Mini-SIEM."""

from __future__ import annotations

import asyncio
import os
import threading
from collections import Counter
from collections.abc import Awaitable, Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Annotated, Any, Literal

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field, field_validator

from log_sentinel import __version__
from log_sentinel.detector import DetectionThresholds, detect_alerts, validate_allowlist
from log_sentinel.limits import AnalyzeGuard, valid_api_key
from log_sentinel.models import Alert
from log_sentinel.ollama_client import OllamaError, summarize_alerts
from log_sentinel.parsers import parse_lines
from log_sentinel.state import EventWindow

DEFAULT_OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
DEFAULT_OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")

app = FastAPI(
    title="log-sentinel Mini-SIEM API",
    version=__version__,
    description="Deterministic log analysis (SSH, UFW, Caddy, AdGuard) with optional Ollama AI.",
)

# Analyses echo log content (IPs, user names, URIs): never cache them, never sniff or frame.
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Resource-Policy": "same-origin",
}


# Added before the headers below, so that its refusals carry them too.
app.add_middleware(AnalyzeGuard)


@app.middleware("http")
async def _security_headers(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


# Analyses keep a processor busy. In threads of their own, they leave the server's to the rest.
_ANALYSES = ThreadPoolExecutor(max_workers=2, thread_name_prefix="analysis")


@app.exception_handler(RequestValidationError)
async def _invalid_request(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """Say what is wrong without sending the logs back, as the default answer does."""
    errors = [
        {
            "type": error["type"],
            "loc": error["loc"],
            "msg": str(error["msg"]).encode("utf-8", "replace").decode("utf-8")[:300],
        }
        for error in exc.errors()
    ]
    return JSONResponse({"detail": errors}, status_code=422)


_METRICS_LOCK = threading.Lock()
_METRICS: dict[str, Any] = {
    "requests_total": 0,
    "events_parsed_total": 0,
    "alerts_triggered_total": 0,
    "ai_triage_calls_total": 0,
    "alerts_by_rule": Counter(),
}

RULES_CATALOG: list[dict[str, str]] = [
    {
        "rule_id": "LS001",
        "severity": "HIGH",
        "source": "ssh",
        "mitre_technique": "T1110 (Brute Force)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS002",
        "severity": "CRITICAL",
        "source": "ssh",
        "mitre_technique": "T1078 (Valid Accounts)",
        "nis2_reference": "NIS2 Art. 23 (24h Early Warning)",
    },
    {
        "rule_id": "LS003",
        "severity": "MEDIUM",
        "source": "ufw",
        "mitre_technique": "T1046 (Network Service Discovery)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS004",
        "severity": "MEDIUM",
        "source": "caddy",
        "mitre_technique": "T1595 (Active Scanning)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS005",
        "severity": "HIGH",
        "source": "adguard",
        "mitre_technique": "T1071.004 (DNS)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS006",
        "severity": "HIGH",
        "source": "ssh",
        "mitre_technique": "T1548.003 (Sudo and Sudo Caching)",
        "nis2_reference": "NIS2 Art. 21(2)(i)",
    },
    {
        "rule_id": "LS007",
        "severity": "HIGH",
        "source": "caddy",
        "mitre_technique": "T1595.003 (Active Scanning: Wordlist Scanning)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS008",
        "severity": "HIGH",
        "source": "adguard",
        "mitre_technique": "T1071.004 (Application Layer Protocol: DNS)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS009",
        "severity": "HIGH",
        "source": "caddy",
        "mitre_technique": "T1190 (Exploit Public-Facing Application)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS010",
        "severity": "MEDIUM",
        "source": "caddy",
        "mitre_technique": "T1499 (Endpoint Denial of Service)",
        "nis2_reference": "NIS2 Art. 21(2)(c)",
    },
    {
        "rule_id": "LS011",
        "severity": "HIGH",
        "source": "ssh",
        "mitre_technique": "T1110.003 (Password Spraying)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS012",
        "severity": "MEDIUM",
        "source": "caddy",
        "mitre_technique": "T1595.003 (Active Scanning: Wordlist Scanning)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS013",
        "severity": "CRITICAL",
        "source": "caddy",
        "mitre_technique": "T1552.001 (Unsecured Credentials: Credentials In Files)",
        "nis2_reference": "NIS2 Art. 23",
    },
    {
        "rule_id": "LS014",
        "severity": "HIGH",
        "source": "ssh",
        "mitre_technique": "T1078.003 (Valid Accounts: Local Accounts)",
        "nis2_reference": "NIS2 Art. 21(2)(i)",
    },
    {
        "rule_id": "LS015",
        "severity": "HIGH",
        "source": "caddy",
        "mitre_technique": "T1552.005 (Unsecured Credentials: Cloud Instance Metadata API)",
        "nis2_reference": "NIS2 Art. 21(2)(b)",
    },
    {
        "rule_id": "LS016",
        "severity": "HIGH",
        "source": "caddy",
        "mitre_technique": "T1110 (Brute Force)",
        "nis2_reference": "NIS2 Art. 21(2)(i)",
    },
]

# Every catalogued rule is exposed from the start, so scrapers see a 0 before the first alert.
_METRICS["alerts_by_rule"].update({rule["rule_id"]: 0 for rule in RULES_CATALOG})


class AnalyzeRequest(BaseModel):
    """Payload accepted by POST /analyze."""

    source: Literal["auto", "ssh", "ufw", "caddy", "combined", "adguard"] = "auto"
    logs: str = Field(..., min_length=1, max_length=500_000)
    use_ai: bool = False
    ollama_model: str | None = Field(default=None, max_length=64)
    allowlist: list[str] = Field(default_factory=list, max_length=256)
    window_seconds: int | None = Field(default=None, ge=1, le=86_400)

    @field_validator("allowlist")
    @classmethod
    def _validate_allowlist_cidrs(cls, values: list[str]) -> list[str]:
        return validate_allowlist(values)


def _check_api_key(provided: str | None) -> None:
    """Enforce X-API-Key when LOG_SENTINEL_API_KEY is configured."""
    # Compared as bytes: compare_digest() rejects a str with non-ASCII characters (TypeError,
    # a 500). Starlette decodes headers as latin-1.
    if not valid_api_key(provided.encode("latin-1", "replace") if provided else b""):
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key.")


def _resolve_ollama_model(requested: str | None) -> str:
    default_model = os.getenv("OLLAMA_MODEL", DEFAULT_OLLAMA_MODEL).strip() or DEFAULT_OLLAMA_MODEL
    if not requested:
        return default_model
    raw_allowed = os.getenv("LOG_SENTINEL_ALLOWED_MODELS", "").strip()
    allowed = {m.strip() for m in raw_allowed.split(",") if m.strip()} or {default_model}
    if requested not in allowed:
        raise HTTPException(status_code=400, detail="Requested ollama_model is not allowed.")
    return requested


@app.get("/health")
async def health() -> dict[str, str]:
    """Liveness endpoint for container healthchecks and Uptime Kuma."""
    return {"status": "ok", "version": __version__}


@app.get("/rules")
def list_rules() -> dict[str, Any]:
    """Return active deterministic detection rules mapped to MITRE ATT&CK and EU NIS2."""
    return {"version": __version__, "rules_count": len(RULES_CATALOG), "rules": RULES_CATALOG}


@app.get("/metrics")
def metrics() -> dict[str, Any]:
    """Lightweight runtime counters for observability dashboards."""
    with _METRICS_LOCK:
        return {
            "version": __version__,
            "requests_total": _METRICS["requests_total"],
            "events_parsed_total": _METRICS["events_parsed_total"],
            "alerts_triggered_total": _METRICS["alerts_triggered_total"],
            "ai_triage_calls_total": _METRICS["ai_triage_calls_total"],
            "alerts_by_rule": dict(_METRICS["alerts_by_rule"]),
        }


@app.get("/metrics/prometheus", response_class=PlainTextResponse)
def prometheus_metrics() -> PlainTextResponse:
    """Expose Mini-SIEM counters in Prometheus plaintext exposition format."""
    with _METRICS_LOCK:
        req_total = _METRICS["requests_total"]
        ev_total = _METRICS["events_parsed_total"]
        al_total = _METRICS["alerts_triggered_total"]
        ai_total = _METRICS["ai_triage_calls_total"]
        by_rule = sorted(_METRICS["alerts_by_rule"].items())

    lines = [
        "# HELP log_sentinel_requests_total Total /analyze API requests processed.",
        "# TYPE log_sentinel_requests_total counter",
        f"log_sentinel_requests_total {req_total}",
        "# HELP log_sentinel_events_parsed_total Total log events parsed.",
        "# TYPE log_sentinel_events_parsed_total counter",
        f"log_sentinel_events_parsed_total {ev_total}",
        "# HELP log_sentinel_alerts_triggered_total Total security alerts triggered.",
        "# TYPE log_sentinel_alerts_triggered_total counter",
        f"log_sentinel_alerts_triggered_total {al_total}",
        "# HELP log_sentinel_ai_triage_calls_total Total Ollama AI triage requests.",
        "# TYPE log_sentinel_ai_triage_calls_total counter",
        f"log_sentinel_ai_triage_calls_total {ai_total}",
        "# HELP log_sentinel_alerts_by_rule_total Alerts triggered grouped by rule_id.",
        "# TYPE log_sentinel_alerts_by_rule_total counter",
    ]
    for rule_id, count in by_rule:
        lines.append(f'log_sentinel_alerts_by_rule_total{{rule="{rule_id}"}} {count}')
    lines.append("")
    return PlainTextResponse(
        "\n".join(lines),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


def _event_window() -> EventWindow | None:
    """The in-memory window, when LOG_SENTINEL_STATE_WINDOW_SECONDS asks for one."""
    raw = os.getenv("LOG_SENTINEL_STATE_WINDOW_SECONDS", "").strip()
    # A wrong value stops the server: silently staying stateless would hide slow attacks.
    return EventWindow(int(raw)) if raw else None


# Shared by every request of this process; with several workers, each has its own.
_WINDOW = _event_window()
_WINDOW_LOCK = threading.Lock()


def _analyze_logs(req: AnalyzeRequest) -> tuple[int, list[Alert]]:
    """Parse the batch and run the rules; return how many events it had, and the alerts."""
    thresholds = DetectionThresholds(
        window_seconds=req.window_seconds,
        allowlist=tuple(req.allowlist),
    )
    # Not splitlines(): it also splits at characters that a client can put inside a line.
    events = parse_lines(req.logs.split("\n"), source=req.source)
    if _WINDOW is None:
        return len(events), detect_alerts(events, thresholds=thresholds)
    with _WINDOW_LOCK:
        return len(events), _WINDOW.analyze(events, thresholds)


@app.post("/analyze")
async def analyze(
    req: AnalyzeRequest,
    x_api_key: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Parse raw logs, run deterministic rules LS001-LS016, and optionally triage via Ollama."""
    _check_api_key(x_api_key)
    loop = asyncio.get_running_loop()
    events_parsed, alerts = await loop.run_in_executor(_ANALYSES, _analyze_logs, req)

    with _METRICS_LOCK:
        _METRICS["requests_total"] += 1
        _METRICS["events_parsed_total"] += events_parsed
        _METRICS["alerts_triggered_total"] += len(alerts)
        for alert in alerts:
            _METRICS["alerts_by_rule"][alert.rule_id] += 1

    response: dict[str, Any] = {
        "source": req.source,
        "events_parsed": events_parsed,
        "alerts_count": len(alerts),
        "alerts": [a.to_dict() for a in alerts],
    }

    if req.use_ai and alerts:
        target_url = os.getenv("OLLAMA_URL", DEFAULT_OLLAMA_URL)
        target_model = _resolve_ollama_model(req.ollama_model)
        with _METRICS_LOCK:
            _METRICS["ai_triage_calls_total"] += 1
        try:
            response["ai_summary"] = await run_in_threadpool(
                summarize_alerts,
                alerts,
                ollama_url=target_url,
                model=target_model,
            )
        except OllamaError as exc:
            raise HTTPException(status_code=502, detail="Local Ollama triage unavailable.") from exc

    return response
