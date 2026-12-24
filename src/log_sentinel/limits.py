"""Checks made on POST /analyze before any of its body is read."""

from __future__ import annotations

import hmac
import os

from fastapi import HTTPException
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

# The largest accepted batch takes 3 MB when every character has to be escaped in JSON.
MAX_BODY_BYTES = 4 * 1024 * 1024
# Requests being read, waiting or running. Each one may hold a few times its body in memory.
MAX_IN_FLIGHT = 10


def valid_api_key(received: bytes) -> bool:
    """True when LOG_SENTINEL_API_KEY is not configured or matches, in constant time."""
    expected = os.getenv("LOG_SENTINEL_API_KEY", "").strip().encode("utf-8")
    return not expected or (bool(received) and hmac.compare_digest(received, expected))


class AnalyzeGuard:
    """Refuse a request without the key, too large, or over the queue, before reading it."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app
        self.in_flight = 0

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope["path"].rstrip("/").endswith("/analyze"):
            await self.app(scope, receive, send)
            return
        headers = dict(scope["headers"])
        declared = headers.get(b"content-length", b"")
        refusal: JSONResponse | None = None
        if not valid_api_key(headers.get(b"x-api-key", b"")):
            refusal = JSONResponse({"detail": "Invalid or missing X-API-Key."}, 401)
        elif declared.isdigit() and int(declared[:20]) > MAX_BODY_BYTES:
            refusal = JSONResponse({"detail": "Request body too large."}, 413)
        elif self.in_flight >= MAX_IN_FLIGHT:
            refusal = JSONResponse({"detail": "Too many analyses."}, 503, {"Retry-After": "5"})
        if refusal is not None:
            await refusal(scope, receive, send)
            return

        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > MAX_BODY_BYTES:
                raise HTTPException(413, "Request body too large.")
            return message

        self.in_flight += 1
        try:
            await self.app(scope, counted, send)
        finally:
            self.in_flight -= 1
