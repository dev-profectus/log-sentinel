"""API key check and response headers of the REST API."""

from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from log_sentinel.api import SECURITY_HEADERS, app

BODY = {"logs": "nothing to see"}


@pytest.fixture
def api_key(monkeypatch: pytest.MonkeyPatch) -> str:
    key = secrets.token_urlsafe(24)
    monkeypatch.setenv("LOG_SENTINEL_API_KEY", key)
    return key


@pytest.mark.parametrize(
    "header",
    ["caf\xe9".encode("latin-1"), "\xff\xfe".encode("latin-1"), "çã".encode()],
    ids=["latin-1", "high-bytes", "utf-8"],
)
def test_non_ascii_api_keys_are_a_401_not_a_500(api_key: str, header: bytes) -> None:
    client = TestClient(app, raise_server_exceptions=False)
    response = client.post("/analyze", json=BODY, headers={"X-API-Key": header})
    assert response.status_code == 401


def test_a_non_ascii_configured_key_still_works(monkeypatch: pytest.MonkeyPatch) -> None:
    key = "chave-" + secrets.token_hex(8) + "-ção"
    monkeypatch.setenv("LOG_SENTINEL_API_KEY", key)
    client = TestClient(app, raise_server_exceptions=False)
    ok = client.post("/analyze", json=BODY, headers={"X-API-Key": key.encode()})
    assert ok.status_code == 200
    bad = client.post("/analyze", json=BODY, headers={"X-API-Key": b"chave-errada"})
    assert bad.status_code == 401


def test_the_right_ascii_key_is_accepted(api_key: str) -> None:
    client = TestClient(app)
    assert client.post("/analyze", json=BODY, headers={"X-API-Key": api_key}).status_code == 200
    assert client.post("/analyze", json=BODY).status_code == 401


@pytest.mark.parametrize(
    ("method", "url", "body"),
    [
        ("GET", "/health", None),
        ("GET", "/rules", None),
        ("GET", "/metrics", None),
        ("GET", "/metrics/prometheus", None),
        ("GET", "/nope", None),
        ("POST", "/analyze", BODY),
        ("POST", "/analyze", {"logs": ""}),
    ],
    ids=["health", "rules", "metrics", "prometheus", "404", "analyze", "422"],
)
def test_every_response_carries_security_headers(
    monkeypatch: pytest.MonkeyPatch, method: str, url: str, body: dict | None
) -> None:
    monkeypatch.delenv("LOG_SENTINEL_API_KEY", raising=False)
    response = TestClient(app).request(method, url, json=body)
    for name, value in SECURITY_HEADERS.items():
        assert response.headers[name] == value, (url, name)


def test_unauthorized_responses_carry_them_too(api_key: str) -> None:
    response = TestClient(app).post("/analyze", json=BODY)
    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
