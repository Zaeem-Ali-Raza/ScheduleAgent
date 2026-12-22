"""PKCE verifier must survive a serverless instance change.

Regression: verifier was kept only in a per-process dict, so on Vercel the
callback (different instance) had no verifier and Google returned
"(invalid_grant) Missing code verifier" for every account.
"""
import hashlib
import uuid
from base64 import urlsafe_b64encode
from types import SimpleNamespace as NS
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from app import auth_router
from app.main import app

BASE = "http://localhost:8000"


def test_verifier_round_trips_via_cookie_without_server_memory(monkeypatch):
    email = f"pkce_{uuid.uuid4().hex[:10]}@example.com"
    client = TestClient(app, base_url=BASE, follow_redirects=False)

    resp = client.get("/auth/login")
    assert resp.status_code in (302, 307)
    qs = parse_qs(urlparse(resp.headers["location"]).query)
    state = qs["state"][0]
    challenge = qs["code_challenge"][0]

    # Simulate the callback landing on a fresh serverless instance:
    # all in-memory state is gone, only the browser cookie survives.
    auth_router._PENDING_CODE_VERIFIERS.clear()

    captured = {}
    creds = NS(token="dummy-access", refresh_token="dummy-refresh",
               expiry=None, scopes=["openid", "email"])

    def fake_get_flow(state=None, code_verifier=None):
        captured["code_verifier"] = code_verifier
        return NS(code_verifier=code_verifier, credentials=creds,
                  fetch_token=lambda authorization_response: None)

    monkeypatch.setattr(auth_router, "get_oauth_flow", fake_get_flow)
    monkeypatch.setattr(
        auth_router.httpx, "get",
        lambda *a, **k: NS(status_code=200, json=lambda: {
            "id": f"g-{email}", "email": email, "name": "PKCE",
            "verified_email": True}),
    )

    resp = client.get(f"/auth/callback?code=dummy&state={state}")
    assert resp.status_code == 303
    assert resp.headers["location"] == "/dashboard"

    verifier = captured["code_verifier"]
    assert verifier, "callback received no code_verifier"
    expected = urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()
    ).decode().rstrip("=")
    assert challenge == expected


def test_missing_verifier_gives_friendly_retry_not_raw_error(monkeypatch):
    client = TestClient(app, base_url=BASE, follow_redirects=False)
    resp = client.get("/auth/login")
    state = parse_qs(urlparse(resp.headers["location"]).query)["state"][0]

    # Wipe both stores but keep the session cookie (state still matches).
    auth_router._PENDING_CODE_VERIFIERS.clear()
    monkeypatch.setattr(
        auth_router, "_pop_code_verifier", lambda request, state: None)

    resp = client.get(f"/auth/callback?code=dummy&state={state}")
    assert resp.status_code in (302, 307)
    location = resp.headers["location"]
    assert "invalid_grant" not in location
    assert "try%20again" in location or "try+again" in location
