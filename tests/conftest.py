"""Test bootstrap: dummy config so the suite is green on a clean checkout.

This runs before any test module imports the app, so the environment set
here is what app.config reads. Everything is dummy/test-only: no real
secrets, no external API calls (OAuth login only *builds* the Google
authorization URL locally; it never contacts Google).

Existing values in the environment win (setdefault), so CI/operators can
still override DATABASE_URL etc.
"""
import json
import os
import tempfile

import pytest

# Demo/guest flows are exercised by the suite; production default is off.
os.environ.setdefault("DEMO_MODE", "true")
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-not-for-production")
# Force the offline fallback extractor; never call the real Gemini API.
os.environ.setdefault("GEMINI_API_KEY", "")
if not os.environ.get("DATABASE_URL"):
    _test_db = os.path.join(tempfile.mkdtemp(prefix="scheduleagent-tests-"), "test.db")
    os.environ["DATABASE_URL"] = f"sqlite:///{_test_db}"

# Dummy OAuth client config so /auth/login + PKCE tests work without a real
# credentials.json. The values are fake and only used to construct the
# authorization URL / Flow object locally.
DUMMY_GOOGLE_CLIENT_CONFIG = {
    "web": {
        "client_id": "dummy-test-client-id.apps.googleusercontent.com",
        "project_id": "scheduleagent-test",
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
        "client_secret": "dummy-test-client-secret",
        "redirect_uris": ["http://localhost:8000/auth/callback"],
    }
}
if not os.environ.get("GOOGLE_CREDENTIALS_JSON"):
    os.environ["GOOGLE_CREDENTIALS_JSON"] = json.dumps(DUMMY_GOOGLE_CLIENT_CONFIG)


@pytest.fixture
def dummy_oauth_client_config(monkeypatch):
    """Ensure the dummy OAuth config is active even if env was overridden."""
    monkeypatch.setenv("GOOGLE_CREDENTIALS_JSON", json.dumps(DUMMY_GOOGLE_CLIENT_CONFIG))
    try:
        from app import config
        monkeypatch.setattr(
            config, "GOOGLE_CREDENTIALS_JSON", json.dumps(DUMMY_GOOGLE_CLIENT_CONFIG)
        )
    except Exception:
        pass
    return DUMMY_GOOGLE_CLIENT_CONFIG
