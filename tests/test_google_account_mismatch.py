"""Account/Gmail mismatch: warning, scan/sync block, google_email stored."""
import uuid
from types import SimpleNamespace as NS
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient

from agent.actions import CalendarActionService
from agent.agent import run_agent_cycle
from app import auth_router
from app.auth import google_account_mismatch
from app.database import SessionLocal
from app.main import app
from app.models import ExtractedEvent, OAuthToken, User, UserSettings

BASE = "http://localhost:8000"


def _user(db, google_email):
    email = f"acct_{uuid.uuid4().hex[:10]}@example.com"
    user = User(email=email, name="Acct", email_verified=True)
    db.add(user)
    db.flush()
    db.add(UserSettings(user_id=user.id))
    db.add(OAuthToken(user_id=user.id, encrypted_refresh_token="enc:dummy",
                      google_email=google_email))
    db.commit()
    db.refresh(user)
    return user


def test_mismatch_match_and_legacy():
    db = SessionLocal()
    try:
        bad = _user(db, "other@gmail.com")
        msg = google_account_mismatch(bad, db)
        assert msg and "other@gmail.com" in msg and bad.email in msg

        good = _user(db, None)
        good.token.google_email = good.email.upper()
        db.commit()
        assert google_account_mismatch(good, db) is None

        legacy = _user(db, None)
        assert google_account_mismatch(legacy, db) is None  # allowed, hint only
    finally:
        db.close()


def test_mismatch_blocks_scan_and_calendar_sync():
    db = SessionLocal()
    try:
        user = _user(db, "other@gmail.com")
        result = run_agent_cycle(user.id, db)
        assert result["status"] == "google_account_mismatch"
        assert result["processed_emails"] == 0 and result["new_events"] == 0

        ev = ExtractedEvent(user_id=user.id, title="Quiz", event_type="quiz",
                            date="2027-01-10", start_time="10:00",
                            end_time="11:00", status="approved")
        db.add(ev)
        db.commit()
        assert CalendarActionService(user, db).sync_event_to_google_calendar(ev) is None
        db.refresh(ev)
        assert ev.status == "approved"  # never marked added to wrong calendar
    finally:
        db.close()


def test_dashboard_shows_mismatch_warning():
    from app.page_router import templates

    user = NS(name="Zaeem", email="me@example.com", avatar_url=None,
              settings=NS(timezone="Asia/Karachi"))
    request = NS(session={"user_id": 1, "user_name": "Zaeem",
                          "user_email": "me@example.com"},
                 url=NS(path="/dashboard"))
    html = templates.get_template("dashboard.html").render(
        user=user, request=request, active_page="dashboard",
        pending_count=0, conflicts_count=0, upcoming_count=0,
        deadlines=[], today_alerts=[], last_scan_time="Never",
        google_connected=True, google_email="other@gmail.com",
        google_mismatch="Connected Gmail (other@gmail.com) does not match "
                        "your account (me@example.com).",
        next_event=None, csrf_token="x",
    )
    assert "Gmail mismatch: other@gmail.com" in html
    assert "Wrong Google account connected" in html
    assert "Sign in with Google using me@example.com" in html


def test_login_url_asks_account_selection():
    client = TestClient(app, base_url=BASE, follow_redirects=False)
    resp = client.get("/auth/login")
    assert resp.status_code in (302, 307)
    qs = parse_qs(urlparse(resp.headers["location"]).query)
    assert "select_account" in qs.get("prompt", [""])[0]


def test_callback_stores_google_email(monkeypatch):
    email = f"cb_{uuid.uuid4().hex[:10]}@example.com"
    creds = NS(token="dummy-access", refresh_token="dummy-refresh",
               expiry=None, scopes=["openid", "email"])
    fake_flow = NS(code_verifier="verifier", credentials=creds,
                   fetch_token=lambda authorization_response: None)
    monkeypatch.setattr(auth_router, "get_oauth_flow",
                        lambda state=None, code_verifier=None: fake_flow)
    monkeypatch.setattr(
        auth_router.httpx, "get",
        lambda *a, **k: NS(status_code=200, json=lambda: {
            "id": f"g-{email}", "email": email, "name": "CB",
            "verified_email": True}),
    )
    client = TestClient(app, base_url=BASE, follow_redirects=False)
    # Establish session state through the real login route first.
    monkeypatch.undo()
    resp = client.get("/auth/login")
    state = parse_qs(urlparse(resp.headers["location"]).query)["state"][0]
    monkeypatch.setattr(auth_router, "get_oauth_flow",
                        lambda state=None, code_verifier=None: fake_flow)
    monkeypatch.setattr(
        auth_router.httpx, "get",
        lambda *a, **k: NS(status_code=200, json=lambda: {
            "id": f"g-{email}", "email": email, "name": "CB",
            "verified_email": True}),
    )
    resp = client.get(f"/auth/callback?code=dummy&state={state}")
    assert resp.status_code == 303

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        assert user is not None
        token = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()
        assert token is not None and token.google_email == email
    finally:
        db.close()
