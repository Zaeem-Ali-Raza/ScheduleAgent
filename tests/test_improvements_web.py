"""Web/security/deployment improvement tests (guest gate, validation,
push allowlist, health, reminders, TOTP/session hardening, XSS).

Uses TestClient with dummy config from conftest.py - no real Gmail /
Calendar / Gemini / push calls.
"""
import base64
import re
from datetime import datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import config
from app.main import app

BASE = "http://localhost:8000"


def make_client():
    return TestClient(app, base_url=BASE, follow_redirects=False)


def csrf_from(html):
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m, "csrf meta tag missing"
    return m.group(1)


def logged_in_client(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    client = make_client()
    resp = client.get("/auth/demo-login")
    assert resp.status_code == 303, resp.text
    dash = client.get("/dashboard")
    assert dash.status_code == 200, dash.text
    return client, csrf_from(dash.text)


# ---------------------------------------------------------------------------
# M5: guest gate
# ---------------------------------------------------------------------------
def test_guest_login_blocked_when_demo_mode_off(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", False)
    client = make_client()
    resp = client.get("/auth/demo-login")
    assert resp.status_code == 403
    assert "disabled" in resp.json()["detail"].lower()

    landing = client.get("/")
    assert landing.status_code == 200
    assert "Try Guest Preview" not in landing.text
    assert "/auth/demo-login" not in landing.text


def test_guest_login_allowed_when_demo_mode_on(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    client = make_client()
    landing = client.get("/")
    assert landing.status_code == 200
    assert "Try Guest Preview" in landing.text

    resp = client.get("/auth/demo-login")
    assert resp.status_code == 303
    assert resp.headers["location"] == "/dashboard"


# ---------------------------------------------------------------------------
# Health (M8)
# ---------------------------------------------------------------------------
def test_health_reports_ocr_and_database_type():
    client = make_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert isinstance(data["tesseract_available"], bool)
    assert data["database"] in ("sqlite", "postgres")
    assert data["database_type"] == data["database"]
    # Never leak the database URL / credentials.
    assert "://" not in str(data["database"])


# ---------------------------------------------------------------------------
# B-04: event + settings validation
# ---------------------------------------------------------------------------
def test_create_event_validation_400(monkeypatch):
    client, csrf = logged_in_client(monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    bad_payloads = [
        {"title": "Bad date", "date": "2026-13-40", "start_time": "11:00"},
        {"title": "Bad date fmt", "date": "28/12/2026", "start_time": "11:00"},
        {"title": "Bad time", "date": "2026-12-28", "start_time": "25:99"},
        {"title": "End before start", "date": "2026-12-28", "start_time": "16:00", "end_time": "14:00"},
        {"title": "End equals start", "date": "2026-12-28", "start_time": "11:00", "end_time": "11:00"},
        {"title": "", "date": "2026-12-28", "start_time": "11:00"},
    ]
    for payload in bad_payloads:
        resp = client.post("/api/events", headers=headers, json=payload)
        assert resp.status_code == 400, (payload, resp.text)

    ok = client.post(
        "/api/events", headers=headers,
        json={"title": "Valid Quiz", "date": "2026-12-28", "start_time": "11:00", "end_time": "12:00"},
    )
    assert ok.status_code == 200, ok.text
    event_id = ok.json()["event_id"]

    # PUT with end <= start (merged) is rejected and changes nothing.
    bad_put = client.put(
        f"/api/events/{event_id}", headers=headers, json={"end_time": "10:00"}
    )
    assert bad_put.status_code == 400, bad_put.text
    bad_date_put = client.put(
        f"/api/events/{event_id}", headers=headers, json={"date": "2026-02-30"}
    )
    assert bad_date_put.status_code == 400, bad_date_put.text

    ok_put = client.put(
        f"/api/events/{event_id}", headers=headers, json={"end_time": "12:30"}
    )
    assert ok_put.status_code == 200, ok_put.text

    # All-day event (no times) is valid.
    all_day = client.post(
        "/api/events", headers=headers,
        json={"title": "All Day Deadline", "date": "2026-12-30"},
    )
    assert all_day.status_code == 200, all_day.text

    for eid in (event_id, all_day.json()["event_id"]):
        client.delete(f"/api/events/{eid}", headers=headers)


def test_settings_validation_400(monkeypatch):
    client, csrf = logged_in_client(monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    bad_payloads = [
        {"timezone": "Not/AZone"},
        {"reminder_minutes_1": -1},
        {"reminder_minutes_2": 40321},
        {"auto_add_threshold": 1.5},
        {"auto_add_threshold": -0.1},
        {"work_start_hour": 24},
        {"work_end_hour": -1},
        {"work_start_hour": 20, "work_end_hour": 8},
        {"work_start_hour": 9, "work_end_hour": 9},
        {"scan_interval_minutes": 0},
        {"scan_interval_minutes": 100000},
    ]
    for payload in bad_payloads:
        resp = client.post("/api/settings", headers=headers, json=payload)
        assert resp.status_code == 400, (payload, resp.text)

    ok = client.post(
        "/api/settings", headers=headers,
        json={
            "timezone": "Asia/Karachi",
            "reminder_minutes_1": 1440,
            "reminder_minutes_2": 0,  # 0 = off, must be accepted
            "auto_add_threshold": 0.85,
            "work_start_hour": 8,
            "work_end_hour": 20,
            "scan_interval_minutes": 10,
        },
    )
    assert ok.status_code == 200, ok.text
    # Restore defaults for other tests sharing the demo account.
    client.post(
        "/api/settings", headers=headers,
        json={"reminder_minutes_1": 1440, "reminder_minutes_2": 60},
    )


# ---------------------------------------------------------------------------
# M12: push endpoint allowlist
# ---------------------------------------------------------------------------
def test_push_subscribe_allowlist(monkeypatch):
    client, csrf = logged_in_client(monkeypatch)
    headers = {"X-CSRF-Token": csrf}
    keys = {"p256dh": "test-p256dh", "auth": "test-auth"}

    for endpoint in (
        "https://evil.example.com/push/abc",
        "http://fcm.googleapis.com/fcm/send/abc",          # https required
        "https://fcm.googleapis.com.evil.com/fcm/send/abc",
        "https://127.0.0.1/push",
        "not-a-url",
    ):
        resp = client.post(
            "/api/push/subscribe", headers=headers,
            json={"endpoint": endpoint, **keys},
        )
        assert resp.status_code == 400, (endpoint, resp.text)

    allowed = [
        "https://fcm.googleapis.com/fcm/send/test-abc",
        "https://updates.push.services.mozilla.com/wpush/v2/test-abc",
        "https://web.push.apple.com/test-abc",
        "https://wns2-bl2p.notify.windows.com/w/?token=test-abc",
    ]
    for endpoint in allowed:
        resp = client.post(
            "/api/push/subscribe", headers=headers,
            json={"endpoint": endpoint, **keys},
        )
        assert resp.status_code == 200, (endpoint, resp.text)

    # Clean up the fake subscriptions from the shared test DB.
    from app.database import SessionLocal
    from app.models import PushSubscription
    db = SessionLocal()
    try:
        db.query(PushSubscription).filter(
            PushSubscription.endpoint.in_(allowed)
        ).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def test_push_endpoint_helper():
    from app.push_service import is_allowed_push_endpoint
    assert is_allowed_push_endpoint("https://fcm.googleapis.com/fcm/send/x")
    assert is_allowed_push_endpoint("https://updates.push.services.mozilla.com/wpush/v2/x")
    assert not is_allowed_push_endpoint("https://push.services.mozilla.com.evil.com/x")
    assert not is_allowed_push_endpoint("https://user:pass@fcm.googleapis.com/x")
    assert not is_allowed_push_endpoint("https://fcm.googleapis.com:8443/x")
    assert not is_allowed_push_endpoint("")


# ---------------------------------------------------------------------------
# Scan: google_not_connected surfaced (409 + error field)
# ---------------------------------------------------------------------------
def test_scan_google_not_connected_status(monkeypatch):
    import app.api_router as api_router
    client, csrf = logged_in_client(monkeypatch)
    monkeypatch.setattr(
        api_router, "run_agent_cycle",
        lambda user_id, db: {"status": "google_not_connected", "processed_emails": 0},
    )
    resp = client.post("/api/scan", headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 409, resp.text
    data = resp.json()
    assert data["status"] == "google_not_connected"
    assert data["error"]


def test_scan_google_not_connected_exception(monkeypatch):
    perception = pytest.importorskip("agent.perception")
    if not hasattr(perception, "GoogleNotConnectedError"):
        pytest.skip("GoogleNotConnectedError not available yet")
    import app.api_router as api_router
    client, csrf = logged_in_client(monkeypatch)

    def boom(user_id, db):
        raise perception.GoogleNotConnectedError("Google account is not connected.")

    monkeypatch.setattr(api_router, "run_agent_cycle", boom)
    resp = client.post("/api/scan", headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 409, resp.text
    assert resp.json()["error"]


# ---------------------------------------------------------------------------
# M9: reminder logic (unit, injected now/db/send_fn)
# ---------------------------------------------------------------------------
def _reminder_db():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.database import Base
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine)()


def _add_user(db, email, *, push_enabled=True, rem1=1440, rem2=60):
    from app.models import User, UserSettings
    user = User(email=email, name=email)
    db.add(user)
    db.flush()
    db.add(UserSettings(
        user_id=user.id, timezone="Asia/Karachi",
        reminder_minutes_1=rem1, reminder_minutes_2=rem2,
        push_enabled=push_enabled,
    ))
    db.commit()
    db.refresh(user)
    return user


def _add_event(db, user, title, date, start, status="approved"):
    from app.models import ExtractedEvent
    ev = ExtractedEvent(
        user_id=user.id, title=title, date=date,
        start_time=start, end_time=None, status=status,
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return ev


def test_reminder_logic():
    from app import scheduler as sched
    sched._SENT_REMINDERS.clear()
    db = _reminder_db()
    now = datetime(2026, 12, 21, 9, 30)  # Monday 09:30 user-local

    user = _add_user(db, "remind@test.local")
    imminent = _add_event(db, user, "In30 approved", "2026-12-21", "10:00")
    upcoming = _add_event(db, user, "In2h approved", "2026-12-21", "11:30")
    _add_event(db, user, "In30 pending", "2026-12-21", "10:00", status="pending")
    _add_event(db, user, "Past approved", "2026-12-21", "08:00")
    all_day = _add_event(db, user, "AllDay deadline", "2026-12-21", None)
    _add_event(db, user, "Far future", "2026-12-28", "10:00")

    off_user = _add_user(db, "remind0@test.local", rem1=0, rem2=0)
    _add_event(db, off_user, "Reminder0 In30", "2026-12-21", "10:00")

    nopush_user = _add_user(db, "nopush@test.local", push_enabled=False)
    _add_event(db, nopush_user, "NoPush In30", "2026-12-21", "10:00")

    sent = []

    def fake_send(user_id, title, body, url, db):
        sent.append(title)
        return 1

    dispatched = sched.check_upcoming_event_reminders(now=now, db=db, send_fn=fake_send)
    by_id = {d["event_id"]: d["tag"] for d in dispatched}
    assert by_id == {
        imminent.id: "imminent",
        upcoming.id: "upcoming_day",
        all_day.id: "all_day",
    }, (by_id, sent)
    assert not any("pending" in s or "Reminder0" in s or "NoPush" in s for s in sent)

    # Second run: DB-backed dedupe even after the in-memory cache is lost
    # (simulates a restart).
    sched._SENT_REMINDERS.clear()
    sent.clear()
    again = sched.check_upcoming_event_reminders(now=now, db=db, send_fn=fake_send)
    assert again == []
    assert sent == []
    db.close()


def test_reminder_retry_after_failed_delivery():
    from app import scheduler as sched
    sched._SENT_REMINDERS.clear()
    db = _reminder_db()
    now = datetime(2026, 12, 21, 9, 30)
    user = _add_user(db, "retry@test.local")
    ev = _add_event(db, user, "RetryMe", "2026-12-21", "10:00")

    attempts = []

    def failing_send(user_id, title, body, url, db):
        attempts.append(title)
        return 0  # delivery failed - must NOT be marked sent

    first = sched.check_upcoming_event_reminders(now=now, db=db, send_fn=failing_send)
    assert [d["event_id"] for d in first] == [ev.id]
    assert (ev.id, "imminent") not in sched._SENT_REMINDERS

    def ok_send(user_id, title, body, url, db):
        attempts.append(title)
        return 1

    second = sched.check_upcoming_event_reminders(now=now, db=db, send_fn=ok_send)
    assert [d["event_id"] for d in second] == [ev.id]
    assert len(attempts) == 2

    third = sched.check_upcoming_event_reminders(now=now, db=db, send_fn=ok_send)
    assert third == []
    db.close()


# ---------------------------------------------------------------------------
# M11: session rotation + TOTP secret not in cookie; token encryption
# ---------------------------------------------------------------------------
def test_session_rotates_on_login(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    client = make_client()
    landing = client.get("/")
    csrf_before = csrf_from(landing.text)
    resp = client.get("/auth/demo-login")
    assert resp.status_code == 303
    dash = client.get("/dashboard")
    csrf_after = csrf_from(dash.text)
    assert csrf_after != csrf_before


def test_totp_pending_secret_not_in_session_cookie(monkeypatch):
    client, csrf = logged_in_client(monkeypatch)
    resp = client.post("/api/security/totp/setup", headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 200, resp.text
    secret = resp.json()["secret"]
    assert secret

    cookie = client.cookies.get("assistant_session")
    assert cookie
    # Starlette session cookie payload is readable base64 JSON.
    payload_b64 = cookie.split(".")[0]
    payload = base64.urlsafe_b64decode(payload_b64 + "=" * (-len(payload_b64) % 4))
    assert secret.encode() not in payload
    assert b"pending_totp_secret" not in payload
    assert b"pending_totp_id" in payload


def test_access_token_encryption_roundtrip_and_legacy():
    from app.config import encrypt_access_token, decrypt_access_token
    stored = encrypt_access_token("ya29.dummy-access-token", epoch=1)
    assert stored != "ya29.dummy-access-token"
    assert stored.startswith("enc:v1:")
    assert decrypt_access_token(stored, epoch=1) == "ya29.dummy-access-token"
    # Legacy plaintext rows still read back.
    assert decrypt_access_token("ya29.legacy-plain", epoch=1) == "ya29.legacy-plain"
    assert decrypt_access_token("", epoch=1) == ""


# ---------------------------------------------------------------------------
# M6: calendar XSS escaping present
# ---------------------------------------------------------------------------
def test_calendar_js_escapes_event_fields():
    js = (Path(__file__).resolve().parent.parent / "static/js/calendar.js").read_text()
    assert "function escapeHtml" in js
    for field in ("ev.title", "ev.location", "ev.course", "ev.description", "ev.event_type", "ev.status"):
        assert f"escapeHtml({field})" in js, field
    # No raw interpolation of the classic stored-XSS fields.
    assert "${ev.title}" not in js
    assert "${ev.location}" not in js
    assert 'title="${ev.title}"' not in js
