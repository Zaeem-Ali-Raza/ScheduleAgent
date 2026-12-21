"""Regression tests for the two Low findings from complete-testing-report.md:

1. OTP / verification codes were not masked by mask_sensitive_text.
2. Stored-XSS payloads in event text fields were saved (and returned by
   the API) raw; pages escaped them, but defence-in-depth says sanitize
   on save. Plain text must be stored (no HTML entities), so template
   escaping does not double-escape and benign titles survive unchanged.
"""
import re
from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import config
from app.database import Base
from app.main import app
from app.models import ExtractedEvent, User, UserSettings
from app.security import (
    export_encrypted_backup,
    import_encrypted_backup,
    mask_sensitive_text,
    sanitize_event_text,
)

BASE = "http://localhost:8000"


# ---------------------------------------------------------------------------
# Fix 1: OTP / verification-code masking
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("text,secret", [
    ("Your verification code is 482913. It expires in 10 minutes.", "482913"),
    ("OTP: 123456", "123456"),
    ("security code 1234", "1234"),
    ("G-123456 is your Google verification code", "123456"),
    ("482913 is your verification code", "482913"),
    ("Your code is 998877", "998877"),
    ("code: 4321", "4321"),
    ("one-time password: AB12CD", "AB12CD"),
    ("PIN is 1234", "1234"),
    ("Your verification code for your account is 112233", "112233"),
    ("OTP 123 456", "123 456"),
])
def test_otp_codes_are_masked_in_code_context(text, secret):
    masked = mask_sensitive_text(text)
    assert secret not in masked
    assert "[REDACTED]" in masked


@pytest.mark.parametrize("text", [
    "Quiz on 22 Dec 2026 at 11:00 AM in Room 305",
    "Meeting 2026-12-23 17:00, call 0300 1234567",
    "course code is 1234, postal code is 54000",
    "Room 1234, year 2026, fee 50000",
    "verification code sent to 03001234567",
    "security code policy updated in 2026",
    "Assignment due 03/01/2027",
    "onset = 5, online = true",
])
def test_ordinary_numbers_are_not_masked(text):
    assert mask_sensitive_text(text) == text


# ---------------------------------------------------------------------------
# Fix 2: sanitize_event_text unit behaviour
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("payload", [
    "<script>alert(1)</script>Quiz",
    "Quiz <script>alert(1)</script>",
    "<img src=x onerror=alert(1)>Lab",
    "<svg onload=alert(1)>x</svg>Meeting",
    "onerror=alert(1)",
    "Meeting onerror = 'alert(1)' notes",
    "<a href='javascript:steal()'>Click</a> now",
    "&lt;script&gt;alert(1)&lt;/script&gt;Hi",
])
def test_dangerous_markup_is_stripped(payload):
    cleaned = sanitize_event_text(payload, fallback="Untitled event")
    lowered = cleaned.lower()
    assert "<script" not in lowered
    assert "<img" not in lowered
    assert "<svg" not in lowered
    assert "onerror" not in lowered
    assert "onload" not in lowered
    assert "javascript:" not in lowered


@pytest.mark.parametrize("title", [
    "Quiz <Chapter 3>",
    "A & B meeting",
    "x < b > y and a < 3",
    "Room <305>",
    "List<int> and vector<string>",
    "OS Quiz 22 Dec 11 AM Room 305",
])
def test_benign_titles_pass_through_unchanged(title):
    cleaned = sanitize_event_text(title)
    assert cleaned == title
    # No HTML entities are stored, so render-time escaping cannot
    # double-escape these titles.
    assert "&lt;" not in cleaned
    assert "&amp;" not in cleaned


def test_sanitize_event_text_empty_and_fallback():
    assert sanitize_event_text(None) is None
    assert sanitize_event_text("") == ""
    assert sanitize_event_text("<script>alert(1)</script>",
                               fallback="Untitled event") == "Untitled event"


# ---------------------------------------------------------------------------
# Fix 2: every save path (manual create/edit, extraction, backup import)
# ---------------------------------------------------------------------------
def _logged_in_client(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    client = TestClient(app, base_url=BASE, follow_redirects=False)
    resp = client.get("/auth/demo-login")
    assert resp.status_code == 303, resp.text
    dash = client.get("/dashboard")
    assert dash.status_code == 200, dash.text
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', dash.text)
    assert m, "csrf meta tag missing"
    return client, {"X-CSRF-Token": m.group(1)}


def _get_event(client, event_id):
    resp = client.get("/api/events")
    assert resp.status_code == 200, resp.text
    return next(ev for ev in resp.json() if ev["id"] == event_id)


def test_manual_create_and_edit_sanitize_event_fields(monkeypatch):
    client, headers = _logged_in_client(monkeypatch)
    created = []
    try:
        resp = client.post("/api/events", headers=headers, json={
            "title": "<script>alert(1)</script>LowFix Quiz",
            "date": "2026-12-28",
            "start_time": "11:00",
            "course": "<img src=x onerror=alert(1)>CS",
            "location": "Room 305 <svg onload=alert(1)>",
            "description": "Notes onerror=alert(1) bring CNIC",
        })
        assert resp.status_code == 200, resp.text
        event_id = resp.json()["event_id"]
        created.append(event_id)

        ev = _get_event(client, event_id)
        for field in ("title", "course", "location", "description"):
            lowered = (ev[field] or "").lower()
            assert "<script" not in lowered, (field, ev[field])
            assert "onerror" not in lowered, (field, ev[field])
            assert "onload" not in lowered, (field, ev[field])
        assert ev["title"] == "LowFix Quiz"

        # Edit path sanitizes too.
        resp = client.put(f"/api/events/{event_id}", headers=headers, json={
            "title": "<script>alert(2)</script>LowFix Edited",
            "location": "<img src=x onerror=alert(2)>Lab",
        })
        assert resp.status_code == 200, resp.text
        ev = _get_event(client, event_id)
        assert ev["title"] == "LowFix Edited"
        assert "onerror" not in (ev["location"] or "").lower()

        # A title that is only a payload is rejected, not stored raw.
        resp = client.post("/api/events", headers=headers, json={
            "title": "<script>alert(3)</script>",
            "date": "2026-12-28",
        })
        assert resp.status_code == 400, resp.text

        # Benign title survives byte-for-byte (no entity encoding).
        resp = client.post("/api/events", headers=headers, json={
            "title": "Quiz <Chapter 3> A & B",
            "date": "2026-12-29",
            "start_time": "11:00",
        })
        assert resp.status_code == 200, resp.text
        benign_id = resp.json()["event_id"]
        created.append(benign_id)
        assert _get_event(client, benign_id)["title"] == "Quiz <Chapter 3> A & B"
    finally:
        for eid in created:
            client.delete(f"/api/events/{eid}", headers=headers)


def test_extraction_candidate_is_sanitized():
    from agent.extractor import ExtractedEventCandidate, _finalize_candidate

    cand = ExtractedEventCandidate(
        title="<script>alert(1)</script>Extracted Quiz",
        event_type="quiz",
        course="<img src=x onerror=alert(1)>CS",
        date="2026-12-28",
        start_time="11:00",
        end_time="12:00",
        location="Room 305",
        description="Bring notes onerror=alert(1)",
        source_email_id="msg-lowfix",
        source_attachment=None,
    )
    final = _finalize_candidate(cand, datetime(2026, 12, 21, 13, 0))
    assert final is not None
    assert final.title == "Extracted Quiz"
    assert "onerror" not in (final.course or "").lower()
    assert "onerror" not in (final.description or "").lower()


def test_backup_import_sanitizes_event_fields():
    engine = create_engine("sqlite:///:memory:",
                           connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    db = sessionmaker(bind=engine)()

    source = User(email="lowfix-src@test.local", name="Source")
    db.add(source)
    db.flush()
    db.add(UserSettings(user_id=source.id, encryption_key_epoch=1))
    # Simulate a pre-fix / hand-crafted backup carrying a raw payload.
    db.add(ExtractedEvent(
        user_id=source.id,
        title="<script>alert(1)</script>Restored Quiz",
        event_type="quiz",
        course="CS",
        date="2026-12-28",
        start_time="11:00",
        location="<img src=x onerror=alert(1)>Lab",
        description="Notes onerror=alert(1)",
        status="pending",
        dedupe_hash="lowfix-dedupe",
    ))
    db.commit()
    backup = export_encrypted_backup(db, source, "StrongPass!123")

    target = User(email="lowfix-dst@test.local", name="Target")
    db.add(target)
    db.flush()
    db.add(UserSettings(user_id=target.id, encryption_key_epoch=1,
                        encrypt_pii_at_rest=False))
    db.commit()

    assert import_encrypted_backup(db, target, backup, "StrongPass!123") == 1
    ev = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == target.id).one()
    assert ev.title == "Restored Quiz"
    assert "onerror" not in (ev.location or "").lower()
    assert "onerror" not in (ev.description or "").lower()
