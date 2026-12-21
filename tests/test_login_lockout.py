"""Per-account login lockout + CSP img-src tests.

Dummy data only; no real account, email or secret is used.
"""
import re
import uuid
from datetime import datetime, timedelta
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

from app import config
from app.database import SessionLocal
from app.main import app
from app.models import LoginLockout, SecurityAuditLog
from app.security import (
    login_lockout_remaining_seconds, rate_limiter, record_failed_login,
    reset_login_lockout, _login_email_hash,
)

BASE = "http://localhost:8000"
PASSWORD = "correct-horse-9"


def make_client():
    return TestClient(app, base_url=BASE, follow_redirects=False)


def csrf_from(html):
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m, "csrf meta tag missing"
    return m.group(1)


def unique_email(prefix="lock"):
    return f"{prefix}_{uuid.uuid4().hex[:10]}@example.com"


@pytest.fixture(autouse=True)
def fresh_rate_limiter():
    rate_limiter._buckets.clear()
    yield
    rate_limiter._buckets.clear()


def register(email):
    client = make_client()
    csrf = csrf_from(client.get("/").text)
    resp = client.post("/auth/register", data={
        "name": "Lock Test", "email": email, "password": PASSWORD,
        "csrf_token": csrf})
    assert resp.status_code == 303
    return client


def login(email, password):
    client = make_client()
    csrf = csrf_from(client.get("/").text)
    return client.post("/auth/password-login", data={
        "email": email, "password": password, "csrf_token": csrf})


def error_of(resp):
    loc = resp.headers.get("location", "")
    return unquote(loc.split("error=", 1)[1]) if "error=" in loc else loc


def lockout_row(email):
    db = SessionLocal()
    try:
        return db.query(LoginLockout).filter(
            LoginLockout.email_hash == _login_email_hash(email)).first()
    finally:
        db.close()


def fail_n(email, n):
    last = None
    for _ in range(n):
        last = login(email, "wrong-password")
        assert last.status_code == 303
    return last


def test_lockout_after_threshold_blocks_even_correct_password():
    email = unique_email()
    register(email)
    fail_n(email, config.LOGIN_MAX_FAILED_ATTEMPTS)
    # The threshold failure itself still gets the generic message...
    resp = login(email, PASSWORD)
    assert resp.status_code == 303
    assert resp.headers["location"] != "/dashboard"
    assert "Too many failed sign-in attempts" in error_of(resp)
    row = lockout_row(email)
    assert row is not None and row.failed_count >= config.LOGIN_MAX_FAILED_ATTEMPTS
    assert row.locked_until and row.locked_until > datetime.utcnow()


def test_below_threshold_correct_password_still_works_and_resets():
    email = unique_email()
    register(email)
    fail_n(email, config.LOGIN_MAX_FAILED_ATTEMPTS - 1)
    resp = login(email, PASSWORD)
    assert resp.headers["location"] == "/dashboard"
    # Counter cleared by the successful login.
    assert lockout_row(email) is None
    # And a fresh run of failures starts from zero, not from the old count.
    fail_n(email, config.LOGIN_MAX_FAILED_ATTEMPTS - 1)
    assert login(email, PASSWORD).headers["location"] == "/dashboard"


def test_unknown_email_locks_identically_no_enumeration():
    real = unique_email("real")
    register(real)
    ghost = unique_email("ghost")  # never registered
    real_last = fail_n(real, config.LOGIN_MAX_FAILED_ATTEMPTS)
    ghost_last = fail_n(ghost, config.LOGIN_MAX_FAILED_ATTEMPTS)
    # Identical generic failure response for real and unknown addresses.
    assert error_of(real_last) == error_of(ghost_last) == "Invalid email or password."
    # Identical lockout response on the next attempt for both.
    real_locked = login(real, PASSWORD)
    ghost_locked = login(ghost, PASSWORD)
    assert "Too many failed sign-in attempts" in error_of(real_locked)
    assert error_of(real_locked) == error_of(ghost_locked)


def test_lockout_expires_and_login_works_again():
    email = unique_email()
    register(email)
    fail_n(email, config.LOGIN_MAX_FAILED_ATTEMPTS)
    assert "Too many" in error_of(login(email, PASSWORD))
    # Simulate the lock window passing.
    db = SessionLocal()
    try:
        row = db.query(LoginLockout).filter(
            LoginLockout.email_hash == _login_email_hash(email)).first()
        row.locked_until = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()
    assert login(email, PASSWORD).headers["location"] == "/dashboard"
    assert lockout_row(email) is None


def test_lockout_writes_audit_entries():
    email = unique_email("audit")
    register(email)
    fail_n(email, config.LOGIN_MAX_FAILED_ATTEMPTS)
    login(email, PASSWORD)  # locked attempt
    db = SessionLocal()
    try:
        types = [r.event_type for r in db.query(SecurityAuditLog)
                 .filter(SecurityAuditLog.event_type.in_(
                     ["auth_account_locked", "auth_login_locked"]))
                 .order_by(SecurityAuditLog.id.desc()).limit(10).all()]
    finally:
        db.close()
    assert "auth_account_locked" in types
    assert "auth_login_locked" in types


def test_exponential_backoff_and_cap_unit():
    email = unique_email("unit")
    now = datetime(2026, 12, 21, 12, 0, 0)
    db = SessionLocal()
    try:
        reset_login_lockout(db, email)
        db.commit()
        for i in range(config.LOGIN_MAX_FAILED_ATTEMPTS - 1):
            locked, secs = record_failed_login(db, email, now=now)
            assert not locked and secs == 0
        locked, secs = record_failed_login(db, email, now=now)
        assert locked and secs == config.LOGIN_LOCKOUT_MINUTES * 60
        assert login_lockout_remaining_seconds(db, email, now=now) > 0
        # Next failure after expiry doubles, and eventually caps.
        later = now + timedelta(minutes=config.LOGIN_LOCKOUT_MINUTES + 1)
        locked, secs = record_failed_login(db, email, now=later)
        assert locked and secs == min(config.LOGIN_LOCKOUT_MINUTES * 2,
                                      config.LOGIN_LOCKOUT_MAX_MINUTES) * 60
        for _ in range(10):
            locked, secs = record_failed_login(db, email, now=later)
        assert secs == config.LOGIN_LOCKOUT_MAX_MINUTES * 60
        reset_login_lockout(db, email)
        db.commit()
        assert login_lockout_remaining_seconds(db, email, now=now) == 0
    finally:
        db.close()


def test_csp_img_src_narrowed_to_avatar_hosts():
    resp = make_client().get("/")
    csp = resp.headers.get("content-security-policy", "")
    assert "img-src 'self' data: https://ui-avatars.com " \
           "https://*.googleusercontent.com" in csp
    assert "img-src 'self' data: https:;" not in csp
    # The rest of the hardened directives are untouched.
    for directive in ("object-src 'none'", "base-uri 'self'",
                      "form-action 'self'", "frame-ancestors 'none'"):
        assert directive in csp
