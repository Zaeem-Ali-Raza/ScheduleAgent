"""Email verification, OAuth account-linking, password reset, absolute
session expiry and mailer tests.

SMTP is mocked (captured in-memory); no real email, account or secret is
used. Dummy config comes from conftest.py.
"""
import hashlib
import re
import uuid
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import config, mailer
from app.auth_router import resolve_google_signin_user
from app.database import SessionLocal
from app.main import app
from app.models import AuthToken, SecurityAuditLog, User, UserSession, UserSettings
from app.security import (
    hash_password, rate_limiter, validate_active_session, verify_password,
)

BASE = "http://localhost:8000"


def make_client():
    return TestClient(app, base_url=BASE, follow_redirects=False)


def csrf_from(html):
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m, "csrf meta tag missing"
    return m.group(1)


def unique_email(prefix="user"):
    return f"{prefix}_{uuid.uuid4().hex[:10]}@example.com"


@pytest.fixture(autouse=True)
def fresh_rate_limiter():
    """The in-memory limiter is process-wide; isolate each test from the
    /auth/ 30-per-minute bucket other tests (and this file) consume."""
    rate_limiter._buckets.clear()
    yield
    rate_limiter._buckets.clear()


@pytest.fixture
def sent_mail(monkeypatch):
    """Capture outbound mail instead of touching SMTP."""
    captured = []

    def fake_send(to_address, subject, body):
        captured.append({"to": to_address, "subject": subject, "body": body})
        return True

    monkeypatch.setattr(mailer, "send_email", fake_send)
    return captured


def token_from_mail(mail):
    m = re.search(r"token=([A-Za-z0-9_\-]+)", mail["body"])
    assert m, f"no token link in mail body: {mail['body']}"
    return m.group(1)


def register(client, email, password="secret123"):
    landing = client.get("/")
    csrf = csrf_from(landing.text)
    return client.post(
        "/auth/register",
        data={"name": "Test User", "email": email, "password": password,
              "csrf_token": csrf},
    )


def password_login(client, email, password="secret123"):
    landing = client.get("/")
    # Already-authenticated clients are redirected to /dashboard (no csrf meta
    # needed there for this helper's callers, who log out first).
    csrf = csrf_from(landing.text)
    return client.post(
        "/auth/password-login",
        data={"email": email, "password": password, "csrf_token": csrf},
    )


def get_user(email):
    db = SessionLocal()
    try:
        return db.query(User).filter(User.email == email).first()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Email verification
# ---------------------------------------------------------------------------
def test_register_sends_verification_and_token_is_hashed(sent_mail, monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_EMAIL_VERIFICATION", False)
    email = unique_email("verify")
    client = make_client()
    resp = register(client, email)
    # Enforcement off (default): straight to dashboard, nobody locked out.
    assert resp.status_code == 303
    assert resp.headers["location"] == "/dashboard"

    assert len(sent_mail) == 1
    assert sent_mail[0]["to"] == email
    raw_token = token_from_mail(sent_mail[0])

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        assert user.email_verified is False
        row = db.query(AuthToken).filter(
            AuthToken.user_id == user.id, AuthToken.purpose == "email_verify"
        ).first()
        assert row is not None
        # Only the hash is stored, never the usable raw token.
        assert row.token_hash == hashlib.sha256(raw_token.encode()).hexdigest()
        assert raw_token not in row.token_hash
        assert row.expires_at > datetime.utcnow()
    finally:
        db.close()

    # Unverified user can still log in while enforcement is off.
    client.get("/auth/logout")
    login = password_login(client, email)
    assert login.headers["location"] == "/dashboard"


def test_verification_enforcement_blocks_until_verified(sent_mail, monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_EMAIL_VERIFICATION", True)
    email = unique_email("enforced")
    client = make_client()
    resp = register(client, email)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/?info=")

    # Login is blocked before verification.
    blocked = password_login(client, email)
    assert "verify" in blocked.headers["location"].lower()

    # Open the emailed link -> verified -> login works.
    raw_token = token_from_mail(sent_mail[-1])
    verify = client.get(f"/auth/verify-email?token={raw_token}")
    assert "verified" in verify.headers["location"].lower()
    assert get_user(email).email_verified is True

    login = password_login(client, email)
    assert login.headers["location"] == "/dashboard"

    # Token is single-use.
    client.get("/auth/logout")
    reuse = client.get(f"/auth/verify-email?token={raw_token}")
    assert "error" in reuse.headers["location"]


def test_resend_verification_invalidates_old_and_is_enumeration_safe(sent_mail, monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_EMAIL_VERIFICATION", True)
    email = unique_email("resend")
    client = make_client()
    register(client, email)
    old_token = token_from_mail(sent_mail[-1])

    landing = client.get("/")
    csrf = csrf_from(landing.text)
    resp = client.post("/auth/resend-verification",
                       data={"email": email, "csrf_token": csrf})
    assert resp.status_code == 303
    new_token = token_from_mail(sent_mail[-1])
    assert new_token != old_token

    # Old link dead, new link works.
    assert "error" in client.get(f"/auth/verify-email?token={old_token}").headers["location"]
    assert "verified" in client.get(f"/auth/verify-email?token={new_token}").headers["location"]

    # Unknown email: identical-looking response, no mail sent.
    before = len(sent_mail)
    landing = client.get("/")
    csrf = csrf_from(landing.text)
    unknown = client.post("/auth/resend-verification",
                          data={"email": unique_email("ghost"), "csrf_token": csrf})
    assert unknown.status_code == 303
    assert unknown.headers["location"] == resp.headers["location"]
    assert len(sent_mail) == before


def test_resend_verification_rate_limited(sent_mail, monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_EMAIL_VERIFICATION", True)
    email = unique_email("ratelimit")
    client = make_client()
    register(client, email)  # initial verification mail (not via resend)
    sent_mail.clear()
    for _ in range(5):
        landing = client.get("/")
        csrf = csrf_from(landing.text)
        client.post("/auth/resend-verification",
                    data={"email": email, "csrf_token": csrf})
    # At most 3 resends per hour per (IP, email).
    assert len(sent_mail) == 3


def test_expired_verification_token_rejected(sent_mail, monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_EMAIL_VERIFICATION", True)
    email = unique_email("expired")
    client = make_client()
    register(client, email)
    raw_token = token_from_mail(sent_mail[-1])

    db = SessionLocal()
    try:
        row = db.query(AuthToken).filter(
            AuthToken.token_hash == hashlib.sha256(raw_token.encode()).hexdigest()
        ).first()
        row.expires_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    resp = client.get(f"/auth/verify-email?token={raw_token}")
    assert "error" in resp.headers["location"]
    assert get_user(email).email_verified is False


# ---------------------------------------------------------------------------
# Password reset
# ---------------------------------------------------------------------------
def test_password_reset_flow_revokes_sessions_and_is_single_use(sent_mail, monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_EMAIL_VERIFICATION", False)
    email = unique_email("reset")
    client = make_client()
    register(client, email)
    sent_mail.clear()

    # Enumeration-safe: unknown email gets the same response, no mail.
    client.get("/auth/logout")
    landing = client.get("/")
    csrf = csrf_from(landing.text)
    ghost = client.post("/auth/forgot-password",
                        data={"email": unique_email("ghost"), "csrf_token": csrf})
    assert ghost.status_code == 303
    assert len(sent_mail) == 0

    landing = client.get("/")
    csrf = csrf_from(landing.text)
    resp = client.post("/auth/forgot-password",
                       data={"email": email, "csrf_token": csrf})
    assert resp.headers["location"] == ghost.headers["location"]
    assert len(sent_mail) == 1
    raw_token = token_from_mail(sent_mail[-1])

    # Reset page renders for a valid token, rejects a bogus one.
    page = client.get(f"/auth/reset-password?token={raw_token}")
    assert page.status_code == 200
    assert "Set New Password" in page.text
    bad_page = client.get("/auth/reset-password?token=bogus-token")
    assert "invalid or has expired" in bad_page.text

    # An active session exists; the reset must revoke it.
    user = get_user(email)
    db = SessionLocal()
    try:
        db.add(UserSession(
            user_id=user.id, session_id=f"sid-{uuid.uuid4().hex}",
            is_active=True, created_at=datetime.utcnow(),
            last_seen_at=datetime.utcnow(),
            expires_at=datetime.utcnow() + timedelta(hours=2),
        ))
        db.commit()
    finally:
        db.close()

    csrf = csrf_from(page.text)
    done = client.post("/auth/reset-password",
                       data={"token": raw_token, "password": "newsecret456",
                             "csrf_token": csrf})
    assert done.status_code == 303
    assert "info" in done.headers["location"]

    db = SessionLocal()
    try:
        active = db.query(UserSession).filter(
            UserSession.user_id == user.id, UserSession.is_active == True  # noqa: E712
        ).count()
        assert active == 0
    finally:
        db.close()

    # Old password dead, new password works, token cannot be reused.
    old = password_login(client, email, password="secret123")
    assert "error" in old.headers["location"]
    new = password_login(client, email, password="newsecret456")
    assert new.headers["location"] == "/dashboard"
    client.get("/auth/logout")
    landing = client.get("/")
    csrf = csrf_from(landing.text)
    reuse = client.post("/auth/reset-password",
                        data={"token": raw_token, "password": "another789",
                              "csrf_token": csrf})
    assert "error" in reuse.headers["location"]


def test_expired_reset_token_rejected(sent_mail, monkeypatch):
    monkeypatch.setattr(config, "REQUIRE_EMAIL_VERIFICATION", False)
    email = unique_email("resetexp")
    client = make_client()
    register(client, email)
    client.get("/auth/logout")
    sent_mail.clear()
    landing = client.get("/")
    csrf = csrf_from(landing.text)
    client.post("/auth/forgot-password", data={"email": email, "csrf_token": csrf})
    raw_token = token_from_mail(sent_mail[-1])

    db = SessionLocal()
    try:
        row = db.query(AuthToken).filter(
            AuthToken.token_hash == hashlib.sha256(raw_token.encode()).hexdigest()
        ).first()
        row.expires_at = datetime.utcnow() - timedelta(minutes=1)
        db.commit()
    finally:
        db.close()

    landing = client.get("/")
    csrf = csrf_from(landing.text)
    resp = client.post("/auth/reset-password",
                       data={"token": raw_token, "password": "newsecret456",
                             "csrf_token": csrf})
    assert "error" in resp.headers["location"]
    assert verify_password("secret123", get_user(email).password_hash)


# ---------------------------------------------------------------------------
# OAuth account-linking
# ---------------------------------------------------------------------------
def make_password_user(email):
    db = SessionLocal()
    try:
        user = User(email=email, name="Existing User",
                    password_hash=hash_password("secret123"),
                    email_verified=False)
        db.add(user)
        db.flush()
        db.add(UserSettings(user_id=user.id))
        db.commit()
        return user.id
    finally:
        db.close()


def test_google_verified_email_links_to_password_account():
    email = unique_email("link")
    user_id = make_password_user(email)
    db = SessionLocal()
    try:
        user, action = resolve_google_signin_user(db, {
            "id": "google-sub-123", "email": email, "name": "Google Name",
            "picture": "https://example.com/p.png", "verified_email": True,
        })
        assert action == "linked"
        assert user.id == user_id  # same account, no duplicate
        assert user.google_id == "google-sub-123"
        assert user.email_verified is True
        assert user.password_hash  # password login still available
        assert db.query(User).filter(User.email == email).count() == 1
        audit = db.query(SecurityAuditLog).filter(
            SecurityAuditLog.user_id == user_id,
            SecurityAuditLog.event_type == "oauth_account_linked",
        ).first()
        assert audit is not None
    finally:
        db.close()


def test_google_unverified_email_never_links():
    email = unique_email("nolink")
    user_id = make_password_user(email)
    db = SessionLocal()
    try:
        user, action = resolve_google_signin_user(db, {
            "id": "attacker-sub", "email": email, "name": "Attacker",
            "verified_email": False,
        })
        assert user is None
        assert action == "unverified_email"
        existing = db.query(User).filter(User.id == user_id).first()
        assert existing.google_id is None
        assert existing.email_verified is False
    finally:
        db.close()


def test_google_new_user_created_verified_and_recognised_by_google_id():
    email = unique_email("google")
    db = SessionLocal()
    try:
        user, action = resolve_google_signin_user(db, {
            "id": f"sub-{uuid.uuid4().hex[:8]}", "email": email,
            "name": "New Google User", "verified_email": True,
        })
        assert action == "created"
        assert user.email_verified is True
        google_id = user.google_id

        again, action2 = resolve_google_signin_user(db, {
            "id": google_id, "email": email, "name": "New Google User",
            "verified_email": True,
        })
        assert action2 == "existing"
        assert again.id == user.id
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Absolute session expiry
# ---------------------------------------------------------------------------
def make_session_user(created_at, last_seen_at=None, expires_at=None):
    db = SessionLocal()
    try:
        user = User(email=unique_email("session"), name="Session User",
                    password_hash=hash_password("secret123"))
        db.add(user)
        db.flush()
        db.add(UserSettings(user_id=user.id, session_timeout_minutes=120))
        sid = f"sid-{uuid.uuid4().hex}"
        db.add(UserSession(
            user_id=user.id, session_id=sid, is_active=True,
            created_at=created_at,
            last_seen_at=last_seen_at or created_at,
            expires_at=expires_at or (datetime.utcnow() + timedelta(hours=2)),
        ))
        db.commit()
        return user.id, sid
    finally:
        db.close()


def fake_request(session):
    return SimpleNamespace(
        session=session, headers={}, cookies={},
        client=SimpleNamespace(host="127.0.0.1"),
    )


def test_absolute_session_expiry_despite_activity(monkeypatch):
    monkeypatch.setattr(config, "SESSION_ABSOLUTE_MAX_DAYS", 7)
    # Logged in 8 days ago, active minutes ago, idle window still open.
    user_id, sid = make_session_user(
        created_at=datetime.utcnow() - timedelta(days=8),
        last_seen_at=datetime.utcnow() - timedelta(minutes=5),
    )
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        assert validate_active_session(db, user, fake_request({"sid": sid})) is False
        rec = db.query(UserSession).filter(UserSession.session_id == sid).first()
        assert rec.is_active is False
    finally:
        db.close()


def test_idle_extension_never_passes_absolute_deadline(monkeypatch):
    monkeypatch.setattr(config, "SESSION_ABSOLUTE_MAX_DAYS", 7)
    created = datetime.utcnow() - timedelta(days=6, hours=23)
    user_id, sid = make_session_user(created_at=created)
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        assert validate_active_session(db, user, fake_request({"sid": sid})) is True
        rec = db.query(UserSession).filter(UserSession.session_id == sid).first()
        assert rec.expires_at <= created + timedelta(days=7) + timedelta(seconds=5)
    finally:
        db.close()


def test_legacy_cookie_absolute_expiry(monkeypatch):
    monkeypatch.setattr(config, "SESSION_ABSOLUTE_MAX_DAYS", 7)
    user_id, _sid = make_session_user(created_at=datetime.utcnow())
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        old_anchor = int((datetime.utcnow() - timedelta(days=9)).timestamp())
        assert validate_active_session(
            db, user, fake_request({"auth_created_at": old_anchor})) is False
        # Pre-upgrade cookie without anchor is grandfathered, clock starts now.
        session = {}
        assert validate_active_session(db, user, fake_request(session)) is True
        assert "auth_created_at" in session
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Mailer + CSP
# ---------------------------------------------------------------------------
def test_mailer_skips_without_smtp_config(monkeypatch):
    monkeypatch.setattr(config, "SMTP_HOST", "")
    assert mailer.send_email("someone@example.com", "Hi", "body") is False


def test_mailer_uses_smtp_starttls_and_login(monkeypatch):
    calls = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            calls["host"], calls["port"] = host, port

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self):
            calls["starttls"] = True

        def login(self, user, password):
            calls["login"] = (user, password)

        def send_message(self, msg):
            calls["msg"] = msg

    monkeypatch.setattr(config, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(config, "SMTP_PORT", 587)
    monkeypatch.setattr(config, "SMTP_USER", "mailer@example.com")
    monkeypatch.setattr(config, "SMTP_PASS", "dummy-pass")
    monkeypatch.setattr(config, "SMTP_FROM", "no-reply@example.com")
    monkeypatch.setattr(config, "SMTP_USE_TLS", True)
    monkeypatch.setattr(config, "SMTP_USE_SSL", False)
    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSMTP)

    assert mailer.send_email("user@example.com", "Subject", "Hello") is True
    assert calls["host"] == "smtp.example.com" and calls["port"] == 587
    assert calls["starttls"] is True
    assert calls["login"] == ("mailer@example.com", "dummy-pass")
    assert calls["msg"]["To"] == "user@example.com"
    assert calls["msg"]["From"] == "no-reply@example.com"


def test_csp_hardening_directives_present():
    client = make_client()
    resp = client.get("/health")
    csp = resp.headers.get("content-security-policy", "")
    assert "object-src 'none'" in csp
    assert "base-uri 'self'" in csp
    assert "form-action 'self'" in csp
    assert "frame-ancestors 'none'" in csp
