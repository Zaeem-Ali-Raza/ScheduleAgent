"""Security Dashboard, Phishing/File Checker, CSV export, Login Activity.

Dummy data only; no real account, email or secret is used.
"""
import hashlib
import re
import uuid

import pytest
from fastapi.testclient import TestClient

from app.database import SessionLocal
from app.main import app
from app.models import SecurityAuditLog, SecurityIncident, User
from app.security import (
    build_security_report_csv, check_file_security, check_text_security,
    login_activity, mask_ip_address, rate_limiter, security_dashboard_stats,
)

BASE = "http://localhost:8000"
PASSWORD = "correct-horse-9"


@pytest.fixture(autouse=True)
def fresh_rate_limiter():
    rate_limiter._buckets.clear()
    yield
    rate_limiter._buckets.clear()


def make_client():
    return TestClient(app, base_url=BASE, follow_redirects=False)


def csrf_from(html):
    m = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    assert m, "csrf meta tag missing"
    return m.group(1)


def register(prefix="secfeat"):
    email = f"{prefix}_{uuid.uuid4().hex[:10]}@example.com"
    client = make_client()
    csrf = csrf_from(client.get("/").text)
    resp = client.post("/auth/register", data={
        "name": "Sec Feat", "email": email, "password": PASSWORD,
        "csrf_token": csrf})
    assert resp.status_code == 303
    # CSRF token rotates on login; read the fresh one from a page.
    csrf = csrf_from(client.get("/security-view").text)
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        return client, csrf, user.id, email
    finally:
        db.close()


def add_incident(user_id, threat, action="blocked", risk=80, source="email",
                 indicators=None):
    db = SessionLocal()
    try:
        db.add(SecurityIncident(
            user_id=user_id, source_type=source, source_ref="test",
            threat_type=threat, severity="high", risk_score=risk,
            indicators_json=__import__("json").dumps(indicators or ["test"]),
            action_taken=action))
        db.commit()
    finally:
        db.close()


# --- 1. Security Dashboard -------------------------------------------------

def test_dashboard_counts_are_scoped_to_user():
    _, _, uid_a, _ = register("dash_a")
    _, _, uid_b, _ = register("dash_b")
    add_incident(uid_a, "phishing", risk=100)
    add_incident(uid_a, "phishing", risk=80)
    add_incident(uid_a, "spam_or_irrelevant", action="rejected", risk=15)
    add_incident(uid_a, "verification_code", action="rejected", risk=10)
    add_incident(uid_a, "dangerous_extension", source="upload", risk=90)
    add_incident(uid_b, "phishing", risk=100)  # other user: must not count
    db = SessionLocal()
    try:
        stats = security_dashboard_stats(db, uid_a)
    finally:
        db.close()
    assert stats["phishing_blocked"] == 2
    assert stats["spam_rejected"] == 1
    assert stats["otp_rejected"] == 1
    assert stats["malicious_files_blocked"] == 1
    assert stats["total_blocked"] == 5
    assert stats["highest_risk"] == 100
    assert stats["average_risk"] == round((100 + 80 + 15 + 10 + 90) / 5)
    assert max(b["percent"] for b in stats["bars"]) == 100


def test_dashboard_empty_state_and_page_render():
    client, _, uid, _ = register("dash_empty")
    db = SessionLocal()
    try:
        stats = security_dashboard_stats(db, uid)
    finally:
        db.close()
    assert stats["total_incidents"] == 0
    assert stats["highest_risk"] == 0 and stats["average_risk"] == 0
    assert all(b["percent"] == 0 for b in stats["bars"])
    page = client.get("/security-view")
    assert page.status_code == 200
    assert "Security Dashboard" in page.text
    assert "Login Activity" in page.text
    assert "/api/security/report.csv" in page.text


# --- 2. Phishing / File Checker --------------------------------------------

def test_checker_text_verdicts_unit():
    phish = check_text_security(
        "URGENT: Your account has been suspended. Verify your password "
        "immediately at http://192.168.1.99/login.exe")
    assert phish["verdict"] == "Blocked" and phish["risk_score"] >= 65
    safe = check_text_security(
        "Reminder: Computer Networks quiz tomorrow at 11:40 AM in Room CS-11.")
    assert safe["verdict"] == "Safe" and safe["risk_score"] < 25
    otp = check_text_security("Your verification code is 482913. Do not share it.")
    assert "482913" not in otp["masked_preview"]
    assert "[REDACTED]" in otp["masked_preview"]


def test_checker_file_verdicts_unit():
    exe = check_file_security("datesheet.pdf.exe", b"MZ\x90\x00fake")
    assert exe["verdict"] == "Blocked"
    assert exe["sha256"] == hashlib.sha256(b"MZ\x90\x00fake").hexdigest()
    pdf = check_file_security("notice.pdf", b"%PDF-1.4\nhello")
    assert pdf["verdict"] == "Safe" and pdf["detected_type"] == "application/pdf"
    spoofed = check_file_security("photo.png", b"not a png at all")
    assert spoofed["verdict"] == "Blocked"


def test_checker_endpoints_auth_csrf_and_no_storage():
    client, csrf, uid, _ = register("checker")
    # Unauthenticated: API 401, page redirects to sign-in.
    anon = make_client()
    assert anon.post("/api/security/checker/text",
                     json={"text": "hi"}).status_code in (401, 403)
    assert anon.get("/security-checker").status_code in (302, 303, 307)
    # Authenticated phishing text -> Blocked, content not stored anywhere.
    secret_text = "Verify your password immediately, code is 991122"
    resp = client.post("/api/security/checker/text", json={"text": secret_text},
                       headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 200
    assert resp.json()["verdict"] in ("Blocked", "Suspicious")
    assert "991122" not in resp.text
    # .exe upload -> Blocked with hash, no event/incident created from it.
    resp = client.post(
        "/api/security/checker/file",
        files={"file": ("evil.exe", b"MZ\x90\x00fake", "application/octet-stream")},
        headers={"X-CSRF-Token": csrf})
    assert resp.status_code == 200
    body = resp.json()
    assert body["verdict"] == "Blocked" and len(body["sha256"]) == 64
    page = client.get("/security-checker")
    assert page.status_code == 200 and "Phishing" in page.text
    db = SessionLocal()
    try:
        audits = db.query(SecurityAuditLog).filter(
            SecurityAuditLog.user_id == uid,
            SecurityAuditLog.event_type == "threat_checker_used").all()
        assert len(audits) == 2
        assert all("991122" not in (a.details_json or "") for a in audits)
        assert db.query(SecurityIncident).filter(
            SecurityIncident.user_id == uid).count() == 0
    finally:
        db.close()


# --- 3. CSV export + Login Activity ----------------------------------------

def test_csv_export_masking_formula_safety_and_scoping():
    client, _, uid_a, _ = register("csv_a")
    _, _, uid_b, _ = register("csv_b")
    add_incident(uid_a, "verification_code", action="rejected", risk=10,
                 indicators=["Your verification code is 482913", "=cmd|' /C calc'!A0"])
    add_incident(uid_b, "phishing", risk=100, indicators=["other user row"])
    db = SessionLocal()
    try:
        csv_text = build_security_report_csv(db, uid_a)
    finally:
        db.close()
    assert csv_text.startswith("date_utc,threat_type,source,risk_score")
    assert "482913" not in csv_text and "[REDACTED]" in csv_text
    assert "'=cmd" in csv_text  # formula injection neutralised
    assert "other user row" not in csv_text
    resp = client.get("/api/security/report.csv")
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    assert "attachment" in resp.headers["content-disposition"]
    assert make_client().get("/api/security/report.csv").status_code == 401


def test_login_activity_recorded_and_ip_masked():
    client, _, uid, email = register("activity")
    # One failed attempt against the real account.
    anon = make_client()
    csrf = csrf_from(anon.get("/").text)
    anon.post("/auth/password-login", data={
        "email": email, "password": "wrong-password", "csrf_token": csrf})
    db = SessionLocal()
    try:
        activity = login_activity(db, uid)
    finally:
        db.close()
    labels = [a["label"] for a in activity]
    assert "Successful login" in labels
    assert "Failed login attempt" in labels
    assert all(a["ip_masked"] for a in activity)
    assert mask_ip_address("203.0.113.7") == "203.0.*.*"
    page = client.get("/security-view")
    assert "Failed login attempt" in page.text
