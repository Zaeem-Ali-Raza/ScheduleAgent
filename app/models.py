import json
from datetime import datetime
from sqlalchemy import (
    Column, Integer, String, Float, Boolean, Text, DateTime, ForeignKey, Index
)
from sqlalchemy.orm import relationship
from app.database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    name = Column(String(255), nullable=True)
    avatar_url = Column(String(512), nullable=True)
    password_hash = Column(String(255), nullable=True)
    # Google account subject id ("sub"/"id" from userinfo) once linked.
    google_id = Column(String(255), nullable=True, index=True)
    email_verified = Column(Boolean, default=False)
    email_verified_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    token = relationship("OAuthToken", back_populates="user", uselist=False, cascade="all, delete-orphan")
    settings = relationship("UserSettings", back_populates="user", uselist=False, cascade="all, delete-orphan")
    emails = relationship("ProcessedEmail", back_populates="user", cascade="all, delete-orphan")
    events = relationship("ExtractedEvent", back_populates="user", cascade="all, delete-orphan")
    push_subscriptions = relationship("PushSubscription", back_populates="user", cascade="all, delete-orphan")
    agent_logs = relationship("AgentLog", back_populates="user", cascade="all, delete-orphan")
    security_logs = relationship("SecurityAuditLog", back_populates="user", cascade="all, delete-orphan")
    security_incidents = relationship("SecurityIncident", back_populates="user", cascade="all, delete-orphan")
    sessions = relationship("UserSession", back_populates="user", cascade="all, delete-orphan")
    auth_tokens = relationship("AuthToken", back_populates="user", cascade="all, delete-orphan")


class AuthToken(Base):
    """Single-use, expiring account tokens (email verification, password reset).

    Only the SHA-256 hash of the raw token is stored, so a database leak does
    not hand out usable verification/reset links.
    """
    __tablename__ = "auth_tokens"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    purpose = Column(String(32), nullable=False, index=True)  # 'email_verify' | 'password_reset'
    token_hash = Column(String(64), unique=True, nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="auth_tokens")


class LoginLockout(Base):
    """Per-email failed-password lockout state.

    Keyed by SHA-256 of the normalised email and created for unknown
    addresses too, so lockout behaviour cannot be used to enumerate which
    emails have accounts. No raw email is stored here.
    """
    __tablename__ = "login_lockouts"

    id = Column(Integer, primary_key=True, index=True)
    email_hash = Column(String(64), unique=True, nullable=False, index=True)
    failed_count = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime, nullable=True)
    last_failed_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class OAuthToken(Base):
    __tablename__ = "oauth_tokens"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    encrypted_refresh_token = Column(Text, nullable=True)
    access_token = Column(Text, nullable=True)
    token_expiry = Column(DateTime, nullable=True)
    scope = Column(Text, nullable=True)
    # Email of the connected Google account (from OAuth userinfo). Used to
    # detect account/Gmail mismatch; NULL for legacy tokens.
    google_email = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = relationship("User", back_populates="token")


class UserSettings(Base):
    __tablename__ = "settings"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False)
    
    scan_interval_minutes = Column(Integer, default=10)
    auto_add_enabled = Column(Boolean, default=False)
    auto_add_threshold = Column(Float, default=0.85)
    
    # Comma-separated or JSON list of keywords
    keywords = Column(Text, default=json.dumps([
        "exam", "datesheet", "timetable", "assignment", "deadline", "due",
        "quiz", "viva", "submission", "meeting", "notice", "class rescheduled",
        "midterm", "final", "presentation", "lab", "project"
    ]))
    
    # Comma-separated or JSON list of trusted senders / domains
    trusted_senders = Column(Text, default=json.dumps([
        "edu.pk", "university.edu", "faculty.edu", "notifications@classroom.google.com"
    ]))
    
    timezone = Column(String(64), default="Asia/Karachi")
    reminder_minutes_1 = Column(Integer, default=1440)  # 24 hours
    reminder_minutes_2 = Column(Integer, default=60)    # 1 hour
    
    work_start_hour = Column(Integer, default=8)   # 08:00
    work_end_hour = Column(Integer, default=20)     # 20:00
    
    push_enabled = Column(Boolean, default=False)
    last_history_id = Column(String(128), nullable=True)

    # Information Security preferences & secrets
    pin_hash = Column(String(255), nullable=True)
    totp_secret_enc = Column(Text, nullable=True)
    totp_enabled = Column(Boolean, default=False)
    encrypt_pii_at_rest = Column(Boolean, default=True)
    strict_prompt_guard = Column(Boolean, default=True)
    session_timeout_minutes = Column(Integer, default=120)
    encryption_key_epoch = Column(Integer, default=1)

    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = relationship("User", back_populates="settings")


class ProcessedEmail(Base):
    __tablename__ = "processed_emails"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    message_id = Column(String(255), nullable=False, index=True)
    thread_id = Column(String(255), nullable=True)
    subject = Column(String(512), nullable=True)
    sender = Column(String(255), nullable=True)
    date = Column(String(128), nullable=True)
    snippet = Column(Text, nullable=True)
    status = Column(String(32), default="accepted")  # 'accepted', 'rejected', 'failed'
    reason = Column(Text, nullable=True)              # Explainability log
    processed_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="emails")
    attachments = relationship("Attachment", back_populates="email", cascade="all, delete-orphan")

    __table_args__ = (
        Index("ix_user_message_id", "user_id", "message_id", unique=True),
    )


class Attachment(Base):
    __tablename__ = "attachments"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    email_id = Column(Integer, ForeignKey("processed_emails.id", ondelete="CASCADE"), nullable=True)
    message_id = Column(String(255), nullable=True, index=True)
    filename = Column(String(255), nullable=False)
    file_path = Column(String(512), nullable=False)
    content_type = Column(String(128), nullable=True)
    file_size = Column(Integer, default=0)
    extracted_text = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    email = relationship("ProcessedEmail", back_populates="attachments")


class ExtractedEvent(Base):
    __tablename__ = "extracted_events"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    
    title = Column(String(255), nullable=False)
    event_type = Column(String(32), default="notice")  # exam, assignment, class, meeting, notice
    course = Column(String(128), nullable=True)
    date = Column(String(32), nullable=False)          # YYYY-MM-DD
    start_time = Column(String(16), nullable=True)      # HH:MM (24-hr)
    end_time = Column(String(16), nullable=True)        # HH:MM (24-hr)
    location = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    
    confidence = Column(Float, default=0.0)
    priority = Column(String(16), default="medium")     # high, medium, low
    priority_breakdown = Column(Text, nullable=True)    # JSON string explanation
    
    status = Column(String(32), default="pending")      # pending, approved, rejected, added, conflict
    source_email_id = Column(String(255), nullable=True)
    source_attachment = Column(String(255), nullable=True)
    dedupe_hash = Column(String(64), nullable=True, index=True)
    
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    user = relationship("User", back_populates="events")
    calendar_event = relationship("CalendarEvent", back_populates="extracted_event", uselist=False, cascade="all, delete-orphan")


class CalendarEvent(Base):
    __tablename__ = "calendar_events"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    extracted_event_id = Column(Integer, ForeignKey("extracted_events.id", ondelete="CASCADE"), unique=True, nullable=False)
    google_event_id = Column(String(255), nullable=False, index=True)
    google_calendar_id = Column(String(255), default="primary")
    status = Column(String(32), default="synced")  # synced, deleted
    created_at = Column(DateTime, default=datetime.utcnow)

    extracted_event = relationship("ExtractedEvent", back_populates="calendar_event")


class ScheduleConflict(Base):
    __tablename__ = "conflicts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    event1_id = Column(Integer, ForeignKey("extracted_events.id", ondelete="CASCADE"), nullable=False)
    event2_id = Column(Integer, ForeignKey("extracted_events.id", ondelete="CASCADE"), nullable=False)
    conflict_type = Column(String(64), default="overlap")
    description = Column(Text, nullable=True)
    suggested_resolutions = Column(Text, nullable=True)  # JSON array of alternative options
    status = Column(String(32), default="unresolved")     # unresolved, resolved, ignored
    created_at = Column(DateTime, default=datetime.utcnow)

    event1 = relationship("ExtractedEvent", foreign_keys=[event1_id])
    event2 = relationship("ExtractedEvent", foreign_keys=[event2_id])


class PushSubscription(Base):
    __tablename__ = "push_subscriptions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    endpoint = Column(Text, nullable=False)
    p256dh = Column(String(255), nullable=False)
    auth = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    user = relationship("User", back_populates="push_subscriptions")


class AgentLog(Base):
    __tablename__ = "agent_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    cycle_id = Column(String(64), nullable=True, index=True)
    stage = Column(String(32), nullable=False)  # perception, rules, extraction, utility, csp, action
    level = Column(String(16), default="info")  # info, warning, error
    message = Column(Text, nullable=False)
    details = Column(Text, nullable=True)       # JSON string
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    user = relationship("User", back_populates="agent_logs")


class SecurityAuditLog(Base):
    """Tamper-evident SHA-256 hash-chained audit ledger for security & compliance."""
    __tablename__ = "security_audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    event_type = Column(String(64), nullable=False, index=True)  # auth_login, token_refresh, scan_run, key_rotate, pin_set, incident_blocked, etc.
    severity = Column(String(16), default="info")                # info, warning, high, critical
    ip_address = Column(String(64), nullable=True)
    user_agent = Column(String(255), nullable=True)
    details_json = Column(Text, nullable=True)
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    user = relationship("User", back_populates="security_logs")


class SecurityIncident(Base):
    """Detected security threats (prompt injection, phishing, malicious uploads, anomalies)."""
    __tablename__ = "security_incidents"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    source_type = Column(String(32), nullable=False)             # email, upload, auth, api
    source_ref = Column(String(255), nullable=True)              # message_id, filename, endpoint
    threat_type = Column(String(64), nullable=False)             # prompt_injection, phishing, malware_pdf, magic_mismatch, rate_limit, anomaly
    severity = Column(String(16), default="medium")              # low, medium, high, critical
    risk_score = Column(Integer, default=0)                      # 0 - 100
    indicators_json = Column(Text, nullable=True)                # JSON list of findings
    action_taken = Column(String(32), default="flagged")         # blocked, quarantined, sanitized, flagged
    created_at = Column(DateTime, default=datetime.utcnow, index=True)

    user = relationship("User", back_populates="security_incidents")


class UserSession(Base):
    """Active user session registry for device tracking, idle expiry, and remote revocation."""
    __tablename__ = "user_sessions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    session_id = Column(String(64), unique=True, nullable=False, index=True)
    ip_address = Column(String(64), nullable=True)
    user_agent_hash = Column(String(64), nullable=True)
    device_label = Column(String(128), nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    last_seen_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=False)

    user = relationship("User", back_populates="sessions")
