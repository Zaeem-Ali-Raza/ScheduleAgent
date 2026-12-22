import json
import os
import shutil
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional, List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, Request, UploadFile, File, Form, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import or_

from app.database import get_db
from app.auth import get_current_user
from app.models import (
    User, UserSettings, ExtractedEvent, ScheduleConflict,
    AgentLog, ProcessedEmail, Attachment, SecurityAuditLog,
    SecurityIncident, UserSession, PushSubscription
)
from app.config import UPLOAD_DIR, decrypt_pii, encrypt_token, decrypt_token
from app.security import (
    verify_csrf_token,
    validate_uploaded_file,
    scan_email_security,
    record_security_event,
    record_security_incident,
    verify_audit_chain,
    hash_pin,
    verify_pin,
    generate_totp_secret,
    get_totp_uri,
    verify_totp,
    rotate_user_encryption_key,
    export_encrypted_backup,
    import_encrypted_backup,
    revoke_all_user_sessions,
    sanitize_event_text,
    security_dashboard_stats,
    login_activity,
    build_security_report_csv,
    check_text_security,
    check_file_security,
    MAX_UPLOAD_BYTES,
)
from agent.agent import run_agent_cycle, recompute_user_conflicts
from agent.perception import extract_text_from_file, PerceivedEmail, PerceivedAttachment
from agent.extractor import ScheduleExtractor
from agent.utility import UtilityEngine
from agent.actions import CalendarActionService
from app.push_service import send_push_notification, is_allowed_push_endpoint
from fastapi.responses import JSONResponse


def require_csrf_on_write(request: Request):
    """Enforces CSRF token validation on all state-changing browser API requests."""
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        verify_csrf_token(request)


router = APIRouter(prefix="/api", tags=["api"], dependencies=[Depends(require_csrf_on_write)])


# =============================================================================
# Input validation helpers (B-04)
# =============================================================================
def _local_validate_event_datetime(date_str, start_time, end_time):
    """Strict YYYY-MM-DD / HH:MM validation. Returns an error string or None.

    Past dates are allowed here on purpose: manual/backfilled events and
    the clear-past flow rely on them; extraction-side past handling is the
    agent layer's job.
    """
    import re
    if not date_str or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(date_str).strip()):
        return "date must be in YYYY-MM-DD format."
    try:
        datetime.strptime(str(date_str).strip(), "%Y-%m-%d")
    except ValueError:
        return f"date '{date_str}' is not a real calendar date."
    parsed = {}
    for label, value in (("start_time", start_time), ("end_time", end_time)):
        if value is None or str(value).strip() == "":
            parsed[label] = None
            continue
        text = str(value).strip()
        if not re.fullmatch(r"\d{2}:\d{2}", text):
            return f"{label} must be in HH:MM (24-hour) format."
        try:
            parsed[label] = datetime.strptime(text, "%H:%M")
        except ValueError:
            return f"{label} '{value}' is not a valid time of day."
    if parsed["end_time"] is not None and parsed["start_time"] is None:
        return "end_time requires a start_time."
    if (
        parsed["start_time"] is not None
        and parsed["end_time"] is not None
        and parsed["end_time"] <= parsed["start_time"]
    ):
        return "end_time must be after start_time."
    return None


def _validate_event_datetime_or_400(date_str, start_time, end_time):
    """Validate event date/times, preferring the agent layer's validator."""
    error = None
    try:
        from agent.extractor import validate_event_datetime
    except Exception:
        validate_event_datetime = None
    if validate_event_datetime is not None:
        try:
            error = validate_event_datetime(date_str, start_time or None, end_time or None)
        except Exception:
            error = None
        # The API deliberately accepts past dates (manual entry/clear-past);
        # only format/range/order errors are 400s here.
        if error and "past" in str(error).lower():
            error = None
    if not error:
        error = _local_validate_event_datetime(date_str, start_time, end_time)
    if error:
        raise HTTPException(status_code=400, detail=f"Invalid event date/time: {error}")


def _clean_time(value):
    """Empty string from a form means 'no time' (all-day), not a time."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None



def _require_step_up_if_enabled(user: User, request: Request, code: Optional[str] = None):
    """Verifies PIN or 2FA TOTP code when user has enabled step-up protection."""
    s = user.settings
    if not s:
        return
    has_pin = bool(s.pin_hash)
    has_totp = bool(s.totp_enabled and s.totp_secret_enc)
    if not has_pin and not has_totp:
        return

    candidate = (code or request.headers.get("x-security-code") or "").strip()
    if not candidate:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Security verification required: enter your Security PIN or 2FA Authenticator code."
        )
    pin_ok = has_pin and verify_pin(candidate, s.pin_hash)
    totp_ok = False
    if has_totp:
        epoch = s.encryption_key_epoch or 1
        secret = decrypt_token(s.totp_secret_enc, epoch=epoch)
        totp_ok = bool(secret and verify_totp(secret, candidate))
    if not (pin_ok or totp_ok):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid Security PIN or 2FA code."
        )


# Request Schemas
class EventUpdateRequest(BaseModel):
    title: Optional[str] = None
    event_type: Optional[str] = None
    course: Optional[str] = None
    date: Optional[str] = None
    start_time: Optional[str] = None
    end_time: Optional[str] = None
    location: Optional[str] = None
    description: Optional[str] = None
    sync_to_google: Optional[bool] = False


class ApplyConflictRequest(BaseModel):
    target_event_id: int
    new_date: str
    new_start_time: str
    new_end_time: str


class SettingsUpdateRequest(BaseModel):
    scan_interval_minutes: Optional[int] = None
    auto_add_enabled: Optional[bool] = None
    auto_add_threshold: Optional[float] = None
    keywords: Optional[List[str]] = None
    trusted_senders: Optional[List[str]] = None
    timezone: Optional[str] = None
    reminder_minutes_1: Optional[int] = None
    reminder_minutes_2: Optional[int] = None
    work_start_hour: Optional[int] = None
    work_end_hour: Optional[int] = None
    push_enabled: Optional[bool] = None


class PushSubscriptionRequest(BaseModel):
    endpoint: str
    p256dh: str
    auth: str


class PinSetupRequest(BaseModel):
    pin: Optional[str] = None
    action: str = "set"  # set, remove
    current_code: Optional[str] = None


class TotpVerifyRequest(BaseModel):
    code: str


class SecuritySettingsRequest(BaseModel):
    encrypt_pii_at_rest: Optional[bool] = None
    strict_prompt_guard: Optional[bool] = None
    session_timeout_minutes: Optional[int] = None


class BackupExportRequest(BaseModel):
    passphrase: str
    security_code: Optional[str] = None


class GuardTestRequest(BaseModel):
    subject: str
    sender: str = "unknown@external-domain.xyz"
    body_text: str


class ThreatCheckTextRequest(BaseModel):
    text: str


class TextExtractRequest(BaseModel):
    text: str
    subject: Optional[str] = "Group Notice / Message"
    save_to_calendar: bool = False
    sync_to_google: bool = False


# =============================================================================
# 1. SCAN ENDPOINT
# =============================================================================
@router.post("/scan")
def trigger_scan(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Triggers an incremental perception -> decision -> action cycle.

    A not-connected Google account is surfaced explicitly (HTTP 409 with
    status/error/detail) instead of silently returning demo/empty results.
    """
    try:
        result = run_agent_cycle(user.id, db)
    except Exception as exc:
        try:
            from agent.perception import GoogleNotConnectedError
        except Exception:
            GoogleNotConnectedError = ()
        if GoogleNotConnectedError and isinstance(exc, GoogleNotConnectedError):
            message = str(exc) or (
                "Google account is not connected. Connect Google "
                "(Sign in with Google) before scanning your inbox."
            )
            return JSONResponse(
                status_code=409,
                content={
                    "status": "google_not_connected",
                    "error": message,
                    "detail": message,
                    "processed_emails": 0,
                    "new_events": 0,
                    "conflicts": 0,
                },
            )
        raise
    if isinstance(result, dict) and result.get("status") in ("google_not_connected", "google_account_mismatch"):
        message = result.get("error") or result.get("detail") or (
            "Google account is not connected. Connect Google "
            "(Sign in with Google) before scanning your inbox."
        )
        return JSONResponse(
            status_code=409,
            content={**result, "error": message, "detail": message},
        )
    return result


# =============================================================================
# 2. DASHBOARD STATS
# =============================================================================
@router.get("/dashboard/stats")
def get_dashboard_stats(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Returns counts for Pending, Conflicts, Upcoming 7 days, and Next Deadlines."""
    today_str = datetime.utcnow().strftime("%Y-%m-%d")
    next_week_str = (datetime.utcnow() + timedelta(days=7)).strftime("%Y-%m-%d")

    pending_count = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status == "pending"
    ).count()

    conflicts_count = db.query(ScheduleConflict).filter(
        ScheduleConflict.user_id == user.id,
        ScheduleConflict.status == "unresolved"
    ).count()

    upcoming_count = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status.in_(["approved", "added"]),
        ExtractedEvent.date >= today_str,
        ExtractedEvent.date <= next_week_str
    ).count()

    total_events = db.query(ExtractedEvent).filter(ExtractedEvent.user_id == user.id).count()

    # Next 5 deadlines
    next_deadlines = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status.in_(["pending", "approved", "added", "conflict"]),
        ExtractedEvent.date >= today_str
    ).order_by(ExtractedEvent.date.asc(), ExtractedEvent.start_time.asc()).limit(5).all()

    # Last scan log
    last_log = db.query(AgentLog).filter(
        AgentLog.user_id == user.id,
        AgentLog.stage == "action"
    ).order_by(AgentLog.created_at.desc()).first()

    return {
        "pending_count": pending_count,
        "conflicts_count": conflicts_count,
        "upcoming_7_days": upcoming_count,
        "total_events": total_events,
        "last_scan_time": last_log.created_at.isoformat() if last_log else None,
        "next_deadlines": [
            {
                "id": ev.id,
                "title": ev.title,
                "event_type": ev.event_type,
                "course": ev.course,
                "date": ev.date,
                "start_time": ev.start_time,
                "end_time": ev.end_time,
                "priority": ev.priority,
                "status": ev.status
            }
            for ev in next_deadlines
        ]
    }


# =============================================================================
# 3. EVENTS CRUD & APPROVAL
# =============================================================================
@router.get("/events")
def list_events(
    status: Optional[str] = None,
    event_type: Optional[str] = None,
    course: Optional[str] = None,
    search: Optional[str] = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    query = db.query(ExtractedEvent).filter(ExtractedEvent.user_id == user.id)

    if status:
        query = query.filter(ExtractedEvent.status == status)
    if event_type:
        query = query.filter(ExtractedEvent.event_type == event_type)
    if course:
        query = query.filter(ExtractedEvent.course.ilike(f"%{course}%"))
    if search:
        query = query.filter(
            or_(
                ExtractedEvent.title.ilike(f"%{search}%"),
                ExtractedEvent.description.ilike(f"%{search}%"),
                ExtractedEvent.location.ilike(f"%{search}%")
            )
        )

    events = query.order_by(ExtractedEvent.date.asc(), ExtractedEvent.start_time.asc()).all()
    epoch = (user.settings.encryption_key_epoch if user.settings else 1) or 1

    return [
        {
            "id": ev.id,
            "title": ev.title,
            "event_type": ev.event_type,
            "course": ev.course,
            "date": ev.date,
            "start_time": ev.start_time,
            "end_time": ev.end_time,
            "location": ev.location,
            "description": decrypt_pii(ev.description or "", epoch=epoch),
            "confidence": ev.confidence,
            "priority": ev.priority,
            "priority_breakdown": json.loads(ev.priority_breakdown) if ev.priority_breakdown else {},
            "status": ev.status,
            "source_email_id": ev.source_email_id,
            "source_attachment": ev.source_attachment,
            "created_at": ev.created_at.isoformat()
        }
        for ev in events
    ]


def _escape_ics(value: str) -> str:
    # RFC 5545 TEXT escaping; CR/LF must never break out into a new property.
    return (
        (value or "")
        .replace("\\", "\\\\")
        .replace(";", "\\;")
        .replace(",", "\\,")
        .replace("\r\n", "\\n")
        .replace("\r", "\\n")
        .replace("\n", "\\n")
    )


@router.get("/events/export.ics")
def export_events_ics(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Exports the user's schedule events as an RFC 5545 .ics calendar file for Google/Apple/Outlook."""
    events = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status.in_(["pending", "approved", "added", "conflict"]),
    ).order_by(ExtractedEvent.date.asc(), ExtractedEvent.start_time.asc()).all()

    tz_name = (user.settings.timezone if user.settings else "Asia/Karachi") or "Asia/Karachi"
    epoch = (user.settings.encryption_key_epoch if user.settings else 1) or 1
    # 0 means reminder off; only NULL falls back to the default.
    rem1 = 1440 if not user.settings or user.settings.reminder_minutes_1 is None else int(user.settings.reminder_minutes_1)
    rem2 = 60 if not user.settings or user.settings.reminder_minutes_2 is None else int(user.settings.reminder_minutes_2)

    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//ScheduleAgent//AI Calendar Assistant//EN",
        "CALSCALE:GREGORIAN",
        "METHOD:PUBLISH",
        f"X-WR-CALNAME:ScheduleAgent ({user.email})",
        f"X-WR-TIMEZONE:{tz_name}",
    ]

    for ev in events:
        if not ev.date or len(ev.date) < 10:
            continue
        date_compact = ev.date.replace("-", "")
        lines.append("BEGIN:VEVENT")
        lines.append(f"UID:scheduleagent-{ev.id}-{date_compact}@scheduleagent.app")
        lines.append(f"SUMMARY:{_escape_ics(ev.title)}")
        if ev.start_time and ":" in ev.start_time:
            sh, sm = map(int, ev.start_time.split(":")[:2])
            if ev.end_time and ":" in ev.end_time:
                eh, em = map(int, ev.end_time.split(":")[:2])
            else:
                end_tot = sh * 60 + sm + 60
                eh, em = (end_tot // 60) % 24, end_tot % 60
            lines.append(f"DTSTART;TZID={tz_name}:{date_compact}T{sh:02d}{sm:02d}00")
            if ev.end_time is None and (sh * 60 + sm + 60) >= 1440:
                next_d = (datetime.strptime(ev.date, "%Y-%m-%d") + timedelta(days=1)).strftime("%Y%m%d")
                lines.append(f"DTEND;TZID={tz_name}:{next_d}T{eh:02d}{em:02d}00")
            else:
                lines.append(f"DTEND;TZID={tz_name}:{date_compact}T{eh:02d}{em:02d}00")
        else:
            next_d = (datetime.strptime(ev.date, "%Y-%m-%d") + timedelta(days=1)).strftime("%Y%m%d")
            lines.append(f"DTSTART;VALUE=DATE:{date_compact}")
            lines.append(f"DTEND;VALUE=DATE:{next_d}")

        if ev.location:
            lines.append(f"LOCATION:{_escape_ics(ev.location)}")
        desc = decrypt_pii(ev.description or "", epoch=epoch)
        if desc:
            lines.append(f"DESCRIPTION:{_escape_ics(desc)}")
        for mins in (rem1, rem2):
            if mins > 0:
                lines.extend([
                    "BEGIN:VALARM",
                    "ACTION:DISPLAY",
                    f"DESCRIPTION:Reminder: {_escape_ics(ev.title)}",
                    f"TRIGGER:-PT{mins}M",
                    "END:VALARM",
                ])
        lines.append("END:VEVENT")

    lines.append("END:VCALENDAR")
    ics_body = "\r\n".join(lines) + "\r\n"
    return Response(
        content=ics_body,
        media_type="text/calendar; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="scheduleagent-events.ics"'},
    )


@router.post("/events")
def create_event(
    req: EventUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Creates a schedule event directly in pending review status."""
    # Stored-XSS defence-in-depth: strip dangerous markup from text
    # fields before they reach the database / API JSON (plain text is
    # stored, templates still escape on render - no double-escaping).
    req.title = sanitize_event_text(req.title)
    req.course = sanitize_event_text(req.course)
    req.location = sanitize_event_text(req.location)
    req.description = sanitize_event_text(req.description)
    if req.event_type is not None:
        req.event_type = sanitize_event_text(req.event_type, fallback="notice")
    if not req.title or not req.title.strip() or not req.date:
        raise HTTPException(status_code=400, detail="Both title and date (YYYY-MM-DD) are required.")
    req.start_time = _clean_time(req.start_time)
    req.end_time = _clean_time(req.end_time)
    _validate_event_datetime_or_400(req.date, req.start_time, req.end_time)
    from agent.agent import compute_dedupe_hash
    from app.config import encrypt_pii

    s = user.settings
    epoch = (s.encryption_key_epoch if s else 1) or 1
    encrypt_at_rest = True if not s or s.encrypt_pii_at_rest is None else bool(s.encrypt_pii_at_rest)
    stored_desc = encrypt_pii(req.description, epoch=epoch) if (encrypt_at_rest and req.description) else req.description

    ev = ExtractedEvent(
        user_id=user.id,
        title=req.title,
        event_type=req.event_type or "notice",
        course=req.course,
        date=req.date,
        start_time=req.start_time,
        end_time=req.end_time,
        location=req.location,
        description=stored_desc,
        confidence=1.0,
        priority="high" if req.event_type in ("exam", "quiz") else "medium",
        status="pending",
        dedupe_hash=compute_dedupe_hash(req.title, req.date, req.start_time or "", req.course or ""),
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)

    cal_rec = None
    if req.sync_to_google:
        ev.status = "approved"
        db.commit()
        cal_rec = CalendarActionService(user, db).sync_event_to_google_calendar(ev)

    recompute_user_conflicts(db, user, user.settings, cycle_id="manual_create")
    record_security_event(db, user.id, "event_created", "info", {"event_id": ev.id, "synced": bool(cal_rec)}, request=request)
    return {
        "status": "success",
        "event_id": ev.id,
        "new_status": ev.status,
        "google_event_id": cal_rec.google_event_id if cal_rec else None,
    }


@router.post("/events/{event_id}/approve")
def approve_event(event_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    event = db.query(ExtractedEvent).filter(
        ExtractedEvent.id == event_id,
        ExtractedEvent.user_id == user.id
    ).first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")

    event.status = "approved"
    db.commit()

    # Sync to Google Calendar with reminders
    action_service = CalendarActionService(user, db)
    cal_rec = action_service.sync_event_to_google_calendar(event)

    return {
        "status": "success",
        "event_id": event.id,
        "new_status": event.status,
        "google_event_id": cal_rec.google_event_id if cal_rec else None
    }


@router.post("/events/bulk-approve")
def bulk_approve_pending(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    pending_events = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status == "pending"
    ).all()

    action_service = CalendarActionService(user, db)
    synced_count = 0

    for ev in pending_events:
        ev.status = "approved"
        db.commit()
        cal_rec = action_service.sync_event_to_google_calendar(ev)
        if cal_rec:
            synced_count += 1

    return {"status": "success", "approved_count": len(pending_events), "synced_to_calendar": synced_count}


@router.post("/events/{event_id}/reject")
def reject_event(event_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    event = db.query(ExtractedEvent).filter(
        ExtractedEvent.id == event_id,
        ExtractedEvent.user_id == user.id
    ).first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")

    event.status = "rejected"
    db.commit()
    return {"status": "success", "event_id": event.id, "new_status": "rejected"}


@router.put("/events/{event_id}")
def update_event(
    event_id: int,
    req: EventUpdateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    event = db.query(ExtractedEvent).filter(
        ExtractedEvent.id == event_id,
        ExtractedEvent.user_id == user.id
    ).first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")

    # Validate the merged result first so a bad edit changes nothing.
    merged_date = req.date if req.date is not None else event.date
    merged_start = _clean_time(req.start_time) if req.start_time is not None else event.start_time
    merged_end = _clean_time(req.end_time) if req.end_time is not None else event.end_time
    # Same stored-XSS sanitization as create, on every text field sent.
    if req.title is not None:
        req.title = sanitize_event_text(req.title)
    if req.course is not None:
        req.course = sanitize_event_text(req.course)
    if req.location is not None:
        req.location = sanitize_event_text(req.location)
    if req.description is not None:
        req.description = sanitize_event_text(req.description)
    if req.event_type is not None:
        req.event_type = sanitize_event_text(req.event_type, fallback="notice")
    if req.title is not None and not req.title.strip():
        raise HTTPException(status_code=400, detail="title must not be empty.")
    _validate_event_datetime_or_400(merged_date, merged_start, merged_end)

    if req.title is not None: event.title = req.title
    if req.event_type is not None: event.event_type = req.event_type
    if req.course is not None: event.course = req.course
    if req.date is not None: event.date = req.date
    # Assign merged times directly so "" can clear a time back to all-day.
    event.start_time = merged_start
    event.end_time = merged_end
    if req.location is not None: event.location = req.location
    if req.description is not None:
        from app.config import encrypt_pii
        s = user.settings
        epoch = (s.encryption_key_epoch if s else 1) or 1
        encrypt_at_rest = True if not s or s.encrypt_pii_at_rest is None else bool(s.encrypt_pii_at_rest)
        event.description = encrypt_pii(req.description, epoch=epoch) if (encrypt_at_rest and req.description) else req.description

    db.commit()
    if event.status == "added":
        CalendarActionService(user, db).update_google_calendar_event(event)
    recompute_user_conflicts(db, user, user.settings, cycle_id="manual_edit")
    return {"status": "success", "event_id": event.id}


@router.post("/events/clear-past")
def clear_past_events(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Deletes all events strictly before today (and removes any synced Google Calendar entries)."""
    from zoneinfo import ZoneInfo
    tz_name = (user.settings.timezone if user.settings else "Asia/Karachi") or "Asia/Karachi"
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = ZoneInfo("Asia/Karachi")
    today_str = datetime.now(tz).strftime("%Y-%m-%d")

    past_events = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.date < today_str
    ).all()

    action_svc = CalendarActionService(user, db)
    deleted_count = 0
    gcal_deleted_count = 0
    for ev in past_events:
        if action_svc.delete_google_calendar_event(ev):
            gcal_deleted_count += 1
        db.query(ScheduleConflict).filter(
            ScheduleConflict.user_id == user.id,
            or_(ScheduleConflict.event1_id == ev.id, ScheduleConflict.event2_id == ev.id)
        ).delete(synchronize_session=False)
        db.delete(ev)
        deleted_count += 1

    # Also remove any orphaned ScheduleAgent past events directly on Google Calendar
    gcal_deleted_count += action_svc.cleanup_past_orphans_on_google_calendar(today_str)

    db.commit()
    record_security_event(
        db, user.id, "past_events_cleared", "info",
        {"deleted_count": deleted_count, "gcal_deleted": gcal_deleted_count, "before_date": today_str},
        request=request
    )
    return {
        "status": "success",
        "deleted_count": deleted_count,
        "google_calendar_deleted": gcal_deleted_count,
        "before_date": today_str,
    }


@router.post("/events/delete-all")
def delete_all_events(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Deletes ALL of the current user's events (past and future).

    Synced Google Calendar entries are removed too, and the user's
    ScheduleConflict rows are cleared. Other users' events/conflicts
    are never touched. The UI requires a typed DELETE confirmation
    before calling this.
    """
    events = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id
    ).all()

    action_svc = CalendarActionService(user, db)
    gcal_deleted_count = 0
    for ev in events:
        if action_svc.delete_google_calendar_event(ev):
            gcal_deleted_count += 1

    conflicts_deleted = db.query(ScheduleConflict).filter(
        ScheduleConflict.user_id == user.id
    ).delete(synchronize_session=False)

    for ev in events:
        db.delete(ev)
    deleted_count = len(events)
    db.commit()
    record_security_event(
        db, user.id, "all_events_deleted", "info",
        {
            "deleted_count": deleted_count,
            "gcal_deleted": gcal_deleted_count,
            "conflicts_deleted": conflicts_deleted,
        },
        request=request
    )
    return {
        "status": "success",
        "deleted_count": deleted_count,
        "google_calendar_deleted": gcal_deleted_count,
        "conflicts_deleted": conflicts_deleted,
    }


@router.delete("/events/{event_id}")
def delete_event(
    event_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    event = db.query(ExtractedEvent).filter(
        ExtractedEvent.id == event_id,
        ExtractedEvent.user_id == user.id
    ).first()
    if not event:
        raise HTTPException(status_code=404, detail="Event not found")

    gcal_removed = CalendarActionService(user, db).delete_google_calendar_event(event)

    db.query(ScheduleConflict).filter(
        ScheduleConflict.user_id == user.id,
        or_(ScheduleConflict.event1_id == event.id, ScheduleConflict.event2_id == event.id)
    ).delete(synchronize_session=False)

    title_snapshot = event.title
    db.delete(event)
    db.commit()
    record_security_event(
        db, user.id, "event_deleted", "info",
        {"event_id": event_id, "title": title_snapshot, "gcal_removed": gcal_removed},
        request=request
    )
    return {"status": "success", "deleted_event_id": event_id, "google_calendar_deleted": gcal_removed}


# =============================================================================
# 8. PUSH SUBSCRIPTION ENDPOINTS
# =============================================================================
@router.post("/push/subscribe")
def register_push_subscription(
    req: PushSubscriptionRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not is_allowed_push_endpoint(req.endpoint):
        raise HTTPException(
            status_code=400,
            detail="Push endpoint is not an allowed Web Push service "
                   "(https FCM / Mozilla / Apple / Windows push hosts only).",
        )

    existing = db.query(PushSubscription).filter(
        PushSubscription.user_id == user.id,
        PushSubscription.endpoint == req.endpoint
    ).first()

    if not existing:
        sub = PushSubscription(
            user_id=user.id,
            endpoint=req.endpoint,
            p256dh=req.p256dh,
            auth=req.auth
        )
        db.add(sub)

    # Subscribing is the opt-in: flip push_enabled on so the reminder
    # scheduler / push service (which respect the setting) actually send.
    settings = user.settings
    if not settings:
        settings = UserSettings(user_id=user.id)
        db.add(settings)
    settings.push_enabled = True
    db.commit()

    return {"status": "success", "message": "Push subscription registered"}


@router.post("/push/test")
def test_push_notification(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    delivered = send_push_notification(
        user_id=user.id,
        title="🔔 Schedule Assistant Test",
        body="Web Push is active! You will be alerted when new university schedules are found.",
        url="/dashboard",
        db=db
    )
    return {"status": "success", "delivered_notifications": delivered}


# =============================================================================
# 4. CONFLICTS MANAGEMENT
# =============================================================================
@router.get("/conflicts")
def list_conflicts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    conflicts = db.query(ScheduleConflict).filter(
        ScheduleConflict.user_id == user.id,
        ScheduleConflict.status == "unresolved"
    ).all()

    results = []
    for c in conflicts:
        ev1 = db.query(ExtractedEvent).filter(ExtractedEvent.id == c.event1_id).first()
        ev2 = db.query(ExtractedEvent).filter(ExtractedEvent.id == c.event2_id).first()

        results.append({
            "id": c.id,
            "event1": {
                "id": ev1.id if ev1 else c.event1_id,
                "title": ev1.title if ev1 else "Event 1",
                "date": ev1.date if ev1 else "",
                "time": f"{ev1.start_time or ''} - {ev1.end_time or ''}" if ev1 else "",
                "event_type": ev1.event_type if ev1 else "class"
            },
            "event2": {
                "id": ev2.id if ev2 else c.event2_id,
                "title": ev2.title if ev2 else "Event 2",
                "date": ev2.date if ev2 else "",
                "time": f"{ev2.start_time or ''} - {ev2.end_time or ''}" if ev2 else "",
                "event_type": ev2.event_type if ev2 else "meeting"
            },
            "description": c.description,
            "suggested_resolutions": json.loads(c.suggested_resolutions) if c.suggested_resolutions else [],
            "status": c.status,
            "created_at": c.created_at.isoformat()
        })

    return results


@router.post("/conflicts/{conflict_id}/apply")
def apply_conflict_resolution(
    conflict_id: int,
    req: ApplyConflictRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    conflict = db.query(ScheduleConflict).filter(
        ScheduleConflict.id == conflict_id,
        ScheduleConflict.user_id == user.id
    ).first()
    if not conflict:
        raise HTTPException(status_code=404, detail="Conflict not found")

    target_event = db.query(ExtractedEvent).filter(
        ExtractedEvent.id == req.target_event_id,
        ExtractedEvent.user_id == user.id
    ).first()
    if not target_event:
        raise HTTPException(status_code=404, detail="Target event not found")

    _validate_event_datetime_or_400(req.new_date, req.new_start_time, req.new_end_time)

    # Apply new slot
    target_event.date = req.new_date
    target_event.start_time = req.new_start_time
    target_event.end_time = req.new_end_time
    target_event.status = "approved"

    # Mark conflict as resolved
    conflict.status = "resolved"

    # Sync shifted event to Google Calendar
    cal_rec = CalendarActionService(user, db).sync_event_to_google_calendar(target_event)

    # Log action
    log = AgentLog(
        user_id=user.id,
        stage="csp",
        level="info",
        message=f"Applied CSP resolution: shifted '{target_event.title}' to {req.new_date} ({req.new_start_time}-{req.new_end_time})."
    )
    db.add(log)
    db.commit()

    return {
        "status": "success",
        "conflict_id": conflict.id,
        "resolved_event": target_event.id,
        "google_event_id": cal_rec.google_event_id if cal_rec else None,
    }


@router.post("/conflicts/{conflict_id}/ignore")
def ignore_conflict(conflict_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    conflict = db.query(ScheduleConflict).filter(
        ScheduleConflict.id == conflict_id,
        ScheduleConflict.user_id == user.id
    ).first()
    if not conflict:
        raise HTTPException(status_code=404, detail="Conflict not found")

    conflict.status = "ignored"
    db.commit()
    return {"status": "success", "conflict_id": conflict.id}


# =============================================================================
# 5. USER SETTINGS
# =============================================================================
@router.get("/settings")
def get_settings(user: User = Depends(get_current_user)):
    s = user.settings
    if not s:
        return {}

    return {
        "scan_interval_minutes": s.scan_interval_minutes,
        "auto_add_enabled": s.auto_add_enabled,
        "auto_add_threshold": s.auto_add_threshold,
        "keywords": json.loads(s.keywords) if s.keywords else [],
        "trusted_senders": json.loads(s.trusted_senders) if s.trusted_senders else [],
        "timezone": s.timezone,
        "reminder_minutes_1": s.reminder_minutes_1,
        "reminder_minutes_2": s.reminder_minutes_2,
        "work_start_hour": s.work_start_hour,
        "work_end_hour": s.work_end_hour,
        "push_enabled": s.push_enabled
    }


@router.post("/settings")
def update_settings(
    req: SettingsUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Validate everything before mutating anything (B-04).
    import math
    from zoneinfo import ZoneInfo
    if req.timezone is not None:
        try:
            ZoneInfo(req.timezone)
        except Exception:
            raise HTTPException(status_code=400, detail=f"timezone '{req.timezone}' is not a valid IANA timezone name.")
    for label, value in (
        ("reminder_minutes_1", req.reminder_minutes_1),
        ("reminder_minutes_2", req.reminder_minutes_2),
    ):
        if value is not None and not (0 <= value <= 40320):
            raise HTTPException(status_code=400, detail=f"{label} must be between 0 (off) and 40320 minutes (4 weeks).")
    if req.auto_add_threshold is not None and (
        not math.isfinite(req.auto_add_threshold) or not (0 <= req.auto_add_threshold <= 1)
    ):
        raise HTTPException(status_code=400, detail="auto_add_threshold must be between 0 and 1.")
    if req.scan_interval_minutes is not None and not (1 <= req.scan_interval_minutes <= 1440):
        raise HTTPException(status_code=400, detail="scan_interval_minutes must be between 1 and 1440.")
    _existing = user.settings
    _work_start = req.work_start_hour if req.work_start_hour is not None else (
        _existing.work_start_hour if _existing and _existing.work_start_hour is not None else 8)
    _work_end = req.work_end_hour if req.work_end_hour is not None else (
        _existing.work_end_hour if _existing and _existing.work_end_hour is not None else 20)
    for label, value in (("work_start_hour", _work_start), ("work_end_hour", _work_end)):
        if not (0 <= value <= 23):
            raise HTTPException(status_code=400, detail=f"{label} must be between 0 and 23.")
    if _work_start >= _work_end:
        raise HTTPException(status_code=400, detail="work_start_hour must be before work_end_hour.")

    s = user.settings
    if not s:
        s = UserSettings(user_id=user.id)
        db.add(s)

    if req.auto_add_enabled is True and not s.auto_add_enabled:
        _require_step_up_if_enabled(user, request)

    if req.scan_interval_minutes is not None: s.scan_interval_minutes = req.scan_interval_minutes
    if req.auto_add_enabled is not None: s.auto_add_enabled = req.auto_add_enabled
    if req.auto_add_threshold is not None: s.auto_add_threshold = req.auto_add_threshold
    if req.keywords is not None: s.keywords = json.dumps(req.keywords)
    if req.trusted_senders is not None: s.trusted_senders = json.dumps(req.trusted_senders)
    if req.timezone is not None: s.timezone = req.timezone
    if req.reminder_minutes_1 is not None: s.reminder_minutes_1 = req.reminder_minutes_1
    if req.reminder_minutes_2 is not None: s.reminder_minutes_2 = req.reminder_minutes_2
    if req.work_start_hour is not None: s.work_start_hour = req.work_start_hour
    if req.work_end_hour is not None: s.work_end_hour = req.work_end_hour
    if req.push_enabled is not None: s.push_enabled = req.push_enabled

    db.commit()
    record_security_event(db, user.id, "settings_updated", "info", {"auto_add": s.auto_add_enabled}, request=request)
    return {"status": "success", "message": "Settings updated"}


# =============================================================================
# 6. AGENT ACTIVITY LOGS
# =============================================================================
@router.get("/logs")
def get_logs(
    limit: int = 50,
    stage: Optional[str] = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    query = db.query(AgentLog).filter(AgentLog.user_id == user.id)
    if stage:
        query = query.filter(AgentLog.stage == stage)

    logs = query.order_by(AgentLog.created_at.desc()).limit(limit).all()

    return [
        {
            "id": l.id,
            "cycle_id": l.cycle_id,
            "stage": l.stage,
            "level": l.level,
            "message": l.message,
            "details": json.loads(l.details) if l.details else None,
            "created_at": l.created_at.strftime("%Y-%m-%d %H:%M:%S")
        }
        for l in logs
    ]


def _score_and_save_candidates(
    candidates: list,
    user: User,
    db: Session,
    save_to_calendar: bool,
    sync_to_google: bool,
) -> Dict[str, Any]:
    """Shared helper to score extracted candidates, optionally save them, detect conflicts, and sync."""
    from agent.agent import compute_dedupe_hash
    from app.config import encrypt_pii

    utility_engine = UtilityEngine()
    s = user.settings
    epoch = (s.encryption_key_epoch if s else 1) or 1
    encrypt_at_rest = True if not s or s.encrypt_pii_at_rest is None else bool(s.encrypt_pii_at_rest)

    existing_hashes = {
        h[0] for h in db.query(ExtractedEvent.dedupe_hash)
        .filter(ExtractedEvent.user_id == user.id)
        .all()
    } if save_to_calendar else set()

    action_svc = CalendarActionService(user, db) if (save_to_calendar and sync_to_google) else None
    results = []
    saved_count = 0
    synced_count = 0

    for cand in candidates:
        # Sanitize before dedupe/save AND before the preview JSON below,
        # so a payload title never reaches DB or API raw.
        cand.title = sanitize_event_text(cand.title, fallback="Untitled event")
        cand.course = sanitize_event_text(cand.course)
        cand.location = sanitize_event_text(cand.location)
        cand.description = sanitize_event_text(cand.description)
        cand.event_type = sanitize_event_text(cand.event_type, fallback="notice")
        u_score = utility_engine.evaluate(cand)
        saved_id = None
        gcal_id = None
        ev_status = "preview"

        if save_to_calendar:
            d_hash = compute_dedupe_hash(cand.title, cand.date, cand.start_time or "", cand.course or "")
            if d_hash not in existing_hashes:
                existing_hashes.add(d_hash)
                stored_desc = encrypt_pii(cand.description, epoch=epoch) if (encrypt_at_rest and cand.description) else cand.description
                ev = ExtractedEvent(
                    user_id=user.id,
                    title=cand.title,
                    event_type=cand.event_type,
                    course=cand.course,
                    date=cand.date,
                    start_time=cand.start_time,
                    end_time=cand.end_time,
                    location=cand.location,
                    description=stored_desc,
                    confidence=u_score.confidence,
                    priority=u_score.priority,
                    priority_breakdown=u_score.to_json(),
                    status="approved" if sync_to_google else "pending",
                    source_email_id=cand.source_email_id,
                    source_attachment=cand.source_attachment,
                    dedupe_hash=d_hash,
                )
                db.add(ev)
                db.flush()
                saved_id = ev.id
                saved_count += 1
                ev_status = ev.status
                if action_svc:
                    cal_rec = action_svc.sync_event_to_google_calendar(ev)
                    if cal_rec:
                        gcal_id = cal_rec.google_event_id
                        ev_status = ev.status
                        synced_count += 1
            else:
                ev_status = "duplicate"

        results.append({
            "id": saved_id,
            "title": cand.title,
            "event_type": cand.event_type,
            "course": cand.course,
            "date": cand.date,
            "start_time": cand.start_time,
            "end_time": cand.end_time,
            "location": cand.location,
            "description": cand.description,
            "confidence": u_score.confidence,
            "priority": u_score.priority,
            "explanation": u_score.explanation,
            "extraction_source": cand.extraction_source,
            "status": ev_status,
            "google_event_id": gcal_id,
        })

    if save_to_calendar:
        db.commit()
        if saved_count > 0:
            recompute_user_conflicts(db, user, user.settings, cycle_id="manual_extract")

    return {
        "events": results,
        "saved_count": saved_count,
        "synced_count": synced_count,
    }


def _user_anchor_date_str(user: User) -> str:
    from zoneinfo import ZoneInfo
    tz_name = (user.settings.timezone if user.settings else "Asia/Karachi") or "Asia/Karachi"
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = ZoneInfo("Asia/Karachi")
    return datetime.now(tz).strftime("%a, %d %b %Y %H:%M:%S %z")


# =============================================================================
# 7. GROUP MESSAGE / TEXT & DOCUMENT EXTRACTOR (NO GMAIL NEEDED)
# =============================================================================
@router.post("/extract-text")
def extract_from_pasted_text(
    req: TextExtractRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Extracts schedule events from pasted WhatsApp / group / announcement text
    with prompt-injection & phishing guard scanning, optional Inbox save & Google Calendar sync.
    """
    raw_text = (req.text or "").strip()
    if len(raw_text) < 5:
        raise HTTPException(status_code=400, detail="Please paste a schedule message or notice text.")

    strict_guard = True if not user.settings or user.settings.strict_prompt_guard is None else bool(user.settings.strict_prompt_guard)
    sec_report = scan_email_security(
        subject=req.subject or "Group Message",
        sender="pasted.text@user.local",
        body_text=raw_text,
        strict_mode=strict_guard,
    )
    if sec_report.indicators:
        record_security_incident(
            db=db,
            user_id=user.id,
            source_type="text_paste",
            source_ref=(req.subject or "Group Message")[:80],
            threat_type=sec_report.threat_type or "prompt_injection",
            severity=sec_report.severity,
            risk_score=sec_report.risk_score,
            indicators=sec_report.indicators,
            action_taken=sec_report.action_taken,
            request=request,
        )
    if sec_report.is_blocked:
        raise HTTPException(
            status_code=400,
            detail=f"Security Blocked: Suspicious content detected ({'; '.join(sec_report.indicators)})"
        )
    safe_text = sec_report.sanitized_body if sec_report.action_taken == "sanitized" else raw_text

    import hashlib
    msg_hash = hashlib.sha256(f"{user.id}:{req.subject}:{safe_text}".encode("utf-8")).hexdigest()[:16]
    mock_email = PerceivedEmail(
        message_id=f"text_{msg_hash}",
        thread_id="text_thread",
        subject=req.subject or "Group Notice / Message",
        sender="pasted.text@user.local",
        date=_user_anchor_date_str(user),
        snippet=safe_text[:160],
        body_text=safe_text,
        attachments=[],
    )

    tz_name = (user.settings.timezone if user.settings else "Asia/Karachi") or "Asia/Karachi"
    candidates = ScheduleExtractor().extract_events(mock_email, timezone_str=tz_name, user_id=user.id)
    outcome = _score_and_save_candidates(
        candidates=candidates,
        user=user,
        db=db,
        save_to_calendar=req.save_to_calendar,
        sync_to_google=req.sync_to_google,
    )
    record_security_event(
        db, user.id, "text_message_scanned", "info",
        {"events": len(outcome["events"]), "saved": outcome["saved_count"]},
        request=request
    )
    return {
        "source": "pasted_text",
        "security_status": sec_report.action_taken,
        "extracted_text_preview": safe_text[:500],
        "events_count": len(outcome["events"]),
        "saved_count": outcome["saved_count"],
        "synced_count": outcome["synced_count"],
        "events": outcome["events"],
    }


@router.post("/upload-test")
async def test_file_upload(
    request: Request,
    file: UploadFile = File(...),
    subject: Optional[str] = Form("Uploaded Schedule Document"),
    class_section: Optional[str] = Form(""),
    save_to_calendar: bool = Form(False),
    sync_to_google: bool = Form(False),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    Drag-and-drop PDF/Image schedule extractor with magic-byte, PDF JavaScript,
    AI prompt-injection security scanning, and Gemini Vision fallback for images.
    """
    content_bytes = await file.read()
    val = validate_uploaded_file(file.filename or "upload", content_bytes, file.content_type or "")
    if not val.valid:
        record_security_incident(
            db=db,
            user_id=user.id,
            source_type="upload",
            source_ref=file.filename or "upload",
            threat_type=val.threat_type or "malicious_upload",
            severity="high",
            risk_score=85,
            indicators=[val.reason],
            action_taken="blocked",
            request=request,
        )
        raise HTTPException(status_code=400, detail=f"Security Blocked: {val.reason}")

    user_dir = UPLOAD_DIR / str(user.id)
    user_dir.mkdir(parents=True, exist_ok=True)
    temp_file_path = user_dir / f"doc_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}_{val.safe_filename}"
    temp_file_path.write_bytes(content_bytes)

    # 1. OCR / PyMuPDF text extraction (with status so OCR failure is
    # surfaced to the user instead of looking like "no events found").
    # Scanned PDFs also yield rendered page images for the Gemini Vision
    # fallback, because production (Vercel) has no Tesseract binary.
    # NOTE: ocr_warning is decided AFTER extraction below -- if Gemini
    # Vision reads the document, there is no failure to warn about.
    ocr_status = "ok"
    vision_images = []
    document_warning = ""
    selected_pages = []
    resolved_class = (class_section or "").strip()
    try:
        from agent.perception import extract_document
        doc_result = extract_document(
            str(temp_file_path), val.detected_type,
            target_class=resolved_class, hint_text=subject or "",
        )
        extracted_text, ocr_status, vision_images = (
            doc_result.text, doc_result.status, doc_result.vision_images
        )
        document_warning = doc_result.warning
        selected_pages = doc_result.selected_pages
        resolved_class = doc_result.target_class or resolved_class
    except Exception:
        extracted_text = extract_text_from_file(str(temp_file_path), val.detected_type)
        if not extracted_text and (val.detected_type or "").startswith("image/"):
            try:
                from agent.perception import tesseract_available
                ocr_status = "empty" if tesseract_available() else "unavailable"
            except Exception:
                ocr_status = "failed"
        elif not extracted_text:
            ocr_status = "empty"

    # 2. Scan extracted document text for hidden prompt injection
    strict_guard = True if not user.settings or user.settings.strict_prompt_guard is None else bool(user.settings.strict_prompt_guard)
    sec_report = scan_email_security(
        subject=subject or val.safe_filename,
        sender="manual.upload@user.local",
        body_text=extracted_text,
        attachment_names=[val.safe_filename],
        strict_mode=strict_guard,
    )
    if sec_report.indicators:
        record_security_incident(
            db=db,
            user_id=user.id,
            source_type="upload",
            source_ref=val.safe_filename,
            threat_type=sec_report.threat_type or "prompt_injection",
            severity=sec_report.severity,
            risk_score=sec_report.risk_score,
            indicators=sec_report.indicators,
            action_taken=sec_report.action_taken,
            request=request,
        )
    if sec_report.is_blocked:
        raise HTTPException(
            status_code=400,
            detail=f"Security Blocked: Suspicious content detected ({'; '.join(sec_report.indicators)})"
        )
    safe_text = sec_report.sanitized_body if sec_report.action_taken == "sanitized" else extracted_text

    # 3. Build perceived email wrapper
    mock_email = PerceivedEmail(
        message_id=f"upload_{temp_file_path.stem}",
        thread_id="upload_thread",
        subject=subject or val.safe_filename,
        sender="manual.upload@user.local",
        date=_user_anchor_date_str(user),
        snippet="Uploaded document",
        body_text=f"Uploaded file: {val.safe_filename}",
        attachments=[
            PerceivedAttachment(
                filename=val.safe_filename,
                file_path=str(temp_file_path),
                content_type=val.detected_type,
                file_size=len(content_bytes),
                extracted_text=safe_text,
                ocr_status=ocr_status,
                vision_images=vision_images,
                warning=document_warning,
                target_class=resolved_class,
                selected_pages=selected_pages,
            )
        ],
        target_class=resolved_class,
    )

    # 4. Run Extractor (Gemini text/vision + fallback rules) & Utility scoring
    tz_name = (user.settings.timezone if user.settings else "Asia/Karachi") or "Asia/Karachi"
    extractor = ScheduleExtractor()
    candidates = extractor.extract_events(mock_email, timezone_str=tz_name, user_id=user.id)

    # 4b. OCR warning only on real failure: if Gemini (Vision) read the
    # document, local OCR being unavailable is not a user-facing problem.
    ocr_warning = None
    if ocr_status in ("unavailable", "failed", "empty") and extractor.last_gemini_succeeded:
        ocr_status = "vision"
    elif ocr_status == "unavailable":
        ocr_warning = (
            "Text could not be read from this image/scanned document: OCR is "
            "unavailable on this server (Tesseract is not installed) and the "
            "AI vision fallback could not read it either. Try a text-based "
            "PDF or paste the notice text instead."
        )
    elif ocr_status == "failed":
        ocr_warning = (
            "Text extraction failed for this file. It may be corrupt or too "
            "blurry to read - try a clearer photo or paste the text instead."
        )
    elif ocr_status == "empty" and not extracted_text:
        ocr_warning = (
            "No readable text was found in this file. If it is a photo or "
            "scanned document, try a clearer, well-lit image."
        )
    if document_warning:
        # e.g. large all-classes PDF with no class entered: tell the user
        # exactly what to do instead of a silent "0 events".
        ocr_warning = document_warning
    outcome = _score_and_save_candidates(
        candidates=candidates,
        user=user,
        db=db,
        save_to_calendar=save_to_calendar,
        sync_to_google=sync_to_google,
    )

    record_security_event(db, user.id, "document_scanned", "info", {"filename": val.safe_filename, "events": len(outcome["events"])}, request=request)

    return {
        "filename": val.safe_filename,
        "detected_type": val.detected_type,
        "ocr_status": ocr_status,
        "ocr_warning": ocr_warning,
        "warning": ocr_warning,
        "document_warning": document_warning or None,
        "class_section": resolved_class or None,
        "selected_pages": selected_pages,
        "vision_used": bool(extractor.last_vision_used),
        "security_status": sec_report.action_taken,
        "filesize": len(content_bytes),
        "extracted_text_preview": safe_text[:500] if safe_text else "",
        "events_count": len(outcome["events"]),
        "saved_count": outcome["saved_count"],
        "synced_count": outcome["synced_count"],
        "events": outcome["events"],
    }


# =============================================================================
# 9. INFORMATION SECURITY CENTER ENDPOINTS
# =============================================================================
@router.get("/security/overview")
def get_security_overview(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    s = user.settings
    chain_status = verify_audit_chain(db)

    incidents = db.query(SecurityIncident).filter(
        SecurityIncident.user_id == user.id
    ).order_by(SecurityIncident.created_at.desc()).limit(25).all()

    audit_logs = db.query(SecurityAuditLog).filter(
        SecurityAuditLog.user_id == user.id
    ).order_by(SecurityAuditLog.id.desc()).limit(30).all()

    sessions = db.query(UserSession).filter(
        UserSession.user_id == user.id,
        UserSession.is_active == True
    ).order_by(UserSession.last_seen_at.desc()).all()

    current_sid = request.session.get("sid")
    dashboard = security_dashboard_stats(db, user.id)
    blocked_count = dashboard["total_blocked"]

    return {
        "encryption_key_epoch": (s.encryption_key_epoch if s else 1) or 1,
        "encrypt_pii_at_rest": bool(s.encrypt_pii_at_rest) if s and s.encrypt_pii_at_rest is not None else True,
        "strict_prompt_guard": bool(s.strict_prompt_guard) if s and s.strict_prompt_guard is not None else True,
        "pin_enabled": bool(s and s.pin_hash),
        "totp_enabled": bool(s and s.totp_enabled),
        "session_timeout_minutes": (s.session_timeout_minutes if s else 120) or 120,
        "audit_chain": chain_status,
        "blocked_threats_count": blocked_count,
        "dashboard": dashboard,
        "login_activity": login_activity(db, user.id),
        "incidents": [
            {
                "id": inc.id,
                "source_type": inc.source_type,
                "source_ref": inc.source_ref,
                "threat_type": inc.threat_type,
                "severity": inc.severity,
                "risk_score": inc.risk_score,
                "indicators": json.loads(inc.indicators_json) if inc.indicators_json else [],
                "action_taken": inc.action_taken,
                "created_at": inc.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            }
            for inc in incidents
        ],
        "audit_logs": [
            {
                "id": a.id,
                "event_type": a.event_type,
                "severity": a.severity,
                "ip_address": a.ip_address,
                "details": json.loads(a.details_json) if a.details_json else {},
                "prev_hash_short": a.prev_hash[:12] + "...",
                "entry_hash_short": a.entry_hash[:12] + "...",
                "created_at": a.created_at.strftime("%Y-%m-%d %H:%M:%S"),
            }
            for a in audit_logs
        ],
        "sessions": [
            {
                "id": sess.id,
                "device_label": sess.device_label or "Browser Session",
                "ip_address": sess.ip_address,
                "is_current": (sess.session_id == current_sid),
                "last_seen_at": sess.last_seen_at.strftime("%Y-%m-%d %H:%M:%S"),
                "expires_at": sess.expires_at.strftime("%Y-%m-%d %H:%M:%S"),
            }
            for sess in sessions
        ],
    }


@router.post("/security/verify-chain")
def verify_security_audit_chain(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    result = verify_audit_chain(db)
    return result


@router.post("/security/test-guard")
def run_security_guard_simulation(
    req: GuardTestRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Tests Prompt Injection, Phishing & Spoofing detection on custom input without calling LLM."""
    strict_guard = True if not user.settings or user.settings.strict_prompt_guard is None else bool(user.settings.strict_prompt_guard)
    report = scan_email_security(
        subject=req.subject,
        sender=req.sender,
        body_text=req.body_text,
        strict_mode=strict_guard,
    )
    if report.indicators:
        record_security_incident(
            db=db,
            user_id=user.id,
            source_type="security_probe",
            source_ref=req.subject[:80],
            threat_type=report.threat_type or "suspicious_input",
            severity=report.severity,
            risk_score=report.risk_score,
            indicators=report.indicators,
            action_taken=report.action_taken,
            request=request,
        )
    return {
        "risk_score": report.risk_score,
        "severity": report.severity,
        "action_taken": report.action_taken,
        "is_blocked": report.is_blocked,
        "threat_type": report.threat_type,
        "indicators": report.indicators,
        "sanitized_body": report.sanitized_body,
    }


@router.post("/security/checker/text")
def check_suspicious_text(
    req: ThreatCheckTextRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Phishing/link checker: inspects pasted text, stores nothing of it."""
    text = (req.text or "").strip()
    if not text:
        raise HTTPException(status_code=400, detail="Paste an email or link to check.")
    if len(text) > 20000:
        raise HTTPException(status_code=413, detail="Text is too long (max 20,000 characters).")
    strict_guard = True if not user.settings or user.settings.strict_prompt_guard is None else bool(user.settings.strict_prompt_guard)
    result = check_text_security(text, strict_mode=strict_guard)
    record_security_event(db, user.id, "threat_checker_used", "info", {
        "kind": "text", "verdict": result["verdict"],
        "risk_score": result["risk_score"],
    }, request=request)
    return result


@router.post("/security/checker/file")
async def check_suspicious_file(
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """File checker: validates in memory only; never stored or executed."""
    content_bytes = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content_bytes) > MAX_UPLOAD_BYTES:
        result = {
            "kind": "file", "verdict": "Blocked", "risk_score": 70,
            "reasons": [f"File exceeds maximum allowed size ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)."],
            "file_name": Path(file.filename or "upload").name,
            "detected_type": "oversized", "size_bytes": len(content_bytes),
            "sha256": "",
        }
    else:
        result = check_file_security(file.filename or "upload", content_bytes,
                                     file.content_type or "")
    record_security_event(db, user.id, "threat_checker_used", "info", {
        "kind": "file", "verdict": result["verdict"],
        "risk_score": result["risk_score"],
    }, request=request)
    return result


@router.get("/security/report.csv")
def download_security_report(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """One-click CSV of the signed-in user's own security incidents."""
    csv_text = build_security_report_csv(db, user.id)
    record_security_event(db, user.id, "security_report_exported", "info", {},
                          request=request)
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition":
                'attachment; filename="scheduleagent-security-report.csv"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/security/settings")
def update_security_preferences(
    req: SecuritySettingsRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    s = user.settings
    if not s:
        s = UserSettings(user_id=user.id)
        db.add(s)
    if req.encrypt_pii_at_rest is not None:
        s.encrypt_pii_at_rest = req.encrypt_pii_at_rest
    if req.strict_prompt_guard is not None:
        s.strict_prompt_guard = req.strict_prompt_guard
    if req.session_timeout_minutes is not None:
        s.session_timeout_minutes = max(5, min(1440, req.session_timeout_minutes))
    db.commit()
    record_security_event(db, user.id, "security_policy_updated", "info", {
        "encrypt_pii_at_rest": s.encrypt_pii_at_rest,
        "strict_prompt_guard": s.strict_prompt_guard,
        "session_timeout_minutes": s.session_timeout_minutes,
    }, request=request)
    return {"status": "success", "message": "Security policy updated."}


@router.post("/security/pin")
def configure_security_pin(
    req: PinSetupRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    s = user.settings
    if not s:
        s = UserSettings(user_id=user.id)
        db.add(s)
        db.flush()

    if req.action == "remove":
        _require_step_up_if_enabled(user, request, req.current_code)
        s.pin_hash = None
        db.commit()
        record_security_event(db, user.id, "pin_removed", "warning", {}, request=request)
        return {"status": "success", "pin_enabled": False}

    if s.pin_hash:
        _require_step_up_if_enabled(user, request, req.current_code)

    pin_val = (req.pin or "").strip()
    if not pin_val.isdigit() or not (4 <= len(pin_val) <= 8):
        raise HTTPException(status_code=400, detail="PIN must be 4 to 8 numeric digits.")

    s.pin_hash = hash_pin(pin_val)
    db.commit()
    record_security_event(db, user.id, "pin_configured", "info", {}, request=request)
    return {"status": "success", "pin_enabled": True}


# Pending TOTP secrets live server-side only. The session cookie is signed
# but readable, so the secret itself must never go in it - only an opaque
# id with a short expiry. NOTE: in-memory store assumes a single instance;
# move to DB/Redis before running multiple workers.
_PENDING_TOTP: Dict[str, Dict[str, Any]] = {}
_PENDING_TOTP_TTL_SECONDS = 600


def _purge_expired_pending_totp():
    import time as _time
    now_ts = _time.time()
    for key in [k for k, v in _PENDING_TOTP.items() if v["expires_at"] <= now_ts]:
        _PENDING_TOTP.pop(key, None)


@router.post("/security/totp/setup")
def setup_totp_2fa(request: Request, user: User = Depends(get_current_user)):
    import secrets as _secrets
    import time as _time
    _purge_expired_pending_totp()
    # Drop any previous pending setup for this user.
    for key in [k for k, v in _PENDING_TOTP.items() if v["user_id"] == user.id]:
        _PENDING_TOTP.pop(key, None)
    secret = generate_totp_secret()
    pending_id = _secrets.token_urlsafe(24)
    _PENDING_TOTP[pending_id] = {
        "user_id": user.id,
        "secret": secret,
        "expires_at": _time.time() + _PENDING_TOTP_TTL_SECONDS,
    }
    request.session.pop("pending_totp_secret", None)  # legacy cookie cleanup
    request.session["pending_totp_id"] = pending_id
    uri = get_totp_uri(user.email, secret, issuer="ScheduleAgent")
    return {"secret": secret, "otpauth_uri": uri}


@router.post("/security/totp/enable")
def enable_totp_2fa(
    req: TotpVerifyRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    _purge_expired_pending_totp()
    pending_id = request.session.get("pending_totp_id")
    pending = _PENDING_TOTP.get(pending_id) if pending_id else None
    pending_secret = pending["secret"] if pending and pending["user_id"] == user.id else None
    if not pending_secret:
        raise HTTPException(status_code=400, detail="No pending 2FA setup found (or it expired). Click Setup 2FA first.")
    if not verify_totp(pending_secret, req.code):
        raise HTTPException(status_code=400, detail="Invalid 6-digit Authenticator code.")

    s = user.settings
    if not s:
        s = UserSettings(user_id=user.id)
        db.add(s)
        db.flush()
    epoch = s.encryption_key_epoch or 1
    s.totp_secret_enc = encrypt_token(pending_secret, epoch=epoch)
    s.totp_enabled = True
    _PENDING_TOTP.pop(pending_id, None)
    request.session.pop("pending_totp_id", None)
    request.session.pop("pending_totp_secret", None)
    db.commit()
    record_security_event(db, user.id, "totp_enabled", "info", {}, request=request)
    return {"status": "success", "totp_enabled": True}


@router.post("/security/totp/disable")
def disable_totp_2fa(
    req: TotpVerifyRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    _require_step_up_if_enabled(user, request, req.code)
    if user.settings:
        user.settings.totp_enabled = False
        user.settings.totp_secret_enc = None
        db.commit()
    record_security_event(db, user.id, "totp_disabled", "warning", {}, request=request)
    return {"status": "success", "totp_enabled": False}


@router.post("/security/rotate-key")
def api_rotate_key(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_step_up_if_enabled(user, request)
    res = rotate_user_encryption_key(db, user, request=request)
    return {"status": "success", **res}


@router.post("/security/backup/export")
def api_export_backup(
    req: BackupExportRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    _require_step_up_if_enabled(user, request, req.security_code)
    try:
        encrypted_bytes = export_encrypted_backup(db, user, req.passphrase)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    record_security_event(db, user.id, "encrypted_backup_exported", "info", {}, request=request)
    filename = f"scheduleagent_backup_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.sagent"
    return Response(
        content=encrypted_bytes,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/security/backup/import")
async def api_import_backup(
    request: Request,
    file: UploadFile = File(...),
    passphrase: str = Form(...),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    _require_step_up_if_enabled(user, request)
    raw = await file.read()
    try:
        restored_count = import_encrypted_backup(db, user, raw, passphrase)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    record_security_event(db, user.id, "encrypted_backup_restored", "info", {"restored_events": restored_count}, request=request)
    return {"status": "success", "restored_events": restored_count}


@router.post("/security/sessions/revoke-all")
def api_revoke_sessions(request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _require_step_up_if_enabled(user, request)
    current_sid = request.session.get("sid")
    revoked = revoke_all_user_sessions(db, user.id, except_sid=current_sid)
    record_security_event(db, user.id, "sessions_revoked", "warning", {"revoked_count": revoked}, request=request)
    return {"status": "success", "revoked_count": revoked}
