from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
import json
import re
from fastapi import APIRouter, Request, Depends
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from app import config
from app.config import BASE_DIR, VAPID_PUBLIC_KEY, decrypt_pii
from app.database import get_db
from app.auth import get_current_user_optional, connected_google_email, google_account_mismatch
from app.models import (
    User, UserSettings, ExtractedEvent, ScheduleConflict,
    AgentLog, ProcessedEmail, SecurityIncident, SecurityAuditLog, UserSession
)
from app.security import (
    get_or_create_csrf_token, verify_audit_chain,
    security_dashboard_stats, login_activity,
)


def format_time_12h(value: str) -> str:
    """Formats 'HH:MM' 24-hour string into 'h:MM AM/PM' 12-hour display format."""
    if not value:
        return ""
    text = str(value).strip()
    m = re.match(r"^(\d{1,2}):(\d{2})$", text)
    if not m:
        return text
    hour = int(m.group(1))
    minute = int(m.group(2))
    if hour > 23 or minute > 59:
        return text
    period = "AM" if hour < 12 else "PM"
    h12 = hour % 12 or 12
    return f"{h12}:{minute:02d} {period}"


def format_times_in_text_12h(text: str) -> str:
    """Converts any standalone HH:MM occurrences inside descriptions/actions to 12-hour AM/PM."""
    if not text:
        return ""
    return re.sub(
        r"\b([01]?\d|2[0-3]):([0-5]\d)\b(?!\s*(?:AM|PM))",
        lambda m: format_time_12h(m.group(0)),
        str(text),
        flags=re.IGNORECASE,
    )


templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
templates.env.filters["fmt12"] = format_time_12h
templates.env.filters["fmt12_text"] = format_times_in_text_12h
router = APIRouter(tags=["pages"])


def _render(request: Request, name: str, context: dict):
    ctx = dict(context)
    ctx.setdefault("csrf_token", get_or_create_csrf_token(request))
    ctx.setdefault("demo_mode", config.DEMO_MODE)
    return templates.TemplateResponse(request=request, name=name, context=ctx)


def require_login(request: Request):
    user_id = request.session.get("user_id")
    if not user_id:
        return RedirectResponse("/?error=Please%20sign%20in%20first")
    return None


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")

    tz_name = (user.settings.timezone if user.settings else "Asia/Karachi") or "Asia/Karachi"
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = ZoneInfo("Asia/Karachi")
    now_local = datetime.now(tz).replace(tzinfo=None)
    today_str = now_local.strftime("%Y-%m-%d")
    next_week_str = (now_local + timedelta(days=7)).strftime("%Y-%m-%d")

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

    deadlines = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status.in_(["pending", "approved", "added", "conflict"]),
        ExtractedEvent.date >= today_str
    ).order_by(ExtractedEvent.date.asc(), ExtractedEvent.start_time.asc()).limit(5).all()

    # In-app reminders for events occurring today or within the next 24 hours
    today_alerts = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status.in_(["pending", "approved", "added"]),
        ExtractedEvent.date == today_str
    ).order_by(ExtractedEvent.start_time.asc()).all()

    last_log = db.query(AgentLog).filter(
        AgentLog.user_id == user.id,
        AgentLog.stage == "action"
    ).order_by(AgentLog.created_at.desc()).first()

    # Google is connected when the account is linked to a Google identity
    # or an OAuth refresh token is stored. Only the boolean reaches the
    # template -- never any token material.
    google_connected = bool(
        getattr(user, "google_id", None)
        or (getattr(user, "token", None) is not None
            and getattr(user.token, "encrypted_refresh_token", None))
    )
    google_email = connected_google_email(user, db)
    google_mismatch = google_account_mismatch(user, db)
    next_event = next(
        (d for d in deadlines if d.status in ("approved", "added")),
        deadlines[0] if deadlines else None,
    )

    return _render(request, "dashboard.html", {
        "active_page": "dashboard",
        "user": user,
        "google_connected": google_connected,
        "google_email": google_email,
        "google_mismatch": google_mismatch,
        "next_event": next_event,
        "pending_count": pending_count,
        "conflicts_count": conflicts_count,
        "upcoming_count": upcoming_count,
        "deadlines": deadlines,
        "today_alerts": today_alerts,
        "last_scan_time": last_log.created_at.strftime("%Y-%m-%d %H:%M") if last_log else "Never",
        "demo_mode": config.DEMO_MODE
    })


@router.get("/inbox", response_class=HTMLResponse)
def inbox_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")

    pending_events = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status == "pending"
    ).order_by(ExtractedEvent.date.asc()).all()

    epoch = (user.settings.encryption_key_epoch if user.settings else 1) or 1
    # Enrich events with parsed priority breakdowns & decrypted description
    for ev in pending_events:
        ev.breakdown = json.loads(ev.priority_breakdown) if ev.priority_breakdown else {}
        ev.plain_description = decrypt_pii(ev.description or "", epoch=epoch)

    return _render(request, "inbox.html", {
        "active_page": "inbox",
        "user": user,
        "events": pending_events
    })


@router.get("/calendar", response_class=HTMLResponse)
@router.get("/calendar-view", response_class=HTMLResponse)
def calendar_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")

    return _render(request, "calendar.html", {
        "active_page": "calendar",
        "user": user
    })


@router.get("/conflicts", response_class=HTMLResponse)
@router.get("/conflicts-view", response_class=HTMLResponse)
def conflicts_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")

    conflicts = db.query(ScheduleConflict).filter(
        ScheduleConflict.user_id == user.id,
        ScheduleConflict.status == "unresolved"
    ).all()

    for c in conflicts:
        c.ev1 = db.query(ExtractedEvent).filter(ExtractedEvent.id == c.event1_id).first()
        c.ev2 = db.query(ExtractedEvent).filter(ExtractedEvent.id == c.event2_id).first()
        c.resolutions_list = json.loads(c.suggested_resolutions) if c.suggested_resolutions else []

    return _render(request, "conflicts.html", {
        "active_page": "conflicts",
        "user": user,
        "conflicts": conflicts
    })


@router.get("/events", response_class=HTMLResponse)
@router.get("/events-view", response_class=HTMLResponse)
def events_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")

    all_events = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id
    ).order_by(ExtractedEvent.date.asc()).all()

    epoch = (user.settings.encryption_key_epoch if user.settings else 1) or 1
    for ev in all_events:
        ev.plain_description = decrypt_pii(ev.description or "", epoch=epoch)
    courses = sorted(list(set(e.course for e in all_events if e.course)))

    return _render(request, "events.html", {
        "active_page": "events",
        "user": user,
        "events": all_events,
        "courses": courses
    })


@router.get("/logs", response_class=HTMLResponse)
@router.get("/logs-view", response_class=HTMLResponse)
def logs_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")

    logs = db.query(AgentLog).filter(
        AgentLog.user_id == user.id
    ).order_by(AgentLog.created_at.desc()).limit(60).all()

    return _render(request, "logs.html", {
        "active_page": "logs",
        "user": user,
        "logs": logs
    })


@router.get("/settings", response_class=HTMLResponse)
@router.get("/settings-view", response_class=HTMLResponse)
def settings_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")

    s = user.settings or UserSettings(user_id=user.id)
    keywords_list = json.loads(s.keywords) if s.keywords else []
    trusted_list = json.loads(s.trusted_senders) if s.trusted_senders else []

    return _render(request, "settings.html", {
        "active_page": "settings",
        "user": user,
        "settings": s,
        "keywords_str": ", ".join(keywords_list),
        "trusted_str": ", ".join(trusted_list),
        "vapid_public_key": VAPID_PUBLIC_KEY
    })


@router.get("/upload", response_class=HTMLResponse)
@router.get("/upload-view", response_class=HTMLResponse)
def upload_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")

    return _render(request, "upload.html", {
        "active_page": "upload",
        "user": user
    })


@router.get("/security", response_class=HTMLResponse)
@router.get("/security-view", response_class=HTMLResponse)
def security_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")

    s = user.settings or UserSettings(user_id=user.id)
    chain_status = verify_audit_chain(db)

    incidents = db.query(SecurityIncident).filter(
        SecurityIncident.user_id == user.id
    ).order_by(SecurityIncident.created_at.desc()).limit(25).all()
    for inc in incidents:
        inc.indicators_list = json.loads(inc.indicators_json) if inc.indicators_json else []

    audit_logs = db.query(SecurityAuditLog).filter(
        SecurityAuditLog.user_id == user.id
    ).order_by(SecurityAuditLog.id.desc()).limit(30).all()
    for log_row in audit_logs:
        log_row.details_dict = json.loads(log_row.details_json) if log_row.details_json else {}

    sessions = db.query(UserSession).filter(
        UserSession.user_id == user.id,
        UserSession.is_active == True
    ).order_by(UserSession.last_seen_at.desc()).all()

    dashboard = security_dashboard_stats(db, user.id)
    return _render(request, "security.html", {
        "active_page": "security",
        "user": user,
        "settings": s,
        "chain_status": chain_status,
        "incidents": incidents,
        "audit_logs": audit_logs,
        "sessions": sessions,
        "current_sid": request.session.get("sid"),
        "blocked_count": dashboard["total_blocked"],
        "dashboard": dashboard,
        "login_activity": login_activity(db, user.id),
    })


@router.get("/security-checker", response_class=HTMLResponse)
@router.get("/phishing-checker", response_class=HTMLResponse)
def threat_checker_page(request: Request, db: Session = Depends(get_db)):
    user = get_current_user_optional(request, db)
    if not user:
        return RedirectResponse("/?error=Please%20sign%20in%20first")
    return _render(request, "checker.html", {
        "active_page": "checker",
        "user": user,
    })


@router.get("/privacy", response_class=HTMLResponse)
def privacy_page(request: Request, user: User = Depends(get_current_user_optional)):
    return _render(request, "privacy.html", {"active_page": "privacy", "user": user})


@router.get("/terms", response_class=HTMLResponse)
def terms_page(request: Request, user: User = Depends(get_current_user_optional)):
    return _render(request, "terms.html", {"active_page": "terms", "user": user})
