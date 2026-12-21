import logging
from datetime import datetime, timedelta
from typing import Callable, List, Optional
from zoneinfo import ZoneInfo
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from sqlalchemy.orm import Session

from app.database import SessionLocal
from app.models import User, UserSettings, ExtractedEvent, AgentLog
from agent.agent import run_agent_cycle

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ScheduleAgentScheduler")

scheduler = BackgroundScheduler(daemon=True)

# In-memory cache of dispatched reminders {(event_id, tag)}. This is only a
# fast-path cache: the durable dedupe record is the AgentLog row written on
# successful delivery (see _reminder_already_sent), so a restart or a second
# check after cache loss does not re-send.
_SENT_REMINDERS: set = set()

_DEFAULT_REMINDER_1 = 1440  # 24h before, when the setting is NULL
_DEFAULT_REMINDER_2 = 60    # 1h before, when the setting is NULL
_ALL_DAY_REMINDER_HOUR = 9  # all-day events remind at 09:00 user-local


def run_all_user_scans():
    """Periodic job executed by APScheduler to scan inboxes for all registered users."""
    db: Session = SessionLocal()
    try:
        users = db.query(User).all()
        logger.info(f"[SCHEDULER] Running periodic inbox perception for {len(users)} user(s)...")
        for u in users:
            try:
                run_agent_cycle(u.id, db)
            except Exception as e:
                logger.error(f"[SCHEDULER ERROR] Failed scan for user {u.email}: {e}")
    finally:
        db.close()


def _reminder_marker(event_id: int, tag: str) -> str:
    return f"[reminder:event_id={event_id}:tag={tag}]"


def _reminder_already_sent(db: Session, user_id: int, event_id: int, tag: str) -> bool:
    """Durable dedupe: a delivered reminder leaves an AgentLog marker."""
    if (event_id, tag) in _SENT_REMINDERS:
        return True
    marker = _reminder_marker(event_id, tag).replace("_", r"\_")
    found = (
        db.query(AgentLog)
        .filter(
            AgentLog.user_id == user_id,
            AgentLog.stage == "action",
            AgentLog.message.like(f"%{marker}%", escape="\\"),
        )
        .first()
    )
    if found:
        _SENT_REMINDERS.add((event_id, tag))
        return True
    return False


def _thresholds(settings: Optional[UserSettings]):
    """(reminder_1, reminder_2) in minutes. NULL -> default, 0 -> off."""
    rem1 = settings.reminder_minutes_1 if settings else None
    rem2 = settings.reminder_minutes_2 if settings else None
    if rem1 is None:
        rem1 = _DEFAULT_REMINDER_1
    if rem2 is None:
        rem2 = _DEFAULT_REMINDER_2
    return rem1, rem2


def _due_tag(mins_left: float, rem1: int, rem2: int, is_all_day: bool,
             now_local: datetime, event_date_str: str) -> Optional[str]:
    """Which reminder (if any) is due for an event starting in mins_left."""
    if rem1 == 0 and rem2 == 0:
        return None  # reminders explicitly switched off
    if mins_left >= 0:
        if rem2 > 0 and mins_left <= rem2:
            return "imminent"
        if rem1 > 0 and mins_left <= rem1 and (rem2 == 0 or mins_left > rem2):
            return "upcoming_day"
        return None
    # All-day catch-up: the 09:00 moment has passed today (scheduler was
    # down / event approved late) - still remind once on the event day.
    if is_all_day and now_local.strftime("%Y-%m-%d") == event_date_str:
        return "all_day"
    return None


def check_upcoming_event_reminders(
    now: Optional[datetime] = None,
    db: Optional[Session] = None,
    send_fn: Optional[Callable] = None,
) -> List[dict]:
    """Checks for upcoming events and dispatches Web Push reminders.

    Rules (B-16 / S-24):
    - Only approved/added events remind - never pending review items.
    - Timed events remind at the user's two thresholds; a threshold of 0
      means that reminder is off (both 0 = no reminders at all).
    - All-day events (no start_time) are treated as starting 09:00 in the
      user's timezone on the event day, with a same-day catch-up if the
      09:00 window was missed.
    - Users with push_enabled=False are skipped.
    - A reminder is only marked sent when push delivery reports >0, so a
      failed delivery retries on the next minute tick.
    - Dedupe is DB-backed (AgentLog marker with event id + tag); the
      in-memory set is just a cache, so restarts don't duplicate.

    Testability: `now` (naive = user-local wall time, aware = converted
    per user), `db`, and `send_fn` can all be injected. Returns a list of
    {"event_id", "tag", "delivered"} for reminders attempted this run.
    """
    if send_fn is None:
        from app.push_service import send_push_notification as send_fn  # noqa: F811

    own_db = db is None
    if own_db:
        db = SessionLocal()
    dispatched: List[dict] = []
    try:
        users = db.query(User).all()
        for u in users:
            try:
                dispatched.extend(_remind_user(db, u, now, send_fn))
            except Exception as e:
                logger.error(f"[REMINDER ERROR] user {u.id}: {e}")
                db.rollback()
    except Exception as e:
        logger.error(f"[REMINDER CHECK ERROR] {e}")
    finally:
        if own_db:
            db.close()
    return dispatched


def _remind_user(db: Session, user: User, now: Optional[datetime], send_fn: Callable) -> List[dict]:
    settings = user.settings
    # Respect push_enabled; no settings row = never configured (allow).
    if settings is not None and settings.push_enabled is False:
        return []

    tz_name = (settings.timezone if settings else None) or "Asia/Karachi"
    try:
        tz = ZoneInfo(tz_name)
    except Exception:
        tz = ZoneInfo("Asia/Karachi")

    if now is None:
        now_local = datetime.now(tz).replace(tzinfo=None)
    elif now.tzinfo is not None:
        now_local = now.astimezone(tz).replace(tzinfo=None)
    else:
        now_local = now  # injected naive time = user-local wall time

    rem1, rem2 = _thresholds(settings)
    if rem1 == 0 and rem2 == 0:
        return []

    events = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status.in_(["approved", "added"]),
    ).all()

    dispatched = []
    for ev in events:
        if not ev.date:
            continue
        is_all_day = not ev.start_time
        start_time_str = ev.start_time or f"{_ALL_DAY_REMINDER_HOUR:02d}:00"
        try:
            ev_dt = datetime.strptime(f"{ev.date} {start_time_str}", "%Y-%m-%d %H:%M")
        except ValueError:
            continue

        mins_left = (ev_dt - now_local).total_seconds() / 60.0
        if mins_left > max(rem1, rem2):
            continue
        if mins_left < 0 and not is_all_day:
            continue
        if mins_left < 0 and is_all_day and now_local >= ev_dt + timedelta(days=1):
            continue

        tag = _due_tag(mins_left, rem1, rem2, is_all_day, now_local, ev.date)
        if not tag:
            continue
        if _reminder_already_sent(db, user.id, ev.id, tag):
            continue
        # All-day catch-up must not duplicate an imminent reminder that
        # already went out just before 09:00.
        if tag == "all_day" and _reminder_already_sent(db, user.id, ev.id, "imminent"):
            continue

        if is_all_day:
            when_text = f"{ev.date} (all day)"
            human_left = "today"
        else:
            when_text = f"{ev.date} at {ev.start_time}"
            human_left = (
                f"in {int(round(mins_left))} min" if mins_left < 90
                else f"in {int(round(mins_left / 60))} hr"
            )

        delivered = send_fn(
            user_id=user.id,
            title=f"⏰ Reminder: {ev.title}",
            body=f"Starts {human_left} ({when_text}){' • ' + ev.location if ev.location else ''}",
            url="/calendar-view",
            db=db,
        )
        dispatched.append({"event_id": ev.id, "tag": tag, "delivered": delivered})

        if delivered and delivered > 0:
            # Only now mark sent - durable AgentLog marker + cache. On
            # delivered == 0 nothing is recorded, so the next tick retries.
            _SENT_REMINDERS.add((ev.id, tag))
            db.add(AgentLog(
                user_id=user.id,
                stage="action",
                level="info",
                message=(
                    f"Sent Web Push reminder ({tag}) for '{ev.title}' "
                    f"({when_text}). {_reminder_marker(ev.id, tag)}"
                ),
            ))
            db.commit()
    return dispatched


def start_scheduler(default_interval_minutes: int = 10):
    """Starts the background inbox scanner and 1-minute reminder loop."""
    if not scheduler.running:
        scheduler.add_job(
            run_all_user_scans,
            trigger=IntervalTrigger(minutes=default_interval_minutes),
            id="periodic_inbox_scanner",
            replace_existing=True
        )
        scheduler.add_job(
            check_upcoming_event_reminders,
            trigger=IntervalTrigger(minutes=1),
            id="upcoming_event_reminders",
            replace_existing=True
        )
        scheduler.start()
        logger.info(f"[SCHEDULER START] Inbox scanner ({default_interval_minutes}m) & reminder watcher (1m) active.")


def shutdown_scheduler():
    """Gracefully shuts down the background scheduler."""
    if scheduler.running:
        scheduler.shutdown(wait=False)
        logger.info("[SCHEDULER STOP] Background scheduler stopped.")
