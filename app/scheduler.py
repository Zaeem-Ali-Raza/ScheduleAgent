import logging
from datetime import datetime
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

# Track dispatched reminders in-memory: {(event_id, reminder_tag)}
_SENT_REMINDERS: set = set()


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


def check_upcoming_event_reminders():
    """Checks every minute for upcoming events and dispatches Web Push reminders."""
    from app.push_service import send_push_notification
    db: Session = SessionLocal()
    try:
        users = db.query(User).all()
        for u in users:
            s = u.settings or UserSettings(user_id=u.id)
            tz_name = s.timezone or "Asia/Karachi"
            try:
                tz = ZoneInfo(tz_name)
            except Exception:
                tz = ZoneInfo("Asia/Karachi")
            now_local = datetime.now(tz).replace(tzinfo=None)

            rem1 = s.reminder_minutes_1 or 1440
            rem2 = s.reminder_minutes_2 or 60

            events = db.query(ExtractedEvent).filter(
                ExtractedEvent.user_id == u.id,
                ExtractedEvent.status.in_(["approved", "added", "pending"]),
                ExtractedEvent.start_time.isnot(None),
            ).all()

            for ev in events:
                if not ev.date or not ev.start_time:
                    continue
                try:
                    ev_dt = datetime.strptime(f"{ev.date} {ev.start_time}", "%Y-%m-%d %H:%M")
                except ValueError:
                    continue

                mins_left = (ev_dt - now_local).total_seconds() / 60.0
                if mins_left < -5:
                    continue

                tag = None
                if 0 <= mins_left <= rem2:
                    tag = "imminent"
                elif rem2 < mins_left <= rem1:
                    tag = "upcoming_day"

                if tag and (ev.id, tag) not in _SENT_REMINDERS:
                    _SENT_REMINDERS.add((ev.id, tag))
                    human_left = f"in {int(round(mins_left))} min" if mins_left < 90 else f"in {int(round(mins_left / 60))} hr"
                    delivered = send_push_notification(
                        user_id=u.id,
                        title=f"⏰ Reminder: {ev.title}",
                        body=f"Starts {human_left} ({ev.date} at {ev.start_time}){' • ' + ev.location if ev.location else ''}",
                        url="/calendar-view",
                        db=db,
                    )
                    if delivered > 0:
                        db.add(AgentLog(
                            user_id=u.id,
                            stage="action",
                            level="info",
                            message=f"Sent Web Push reminder ({tag}) for '{ev.title}' ({ev.date} {ev.start_time}).",
                        ))
                        db.commit()
    except Exception as e:
        logger.error(f"[REMINDER CHECK ERROR] {e}")
    finally:
        db.close()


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
