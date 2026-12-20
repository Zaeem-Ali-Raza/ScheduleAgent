import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.database import SessionLocal, Base, engine
from app.models import User, UserSettings, ExtractedEvent, CalendarEvent
from agent.actions import CalendarActionService
from app.scheduler import start_scheduler, shutdown_scheduler, scheduler

def verify_phase6():
    print("==================================================")
    print("Testing Phase 6: Calendar Actions, Push & PWA")
    print("==================================================")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        user = db.query(User).filter(User.email == "student.demo@university.edu").first()
        if not user:
            user = User(email="student.demo@university.edu", name="Demo Student")
            db.add(user)
            db.commit()
            db.refresh(user)

        # 1. Test Calendar Action Service
        print("\n--- Part 1: Calendar Action & Deduplication ---")
        ev = db.query(ExtractedEvent).filter(ExtractedEvent.user_id == user.id).first()
        if not ev:
            ev = ExtractedEvent(
                user_id=user.id,
                title="CSC262 AI Midterm Exam",
                event_type="exam",
                course="CSC262",
                date="2026-12-05",
                start_time="09:00",
                end_time="11:00",
                location="Auditorium A",
                status="approved"
            )
            db.add(ev)
            db.commit()
            db.refresh(ev)

        action_svc = CalendarActionService(user, db)
        cal_rec = action_svc.sync_event_to_google_calendar(ev)
        assert cal_rec is not None
        print(f"[OK] Event synced to Calendar! ID: {cal_rec.google_event_id}")
        assert ev.status == "added"

        # Test Deduplication: sync the exact same event again
        cal_rec_duplicate = action_svc.sync_event_to_google_calendar(ev)
        assert cal_rec_duplicate.google_event_id == cal_rec.google_event_id
        print(f"[OK] Deduplication verified: returned existing Calendar ID {cal_rec_duplicate.google_event_id}")

        # 2. Test PWA Files
        print("\n--- Part 2: PWA Manifest, Icons & Service Worker ---")
        manifest_path = Path("static/manifest.json")
        sw_path = Path("static/service-worker.js")
        icon192 = Path("static/icons/icon-192.png")
        icon512 = Path("static/icons/icon-512.png")

        assert manifest_path.exists(), "manifest.json missing!"
        assert sw_path.exists(), "service-worker.js missing!"
        assert icon192.exists(), "icon-192.png missing!"
        assert icon512.exists(), "icon-512.png missing!"
        print(f"[OK] All PWA assets present: manifest ({manifest_path.stat().st_size} bytes), SW ({sw_path.stat().st_size} bytes), Icons 192/512 verified.")

        # 3. Test APScheduler Background Inbox Loop
        print("\n--- Part 3: Background APScheduler Loop ---")
        start_scheduler(default_interval_minutes=10)
        assert scheduler.running, "Scheduler should be active!"
        job = scheduler.get_job("periodic_inbox_scanner")
        assert job is not None, "Scanner job not found!"
        print(f"[OK] APScheduler verified: active job '{job.name}' with trigger: {job.trigger}")
        shutdown_scheduler()
        print("[OK] APScheduler shutdown clean.")

        print("\n[SUCCESS] Phase 6 Calendar Actions, Deduplication, PWA & Scheduler verified completely!")

    finally:
        db.close()

if __name__ == "__main__":
    verify_phase6()
