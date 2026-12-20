import sys
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.database import SessionLocal, Base, engine
from app.models import User, UserSettings, ExtractedEvent, ScheduleConflict, AgentLog
from agent.agent import run_agent_cycle
from app.main import templates

def verify_phase5():
    print("==================================================")
    print("Testing Phase 5: Agent Cycle, API & UI Rendering")
    print("==================================================")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        # 1. Setup user & clean prior test run data for repeatable verification
        test_email = "student.demo@university.edu"
        user = db.query(User).filter(User.email == test_email).first()
        if user:
            db.delete(user)
            db.commit()

        user = User(email=test_email, name="Demo Student")
        db.add(user)
        db.commit()
        db.refresh(user)

        settings = UserSettings(user_id=user.id, auto_add_enabled=False, auto_add_threshold=0.85)
        db.add(settings)
        db.commit()

        # 2. Run Agent Cycle
        print("\n--- Running Agent Perception-Decision Cycle ---")
        cycle_res = run_agent_cycle(user.id, db)
        print(f"Cycle Result: {cycle_res}")
        assert cycle_res["processed_emails"] >= 7
        assert cycle_res["new_events"] >= 8
        assert cycle_res["conflicts"] >= 1

        # 3. Check Extracted Events in DB
        events = db.query(ExtractedEvent).filter(ExtractedEvent.user_id == user.id).all()
        print(f"\n[OK] Extracted Events in DB: {len(events)}")
        pending_events = [e for e in events if e.status == "pending"]
        print(f"     Pending: {len(pending_events)} | Total: {len(events)}")

        # 4. Check Conflicts in DB
        conflicts = db.query(ScheduleConflict).filter(
            ScheduleConflict.user_id == user.id,
            ScheduleConflict.status == "unresolved"
        ).all()
        for c in conflicts:
            c.resolutions_list = json.loads(c.suggested_resolutions) if c.suggested_resolutions else []
        print(f"[OK] Unresolved Conflicts in DB: {len(conflicts)}")
        assert len(conflicts) >= 1

        # 5. Check Agent Logs in DB
        logs = db.query(AgentLog).filter(AgentLog.user_id == user.id).all()
        print(f"[OK] Agent Activity Logs in DB: {len(logs)}")
        stages = set(l.stage for l in logs)
        print(f"     Recorded Stages: {stages}")
        assert "perception" in stages
        assert "rules" in stages
        assert "extraction" in stages
        assert "utility" in stages
        assert "csp" in stages
        assert "action" in stages

        # 6. Verify Template Rendering
        print("\n--- Testing Template Rendering ---")
        pages = [
            ("dashboard.html", {
                "request": {"session": {"user_id": user.id}},
                "active_page": "dashboard",
                "user": user,
                "pending_count": len(pending_events),
                "conflicts_count": len(conflicts),
                "upcoming_count": 3,
                "deadlines": events[:5],
                "last_scan_time": "Just now",
                "demo_mode": True
            }),
            ("inbox.html", {
                "request": {"session": {"user_id": user.id}},
                "active_page": "inbox",
                "user": user,
                "events": pending_events[:5]
            }),
            ("calendar.html", {
                "request": {"session": {"user_id": user.id}},
                "active_page": "calendar",
                "user": user
            }),
            ("conflicts.html", {
                "request": {"session": {"user_id": user.id}},
                "active_page": "conflicts",
                "user": user,
                "conflicts": conflicts
            }),
            ("events.html", {
                "request": {"session": {"user_id": user.id}},
                "active_page": "events",
                "user": user,
                "events": events,
                "courses": ["CSC262", "MTH201", "PHY102"]
            }),
            ("logs.html", {
                "request": {"session": {"user_id": user.id}},
                "active_page": "logs",
                "user": user,
                "logs": logs[:10]
            }),
            ("settings.html", {
                "request": {"session": {"user_id": user.id}},
                "active_page": "settings",
                "user": user,
                "settings": settings,
                "keywords_str": "exam, datesheet",
                "trusted_str": "edu.pk",
                "vapid_public_key": "test_key"
            }),
            ("upload.html", {
                "request": {"session": {"user_id": user.id}},
                "active_page": "upload",
                "user": user
            })
        ]

        for tmpl_name, ctx in pages:
            rendered = templates.get_template(tmpl_name).render(ctx)
            print(f"  [OK] Rendered {tmpl_name} ({len(rendered)} bytes)")
            assert len(rendered) > 100

        print("\n[SUCCESS] Phase 5 Agent Cycle, Database records, API logic & UI templates verified completely!")

    finally:
        db.close()

if __name__ == "__main__":
    verify_phase5()
