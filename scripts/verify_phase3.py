import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.database import SessionLocal, Base, engine
from app.models import User, UserSettings
from agent.perception import PerceptionStage
from agent.rules import RelevanceFilter
from agent.extractor import ScheduleExtractor

def verify_rules_and_extractor():
    print("==================================================")
    print("Testing Phase 3: Rules Filter & Schedule Extractor")
    print("==================================================")
    
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        user = db.query(User).filter(User.email == "demo.test@example.com").first()
        if not user:
            user = User(email="demo.test@example.com", name="Phase 3 Tester")
            db.add(user)
            db.commit()
            db.refresh(user)

        settings = UserSettings(user_id=user.id)
        rules_filter = RelevanceFilter(settings)
        extractor = ScheduleExtractor() # Uses fallback rules if GEMINI_API_KEY is offline or rate limited

        stage = PerceptionStage(user, db)
        perceptions = stage.fetch_demo_messages()
        assert len(perceptions) >= 7

        accepted_count = 0
        rejected_count = 0
        all_extracted_events = []

        print("\n--- Part 1: Rule-Based Relevance Filter Evaluation ---")
        for p in perceptions:
            res = rules_filter.evaluate(p)
            status_tag = "[ACCEPTED]" if res.is_relevant else "[REJECTED]"
            print(f"\n{status_tag} {p.message_id}")
            print(f"  Subject: '{p.subject}'")
            print(f"  Score:   {res.score:.2f} | Reason: {res.reason}")

            if res.is_relevant:
                accepted_count += 1
                # Run Extractor on relevant emails
                extracted = extractor.extract_events(p)
                all_extracted_events.extend(extracted)
                print(f"  -> Extracted {len(extracted)} event candidate(s):")
                for ev in extracted:
                    t_range = f"{ev.start_time or 'All-day'} - {ev.end_time or ''}"
                    print(f"     * [{ev.event_type.upper()}] {ev.title} ({ev.course or 'N/A'}) on {ev.date} @ {t_range} in {ev.location or 'N/A'} (Source: {ev.extraction_source})")
            else:
                rejected_count += 1
                assert "004_spam" in p.message_id, f"Unexpected rejection for {p.message_id}"

        # Verify Assertions
        print("\n--- Part 2: Verification of Results ---")
        print(f"Total Evaluated: {len(perceptions)}")
        print(f"Accepted: {accepted_count} | Rejected: {rejected_count}")
        print(f"Total Extracted Events: {len(all_extracted_events)}")

        assert rejected_count >= 1, "Spam promotion email should be rejected!"
        assert accepted_count >= 6, "All legitimate schedule emails should be accepted!"
        assert len(all_extracted_events) >= 8, f"Expected multi-event extraction from datesheet + single events (got {len(all_extracted_events)})"

        # Check multi-event datesheet results
        datesheet_events = [e for e in all_extracted_events if e.source_attachment == "midterm_datesheet_fall2026.pdf"]
        print(f"[OK] Multi-row Datesheet produced {len(datesheet_events)} distinct exams:")
        for de in datesheet_events:
            print(f"     - {de.title}: {de.date} {de.start_time}-{de.end_time} ({de.location})")
        assert len(datesheet_events) == 4, "Datesheet PDF should yield 4 exams!"

        # Check relative date event
        rel_events = [e for e in all_extracted_events if e.source_email_id == "msg_sample_007_relative_date"]
        assert len(rel_events) >= 1
        print(f"[OK] Relative date 'next Monday' resolved to: {rel_events[0].date}")
        assert rel_events[0].date == "2026-11-23", f"Expected 2026-11-23, got {rel_events[0].date}"

        print("\n[SUCCESS] Phase 3 Rules Filter & Extractor fully verified and passing!")

    finally:
        db.close()

if __name__ == "__main__":
    verify_rules_and_extractor()
