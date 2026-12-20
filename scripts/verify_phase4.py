import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.extractor import ExtractedEventCandidate
from agent.utility import UtilityEngine
from agent.csp import ScheduleCSP, TimeSlot

def verify_utility_and_csp():
    print("==================================================")
    print("Testing Phase 4: Utility Scoring & CSP Conflict Resolution")
    print("==================================================")

    # 1. Test Utility Engine
    utility_engine = UtilityEngine()

    test_candidates = [
        ExtractedEventCandidate(
            title="CSC262 Artificial Intelligence Midterm",
            event_type="exam",
            course="CSC262",
            date="2026-12-05",
            start_time="09:00",
            end_time="11:00",
            location="Auditorium A",
            description="Comprehensive midterm exam",
            source_email_id="msg_sample_001_datesheet_pdf",
            source_attachment="midterm_datesheet_fall2026.pdf"
        ),
        ExtractedEventCandidate(
            title="CSC262 Assignment 2 Deadline",
            event_type="assignment",
            course="CSC262",
            date="2026-12-06",
            start_time="23:59",
            end_time=None,
            location=None,
            description="Assignment on CSPs",
            source_email_id="msg_sample_002_assignment_deadline",
            source_attachment=None
        ),
        ExtractedEventCandidate(
            title="AI Lab Session Notice",
            event_type="notice",
            course="CSC262",
            date="2026-12-20",
            start_time=None,
            end_time=None,
            location=None,
            description="General announcement",
            source_email_id="msg_notice",
            source_attachment=None
        )
    ]

    print("\n--- Part 1: Utility Engine Scoring Evaluation ---")
    for cand in test_candidates:
        u_score = utility_engine.evaluate(cand, is_trusted_sender=True)
        print(f"\n* Event: '{cand.title}' ({cand.event_type})")
        print(f"  Confidence:     {u_score.confidence:.2f} ({u_score.confidence_breakdown})")
        print(f"  Priority Level: {u_score.priority.upper()} (Score: {u_score.priority_score:.2f})")
        print(f"  Explanation:    {u_score.explanation}")

        # Assertions
        assert 0.0 <= u_score.confidence <= 1.0
        assert u_score.priority in ("high", "medium", "low")
        if cand.event_type == "exam":
            assert u_score.priority == "high", "Exams must be high priority!"
            assert u_score.confidence >= 0.85, "Complete datesheet exam must have high confidence!"

    # 2. Test CSP Conflict Detection and Resolution
    print("\n--- Part 2: CSP Conflict Detection & Resolution ---")
    csp = ScheduleCSP(work_start_hour=8, work_end_hour=20, min_gap_minutes=15)

    events_to_schedule = [
        {
            "id": 101,
            "title": "CSC262 Guest Lecture on Neural Networks",
            "event_type": "class",
            "date": "2026-12-10",
            "start_time": "14:00",
            "end_time": "16:00",
            "is_fixed": False
        },
        {
            "id": 102,
            "title": "Software Engineering Team Presentations",
            "event_type": "meeting",
            "date": "2026-12-10",
            "start_time": "15:00",
            "end_time": "17:00",
            "is_fixed": True # Fixed panel presentation
        },
        {
            "id": 103,
            "title": "Calculus Lecture",
            "event_type": "class",
            "date": "2026-12-10",
            "start_time": "09:00",
            "end_time": "10:30",
            "is_fixed": True
        }
    ]

    conflicts = csp.detect_conflicts(events_to_schedule)
    print(f"\nDetected {len(conflicts)} Schedule Conflict(s):")
    assert len(conflicts) == 1, f"Expected exactly 1 clash, found {len(conflicts)}"

    c = conflicts[0]
    print(f"  ⚠️ CLASH: '{c.event1_title}' vs '{c.event2_title}' on {c.conflict_date}")
    print(f"     Overlap Window: {c.overlap_interval}")
    print(f"     Details: {c.description}")
    print(f"\n  CSP Generated {len(c.suggested_resolutions)} Suggested Resolution(s):")

    assert len(c.suggested_resolutions) >= 1, "CSP must suggest at least 1 resolution!"
    for res in c.suggested_resolutions:
        print(f"     [Option {res['option_id']}] {res['action']}")
        print(f"       New Slot: {res['new_date']} {res['new_start_time']} - {res['new_end_time']}")
        print(f"       Reason:   {res['reason']}")

    # Verify that applying Resolution 1 completely resolves the conflict
    best_res = c.suggested_resolutions[0]
    resolved_events = list(events_to_schedule)
    for ev in resolved_events:
        if ev["id"] == best_res["target_event_id"]:
            ev["date"] = best_res["new_date"]
            ev["start_time"] = best_res["new_start_time"]
            ev["end_time"] = best_res["new_end_time"]

    new_conflicts = csp.detect_conflicts(resolved_events)
    print(f"\nConflicts remaining after applying CSP resolution: {len(new_conflicts)}")
    assert len(new_conflicts) == 0, "All conflicts must be resolved after applying CSP resolution!"

    print("\n[SUCCESS] Phase 4 Utility Engine & CSP Conflict Resolution verified completely!")

if __name__ == "__main__":
    verify_utility_and_csp()
