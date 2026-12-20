import pytest
from agent.csp import TimeSlot, ScheduleCSP

def test_timeslot_overlap():
    s1 = TimeSlot("2026-12-10", "14:00", "16:00")
    s2 = TimeSlot("2026-12-10", "15:00", "17:00")
    s3 = TimeSlot("2026-12-10", "09:00", "10:30")

    # s1 and s2 overlap between 15:00 and 16:00
    assert s1.overlaps_with(s2) is True
    assert s2.overlaps_with(s1) is True

    # s1 and s3 do NOT overlap
    assert s1.overlaps_with(s3) is False
    assert s3.overlaps_with(s1) is False

def test_csp_detect_and_resolve_conflict():
    csp = ScheduleCSP(work_start_hour=8, work_end_hour=20, min_gap_minutes=15)
    events = [
        {
            "id": 1,
            "title": "Guest Lecture",
            "event_type": "class",
            "date": "2026-12-10",
            "start_time": "14:00",
            "end_time": "16:00",
            "is_fixed": False
        },
        {
            "id": 2,
            "title": "SE Presentations",
            "event_type": "meeting",
            "date": "2026-12-10",
            "start_time": "15:00",
            "end_time": "17:00",
            "is_fixed": True
        }
    ]

    conflicts = csp.detect_conflicts(events)
    assert len(conflicts) == 1
    c = conflicts[0]
    assert c.conflict_date == "2026-12-10"
    assert len(c.suggested_resolutions) >= 1

    # Verify that first suggested resolution is valid
    res = c.suggested_resolutions[0]
    assert res["target_event_id"] == 1 # Moves the non-fixed event
    new_slot = TimeSlot(res["new_date"], res["new_start_time"], res["new_end_time"])
    fixed_slot = TimeSlot("2026-12-10", "15:00", "17:00")
    assert not new_slot.overlaps_with(fixed_slot, buffer_minutes=15)
