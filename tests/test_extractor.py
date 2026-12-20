import pytest
from datetime import datetime
from agent.extractor import (
    normalize_date_str, normalize_time_str, parse_anchor_date,
    ScheduleExtractor, ExtractedEventCandidate
)
from agent.perception import PerceivedEmail, PerceivedAttachment

def test_date_normalization_iso():
    anchor = datetime(2026, 11, 20)
    assert normalize_date_str("2026-12-05", anchor) == "2026-12-05"
    assert normalize_date_str("2026/12/05", anchor) == "2026-12-05"

def test_date_normalization_textual():
    anchor = datetime(2026, 11, 20)
    assert normalize_date_str("December 06, 2026", anchor) == "2026-12-06"
    assert normalize_date_str("05-Dec-2026", anchor) == "2026-12-05"

def test_date_normalization_relative():
    # Friday, Nov 20, 2026
    anchor = datetime(2026, 11, 20)
    # Next Monday is Nov 23, 2026
    assert normalize_date_str("next Monday", anchor) == "2026-11-23"
    # Tomorrow is Nov 21, 2026
    assert normalize_date_str("tomorrow", anchor) == "2026-11-21"

def test_time_normalization():
    assert normalize_time_str("09:00") == "09:00"
    assert normalize_time_str("9:30 AM") == "09:30"
    assert normalize_time_str("2:30 PM") == "14:30"
    assert normalize_time_str("10 AM") == "10:00"
    assert normalize_time_str("23:59") == "23:59"

def test_fallback_extractor_datesheet():
    anchor = datetime(2026, 11, 20)
    extractor = ScheduleExtractor()

    sample_table = (
        "Course\nExam Title\nDate\nTime\nVenue\n"
        "CSC262\nArtificial Intelligence Midterm\n2026-12-05\n09:00 - 11:00\nAuditorium A\n"
        "MTH201\nCalculus & Linear Algebra\n2026-12-07\n11:30 - 13:30\nHall 2\n"
    )

    email = PerceivedEmail(
        message_id="msg_test_datesheet",
        thread_id="t1",
        subject="Midterm Exam Datesheet",
        sender="exam@uni.edu.pk",
        date="Fri, 20 Nov 2026 10:00:00 +0500",
        snippet="See attached datesheet",
        body_text="Exams schedule attached",
        attachments=[
            PerceivedAttachment(
                filename="datesheet.pdf",
                file_path="",
                content_type="application/pdf",
                file_size=1024,
                extracted_text=sample_table
            )
        ]
    )

    events = extractor.fallback_rule_extractor(email, anchor)
    assert len(events) == 2
    assert events[0].course == "CSC262"
    assert events[0].date == "2026-12-05"
    assert events[0].start_time == "09:00"
    assert events[0].end_time == "11:00"
    assert events[0].location == "Auditorium A"

    assert events[1].course == "MTH201"
    assert events[1].date == "2026-12-07"


def test_fallback_extractor_deadline_times():
    anchor = datetime(2026, 12, 16)
    extractor = ScheduleExtractor()

    em1 = PerceivedEmail(
        message_id="msg_deadline_comma",
        thread_id="t2",
        subject="Final Reminder: Project Proposal Submission",
        sender="prof@uni.edu",
        date="Wed, 16 Dec 2026 10:00:00 +0500",
        snippet="",
        body_text="Deadline: December 30, 2026, 5:00 PM via LMS.",
        attachments=[],
    )
    res1 = extractor.fallback_rule_extractor(em1, anchor)
    assert len(res1) == 1
    assert res1[0].date == "2026-12-30"
    assert res1[0].start_time == "17:00"

    em2 = PerceivedEmail(
        message_id="msg_deadline_before",
        thread_id="t3",
        subject="Database Assignment Submission Deadline",
        sender="prof@uni.edu",
        date="Wed, 16 Dec 2026 10:00:00 +0500",
        snippet="",
        body_text="Final deadline is December 24, 2026. Submission Time: Before 11:59 PM.",
        attachments=[],
    )
    res2 = extractor.fallback_rule_extractor(em2, anchor)
    assert len(res2) == 1
    assert res2[0].date == "2026-12-24"
    assert res2[0].start_time == "23:59"

    em3 = PerceivedEmail(
        message_id="msg_quiz_type",
        thread_id="t4",
        subject="Database Systems Quiz 2",
        sender="prof@uni.edu",
        date="Wed, 16 Dec 2026 10:00:00 +0500",
        snippet="",
        body_text="Quiz 2 will be held on December 26, 2026 at 10:00 AM.",
        attachments=[],
    )
    res3 = extractor.fallback_rule_extractor(em3, anchor)
    assert len(res3) == 1
    assert res3[0].event_type == "quiz"
    assert res3[0].date == "2026-12-26"
    assert res3[0].start_time == "10:00"
