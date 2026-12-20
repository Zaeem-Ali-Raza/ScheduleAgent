import pytest
from datetime import datetime
from agent.extractor import ExtractedEventCandidate
from agent.utility import UtilityEngine

def test_utility_exam_scoring():
    engine = UtilityEngine(current_time=datetime(2026, 11, 20))
    cand = ExtractedEventCandidate(
        title="CSC262 Artificial Intelligence Midterm",
        event_type="exam",
        course="CSC262",
        date="2026-12-05",
        start_time="09:00",
        end_time="11:00",
        location="Auditorium A",
        description="Midterm test",
        source_email_id="msg_1",
        source_attachment="datesheet.pdf"
    )
    score = engine.evaluate(cand, is_trusted_sender=True)
    assert 0.85 <= score.confidence <= 1.0
    assert score.priority == "high"
    assert "field_completeness" in score.confidence_breakdown
    assert "event_type_weight" in score.priority_breakdown

def test_utility_notice_scoring():
    engine = UtilityEngine(current_time=datetime(2026, 11, 20))
    cand = ExtractedEventCandidate(
        title="Campus Notice",
        event_type="notice",
        course=None,
        date="2026-12-28",
        start_time=None,
        end_time=None,
        location=None,
        description="General notice",
        source_email_id="msg_2",
        source_attachment=None
    )
    score = engine.evaluate(cand, is_trusted_sender=False)
    assert score.priority == "low"
    assert score.confidence < 0.85
