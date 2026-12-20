import pytest
from agent.perception import PerceivedEmail
from agent.rules import RelevanceFilter

def test_rules_accept_exam_email():
    filter_engine = RelevanceFilter()
    email = PerceivedEmail(
        message_id="test_exam",
        thread_id="t1",
        subject="Midterm Examination Datesheet Announcement",
        sender="exam.office@university.edu.pk",
        date="Wed, 20 Nov 2026 10:00:00 +0500",
        snippet="Please find datesheet details inside",
        body_text="Exams will start on December 05, 2026 in Auditorium A.",
        attachments=[]
    )
    result = filter_engine.evaluate(email)
    assert result.is_relevant is True
    assert result.score >= 0.40
    assert "exam" in [k.lower() for k in result.matched_keywords]
    assert result.is_trusted_sender is True

def test_rules_accept_assignment_deadline():
    filter_engine = RelevanceFilter()
    email = PerceivedEmail(
        message_id="test_assign",
        thread_id="t2",
        subject="CSC262 Assignment 2 Due Date",
        sender="faculty@university.edu.pk",
        date="Thu, 21 Nov 2026 14:00:00 +0500",
        snippet="Submission deadline is next week",
        body_text="All submissions are due on 2026-12-06 at 23:59.",
        attachments=[]
    )
    result = filter_engine.evaluate(email)
    assert result.is_relevant is True
    assert result.has_date_pattern is True

def test_rules_reject_commercial_spam():
    filter_engine = RelevanceFilter()
    email = PerceivedEmail(
        message_id="test_spam",
        thread_id="t3",
        subject="Super 50% Off Black Friday Clearance Sale!",
        sender="deals@campusshop.biz",
        date="Fri, 22 Nov 2026 09:00:00 +0500",
        snippet="Use promo code to shop now",
        body_text="Huge discount on hoodies and mugs! Unsubscribe from newsletter anytime.",
        attachments=[]
    )
    result = filter_engine.evaluate(email)
    assert result.is_relevant is False
    assert result.score < 0.40
    assert len(result.negative_signals) >= 1
