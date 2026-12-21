"""Roman Urdu relevance false-negative fix (live test, 21 Dec 2026).

The email "30 December ko dopahar 2 baje library main group study hy"
scored 0.20 and was rejected before extraction: no configured keyword
matched ("study" was not a keyword, "hy" variants were missing) and the
time bonus was gated on a keyword match, so only the date scored.
Structural signals (date + time + named venue) now score on their own.
"""
import json
from datetime import datetime
from types import SimpleNamespace

from agent.extractor import ScheduleExtractor
from agent.perception import PerceivedEmail
from agent.rules import RelevanceFilter

ANCHOR = datetime(2026, 12, 21, 10, 0)


def make_email(subject="", body="", sender="someone@gmail.com"):
    return PerceivedEmail(
        message_id="msg-ru",
        thread_id="t-ru",
        subject=subject,
        sender=sender,
        date="Mon, 21 Dec 2026 10:00:00 +0500",
        snippet=body[:80],
        body_text=body,
    )


def custom_filter():
    """User with customised keywords that lack schedule/study/meeting."""
    settings = SimpleNamespace(
        keywords=json.dumps(["exam", "quiz"]),
        trusted_senders=json.dumps(["edu.pk"]),
    )
    return RelevanceFilter(settings)


GROUP_STUDY_SUBJECT = "[ScheduleAgent-Test2] Group Study"
GROUP_STUDY_BODY = (
    "Assalam-o-Alaikum,\n\n30 December ko dopahar 2 baje library main "
    "group study hy. Sab apni notes ly kr aana.\n\nShukriya"
)


def test_exact_live_group_study_email_accepted_default():
    result = RelevanceFilter().evaluate(
        make_email(GROUP_STUDY_SUBJECT, GROUP_STUDY_BODY)
    )
    assert result.is_relevant is True
    assert result.score >= 0.40


def test_exact_live_group_study_email_accepted_custom_keywords():
    result = custom_filter().evaluate(
        make_email(GROUP_STUDY_SUBJECT, GROUP_STUDY_BODY)
    )
    assert result.is_relevant is True


def test_group_study_extracted_with_date_time_location():
    ex = ScheduleExtractor()
    ex.api_key = None  # deterministic fallback, never call Gemini
    events = ex.fallback_rule_extractor(
        make_email(GROUP_STUDY_SUBJECT, GROUP_STUDY_BODY), ANCHOR
    )
    assert len(events) == 1
    assert events[0].date == "2026-12-30"
    assert events[0].start_time == "14:00"
    assert events[0].location and "library" in events[0].location.lower()


def test_roman_urdu_variants_accepted():
    cases = [
        ("Parhai", "Jumma ko subah 10 baje campus main parhai ka session hy"),
        ("Class", "Kal subah 9 baje class hy, Room 204 main"),
        ("Quiz", "Parso shaam 4 baje quiz hy lab main"),
        ("Mulaqat", "28 December ko raat 8 baje office main mulaqat hy"),
        # No known event noun at all: date + time + venue must carry it.
        ("Session", "29 December ko dopahar 1 baje auditorium main session hy"),
    ]
    for subject, body in cases:
        result = custom_filter().evaluate(make_email(subject, body))
        assert result.is_relevant is True, (subject, result.reason)


def test_roman_urdu_spam_still_rejected():
    cases = [
        ("Sale", "Kal 3 baje library main mega sale hy, 50% off, shop now"),
        ("Promo", "Kal shaam 5 baje discount sale hy, coupon use kro"),
        ("Deals", "Aaj raat 9 baje clearance deals, free shipping, unsubscribe"),
    ]
    for subject, body in cases:
        result = custom_filter().evaluate(make_email(subject, body))
        assert result.is_relevant is False, (subject, result.reason)


def test_casual_roman_urdu_chat_still_rejected():
    cases = [
        ("Chat", "Kal library main milty hain, chai piyen gy"),
        ("Guftagu", "Aaj bohat thak gaya hu, kal baat krty hain"),
        ("Haal", "Parso ghar aana, ammi ny khana banaya hy"),
    ]
    for subject, body in cases:
        result = custom_filter().evaluate(make_email(subject, body))
        assert result.is_relevant is False, (subject, result.reason)


def test_verification_code_still_rejected():
    result = custom_filter().evaluate(
        make_email(
            "Verification Code",
            "Your verification code is 482913. Do not share this code "
            "with anyone. This code expires in 10 minutes.",
        )
    )
    assert result.is_relevant is False
