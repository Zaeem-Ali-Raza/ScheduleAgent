"""
Improvement tests for extraction validation / Roman Urdu / multi-event /
cache / Gemini key handling (report items B-04, B-05, B-06, B-10, B-11,
B-12, B-13, B-14, S-17).

Anchor used throughout: Monday 2026-12-21 10:00 Asia/Karachi.
No real Gemini/Gmail/Calendar calls: Gemini is mocked via httpx.Client.
"""
import json
import time
from datetime import datetime

import pytest

import agent.extractor as extractor_module
from agent.extractor import (
    ExtractedEventCandidate,
    ScheduleExtractor,
    normalize_date_str,
    normalize_time_str,
    parse_anchor_date,
    validate_event_datetime,
)
from agent.perception import PerceivedAttachment, PerceivedEmail
from agent.rules import RelevanceFilter
from agent.utility import UtilityEngine

ANCHOR = datetime(2026, 12, 21, 10, 0)  # Monday
ANCHOR_STR = "Mon, 21 Dec 2026 10:00:00 +0500"


@pytest.fixture(autouse=True)
def clear_cache():
    extractor_module._EXTRACTION_CACHE.clear()
    yield
    extractor_module._EXTRACTION_CACHE.clear()


def make_email(subject="", body="", message_id="msg-1", attachments=None, date=ANCHOR_STR):
    return PerceivedEmail(
        message_id=message_id,
        thread_id="t1",
        subject=subject,
        sender="faculty@university.edu.pk",
        date=date,
        snippet="",
        body_text=body,
        attachments=attachments or [],
    )


def fallback_extractor():
    ex = ScheduleExtractor()
    ex.api_key = None  # force deterministic fallback, never call Gemini
    return ex


def extract(subject, body, **kwargs):
    return fallback_extractor().fallback_rule_extractor(
        make_email(subject, body, **kwargs), ANCHOR
    )


# ---------------------------------------------------------------------------
# 1. Validation: invalid dates/times, end<=start, past dates (B-04/B-12/B-13)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("raw", ["2026-13-40", "2026-02-30", "2026-00-10", "December 40, 2026", "40/13/2026"])
def test_normalize_date_invalid_returns_none(raw):
    assert normalize_date_str(raw, ANCHOR) is None


@pytest.mark.parametrize("raw", ["25:99", "24:00", "23:60", "13 PM", "0 AM", "13:00 PM", "9:99 AM", "13 baje"])
def test_normalize_time_invalid_returns_none(raw):
    assert normalize_time_str(raw) is None


def test_validate_event_datetime_helper():
    assert validate_event_datetime("2026-12-26", "09:00", "11:00") is None
    assert validate_event_datetime("2026-12-26", None, None) is None
    assert validate_event_datetime("2026-12-26", "23:59", None) is None
    assert validate_event_datetime(None, None, None) is not None
    assert validate_event_datetime("", None, None) is not None
    assert validate_event_datetime("2026-13-40", None, None) is not None
    assert validate_event_datetime("26-12-2026", None, None) is not None
    assert validate_event_datetime("2026-12-26", "25:99", None) is not None
    assert validate_event_datetime("2026-12-26", "13 PM", None) is not None
    assert validate_event_datetime("2026-12-26", None, "11:00") is not None
    # end <= start is an error for the API helper
    assert validate_event_datetime("2026-12-26", "16:00", "14:00") is not None
    assert validate_event_datetime("2026-12-26", "16:00", "16:00") is not None


def test_fallback_invalid_date_candidate_dropped():
    assert extract("Quiz", "Quiz on 2026-13-40 at 10:00 AM") == []


def test_fallback_invalid_time_candidate_dropped():
    assert extract("Quiz", "Quiz on December 26, 2026 at 25:99") == []
    assert extract("Quiz", "Quiz on December 26, 2026 at 13 PM") == []


def test_fallback_end_before_start_drops_end_keeps_event():
    events = extract("Meeting", "Meeting on December 26, 2026 from 16:00 to 14:00")
    assert len(events) == 1
    assert events[0].start_time == "16:00"
    assert events[0].end_time is None
    assert "End time ignored" in (events[0].description or "")


def test_past_event_flagged_low_confidence_not_silent():
    events = extract("Exam", "Exam on 2026-12-01 at 09:00 AM")
    assert len(events) == 1
    assert events[0].date == "2026-12-01"
    assert events[0].confidence_hint <= 0.40
    assert "Past date" in (events[0].description or "")


def test_future_event_not_flagged():
    events = extract("Exam", "Exam on 2026-12-28 at 09:00 AM")
    assert events[0].confidence_hint > 0.40
    assert "Past date" not in (events[0].description or "")


# ---------------------------------------------------------------------------
# 2. Ambiguous dates are day-first (B-05)
# ---------------------------------------------------------------------------

def test_ambiguous_date_dayfirst():
    assert normalize_date_str("03/04/2027", ANCHOR) == "2027-04-03"
    assert normalize_date_str("05/12/2026", ANCHOR) == "2026-12-05"


def test_ambiguous_candidate_flagged_and_lower_confidence():
    events = extract("Quiz", "Quiz on 03/04/2027 at 10:00 AM")
    assert events[0].date == "2027-04-03"
    assert events[0].confidence_hint <= 0.70
    assert "DD/MM/YYYY" in (events[0].description or "")


# ---------------------------------------------------------------------------
# 3. this/next/bare/upcoming weekday (B-10) — anchor is Monday 2026-12-21
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("phrase,expected", [
    ("this Monday", "2026-12-21"),      # today
    ("next Monday", "2026-12-28"),      # +7
    ("Monday", "2026-12-21"),           # bare includes today
    ("on Monday", "2026-12-21"),        # on includes today
    ("upcoming Monday", "2026-12-28"),  # strictly future
    ("this Tuesday", "2026-12-22"),
    ("next Tuesday", "2026-12-22"),     # strictly future occurrence
    ("this Sunday", "2026-12-27"),
])
def test_weekday_semantics_anchor_monday(phrase, expected):
    assert normalize_date_str(phrase, ANCHOR) == expected


def test_next_monday_from_friday_unchanged():
    # Existing behaviour: Friday 2026-11-20 -> next Monday 2026-11-23
    assert normalize_date_str("next Monday", datetime(2026, 11, 20)) == "2026-11-23"


# ---------------------------------------------------------------------------
# 4. Anchor timezone conversion (B-10)
# ---------------------------------------------------------------------------

def test_anchor_timezone_conversion():
    # Mon 21 Dec 23:30 at -0500 is Tue 22 Dec 09:30 in Karachi.
    anchor = parse_anchor_date("Mon, 21 Dec 2026 23:30:00 -0500", "Asia/Karachi")
    assert anchor == datetime(2026, 12, 22, 9, 30)
    assert anchor.tzinfo is None


def test_anchor_same_timezone_and_default():
    assert parse_anchor_date(ANCHOR_STR) == datetime(2026, 12, 21, 10, 0)
    assert parse_anchor_date("Mon, 21 Dec 2026 10:00:00 +0500", "Asia/Karachi") == datetime(2026, 12, 21, 10, 0)


def test_extract_events_uses_timezone_for_relative_dates():
    # Sent Mon 23:30 -0500 = Tue 22 Dec in Karachi, so "tomorrow" = 23 Dec.
    email = make_email(
        "Quiz", "Quiz tomorrow at 10:00 AM",
        date="Mon, 21 Dec 2026 23:30:00 -0500",
    )
    events = fallback_extractor().extract_events(email, timezone_str="Asia/Karachi")
    assert len(events) == 1
    assert events[0].date == "2026-12-23"


# ---------------------------------------------------------------------------
# 5. Roman Urdu dates/times + rules filter (B-11)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("phrase,expected", [
    ("aaj", "2026-12-21"),
    ("kal", "2026-12-22"),
    ("parso", "2026-12-23"),
    ("parson", "2026-12-23"),
])
def test_roman_urdu_relative_dates(phrase, expected):
    assert normalize_date_str(phrase, ANCHOR) == expected


@pytest.mark.parametrize("phrase,expected", [
    ("3 baje", "15:00"),          # bare baje 1-7 assumed PM
    ("3:30 baje", "15:30"),
    ("subah 9 baje", "09:00"),
    ("subah 9:30 baje", "09:30"),
    ("shaam 5 baje", "17:00"),
    ("dopahar 12 baje", "12:00"),
    ("dopahar 2 baje", "14:00"),
    ("raat 9 baje", "21:00"),
    ("raat 12 baje", "00:00"),
    ("9 baje subah", "09:00"),
])
def test_roman_urdu_times(phrase, expected):
    assert normalize_time_str(phrase) == expected


def test_roman_urdu_kal_subah_class():
    events = extract("", "Kal subah 9 baje class hai")
    assert len(events) == 1
    assert events[0].date == "2026-12-22"
    assert events[0].start_time == "09:00"
    assert events[0].event_type == "class"


def test_roman_urdu_kal_shaam_meeting():
    events = extract("", "Kal shaam 5 baje meeting hai")
    assert len(events) == 1
    assert events[0].date == "2026-12-22"
    assert events[0].start_time == "17:00"
    assert events[0].event_type == "meeting"


def test_roman_urdu_parso_quiz():
    events = extract("", "Parso 3 baje quiz hai")
    assert len(events) == 1
    assert events[0].date == "2026-12-23"
    assert events[0].start_time == "15:00"
    assert events[0].event_type == "quiz"


def test_roman_urdu_imtihan_and_jama_karwana():
    events = extract("", "Imtihan parso subah 9 baje hai")
    assert events[0].event_type == "exam"
    assert events[0].date == "2026-12-23"
    events = extract("", "Assignment kal jama karwana hai")
    assert events[0].event_type == "assignment"
    assert events[0].date == "2026-12-22"


def test_rules_accept_roman_urdu_meeting():
    result = RelevanceFilter().evaluate(
        make_email("Kal 3 baje meeting hai", "Kal 3 baje meeting hai")
    )
    assert result.is_relevant is True
    assert result.has_date_pattern is True


def test_rules_accept_roman_urdu_imtihan():
    result = RelevanceFilter().evaluate(
        make_email("Imtihan ki khabar", "Parso subah 9 baje imtihan hai, class hai us se pehle")
    )
    assert result.is_relevant is True
    assert "imtihan" in [k.lower() for k in result.matched_keywords]


# ---------------------------------------------------------------------------
# 6. Multi-event fallback (B-06); datesheet/OCR flow intact
# ---------------------------------------------------------------------------

def test_multi_event_two_sentences():
    events = extract(
        "Important Notice",
        "Quiz 3 will be held on December 26, 2026 at 10:00 AM. "
        "Assignment 2 deadline is December 28, 2026 at 11:59 PM.",
    )
    assert len(events) == 2
    assert events[0].event_type == "quiz"
    assert events[0].date == "2026-12-26"
    assert events[0].start_time == "10:00"
    # Subject is the title fallback for the first event only.
    assert events[0].title == "Important Notice"
    assert events[1].event_type == "assignment"
    assert events[1].date == "2026-12-28"
    assert events[1].start_time == "23:59"
    assert "Assignment" in events[1].title
    assert events[1].title != "Important Notice"


def test_multi_event_lines_with_courses():
    events = extract(
        "Schedule",
        "CSC262 Quiz: 2026-12-26 10:00 AM\n"
        "MTH201 Assignment deadline: 2026-12-28 23:59",
    )
    assert len(events) == 2
    assert (events[0].course, events[0].date) == ("CSC262", "2026-12-26")
    assert (events[1].course, events[1].date) == ("MTH201", "2026-12-28")


def test_multi_event_single_sentence_conjunction():
    events = extract(
        "Notice",
        "Quiz on December 26, 2026 at 10:00 AM and assignment deadline "
        "is December 28, 2026 at 11:59 PM.",
    )
    assert len(events) == 2
    assert [e.date for e in events] == ["2026-12-26", "2026-12-28"]


def test_multi_event_roman_urdu():
    events = extract("", "Kal subah 9 baje class hai. Parso 3 baje quiz hai.")
    assert len(events) == 2
    assert (events[0].date, events[0].start_time, events[0].event_type) == ("2026-12-22", "09:00", "class")
    assert (events[1].date, events[1].start_time, events[1].event_type) == ("2026-12-23", "15:00", "quiz")


def test_duplicate_segments_deduped():
    events = extract(
        "Notice",
        "Quiz on December 26, 2026 at 10:00 AM\n"
        "Quiz on December 26, 2026 at 10:00 AM",
    )
    assert len(events) == 1


def test_single_event_time_in_following_sentence():
    # Date in one sentence, time in the next (existing behaviour preserved).
    events = extract(
        "Database Assignment Submission Deadline",
        "Final deadline is December 24, 2026. Submission Time: Before 11:59 PM.",
    )
    assert len(events) == 1
    assert events[0].date == "2026-12-24"
    assert events[0].start_time == "23:59"


def test_datesheet_attachment_flow_intact_and_invalid_row_skipped():
    table = (
        "CSC262\nArtificial Intelligence Midterm\n2026-12-28\n09:00 - 11:00\nAuditorium A\n"
        "MTH201\nCalculus\n2026-13-40\n11:30 - 13:30\nHall 2\n"
    )
    att = PerceivedAttachment(
        filename="datesheet.pdf", file_path="", content_type="application/pdf",
        file_size=1024, extracted_text=table,
    )
    events = fallback_extractor().fallback_rule_extractor(
        make_email("Midterm Datesheet", "Exams schedule attached", attachments=[att]), ANCHOR
    )
    assert len(events) == 1
    assert events[0].course == "CSC262"
    assert events[0].date == "2026-12-28"
    assert events[0].start_time == "09:00"
    assert events[0].end_time == "11:00"


def test_ocr_attachment_flow_intact():
    att = PerceivedAttachment(
        filename="timetable.png", file_path="", content_type="image/png",
        file_size=1024,
        extracted_text="COURSE: CSC262 AI Lab\nDATE: 2026-12-28\nTIME: 10:00 AM - 12:00 PM\nLOCATION: Room 204",
    )
    events = fallback_extractor().fallback_rule_extractor(
        make_email("Timetable", "see attached", attachments=[att]), ANCHOR
    )
    assert len(events) == 1
    assert events[0].date == "2026-12-28"
    assert events[0].start_time == "10:00"
    assert events[0].end_time == "12:00"


# ---------------------------------------------------------------------------
# 7. Cache: user_id + content hash, TTL, size cap (B-14 / S-17)
# ---------------------------------------------------------------------------

def test_cache_content_change_same_message_id_reextracts():
    ex = fallback_extractor()
    first = ex.extract_events(
        make_email("Quiz", "Quiz on December 26, 2026 at 10:00 AM", message_id="same-id"),
        user_id=1,
    )
    # Rescheduled: same message id, changed body -> must not serve stale cache.
    second = ex.extract_events(
        make_email("Quiz", "Quiz on December 28, 2026 at 10:00 AM", message_id="same-id"),
        user_id=1,
    )
    assert first[0].date == "2026-12-26"
    assert second[0].date == "2026-12-28"


def test_cache_separate_per_user():
    ex = fallback_extractor()
    email = make_email("Quiz", "Quiz on December 26, 2026 at 10:00 AM", message_id="shared-id")
    ex.extract_events(email, user_id=1)
    ex.extract_events(email, user_id=2)
    keys = list(extractor_module._EXTRACTION_CACHE.keys())
    assert len(keys) == 2
    assert any(k.startswith("1:shared-id:") for k in keys)
    assert any(k.startswith("2:shared-id:") for k in keys)
    # Same user + same content again -> cache hit, no new entry.
    ex.extract_events(email, user_id=1)
    assert len(extractor_module._EXTRACTION_CACHE) == 2


def test_cache_ttl_expiry():
    ex = fallback_extractor()
    email = make_email("Quiz", "Quiz on December 26, 2026 at 10:00 AM", message_id="ttl-id")
    ex.extract_events(email, user_id=1)
    key = next(iter(extractor_module._EXTRACTION_CACHE))
    stored_at, events = extractor_module._EXTRACTION_CACHE[key]
    # Age the entry beyond the TTL; next call must re-extract and refresh it.
    extractor_module._EXTRACTION_CACHE[key] = (time.time() - 7200, events)
    ex.extract_events(email, user_id=1)
    refreshed_at, _ = extractor_module._EXTRACTION_CACHE[key]
    assert refreshed_at > time.time() - 60


def test_cache_size_cap_evicts_oldest(monkeypatch):
    monkeypatch.setattr(extractor_module, "_EXTRACTION_CACHE_MAX_SIZE", 3)
    ex = fallback_extractor()
    for i in range(5):
        ex.extract_events(
            make_email("Quiz", f"Quiz {i} on December 26, 2026 at 10:00 AM", message_id=f"cap-{i}"),
            user_id=1,
        )
    assert len(extractor_module._EXTRACTION_CACHE) == 3
    keys = list(extractor_module._EXTRACTION_CACHE.keys())
    assert not any("cap-0" in k for k in keys)  # oldest evicted
    assert any("cap-4" in k for k in keys)


# ---------------------------------------------------------------------------
# 8. Gemini key in header, no response body in logs, candidate validation
# ---------------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, status_code, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload or {}
        self.text = text

    def json(self):
        return self._payload


def _install_fake_gemini(monkeypatch, response, captured):
    class FakeClient:
        def __init__(self, timeout=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None, headers=None):
            captured["url"] = url
            captured["headers"] = headers or {}
            captured["json"] = json
            return response

    monkeypatch.setattr(extractor_module.httpx, "Client", FakeClient)


def test_gemini_key_in_header_not_url_and_error_body_not_logged(monkeypatch, capsys):
    captured = {}
    _install_fake_gemini(
        monkeypatch,
        _FakeResponse(400, text="SENSITIVE-RESPONSE-BODY"),
        captured,
    )
    ex = ScheduleExtractor(api_key="test-dummy-key")
    result = ex._extract_with_gemini(make_email("Quiz", "Quiz kal hai"), ANCHOR, "Asia/Karachi")
    assert result == []
    assert "key=" not in captured["url"]
    assert "test-dummy-key" not in captured["url"]
    assert captured["headers"].get("x-goog-api-key") == "test-dummy-key"
    out = capsys.readouterr().out
    assert "SENSITIVE-RESPONSE-BODY" not in out
    assert "400" in out


def test_gemini_candidates_validated(monkeypatch, capsys):
    items = [
        {"title": "Valid Quiz", "event_type": "quiz", "course": "CSC262",
         "date": "2026-12-26", "start_time": "10:00", "end_time": "11:00",
         "location": "Room 204", "description": "ok", "source_attachment": None},
        {"title": "Bad Date", "event_type": "quiz", "course": None,
         "date": "2026-13-40", "start_time": "10:00", "end_time": None,
         "location": None, "description": "bad", "source_attachment": None},
        {"title": "Bad Time", "event_type": "quiz", "course": None,
         "date": "2026-12-26", "start_time": "25:99", "end_time": None,
         "location": None, "description": "bad", "source_attachment": None},
        {"title": "End Before Start", "event_type": "meeting", "course": None,
         "date": "2026-12-26", "start_time": "16:00", "end_time": "14:00",
         "location": None, "description": "range", "source_attachment": None},
        {"title": "Past Exam", "event_type": "exam", "course": None,
         "date": "2026-12-01", "start_time": "09:00", "end_time": "11:00",
         "location": None, "description": "old", "source_attachment": None},
    ]
    payload = {"candidates": [{"content": {"parts": [{"text": json.dumps(items)}]}}]}
    captured = {}
    _install_fake_gemini(monkeypatch, _FakeResponse(200, payload=payload), captured)

    ex = ScheduleExtractor(api_key="test-dummy-key")
    events = ex._extract_with_gemini(make_email("Notice", "body"), ANCHOR, "Asia/Karachi")
    titles = [e.title for e in events]
    assert titles == ["Valid Quiz", "End Before Start", "Past Exam"]
    end_before = events[1]
    assert end_before.end_time is None  # end dropped, event kept
    past = events[2]
    assert past.confidence_hint <= 0.40
    assert "Past date" in (past.description or "")


# ---------------------------------------------------------------------------
# 9. Utility: past date gets no urgency boost, confidence lowered (B-12)
# ---------------------------------------------------------------------------

def _candidate(date_str, start="09:00", end="11:00"):
    return ExtractedEventCandidate(
        title="CSC262 Artificial Intelligence Midterm",
        event_type="exam", course="CSC262", date=date_str,
        start_time=start, end_time=end, location="Auditorium A",
        description="Midterm", source_email_id="m1", source_attachment=None,
    )


def test_utility_past_date_no_urgency_boost_low_confidence():
    engine = UtilityEngine(current_time=ANCHOR)
    past = engine.evaluate(_candidate("2026-12-01"), is_trusted_sender=True)
    future = engine.evaluate(_candidate("2026-12-22"), is_trusted_sender=True)
    assert past.priority_breakdown["urgency_boost"] == 0.0
    assert future.priority_breakdown["urgency_boost"] == 0.20
    assert past.confidence <= 0.49  # below auto-add thresholds
    assert past.confidence < future.confidence
    assert past.confidence_breakdown["past_date_penalty"] < 0
    assert "past" in past.explanation.lower()


def test_utility_invalid_date_low_confidence():
    engine = UtilityEngine(current_time=ANCHOR)
    score = engine.evaluate(_candidate("2026-13-40"), is_trusted_sender=True)
    assert score.confidence <= 0.30
    assert score.priority_breakdown["urgency_boost"] == 0.0
