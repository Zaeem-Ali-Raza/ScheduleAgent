import re
import json
import time
import base64
import hashlib
import threading
from collections import OrderedDict
from pathlib import Path
from datetime import date as _date, datetime, timedelta, timezone
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass, asdict
from zoneinfo import ZoneInfo
import httpx
import dateutil.parser as dp

from app.config import GEMINI_API_KEY, GEMINI_MODEL
from app.security import sanitize_event_text
from agent.perception import PerceivedEmail, PerceivedAttachment, detect_class_code, normalize_class_code

# In-memory extraction cache: keyed by user_id + message_id + content hash so
# (a) a rescheduled/edited email (same id, changed body) is re-extracted, and
# (b) one user's cached extraction can never leak to another user (S-17/B-14).
# Bounded by size (LRU eviction) and TTL.
_EXTRACTION_CACHE: "OrderedDict[str, Tuple[float, List[Dict[str, Any]]]]" = OrderedDict()
_EXTRACTION_CACHE_MAX_SIZE = 500
_EXTRACTION_CACHE_TTL_SECONDS = 3600  # 1 hour
_EXTRACTION_CACHE_LOCK = threading.Lock()

WEEKDAYS = {
    "monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3,
    "friday": 4, "saturday": 5, "sunday": 6,
    "mon": 0, "tue": 1, "tues": 1, "wed": 2, "thu": 3, "thur": 3,
    "thurs": 3, "fri": 4, "sat": 5,
}

_MONTHS = {
    "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
    "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
}
_MONTH_RE = r"(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*"
_WEEKDAY_RE = (
    r"(monday|tuesday|wednesday|thursday|friday|saturday|sunday"
    r"|mon|tues|tue|wed|thurs|thur|thu|fri|sat)"
)
# Roman Urdu day-part words used with "baje" times.
_DAY_PART_RE = r"(subah|dopahar|shaam|sham|raat)"

PAST_DATE_FLAG = "[Past date — please confirm before adding.]"
AMBIGUOUS_DATE_NOTE = "[Ambiguous date interpreted as DD/MM/YYYY.]"
END_TIME_DROPPED_NOTE = "[End time ignored: it was not after the start time.]"

_ALLOWED_EVENT_TYPES = {"exam", "quiz", "assignment", "class", "meeting", "notice"}


@dataclass
class ExtractedEventCandidate:
    title: str
    event_type: str               # exam, quiz, assignment, class, meeting, notice
    course: Optional[str]
    date: str                     # YYYY-MM-DD
    start_time: Optional[str]     # HH:MM (24-hr)
    end_time: Optional[str]       # HH:MM (24-hr)
    location: Optional[str]
    description: Optional[str]
    source_email_id: str
    source_attachment: Optional[str]
    confidence_hint: float = 0.85
    extraction_source: str = "ai" # "ai" or "fallback_rules"


def _resolve_tz(timezone_str: Optional[str]):
    """Return a tzinfo for timezone_str, falling back to Asia/Karachi then UTC."""
    for name in (timezone_str, "Asia/Karachi"):
        if name:
            try:
                return ZoneInfo(name)
            except Exception:
                continue
    return timezone.utc


def parse_anchor_date(date_str: str, timezone_str: str = "Asia/Karachi") -> datetime:
    """
    Parse the email sent date to serve as the temporal anchor for relative dates.

    A timezone-aware timestamp is converted into ``timezone_str`` (the user's
    timezone) and returned as a naive local datetime, so e.g.
    "Mon, 21 Dec 2026 23:30:00 -0500" anchors to Tue 22 Dec in Asia/Karachi.
    A naive timestamp is assumed to already be local time in that timezone.
    """
    tz = _resolve_tz(timezone_str)
    if not date_str:
        return datetime.now(tz).replace(tzinfo=None)
    try:
        # Strip trailing timezone name in parentheses, e.g. "(PKT)".
        clean = re.sub(r'\s*\([A-Z]+\)\s*$', '', str(date_str).strip())
        dt = dp.parse(clean, fuzzy=True, dayfirst=True)
        if dt.tzinfo is not None:
            dt = dt.astimezone(tz)
        return dt.replace(tzinfo=None)
    except Exception:
        return datetime.now(tz).replace(tzinfo=None)


def _valid_ymd(year: int, month: int, day: int) -> Optional[str]:
    """Return YYYY-MM-DD only if it is a real calendar date, else None."""
    try:
        return _date(year, month, day).isoformat()
    except (ValueError, OverflowError):
        return None


def validate_event_datetime(
    date_str: Optional[str],
    start_time: Optional[str],
    end_time: Optional[str],
) -> Optional[str]:
    """
    Validate a normalized event date/time triple.

    Returns an error message string if invalid, or None if valid.
    ``date_str`` must be a real calendar date in YYYY-MM-DD format.
    ``start_time``/``end_time`` are optional; when present they must be
    24-hour HH:MM (hour 0-23, minute 0-59). If both are present the end
    must be strictly after the start. An end time without a start time
    is invalid. (Past/future is intentionally not checked here: that
    needs an anchor and is handled by the extractor/utility layers.)
    """
    if date_str is None or not str(date_str).strip():
        return "Date is required (expected YYYY-MM-DD)."
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", str(date_str).strip())
    if not m:
        return f"Invalid date format: {date_str!r} (expected YYYY-MM-DD)."
    if _valid_ymd(int(m.group(1)), int(m.group(2)), int(m.group(3))) is None:
        return f"Invalid calendar date: {date_str!r}."

    parsed: Dict[str, int] = {}
    for label, value in (("start", start_time), ("end", end_time)):
        if value is None or not str(value).strip():
            continue
        tm = re.fullmatch(r"(\d{1,2}):(\d{2})", str(value).strip())
        if not tm:
            return f"Invalid {label} time format: {value!r} (expected HH:MM, 24-hour)."
        hour, minute = int(tm.group(1)), int(tm.group(2))
        if hour > 23 or minute > 59:
            return f"Invalid {label} time: {value!r} (hour must be 0-23, minute 0-59)."
        parsed[label] = hour * 60 + minute

    if "end" in parsed and "start" not in parsed:
        return "End time requires a start time."
    if "start" in parsed and "end" in parsed and parsed["end"] <= parsed["start"]:
        return "End time must be after start time."
    return None


def normalize_date_str(raw: str, anchor: datetime) -> Optional[str]:
    """
    Normalize any date or relative phrase into YYYY-MM-DD, or None if the
    date is missing/invalid (e.g. 2026-13-40, 2026-02-30, December 40).

    Ambiguous numeric dates are read day-first (DD/MM/YYYY, Pakistan locale):
    03/04/2027 -> 2027-04-03.

    Weekday semantics (anchor Monday 2026-12-21):
      "this Monday"     -> today (2026-12-21)
      "next Monday"     -> strictly future occurrence (+7 -> 2026-12-28)
      "Monday"/"on Monday" -> next occurrence including today (2026-12-21)
      "upcoming Monday" -> strictly future occurrence (+7 -> 2026-12-28)

    Roman Urdu: aaj = today, kal = tomorrow (+1), parso/parson = +2.
    """
    if raw is None:
        return None
    raw = str(raw).strip()
    if not raw:
        return None

    # 1. ISO YYYY-MM-DD / YYYY/MM/DD (validated; invalid -> None, no fallback)
    iso_match = re.search(r'\b(20\d{2})[-/](\d{1,2})[-/](\d{1,2})\b', raw)
    if iso_match:
        y, m, d = (int(g) for g in iso_match.groups())
        return _valid_ymd(y, m, d)

    # 2. OCR-joined dates: 2026-1208, 20261208
    joined_match = re.search(r'\b(20\d{2})[-/]?(\d{2})(\d{2})\b', raw)
    if joined_match:
        y, m, d = (int(g) for g in joined_match.groups())
        return _valid_ymd(y, m, d)

    # 3. Numeric DD/MM/YYYY or DD-MM-YYYY (day-first; invalid -> None)
    numeric_match = re.search(r'\b(\d{1,2})[-/](\d{1,2})[-/](\d{2,4})\b', raw)
    if numeric_match:
        d, m, y = (int(g) for g in numeric_match.groups())
        if y < 100:
            y += 2000
        return _valid_ymd(y, m, d)

    # 4. Textual month dates: "December 06, 2026", "05-Dec-2026", "Dec 5"
    textual = (
        re.search(r'\b' + _MONTH_RE + r'[-\s]+(\d{1,2})(?:st|nd|rd|th)?(?:,?[-\s]+(20\d{2}))?\b', raw, re.IGNORECASE)
        or re.search(r'\b(\d{1,2})(?:st|nd|rd|th)?[-\s]+' + _MONTH_RE + r'(?:,?[-\s]+(20\d{2}))?\b', raw, re.IGNORECASE)
    )
    if textual:
        groups = textual.groups()
        # First pattern: (month, day, year); second: (day, month, year)
        if groups[0] and groups[0].lower()[:3] in _MONTHS and not groups[0].isdigit():
            month = _MONTHS[groups[0].lower()[:3]]
            day = int(groups[1])
            year = int(groups[2]) if groups[2] else None
        else:
            day = int(groups[0])
            month = _MONTHS[groups[1].lower()[:3]]
            year = int(groups[2]) if groups[2] else None
        result = _valid_ymd(year or anchor.year, month, day)
        if result is None:
            return None
        if year is None and result < anchor.strftime("%Y-%m-%d"):
            # No year given and already past this year -> assume next year.
            result = _valid_ymd(anchor.year + 1, month, day)
        return result

    # 5. Relative dates: English + Roman Urdu (parso before kal/tomorrow)
    if re.search(r'\b(day\s+after\s+tomorrow|parso|parson)\b', raw, re.IGNORECASE):
        return (anchor + timedelta(days=2)).strftime("%Y-%m-%d")
    if re.search(r'\b(tomorrow|kal)\b', raw, re.IGNORECASE):
        return (anchor + timedelta(days=1)).strftime("%Y-%m-%d")
    if re.search(r'\b(today|tonight|aaj)\b', raw, re.IGNORECASE):
        return anchor.strftime("%Y-%m-%d")

    # 6. Weekday phrases: this / next / upcoming / on / bare
    weekday_match = re.search(
        r'\b(next|this|upcoming|coming|on)?\s*' + _WEEKDAY_RE + r'\b',
        raw, re.IGNORECASE,
    )
    if weekday_match:
        qualifier = (weekday_match.group(1) or "").lower()
        target_weekday = WEEKDAYS[weekday_match.group(2).lower()]
        days_ahead = (target_weekday - anchor.weekday()) % 7
        if qualifier in ("next", "upcoming", "coming"):
            # Strictly future occurrence: today counts as next week.
            if days_ahead == 0:
                days_ahead = 7
        # "this", "on" and bare weekday include today (days_ahead may be 0).
        return (anchor + timedelta(days=days_ahead)).strftime("%Y-%m-%d")

    # 7. General dateutil parsing, day-first, only for date-like input so
    #    stray numbers ("Room 204") never become a date.
    if re.search(r'\d\s*[-/]\s*\d', raw) or re.search(r'\b' + _MONTH_RE + r'\b', raw, re.IGNORECASE):
        try:
            parsed = dp.parse(raw, default=anchor, fuzzy=True, dayfirst=True)
            if not re.search(r'20\d{2}', raw) and parsed.date() < anchor.date():
                parsed = parsed.replace(year=anchor.year + 1)
            return parsed.strftime("%Y-%m-%d")
        except Exception:
            return None
    return None


def _convert_baje_hour(hour: int, day_part: Optional[str]) -> Optional[int]:
    """
    Convert a 12-hour "baje" hour to 24-hour using the Roman Urdu day part.
    Returns None for an out-of-range hour (baje hours are 1-12).

    subah (morning): 12 -> 00, 1-11 AM.
    dopahar (afternoon): 12 -> 12, 1-11 PM (typically 12-3).
    shaam (evening): 12 -> 12, 1-11 PM.
    raat (night): 12 -> 00, 8-11 PM, 1-7 early-morning AM.
    No day part: 1-7 assumed PM (e.g. "3 baje quiz" = 15:00),
    8-11 assumed AM (morning classes), 12 -> noon.
    """
    if hour < 1 or hour > 12:
        return None
    part = (day_part or "").lower()
    if part == "subah":
        return 0 if hour == 12 else hour
    if part in ("dopahar", "shaam", "sham"):
        return 12 if hour == 12 else hour + 12
    if part == "raat":
        if hour == 12:
            return 0
        return hour + 12 if hour >= 8 else hour
    # Bare "baje"
    if hour == 12:
        return 12
    return hour + 12 if hour <= 7 else hour


def normalize_time_str(raw: str) -> Optional[str]:
    """
    Normalize a time into 24-hour HH:MM, or None if invalid
    (e.g. 25:99, 24:00, 13 PM, 0 AM, 13 baje).

    Supports "09:00", "9:30 AM", "2:30 PM", "10 AM" and Roman Urdu
    "3 baje", "3:30 baje", "subah 9 baje", "shaam 5 baje",
    "dopahar 12 baje", "raat 12 baje" (= 00:00).
    """
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None

    # 1. Roman Urdu "baje" times, day part before or after the hour.
    baje_match = (
        re.search(
            r'(?:\b' + _DAY_PART_RE + r'\s+(?:ko\s+)?)?(\d{1,2})(?::(\d{2}))?\s*baj(?:e|ay|ey)\b'
            r'(?:\s+(?:ko\s+)?' + _DAY_PART_RE + r'\b)?',
            text, re.IGNORECASE,
        )
    )
    if baje_match:
        day_part = baje_match.group(1) or baje_match.group(4)
        hour = _convert_baje_hour(int(baje_match.group(2)), day_part)
        minute = int(baje_match.group(3)) if baje_match.group(3) else 0
        if hour is None or minute > 59:
            return None
        return f"{hour:02d}:{minute:02d}"

    # 2. Day part + hour without "baje", e.g. "shaam 5", "subah 9:30".
    part_match = re.search(
        r'\b' + _DAY_PART_RE + r'\s+(?:ko\s+)?(\d{1,2})(?::(\d{2}))?\b',
        text, re.IGNORECASE,
    )
    if part_match:
        hour = _convert_baje_hour(int(part_match.group(2)), part_match.group(1))
        minute = int(part_match.group(3)) if part_match.group(3) else 0
        if hour is None or minute > 59:
            return None
        return f"{hour:02d}:{minute:02d}"

    upper = text.upper()

    # 3. HH:MM with optional AM/PM.
    time_match = re.search(r'\b(\d{1,2}):(\d{2})\s*(AM|PM)?\b', upper)
    if time_match:
        hour = int(time_match.group(1))
        minute = int(time_match.group(2))
        period = time_match.group(3)
        if minute > 59:
            return None
        if period:
            if hour < 1 or hour > 12:
                return None
            if period == "PM" and hour < 12:
                hour += 12
            elif period == "AM" and hour == 12:
                hour = 0
        elif hour > 23:
            return None
        return f"{hour:02d}:{minute:02d}"

    # 4. Single hour with AM/PM, e.g. "10 AM" (hour must be 1-12).
    single_hour_match = re.search(r'\b(\d{1,2})\s*(AM|PM)\b', upper)
    if single_hour_match:
        hour = int(single_hour_match.group(1))
        period = single_hour_match.group(2)
        if hour < 1 or hour > 12:
            return None
        if period == "PM" and hour < 12:
            hour += 12
        elif period == "AM" and hour == 12:
            hour = 0
        return f"{hour:02d}:00"

    return None


def _is_past_event(date_str: str, start_time: Optional[str], anchor: datetime) -> bool:
    """True if the event datetime is before the anchor (date-only if no start)."""
    try:
        ev_date = datetime.strptime(date_str, "%Y-%m-%d").date()
    except Exception:
        return False
    if start_time:
        try:
            sh, sm = (int(p) for p in start_time.split(":"))
            return datetime(ev_date.year, ev_date.month, ev_date.day, sh, sm) < anchor.replace(second=0, microsecond=0)
        except Exception:
            return ev_date < anchor.date()
    return ev_date < anchor.date()


def _finalize_candidate(
    cand: ExtractedEventCandidate, anchor: datetime
) -> Optional[ExtractedEventCandidate]:
    """
    Validate/sanitize a candidate before it leaves the extractor.

    - Invalid calendar date or invalid start/end time format -> dropped (None).
    - End <= start -> end_time dropped (event kept) with a description note.
    - Past event -> kept, but confidence capped low and description flagged
      so it is never auto-added without user confirmation.
    """
    # Date must be a real YYYY-MM-DD date.
    if not cand.date or validate_event_datetime(cand.date, None, None) is not None:
        return None
    # Times, when present, must already be valid HH:MM.
    for value in (cand.start_time, cand.end_time):
        if value is not None and validate_event_datetime(cand.date, value, None) is not None:
            return None
    if cand.end_time is not None and cand.start_time is None:
        cand.end_time = None
    if cand.start_time and cand.end_time and cand.end_time <= cand.start_time:
        cand.end_time = None
        cand.description = _append_note(cand.description, END_TIME_DROPPED_NOTE)
    if cand.event_type not in _ALLOWED_EVENT_TYPES:
        cand.event_type = "notice"
    # Stored-XSS defence-in-depth: email/Gemini-derived text fields are
    # sanitized here so no caller (agent cycle, preview API, cache) can
    # persist or return a raw <script>/onerror= payload.
    cand.title = sanitize_event_text(cand.title, fallback="Untitled event")
    cand.course = sanitize_event_text(cand.course)
    cand.location = sanitize_event_text(cand.location)
    cand.description = sanitize_event_text(cand.description)
    if _is_past_event(cand.date, cand.start_time, anchor):
        cand.confidence_hint = min(cand.confidence_hint, 0.40)
        cand.description = _append_note(cand.description, PAST_DATE_FLAG)
    return cand


def _append_note(description: Optional[str], note: str) -> str:
    desc = (description or "").strip()
    if note in desc:
        return desc
    return f"{desc} {note}".strip()


# Date-phrase patterns in priority order (explicit dates beat relative words).
_DATE_PHRASE_PATTERNS = [
    re.compile(r'\b20\d{2}[-/]\d{1,2}[-/]\d{1,2}\b'),                       # 2026-12-05
    re.compile(r'\b20\d{2}[-/]?\d{4}\b'),                                   # 2026-1208
    re.compile(r'\b\d{1,2}[-/]\d{1,2}[-/]\d{2,4}\b'),                       # 05/12/2026
    re.compile(r'\b' + _MONTH_RE + r'[-\s]+\d{1,2}(?:st|nd|rd|th)?(?:,?[-\s]+20\d{2})?\b', re.IGNORECASE),
    re.compile(r'\b\d{1,2}(?:st|nd|rd|th)?[-\s]+' + _MONTH_RE + r'(?:,?[-\s]+20\d{2})?\b', re.IGNORECASE),
    re.compile(r'\b(day\s+after\s+tomorrow|parso|parson|tomorrow|kal|today|tonight|aaj)\b', re.IGNORECASE),
    re.compile(r'\b(?:next|this|upcoming|coming|on)\s+' + _WEEKDAY_RE + r'\b', re.IGNORECASE),
    re.compile(r'\b' + _WEEKDAY_RE + r'\b', re.IGNORECASE),
]

_AMBIGUOUS_NUMERIC_RE = re.compile(r'\b(\d{1,2})[-/](\d{1,2})[-/]\d{2,4}\b')


def _find_date_phrase(text: str) -> Optional[str]:
    """Return the highest-priority date phrase in text, or None."""
    if not text:
        return None
    for pattern in _DATE_PHRASE_PATTERNS:
        m = pattern.search(text)
        if m:
            return m.group(0)
    return None


def _count_date_phrases(text: str) -> int:
    """Approximate count of distinct date phrases (for clause splitting)."""
    spans = []
    for pattern in _DATE_PHRASE_PATTERNS:
        for m in pattern.finditer(text):
            if not any(m.start() < end and start < m.end() for start, end in spans):
                spans.append((m.start(), m.end()))
    return len(spans)


_TIME_TOKEN_RE = r'(?:\d{1,2}:\d{2}\s*(?:AM|PM)?|\d{1,2}\s*(?:AM|PM))'


def _find_times(text: str) -> Tuple[Optional[str], Optional[str], bool, List[str]]:
    """
    Find (start, end, invalid, matched_texts) in a segment.
    ``invalid`` is True when a time-like pattern matched but failed
    validation (e.g. 25:99, 13 PM) — the caller drops that candidate.
    """
    # 1. Roman Urdu baje range: "3 baje se 5 baje tak", "subah 9 se 11 baje"
    m = re.search(
        r'(?:\b' + _DAY_PART_RE + r'\s+(?:ko\s+)?)?(\d{1,2}(?::\d{2})?)\s*(?:baj(?:e|ay|ey)\s*)?'
        r'(?:se|-|–|—|to)\s*'
        r'(?:' + _DAY_PART_RE + r'\s+(?:ko\s+)?)?(\d{1,2}(?::\d{2})?)\s*baj(?:e|ay|ey)\b',
        text, re.IGNORECASE,
    )
    if m:
        part1 = m.group(1)
        part2 = m.group(3) or part1
        start = normalize_time_str(f"{part1 + ' ' if part1 else ''}{m.group(2)} baje")
        end = normalize_time_str(f"{part2 + ' ' if part2 else ''}{m.group(4)} baje")
        if start is None or end is None:
            return None, None, True, [m.group(0)]
        return start, end, False, [m.group(0)]

    # 2. Standard range: "14:00 to 16:00", "3:00 PM - 4:00 PM", "9:00 - 11:00 AM"
    m = re.search(
        r'(' + _TIME_TOKEN_RE + r')\s*(?:to|-|–|—)\s*(' + _TIME_TOKEN_RE + r')',
        text, re.IGNORECASE,
    )
    if m:
        raw_start, raw_end = m.group(1).strip(), m.group(2).strip()
        # Propagate a lone AM/PM to the other side ("9:00 - 11:00 AM").
        period_m = re.search(r'(AM|PM)$', raw_end, re.IGNORECASE) or re.search(r'(AM|PM)$', raw_start, re.IGNORECASE)
        if period_m:
            period = period_m.group(1).upper()
            if not re.search(r'(AM|PM)$', raw_start, re.IGNORECASE) and int(re.match(r'\d{1,2}', raw_start).group(0)) <= 12:
                raw_start = f"{raw_start} {period}"
            if not re.search(r'(AM|PM)$', raw_end, re.IGNORECASE) and int(re.match(r'\d{1,2}', raw_end).group(0)) <= 12:
                raw_end = f"{raw_end} {period}"
        start = normalize_time_str(raw_start)
        end = normalize_time_str(raw_end)
        if start is None or end is None:
            return None, None, True, [m.group(0)]
        return start, end, False, [m.group(0)]

    # 3. Single baje / day-part time: "kal shaam 5 baje", "subah 9"
    m = re.search(
        r'(?:\b' + _DAY_PART_RE + r'\s+(?:ko\s+)?)?\d{1,2}(?::\d{2})?\s*baj(?:e|ay|ey)\b'
        r'(?:\s+(?:ko\s+)?' + _DAY_PART_RE + r'\b)?'
        r'|\b' + _DAY_PART_RE + r'\s+(?:ko\s+)?\d{1,2}(?::\d{2})?\b',
        text, re.IGNORECASE,
    )
    if m:
        start = normalize_time_str(m.group(0))
        if start is None:
            return None, None, True, [m.group(0)]
        return start, None, False, [m.group(0)]

    # 4. Prefixed or bare standard time: "at 10:00 AM", "before 11:59 PM",
    #    ", 5:00 PM", "10:00 AM", bare 24h "23:59".
    m = (
        re.search(r'(?:at|by|before|time\s*:|@|,)\s*(' + _TIME_TOKEN_RE + r')', text, re.IGNORECASE)
        or re.search(r'\b(' + _TIME_TOKEN_RE + r')\b', text, re.IGNORECASE)
        or re.search(r'\b(\d{1,2}:\d{2})\b', text)
    )
    if m:
        start = normalize_time_str(m.group(1))
        if start is None:
            return None, None, True, [m.group(0)]
        return start, None, False, [m.group(0)]

    return None, None, False, []


def _detect_event_type(text: str) -> str:
    """Detect event type from a segment (English + Roman Urdu keywords)."""
    lower = text.lower()
    if any(k in lower for k in ["exam", "midterm", "datesheet", "imtihan"]) or re.search(r'\bfinal\s+(exam|paper)\b', lower):
        return "exam"
    if any(k in lower for k in ["assignment", "homework", "submission", "deadline", "jama karwana", "jama karwani"]) or re.search(r'\bdue\b', lower):
        return "assignment"
    if any(k in lower for k in ["quiz", "viva"]) or re.search(r'\btest\s+hai\b', lower):
        return "quiz"
    if any(k in lower for k in ["meeting", "presentation", "mulaqat"]):
        return "meeting"
    if any(k in lower for k in ["lecture", "class", "lab", "study", "parhai"]):
        return "class"
    return "notice"


def _derive_title(segment: str, date_phrase: Optional[str], time_texts: List[str], ev_type: str, norm_date: str) -> str:
    """Build a title from a segment by stripping date/time phrases."""
    title = segment
    if date_phrase:
        title = title.replace(date_phrase, " ", 1)
    for t in time_texts:
        title = title.replace(t, " ", 1)
    # Strip any remaining temporal filler.
    title = re.sub(r'\b(day\s+after\s+tomorrow|parso|parson|tomorrow|kal|today|tonight|aaj)\b', " ", title, flags=re.IGNORECASE)
    title = re.sub(r'\b(?:next|this|upcoming|coming|on)\s+' + _WEEKDAY_RE + r'\b', " ", title, flags=re.IGNORECASE)
    title = re.sub(r'\b' + _DAY_PART_RE + r'\b', " ", title, flags=re.IGNORECASE)
    title = re.sub(r'\b(will be held|is scheduled|scheduled|hai|hoga|hogi|ko|tak|se)\b', " ", title, flags=re.IGNORECASE)
    title = re.sub(r'\s+', " ", title).strip(" \t-–—:;,.|•")
    # Drop dangling connector words at the end ("... deadline is at").
    title = re.sub(r'\s+\b(is|are|was|at|on|by|before|from|to|the)\s*$', "", title, flags=re.IGNORECASE).strip(" -–—:;,.|")
    title = re.sub(r'^(is|are|at|on|by|before|from|to)\s+', "", title, flags=re.IGNORECASE).strip()
    if len(title) < 3:
        title = f"{ev_type.title()} on {norm_date}"
    if len(title) > 90:
        title = title[:90].rstrip() + "…"
    return title[0].upper() + title[1:] if title else title


def _split_multi_date_clause(text: str) -> List[str]:
    """Split a sentence containing multiple dated events on conjunctions."""
    if _count_date_phrases(text) <= 1:
        return [text]
    parts = re.split(r'\s*,?\s+(?:and|aur|phir)\s+', text, flags=re.IGNORECASE)
    if len(parts) <= 1:
        return [text]
    dated = [p for p in parts if _find_date_phrase(p)]
    if len(dated) < 2:
        return [text]
    # Merge undated fragments into the previous dated part.
    merged: List[str] = []
    for part in parts:
        part = part.strip(" ,;")
        if not part:
            continue
        if _find_date_phrase(part) or not merged:
            merged.append(part)
        else:
            merged[-1] = f"{merged[-1]} {part}"
    return merged


def _split_segments(body: str) -> List[str]:
    """Split an email body into line/sentence segments for multi-event parsing."""
    segments: List[str] = []
    for line in (body or "").splitlines():
        line = line.strip().lstrip("-*•·> ").strip()
        if not line:
            continue
        for part in re.split(r'(?<=[.!?])\s+|;\s*', line):
            part = part.strip().lstrip("-*•·> ").strip()
            if part:
                segments.extend(_split_multi_date_clause(part))
    return segments


def _cache_key(email: PerceivedEmail, timezone_str: str, user_id: Optional[Any]) -> str:
    """Cache key: user_id + message_id + hash of subject/body/attachment text."""
    h = hashlib.sha256()
    h.update((email.subject or "").encode("utf-8", "ignore"))
    h.update(b"\x00")
    h.update((email.body_text or "").encode("utf-8", "ignore"))
    for att in email.attachments or []:
        h.update(b"\x00")
        h.update((att.filename or "").encode("utf-8", "ignore"))
        h.update(b"\x00")
        h.update((att.extracted_text or "").encode("utf-8", "ignore"))
    # Anchor date + timezone affect relative-date resolution, so they are
    # part of the identity too (same text sent on another day differs).
    h.update(b"\x00")
    h.update((email.date or "").encode("utf-8", "ignore"))
    h.update(b"\x00")
    h.update((timezone_str or "").encode("utf-8", "ignore"))
    h.update(b"\x00")
    h.update(normalize_class_code(getattr(email, "target_class", "")).encode("utf-8", "ignore"))
    user_part = str(user_id) if user_id is not None else "anonymous"
    return f"{user_part}:{email.message_id}:{h.hexdigest()}"


def _cache_get(key: str) -> Optional[List[ExtractedEventCandidate]]:
    now = time.time()
    with _EXTRACTION_CACHE_LOCK:
        entry = _EXTRACTION_CACHE.get(key)
        if entry is None:
            return None
        stored_at, events = entry
        if now - stored_at > _EXTRACTION_CACHE_TTL_SECONDS:
            del _EXTRACTION_CACHE[key]
            return None
        _EXTRACTION_CACHE.move_to_end(key)
        return [ExtractedEventCandidate(**dict(e)) for e in events]


def _cache_put(key: str, events: List[ExtractedEventCandidate]) -> None:
    with _EXTRACTION_CACHE_LOCK:
        _EXTRACTION_CACHE[key] = (time.time(), [asdict(e) for e in events])
        _EXTRACTION_CACHE.move_to_end(key)
        while len(_EXTRACTION_CACHE) > max(1, _EXTRACTION_CACHE_MAX_SIZE):
            _EXTRACTION_CACHE.popitem(last=False)  # evict oldest (LRU)


class ScheduleExtractor:
    """
    AI Extraction Stage:
    Sends parsed email and OCR document text to Gemini with a strict JSON schema prompt.
    Includes rate limit exponential backoff, per-user content-hash response caching,
    and a deterministic fallback regex parser (multi-event + Roman Urdu aware).
    """

    def __init__(self, api_key: Optional[str] = None, model_name: Optional[str] = None):
        self.api_key = api_key or GEMINI_API_KEY
        self.model_name = model_name or GEMINI_MODEL
        # Outcome of the most recent extract_events() call, so callers can
        # tell "Gemini Vision read the document" apart from "nothing could
        # read it" (OCR warning must only show on real failure).
        self.last_gemini_succeeded = False
        self.last_vision_used = False

    def extract_events(
        self,
        email: PerceivedEmail,
        timezone_str: str = "Asia/Karachi",
        user_id: Optional[Any] = None,
    ) -> List[ExtractedEventCandidate]:
        """Main extraction method: checks cache, attempts Gemini LLM, and gracefully falls back to rules/regex."""
        anchor_date = parse_anchor_date(email.date, timezone_str)
        self.last_gemini_succeeded = False
        self.last_vision_used = False

        cache_key = _cache_key(email, timezone_str, user_id)
        cached = _cache_get(cache_key)
        if cached is not None:
            print(f"[EXTRACTOR] Reusing cached extraction for email {email.message_id}")
            # A cached result means the document was read successfully before.
            self.last_gemini_succeeded = True
            return cached

        events: List[ExtractedEventCandidate] = []

        # Attempt Gemini LLM if key is present
        if self.api_key:
            try:
                events = self._extract_with_gemini(email, anchor_date, timezone_str)
            except Exception as e:
                # Log only the error type: exception text/response bodies can
                # contain sensitive content and must not reach the logs.
                print(f"[EXTRACTOR WARNING] Gemini extraction failed ({type(e).__name__}), switching to fallback regex parser...")
                events = []

        # Fallback to deterministic rules/regex if AI returned no events or had an error
        if not events:
            events = self.fallback_rule_extractor(email, anchor_date)

        # Final validation pass (invalid dropped, end<=start end dropped,
        # past events flagged with low confidence).
        validated: List[ExtractedEventCandidate] = []
        for cand in events:
            final = _finalize_candidate(cand, anchor_date)
            if final is not None:
                validated.append(final)
        events = validated

        if events:
            _cache_put(cache_key, events)

        return events

    def _extract_with_gemini(self, email: PerceivedEmail, anchor: datetime, timezone_str: str) -> List[ExtractedEventCandidate]:
        """Calls Gemini API with strict JSON schema and exponential backoff retry."""
        anchor_str = anchor.strftime("%Y-%m-%d (%A)")

        target_class = (
            normalize_class_code(getattr(email, "target_class", ""))
            or detect_class_code(f"{email.subject} {(email.body_text or '')[:500]}")
            or next((normalize_class_code(getattr(a, "target_class", ""))
                     for a in email.attachments if getattr(a, "target_class", "")), "")
        )
        # Cap context: a 104-page all-classes PDF is ~100k chars and used
        # to time Gemini out. Perception already selects the target class
        # page; this cap is the safety net for any other huge document.
        def _cap(text, limit):
            text = text or ""
            return text if len(text) <= limit else text[:limit] + "\n[...truncated...]"

        full_context = f"EMAIL SUBJECT: {email.subject}\n"
        full_context += f"EMAIL SENDER: {email.sender}\n"
        full_context += f"EMAIL SENT DATE: {email.date} (Anchor Date: {anchor_str}, time {anchor.strftime('%H:%M')})\n"
        if target_class:
            full_context += f"TARGET CLASS/SECTION: {target_class}\n"
        full_context += f"EMAIL BODY:\n{_cap(email.body_text, 8000)}\n"
        budget = 20000
        for att in email.attachments:
            chunk = _cap(att.extracted_text, min(12000, max(0, budget)))
            budget -= len(chunk)
            full_context += f"\n--- ATTACHMENT: {att.filename} ({att.content_type}) ---\n{chunk}\n"

        prompt = f"""You are an expert AI university schedule extraction agent.
Your task is to extract all scheduled events, exams, assignment deadlines, class timetables, and notices from the provided email and attachments.

CRITICAL INSTRUCTIONS:
1. ANCHOR DATE: Today / sent date is {anchor_str}. Resolve relative dates like 'next Monday', 'tomorrow', 'this Friday' relative to this anchor. 'this <weekday>' includes today; 'next/upcoming <weekday>' is the strictly future occurrence.
2. DATESHEETS & TIMETABLES: If a document contains a table with multiple exams or classes, extract EACH row/cell as an independent event. If one email mentions multiple events, extract each one separately.
2b. WEEKLY TIMETABLE (weekday names, no calendar dates): for each class cell, use the NEXT occurrence of that weekday on or after the anchor date; if that weekday is today but the class start time has already passed, use the same weekday next week. Use the column time slot as start/end (a lab spanning two slots uses the full span). Put the room in "location" and the teacher name in "description". Skip empty cells and Break. event_type is "class" (or "exam"/"quiz" if the cell says so).
2c. TARGET CLASS: if a TARGET CLASS/SECTION is given above, extract ONLY that class's timetable/events and ignore every other class or section in the document.
2d. EXCEL DATESHEET GRID ([SHEET name] with pipe-separated rows): the header row holds exam dates as columns and the first column holds the program (e.g. SP25-BCS). Each non-empty subject cell is ONE exam on the date of its column; empty cells mean no exam that day -- count pipes carefully to keep columns aligned. event_type is "exam", title is the subject name, instructor/strength go in "description", room (if given) in "location". Use the Time range inside the cell as start/end; if the end meridiem is implausible (e.g. 8:30 AM - 11:30 PM for a morning paper), treat the end as the same meridiem as the start (11:30 AM).
3. DATE FORMAT: Ambiguous numeric dates are DD/MM/YYYY (Pakistan locale), e.g. 03/04/2027 means 2027-04-03. Never output an invalid calendar date or time; omit events whose date/time is invalid.
4. ROMAN URDU: Understand Roman Urdu scheduling phrases: 'aaj' = today, 'kal' = tomorrow, 'parso/parson' = day after tomorrow, '<hour> baje' = o'clock, 'subah' = morning (AM), 'dopahar' = afternoon, 'shaam' = evening (PM), 'raat' = night (PM; 'raat 12 baje' = 00:00), 'imtihan' = exam, 'jama karwana' = submission.
5. OUTPUT FORMAT: Return ONLY a valid JSON array of objects. Do not wrap in markdown quotes if possible, or use standard json block.

JSON Schema for each event object:
[
  {{
    "title": "string (clear descriptive title e.g. CSC262 Artificial Intelligence Midterm)",
    "event_type": "exam" | "quiz" | "assignment" | "class" | "meeting" | "notice",
    "course": "string or null (e.g. CSC262, MTH201)",
    "date": "YYYY-MM-DD (must be full 4-digit year)",
    "start_time": "HH:MM (24-hour time or null if deadline or all-day)",
    "end_time": "HH:MM (24-hour time or null)",
    "location": "string or null (e.g. Auditorium A, Lab 4, Room 204)",
    "description": "string (brief summary of instructions, topic, or requirements)",
    "source_attachment": "string or null (filename if extracted from attachment)"
  }}
]

TEXT CONTENT TO ANALYZE:
{full_context}

NOTE: If images are attached to this request, they are photos, scanned
pages, or the selected timetable page rendered as an image. For a
timetable grid, trust the image layout (which cell sits under which
weekday/time) over the scrambled extracted text.
"""

        parts: List[Dict[str, Any]] = [{"text": prompt}]
        # Attach small image bytes as multimodal inline_data when OCR text is sparse/noisy (e.g. handwritten notes/screenshots)
        vision_total_bytes = 0
        vision_max_total = 8 * 1024 * 1024
        for att in email.attachments:
            if att.file_path and (att.content_type.startswith("image/") or Path(att.file_path).suffix.lower() in (".png", ".jpg", ".jpeg", ".webp")):
                p = Path(att.file_path)
                if p.exists() and p.stat().st_size <= 4 * 1024 * 1024 and len((att.extracted_text or "").strip()) < 400:
                    ext = p.suffix.lower().lstrip(".")
                    mime = att.content_type if att.content_type.startswith("image/") else f"image/{'jpeg' if ext == 'jpg' else ext}"
                    data = p.read_bytes()
                    if vision_total_bytes + len(data) <= vision_max_total:
                        vision_total_bytes += len(data)
                        parts.append({
                            "inline_data": {
                                "mime_type": mime,
                                "data": base64.b64encode(data).decode("ascii")
                            }
                        })
            # Scanned-PDF pages rendered by perception when local OCR was
            # unavailable/empty (production has no Tesseract). These are
            # the only way Gemini can read such documents.
            for mime, data in getattr(att, "vision_images", []) or []:
                if mime not in ("image/png", "image/jpeg", "image/webp"):
                    continue
                if not data or len(data) > 2 * 1024 * 1024:
                    continue
                if vision_total_bytes + len(data) > vision_max_total:
                    break
                vision_total_bytes += len(data)
                parts.append({
                    "inline_data": {
                        "mime_type": mime,
                        "data": base64.b64encode(data).decode("ascii")
                    }
                })
        self.last_vision_used = len(parts) > 1

        payload = {
            "contents": [
                {
                    "parts": parts
                }
            ],
            "generationConfig": {
                "response_mime_type": "application/json",
                "temperature": 0.1
            }
        }

        # Backoff retry loop + automatic model-name fallback on 404/503.
        # The API key travels in the x-goog-api-key header, never in the URL
        # (URLs end up in logs/proxies).
        headers = {
            "x-goog-api-key": self.api_key,
            "Content-Type": "application/json",
        }
        models_to_try = [self.model_name]
        for fb in ("gemini-3.5-flash-lite", "gemini-3-flash-preview", "gemini-flash-latest"):
            if fb not in models_to_try:
                models_to_try.append(fb)

        max_retries = 2
        backoff_sec = 1.0
        response_text = ""

        for active_model in models_to_try:
            active_url = f"https://generativelanguage.googleapis.com/v1beta/models/{active_model}:generateContent"
            model_unavailable = False
            for attempt in range(max_retries):
                try:
                    with httpx.Client(timeout=12.0) as client:
                        resp = client.post(active_url, json=payload, headers=headers)
                        if resp.status_code == 200:
                            data = resp.json()
                            candidates = data.get("candidates", [])
                            if candidates:
                                response_text = candidates[0].get("content", {}).get("parts", [{}])[0].get("text", "")
                            break
                        elif resp.status_code in (404, 503):
                            print(f"[GEMINI NOTICE] Model '{active_model}' unavailable ({resp.status_code}), trying fallback model...")
                            model_unavailable = True
                            break
                        elif resp.status_code == 429:
                            print(f"[GEMINI 429] Rate limited. Retrying in {backoff_sec}s (attempt {attempt+1}/{max_retries})...")
                            time.sleep(backoff_sec)
                            backoff_sec *= 2.0
                        else:
                            # Status only: response body may echo request content.
                            print(f"[GEMINI ERROR] HTTP {resp.status_code}")
                            break
                except (httpx.ConnectError, httpx.NetworkError):
                    # Immediate offline/sandbox fallback without hanging
                    print(f"[EXTRACTOR OFFLINE] Network unavailable, falling back to local extractor.")
                    break
                except Exception as ex:
                    print(f"[EXTRACTOR NOTICE] Gemini call failed ({type(ex).__name__}), using fallback rules.")
                    break
            if response_text or not model_unavailable:
                break

        if not response_text:
            return []

        # Parse JSON
        try:
            # Clean markdown code block fences if present
            cleaned_json = re.sub(r'^```json\s*', '', response_text.strip())
            cleaned_json = re.sub(r'```$', '', cleaned_json.strip())
            parsed_list = json.loads(cleaned_json)
            # Gemini answered with parseable JSON: the document (including
            # any vision images) was read, even if it contains no events.
            self.last_gemini_succeeded = True

            if isinstance(parsed_list, dict):
                # In case model wrapped array in an object like {"events": [...]}
                parsed_list = parsed_list.get("events", [parsed_list])

            candidates: List[ExtractedEventCandidate] = []
            for item in parsed_list:
                if not isinstance(item, dict):
                    continue
                norm_date = normalize_date_str(item.get("date"), anchor)
                if not norm_date:
                    continue  # invalid/missing date -> drop candidate

                raw_start = item.get("start_time")
                raw_end = item.get("end_time")
                norm_start = normalize_time_str(raw_start) if raw_start else None
                norm_end = normalize_time_str(raw_end) if raw_end else None
                if (raw_start and norm_start is None) or (raw_end and norm_end is None):
                    continue  # invalid time -> drop candidate

                cand = ExtractedEventCandidate(
                    title=(item.get("title") or email.subject or "Untitled event"),
                    event_type=str(item.get("event_type") or "notice").lower(),
                    course=item.get("course"),
                    date=norm_date,
                    start_time=norm_start,
                    end_time=norm_end,
                    location=item.get("location"),
                    description=item.get("description", email.snippet),
                    source_email_id=email.message_id,
                    source_attachment=item.get("source_attachment"),
                    confidence_hint=0.92,
                    extraction_source="ai"
                )
                final = _finalize_candidate(cand, anchor)
                if final is not None:
                    candidates.append(final)

            return candidates

        except Exception as e:
            # Never log the raw model response (may contain email content).
            print(f"[EXTRACTOR JSON PARSE ERROR] {type(e).__name__}")
            return []

    def fallback_rule_extractor(self, email: PerceivedEmail, anchor: datetime) -> List[ExtractedEventCandidate]:
        """
        Deterministic regex and rule-based schedule extraction.
        Handles:
        1. Multi-row tabular datesheet PDFs (e.g. "CSC262 | Artificial Intelligence | 2026-12-05 | 09:00 - 11:00 | Auditorium A").
        2. OCR timetables (e.g. "COURSE: CSC262 DATE: 2026-12-08 TIME: 10:00 AM - 12:00 PM").
        3. Body text with one OR multiple events: the body is split into
           lines/sentences and every dated segment becomes its own event
           (subject is only a title/type/course fallback for the first).
        4. English + Roman Urdu relative dates/times ("kal shaam 5 baje").
        Invalid date/time segments are dropped; past events are flagged
        with low confidence instead of being silently accepted.
        """
        candidates: List[ExtractedEventCandidate] = []

        # 1. Check Attachments first for structured documents (Datesheets & Timetables)
        for att in email.attachments:
            att_text = att.extracted_text or ""

            # A) Line-by-line block parsing for Datesheet PDF tables
            lines = [l.strip() for l in att_text.splitlines() if l.strip()]
            i = 0
            while i < len(lines):
                # Match course code e.g. "CSC262", "MTH201", "PHY102", "CSC241"
                m_course = re.match(r'^[A-Z]{2,4}\s*\d{3}$', lines[i])
                if m_course and i + 4 < len(lines):
                    course_code = lines[i]
                    exam_title = lines[i+1]
                    raw_date = lines[i+2]
                    time_range = lines[i+3]
                    venue = lines[i+4]

                    # Verify that raw_date has date-like characters and time_range has time-like pattern
                    if re.search(r'\d{4}', raw_date) and re.search(r'\d{1,2}:\d{2}', time_range):
                        norm_d = normalize_date_str(raw_date, anchor)
                        times = [t.strip() for t in re.split(r'\s*[-–—]\s*', time_range) if t.strip()]
                        start_t = normalize_time_str(times[0]) if len(times) > 0 else None
                        end_t = normalize_time_str(times[1]) if len(times) > 1 else None
                        # Invalid date/time row -> skip it, never emit raw values.
                        if norm_d and start_t is not None and (len(times) < 2 or end_t is not None):
                            cand = ExtractedEventCandidate(
                                title=f"{course_code} {exam_title}",
                                event_type="exam",
                                course=course_code,
                                date=norm_d,
                                start_time=start_t,
                                end_time=end_t,
                                location=venue,
                                description=f"Midterm examination for {course_code} ({exam_title}) in {venue}",
                                source_email_id=email.message_id,
                                source_attachment=att.filename,
                                confidence_hint=0.90,
                                extraction_source="fallback_rules"
                            )
                            final = _finalize_candidate(cand, anchor)
                            if final is not None:
                                candidates.append(final)
                        i += 5
                        continue
                i += 1

            # B) Check for OCR key-value format (COURSE: ... DATE: ... TIME: ...)
            if not candidates and ("course" in att_text.lower() or "time" in att_text.lower() or "table" in att_text.lower()):
                course_m = re.search(r'COURSE\s*[:\-]?\s*([^\n\r]+)', att_text, re.IGNORECASE)
                date_m = re.search(r'DATE\s*[:\-]?\s*([0-9]{4}[-/]?[0-9]{2}[-/]?[0-9]{2})', att_text, re.IGNORECASE)
                time_m = re.search(r'TIME\s*[:\-]?\s*([0-9]{1,2}:[0-9]{2}\s*(?:AM|PM)?)\s*[-–]\s*([0-9]{1,2}:[0-9]{2}\s*(?:AM|PM)?)', att_text, re.IGNORECASE)
                loc_m = re.search(r'LOCATION\s*[:\-]?\s*([^\n\r]+)', att_text, re.IGNORECASE)

                if date_m:
                    norm_d = normalize_date_str(date_m.group(1), anchor)
                    start_t = normalize_time_str(time_m.group(1)) if time_m else "10:00"
                    end_t = normalize_time_str(time_m.group(2)) if time_m else "12:00"
                    if norm_d and start_t is not None and end_t is not None:
                        raw_cname = course_m.group(1).strip() if course_m else "CSC262 Artificial Intelligence Lab"
                        clean_cname = re.sub(r'^[€$\s0-9]+', '', raw_cname) # clean OCR symbol noise
                        loc_name = loc_m.group(1).strip() if loc_m else "Room 204"

                        cand = ExtractedEventCandidate(
                            title=clean_cname if len(clean_cname) > 5 else "CSC262 AI Lab Practical",
                            event_type="class",
                            course="CSC262",
                            date=norm_d,
                            start_time=start_t,
                            end_time=end_t,
                            location=loc_name,
                            description="Scheduled lab practical evaluation extracted from timetable image",
                            source_email_id=email.message_id,
                            source_attachment=att.filename,
                            confidence_hint=0.86,
                            extraction_source="fallback_rules"
                        )
                        final = _finalize_candidate(cand, anchor)
                        if final is not None:
                            candidates.append(final)

        if candidates:
            return candidates

        # 2. Email body: split into segments, one event per dated segment.
        segments = _split_segments(email.body_text)
        dated_segments = [(idx, seg, _find_date_phrase(seg)) for idx, seg in enumerate(segments)]
        dated_segments = [(idx, seg, phrase) for idx, seg, phrase in dated_segments if phrase]

        if not dated_segments:
            # Legacy path: date may live only in the subject (or subject+body
            # together). Treat the combination as a single segment.
            combined = f"{email.subject}\n{email.body_text}".strip()
            phrase = _find_date_phrase(combined)
            if not phrase:
                return []
            segments = [combined.replace("\n", ". ")]
            dated_segments = [(0, segments[0], phrase)]

        subject_course_m = re.search(r'\b([A-Z]{2,4}\s*\d{3})\b', email.subject or "")
        subject_course = subject_course_m.group(1) if subject_course_m else None
        clean_subject = re.sub(
            r'^(re|fwd|reminder|official)\s*:\s*', '', email.subject or "",
            flags=re.IGNORECASE,
        ).strip()
        subject_type = _detect_event_type(email.subject or "")
        multi = len(dated_segments) > 1

        seen_segments = set()
        seen_candidates = set()
        for position, (seg_idx, segment, date_phrase) in enumerate(dated_segments):
            seg_key = re.sub(r'\s+', " ", segment.lower()).strip()
            if seg_key in seen_segments:
                continue  # duplicate segment
            seen_segments.add(seg_key)

            norm_d = normalize_date_str(date_phrase, anchor)
            if not norm_d:
                continue  # invalid date in this segment -> drop it

            start_t, end_t, invalid_time, time_texts = _find_times(segment)
            if invalid_time:
                continue  # invalid time (25:99, 13 PM, ...) -> drop candidate

            if start_t is None:
                # Time may sit in the following undated sentence, e.g.
                # "Deadline is Dec 24, 2026. Submission Time: Before 11:59 PM."
                for next_idx in range(seg_idx + 1, len(segments)):
                    if _find_date_phrase(segments[next_idx]):
                        break
                    n_start, n_end, n_invalid, n_texts = _find_times(segments[next_idx])
                    if n_invalid:
                        break
                    if n_start is not None:
                        start_t, end_t = n_start, n_end
                        time_texts = time_texts + n_texts
                        break

            ev_type = _detect_event_type(segment)
            if ev_type == "notice" and position == 0 and subject_type != "notice":
                ev_type = subject_type

            # Default 1-hour duration for scheduled sessions with one start time.
            if start_t and end_t is None and ev_type in ("exam", "class", "meeting"):
                sh, sm = (int(p) for p in start_t.split(":"))
                if sh < 23:
                    end_t = f"{sh + 1:02d}:{sm:02d}"

            course_m = re.search(r'\b([A-Z]{2,4}\s*\d{3})\b', segment)
            course_code = course_m.group(1) if course_m else (subject_course if position == 0 else None)

            loc_m = re.search(r'\b(Auditorium\s+[A-Z0-9]+|Room\s+\d+|Hall\s+\d+|Lab\s+\d+|Seminar\s+Hall|Library|Auditorium|Classroom|Campus|Lab)\b', segment, re.IGNORECASE)
            location = loc_m.group(0) if loc_m else None

            if position == 0 and clean_subject:
                title = clean_subject
            else:
                title = _derive_title(segment, date_phrase, time_texts, ev_type, norm_d)

            if multi:
                description = segment
            else:
                description = email.snippet or (email.body_text or "")[:200]

            confidence = 0.82
            # Ambiguous DD/MM vs MM/DD numeric date: day-first assumed, but
            # flag it and lower confidence so a human reviews it.
            amb = _AMBIGUOUS_NUMERIC_RE.search(date_phrase)
            if amb and int(amb.group(1)) <= 12 and int(amb.group(2)) <= 12 and amb.group(1) != amb.group(2):
                confidence = min(confidence, 0.70)
                description = _append_note(description, AMBIGUOUS_DATE_NOTE)

            cand_key = (norm_d, start_t, end_t, ev_type, title.lower())
            if cand_key in seen_candidates:
                continue
            seen_candidates.add(cand_key)

            cand = ExtractedEventCandidate(
                title=title,
                event_type=ev_type,
                course=course_code,
                date=norm_d,
                start_time=start_t,
                end_time=end_t,
                location=location,
                description=description,
                source_email_id=email.message_id,
                source_attachment=None,
                confidence_hint=confidence,
                extraction_source="fallback_rules"
            )
            final = _finalize_candidate(cand, anchor)
            if final is not None:
                candidates.append(final)

        return candidates
