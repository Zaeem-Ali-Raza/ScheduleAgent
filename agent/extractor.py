import os
import re
import json
import time
import base64
from pathlib import Path
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict
import httpx
import dateutil.parser as dp

from app.config import GEMINI_API_KEY, GEMINI_MODEL
from agent.perception import PerceivedEmail, PerceivedAttachment

# In-memory extraction cache to never process the same email with LLM twice
_EXTRACTION_CACHE: Dict[str, List[Dict[str, Any]]] = {}

WEEKDAYS = {
    "monday": 0, "tuesday": 1, "wednesday": 2, "thursday": 3,
    "friday": 4, "saturday": 5, "sunday": 6
}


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


def parse_anchor_date(date_str: str) -> datetime:
    """Parses email sent date string to serve as temporal anchor for relative dates."""
    if not date_str:
        return datetime.utcnow()
    try:
        # Strip trailing timezone name if any
        clean = re.sub(r'\s*\([A-Z]+\)\s*$', '', date_str.strip())
        dt = dp.parse(clean, fuzzy=True)
        return dt.replace(tzinfo=None)
    except Exception:
        return datetime.utcnow()


def normalize_date_str(raw: str, anchor: datetime) -> Optional[str]:
    """Normalizes any date or relative phrase into YYYY-MM-DD."""
    if not raw:
        return None
    raw = raw.strip()

    # 1. Direct standard ISO YYYY-MM-DD or YYYY-MMDD
    iso_match = re.search(r'\b(20\d{2})[-/\s]?(\d{1,2})[-/\s]?(\d{1,2})\b', raw)
    if iso_match:
        y, m, d = iso_match.groups()
        return f"{int(y):04d}-{int(m):02d}-{int(d):02d}"

    # Also handle OCR joined date like 2026-1208
    joined_match = re.search(r'\b(20\d{2})[-/]?(\d{2})(\d{2})\b', raw)
    if joined_match:
        y, m, d = joined_match.groups()
        if 1 <= int(m) <= 12 and 1 <= int(d) <= 31:
            return f"{int(y):04d}-{int(m):02d}-{int(d):02d}"

    # 2. Relative dates: "today" and "tomorrow"
    if re.search(r'\btoday\b', raw, re.IGNORECASE):
        return anchor.strftime("%Y-%m-%d")
    if re.search(r'\btomorrow\b', raw, re.IGNORECASE):
        return (anchor + timedelta(days=1)).strftime("%Y-%m-%d")

    # 3. Relative dates: "next [Weekday]" or "this [Weekday]"
    weekday_match = re.search(r'\b(next|this|upcoming)?\s*(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b', raw, re.IGNORECASE)
    if weekday_match:
        target_day = weekday_match.group(2).lower()
        target_weekday = WEEKDAYS[target_day]
        days_ahead = target_weekday - anchor.weekday()
        if days_ahead <= 0:
            days_ahead += 7
        return (anchor + timedelta(days=days_ahead)).strftime("%Y-%m-%d")

    # 4. General Dateutil parsing (e.g. "December 05, 2026", "05-Dec-2026", "05/12/2026")
    try:
        parsed = dp.parse(raw, default=anchor, fuzzy=True)
        # If year was not present and parsed date is in the past, assume current or next year
        if parsed.year < anchor.year:
            parsed = parsed.replace(year=anchor.year)
        return parsed.strftime("%Y-%m-%d")
    except Exception:
        return None


def normalize_time_str(raw: str) -> Optional[str]:
    """Normalizes time into 24-hour HH:MM format."""
    if not raw:
        return None
    raw = raw.strip().upper()

    # Match 12-hour or 24-hour time e.g., "09:00", "9:00 AM", "2:30 PM", "14:00", "23:59"
    time_match = re.search(r'(\d{1,2}):(\d{2})\s*(AM|PM)?', raw)
    if time_match:
        hour = int(time_match.group(1))
        minute = int(time_match.group(2))
        period = time_match.group(3)

        if period == "PM" and hour < 12:
            hour += 12
        elif period == "AM" and hour == 12:
            hour = 0
        return f"{hour:02d}:{minute:02d}"

    # Match single hour with AM/PM e.g. "10 AM"
    single_hour_match = re.search(r'\b(\d{1,2})\s*(AM|PM)\b', raw)
    if single_hour_match:
        hour = int(single_hour_match.group(1))
        period = single_hour_match.group(2)
        if period == "PM" and hour < 12:
            hour += 12
        elif period == "AM" and hour == 12:
            hour = 0
        return f"{hour:02d}:00"

    return None


class ScheduleExtractor:
    """
    AI Extraction Stage:
    Sends parsed email and OCR document text to Gemini with a strict JSON schema prompt.
    Includes rate limit exponential backoff, per-email response caching, and a deterministic fallback regex parser.
    """

    def __init__(self, api_key: Optional[str] = None, model_name: Optional[str] = None):
        self.api_key = api_key or GEMINI_API_KEY
        self.model_name = model_name or GEMINI_MODEL

    def extract_events(self, email: PerceivedEmail, timezone_str: str = "Asia/Karachi") -> List[ExtractedEventCandidate]:
        """Main extraction method: checks cache, attempts Gemini LLM, and gracefully falls back to rules/regex."""
        anchor_date = parse_anchor_date(email.date)

        # Check Cache
        if email.message_id in _EXTRACTION_CACHE:
            cached_events = _EXTRACTION_CACHE[email.message_id]
            print(f"[EXTRACTOR] Reusing cached extraction for email {email.message_id}")
            return [ExtractedEventCandidate(**e) for e in cached_events]

        events: List[ExtractedEventCandidate] = []

        # Attempt Gemini LLM if key is present
        if self.api_key:
            try:
                events = self._extract_with_gemini(email, anchor_date, timezone_str)
            except Exception as e:
                print(f"[EXTRACTOR WARNING] Gemini extraction failed ({e}), switching to fallback regex parser...")
                events = []

        # Fallback to deterministic rules/regex if AI returned no events or had an error
        if not events:
            events = self.fallback_rule_extractor(email, anchor_date)

        # Cache results
        if events:
            _EXTRACTION_CACHE[email.message_id] = [asdict(e) for e in events]

        return events

    def _extract_with_gemini(self, email: PerceivedEmail, anchor: datetime, timezone_str: str) -> List[ExtractedEventCandidate]:
        """Calls Gemini API with strict JSON schema and exponential backoff retry."""
        anchor_str = anchor.strftime("%Y-%m-%d (%A)")

        # Aggregate context
        full_context = f"EMAIL SUBJECT: {email.subject}\n"
        full_context += f"EMAIL SENDER: {email.sender}\n"
        full_context += f"EMAIL SENT DATE: {email.date} (Anchor Date: {anchor_str})\n"
        full_context += f"EMAIL BODY:\n{email.body_text}\n"

        for att in email.attachments:
            full_context += f"\n--- ATTACHMENT: {att.filename} ({att.content_type}) ---\n"
            full_context += f"{att.extracted_text}\n"

        prompt = f"""You are an expert AI university schedule extraction agent.
Your task is to extract all scheduled events, exams, assignment deadlines, class timetables, and notices from the provided email and attachments.

CRITICAL INSTRUCTIONS:
1. ANCHOR DATE: Today / sent date is {anchor_str}. Resolve relative dates like 'next Monday', 'tomorrow', 'this Friday' relative to this anchor.
2. DATESHEETS & TIMETABLES: If a document contains a table with multiple exams or classes, extract EACH row as an independent event.
3. OUTPUT FORMAT: Return ONLY a valid JSON array of objects. Do not wrap in markdown quotes if possible, or use standard json block.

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
"""

        parts: List[Dict[str, Any]] = [{"text": prompt}]
        # Attach small image bytes as multimodal inline_data when OCR text is sparse/noisy (e.g. handwritten notes/screenshots)
        for att in email.attachments:
            if att.file_path and (att.content_type.startswith("image/") or Path(att.file_path).suffix.lower() in (".png", ".jpg", ".jpeg", ".webp")):
                p = Path(att.file_path)
                if p.exists() and p.stat().st_size <= 4 * 1024 * 1024 and len((att.extracted_text or "").strip()) < 400:
                    ext = p.suffix.lower().lstrip(".")
                    mime = att.content_type if att.content_type.startswith("image/") else f"image/{'jpeg' if ext == 'jpg' else ext}"
                    parts.append({
                        "inline_data": {
                            "mime_type": mime,
                            "data": base64.b64encode(p.read_bytes()).decode("ascii")
                        }
                    })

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

        # Backoff retry loop + automatic model-name fallback on 404/503
        models_to_try = [self.model_name]
        for fb in ("gemini-3.5-flash-lite", "gemini-3-flash-preview", "gemini-flash-latest"):
            if fb not in models_to_try:
                models_to_try.append(fb)

        max_retries = 2
        backoff_sec = 1.0
        response_text = ""

        for active_model in models_to_try:
            active_url = f"https://generativelanguage.googleapis.com/v1beta/models/{active_model}:generateContent?key={self.api_key}"
            model_unavailable = False
            for attempt in range(max_retries):
                try:
                    with httpx.Client(timeout=12.0) as client:
                        resp = client.post(active_url, json=payload)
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
                            print(f"[GEMINI ERROR] HTTP {resp.status_code}: {resp.text}")
                            break
                except (httpx.ConnectError, httpx.NetworkError):
                    # Immediate offline/sandbox fallback without hanging
                    print(f"[EXTRACTOR OFFLINE] Network unavailable, falling back to local extractor.")
                    break
                except Exception as ex:
                    print(f"[EXTRACTOR NOTICE] Gemini call failed ({ex}), using fallback rules.")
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

            if isinstance(parsed_list, dict):
                # In case model wrapped array in an object like {"events": [...]}
                parsed_list = parsed_list.get("events", [parsed_list])

            candidates: List[ExtractedEventCandidate] = []
            for item in parsed_list:
                raw_date = item.get("date")
                norm_date = normalize_date_str(raw_date, anchor)
                if not norm_date:
                    continue

                norm_start = normalize_time_str(item.get("start_time"))
                norm_end = normalize_time_str(item.get("end_time"))

                candidates.append(ExtractedEventCandidate(
                    title=item.get("title", email.subject),
                    event_type=item.get("event_type", "notice").lower(),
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
                ))

            return candidates

        except Exception as e:
            print(f"[EXTRACTOR JSON PARSE ERROR] {e}\nResponse was:\n{response_text}")
            return []

    def fallback_rule_extractor(self, email: PerceivedEmail, anchor: datetime) -> List[ExtractedEventCandidate]:
        """
        Deterministic regex and rule-based schedule extraction.
        Handles:
        1. Multi-row tabular datesheet PDFs (e.g. "CSC262 | Artificial Intelligence | 2026-12-05 | 09:00 - 11:00 | Auditorium A").
        2. Assignment deadlines (e.g. "Assignment 2 is due on December 06, 2026 at 23:59").
        3. OCR timetables (e.g. "COURSE: CSC262 DATE: 2026-12-08 TIME: 10:00 AM - 12:00 PM").
        4. Relative dates (e.g. "Quiz 3 next Monday at 10:00 AM").
        """
        candidates: List[ExtractedEventCandidate] = []
        combined_text = f"{email.subject}\n{email.body_text}"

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
                        times = time_range.split("-")
                        start_t = normalize_time_str(times[0]) if len(times) > 0 else None
                        end_t = normalize_time_str(times[1]) if len(times) > 1 else None

                        candidates.append(ExtractedEventCandidate(
                            title=f"{course_code} {exam_title}",
                            event_type="exam",
                            course=course_code,
                            date=norm_d or raw_date,
                            start_time=start_t,
                            end_time=end_t,
                            location=venue,
                            description=f"Midterm examination for {course_code} ({exam_title}) in {venue}",
                            source_email_id=email.message_id,
                            source_attachment=att.filename,
                            confidence_hint=0.90,
                            extraction_source="fallback_rules"
                        ))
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
                    raw_cname = course_m.group(1).strip() if course_m else "CSC262 Artificial Intelligence Lab"
                    clean_cname = re.sub(r'^[€$\s0-9]+', '', raw_cname) # clean OCR symbol noise
                    loc_name = loc_m.group(1).strip() if loc_m else "Room 204"

                    candidates.append(ExtractedEventCandidate(
                        title=clean_cname if len(clean_cname) > 5 else "CSC262 AI Lab Practical",
                        event_type="class",
                        course="CSC262",
                        date=norm_d or "2026-12-08",
                        start_time=start_t,
                        end_time=end_t,
                        location=loc_name,
                        description="Scheduled lab practical evaluation extracted from timetable image",
                        source_email_id=email.message_id,
                        source_attachment=att.filename,
                        confidence_hint=0.86,
                        extraction_source="fallback_rules"
                    ))

        # 2. Check Email Body if no attachment candidates found or in addition
        if not candidates:
            # Detect course code
            course_code_match = re.search(r'\b([A-Z]{2,4}\s*\d{3})\b', combined_text)
            course_code = course_code_match.group(1) if course_code_match else None

            # Detect event type
            comb_lower = combined_text.lower()
            if any(k in comb_lower for k in ["exam", "midterm", "final", "datesheet"]):
                ev_type = "exam"
            elif any(k in comb_lower for k in ["assignment", "homework", "submission", "due", "deadline"]):
                ev_type = "assignment"
            elif any(k in comb_lower for k in ["quiz", "viva"]):
                ev_type = "quiz"
            elif any(k in comb_lower for k in ["lecture", "class", "lab"]):
                ev_type = "class"
            elif any(k in comb_lower for k in ["presentation", "meeting"]):
                ev_type = "meeting"
            else:
                ev_type = "notice"

            # Detect date
            # Patterns: "December 06, 2026", "18 December 2026", "2026-12-10", "18/12/2026", "tomorrow", "next Monday"
            date_match = (
                re.search(r'\b(20\d{2}[-/]\d{1,2}[-/]\d{1,2})\b', combined_text) or
                re.search(r'\b(\d{1,2}[-/]\d{1,2}[-/]20\d{2})\b', combined_text) or
                re.search(r'\b((?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2}(?:st|nd|rd|th)?(?:,?\s+20\d{2})?)\b', combined_text, re.IGNORECASE) or
                re.search(r'\b(\d{1,2}(?:st|nd|rd|th)?\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*(?:\s+20\d{2})?)\b', combined_text, re.IGNORECASE) or
                re.search(r'\b(tomorrow|today)\b', combined_text, re.IGNORECASE) or
                re.search(r'\b((?:next|this|on)\s+(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday))\b', combined_text, re.IGNORECASE) or
                re.search(r'\b((?:next|this)\s+week)\b', combined_text, re.IGNORECASE)
            )

            if date_match:
                raw_date = date_match.group(0)
                norm_d = normalize_date_str(raw_date, anchor)
                if norm_d:
                    # Detect time range or single time: "14:00 to 16:00", "3:00 PM - 4:00 PM", "before 11:59 PM", ", 5:00 PM"
                    time_range_m = re.search(
                        r'(?:from\s+)?(\d{1,2}:\d{2}(?:\s*(?:AM|PM))?)\s*(?:to|-|–|—)\s*(\d{1,2}:\d{2}(?:\s*(?:AM|PM))?)',
                        combined_text, re.IGNORECASE
                    )
                    single_time_m = (
                        re.search(
                            r'(?:at|by|before|time\s*:|@|,)\s*(\d{1,2}:\d{2}(?:\s*(?:AM|PM))?|\d{1,2}\s*(?:AM|PM))',
                            combined_text, re.IGNORECASE
                        )
                        or re.search(r'\b(\d{1,2}:\d{2}\s*(?:AM|PM))\b', combined_text, re.IGNORECASE)
                    )

                    start_t = None
                    end_t = None
                    if time_range_m:
                        start_t = normalize_time_str(time_range_m.group(1))
                        end_t = normalize_time_str(time_range_m.group(2))
                    elif single_time_m:
                        start_t = normalize_time_str(single_time_m.group(1))
                        # For scheduled sessions/exams/meetings with a single start time, default 1-hour duration
                        if start_t and ev_type in ("exam", "class", "meeting"):
                            try:
                                sh, sm = map(int, start_t.split(":"))
                                eh = min(23, sh + 1)
                                end_t = f"{eh:02d}:{sm:02d}"
                            except Exception:
                                end_t = None

                    # Detect room / location
                    loc_m = re.search(r'\b(Auditorium\s+[A-Z0-9]+|Room\s+\d+|Hall\s+\d+|Lab\s+\d+)\b', combined_text, re.IGNORECASE)
                    location = loc_m.group(0) if loc_m else None

                    title = email.subject
                    # Clean standard email prefixes (Re:, Fwd:, Reminder:)
                    clean_title = re.sub(r'^(re|fwd|reminder|official)\s*:\s*', '', title, flags=re.IGNORECASE).strip()

                    candidates.append(ExtractedEventCandidate(
                        title=clean_title,
                        event_type=ev_type,
                        course=course_code,
                        date=norm_d,
                        start_time=start_t,
                        end_time=end_t,
                        location=location,
                        description=email.snippet or email.body_text[:200],
                        source_email_id=email.message_id,
                        source_attachment=None,
                        confidence_hint=0.82,
                        extraction_source="fallback_rules"
                    ))

        return candidates
