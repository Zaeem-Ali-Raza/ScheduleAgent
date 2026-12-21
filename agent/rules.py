import re
import json
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, field

from app.models import UserSettings
from agent.perception import PerceivedEmail


@dataclass
class FilterResult:
    is_relevant: bool
    score: float
    reason: str
    matched_keywords: List[str] = field(default_factory=list)
    is_trusted_sender: bool = False
    has_date_pattern: bool = False
    has_schedule_attachment: bool = False
    negative_signals: List[str] = field(default_factory=list)


# Date & Time regex patterns (English + Roman Urdu)
DATE_REGEX = re.compile(
    r'(\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b)|'                                  # 2026-12-05
    r'(\b\d{1,2}[-/]\d{1,2}[-/]\d{2,4}\b)|'                                  # 05/12/2026
    r'(\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\s+\d{1,2}\b)|' # Dec 05
    r'(\b\d{1,2}\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\b)|' # 05 December
    r'(\b(next|this|upcoming|on)?\s*(monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b)|' # next/on Monday
    r'(\b(today|tomorrow|tonight)\b)|'                                        # today/tomorrow
    r'(\b(aaj|kal|parso|parson)\b)',                                          # Roman Urdu: aaj/kal/parso
    re.IGNORECASE
)

TIME_REGEX = re.compile(
    r'\b(\d{1,2}:\d{2}\s*(?:am|pm)?|\d{1,2}\s*(?:am|pm))\b|'                 # 9:30 AM / 10 AM
    r'\b\d{1,2}(?::\d{2})?\s*baj(?:e|ay|ey)\b|'                              # Roman Urdu: 3 baje / 3:30 baje
    r'\b(subah|dopahar|shaam|sham|raat)\s+(?:ko\s+)?\d{1,2}(?::\d{2})?\b',    # subah 9 / shaam 5
    re.IGNORECASE
)

# Roman Urdu schedule keywords, always active (even with custom user keywords)
ROMAN_URDU_KEYWORDS = [
    "imtihan", "class hai", "lecture hai", "quiz hai", "meeting hai",
    "test hai", "paper hai", "jama karwana", "jama karwani",
    "assignment jama", "deadline hai", "mulaqat",
    # "hy" spelling variants + study-related words: a live false negative
    # ("30 December ko dopahar 2 baje library main group study hy") scored
    # only 0.20 because none of these matched and the time bonus below was
    # gated on a keyword match.
    "class hy", "lecture hy", "quiz hy", "meeting hy", "test hy",
    "paper hy", "imtihan hy", "study hy", "study hai", "group study",
    "study", "parhai", "tayyari", "mulaqat hy", "mulaqat hai",
]

# Venue words (English + Roman Urdu context). A named place together with a
# date/time is a strong schedule signal even when no configured keyword
# matches (e.g. the user's custom keyword list has no "study").
LOCATION_REGEX = re.compile(
    r'\b(library|lab|room\s*\d+|hall|auditorium|campus|university|college|'
    r'school|office|classroom|venue|masjid|ground|cafe|cafeteria)\b',
    re.IGNORECASE,
)

NEGATIVE_KEYWORDS = [
    "unsubscribe", "discount", "50% off", "sale", "promo code", "black friday",
    "clearance", "free shipping", "shop now", "newsletter", "marketing", "deals",
    "limited offer", "coupon", "advertisement"
]


class RelevanceFilter:
    """
    Rule-based relevance filter for emails and attached documents.
    Scores messages using user-configurable keywords, trusted domains, attachment signals, and date patterns.
    Produces an explainability trace detailing exactly why an email was accepted or rejected.
    """

    def __init__(self, settings: Optional[UserSettings] = None):
        self.settings = settings
        self._load_config()

    def _load_config(self):
        # Default keywords
        default_keywords = [
            "exam", "datesheet", "timetable", "assignment", "deadline", "due",
            "quiz", "viva", "submission", "meeting", "notice", "class rescheduled",
            "midterm", "final", "presentation", "lab", "project", "homework",
            "lecture", "hall", "venue", "schedule", "appointment", "sync", "interview",
            "seminar", "workshop", "guest lecture"
        ]
        # Default trusted senders / domains
        default_trusted = [
            "edu.pk", "university.edu", "faculty", "classroom.google.com", "notifications@classroom"
        ]

        if self.settings:
            try:
                self.keywords = json.loads(self.settings.keywords) if self.settings.keywords else default_keywords
            except Exception:
                self.keywords = [k.strip() for k in (self.settings.keywords or "").split(",") if k.strip()] or default_keywords

            try:
                self.trusted_senders = json.loads(self.settings.trusted_senders) if self.settings.trusted_senders else default_trusted
            except Exception:
                self.trusted_senders = [s.strip() for s in (self.settings.trusted_senders or "").split(",") if s.strip()] or default_trusted
        else:
            self.keywords = default_keywords
            self.trusted_senders = default_trusted

        # Roman Urdu keywords are always on top of the configured list so
        # notices like "Kal 3 baje meeting hai" / "imtihan hai" are relevant
        # even when a user has customised their English keywords.
        existing = {k.lower().strip() for k in self.keywords}
        for kw in ROMAN_URDU_KEYWORDS:
            if kw not in existing:
                self.keywords.append(kw)

    def evaluate(self, email: PerceivedEmail) -> FilterResult:
        full_text = f"{email.subject}\n{email.snippet}\n{email.body_text}"
        for att in email.attachments:
            full_text += f"\n{att.filename}\n{att.extracted_text}"

        full_text_lower = full_text.lower()
        score = 0.0
        explanations = []

        # 1. Negative Signals (Spam / Newsletter / Commercial)
        found_negatives = []
        for neg in NEGATIVE_KEYWORDS:
            if neg in full_text_lower:
                found_negatives.append(neg)
        
        if found_negatives:
            penalty = min(0.8, len(found_negatives) * 0.35)
            score -= penalty
            explanations.append(f"Spam/promotional indicators detected ({', '.join(found_negatives)}): -{penalty:.2f}")

        # 2. Keyword Matches in Subject & Content
        matched_keywords = []
        for kw in self.keywords:
            kw_clean = kw.lower().strip()
            # Match word or plural/derivative (e.g. exam -> exams, examination)
            pattern = r'\b' + re.escape(kw_clean) + r'[a-z]*\b'
            if re.search(pattern, full_text_lower):
                matched_keywords.append(kw)

        if matched_keywords:
            # Higher weight for subject keywords
            subject_matches = [kw for kw in matched_keywords if kw.lower() in email.subject.lower()]
            kw_score = min(0.60, len(matched_keywords) * 0.15 + len(subject_matches) * 0.20)
            score += kw_score
            explanations.append(f"Schedule keywords matched ({', '.join(matched_keywords[:5])}): +{kw_score:.2f}")

        # 3. Trusted Sender / Domain
        is_trusted = False
        sender_lower = email.sender.lower()
        for trusted in self.trusted_senders:
            if trusted.lower() in sender_lower:
                is_trusted = True
                break

        if is_trusted:
            score += 0.30
            explanations.append(f"Sender '{email.sender}' matches trusted domain list: +0.30")

        # 4. Attachment Schedule Presence
        has_schedule_att = False
        if email.attachments:
            for att in email.attachments:
                att_text = f"{att.filename} {att.extracted_text}".lower()
                if any(k in att_text for k in ["datesheet", "timetable", "exam", "imtihan", "schedule", "course", "date", "time", "baje", "kal", "parso"]):
                    has_schedule_att = True
                    break
            if has_schedule_att:
                score += 0.25
                explanations.append("Attachment contains structured schedule/timetable content: +0.25")

        # 5. Date / Time / Place Pattern Detection
        # Structural signals score on their own, not only alongside a
        # configured keyword: an explicit date + explicit time + a named
        # place is a schedule notice in any language ("30 December ko
        # dopahar 2 baje library main group study hy" = 0.20+0.10+0.10+0.10
        # even with zero keyword matches). Spam penalties above and the
        # negative-signal threshold below still keep promotions out, and a
        # lone date or place (casual chat) stays under the threshold.
        has_date = bool(DATE_REGEX.search(full_text_lower))
        has_time = bool(TIME_REGEX.search(full_text_lower))
        has_location = bool(LOCATION_REGEX.search(full_text_lower))
        if has_date:
            score += 0.20
            explanations.append("Explicit date/deadline temporal pattern detected: +0.20")
        if has_time:
            score += 0.10
            explanations.append("Explicit time expression detected: +0.10")
        if has_date and has_time:
            score += 0.10
            explanations.append("Date and time together (schedule notice): +0.10")
        if has_location and (has_date or has_time):
            score += 0.10
            explanations.append("Named venue with date/time: +0.10")

        # Final Decision (Threshold: 0.40)
        score = max(0.0, min(1.0, score))
        is_relevant = (score >= 0.40) and (not found_negatives or score >= 0.50)

        status_str = "ACCEPTED" if is_relevant else "REJECTED"
        summary_reason = f"{status_str} (Score: {score:.2f}/1.00). " + " | ".join(explanations)

        return FilterResult(
            is_relevant=is_relevant,
            score=score,
            reason=summary_reason,
            matched_keywords=matched_keywords,
            is_trusted_sender=is_trusted,
            has_date_pattern=has_date,
            has_schedule_attachment=has_schedule_att,
            negative_signals=found_negatives
        )
