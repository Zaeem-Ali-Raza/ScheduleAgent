import json
from datetime import datetime
from typing import Dict, Any, Optional
from dataclasses import dataclass, asdict
import dateutil.parser as dp

from agent.extractor import ExtractedEventCandidate

EVENT_TYPE_WEIGHTS = {
    "exam": 0.90,
    "quiz": 0.80,
    "assignment": 0.75,
    "class": 0.55,
    "meeting": 0.60,
    "notice": 0.35
}


@dataclass
class UtilityScore:
    confidence: float
    priority: str                     # "high", "medium", "low"
    priority_score: float
    confidence_breakdown: Dict[str, float]
    priority_breakdown: Dict[str, float]
    explanation: str

    def to_json(self) -> str:
        return json.dumps({
            "confidence": round(self.confidence, 2),
            "priority": self.priority,
            "priority_score": round(self.priority_score, 2),
            "confidence_breakdown": self.confidence_breakdown,
            "priority_breakdown": self.priority_breakdown,
            "explanation": self.explanation
        })


class UtilityEngine:
    """
    Goal and Utility agent evaluation stage.
    Calculates transparent confidence (0.0-1.0) and priority (high/medium/low) scores for every extracted event.
    Produces human-readable mathematical breakdown for student viva explainability.
    """

    def __init__(self, current_time: Optional[datetime] = None):
        self.current_time = current_time or datetime.utcnow()

    def evaluate(self, event: ExtractedEventCandidate, is_trusted_sender: bool = True) -> UtilityScore:
        # =========================================================================
        # 1. CONFIDENCE CALCULATION (0.0 to 1.0)
        # =========================================================================
        # Factors:
        # A) Completeness of Date & Time (Weight: 0.35)
        # B) Sender Trust & Authenticity (Weight: 0.30)
        # C) Extraction Method & Structure (Weight: 0.25)
        # D) Title & Course Specificity (Weight: 0.10)

        completeness_score = 0.0
        if event.date:
            completeness_score += 0.15 # Has validated YYYY-MM-DD
        if event.start_time:
            completeness_score += 0.10 # Has start time
        if event.end_time:
            completeness_score += 0.05 # Has end time
        if event.location:
            completeness_score += 0.05 # Has verified room/venue

        sender_trust_score = 0.30 if is_trusted_sender else 0.15

        if event.source_attachment:
            # Extracted from official PDF or scanned timetable
            structure_score = 0.25
        elif event.extraction_source == "ai":
            structure_score = 0.22
        else:
            structure_score = 0.20

        specificity_score = 0.0
        if event.course:
            specificity_score += 0.05
        if len(event.title) >= 8:
            specificity_score += 0.05

        confidence_val = completeness_score + sender_trust_score + structure_score + specificity_score
        confidence_val = max(0.10, min(0.99, confidence_val))

        conf_breakdown = {
            "field_completeness": round(completeness_score, 2),
            "sender_trust": round(sender_trust_score, 2),
            "source_structure": round(structure_score, 2),
            "specificity": round(specificity_score, 2)
        }

        # =========================================================================
        # 2. PRIORITY CALCULATION (High / Medium / Low)
        # =========================================================================
        # Factors:
        # A) Event Type Academic Consequence (Base weight: 0.35 - 0.90)
        # B) Urgency / Days Remaining (Boost: +0.0 to +0.20)
        # C) Course Bound (Boost: +0.05)

        base_weight = EVENT_TYPE_WEIGHTS.get(event.event_type.lower(), 0.40)
        urgency_boost = 0.0

        try:
            ev_date = datetime.strptime(event.date, "%Y-%m-%d")
            delta_days = (ev_date.date() - self.current_time.date()).days
            if delta_days <= 2:
                urgency_boost = 0.20
            elif delta_days <= 7:
                urgency_boost = 0.10
            elif delta_days <= 14:
                urgency_boost = 0.05
        except Exception:
            delta_days = 99

        course_boost = 0.05 if event.course else 0.0
        raw_priority = base_weight + urgency_boost + course_boost
        raw_priority = max(0.10, min(1.0, raw_priority))

        if raw_priority >= 0.70 or event.event_type.lower() in ("exam", "quiz"):
            priority_label = "high"
        elif raw_priority >= 0.45:
            priority_label = "medium"
        else:
            priority_label = "low"

        priority_breakdown = {
            "event_type_weight": round(base_weight, 2),
            "urgency_boost": round(urgency_boost, 2),
            "course_boost": round(course_boost, 2),
            "total_utility": round(raw_priority, 2)
        }

        # =========================================================================
        # 3. EXPLAINABILITY SUMMARY
        # =========================================================================
        explanation = (
            f"Confidence: {confidence_val*100:.0f}% (complete fields {completeness_score:.2f}, "
            f"trusted source {sender_trust_score:.2f}, structure {structure_score:.2f}). "
            f"Priority: {priority_label.upper()} ({raw_priority:.2f}) based on {event.event_type} weight "
            f"({base_weight:.2f}) and urgency ({urgency_boost:+.2f} for {max(0, delta_days)} days remaining)."
        )

        return UtilityScore(
            confidence=round(confidence_val, 2),
            priority=priority_label,
            priority_score=round(raw_priority, 2),
            confidence_breakdown=conf_breakdown,
            priority_breakdown=priority_breakdown,
            explanation=explanation
        )
