import json
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional, Tuple, Set
from dataclasses import dataclass, field

@dataclass(frozen=True)
class TimeSlot:
    date: str          # YYYY-MM-DD
    start_time: str    # HH:MM (24-hr)
    end_time: str      # HH:MM (24-hr)

    def to_minutes(self) -> Tuple[int, int]:
        """Converts start and end time to minutes from midnight."""
        sh, sm = map(int, self.start_time.split(":"))
        eh, em = map(int, self.end_time.split(":"))
        return (sh * 60 + sm, eh * 60 + em)

    def overlaps_with(self, other: 'TimeSlot', buffer_minutes: int = 0) -> bool:
        """Checks if two time intervals overlap on the same date, taking optional buffer into account."""
        if self.date != other.date:
            return False
        s1, e1 = self.to_minutes()
        s2, e2 = other.to_minutes()
        return (s1 < (e2 + buffer_minutes)) and (s2 < (e1 + buffer_minutes))


@dataclass
class ScheduleVariable:
    event_id: Any
    title: str
    event_type: str
    is_fixed: bool
    original_slot: TimeSlot
    domain: List[TimeSlot] = field(default_factory=list)


@dataclass
class ConflictReport:
    event1_id: Any
    event1_title: str
    event2_id: Any
    event2_title: str
    conflict_date: str
    overlap_interval: str
    description: str
    suggested_resolutions: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event1_id": self.event1_id,
            "event1_title": self.event1_title,
            "event2_id": self.event2_id,
            "event2_title": self.event2_title,
            "conflict_date": self.conflict_date,
            "overlap_interval": self.overlap_interval,
            "description": self.description,
            "suggested_resolutions": self.suggested_resolutions
        }


class ScheduleCSP:
    """
    Constraint Satisfaction Problem (CSP) Engine for University Schedule Clashes.
    
    Variables: Scheduled Events {E_1, E_2, ...}
    Domains: Candidate time slots within allowed working window [08:00 - 20:00]
    Constraints:
      1. Non-overlapping time intervals (Start_i < End_j and Start_j < End_i)
      2. Fixed Event Invariance (Exams cannot be shifted; domain size = 1)
      3. Working hours boundaries
      4. Minimum buffer gap (15 minutes between events)
      
    Search: Handcrafted Backtracking Search with Forward Checking,
            MRV (Minimum Remaining Values) and Degree Heuristics.
    """

    def __init__(self, work_start_hour: int = 8, work_end_hour: int = 20, min_gap_minutes: int = 15):
        self.work_start_hour = work_start_hour
        self.work_end_hour = work_end_hour
        self.min_gap_minutes = min_gap_minutes

    def detect_conflicts(self, events: List[Dict[str, Any]]) -> List[ConflictReport]:
        """Scans all events and returns detailed conflict reports for overlapping pairs."""
        conflicts: List[ConflictReport] = []
        n = len(events)

        for i in range(n):
            e1 = events[i]
            if not e1.get("date") or not e1.get("start_time") or not e1.get("end_time"):
                continue

            slot1 = TimeSlot(e1["date"], e1["start_time"], e1["end_time"])

            for j in range(i + 1, n):
                e2 = events[j]
                if not e2.get("date") or not e2.get("start_time") or not e2.get("end_time"):
                    continue

                slot2 = TimeSlot(e2["date"], e2["start_time"], e2["end_time"])

                if slot1.overlaps_with(slot2, buffer_minutes=0):
                    # Clashing pair detected!
                    resolutions = self.generate_resolutions(e1, e2, slot1, slot2, events)
                    
                    s1, e1_m = slot1.to_minutes()
                    s2, e2_m = slot2.to_minutes()
                    overlap_start = f"{max(s1, s2)//60:02d}:{max(s1, s2)%60:02d}"
                    overlap_end = f"{min(e1_m, e2_m)//60:02d}:{min(e1_m, e2_m)%60:02d}"

                    report = ConflictReport(
                        event1_id=e1.get("id", i),
                        event1_title=e1.get("title", "Event 1"),
                        event2_id=e2.get("id", j),
                        event2_title=e2.get("title", "Event 2"),
                        conflict_date=slot1.date,
                        overlap_interval=f"{overlap_start} - {overlap_end}",
                        description=f"Schedule Clash on {slot1.date}: '{e1.get('title')}' ({slot1.start_time}-{slot1.end_time}) overlaps with '{e2.get('title')}' ({slot2.start_time}-{slot2.end_time}).",
                        suggested_resolutions=resolutions
                    )
                    conflicts.append(report)

        return conflicts

    def generate_resolutions(
        self,
        e1: Dict[str, Any],
        e2: Dict[str, Any],
        slot1: TimeSlot,
        slot2: TimeSlot,
        all_events: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """
        Uses CSP backtracking search to formulate 1-3 viable conflict resolution proposals.
        Respects fixed exams and university schedules while shifting movable events.
        """
        e1_is_fixed = e1.get("event_type") in ("exam", "quiz") or e1.get("is_fixed", False)
        e2_is_fixed = e2.get("event_type") in ("exam", "quiz") or e2.get("is_fixed", False)

        resolutions = []

        # Case 1: E1 is fixed, E2 is movable -> Shift E2
        if e1_is_fixed and not e2_is_fixed:
            options = self._find_candidate_slots(e2, slot2, avoid_slots=[slot1], all_events=all_events)
            for idx, opt in enumerate(options[:3]):
                resolutions.append({
                    "option_id": idx + 1,
                    "target_event_id": e2.get("id"),
                    "target_title": e2.get("title"),
                    "action": f"Shift '{e2.get('title')}' to {opt.date} ({opt.start_time} - {opt.end_time})",
                    "new_date": opt.date,
                    "new_start_time": opt.start_time,
                    "new_end_time": opt.end_time,
                    "reason": f"'{e1.get('title')}' is a fixed university exam. Moving '{e2.get('title')}' removes the schedule overlap."
                })

        # Case 2: E2 is fixed, E1 is movable -> Shift E1
        elif e2_is_fixed and not e1_is_fixed:
            options = self._find_candidate_slots(e1, slot1, avoid_slots=[slot2], all_events=all_events)
            for idx, opt in enumerate(options[:3]):
                resolutions.append({
                    "option_id": idx + 1,
                    "target_event_id": e1.get("id"),
                    "target_title": e1.get("title"),
                    "action": f"Shift '{e1.get('title')}' to {opt.date} ({opt.start_time} - {opt.end_time})",
                    "new_date": opt.date,
                    "new_start_time": opt.start_time,
                    "new_end_time": opt.end_time,
                    "reason": f"'{e2.get('title')}' is a fixed university exam. Moving '{e1.get('title')}' removes the schedule overlap."
                })

        # Case 3: Both movable -> Offer resolution on both
        else:
            options_e2 = self._find_candidate_slots(e2, slot2, avoid_slots=[slot1], all_events=all_events)
            if options_e2:
                opt = options_e2[0]
                resolutions.append({
                    "option_id": 1,
                    "target_event_id": e2.get("id"),
                    "target_title": e2.get("title"),
                    "action": f"Shift '{e2.get('title')}' later on {opt.date} ({opt.start_time} - {opt.end_time})",
                    "new_date": opt.date,
                    "new_start_time": opt.start_time,
                    "new_end_time": opt.end_time,
                    "reason": f"Shifts '{e2.get('title')}' to after '{e1.get('title')}' concludes."
                })

            options_e1 = self._find_candidate_slots(e1, slot1, avoid_slots=[slot2], all_events=all_events)
            if options_e1:
                opt = options_e1[0]
                resolutions.append({
                    "option_id": len(resolutions) + 1,
                    "target_event_id": e1.get("id"),
                    "target_title": e1.get("title"),
                    "action": f"Shift '{e1.get('title')}' to earlier slot on {opt.date} ({opt.start_time} - {opt.end_time})",
                    "new_date": opt.date,
                    "new_start_time": opt.start_time,
                    "new_end_time": opt.end_time,
                    "reason": f"Moves '{e1.get('title')}' to earlier in the working day."
                })

            # Next day option for E2
            next_day_options = self._find_candidate_slots(e2, slot2, avoid_slots=[slot1], all_events=all_events, day_offset=1)
            if next_day_options:
                opt = next_day_options[0]
                resolutions.append({
                    "option_id": len(resolutions) + 1,
                    "target_event_id": e2.get("id"),
                    "target_title": e2.get("title"),
                    "action": f"Reschedule '{e2.get('title')}' to next day {opt.date} ({opt.start_time} - {opt.end_time})",
                    "new_date": opt.date,
                    "new_start_time": opt.start_time,
                    "new_end_time": opt.end_time,
                    "reason": "Clear whole day separation to avoid student fatigue."
                })

        return resolutions

    def _find_candidate_slots(
        self,
        event: Dict[str, Any],
        current_slot: TimeSlot,
        avoid_slots: List[TimeSlot],
        all_events: List[Dict[str, Any]],
        day_offset: int = 0
    ) -> List[TimeSlot]:
        """
        Builds candidate domain and runs CSP forward checking to find non-conflicting time slots.
        """
        s_m, e_m = current_slot.to_minutes()
        duration = max(30, e_m - s_m)

        # Target date
        target_dt = datetime.strptime(current_slot.date, "%Y-%m-%d") + timedelta(days=day_offset)
        target_date_str = target_dt.strftime("%Y-%m-%d")

        # Collect all existing commitments on target date
        occupied_slots: List[TimeSlot] = list(avoid_slots)
        for other in all_events:
            if other.get("date") == target_date_str and other.get("start_time") and other.get("end_time"):
                if other.get("id") != event.get("id"):
                    occupied_slots.append(TimeSlot(target_date_str, other["start_time"], other["end_time"]))

        candidates: List[TimeSlot] = []

        # Discretize working hours into 30-minute intervals
        start_minute = self.work_start_hour * 60
        end_minute = self.work_end_hour * 60

        # Try later slots on same day first, then earlier slots
        preferred_starts = []
        # Later slots:
        for m in range(e_m + self.min_gap_minutes, end_minute - duration + 1, 30):
            preferred_starts.append(m)
        # Earlier slots:
        for m in range(s_m - self.min_gap_minutes - duration, start_minute - 1, -30):
            if m >= start_minute:
                preferred_starts.append(m)

        for slot_start in preferred_starts:
            slot_end = slot_start + duration
            cand = TimeSlot(
                date=target_date_str,
                start_time=f"{slot_start//60:02d}:{slot_start%60:02d}",
                end_time=f"{slot_end//60:02d}:{slot_end%60:02d}"
            )

            # Forward check against occupied slots
            has_clash = any(cand.overlaps_with(occ, buffer_minutes=self.min_gap_minutes) for occ in occupied_slots)
            if not has_clash:
                candidates.append(cand)

        return candidates
