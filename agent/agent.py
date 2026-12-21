import hashlib
import json
import re
from datetime import date, datetime, timedelta
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy.orm import Session

from app.config import encrypt_pii
from app.models import (
    User, UserSettings, ProcessedEmail, Attachment,
    ExtractedEvent, ScheduleConflict, AgentLog, SecurityIncident
)
from app.security import (
    scan_email_security,
    record_security_incident,
    record_security_event,
    mask_sensitive_text,
    sanitize_event_text,
)
from agent.perception import (
    PerceptionStage, PerceivedEmail, GoogleNotConnectedError, GmailFetchError,
)
from agent.rules import RelevanceFilter
from agent.extractor import ScheduleExtractor, ExtractedEventCandidate
from agent.utility import UtilityEngine
from agent.csp import ScheduleCSP
from app.auth import google_account_mismatch


def compute_dedupe_hash(title: str, date: str, start_time: str = "", course: str = "") -> str:
    """Computes a deterministic SHA-256 hash to prevent adding duplicate events."""
    norm_title = "".join(e for e in (title or "").lower() if e.isalnum())
    norm_date = (date or "").strip()
    norm_time = (start_time or "").strip()
    norm_course = "".join(e for e in (course or "").lower() if e.isalnum())
    raw = f"{norm_course}_{norm_title}_{norm_date}_{norm_time}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def log_agent_stage(db: Session, user_id: int, cycle_id: str, stage: str, level: str, message: str, details: Any = None):
    """Writes an explainability audit log to the agent_logs table."""
    try:
        det_str = json.dumps(details) if details else None
        entry = AgentLog(
            user_id=user_id,
            cycle_id=cycle_id,
            stage=stage,
            level=level,
            message=message,
            details=det_str
        )
        db.add(entry)
        db.commit()
    except Exception as e:
        db.rollback()
        print(f"[AGENT LOG ERROR] {e}")


def _is_past_or_invalid_date(date_str: Optional[str], timezone_str: Optional[str] = None) -> bool:
    """True if the candidate date is before today (user tz) or unparseable."""
    try:
        cand_date = datetime.strptime((date_str or "").strip(), "%Y-%m-%d").date()
    except (ValueError, AttributeError):
        return True
    today = date.today()
    if timezone_str:
        try:
            from zoneinfo import ZoneInfo
            today = datetime.now(ZoneInfo(timezone_str)).date()
        except Exception:
            pass
    return cand_date < today


_VERIFICATION_CODE_RE = re.compile(
    r"\b(otp|verification code|one[- ]time (?:code|password)|"
    r"security code|login code|sign[- ]in code|passcode)\b",
    re.IGNORECASE,
)


def _record_rejected_email_incident(db: Session, user_id: int, email: PerceivedEmail, eval_res) -> None:
    """Make relevance-filter rejections visible in the Security Center.

    Spam/OTP mail correctly creates no event, but silently dropping it
    left the user unable to see what happened or why. Record a low-risk
    'rejected' incident (never the OTP value itself), deduped by
    message_id so a rescan cannot pile up copies.
    """
    source_ref = f"{email.message_id}: {mask_sensitive_text(email.subject)[:80]}"
    existing = (
        db.query(SecurityIncident)
        .filter(
            SecurityIncident.user_id == user_id,
            SecurityIncident.source_type == "email",
            SecurityIncident.action_taken == "rejected",
        )
        .all()
    )
    if any((inc.source_ref or "").startswith(f"{email.message_id}:") for inc in existing):
        return

    is_code = bool(
        _VERIFICATION_CODE_RE.search(
            f"{email.subject}\n{email.snippet}\n{email.body_text}"
        )
    )
    indicators = [
        mask_sensitive_text(eval_res.reason),
        f"Relevance score: {eval_res.score:.2f}",
    ]
    if is_code:
        indicators.append("Verification-code email; code value not stored")
    record_security_incident(
        db=db,
        user_id=user_id,
        source_type="email",
        source_ref=source_ref,
        threat_type="verification_code" if is_code else "spam_or_irrelevant",
        severity="low",
        risk_score=10 if is_code else 15,
        indicators=indicators,
        action_taken="rejected",
    )


def run_agent_cycle(user_id: int, db: Session) -> Dict[str, Any]:
    """
    Executes the complete Perception -> Decision (Rules, Extraction, Utility, CSP) -> Action loop.
    Tracks cycle_id and logs each stage into agent_logs.
    """
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return {"error": "User not found"}

    settings = user.settings or UserSettings(user_id=user.id)
    key_epoch = settings.encryption_key_epoch or 1
    encrypt_at_rest = True if settings.encrypt_pii_at_rest is None else bool(settings.encrypt_pii_at_rest)
    strict_guard = True if settings.strict_prompt_guard is None else bool(settings.strict_prompt_guard)
    cycle_id = f"cycle_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"

    mismatch = google_account_mismatch(user, db)
    if mismatch:
        log_agent_stage(db, user.id, cycle_id, "perception", "error", mismatch)
        return {
            "processed_emails": 0, "new_events": 0, "conflicts": 0,
            "cycle_id": cycle_id, "status": "google_account_mismatch",
            "error": mismatch,
        }

    log_agent_stage(db, user.id, cycle_id, "perception", "info", f"Starting Agent Cycle for user {user.email}")
    record_security_event(db, user.id, "agent_scan_started", "info", {"cycle_id": cycle_id})

    # =========================================================================
    # 1. PERCEPTION STAGE
    # =========================================================================
    perception_stage = PerceptionStage(user, db, cycle_id=cycle_id)
    try:
        perceptions = perception_stage.fetch_new_messages(max_results=15)
    except GoogleNotConnectedError as e:
        # B-01: real user without Google credentials -- clear state, no
        # demo data, and no crash for the scheduler.
        error = str(e) or "Google account connected nahi hai."
        log_agent_stage(db, user.id, cycle_id, "perception", "error", error)
        return {
            "processed_emails": 0, "new_events": 0, "conflicts": 0,
            "cycle_id": cycle_id, "status": "google_not_connected", "error": error,
        }
    except GmailFetchError as e:
        # B-15: Gmail API failure must not look like an up-to-date inbox.
        error = str(e) or "Gmail scan fail ho gaya."
        log_agent_stage(db, user.id, cycle_id, "perception", "error", error)
        return {
            "processed_emails": 0, "new_events": 0, "conflicts": 0,
            "cycle_id": cycle_id, "status": "gmail_fetch_failed", "error": error,
        }
    log_agent_stage(
        db, user.id, cycle_id, "perception", "info",
        f"Perception discovered {len(perceptions)} candidate message(s).",
        {"count": len(perceptions)}
    )

    if not perceptions:
        log_agent_stage(db, user.id, cycle_id, "action", "info", "Cycle finished. Inbox is up to date.")
        return {"processed_emails": 0, "new_events": 0, "conflicts": 0, "cycle_id": cycle_id}

    # =========================================================================
    # 2. RULES & RELEVANCE FILTER STAGE
    # =========================================================================
    rules_filter = RelevanceFilter(settings)
    # (email, is_trusted_sender) -- trusted verdict comes from the rules
    # stage, never hardcoded (B-20).
    relevant_emails: List[Tuple[PerceivedEmail, bool]] = []

    for email in perceptions:
        # Idempotency guard (perception normally filters these out):
        # never reprocess -- or re-record incidents for -- a known email.
        already = (
            db.query(ProcessedEmail.id)
            .filter(
                ProcessedEmail.user_id == user.id,
                ProcessedEmail.message_id == email.message_id,
            )
            .first()
        )
        if already:
            continue

        # Step 2A: Information Security Guard (Prompt Injection, Phishing & Spoofing)
        sec_report = scan_email_security(
            subject=mask_sensitive_text(email.subject),
            sender=email.sender,
            body_text=email.body_text,
            raw_html=getattr(email, "raw_html", ""),
            attachment_names=[a.filename for a in email.attachments],
            strict_mode=strict_guard,
        )

        if sec_report.indicators:
            record_security_incident(
                db=db,
                user_id=user.id,
                source_type="email",
                source_ref=f"{email.message_id}: {mask_sensitive_text(email.subject)[:80]}",
                threat_type=sec_report.threat_type or "suspicious_email",
                severity=sec_report.severity,
                risk_score=sec_report.risk_score,
                indicators=sec_report.indicators,
                action_taken=sec_report.action_taken,
            )

        if sec_report.is_blocked:
            block_reason = f"SECURITY BLOCKED ({sec_report.threat_type}, risk={sec_report.risk_score}/100): {'; '.join(sec_report.indicators)}"
            stored_snippet = encrypt_pii(mask_sensitive_text(email.snippet), epoch=key_epoch) if (encrypt_at_rest and email.snippet) else mask_sensitive_text(email.snippet)
            email_record = ProcessedEmail(
                user_id=user.id,
                message_id=email.message_id,
                thread_id=email.thread_id,
                subject=email.subject,
                sender=email.sender,
                date=email.date,
                snippet=stored_snippet,
                status="rejected",
                reason=block_reason,
            )
            db.add(email_record)
            db.commit()
            log_agent_stage(db, user.id, cycle_id, "rules", "warning", f"Security Guard blocked email '{email.subject}': {block_reason}")
            continue

        if sec_report.action_taken == "sanitized":
            email.body_text = sec_report.sanitized_body

        eval_res = rules_filter.evaluate(email)

        stored_snippet = encrypt_pii(mask_sensitive_text(email.snippet), epoch=key_epoch) if (encrypt_at_rest and email.snippet) else mask_sensitive_text(email.snippet)

        # Record email processing in database
        email_record = ProcessedEmail(
            user_id=user.id,
            message_id=email.message_id,
            thread_id=email.thread_id,
            subject=mask_sensitive_text(email.subject),
            sender=email.sender,
            date=email.date,
            snippet=stored_snippet,
            status="accepted" if eval_res.is_relevant else "rejected",
            reason=eval_res.reason
        )
        db.add(email_record)
        db.flush()

        # Save attachment metadata (encrypt extracted text at rest if enabled)
        for att in email.attachments:
            stored_att_text = encrypt_pii(att.extracted_text, epoch=key_epoch) if (encrypt_at_rest and att.extracted_text) else att.extracted_text
            att_record = Attachment(
                user_id=user.id,
                email_id=email_record.id,
                message_id=email.message_id,
                filename=att.filename,
                file_path=att.file_path,
                content_type=att.content_type,
                file_size=att.file_size,
                extracted_text=stored_att_text
            )
            db.add(att_record)

        db.commit()

        log_stage = "rules"
        log_level = "info" if eval_res.is_relevant else "warning"
        log_agent_stage(
            db, user.id, cycle_id, log_stage, log_level,
            f"Email '{email.subject}': {eval_res.reason}",
            {"score": eval_res.score, "matched_keywords": eval_res.matched_keywords}
        )

        if eval_res.is_relevant:
            relevant_emails.append((email, bool(eval_res.is_trusted_sender)))
        else:
            # Visible in Security Center with the reason, not silently dropped.
            _record_rejected_email_incident(db, user.id, email, eval_res)

    # =========================================================================
    # 3. EXTRACTION STAGE (Gemini + Fallback Rules)
    # =========================================================================
    extractor = ScheduleExtractor()
    extracted_candidates: List[Tuple[ExtractedEventCandidate, bool]] = []

    for rel_email, is_trusted_sender in relevant_emails:
        events = extractor.extract_events(
            rel_email,
            timezone_str=settings.timezone or "Asia/Karachi",
            user_id=user.id,
        )
        extracted_candidates.extend((event, is_trusted_sender) for event in events)
        log_agent_stage(
            db, user.id, cycle_id, "extraction", "info",
            f"Extracted {len(events)} event(s) from email '{rel_email.subject}' (Source: {events[0].extraction_source if events else 'none'}).",
            {"events": [e.title for e in events]}
        )

    # =========================================================================
    # 4. UTILITY SCORING & DEDUPLICATION STAGE
    # =========================================================================
    utility_engine = UtilityEngine()
    new_event_records: List[ExtractedEvent] = []

    # Query existing dedupe hashes for this user
    existing_hashes = set(
        h[0] for h in db.query(ExtractedEvent.dedupe_hash)
        .filter(ExtractedEvent.user_id == user.id)
        .all()
    )

    for cand, is_trusted_sender in extracted_candidates:
        # Stored-XSS defence: email-derived text is sanitized before it
        # is logged, deduped or saved (see sanitize_event_text).
        cand.title = sanitize_event_text(cand.title, fallback="Untitled event")
        cand.course = sanitize_event_text(cand.course)
        cand.location = sanitize_event_text(cand.location)
        cand.description = sanitize_event_text(cand.description)
        cand.event_type = sanitize_event_text(cand.event_type, fallback="notice")
        d_hash = compute_dedupe_hash(cand.title, cand.date, cand.start_time or "", cand.course or "")
        if d_hash in existing_hashes:
            log_agent_stage(db, user.id, cycle_id, "utility", "info", f"Skipped duplicate event: '{cand.title}' on {cand.date}")
            continue

        existing_hashes.add(d_hash)

        # Compute utility & confidence scores
        u_score = utility_engine.evaluate(cand, is_trusted_sender=is_trusted_sender)

        # Decision on Auto-Add:
        # Never add without user approval UNLESS user enabled auto_add AND confidence >= threshold
        auto_add = settings.auto_add_enabled and (u_score.confidence >= (settings.auto_add_threshold or 0.85))
        if auto_add and _is_past_or_invalid_date(cand.date, settings.timezone):
            # Past (or unparseable) dates are never auto-added; the user
            # confirms them in the Review Inbox first (B-12).
            auto_add = False
            log_agent_stage(
                db, user.id, cycle_id, "utility", "warning",
                f"Event '{cand.title}' ki date {cand.date} past/invalid hai; auto-add band, pending rakha gaya.",
            )
        initial_status = "approved" if auto_add else "pending"

        stored_desc = encrypt_pii(cand.description, epoch=key_epoch) if (encrypt_at_rest and cand.description) else cand.description

        event_rec = ExtractedEvent(
            user_id=user.id,
            title=cand.title,
            event_type=cand.event_type,
            course=cand.course,
            date=cand.date,
            start_time=cand.start_time,
            end_time=cand.end_time,
            location=cand.location,
            description=stored_desc,
            confidence=u_score.confidence,
            priority=u_score.priority,
            priority_breakdown=u_score.to_json(),
            status=initial_status,
            source_email_id=cand.source_email_id,
            source_attachment=cand.source_attachment,
            dedupe_hash=d_hash
        )
        db.add(event_rec)
        db.flush()
        new_event_records.append(event_rec)

        log_agent_stage(
            db, user.id, cycle_id, "utility", "info",
            f"Event '{cand.title}': Confidence {u_score.confidence:.2f}, Priority {u_score.priority.upper()}. Status: {initial_status}.",
            {"breakdown": u_score.to_json()}
        )

    db.commit()

    # =========================================================================
    # 5. CSP CONFLICT DETECTION & RESOLUTION STAGE
    # =========================================================================
    detected_conflicts = recompute_user_conflicts(db, user, settings, cycle_id=cycle_id)

    # =========================================================================
    # 6. GOOGLE CALENDAR ACTION SYNC FOR APPROVED EVENTS
    # =========================================================================
    from app.models import CalendarEvent
    from agent.actions import CalendarActionService

    approved_unsynced = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status == "approved"
    ).all()
    if approved_unsynced:
        action_svc = CalendarActionService(user, db, cycle_id=cycle_id)
        for ev in approved_unsynced:
            already = db.query(CalendarEvent).filter(
                CalendarEvent.user_id == user.id,
                CalendarEvent.extracted_event_id == ev.id,
                # Demo simulated sync counts as synced here so the demo
                # cycle does not re-sync the same event every run.
                CalendarEvent.status.in_(["synced", "simulated"]),
            ).first()
            if not already:
                action_svc.sync_event_to_google_calendar(ev)

    log_agent_stage(
        db, user.id, cycle_id, "action", "info",
        f"Cycle completed successfully. Processed: {len(perceptions)}, New Events: {len(new_event_records)}, Conflicts: {len(detected_conflicts)}."
    )

    # Notify user via Web Push if new pending/auto-approved events were found
    if new_event_records:
        try:
            from app.push_service import send_push_notification
            pending_new = sum(1 for ev in new_event_records if ev.status == "pending")
            if pending_new > 0:
                send_push_notification(
                    user_id=user.id,
                    title=f"📥 {pending_new} New Schedule Event(s) Found",
                    body=f"Latest: {new_event_records[0].title} ({new_event_records[0].date}). Review & approve in Inbox.",
                    url="/inbox",
                    db=db,
                )
        except Exception:
            pass

    return {
        "processed_emails": len(perceptions),
        "new_events": len(new_event_records),
        "conflicts": len(detected_conflicts),
        "cycle_id": cycle_id
    }


def _infer_end_time(start_time: Optional[str], end_time: Optional[str]) -> Optional[str]:
    if end_time:
        return end_time
    if not start_time or ":" not in start_time:
        return None
    try:
        sh, sm = map(int, start_time.split(":")[:2])
        total = min(23 * 60 + 59, sh * 60 + sm + 60)
        return f"{total // 60:02d}:{total % 60:02d}"
    except Exception:
        return None


def recompute_user_conflicts(db: Session, user: User, settings: Optional[UserSettings] = None, cycle_id: str = "manual") -> list:
    """Runs CSP conflict detection across active/pending/approved events and records new clashes."""
    settings = settings or user.settings or UserSettings(user_id=user.id)
    active_events = db.query(ExtractedEvent).filter(
        ExtractedEvent.user_id == user.id,
        ExtractedEvent.status.in_(["pending", "approved", "added", "conflict"])
    ).all()

    event_dicts = []
    for ev in active_events:
        if not ev.date or not ev.start_time:
            continue
        eff_end = _infer_end_time(ev.start_time, ev.end_time)
        if not eff_end:
            continue
        event_dicts.append({
            "id": ev.id,
            "title": ev.title,
            "event_type": ev.event_type,
            "date": ev.date,
            "start_time": ev.start_time,
            "end_time": eff_end,
            "is_fixed": (ev.event_type in ("exam", "quiz"))
        })

    csp = ScheduleCSP(
        work_start_hour=settings.work_start_hour or 8,
        work_end_hour=settings.work_end_hour or 20,
        min_gap_minutes=15
    )
    detected_conflicts = csp.detect_conflicts(event_dicts)

    # Drop stale unresolved conflicts that no longer overlap (e.g. an event
    # was edited, or back-to-back classes 11:40-13:00 / 13:00-14:20 were
    # once flagged). Ignored conflicts are the user's choice: keep them.
    detected_pairs = {
        (min(c.event1_id, c.event2_id), max(c.event1_id, c.event2_id))
        for c in detected_conflicts
    }
    stale = db.query(ScheduleConflict).filter(
        ScheduleConflict.user_id == user.id,
        ScheduleConflict.status == "unresolved",
    ).all()
    for row in stale:
        pair = (min(row.event1_id, row.event2_id), max(row.event1_id, row.event2_id))
        if pair not in detected_pairs:
            db.delete(row)

    for conf in detected_conflicts:
        id_a, id_b = min(conf.event1_id, conf.event2_id), max(conf.event1_id, conf.event2_id)
        existing_conf = db.query(ScheduleConflict).filter(
            ScheduleConflict.user_id == user.id,
            ((ScheduleConflict.event1_id == id_a) & (ScheduleConflict.event2_id == id_b)) |
            ((ScheduleConflict.event1_id == id_b) & (ScheduleConflict.event2_id == id_a)),
            ScheduleConflict.status.in_(["unresolved", "ignored"])
        ).first()

        if not existing_conf:
            conf_rec = ScheduleConflict(
                user_id=user.id,
                event1_id=conf.event1_id,
                event2_id=conf.event2_id,
                conflict_type="overlap",
                description=conf.description,
                suggested_resolutions=json.dumps(conf.suggested_resolutions),
                status="unresolved"
            )
            db.add(conf_rec)

            ev2 = db.query(ExtractedEvent).filter(ExtractedEvent.id == conf.event2_id).first()
            if ev2 and ev2.status != "added":
                ev2.status = "conflict"

            log_agent_stage(
                db, user.id, cycle_id, "csp", "warning",
                f"Schedule Clash: {conf.description}",
                {"resolutions": conf.suggested_resolutions}
            )
        elif existing_conf.status == "unresolved":
            ev2 = db.query(ExtractedEvent).filter(ExtractedEvent.id == conf.event2_id).first()
            if ev2 and ev2.status != "added":
                ev2.status = "conflict"

    # Events left in 'conflict' status with no remaining unresolved
    # conflict go back to pending review.
    db.flush()
    conflicted_ids = set()
    for row in db.query(ScheduleConflict).filter(
        ScheduleConflict.user_id == user.id,
        ScheduleConflict.status == "unresolved",
    ).all():
        conflicted_ids.update((row.event1_id, row.event2_id))
    for ev in active_events:
        if ev.status == "conflict" and ev.id not in conflicted_ids:
            ev.status = "pending"

    db.commit()
    return detected_conflicts
