import json
from datetime import datetime, timedelta
from typing import Dict, Any, Optional
from sqlalchemy.orm import Session
from googleapiclient.discovery import build

from app.config import decrypt_pii
from app.models import User, ExtractedEvent, CalendarEvent, UserSettings, AgentLog
from app.auth import get_google_credentials, google_account_mismatch
from agent.perception import is_demo_user


class CalendarActionService:
    """
    Action Layer of the Schedule Agent.
    Creates, updates, deletes, and syncs events to Google Calendar with customizable popup reminders and deduplication.
    """

    def __init__(self, user: User, db: Session, cycle_id: Optional[str] = None):
        self.user = user
        self.db = db
        self.cycle_id = cycle_id or datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        self.settings = user.settings or UserSettings(user_id=user.id)

    def log(self, stage: str, level: str, message: str, details: Any = None):
        try:
            entry = AgentLog(
                user_id=self.user.id,
                cycle_id=self.cycle_id,
                stage=stage,
                level=level,
                message=message,
                details=json.dumps(details) if details else None
            )
            self.db.add(entry)
            self.db.commit()
        except Exception as e:
            self.db.rollback()
            print(f"[ACTION LOG ERROR] {e}")

    def _build_calendar_body(self, event: ExtractedEvent) -> Dict[str, Any]:
        """Builds a valid Google Calendar v3 event resource with safe start/end range and reminders."""
        tz = self.settings.timezone or "Asia/Karachi"
        rem1 = 1440 if self.settings.reminder_minutes_1 is None else int(self.settings.reminder_minutes_1)
        rem2 = 60 if self.settings.reminder_minutes_2 is None else int(self.settings.reminder_minutes_2)

        # Ensure reminder minutes stay within Google Calendar API bounds [0, 40320] and deduplicate
        unique_mins = []
        for m in (rem1, rem2):
            clamped = max(0, min(40320, m))
            if clamped not in unique_mins:
                unique_mins.append(clamped)

        if event.start_time:
            try:
                start_dt = datetime.strptime(f"{event.date} {event.start_time}", "%Y-%m-%d %H:%M")
            except ValueError:
                start_dt = datetime.strptime(f"{event.date} 09:00", "%Y-%m-%d %H:%M")

            end_dt = None
            if event.end_time:
                try:
                    cand_end = datetime.strptime(f"{event.date} {event.end_time}", "%Y-%m-%d %H:%M")
                    if cand_end > start_dt:
                        end_dt = cand_end
                except ValueError:
                    end_dt = None

            if end_dt is None:
                # Deadlines default to 30 mins; classes/exams/meetings default to 60 mins
                duration_mins = 30 if event.event_type in ("assignment", "notice") else 60
                end_dt = start_dt + timedelta(minutes=duration_mins)

            start_payload = {
                "dateTime": start_dt.strftime("%Y-%m-%dT%H:%M:00"),
                "timeZone": tz
            }
            end_payload = {
                "dateTime": end_dt.strftime("%Y-%m-%dT%H:%M:00"),
                "timeZone": tz
            }
        else:
            # All-day Google Calendar events require exclusive end date (+1 day)
            try:
                start_d = datetime.strptime(event.date, "%Y-%m-%d")
                end_d = start_d + timedelta(days=1)
                start_payload = {"date": start_d.strftime("%Y-%m-%d")}
                end_payload = {"date": end_d.strftime("%Y-%m-%d")}
            except ValueError:
                start_payload = {"date": event.date}
                end_payload = {"date": event.date}

        epoch = (self.settings.encryption_key_epoch if self.settings else 1) or 1
        plain_desc = decrypt_pii(event.description or "", epoch=epoch)
        desc = f"Course: {event.course or 'N/A'}\nType: {event.event_type.upper()}\n"
        if plain_desc:
            desc += f"\nDetails: {plain_desc}\n"
        desc += "\n[Automated by ScheduleAgent]"

        return {
            "summary": f"[{event.event_type.upper()}] {event.title}",
            "location": event.location or "",
            "description": desc,
            "start": start_payload,
            "end": end_payload,
            "reminders": {
                "useDefault": False,
                "overrides": [{"method": "popup", "minutes": m} for m in unique_mins]
            }
        }

    def _google_credentials(self):
        """Usable Google credentials, or None (missing/expired/revoked).

        Known account/Gmail mismatch also returns None: syncing to the
        wrong account's calendar is exactly what must never happen.
        """
        mismatch = google_account_mismatch(self.user, self.db)
        if mismatch:
            self.log("action", "error", mismatch, {"error": "google_account_mismatch"})
            return None
        try:
            return get_google_credentials(self.user, self.db)
        except Exception as e:
            self.log("action", "warning", f"Google credentials unavailable: {e}", {"error": str(e)})
            return None

    def _existing_calendar_record(self, event: ExtractedEvent) -> Optional[CalendarEvent]:
        return self.db.query(CalendarEvent).filter(
            CalendarEvent.user_id == self.user.id,
            CalendarEvent.extracted_event_id == event.id,
        ).first()

    def sync_event_to_google_calendar(self, event: ExtractedEvent) -> Optional[CalendarEvent]:
        """
        Creates an event in Google Calendar with deduplication and popup reminders.
        If already synced (or simulated for the demo user), delegates to
        update_google_calendar_event.

        B-02: a real user without credentials gets None -- no fake
        "synced" record, event status stays approved/pending for retry,
        and no misleading push. Simulated sync is demo-user only and is
        labelled status="simulated" with a demo_ google_event_id.
        """
        existing_cal_event = self._existing_calendar_record(event)
        if existing_cal_event and existing_cal_event.status in ("synced", "simulated"):
            return self.update_google_calendar_event(event, existing_cal_event)

        cal_body = self._build_calendar_body(event)
        credentials = self._google_credentials()
        google_event_id = ""
        cal_status = "synced"
        simulated = False

        if credentials:
            try:
                service = build("calendar", "v3", credentials=credentials, cache_discovery=False)
                created = service.events().insert(calendarId="primary", body=cal_body).execute()
                google_event_id = created.get("id", "")
                self.log("action", "info", f"Successfully created Google Calendar event: '{event.title}' (ID: {google_event_id})", {"cal_id": google_event_id})
            except Exception as e:
                self.log("action", "error", f"Google Calendar API insert failed for '{event.title}': {e}", {"error": str(e)})
                return None
        elif is_demo_user(self.user):
            simulated = True
            cal_status = "simulated"
            google_event_id = f"demo_gcal_{event.id}_{datetime.utcnow().strftime('%M%S')}"
            self.log("action", "info", f"Simulated (demo) Google Calendar sync for '{event.title}' (Demo Google Event ID: {google_event_id})")
        else:
            mismatch = google_account_mismatch(self.user, self.db)
            self.log(
                "action", "error",
                mismatch or (
                    f"Google Calendar sync nahi ho saka for '{event.title}': Google account "
                    "connected nahi hai. Event approved/pending rahega taake dobara try ho sake."
                ),
                {"error": "google_account_mismatch" if mismatch else "google_not_connected"},
            )
            return None

        # Reuse a stale record (e.g. previously deleted) -- extracted_event_id
        # is unique, so inserting a second row would violate the constraint.
        cal_record = existing_cal_event or CalendarEvent(
            user_id=self.user.id,
            extracted_event_id=event.id,
        )
        cal_record.google_event_id = google_event_id
        cal_record.google_calendar_id = "primary"
        cal_record.status = cal_status
        self.db.add(cal_record)
        event.status = "added"
        self.db.commit()

        try:
            from app.push_service import send_push_notification
            if simulated:
                push_title = f"📅 Event Added (Simulated): {event.title}"
                push_body = (
                    f"Scheduled for {event.date} at {event.start_time or 'All-day'}. "
                    "Ye simulated demo sync hai -- asal Google Calendar mein event nahi bana."
                )
            else:
                push_title = f"📅 Event Added: {event.title}"
                push_body = f"Scheduled for {event.date} at {event.start_time or 'All-day'}. Google Calendar & reminders active."
            send_push_notification(
                user_id=self.user.id,
                title=push_title,
                body=push_body,
                url="/calendar-view",
                db=self.db
            )
        except Exception:
            pass

        return cal_record

    def update_google_calendar_event(
        self,
        event: ExtractedEvent,
        cal_record: Optional[CalendarEvent] = None
    ) -> Optional[CalendarEvent]:
        """
        Updates an already-synced Google Calendar event when dates/times change.

        B-02/B-15: on any failure (no credentials for a real user, or the
        Calendar API rejecting the update) this returns None and does NOT
        mark the event "added" (unless it already was), so the caller can
        retry instead of believing a fake success.
        """
        if not cal_record:
            cal_record = self._existing_calendar_record(event)
        if not cal_record or cal_record.status not in ("synced", "simulated"):
            return None

        cal_body = self._build_calendar_body(event)
        credentials = self._google_credentials()
        is_simulated_record = (
            cal_record.status == "simulated"
            or (cal_record.google_event_id or "").startswith("demo_")
        )

        if is_simulated_record:
            if credentials:
                # Real account connected after a simulated sync: create the
                # real Google event now and upgrade the record to "synced".
                try:
                    service = build("calendar", "v3", credentials=credentials, cache_discovery=False)
                    created = service.events().insert(calendarId="primary", body=cal_body).execute()
                    cal_record.google_event_id = created.get("id", "")
                    cal_record.google_calendar_id = "primary"
                    cal_record.status = "synced"
                    self.log("action", "info", f"Upgraded simulated sync to real Google Calendar event: '{event.title}' (ID: {cal_record.google_event_id})")
                except Exception as e:
                    self.log("action", "error", f"Google Calendar API insert failed for '{event.title}': {e}", {"error": str(e)})
                    return None
            elif is_demo_user(self.user):
                cal_record.status = "simulated"
                self.log("action", "info", f"Simulated (demo) Google Calendar update for '{event.title}' (Demo Google Event ID: {cal_record.google_event_id})")
            else:
                self.log(
                    "action", "error",
                    f"Google Calendar update nahi ho saka for '{event.title}': Google account "
                    "connected nahi hai (record sirf simulated tha).",
                    {"error": "google_not_connected"},
                )
                return None
        else:
            if not credentials:
                self.log(
                    "action", "error",
                    f"Google Calendar update nahi ho saka for '{event.title}': Google account "
                    "connected nahi hai.",
                    {"error": "google_not_connected"},
                )
                return None
            try:
                service = build("calendar", "v3", credentials=credentials, cache_discovery=False)
                service.events().update(
                    calendarId=cal_record.google_calendar_id or "primary",
                    eventId=cal_record.google_event_id,
                    body=cal_body
                ).execute()
                self.log("action", "info", f"Updated Google Calendar event: '{event.title}' (ID: {cal_record.google_event_id})")
            except Exception as e:
                self.log("action", "error", f"Google Calendar update failed for '{event.title}': {e}", {"error": str(e)})
                return None

        event.status = "added"
        self.db.commit()
        return cal_record

    def delete_google_calendar_event(self, event: ExtractedEvent) -> bool:
        """
        Deletes synced Google Calendar event(s) matching this ExtractedEvent:
        1) by recorded CalendarEvent.google_event_id
        2) any duplicate/orphaned ScheduleAgent event on Google Calendar with matching title & date
        """
        cal_record = self.db.query(CalendarEvent).filter(
            CalendarEvent.user_id == self.user.id,
            CalendarEvent.extracted_event_id == event.id,
            CalendarEvent.status == "synced"
        ).first()

        credentials = get_google_credentials(self.user, self.db)
        if not credentials:
            return True

        removed_any = False
        service = build("calendar", "v3", credentials=credentials, cache_discovery=False)

        if cal_record and cal_record.google_event_id and not cal_record.google_event_id.startswith("demo_"):
            try:
                service.events().delete(
                    calendarId=cal_record.google_calendar_id or "primary",
                    eventId=cal_record.google_event_id
                ).execute()
                removed_any = True
                self.log("action", "info", f"Deleted event '{event.title}' from Google Calendar (ID: {cal_record.google_event_id}).")
            except Exception as e:
                err_str = str(e)
                if "404" in err_str or "410" in err_str:
                    removed_any = True
                else:
                    self.log("action", "warning", f"Failed removing '{event.title}' from Google Calendar: {e}")

        # Also clean up any orphaned/duplicate ScheduleAgent copies on Google Calendar matching title & date
        try:
            ev_dt = datetime.strptime(event.date, "%Y-%m-%d")
            t_min = (ev_dt - timedelta(days=1)).strftime("%Y-%m-%dT00:00:00Z")
            t_max = (ev_dt + timedelta(days=2)).strftime("%Y-%m-%dT00:00:00Z")
            g_items = service.events().list(
                calendarId="primary",
                timeMin=t_min,
                timeMax=t_max,
                singleEvents=True,
            ).execute().get("items", [])

            target_title_lower = (event.title or "").strip().lower()
            for item in g_items:
                summary = (item.get("summary") or "").lower()
                desc = item.get("description") or ""
                if ("ScheduleAgent" in desc or "Automated Schedule Assistant" in desc) and target_title_lower and target_title_lower in summary:
                    try:
                        service.events().delete(calendarId="primary", eventId=item["id"]).execute()
                        removed_any = True
                    except Exception:
                        pass
        except Exception:
            pass

        return removed_any or (cal_record is None)

    def cleanup_past_orphans_on_google_calendar(self, before_date_str: str) -> int:
        """Removes any past ScheduleAgent-created events (< before_date_str) from Google Calendar."""
        credentials = get_google_credentials(self.user, self.db)
        if not credentials:
            return 0
        from zoneinfo import ZoneInfo
        tz_name = (self.settings.timezone if self.settings else "Asia/Karachi") or "Asia/Karachi"
        try:
            tz = ZoneInfo(tz_name)
        except Exception:
            tz = ZoneInfo("Asia/Karachi")
        try:
            cutoff_local = datetime.strptime(before_date_str, "%Y-%m-%d").replace(tzinfo=tz)
            time_max_iso = cutoff_local.isoformat()
        except Exception:
            time_max_iso = f"{before_date_str}T00:00:00+05:00"

        removed = 0
        try:
            service = build("calendar", "v3", credentials=credentials, cache_discovery=False)
            g_items = service.events().list(
                calendarId="primary",
                timeMax=time_max_iso,
                singleEvents=True,
                maxResults=250,
            ).execute().get("items", [])
            for item in g_items:
                desc = item.get("description") or ""
                if "ScheduleAgent" in desc or "Automated Schedule Assistant" in desc:
                    try:
                        service.events().delete(calendarId="primary", eventId=item["id"]).execute()
                        removed += 1
                    except Exception:
                        pass
        except Exception as e:
            self.log("action", "warning", f"Google Calendar past cleanup notice: {e}")
        return removed
