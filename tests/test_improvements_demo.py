"""Demo/real separation, fake-sync, Gmail failure and OCR status tests.

Covers B-01 (demo data leak), B-02 (fake calendar sync), B-15 (Gmail API
failure surfacing) and B-09 (OCR status). All Google/push calls are mocked;
the DB is in-memory SQLite.
"""
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import agent.actions as actions_module
import agent.agent as agent_module
import agent.perception as perception_module
from agent.actions import CalendarActionService
from agent.agent import run_agent_cycle
from agent.extractor import ExtractedEventCandidate
from agent.perception import (
    GmailFetchError,
    GoogleNotConnectedError,
    PerceivedEmail,
    PerceptionStage,
    extract_text_from_file,
    extract_text_from_file_with_status,
    tesseract_available,
)
from app.database import Base
from app.models import (
    AgentLog,
    CalendarEvent,
    ExtractedEvent,
    ProcessedEmail,
    User,
    UserSettings,
)

DEMO_EMAIL = "preview@scheduleagent.app"
REAL_EMAIL = "student@example.com"


@pytest.fixture()
def db(tmp_path, monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    # Keep perception uploads out of the repo during tests.
    monkeypatch.setattr(perception_module, "UPLOAD_DIR", tmp_path / "uploads")
    yield session
    session.close()
    engine.dispose()


def make_user(db, email=REAL_EMAIL, **settings_kwargs):
    user = User(email=email, name="Test User")
    db.add(user)
    db.flush()
    settings = UserSettings(user_id=user.id, **settings_kwargs)
    db.add(settings)
    db.commit()
    db.refresh(user)
    return user


def make_event(db, user, status="approved", date="2027-01-15"):
    event = ExtractedEvent(
        user_id=user.id,
        title="OS Quiz",
        event_type="quiz",
        course="CSC262",
        date=date,
        start_time="11:00",
        end_time="12:00",
        location="Room 305",
        description="Quiz",
        confidence=0.9,
        priority="high",
        status=status,
        dedupe_hash=f"hash-{user.id}-{date}-{status}",
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


@pytest.fixture()
def no_credentials(monkeypatch):
    monkeypatch.setattr(perception_module, "get_google_credentials", lambda user, db: None)
    monkeypatch.setattr(actions_module, "get_google_credentials", lambda user, db: None)


@pytest.fixture()
def captured_push(monkeypatch):
    calls = []

    def fake_push(user_id, title, body, url="/dashboard", db=None):
        calls.append({"user_id": user_id, "title": title, "body": body, "url": url})
        return 1

    monkeypatch.setattr("app.push_service.send_push_notification", fake_push)
    return calls


# ---------------------------------------------------------------------------
# B-01: demo/real separation in perception
# ---------------------------------------------------------------------------

def test_real_user_no_credentials_gets_no_demo_messages(db, no_credentials, monkeypatch):
    # Even with DEMO_MODE=true a real user must never receive demo data.
    monkeypatch.setenv("DEMO_MODE", "true")
    user = make_user(db)
    stage = PerceptionStage(user, db)

    with pytest.raises(GoogleNotConnectedError):
        stage.fetch_new_messages()

    assert stage.last_error
    assert "connected nahi" in stage.last_error


def test_real_user_cycle_reports_google_not_connected(db, no_credentials, monkeypatch):
    monkeypatch.setenv("DEMO_MODE", "true")
    user = make_user(db)

    result = run_agent_cycle(user.id, db)

    assert result["status"] == "google_not_connected"
    assert result["processed_emails"] == 0
    assert result["new_events"] == 0
    assert result["conflicts"] == 0
    assert result["cycle_id"]
    assert "connected nahi" in result["error"]
    # Nothing from the demo samples leaked into this user's account.
    assert db.query(ProcessedEmail).filter_by(user_id=user.id).count() == 0
    assert db.query(ExtractedEvent).filter_by(user_id=user.id).count() == 0


def test_demo_user_still_gets_demo_messages(db, no_credentials):
    user = make_user(db, email=DEMO_EMAIL)
    stage = PerceptionStage(user, db)

    messages = stage.fetch_new_messages()

    assert len(messages) > 0
    for message in messages:
        for attachment in message.attachments:
            assert attachment.ocr_status in ("ok", "failed", "unavailable", "empty")


# ---------------------------------------------------------------------------
# B-15: Gmail API failure surfaces instead of silent []
# ---------------------------------------------------------------------------

def test_gmail_api_failure_surfaces_in_cycle_result(db, monkeypatch):
    user = make_user(db)
    monkeypatch.setattr(
        perception_module, "get_google_credentials", lambda u, d: object()
    )

    def exploding_build(*args, **kwargs):
        raise RuntimeError("Gmail API 503")

    monkeypatch.setattr(perception_module, "build", exploding_build)

    stage = PerceptionStage(user, db)
    with pytest.raises(GmailFetchError):
        stage.fetch_new_messages()
    assert stage.last_error and "503" in stage.last_error

    result = run_agent_cycle(user.id, db)
    assert result["status"] == "gmail_fetch_failed"
    assert result["processed_emails"] == 0
    assert "503" in result["error"]


# ---------------------------------------------------------------------------
# B-02: no fake calendar sync for real users; simulated only for demo user
# ---------------------------------------------------------------------------

def test_real_user_sync_without_credentials_does_not_fake_sync(
    db, no_credentials, captured_push, monkeypatch
):
    monkeypatch.setenv("DEMO_MODE", "true")  # DEMO_MODE must not help a real user
    user = make_user(db)
    event = make_event(db, user, status="approved")

    result = CalendarActionService(user, db).sync_event_to_google_calendar(event)

    assert result is None
    db.refresh(event)
    assert event.status == "approved"  # retryable, not "added"
    assert db.query(CalendarEvent).filter_by(user_id=user.id).count() == 0
    assert captured_push == []  # no "Google Calendar active" lie
    errors = (
        db.query(AgentLog)
        .filter_by(user_id=user.id, level="error")
        .all()
    )
    assert errors


def test_demo_user_sync_is_labelled_simulated(db, no_credentials, captured_push):
    user = make_user(db, email=DEMO_EMAIL)
    event = make_event(db, user, status="approved")

    record = CalendarActionService(user, db).sync_event_to_google_calendar(event)

    assert record is not None
    assert record.status == "simulated"
    assert record.google_event_id.startswith("demo_")
    db.refresh(event)
    assert event.status == "added"
    assert len(captured_push) == 1
    assert "simulated" in captured_push[0]["body"].lower()
    assert "Google Calendar & reminders active" not in captured_push[0]["body"]


def test_calendar_update_failure_is_not_fake_success(db, monkeypatch):
    user = make_user(db)
    event = make_event(db, user, status="approved")
    record = CalendarEvent(
        user_id=user.id,
        extracted_event_id=event.id,
        google_event_id="real_google_id_123",
        google_calendar_id="primary",
        status="synced",
    )
    db.add(record)
    db.commit()

    # API failure path
    monkeypatch.setattr(actions_module, "get_google_credentials", lambda u, d: object())

    def exploding_build(*args, **kwargs):
        raise RuntimeError("Calendar API 500")

    monkeypatch.setattr(actions_module, "build", exploding_build)
    result = CalendarActionService(user, db).update_google_calendar_event(event, record)
    assert result is None
    db.refresh(event)
    assert event.status == "approved"  # not upgraded to "added"

    # No-credentials path
    monkeypatch.setattr(actions_module, "get_google_credentials", lambda u, d: None)
    result = CalendarActionService(user, db).update_google_calendar_event(event, record)
    assert result is None
    db.refresh(event)
    assert event.status == "approved"


# ---------------------------------------------------------------------------
# B-09: OCR status reporting
# ---------------------------------------------------------------------------

def test_ocr_status_unavailable_when_tesseract_missing(db, tmp_path, monkeypatch):
    from PIL import Image

    image_path = tmp_path / "timetable.png"
    Image.new("RGB", (40, 20), color="white").save(image_path)

    monkeypatch.setattr(perception_module, "tesseract_available", lambda: False)
    text, status = extract_text_from_file_with_status(str(image_path), "image/png")
    assert text == ""
    assert status == "unavailable"
    # Backward-compatible wrapper still returns just the text.
    assert extract_text_from_file(str(image_path), "image/png") == ""


def test_tesseract_available_false_when_binary_missing(monkeypatch):
    monkeypatch.setattr(perception_module, "TESSERACT_PATH", "/nonexistent/tesseract")
    monkeypatch.setattr(
        perception_module.pytesseract.pytesseract, "tesseract_cmd", "/nonexistent/tesseract"
    )
    monkeypatch.setattr(perception_module.shutil, "which", lambda name: None)
    assert tesseract_available() is False


def test_extract_status_ok_empty_failed(tmp_path, monkeypatch):
    txt = tmp_path / "notice.txt"
    txt.write_text("Quiz on 2027-01-15 at 11:00 AM", encoding="utf-8")
    assert extract_text_from_file_with_status(str(txt)) == (
        "Quiz on 2027-01-15 at 11:00 AM",
        "ok",
    )

    assert extract_text_from_file_with_status(str(tmp_path / "missing.png")) == ("", "empty")

    unsupported = tmp_path / "archive.zip"
    unsupported.write_bytes(b"PK\x03\x04")
    assert extract_text_from_file_with_status(str(unsupported)) == ("", "empty")

    corrupt_pdf = tmp_path / "broken.pdf"
    corrupt_pdf.write_bytes(b"this is not a pdf at all")
    assert extract_text_from_file_with_status(str(corrupt_pdf), "application/pdf") == (
        "",
        "failed",
    )

    # OCR engine itself blowing up -> "failed", not silent empty.
    from PIL import Image

    image_path = tmp_path / "scan.png"
    Image.new("RGB", (40, 20), color="white").save(image_path)
    monkeypatch.setattr(perception_module, "tesseract_available", lambda: True)

    def exploding_ocr(img):
        raise RuntimeError("ocr boom")

    monkeypatch.setattr(perception_module.pytesseract, "image_to_string", exploding_ocr)
    assert extract_text_from_file_with_status(str(image_path), "image/png") == ("", "failed")


# ---------------------------------------------------------------------------
# agent.py: trusted sender from rules + past dates never auto-add
# ---------------------------------------------------------------------------

def _run_fake_cycle(db, monkeypatch, *, sender, event_date):
    """Run a full cycle with perception/extraction/utility faked out."""
    user = make_user(
        db, auto_add_enabled=True, auto_add_threshold=0.5
    )
    email = PerceivedEmail(
        message_id=f"msg-{sender}-{event_date}",
        thread_id="t1",
        subject="OS Quiz notice",
        sender=sender,
        date="Mon, 21 Dec 2026 10:00:00 +0500",
        snippet="Quiz notice",
        body_text="OS quiz exam notice. Quiz will be held as scheduled.",
        attachments=[],
    )

    class FakePerceptionStage:
        def __init__(self, user, db, cycle_id=None):
            pass

        def fetch_new_messages(self, max_results=15):
            return [email]

    seen = {}

    class FakeExtractor:
        def extract_events(self, email, timezone_str="Asia/Karachi", user_id=None):
            seen["user_id"] = user_id
            return [
                ExtractedEventCandidate(
                    title="OS Quiz",
                    event_type="quiz",
                    course="CSC262",
                    date=event_date,
                    start_time="11:00",
                    end_time="12:00",
                    location="Room 305",
                    description="Quiz",
                    source_email_id=email.message_id,
                    source_attachment=None,
                )
            ]

    class FakeUtilityEngine:
        def evaluate(self, candidate, is_trusted_sender=True):
            seen["is_trusted_sender"] = is_trusted_sender
            return SimpleNamespace(
                confidence=0.99, priority="high", to_json=lambda: "{}"
            )

    monkeypatch.setattr(agent_module, "PerceptionStage", FakePerceptionStage)
    monkeypatch.setattr(agent_module, "ScheduleExtractor", FakeExtractor)
    monkeypatch.setattr(agent_module, "UtilityEngine", FakeUtilityEngine)
    # Approved events attempt a calendar sync; keep it credential-free.
    monkeypatch.setattr(actions_module, "get_google_credentials", lambda u, d: None)

    result = run_agent_cycle(user.id, db)
    event = db.query(ExtractedEvent).filter_by(user_id=user.id).first()
    return user, result, event, seen


def test_past_date_never_auto_added_and_trusted_sender_not_hardcoded(db, monkeypatch):
    user, result, event, seen = _run_fake_cycle(
        db, monkeypatch, sender="someone@gmail.com", event_date="2020-01-01"
    )

    assert result["new_events"] == 1
    assert event is not None
    assert event.status == "pending"  # past date: no auto-add despite high confidence
    assert seen["is_trusted_sender"] is False  # rules verdict, not hardcoded True
    assert seen["user_id"] == user.id  # extractor receives user_id


def test_future_date_auto_adds_with_trusted_sender(db, monkeypatch):
    user, result, event, seen = _run_fake_cycle(
        db, monkeypatch, sender="faculty@university.edu.pk", event_date="2999-01-15"
    )

    assert result["new_events"] == 1
    assert event is not None
    # Auto-approved; sync without credentials must not fake "added" (B-02).
    assert event.status == "approved"
    assert seen["is_trusted_sender"] is True
    assert seen["user_id"] == user.id
