"""Delete All Events: only the current user's events/conflicts go,
synced Google Calendar entries are removed via CalendarActionService
(mocked here - no real Google calls), and an audit event is recorded.
"""
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app import api_router
from app.database import Base
from app.models import ExtractedEvent, ScheduleConflict, SecurityAuditLog, User


@pytest.fixture()
def db():
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def _user(db, email):
    u = User(email=email, name=email)
    db.add(u)
    db.commit()
    db.refresh(u)
    return u


def _event(db, user, title, date="2027-01-05"):
    ev = ExtractedEvent(
        user_id=user.id, title=title, date=date,
        start_time="09:00", end_time="10:00", status="added",
    )
    db.add(ev)
    db.commit()
    db.refresh(ev)
    return ev


def test_delete_all_only_own_events_and_conflicts(db, monkeypatch):
    me = _user(db, "me@test.local")
    other = _user(db, "other@test.local")
    e1 = _event(db, me, "My Quiz")
    e2 = _event(db, me, "My Lab", date="2026-01-05")  # past also goes
    theirs = _event(db, other, "Their Quiz")
    db.add_all([
        ScheduleConflict(user_id=me.id, event1_id=e1.id, event2_id=e2.id),
        ScheduleConflict(user_id=other.id, event1_id=theirs.id, event2_id=theirs.id),
    ])
    db.commit()

    gcal_deleted = []

    class FakeCalendarActionService:
        def __init__(self, user, db_):
            self.user = user

        def delete_google_calendar_event(self, ev):
            gcal_deleted.append(ev.id)
            return ev.id == e1.id  # only e1 was synced

    monkeypatch.setattr(
        api_router, "CalendarActionService", FakeCalendarActionService
    )

    result = api_router.delete_all_events(request=None, user=me, db=db)

    assert result["status"] == "success"
    assert result["deleted_count"] == 2
    assert result["google_calendar_deleted"] == 1
    assert result["conflicts_deleted"] == 1
    assert sorted(gcal_deleted) == sorted([e1.id, e2.id])

    remaining = db.query(ExtractedEvent).all()
    assert [ev.id for ev in remaining] == [theirs.id]
    conflicts = db.query(ScheduleConflict).all()
    assert len(conflicts) == 1 and conflicts[0].user_id == other.id

    audit = db.query(SecurityAuditLog).filter(
        SecurityAuditLog.event_type == "all_events_deleted"
    ).all()
    assert len(audit) == 1 and audit[0].user_id == me.id


def test_delete_all_with_no_events_is_a_noop(db, monkeypatch):
    me = _user(db, "empty@test.local")

    class FakeCalendarActionService:
        def __init__(self, user, db_):
            pass

        def delete_google_calendar_event(self, ev):  # pragma: no cover
            raise AssertionError("no events -> no Google calls")

    monkeypatch.setattr(
        api_router, "CalendarActionService", FakeCalendarActionService
    )
    result = api_router.delete_all_events(request=None, user=me, db=db)
    assert result["deleted_count"] == 0
    assert result["google_calendar_deleted"] == 0
    assert result["conflicts_deleted"] == 0
