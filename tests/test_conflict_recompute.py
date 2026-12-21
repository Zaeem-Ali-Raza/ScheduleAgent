"""Back-to-back classes must not conflict, and stale conflict rows
(from an earlier overlap / edit) must clear on recompute."""
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from agent.agent import recompute_user_conflicts
from app.database import Base
from app.models import ExtractedEvent, ScheduleConflict, User


@pytest.fixture()
def db():
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def _setup(db, e2_start="13:00", e2_end="14:20", e2_status="pending"):
    user = User(email="c@test.local", name="C")
    db.add(user)
    db.commit()
    db.refresh(user)
    e1 = ExtractedEvent(
        user_id=user.id, title="Lecture", date="2027-01-05",
        start_time="11:40", end_time="13:00", status="pending",
    )
    e2 = ExtractedEvent(
        user_id=user.id, title="Next Class", date="2027-01-05",
        start_time=e2_start, end_time=e2_end, status=e2_status,
    )
    db.add_all([e1, e2])
    db.commit()
    db.refresh(e1)
    db.refresh(e2)
    return user, e1, e2


def test_back_to_back_classes_no_conflict(db):
    user, e1, e2 = _setup(db)
    detected = recompute_user_conflicts(db, user)
    assert detected == []
    assert db.query(ScheduleConflict).count() == 0
    assert e2.status == "pending"


def test_stale_unresolved_conflict_removed_and_status_reset(db):
    user, e1, e2 = _setup(db, e2_status="conflict")
    db.add(ScheduleConflict(
        user_id=user.id, event1_id=e1.id, event2_id=e2.id,
        status="unresolved", description="stale",
    ))
    # An ignored conflict is the user's choice and must survive.
    db.add(ScheduleConflict(
        user_id=user.id, event1_id=e2.id, event2_id=e1.id,
        status="ignored", description="kept",
    ))
    db.commit()

    detected = recompute_user_conflicts(db, user)

    assert detected == []
    rows = db.query(ScheduleConflict).all()
    assert len(rows) == 1 and rows[0].status == "ignored"
    db.refresh(e2)
    assert e2.status == "pending"


def test_real_overlap_still_detected(db):
    user, e1, e2 = _setup(db, e2_start="12:30", e2_end="14:00")
    detected = recompute_user_conflicts(db, user)
    assert len(detected) == 1
    rows = db.query(ScheduleConflict).filter(
        ScheduleConflict.status == "unresolved"
    ).all()
    assert len(rows) == 1
    db.refresh(e2)
    assert e2.status == "conflict"

    # Recompute again: no duplicate row.
    recompute_user_conflicts(db, user)
    assert db.query(ScheduleConflict).count() == 1
