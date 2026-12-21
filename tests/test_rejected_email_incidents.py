"""Spam/OTP mail rejected by the relevance filter must still show in
the Security Center (low-risk 'rejected' incident with the reason),
without storing the OTP value, and without duplicates on rescan."""
import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import agent.agent as agent_module
from agent.agent import run_agent_cycle
from agent.perception import PerceivedEmail
from app.database import Base
from app.models import SecurityIncident, User

OTP_CODE = "482913"


@pytest.fixture()
def db():
    engine = create_engine(
        "sqlite:///:memory:", connect_args={"check_same_thread": False}
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    yield session
    session.close()


def _email(message_id, subject, body):
    return PerceivedEmail(
        message_id=message_id,
        thread_id=f"thread-{message_id}",
        subject=subject,
        sender="sender@example.com",
        date="2026-12-22",
        snippet=body[:80],
        body_text=body,
    )


def _run_cycle(db, monkeypatch, emails):
    user = db.query(User).first()
    if user is None:
        user = User(email="sec@test.local", name="Sec")
        db.add(user)
        db.commit()
        db.refresh(user)

    class FakePerception:
        def __init__(self, *args, **kwargs):
            pass

        def fetch_new_messages(self, max_results=15):
            return list(emails)

    monkeypatch.setattr(agent_module, "PerceptionStage", FakePerception)
    return run_agent_cycle(user.id, db)


def test_spam_and_otp_rejections_recorded_in_security_center(db, monkeypatch):
    emails = [
        _email(
            "spam1",
            "[ScheduleAgent-Test] Mega Sale 70% Off Everything!",
            "Biggest sale of the year! 70% off on all items. Buy now, "
            "limited time offer. Shop today and save big!",
        ),
        _email(
            "otp1",
            "[ScheduleAgent-Test] Verification Code",
            f"Your verification code is {OTP_CODE}. "
            "Do not share this code with anyone.",
        ),
    ]

    result = _run_cycle(db, monkeypatch, emails)

    assert result["new_events"] == 0
    incidents = db.query(SecurityIncident).all()
    assert len(incidents) == 2
    by_type = {inc.threat_type: inc for inc in incidents}

    spam = by_type["spam_or_irrelevant"]
    assert spam.action_taken == "rejected"
    assert spam.severity == "low"
    assert 10 <= spam.risk_score <= 20
    assert "Mega Sale" in spam.source_ref
    spam_indicators = json.loads(spam.indicators_json)
    assert any("Relevance score" in i for i in spam_indicators)

    otp = by_type["verification_code"]
    assert otp.action_taken == "rejected"
    assert otp.severity == "low"
    assert 10 <= otp.risk_score <= 20
    # The code value must not be stored anywhere in the incident.
    stored = " ".join(
        str(v) for v in (
            otp.source_ref, otp.threat_type, otp.indicators_json,
        )
    )
    assert OTP_CODE not in stored


def test_rescan_does_not_duplicate_rejected_incidents(db, monkeypatch):
    emails = [
        _email(
            "spam1",
            "Mega Sale 70% Off Everything!",
            "Biggest sale! 70% off, buy now, limited time offer.",
        ),
    ]

    _run_cycle(db, monkeypatch, emails)
    _run_cycle(db, monkeypatch, emails)

    incidents = db.query(SecurityIncident).filter(
        SecurityIncident.action_taken == "rejected"
    ).all()
    assert len(incidents) == 1
