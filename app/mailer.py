"""Outbound email via SMTP (verification + password-reset messages).

Configured purely from environment variables (SMTP_HOST/PORT/USER/PASS/FROM,
SMTP_USE_TLS for STARTTLS, SMTP_USE_SSL for implicit TLS). When SMTP_HOST is
not set, sending is skipped and False is returned - the app must keep working
without mail infrastructure (e.g. local/demo runs). Message bodies (which
contain one-time links) are never logged.
"""
import smtplib
from email.message import EmailMessage

from app import config


def smtp_configured() -> bool:
    return bool((config.SMTP_HOST or "").strip())


def send_email(to_address: str, subject: str, body: str) -> bool:
    """Send one plain-text email. Returns True only if SMTP accepted it."""
    if not smtp_configured() or not to_address:
        print("[MAIL] SMTP not configured; skipping outbound email.")
        return False

    msg = EmailMessage()
    msg["From"] = config.SMTP_FROM or config.SMTP_USER or "no-reply@scheduleagent.app"
    msg["To"] = to_address
    msg["Subject"] = subject
    msg.set_content(body)

    try:
        if config.SMTP_USE_SSL:
            server = smtplib.SMTP_SSL(config.SMTP_HOST, config.SMTP_PORT, timeout=15)
        else:
            server = smtplib.SMTP(config.SMTP_HOST, config.SMTP_PORT, timeout=15)
        with server:
            if config.SMTP_USE_TLS and not config.SMTP_USE_SSL:
                server.starttls()
            if config.SMTP_USER:
                server.login(config.SMTP_USER, config.SMTP_PASS)
            server.send_message(msg)
        return True
    except Exception as e:
        # Never log the body/recipient details beyond the failure type.
        print(f"[MAIL ERROR] SMTP send failed: {type(e).__name__}")
        return False
