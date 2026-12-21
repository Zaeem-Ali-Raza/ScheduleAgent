import json
import os
from pathlib import Path
from typing import Optional
from sqlalchemy.orm import Session
from pywebpush import webpush, WebPushException
from py_vapid import Vapid01

from urllib.parse import urlparse

from app.config import VAPID_PRIVATE_KEY_PATH, VAPID_PRIVATE_KEY_PEM, VAPID_CLAIMS_EMAIL, BASE_DIR
from app.models import PushSubscription, UserSettings

# Only genuine browser push services may be registered / POSTed to.
# Anything else would turn the server into an SSRF-ish POST cannon.
_ALLOWED_PUSH_HOSTS = {"fcm.googleapis.com", "web.push.apple.com"}
_ALLOWED_PUSH_SUFFIXES = (".push.services.mozilla.com", ".notify.windows.com")


def is_allowed_push_endpoint(endpoint: str) -> bool:
    """True only for https endpoints on known Web Push service hosts."""
    try:
        parsed = urlparse((endpoint or "").strip())
    except Exception:
        return False
    if parsed.scheme != "https":
        return False
    if parsed.username or parsed.password:
        return False
    if parsed.port not in (None, 443):
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return False
    return host in _ALLOWED_PUSH_HOSTS or host.endswith(_ALLOWED_PUSH_SUFFIXES)


def send_push_notification(
    user_id: int,
    title: str,
    body: str,
    url: str = "/dashboard",
    db: Optional[Session] = None
) -> int:
    """
    Sends a Web Push notification to all active browser subscriptions for a user.
    Returns the count of successfully delivered push notifications.
    """
    if db is None:
        return 0

    # Respect the user's push_enabled setting (S-24). A missing settings
    # row means "never configured" - an existing subscription is opt-in.
    settings = db.query(UserSettings).filter(UserSettings.user_id == user_id).first()
    if settings is not None and settings.push_enabled is False:
        return 0

    subscriptions = [
        sub for sub in db.query(PushSubscription).filter(PushSubscription.user_id == user_id).all()
        if is_allowed_push_endpoint(sub.endpoint)
    ]
    if not subscriptions:
        return 0

    # Locate private key (prefer VAPID_PRIVATE_KEY_PEM env var for cloud hosts, fallback to file)
    private_pem = ""
    if VAPID_PRIVATE_KEY_PEM:
        private_pem = VAPID_PRIVATE_KEY_PEM.replace("\\n", "\n").strip()
    else:
        pem_path = Path(VAPID_PRIVATE_KEY_PATH)
        if not pem_path.is_absolute():
            pem_path = BASE_DIR / pem_path
        if pem_path.exists():
            private_pem = pem_path.read_text(encoding="utf-8").strip()

    if not private_pem:
        print("[PUSH WARNING] VAPID private key not configured.")
        return 0

    try:
        if "BEGIN" in private_pem:
            vapid_key = Vapid01.from_pem(private_pem.encode("utf-8"))
        else:
            vapid_key = Vapid01.from_string(private_pem)
    except Exception as key_err:
        print(f"[PUSH ERROR] Failed loading VAPID private key: {key_err}")
        return 0

    payload = json.dumps({
        "title": title,
        "body": body,
        "url": url,
        "icon": "/static/icons/icon-192.png",
        "badge": "/static/icons/icon-192.png"
    })

    delivered_count = 0

    for sub in subscriptions:
        sub_info = {
            "endpoint": sub.endpoint,
            "keys": {
                "p256dh": sub.p256dh,
                "auth": sub.auth
            }
        }
        try:
            webpush(
                subscription_info=sub_info,
                data=payload,
                vapid_private_key=vapid_key,
                vapid_claims={"sub": f"mailto:{VAPID_CLAIMS_EMAIL}"},
                ttl=3600,
                timeout=8
            )
            delivered_count += 1
        except WebPushException as ex:
            print(f"[PUSH ERROR] Failed delivering notification to {sub.endpoint[:30]}...: {ex}")
            # If subscription expired (404 or 410 Gone), remove from database
            if "410" in str(ex) or "404" in str(ex):
                db.delete(sub)
                db.commit()
        except Exception as e:
            print(f"[PUSH ERROR] Unexpected error: {e}")

    return delivered_count
