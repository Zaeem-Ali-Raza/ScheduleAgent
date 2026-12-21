import os
from datetime import datetime
from typing import Optional
from fastapi import Request, Depends, HTTPException, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from google.oauth2.credentials import Credentials
from google.auth.transport.requests import Request as GoogleAuthRequest
from google_auth_oauthlib.flow import Flow
import httpx

from app.config import (
    OAUTH_REDIRECT_URI, GOOGLE_SCOPES,
    encrypt_token, decrypt_token, load_google_client_config,
    encrypt_access_token, decrypt_access_token, is_local_dev, IS_PRODUCTION,
)
from app.database import get_db
from app.models import User, OAuthToken, UserSettings
from app.security import validate_active_session, record_security_event

# Insecure (plain-http) OAuth transport + relaxed scope checks are a
# localhost-dev convenience only. On any hosted/https deployment they must
# stay OFF so oauthlib enforces TLS redirect/token exchange.
if is_local_dev() and not IS_PRODUCTION:
    os.environ["OAUTHLIB_INSECURE_TRANSPORT"] = "1"
    os.environ["OAUTHLIB_RELAX_TOKEN_SCOPE"] = "1"
else:
    os.environ.pop("OAUTHLIB_INSECURE_TRANSPORT", None)
    os.environ.pop("OAUTHLIB_RELAX_TOKEN_SCOPE", None)


def get_oauth_flow(state: Optional[str] = None, code_verifier: Optional[str] = None) -> Flow:
    client_config = load_google_client_config()
    if not client_config:
        raise HTTPException(
            status_code=500,
            detail="Google OAuth credentials missing. Set GOOGLE_CREDENTIALS_JSON env var or place credentials.json in project root."
        )
    return Flow.from_client_config(
        client_config,
        scopes=GOOGLE_SCOPES,
        state=state,
        redirect_uri=OAUTH_REDIRECT_URI,
        code_verifier=code_verifier,
    )


def get_current_user_optional(request: Request, db: Session = Depends(get_db)) -> Optional[User]:
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        request.session.clear()
        return None
    if not validate_active_session(db, user, request):
        request.session.clear()
        return None
    return user


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    user = get_current_user_optional(request, db)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated. Please sign in with Google."
        )
    return user


def connected_google_email(user: User, db: Session) -> str:
    """Email of the connected Google account, '' if unknown/legacy."""
    token = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()
    return ((getattr(token, "google_email", None) or "").strip().lower()) if token else ""


def google_account_mismatch(user: User, db: Session) -> Optional[str]:
    """Clear error if connected Gmail != account email, else None.

    Legacy tokens without google_email return None (allowed; dashboard
    shows a reconnect-to-verify hint instead of blocking).
    """
    google_email = connected_google_email(user, db)
    account_email = (user.email or "").strip().lower()
    if google_email and account_email and google_email != account_email:
        return (
            f"Connected Gmail ({google_email}) does not match your account "
            f"({account_email}). Gmail scan and Google Calendar sync are "
            f"blocked so mail/events do not go to the wrong account. "
            f"Sign in with Google using {account_email} to fix this."
        )
    return None


def get_google_credentials(user: User, db: Session) -> Optional[Credentials]:
    """
    Returns valid Google Credentials for user, auto-refreshing expired tokens using the encrypted refresh token.
    """
    token_record = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()
    if not token_record or not token_record.encrypted_refresh_token:
        return None

    if google_account_mismatch(user, db):
        return None

    epoch = (user.settings.encryption_key_epoch if user.settings else 1) or 1
    decrypted_refresh_token = decrypt_token(token_record.encrypted_refresh_token, epoch=epoch)
    if not decrypted_refresh_token:
        return None

    # Load client_id and client_secret from GOOGLE_CREDENTIALS_JSON or credentials.json
    client_data = load_google_client_config()
    cfg = client_data.get("web") or client_data.get("installed") or {}
    client_id = cfg.get("client_id")
    client_secret = cfg.get("client_secret")
    token_uri = cfg.get("token_uri", "https://oauth2.googleapis.com/token")

    credentials = Credentials(
        # Stored encrypted (enc:v<epoch>:...); legacy plaintext still reads.
        token=decrypt_access_token(token_record.access_token, epoch=epoch) or None,
        expiry=token_record.token_expiry,
        refresh_token=decrypted_refresh_token,
        token_uri=token_uri,
        client_id=client_id,
        client_secret=client_secret,
        scopes=GOOGLE_SCOPES
    )

    # Check and refresh if expired or missing access token
    if not credentials.valid or credentials.expired:
        try:
            credentials.refresh(GoogleAuthRequest())
            token_record.access_token = encrypt_access_token(credentials.token, epoch=epoch)
            token_record.token_expiry = credentials.expiry
            db.commit()
            record_security_event(db, user.id, "oauth_token_refreshed", "info", {"email": user.email})
        except Exception as e:
            print(f"[AUTH ERROR] Failed to refresh token for user {user.email}: {e}")
            return None

    return credentials
