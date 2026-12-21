import os
from datetime import datetime
from typing import Optional
from urllib.parse import quote, urlencode
from fastapi import APIRouter, Request, Depends, Form, HTTPException, status
from fastapi.responses import RedirectResponse, JSONResponse
from sqlalchemy.orm import Session
import httpx

from app import config
from app.config import (
    CREDENTIALS_FILE, OAUTH_REDIRECT_URI, GOOGLE_SCOPES,
    encrypt_token, decrypt_token,
    encrypt_access_token, decrypt_access_token,
)
from app.database import get_db
from app.models import User, OAuthToken, UserSettings, AgentLog, UserSession
from app.auth import get_oauth_flow, get_current_user
from app.security import (
    register_user_session, record_security_event, verify_csrf_token,
    hash_password, verify_password, rotate_session_for_login,
)

router = APIRouter(prefix="/auth", tags=["auth"])

# Fallback store keyed by OAuth state in case cookies differ between 127.0.0.1 and localhost
_PENDING_CODE_VERIFIERS: dict[str, str] = {}


@router.get("/login")
def login(request: Request):
    """Initiates Google OAuth 2.0 Web Flow requesting offline access."""
    try:
        flow = get_oauth_flow()
        authorization_url, state = flow.authorization_url(
            access_type="offline",
            include_granted_scopes="true",
            prompt="consent"
        )
        request.session["oauth_state"] = state
        if flow.code_verifier:
            # PKCE verifier is a secret: keep it server-side only (keyed by
            # the opaque state), never in the readable session cookie.
            # NOTE: in-memory store assumes a single app instance.
            if len(_PENDING_CODE_VERIFIERS) >= 100:
                _PENDING_CODE_VERIFIERS.clear()
            _PENDING_CODE_VERIFIERS[state] = flow.code_verifier
        return RedirectResponse(authorization_url)
    except Exception as e:
        return RedirectResponse(f"/?error={quote(str(e))}")


@router.get("/callback")
def callback(request: Request, db: Session = Depends(get_db)):
    """Receives authorization code from Google, exchanges for tokens, and creates/logs in user."""
    code = request.query_params.get("code")
    state = request.query_params.get("state")
    error = request.query_params.get("error")

    if error:
        if error == "access_denied":
            msg = "Google OAuth access denied (app is in Testing mode or access was declined). You can create a free account with Email & Password below!"
            return RedirectResponse(f"/?error={quote(msg)}")
        return RedirectResponse(f"/?error={quote(f'Google OAuth Error: {error}')}")

    if not code:
        return RedirectResponse("/?error=Missing%20authorization%20code")

    session_state = request.session.pop("oauth_state", None)
    # Verifier lives only in the server-side store (see /auth/login).
    request.session.pop("oauth_code_verifier", None)  # legacy cookie cleanup
    fallback_verifier = _PENDING_CODE_VERIFIERS.pop(state, None) if state else None
    code_verifier = fallback_verifier

    # Enforce OAuth state CSRF validation against session or pending server state store
    if not state or (session_state and state != session_state) or (not session_state and not fallback_verifier):
        record_security_event(db, None, "oauth_state_mismatch", "high", {"state": str(state)[:32]}, request=request)
        return RedirectResponse("/?error=OAuth%20security%20state%20mismatch.%20Please%20try%20signing%20in%20again.")

    try:
        flow = get_oauth_flow(state=state, code_verifier=code_verifier)
        # Reconstruct current URL for verification (preserve HTTPS behind cloud reverse proxies)
        authorization_response = str(request.url)
        if request.headers.get("x-forwarded-proto") == "https" and authorization_response.startswith("http://"):
            authorization_response = "https://" + authorization_response[7:]
        flow.fetch_token(authorization_response=authorization_response)
        credentials = flow.credentials

        # Fetch user info using access token
        userinfo_resp = httpx.get(
            "https://www.googleapis.com/oauth2/v2/userinfo",
            headers={"Authorization": f"Bearer {credentials.token}"},
            timeout=10.0
        )
        if userinfo_resp.status_code != 200:
            return RedirectResponse("/?error=Failed%20to%20fetch%20Google%20user%20profile")

        user_info = userinfo_resp.json()
        email = user_info.get("email")
        name = user_info.get("name") or email.split("@")[0]
        picture = user_info.get("picture")

        # Find or create user
        user = db.query(User).filter(User.email == email).first()
        if not user:
            user = User(email=email, name=name, avatar_url=picture)
            db.add(user)
            db.flush()
            
            # Create default settings
            settings = UserSettings(user_id=user.id)
            db.add(settings)
        else:
            user.name = name
            user.avatar_url = picture

        # Save or update OAuth tokens
        token_record = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()
        if not token_record:
            token_record = OAuthToken(user_id=user.id)
            db.add(token_record)

        token_record.token_expiry = credentials.expiry
        token_record.scope = " ".join(credentials.scopes or [])

        db.flush()
        key_epoch = (user.settings.encryption_key_epoch if user.settings else 1) or 1
        # Access token encrypted at rest, same as the refresh token.
        token_record.access_token = encrypt_access_token(credentials.token, epoch=key_epoch)

        if credentials.refresh_token:
            token_record.encrypted_refresh_token = encrypt_token(credentials.refresh_token, epoch=key_epoch)

        # Log sign in
        log = AgentLog(
            user_id=user.id,
            stage="perception",
            level="info",
            message=f"User {email} signed in successfully via Google OAuth."
        )
        db.add(log)
        db.commit()

        # Set session & register tracked session record
        # Rotate session + CSRF on login (fixation defence)
        rotate_session_for_login(request)
        request.session["user_id"] = user.id
        request.session["user_email"] = user.email
        request.session["user_name"] = user.name
        register_user_session(db, user, request)
        record_security_event(db, user.id, "auth_login", "info", {"method": "google_oauth", "email": email}, request=request)

        return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)

    except Exception as e:
        print(f"[OAUTH CALLBACK ERROR] {e}")
        return RedirectResponse(f"/?error={quote(str(e))}")


@router.get("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    """Clears user session, revokes active session record, and logs out."""
    sid = request.session.get("sid")
    user_id = request.session.get("user_id")
    if sid:
        rec = db.query(UserSession).filter(UserSession.session_id == sid).first()
        if rec:
            rec.is_active = False
            db.commit()
    if user_id:
        record_security_event(db, user_id, "auth_logout", "info", {}, request=request)
    request.session.clear()
    return RedirectResponse("/", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/disconnect")
def disconnect_and_delete_data(
    request: Request,
    csrf_token: Optional[str] = Form(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """Revokes Google tokens, deletes user data and tokens, and clears session."""
    verify_csrf_token(request, csrf_token)
    user_email = user.email
    token_record = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()
    if token_record:
        # Attempt to revoke tokens at Google (decrypt first; send the token
        # in the POST body, never in the URL where it could be logged).
        epoch = (user.settings.encryption_key_epoch if user.settings else 1) or 1
        tokens_to_revoke = [
            decrypt_access_token(token_record.access_token, epoch=epoch),
            decrypt_token(token_record.encrypted_refresh_token, epoch=epoch)
            if token_record.encrypted_refresh_token else "",
        ]
        for plain_token in tokens_to_revoke:
            if not plain_token:
                continue
            try:
                httpx.post(
                    "https://oauth2.googleapis.com/revoke",
                    data={"token": plain_token},
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    timeout=5.0
                )
            except Exception:
                pass

    # Delete user from DB (cascades to all tokens, emails, events, settings)
    db.delete(user)
    db.commit()
    record_security_event(db, None, "account_disconnected_deleted", "warning", {"email": user_email}, request=request)
    request.session.clear()

    return RedirectResponse("/?info=Your%20data%20has%20been%20completely%20deleted", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/demo-login")
def demo_login(request: Request, db: Session = Depends(get_db)):
    """Launches a sandboxed Guest Preview workspace with realistic sample schedules.

    Guest preview is a shared workspace, so it is only available when the
    operator explicitly enables DEMO_MODE (local/viva demo). In production
    (DEMO_MODE=false, the default) this endpoint is disabled.
    """
    if not config.DEMO_MODE:
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            content={
                "detail": "Guest preview is disabled on this deployment. "
                          "Please sign in with Google or an email account. "
                          "(Operators: set DEMO_MODE=true only for local/demo use.)"
            },
        )
    demo_email = "preview@scheduleagent.app"
    user = db.query(User).filter(User.email == demo_email).first()
    if not user:
        user = User(
            email=demo_email,
            name="Guest Preview",
            avatar_url="https://ui-avatars.com/api/?name=Guest+Preview&background=2563eb&color=fff"
        )
        db.add(user)
        db.flush()
        settings = UserSettings(user_id=user.id, auto_add_enabled=False, auto_add_threshold=0.85)
        db.add(settings)
        db.commit()

    # Rotate session + CSRF on login (fixation defence)
    rotate_session_for_login(request)
    request.session["user_id"] = user.id
    request.session["user_email"] = user.email
    request.session["user_name"] = user.name
    register_user_session(db, user, request)
    record_security_event(db, user.id, "auth_login", "info", {"method": "guest_preview"}, request=request)

    return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/register")
def register_account(
    request: Request,
    name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: Optional[str] = Form(default=None),
    db: Session = Depends(get_db)
):
    """Creates a free personal ScheduleAgent account using Email & Password (zero Google Cloud whitelist required)."""
    import re
    verify_csrf_token(request, csrf_token)

    clean_email = (email or "").strip().lower()
    clean_name = (name or "").strip()[:120] or clean_email.split("@")[0]

    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", clean_email):
        return RedirectResponse("/?error=Please%20enter%20a%20valid%20email%20address.", status_code=status.HTTP_303_SEE_OTHER)

    if len(password or "") < 6:
        return RedirectResponse("/?error=Password%20must%20be%20at%20least%206%20characters.", status_code=status.HTTP_303_SEE_OTHER)

    existing = db.query(User).filter(User.email == clean_email).first()
    if existing:
        if existing.password_hash:
            return RedirectResponse("/?error=An%20account%20with%20this%20email%20already%20exists.%20Please%20sign%20in.", status_code=status.HTTP_303_SEE_OTHER)
        return RedirectResponse("/?error=This%20email%20uses%20Google%20Sign-In.%20Please%20click%20Sign%20in%20with%20Google.", status_code=status.HTTP_303_SEE_OTHER)

    avatar = f"https://ui-avatars.com/api/?name={quote(clean_name)}&background=2563eb&color=fff"
    user = User(
        email=clean_email,
        name=clean_name,
        avatar_url=avatar,
        password_hash=hash_password(password),
    )
    db.add(user)
    db.flush()

    settings = UserSettings(user_id=user.id)
    db.add(settings)
    db.add(AgentLog(
        user_id=user.id,
        stage="perception",
        level="info",
        message=f"Free personal account created for {clean_email}."
    ))
    db.commit()

    # Rotate session + CSRF on login (fixation defence)
    rotate_session_for_login(request)
    request.session["user_id"] = user.id
    request.session["user_email"] = user.email
    request.session["user_name"] = user.name
    register_user_session(db, user, request)
    record_security_event(db, user.id, "auth_register", "info", {"method": "email_password", "email": clean_email}, request=request)

    return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/password-login")
def password_login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: Optional[str] = Form(default=None),
    db: Session = Depends(get_db)
):
    """Authenticates a user with their free Email & Password account."""
    verify_csrf_token(request, csrf_token)

    clean_email = (email or "").strip().lower()
    user = db.query(User).filter(User.email == clean_email).first()
    if not user or not user.password_hash or not verify_password(password or "", user.password_hash):
        record_security_event(db, user.id if user else None, "auth_login_failed", "warning", {"email": clean_email[:80]}, request=request)
        return RedirectResponse("/?error=Invalid%20email%20or%20password.", status_code=status.HTTP_303_SEE_OTHER)

    # Rotate session + CSRF on login (fixation defence)
    rotate_session_for_login(request)
    request.session["user_id"] = user.id
    request.session["user_email"] = user.email
    request.session["user_name"] = user.name
    register_user_session(db, user, request)
    record_security_event(db, user.id, "auth_login", "info", {"method": "email_password", "email": clean_email}, request=request)

    return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)
