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
    rate_limiter, extract_client_ip, revoke_all_user_sessions,
    send_verification_email, send_password_reset_email,
    peek_auth_token, consume_auth_token,
    login_lockout_remaining_seconds, record_failed_login, reset_login_lockout,
    TOKEN_PURPOSE_EMAIL_VERIFY, TOKEN_PURPOSE_PASSWORD_RESET,
)

router = APIRouter(prefix="/auth", tags=["auth"])

# Fallback store keyed by OAuth state in case cookies differ between 127.0.0.1 and localhost.
# NOTE: this dict is per-process only. On serverless (Vercel) the callback
# usually lands on a DIFFERENT instance than /auth/login, so the verifier
# must primarily travel in the (signed) session cookie, Fernet-encrypted so
# it is not readable there. The dict remains a same-instance fallback.
_PENDING_CODE_VERIFIERS: dict[str, str] = {}


def _stash_code_verifier(request: Request, state: str, verifier: str) -> None:
    import json
    request.session["oauth_code_verifier_enc"] = encrypt_token(
        json.dumps({"s": state, "v": verifier})
    )
    if len(_PENDING_CODE_VERIFIERS) >= 100:
        _PENDING_CODE_VERIFIERS.clear()
    _PENDING_CODE_VERIFIERS[state] = verifier


def _pop_code_verifier(request: Request, state: Optional[str]) -> Optional[str]:
    import json
    enc = request.session.pop("oauth_code_verifier_enc", None)
    request.session.pop("oauth_code_verifier", None)  # legacy cookie cleanup
    if enc:
        try:
            data = json.loads(decrypt_token(enc) or "{}")
        except Exception:
            data = {}
        if data.get("v") and data.get("s") == state:
            _PENDING_CODE_VERIFIERS.pop(state, None)
            return data["v"]
    return _PENDING_CODE_VERIFIERS.pop(state, None) if state else None


def _google_email_is_verified(user_info: dict) -> bool:
    for key in ("verified_email", "email_verified"):
        value = user_info.get(key)
        if value is True or (isinstance(value, str) and value.lower() == "true"):
            return True
    return False


def resolve_google_signin_user(db: Session, user_info: dict, request: Optional[Request] = None):
    """Map a Google profile to a local account, linking when safe.

    Returns (user, action) where action is 'created', 'existing', 'linked',
    'unverified_email' or 'missing_email' (user is None for the last two).

    Account-linking rule (pre-hijack defence): a Google sign-in whose
    *verified* email matches an existing email/password account is attached
    to that account (google_id + verified flag) instead of creating a
    duplicate. An *unverified* Google email is never linked and never signs
    in, because whoever controls that unverified address could otherwise
    take over / pre-create someone else's account.
    """
    email = (user_info.get("email") or "").strip().lower()
    if not email:
        return None, "missing_email"
    google_id = str(user_info.get("id") or user_info.get("sub") or "") or None
    name = user_info.get("name") or email.split("@")[0]
    picture = user_info.get("picture")

    if not _google_email_is_verified(user_info):
        existing = db.query(User).filter(User.email == email).first()
        record_security_event(
            db, existing.id if existing else None,
            "oauth_unverified_email_rejected", "warning",
            {"email": email}, request=request,
        )
        return None, "unverified_email"

    user = None
    if google_id:
        user = db.query(User).filter(User.google_id == google_id).first()
    if user is not None:
        action = "existing"
    else:
        user = db.query(User).filter(User.email == email).first()
        if user is not None:
            action = "linked" if user.password_hash else "existing"
        else:
            user = User(email=email, name=name, avatar_url=picture)
            db.add(user)
            db.flush()
            db.add(UserSettings(user_id=user.id))
            action = "created"

    if google_id:
        user.google_id = google_id
    # A verified Google email counts as a verified account email.
    if not user.email_verified:
        user.email_verified = True
        user.email_verified_at = datetime.utcnow()
    if picture:
        user.avatar_url = picture
    if action == "created" or not user.name:
        user.name = name
    # Query directly (after flush; sessions run with autoflush off): a
    # just-added settings row is not yet visible on the relationship.
    db.flush()
    if db.query(UserSettings).filter(UserSettings.user_id == user.id).first() is None:
        db.add(UserSettings(user_id=user.id))
    db.flush()

    if action == "linked":
        record_security_event(
            db, user.id, "oauth_account_linked", "info",
            {"method": "google_oauth", "email": email,
             "linked_to_password_account": True},
            request=request,
        )
    return user, action


@router.get("/login")
def login(request: Request):
    """Initiates Google OAuth 2.0 Web Flow requesting offline access."""
    try:
        flow = get_oauth_flow()
        auth_kwargs = dict(
            access_type="offline",
            include_granted_scopes="true",
            # select_account: always let the user pick WHICH Google account
            # connects, so Gmail/Calendar match the app account.
            prompt="consent select_account",
        )
        hint = (request.session.get("user_email") or "").strip()
        if hint:
            auth_kwargs["login_hint"] = hint
        authorization_url, state = flow.authorization_url(**auth_kwargs)
        request.session["oauth_state"] = state
        if flow.code_verifier:
            # PKCE verifier is a secret: store it Fernet-encrypted inside
            # the signed session cookie (survives serverless instance
            # changes; not readable in the cookie), bound to this state.
            _stash_code_verifier(request, state, flow.code_verifier)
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
    # Verifier: encrypted in the session cookie (serverless-safe), with the
    # in-memory dict as a same-instance fallback (see /auth/login).
    code_verifier = _pop_code_verifier(request, state)

    # Enforce OAuth state CSRF validation against session or pending server state store
    if not state or (session_state and state != session_state) or (not session_state and not code_verifier):
        record_security_event(db, None, "oauth_state_mismatch", "high", {"state": str(state)[:32]}, request=request)
        return RedirectResponse("/?error=OAuth%20security%20state%20mismatch.%20Please%20try%20signing%20in%20again.")

    if not code_verifier:
        # PKCE challenge was sent to Google, so token exchange cannot
        # succeed without the verifier. Fail with a clear retry message
        # instead of Google's raw "(invalid_grant) Missing code verifier".
        record_security_event(db, None, "oauth_missing_code_verifier", "warning", {"state": str(state)[:32]}, request=request)
        msg = "Your Google sign-in session expired. Please click 'Sign in with Google' and try again."
        return RedirectResponse(f"/?error={quote(msg)}")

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
        email = (user_info.get("email") or "").strip().lower()

        # Find, create, or safely link the local account (see helper).
        user, link_action = resolve_google_signin_user(db, user_info, request=request)
        if user is None:
            if link_action == "unverified_email":
                msg = ("Google could not verify this email address, so sign-in was "
                       "refused for your security. Verify the email with Google, "
                       "or sign in with your email & password.")
            else:
                msg = "Google did not return an email address for this account."
            return RedirectResponse(f"/?error={quote(msg)}")

        # Save or update OAuth tokens
        token_record = db.query(OAuthToken).filter(OAuthToken.user_id == user.id).first()
        if not token_record:
            token_record = OAuthToken(user_id=user.id)
            db.add(token_record)

        token_record.token_expiry = credentials.expiry
        token_record.scope = " ".join(credentials.scopes or [])
        token_record.google_email = email or None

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
        record_security_event(db, user.id, "auth_login", "info", {"method": "google_oauth", "email": email, "account_action": link_action}, request=request)

        return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)

    except Exception as e:
        print(f"[OAUTH CALLBACK ERROR] {e}")
        if "invalid_grant" in str(e) or "code verifier" in str(e).lower():
            msg = "Your Google sign-in session expired. Please click 'Sign in with Google' and try again."
            return RedirectResponse(f"/?error={quote(msg)}")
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
        email_verified=False,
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

    # Verification email (best effort; skipped silently if SMTP is unset).
    verification_sent = False
    try:
        verification_sent = send_verification_email(db, user)
    except Exception:
        verification_sent = False
    record_security_event(
        db, user.id, "auth_register", "info",
        {"method": "email_password", "email": clean_email,
         "verification_email_sent": verification_sent},
        request=request,
    )

    if config.REQUIRE_EMAIL_VERIFICATION:
        # Enforcement on: no session until the emailed link is opened.
        msg = ("Account created. Please open the verification link sent to "
               "your email, then sign in.")
        return RedirectResponse(f"/?info={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)

    # Default (enforcement off): existing behaviour, straight to dashboard.
    rotate_session_for_login(request)
    request.session["user_id"] = user.id
    request.session["user_email"] = user.email
    request.session["user_name"] = user.name
    register_user_session(db, user, request)
    record_security_event(
        db, user.id, "auth_login", "info",
        {"method": "email_password_register", "email": clean_email},
        request=request,
    )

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
    # Per-account lockout first: even the correct password is refused while
    # locked. Tracked for unknown addresses too, and the message never says
    # whether the account exists (enumeration-safe).
    retry_after = login_lockout_remaining_seconds(db, clean_email)
    if retry_after:
        minutes = max(1, (retry_after + 59) // 60)
        record_security_event(db, None, "auth_login_locked", "warning",
                              {"email": clean_email[:80], "retry_after_seconds": retry_after},
                              request=request)
        msg = (f"Too many failed sign-in attempts. Please try again in "
               f"about {minutes} minute{'s' if minutes != 1 else ''}, or use "
               f"'Forgot password?' to reset your password.")
        return RedirectResponse(f"/?error={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)

    user = db.query(User).filter(User.email == clean_email).first()
    if not user or not user.password_hash or not verify_password(password or "", user.password_hash):
        locked, lock_seconds = record_failed_login(db, clean_email)
        db.commit()
        record_security_event(db, user.id if user else None, "auth_login_failed", "warning", {"email": clean_email[:80]}, request=request)
        if locked:
            record_security_event(db, user.id if user else None, "auth_account_locked", "warning",
                                  {"email": clean_email[:80], "lock_seconds": lock_seconds},
                                  request=request)
        # Same response whether the email exists or not, locked or not:
        # the lock only becomes visible on the NEXT attempt, identically
        # for real and unknown addresses.
        return RedirectResponse("/?error=Invalid%20email%20or%20password.", status_code=status.HTTP_303_SEE_OTHER)

    # Correct password: clear the failure counter before anything else.
    reset_login_lockout(db, clean_email)
    db.commit()

    if config.REQUIRE_EMAIL_VERIFICATION and not user.email_verified and not user.google_id:
        # Google-linked accounts count as verified; password-only accounts
        # must open the verification link first (resend form is on login).
        record_security_event(db, user.id, "auth_login_blocked_unverified", "warning", {"email": clean_email}, request=request)
        msg = ("Please verify your email first. Use 'Resend verification "
               "email' below if the link has expired.")
        return RedirectResponse(f"/?error={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)

    # Rotate session + CSRF on login (fixation defence)
    rotate_session_for_login(request)
    request.session["user_id"] = user.id
    request.session["user_email"] = user.email
    request.session["user_name"] = user.name
    register_user_session(db, user, request)
    record_security_event(db, user.id, "auth_login", "info", {"method": "email_password", "email": clean_email}, request=request)

    return RedirectResponse("/dashboard", status_code=status.HTTP_303_SEE_OTHER)


# =============================================================================
# Email verification & password reset
# =============================================================================

def _account_mail_rate_limited(request: Request, action: str, email: str) -> bool:
    """Max 3 verification/reset emails per hour per (IP, email)."""
    key = f"{action}:{extract_client_ip(request)}:{email}"
    allowed, _retry = rate_limiter.check(key, 3, 3600)
    return not allowed


@router.get("/verify-email")
def verify_email(request: Request, token: str = "", db: Session = Depends(get_db)):
    """Consume an email-verification link (single-use, expiring)."""
    user = consume_auth_token(db, token, TOKEN_PURPOSE_EMAIL_VERIFY)
    if not user:
        msg = ("This verification link is invalid or has expired. "
               "Use 'Resend verification email' to get a new one.")
        return RedirectResponse(f"/?error={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)
    if not user.email_verified:
        user.email_verified = True
        user.email_verified_at = datetime.utcnow()
        db.commit()
    record_security_event(db, user.id, "email_verified", "info", {"email": user.email}, request=request)
    msg = "Email verified. You can now sign in."
    return RedirectResponse(f"/?info={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/resend-verification")
def resend_verification(
    request: Request,
    email: str = Form(...),
    csrf_token: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
):
    """Resend the verification email. Enumeration-safe: same response always."""
    verify_csrf_token(request, csrf_token)
    clean_email = (email or "").strip().lower()
    if not _account_mail_rate_limited(request, "resend_verification", clean_email):
        user = db.query(User).filter(User.email == clean_email).first()
        if user and not user.email_verified:
            try:
                send_verification_email(db, user)
            except Exception:
                pass
            record_security_event(db, user.id, "email_verification_resent", "info", {"email": clean_email}, request=request)
    msg = "If that account needs verification, a new link has been sent to its email."
    return RedirectResponse(f"/?info={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/forgot-password")
def forgot_password(
    request: Request,
    email: str = Form(...),
    csrf_token: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
):
    """Request a password-reset email. Enumeration-safe: same response always."""
    verify_csrf_token(request, csrf_token)
    clean_email = (email or "").strip().lower()
    if not _account_mail_rate_limited(request, "forgot_password", clean_email):
        user = db.query(User).filter(User.email == clean_email).first()
        if user and user.password_hash:
            try:
                send_password_reset_email(db, user)
            except Exception:
                pass
            record_security_event(db, user.id, "password_reset_requested", "info", {"email": clean_email}, request=request)
    msg = "If an account exists for that email, a password reset link has been sent."
    return RedirectResponse(f"/?info={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)


def _reset_templates():
    from fastapi.templating import Jinja2Templates
    from app.config import BASE_DIR
    return Jinja2Templates(directory=str(BASE_DIR / "templates"))


@router.get("/reset-password")
def reset_password_page(request: Request, token: str = "", db: Session = Depends(get_db)):
    """Show the choose-a-new-password form for a valid reset link."""
    from app.security import get_or_create_csrf_token
    valid = peek_auth_token(db, token, TOKEN_PURPOSE_PASSWORD_RESET) is not None
    return _reset_templates().TemplateResponse(
        request=request,
        name="reset_password.html",
        context={
            "token": token if valid else "",
            "valid": valid,
            "csrf_token": get_or_create_csrf_token(request),
            "error": None if valid else "This reset link is invalid or has expired. Request a new one from the sign-in page.",
        },
    )


@router.post("/reset-password")
def reset_password(
    request: Request,
    token: str = Form(...),
    password: str = Form(...),
    csrf_token: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
):
    """Consume the reset token, set the new password, revoke all sessions."""
    verify_csrf_token(request, csrf_token)
    if len(password or "") < 6:
        msg = "Password must be at least 6 characters."
        return RedirectResponse(
            f"/auth/reset-password?token={quote(token)}&error={quote(msg)}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    user = consume_auth_token(db, token, TOKEN_PURPOSE_PASSWORD_RESET)
    if not user:
        msg = "This reset link is invalid or has expired. Request a new one."
        return RedirectResponse(f"/?error={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)
    user.password_hash = hash_password(password)
    # A proven mailbox owner should not stay locked out by an attacker's
    # failed attempts.
    reset_login_lockout(db, user.email)
    db.commit()
    revoked = revoke_all_user_sessions(db, user.id)
    record_security_event(
        db, user.id, "password_reset_completed", "warning",
        {"email": user.email, "sessions_revoked": revoked}, request=request,
    )
    request.session.clear()
    msg = "Password updated. Please sign in with your new password."
    return RedirectResponse(f"/?info={quote(msg)}", status_code=status.HTTP_303_SEE_OTHER)
