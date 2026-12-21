from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse, FileResponse
from starlette.middleware.sessions import SessionMiddleware

from app import config
from app.config import SECRET_KEY, BASE_DIR, COOKIE_SECURE, database_kind
from app.database import engine, Base, ensure_sqlite_migrations
from app.security import rate_limiter, extract_client_ip, get_or_create_csrf_token
from app.auth_router import router as auth_router
from app.api_router import router as api_router
from app.page_router import router as page_router
from app.scheduler import start_scheduler, shutdown_scheduler

# Initialize database schema and run safe column migrations
Base.metadata.create_all(bind=engine)
ensure_sqlite_migrations()

def _tesseract_available() -> bool:
    """OCR availability for /health + startup warning (never raises)."""
    try:
        from agent.perception import tesseract_available
        return bool(tesseract_available())
    except Exception:
        import shutil
        from app.config import TESSERACT_PATH
        return bool(shutil.which("tesseract") or (TESSERACT_PATH and Path(TESSERACT_PATH).exists()))


@asynccontextmanager
async def lifespan(app: FastAPI):
    import os
    print("[SERVER STARTUP] ScheduleAgent initializing...")
    if not _tesseract_available():
        print(
            "[OCR WARNING] Tesseract binary not found - photo/screenshot and "
            "scanned-PDF OCR will be unavailable. Install tesseract-ocr or "
            "set TESSERACT_PATH (see .env.example)."
        )
    if config.SECRET_KEY_IS_FALLBACK:
        print("[CONFIG WARNING] Running with the development SECRET_KEY fallback (local/demo only).")
    if os.getenv("VERCEL") != "1":
        try:
            start_scheduler(default_interval_minutes=10)
        except Exception as e:
            print(f"[SCHEDULER NOTICE] {e}")
    yield
    print("[SERVER SHUTDOWN] ScheduleAgent cleaning up...")
    if os.getenv("VERCEL") != "1":
        try:
            shutdown_scheduler()
        except Exception:
            pass

app = FastAPI(
    title="ScheduleAgent — AI Email-to-Calendar Assistant",
    description="Automated Email-to-Calendar Schedule Assistant with AI Extraction, CSP Conflict Resolution, and Zero-Trust Security Controls",
    version="2.0.0",
    lifespan=lifespan
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    path = request.url.path

    # Keep browser sessions & service workers on canonical localhost instead of 127.0.0.1
    host = request.headers.get("host", "")
    if request.method == "GET" and host.startswith("127.0.0.1:") and not path.startswith("/health"):
        canonical_url = str(request.url).replace("://127.0.0.1:", "://localhost:", 1)
        return RedirectResponse(canonical_url, status_code=307)

    # 1. Sliding-window rate limiting on sensitive endpoints
    rate_limit_rules = [
        ("/auth/", 30, 60),
        ("/api/scan", 15, 60),
        ("/api/upload-test", 20, 60),
        ("/api/security/", 30, 60),
    ]
    ip = extract_client_ip(request)
    for prefix, max_req, window_sec in rate_limit_rules:
        if path.startswith(prefix):
            allowed, retry_after = rate_limiter.check(f"{ip}:{prefix}", max_req, window_sec)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={"detail": f"Rate limit exceeded. Retry in {retry_after}s."},
                    headers={"Retry-After": str(retry_after)},
                )
            break

    response = await call_next(request)

    # 2. Harden HTTP security response headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    # NOTE: 'unsafe-inline' stays for now - templates still use inline
    # <script> blocks, ~70 inline event handlers (onclick=...) and inline
    # style attributes, all of which a strict script-src/style-src would
    # break. Removing it needs a template refactor (external JS + addEventListener
    # + nonces). The directives below are safe additions that need no refactor:
    # no plugins/objects, no <base> hijack, forms only post to ourselves.
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com data:; "
        # Images: own assets + data URIs + the two avatar hosts the app
        # actually uses (ui-avatars.com for password accounts, Google
        # profile photos for OAuth accounts) - not all of https:.
        "img-src 'self' data: https://ui-avatars.com https://*.googleusercontent.com; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none';"
    )
    return response


# Cookie Session middleware for authentication (added after HTTP middleware so Session runs first)
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    session_cookie="assistant_session",
    # Cookie lifetime follows the absolute session cap (server-side enforced
    # in validate_active_session); 0/disabled falls back to 7 days.
    max_age=86400 * (config.SESSION_ABSOLUTE_MAX_DAYS if config.SESSION_ABSOLUTE_MAX_DAYS > 0 else 7),
    same_site="lax",
    https_only=COOKIE_SECURE  # COOKIE_SECURE env; defaults on for production/https, off for localhost
)

# Mount static files and templates
STATIC_DIR = BASE_DIR / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
TEMPLATES_DIR = BASE_DIR / "templates"
TEMPLATES_DIR.mkdir(parents=True, exist_ok=True)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Include routers
app.include_router(auth_router)
app.include_router(api_router)
app.include_router(page_router)

@app.get("/", response_class=HTMLResponse)
async def landing(request: Request):
    """Landing and login page."""
    user_id = request.session.get("user_id")
    if user_id:
        return RedirectResponse("/dashboard")
    
    error = request.query_params.get("error")
    info = request.query_params.get("info")
    return templates.TemplateResponse(
        request=request,
        name="login.html",
        context={
            "error": error,
            "info": info,
            "demo_mode": config.DEMO_MODE,
            "csrf_token": get_or_create_csrf_token(request),
        }
    )

# Serve Service Worker from root so its scope covers all routes ('/')
@app.get("/service-worker.js", include_in_schema=False)
def service_worker():
    return FileResponse(
        path=str(STATIC_DIR / "service-worker.js"),
        media_type="application/javascript",
        headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"},
    )


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(path=str(STATIC_DIR / "icons" / "icon-192.png"), media_type="image/png")


# Health check
@app.get("/health")
def health():
    db_kind = database_kind()
    return {
        "status": "ok",
        "demo_mode": config.DEMO_MODE,
        "tesseract_available": _tesseract_available(),
        # Configured database type only - never the URL/credentials.
        "database": db_kind,
        "database_type": db_kind,
    }
