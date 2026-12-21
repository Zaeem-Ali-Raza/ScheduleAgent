import os
import hashlib
import base64
from pathlib import Path
from dotenv import load_dotenv

# Always load .env from project root
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

def _env_truthy(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("true", "1", "yes", "on")


def _is_localhost_url(url: str) -> bool:
    from urllib.parse import urlparse
    host = (urlparse(url or "").hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1")


# App core config
_FALLBACK_SECRET_KEY = "fallback_insecure_development_secret_key_change_me"
SECRET_KEY = os.getenv("SECRET_KEY", "").strip() or _FALLBACK_SECRET_KEY
SECRET_KEY_IS_FALLBACK = SECRET_KEY == _FALLBACK_SECRET_KEY
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
DEMO_MODE = _env_truthy("DEMO_MODE", default=False)


def _env_int(name: str, default: int) -> int:
    try:
        return int((os.getenv(name) or "").strip())
    except ValueError:
        return default


# --- Email verification / password reset -----------------------------------
# Enforcement is OFF by default so existing users are never locked out by an
# upgrade. Turn REQUIRE_EMAIL_VERIFICATION=true only after SMTP is configured
# and tested; Google OAuth users (verified email) always count as verified.
REQUIRE_EMAIL_VERIFICATION = _env_truthy("REQUIRE_EMAIL_VERIFICATION", default=False)
EMAIL_VERIFICATION_TOKEN_TTL_HOURS = max(1, _env_int("EMAIL_VERIFICATION_TOKEN_TTL_HOURS", 24))
PASSWORD_RESET_TOKEN_TTL_MINUTES = max(5, _env_int("PASSWORD_RESET_TOKEN_TTL_MINUTES", 60))

# SMTP for verification / password-reset mail. If SMTP_HOST is empty, mail is
# skipped (logged without content) and the app keeps working.
SMTP_HOST = (os.getenv("SMTP_HOST") or "").strip()
SMTP_PORT = _env_int("SMTP_PORT", 587)
SMTP_USER = (os.getenv("SMTP_USER") or "").strip()
SMTP_PASS = os.getenv("SMTP_PASS") or ""
SMTP_FROM = (os.getenv("SMTP_FROM") or "").strip()
SMTP_USE_TLS = _env_truthy("SMTP_USE_TLS", default=True)   # STARTTLS (port 587)
SMTP_USE_SSL = _env_truthy("SMTP_USE_SSL", default=False)  # implicit TLS (port 465)

# Absolute session lifetime: a login dies after this many days no matter how
# active it is (the idle timeout in user settings still applies on top).
# 0 disables the absolute cap (not recommended).
SESSION_ABSOLUTE_MAX_DAYS = _env_int("SESSION_ABSOLUTE_MAX_DAYS", 7)

# Per-account login lockout (on top of the per-IP rate limit): after this
# many consecutive wrong passwords for one email, password login for that
# email pauses, doubling each further failure up to the cap. Tracked by
# email hash for existing AND non-existing addresses alike, so the lockout
# response never reveals whether an account exists.
LOGIN_MAX_FAILED_ATTEMPTS = max(1, _env_int("LOGIN_MAX_FAILED_ATTEMPTS", 5))
LOGIN_LOCKOUT_MINUTES = max(1, _env_int("LOGIN_LOCKOUT_MINUTES", 15))
LOGIN_LOCKOUT_MAX_MINUTES = max(
    LOGIN_LOCKOUT_MINUTES, _env_int("LOGIN_LOCKOUT_MAX_MINUTES", 120))

# Production signals: a hosted platform env or a public https base URL.
# Localhost / DEMO_MODE runs keep working with the dev fallback (with a loud
# warning), but a real deployment must provide its own SECRET_KEY because
# session signing and token encryption are both derived from it.
IS_VERCEL = os.getenv("VERCEL") == "1" or bool(os.getenv("VERCEL_ENV"))
IS_RENDER = bool(
    os.getenv("RENDER")
    or os.getenv("RENDER_EXTERNAL_URL")
    or os.getenv("RENDER_SERVICE_ID")
)
_PUBLIC_BASE_URL_ENV = (os.getenv("PUBLIC_BASE_URL") or "").strip()
IS_PRODUCTION = bool(
    IS_VERCEL
    or IS_RENDER
    or os.getenv("RAILWAY_PUBLIC_DOMAIN")
    or (_PUBLIC_BASE_URL_ENV.startswith("https://") and not _is_localhost_url(_PUBLIC_BASE_URL_ENV))
)

if SECRET_KEY_IS_FALLBACK:
    if IS_PRODUCTION and not DEMO_MODE:
        raise RuntimeError(
            "SECRET_KEY environment variable is required in production "
            "(VERCEL/RENDER/https PUBLIC_BASE_URL detected) and must not use "
            "the built-in development fallback. Set a long random SECRET_KEY "
            "in your hosting provider's environment settings and redeploy."
        )
    print(
        "[CONFIG WARNING] SECRET_KEY is not set; using the insecure "
        "development fallback. This is only acceptable for local/demo use - "
        "set SECRET_KEY in .env (see .env.example) before deploying."
    )

# Session cookie Secure flag: explicit COOKIE_SECURE wins; otherwise secure
# on production/https deployments and off for plain-http localhost dev.
_cookie_secure_env = os.getenv("COOKIE_SECURE")
if _cookie_secure_env is not None and _cookie_secure_env.strip() != "":
    COOKIE_SECURE = _env_truthy("COOKIE_SECURE")
else:
    COOKIE_SECURE = bool(
        IS_PRODUCTION
        or (_PUBLIC_BASE_URL_ENV.startswith("https://") and not _is_localhost_url(_PUBLIC_BASE_URL_ENV))
    )

# Database & file storage
_RAW_DB_URL = (
    os.getenv("DATABASE_URL")
    or os.getenv("POSTGRES_URL")
    or os.getenv("POSTGRES_PRISMA_URL")
    or ""
).strip()
if _RAW_DB_URL.startswith("postgres://"):
    _RAW_DB_URL = _RAW_DB_URL.replace("postgres://", "postgresql+psycopg://", 1)
elif _RAW_DB_URL.startswith("postgresql://"):
    _RAW_DB_URL = _RAW_DB_URL.replace("postgresql://", "postgresql+psycopg://", 1)

DATABASE_URL = _RAW_DB_URL or (
    "sqlite:////tmp/assistant.db" if IS_VERCEL else f"sqlite:///{BASE_DIR / 'assistant.db'}"
)
UPLOAD_DIR = Path("/tmp/scheduleagent_uploads") if IS_VERCEL else (BASE_DIR / "uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

# Google OAuth Config (supports credentials.json file OR GOOGLE_CREDENTIALS_JSON env var for cloud hosts)
CREDENTIALS_FILE = BASE_DIR / "credentials.json"
GOOGLE_CREDENTIALS_JSON = os.getenv("GOOGLE_CREDENTIALS_JSON", "")
_VERCEL_HOST = os.getenv("VERCEL_PROJECT_PRODUCTION_URL") or os.getenv("VERCEL_URL") or ""
_DEFAULT_BASE_URL = (
    os.getenv("PUBLIC_BASE_URL")
    or os.getenv("RENDER_EXTERNAL_URL")
    or (f"https://{os.getenv('RAILWAY_PUBLIC_DOMAIN')}" if os.getenv("RAILWAY_PUBLIC_DOMAIN") else "")
    or (f"https://{os.getenv('SPACE_HOST')}" if os.getenv("SPACE_HOST") else "")
    or (f"https://{_VERCEL_HOST}" if _VERCEL_HOST else "")
    or "http://localhost:8000"
).rstrip("/")
PUBLIC_BASE_URL = _DEFAULT_BASE_URL
OAUTH_REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", f"{_DEFAULT_BASE_URL}/auth/callback")


def is_local_dev() -> bool:
    """True when the public/OAuth URLs point at localhost (dev only)."""
    return _is_localhost_url(PUBLIC_BASE_URL) or _is_localhost_url(OAUTH_REDIRECT_URI)


def database_kind() -> str:
    """Configured database type for health reporting - never the URL itself."""
    url = (DATABASE_URL or "").lower()
    if url.startswith("sqlite"):
        return "sqlite"
    if url.startswith("postgres"):
        return "postgres"
    return "other"
# Minimal scopes: readonly for Gmail, events for Calendar
GOOGLE_SCOPES = [
    "openid",
    "https://www.googleapis.com/auth/userinfo.email",
    "https://www.googleapis.com/auth/userinfo.profile",
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/calendar.events",
]

# Tesseract OCR executable path (Windows default or Linux PATH)
import shutil
TESSERACT_PATH = (os.getenv("TESSERACT_PATH") or "").strip() or (
    r"C:\Program Files\Tesseract-OCR\tesseract.exe" if os.name == "nt" else (shutil.which("tesseract") or "/usr/bin/tesseract")
)

# Web Push VAPID Config (supports file path OR VAPID_PRIVATE_KEY_PEM env var for cloud hosts)
VAPID_PUBLIC_KEY = os.getenv("VAPID_PUBLIC_KEY", "")
VAPID_PRIVATE_KEY_PATH = os.getenv("VAPID_PRIVATE_KEY_PATH", str(BASE_DIR / "vapid_private.pem"))
VAPID_PRIVATE_KEY_PEM = os.getenv("VAPID_PRIVATE_KEY_PEM", "")
VAPID_CLAIMS_EMAIL = os.getenv("VAPID_CLAIMS_EMAIL", "admin@assistant.local")


def load_google_client_config() -> dict:
    """Loads OAuth client config from GOOGLE_CREDENTIALS_JSON env var or credentials.json."""
    import json
    if GOOGLE_CREDENTIALS_JSON:
        return json.loads(GOOGLE_CREDENTIALS_JSON)
    if CREDENTIALS_FILE.exists():
        with open(CREDENTIALS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}

# Encryption helper for refresh tokens & PII: derive Fernet key from SECRET_KEY (+ optional rotation epoch)
def get_fernet_cipher(epoch: int = 1):
    from cryptography.fernet import Fernet
    material = SECRET_KEY if epoch <= 1 else f"{SECRET_KEY}:epoch:{epoch}"
    derived_key = base64.urlsafe_b64encode(hashlib.sha256(material.encode("utf-8")).digest())
    return Fernet(derived_key)

def encrypt_token(plain_token: str, epoch: int = 1) -> str:
    if not plain_token:
        return ""
    cipher = get_fernet_cipher(epoch=epoch)
    return cipher.encrypt(plain_token.encode("utf-8")).decode("utf-8")

def decrypt_token(encrypted_token: str, epoch: int = 1) -> str:
    if not encrypted_token:
        return ""
    cipher = get_fernet_cipher(epoch=epoch)
    try:
        return cipher.decrypt(encrypted_token.encode("utf-8")).decode("utf-8")
    except Exception:
        # Try fallback epochs in case key was recently rotated
        for fallback_epoch in range(max(1, epoch - 2), epoch + 2):
            if fallback_epoch == epoch:
                continue
            try:
                return get_fernet_cipher(epoch=fallback_epoch).decrypt(encrypted_token.encode("utf-8")).decode("utf-8")
            except Exception:
                continue
        return ""

def encrypt_pii(plain_text: str, epoch: int = 1) -> str:
    """Encrypts sensitive text at rest with an explicit enc:v<epoch>: envelope."""
    if not plain_text:
        return plain_text
    if plain_text.startswith("enc:v"):
        return plain_text
    token = encrypt_token(plain_text, epoch=epoch)
    return f"enc:v{epoch}:{token}"

def decrypt_pii(stored_text: str, epoch: int = 1) -> str:
    """Decrypts enc:v<epoch>: text; safely passes through legacy unencrypted strings."""
    if not stored_text:
        return stored_text
    if not stored_text.startswith("enc:v"):
        return stored_text
    try:
        # stored_text format: enc:v{epoch}:{ciphertext}
        parts = stored_text.split(":", 2)
        ver_str = parts[1].lstrip("v")
        target_epoch = int(ver_str) if ver_str.isdigit() else epoch
        decrypted = decrypt_token(parts[2], epoch=target_epoch)
        return decrypted if decrypted != "" else stored_text
    except Exception:
        return stored_text


def encrypt_access_token(plain_token: str, epoch: int = 1) -> str:
    """Encrypt a Google access token for storage in OAuthToken.access_token.

    The column name is unchanged; the stored value carries the same
    enc:v<epoch>: envelope used for PII so legacy plaintext rows can be
    told apart from encrypted ones on read.
    """
    if not plain_token:
        return plain_token or ""
    return encrypt_pii(plain_token, epoch=epoch)


def decrypt_access_token(stored_token: str, epoch: int = 1) -> str:
    """Decrypt a stored access token; legacy plaintext passes through."""
    if not stored_token:
        return ""
    if stored_token.startswith("enc:v"):
        return decrypt_pii(stored_token, epoch=epoch)
    return stored_token
