import os
import hashlib
import base64
from pathlib import Path
from dotenv import load_dotenv

# Always load .env from project root
BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

# App core config
SECRET_KEY = os.getenv("SECRET_KEY", "fallback_insecure_development_secret_key_change_me")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
DEMO_MODE = os.getenv("DEMO_MODE", "false").lower() in ("true", "1", "yes")

# Database & file storage
IS_VERCEL = os.getenv("VERCEL") == "1" or bool(os.getenv("VERCEL_ENV"))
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
OAUTH_REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", f"{_DEFAULT_BASE_URL}/auth/callback")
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
TESSERACT_PATH = os.getenv(
    "TESSERACT_PATH",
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
