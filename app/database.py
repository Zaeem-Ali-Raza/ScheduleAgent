from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import declarative_base, sessionmaker
from app.config import DATABASE_URL

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False} if "sqlite" in DATABASE_URL else {},
    pool_pre_ping=True,
    echo=False
)

# Enable foreign key support and WAL mode in SQLite
if "sqlite" in DATABASE_URL:
    @event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


def ensure_sqlite_migrations():
    """Safely adds new security columns to existing SQLite tables if missing."""
    if "sqlite" not in DATABASE_URL:
        return
    new_settings_cols = {
        "pin_hash": "VARCHAR(255)",
        "totp_secret_enc": "TEXT",
        "totp_enabled": "BOOLEAN DEFAULT 0",
        "encrypt_pii_at_rest": "BOOLEAN DEFAULT 1",
        "strict_prompt_guard": "BOOLEAN DEFAULT 1",
        "session_timeout_minutes": "INTEGER DEFAULT 120",
        "encryption_key_epoch": "INTEGER DEFAULT 1",
    }
    with engine.begin() as conn:
        rows = conn.execute(text("PRAGMA table_info(settings)")).fetchall()
        if not rows:
            return
        existing = {row[1] for row in rows}
        for col_name, col_def in new_settings_cols.items():
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE settings ADD COLUMN {col_name} {col_def}"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
