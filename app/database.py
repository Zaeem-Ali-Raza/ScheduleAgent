from sqlalchemy import create_engine, event, text, inspect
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
    """Safely adds newly introduced columns to existing SQLite or PostgreSQL tables if missing."""
    is_sqlite = "sqlite" in DATABASE_URL
    migrations = {
        "users": {
            "password_hash": "VARCHAR(255)",
            "google_id": "VARCHAR(255)",
            # Existing rows are grandfathered as verified (DEFAULT TRUE) so an
            # upgrade never locks current users out; new signups are created
            # with email_verified=False by the ORM model default.
            "email_verified": "BOOLEAN DEFAULT 1" if is_sqlite else "BOOLEAN DEFAULT TRUE",
            "email_verified_at": "TIMESTAMP",
        },
        "oauth_tokens": {
            "google_email": "VARCHAR(255)",
        },
        "settings": {
            "pin_hash": "VARCHAR(255)",
            "totp_secret_enc": "TEXT",
            "totp_enabled": "BOOLEAN DEFAULT 0" if is_sqlite else "BOOLEAN DEFAULT FALSE",
            "encrypt_pii_at_rest": "BOOLEAN DEFAULT 1" if is_sqlite else "BOOLEAN DEFAULT TRUE",
            "strict_prompt_guard": "BOOLEAN DEFAULT 1" if is_sqlite else "BOOLEAN DEFAULT TRUE",
            "session_timeout_minutes": "INTEGER DEFAULT 120",
            "encryption_key_epoch": "INTEGER DEFAULT 1",
        },
    }
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table_name, cols in migrations.items():
            if table_name not in existing_tables:
                continue
            existing_cols = {col["name"] for col in inspector.get_columns(table_name)}
            for col_name, col_def in cols.items():
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
