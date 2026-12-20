import os
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.database import engine, SessionLocal, Base
from app.models import *
from app.config import encrypt_token, decrypt_token

def test_db_and_encryption():
    print("Testing DB and encryption...")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        # Test encryption
        raw_secret = "sample_refresh_token_12345_secure"
        enc = encrypt_token(raw_secret)
        dec = decrypt_token(enc)
        assert raw_secret == dec, "Encryption/Decryption mismatch!"
        print("[OK] Fernet Token Encryption & Decryption verified.")

        # Test user insertion and settings relation
        test_email = "verify.user@example.com"
        existing = db.query(User).filter(User.email == test_email).first()
        if existing:
            db.delete(existing)
            db.commit()

        user = User(email=test_email, name="Verify User")
        db.add(user)
        db.commit()
        db.refresh(user)

        settings = UserSettings(user_id=user.id, auto_add_threshold=0.90)
        token = OAuthToken(user_id=user.id, encrypted_refresh_token=enc)
        db.add(settings)
        db.add(token)
        db.commit()

        # Query back
        queried = db.query(User).filter(User.email == test_email).first()
        assert queried is not None
        assert queried.settings.auto_add_threshold == 0.90
        assert decrypt_token(queried.token.encrypted_refresh_token) == raw_secret
        print("[OK] User, Settings, and OAuthToken DB operations verified.")

        # Clean up test user
        db.delete(queried)
        db.commit()
        print("[OK] Database cleanup verified.")
        print("[SUCCESS] Phase 1 Core Backend verification passed!")

    finally:
        db.close()

if __name__ == "__main__":
    test_db_and_encryption()
