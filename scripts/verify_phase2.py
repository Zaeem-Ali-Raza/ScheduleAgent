import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.database import SessionLocal, Base, engine
from app.models import User, UserSettings
from agent.perception import PerceptionStage, extract_text_from_file

def verify_perception():
    print("Testing Phase 2 Perception & OCR...")
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        # 1. Test PyMuPDF PDF extraction
        pdf_path = Path("samples/midterm_datesheet_fall2026.pdf")
        assert pdf_path.exists(), "Sample PDF not found!"
        pdf_text = extract_text_from_file(str(pdf_path), "application/pdf")
        print(f"\n[OK] PDF Text Extracted ({len(pdf_text)} chars):")
        print("--- Preview ---")
        print("\n".join(pdf_text.splitlines()[:8]))
        assert "MIDTERM EXAMINATION DATESHEET" in pdf_text
        assert "CSC262" in pdf_text

        # 2. Test Tesseract OCR on image
        img_path = Path("samples/weekly_lab_timetable.png")
        assert img_path.exists(), "Sample Image not found!"
        ocr_text = extract_text_from_file(str(img_path), "image/png")
        print(f"\n[OK] Image OCR Extracted ({len(ocr_text)} chars):")
        print("--- Preview ---")
        print("\n".join(ocr_text.splitlines()[:6]))
        assert "CSC262" in ocr_text or "TIME-TABLE" in ocr_text or "LAB" in ocr_text

        # 3. Test PerceptionStage fetching demo messages
        user = db.query(User).filter(User.email == "demo.test@example.com").first()
        if not user:
            user = User(email="demo.test@example.com", name="Perception Tester")
            db.add(user)
            db.commit()
            db.refresh(user)

        stage = PerceptionStage(user, db)
        perceptions = stage.fetch_demo_messages()
        print(f"\n[OK] Perceived {len(perceptions)} emails from catalog:")
        for p in perceptions:
            att_count = len(p.attachments)
            print(f"  • [{p.message_id}] '{p.subject}' | S: {p.sender} | Attachments: {att_count}")
            for a in p.attachments:
                print(f"     -> Attachment '{a.filename}' ({a.file_size} bytes) text len: {len(a.extracted_text)}")

        assert len(perceptions) >= 7, "Expected at least 7 demo perceptions!"
        print("\n[SUCCESS] Phase 2 Perception, Attachments & OCR verified completely!")

    finally:
        db.close()

if __name__ == "__main__":
    verify_perception()
