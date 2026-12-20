import os
import re
import html
import base64
from pathlib import Path
from typing import List, Optional, Dict, Any
from dataclasses import dataclass, field
from datetime import datetime
from sqlalchemy.orm import Session
from PIL import Image
import pytesseract
import pymupdf
from googleapiclient.discovery import build

from app.config import TESSERACT_PATH, UPLOAD_DIR, BASE_DIR
from app.auth import get_google_credentials
from app.models import User, ProcessedEmail, Attachment, AgentLog
from app.security import sanitize_html_strict, validate_uploaded_file, record_security_incident

# Configure Tesseract path
if os.path.exists(TESSERACT_PATH):
    pytesseract.pytesseract.tesseract_cmd = TESSERACT_PATH


@dataclass
class PerceivedAttachment:
    filename: str
    file_path: str
    content_type: str
    file_size: int
    extracted_text: str = ""


@dataclass
class PerceivedEmail:
    message_id: str
    thread_id: str
    subject: str
    sender: str
    date: str
    snippet: str
    body_text: str
    attachments: List[PerceivedAttachment] = field(default_factory=list)
    raw_html: str = ""


def clean_html_to_text(raw_html: str) -> str:
    """Sanitizes XSS/tracking payloads and converts HTML email body into clean plain text."""
    if not raw_html:
        return ""
    # Strict XSS & tracking-pixel sanitization
    text = sanitize_html_strict(raw_html)
    # Remove any remaining style/script blocks
    text = re.sub(r'<(script|style)[^>]*>[\s\S]*?</\1>', '', text, flags=re.IGNORECASE)
    # Replace block tags with newlines
    text = re.sub(r'<(p|div|br|tr|h[1-6]|li)[^>]*>', '\n', text, flags=re.IGNORECASE)
    # Strip remaining HTML tags
    text = re.sub(r'<[^>]+>', ' ', text)
    # Unescape HTML entities (&nbsp;, &amp;, etc.)
    text = html.unescape(text)
    # Normalize excessive whitespace
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return '\n'.join(lines)


def extract_text_from_file(file_path: str, content_type: str = "") -> str:
    """
    Extracts text from a document.
    - Text PDFs: PyMuPDF page.get_text()
    - Scanned PDFs: renders page pixmap and runs Tesseract OCR
    - Images (PNG, JPG, JPEG): Tesseract OCR
    """
    path = Path(file_path)
    if not path.exists():
        return ""

    suffix = path.suffix.lower()
    extracted_parts = []

    # 1. PDF Documents
    if suffix == ".pdf" or "pdf" in content_type.lower():
        try:
            doc = pymupdf.open(str(path))
            full_text = ""
            for page in doc:
                page_text = page.get_text() or ""
                full_text += page_text + "\n"

            # Check if text is sufficient or if it's a scanned PDF
            if len(full_text.strip()) > 40:
                doc.close()
                return full_text.strip()

            # Scanned PDF: Fall back to OCR on rendered pages
            print(f"[PERCEPTION OCR] Scanned PDF detected at {path.name}, running Tesseract OCR...")
            ocr_text = []
            for page_num, page in enumerate(doc):
                pix = page.get_pixmap(dpi=200)
                # Save temp image for Tesseract
                temp_img_path = path.parent / f"_temp_page_{page_num}.png"
                pix.save(str(temp_img_path))
                with Image.open(str(temp_img_path)) as img:
                    page_ocr = pytesseract.image_to_string(img)
                    ocr_text.append(page_ocr)
                if temp_img_path.exists():
                    os.remove(temp_img_path)
            doc.close()
            return "\n".join(ocr_text).strip()

        except Exception as e:
            print(f"[PERCEPTION ERROR] Failed reading PDF {path.name}: {e}")
            return ""

    # 2. Images (PNG, JPG, JPEG, WEBP, BMP)
    elif suffix in (".png", ".jpg", ".jpeg", ".webp", ".bmp") or "image" in content_type.lower():
        try:
            with Image.open(str(path)) as img:
                # Convert RGBA/P to RGB for clean OCR
                if img.mode in ("RGBA", "P"):
                    img = img.convert("RGB")
                text = pytesseract.image_to_string(img)
                return text.strip()
        except Exception as e:
            print(f"[PERCEPTION ERROR] OCR failed for image {path.name}: {e}")
            return ""

    # 3. Plain text files
    elif suffix in (".txt", ".csv"):
        try:
            return path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return ""

    return ""


class PerceptionStage:
    """
    The Perception Layer of the Schedule Agent.
    Interacts with Gmail API to incrementally discover new schedule notices and attachments.
    """

    def __init__(self, user: User, db: Session, cycle_id: Optional[str] = None):
        self.user = user
        self.db = db
        self.cycle_id = cycle_id or datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        self.user_upload_dir = UPLOAD_DIR / str(user.id)
        self.user_upload_dir.mkdir(parents=True, exist_ok=True)

    def log(self, level: str, message: str, details: Optional[Dict[str, Any]] = None):
        import json
        entry = AgentLog(
            user_id=self.user.id,
            cycle_id=self.cycle_id,
            stage="perception",
            level=level,
            message=message,
            details=json.dumps(details) if details else None
        )
        self.db.add(entry)
        self.db.commit()

    def fetch_new_messages(self, max_results: int = 15) -> List[PerceivedEmail]:
        """
        Fetches unprocessed Gmail messages incrementally.
        Falls back to demo/sample messages if no active Google credentials or if DEMO_MODE is true.
        """
        credentials = get_google_credentials(self.user, self.db)
        if not credentials:
            self.log("info", "No active Google credentials; fetching simulated demo messages.")
            return self.fetch_demo_messages()

        try:
            service = build("gmail", "v1", credentials=credentials, cache_discovery=False)
            
            # Query messages: recent inbox messages
            query = "label:INBOX"
            response = service.users().messages().list(userId="me", q=query, maxResults=max_results).execute()
            messages = response.get("messages", [])

            if not messages:
                self.log("info", "Gmail scan found 0 messages matching inbox query.")
                return []

            perceived_list: List[PerceivedEmail] = []
            
            # Query DB for already processed message IDs
            message_ids = [m["id"] for m in messages]
            existing_ids = set(
                row[0] for row in self.db.query(ProcessedEmail.message_id)
                .filter(ProcessedEmail.user_id == self.user.id, ProcessedEmail.message_id.in_(message_ids))
                .all()
            )

            new_message_count = 0
            for msg_meta in messages:
                msg_id = msg_meta["id"]
                if msg_id in existing_ids:
                    continue  # Already processed; skip to guarantee idempotent incremental processing

                new_message_count += 1
                full_msg = service.users().messages().get(userId="me", id=msg_id, format="full").execute()
                perceived_email = self._parse_gmail_message(service, full_msg)
                if perceived_email:
                    perceived_list.append(perceived_email)

            self.log("info", f"Perception found {new_message_count} new email(s) out of {len(messages)} scanned.")
            return perceived_list

        except Exception as e:
            self.log("error", f"Gmail perception failed: {str(e)}", {"error": str(e)})
            return []

    def _parse_gmail_message(self, service, full_msg: dict) -> Optional[PerceivedEmail]:
        msg_id = full_msg.get("id")
        thread_id = full_msg.get("threadId")
        snippet = full_msg.get("snippet", "")
        payload = full_msg.get("payload", {})
        headers = {h["name"].lower(): h["value"] for h in payload.get("headers", [])}

        subject = headers.get("subject", "No Subject")
        sender = headers.get("from", "Unknown Sender")
        date_str = headers.get("date", "")

        # Extract text body (plus raw HTML for security scanning) and download attachments
        raw_html_parts: List[str] = []
        body_text = self._extract_body_text(payload, raw_html_collector=raw_html_parts)
        attachments = self._download_attachments(service, msg_id, payload)

        return PerceivedEmail(
            message_id=msg_id,
            thread_id=thread_id,
            subject=subject,
            sender=sender,
            date=date_str,
            snippet=snippet,
            body_text=body_text,
            attachments=attachments,
            raw_html="\n".join(raw_html_parts),
        )

    def _extract_body_text(self, payload: dict, raw_html_collector: Optional[List[str]] = None) -> str:
        """Recursively extracts plain text or converted HTML body from MIME payload parts."""
        mime_type = payload.get("mimeType", "")
        body = payload.get("body", {})
        data = body.get("data")

        if data:
            try:
                decoded_bytes = base64.urlsafe_b64decode(data.encode("ASCII"))
                decoded_text = decoded_bytes.decode("utf-8", errors="replace")
                if "html" in mime_type.lower():
                    if raw_html_collector is not None:
                        raw_html_collector.append(decoded_text)
                    return clean_html_to_text(decoded_text)
                return decoded_text.strip()
            except Exception:
                pass

        parts = payload.get("parts", [])
        plain_texts = []
        html_texts = []

        for part in parts:
            part_mime = part.get("mimeType", "")
            part_body = part.get("body", {})
            part_data = part_body.get("data")
            if not part_data:
                # Recurse if nested multipart
                if "parts" in part:
                    plain_texts.append(self._extract_body_text(part, raw_html_collector=raw_html_collector))
                continue

            try:
                decoded = base64.urlsafe_b64decode(part_data.encode("ASCII")).decode("utf-8", errors="replace")
                if part_mime == "text/plain":
                    plain_texts.append(decoded.strip())
                elif part_mime == "text/html":
                    if raw_html_collector is not None:
                        raw_html_collector.append(decoded)
                    html_texts.append(clean_html_to_text(decoded))
            except Exception:
                continue

        if plain_texts:
            return "\n\n".join(plain_texts)
        if html_texts:
            return "\n\n".join(html_texts)
        return ""

    def _download_attachments(self, service, msg_id: str, payload: dict) -> List[PerceivedAttachment]:
        """Downloads attachments (PDF, images) and performs PyMuPDF/OCR text extraction."""
        attachments_list: List[PerceivedAttachment] = []

        def recurse_parts(parts):
            for part in parts:
                filename = part.get("filename")
                body = part.get("body", {})
                att_id = body.get("attachmentId")
                mime_type = part.get("mimeType", "")

                if filename and att_id:
                    # Clean filename
                    safe_name = re.sub(r'[^a-zA-Z0-9_\.-]', '_', filename)
                    local_filename = f"{msg_id}_{safe_name}"
                    save_path = self.user_upload_dir / local_filename

                    try:
                        att_data = service.users().messages().attachments().get(
                            userId="me", messageId=msg_id, id=att_id
                        ).execute()
                        file_bytes = base64.urlsafe_b64decode(att_data.get("data", "").encode("ASCII"))

                        # Validate magic bytes & scan PDF for active JS/exploit markers
                        val = validate_uploaded_file(filename, file_bytes, mime_type)
                        if not val.valid:
                            record_security_incident(
                                self.db, self.user.id, "email", filename,
                                val.threat_type or "malicious_attachment", "high", 85,
                                [val.reason], "blocked"
                            )
                            self.log("warning", f"Blocked unsafe attachment '{filename}': {val.reason}")
                            continue

                        save_path.write_bytes(file_bytes)

                        # Run PyMuPDF / OCR
                        extracted_text = extract_text_from_file(str(save_path), mime_type)

                        perceived_att = PerceivedAttachment(
                            filename=filename,
                            file_path=str(save_path),
                            content_type=mime_type,
                            file_size=len(file_bytes),
                            extracted_text=extracted_text
                        )
                        attachments_list.append(perceived_att)
                    except Exception as e:
                        print(f"[PERCEPTION ERROR] Failed downloading attachment {filename}: {e}")

                if "parts" in part:
                    recurse_parts(part["parts"])

        recurse_parts(payload.get("parts", []))
        return attachments_list

    def fetch_demo_messages(self) -> List[PerceivedEmail]:
        """
        Loads realistic university email samples from the samples/ directory.
        Used for evaluation, grading demos, and tests without live Gmail access.
        """
        samples_dir = BASE_DIR / "samples"
        if not samples_dir.exists():
            return []

        import json
        manifest_path = samples_dir / "samples.json"
        if not manifest_path.exists():
            return []

        try:
            samples_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception:
            return []

        # Check existing processed message IDs
        existing_ids = set(
            row[0] for row in self.db.query(ProcessedEmail.message_id)
            .filter(ProcessedEmail.user_id == self.user.id)
            .all()
        )

        results: List[PerceivedEmail] = []
        for s in samples_data:
            msg_id = s.get("message_id")
            if msg_id in existing_ids:
                continue

            # Load attachments if any
            attachments: List[PerceivedAttachment] = []
            for att_meta in s.get("attachments", []):
                file_rel = att_meta.get("file")
                file_full = samples_dir / file_rel
                content_type = att_meta.get("content_type", "")
                extracted_text = ""
                file_size = 0
                if file_full.exists():
                    file_size = file_full.stat().st_size
                    # Perform PyMuPDF / OCR extraction
                    extracted_text = extract_text_from_file(str(file_full), content_type)

                attachments.append(PerceivedAttachment(
                    filename=att_meta.get("filename", file_rel),
                    file_path=str(file_full),
                    content_type=content_type,
                    file_size=file_size,
                    extracted_text=extracted_text
                ))

            results.append(PerceivedEmail(
                message_id=msg_id,
                thread_id=s.get("thread_id", msg_id),
                subject=s.get("subject", ""),
                sender=s.get("sender", ""),
                date=s.get("date", datetime.utcnow().strftime("%a, %d %b %Y %H:%M:%S +0500")),
                snippet=s.get("snippet", ""),
                body_text=s.get("body_text", ""),
                attachments=attachments
            ))

        self.log("info", f"Demo perception loaded {len(results)} sample email(s) from samples catalog.")
        return results
