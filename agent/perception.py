import os
import re
import html
import base64
import shutil
from pathlib import Path
from typing import List, Optional, Dict, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from sqlalchemy.orm import Session
from PIL import Image
import pytesseract
import pymupdf
from googleapiclient.discovery import build

from app.config import DEMO_MODE, TESSERACT_PATH, UPLOAD_DIR, BASE_DIR
from app.auth import get_google_credentials
from app.models import User, ProcessedEmail, Attachment, AgentLog
from app.security import sanitize_html_strict, validate_uploaded_file, record_security_incident

# Configure Tesseract path
if os.path.exists(TESSERACT_PATH):
    pytesseract.pytesseract.tesseract_cmd = TESSERACT_PATH

# The only account that may ever receive demo/sample data. DEMO_MODE alone
# must never leak demo messages (or fake calendar syncs) to a real user
# whose Google credentials are missing/expired (B-01/B-02).
DEMO_USER_EMAIL = "preview@scheduleagent.app"

GOOGLE_NOT_CONNECTED_MESSAGE = (
    "Google account connected nahi hai. Gmail scan karne ke liye pehle "
    "apna Google account connect karein."
)

# Scanned-PDF -> Gemini Vision fallback caps. Production (Vercel) has no
# Tesseract binary, so scanned pages are rendered to PNG images and sent
# to Gemini Vision instead. Caps keep request size/latency bounded.
VISION_MAX_PAGES = 5
VISION_MAX_IMAGE_BYTES = 2 * 1024 * 1024       # per rendered page
VISION_MAX_TOTAL_BYTES = 8 * 1024 * 1024       # all rendered pages
VISION_RENDER_DPI = 150
VISION_FALLBACK_DPI = 100                      # retry dpi if a page is huge


def gemini_vision_configured() -> bool:
    """True if a Gemini API key is present (value is never logged)."""
    return bool((os.getenv("GEMINI_API_KEY") or "").strip())


class GoogleNotConnectedError(Exception):
    """Raised when a real (non-demo) user has no usable Google credentials.

    Callers (agent cycle / scheduler) must surface this as a clear
    "google_not_connected" state instead of silently serving demo data.
    """


class GmailFetchError(Exception):
    """Raised when the Gmail API call itself fails (B-15).

    Distinct from an empty inbox: callers must surface the error instead
    of reporting "inbox up to date".
    """


def is_demo_user(user: Optional[User]) -> bool:
    """True only for the shared preview/demo account."""
    return bool(user) and (getattr(user, "email", "") or "").strip().lower() == DEMO_USER_EMAIL


def demo_mode_enabled() -> bool:
    """DEMO_MODE env flag (re-read so tests/runtime toggles are honoured)."""
    raw = os.getenv("DEMO_MODE")
    if raw is None:
        return bool(DEMO_MODE)
    return raw.strip().lower() in ("true", "1", "yes")


def tesseract_available() -> bool:
    """True if a usable Tesseract binary exists (configured path or PATH)."""
    candidates = [TESSERACT_PATH, getattr(pytesseract.pytesseract, "tesseract_cmd", None)]
    for candidate in candidates:
        if not candidate:
            continue
        candidate = str(candidate)
        if os.sep in candidate or (os.altsep and os.altsep in candidate):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return True
        elif shutil.which(candidate):
            return True
    return shutil.which("tesseract") is not None


@dataclass
class PerceivedAttachment:
    filename: str
    file_path: str
    content_type: str
    file_size: int
    extracted_text: str = ""
    # "ok" | "failed" | "unavailable" | "empty" | "vision" | "" (not run)
    ocr_status: str = ""
    # Rendered page images for the Gemini Vision fallback, used when a
    # scanned PDF could not be OCR'd locally (no Tesseract in production).
    # Each entry is (mime_type, image_bytes). Never persisted or logged.
    vision_images: List[Tuple[str, bytes]] = field(default_factory=list)
    # Large multi-class document handling: user-facing warning (e.g. class
    # code needed), the class that was selected, and 1-based page numbers.
    warning: str = ""
    target_class: str = ""
    selected_pages: List[int] = field(default_factory=list)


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
    target_class: str = ""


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


# Class/section codes as printed on university timetables, e.g.
# BCS-SP25-4B, BSE-SP25-4, MBA-SP25-4. Used to pick one class's page out
# of a large all-classes timetable PDF instead of feeding every page to AI.
# Users type the three parts (program / term / section) in any order with
# any separator -- SP25-BCS-4B, bcs sp25 4b, BCS/SP25/4B, BCSSP254B,
# 4B-SP25-BCS -- so matching compares part SETS, never the raw string.
CLASS_CODE_RE = re.compile(r"\b[A-Za-z]{2,6}\s*-\s*[A-Za-z]{2}\d{2}\s*-\s*\d[A-Za-z]?\b")
LARGE_PDF_MIN_PAGES = 6
LARGE_PDF_MIN_CLASS_CODES = 3

_PROGRAM_RE = re.compile(r"^[A-Z]{2,6}$")
_TERM_RE = re.compile(r"^[A-Z]{2}\d{2}$")
_SECTION_RE = re.compile(r"^\d[A-Z]?$")



def _classify_part(token: str) -> str:
    """'program' | 'term' | 'section' | '' for one uppercase token."""
    if _TERM_RE.match(token):
        return "term"
    if _SECTION_RE.match(token):
        return "section"
    if _PROGRAM_RE.match(token):
        return "program"
    return ""


def _parts_dict_to_set(parts: Dict[str, str]):
    if set(parts) == {"program", "term", "section"}:
        return frozenset(parts.values())
    return None


def class_code_part_sets(value: Optional[str]) -> List[frozenset]:
    """All valid {program, term, section} part sets a typed code can mean.

    Accepts any part order and dash/space/slash/no separators. A glued
    code can occasionally parse two ways, so every valid parse is kept
    and matching succeeds if ANY parse equals a code printed in the PDF.
    """
    if not value:
        return []
    raw = str(value).strip().upper()
    tokens = [t for t in re.split(r"[^A-Z0-9]+", raw) if t]
    results: List[frozenset] = []

    def add(parts: Dict[str, str]):
        s = _parts_dict_to_set(parts)
        if s and s not in results:
            results.append(s)

    if len(tokens) == 3:
        parts: Dict[str, str] = {}
        for tok in tokens:
            kind = _classify_part(tok)
            if not kind or kind in parts:
                parts = {}
                break
            parts[kind] = tok
        add(parts)
        return results

    glued = re.sub(r"[^A-Z0-9]", "", raw)
    if len(tokens) == 1 and glued:
        # Try every split into three chunks and classify each chunk.
        n = len(glued)
        for i in range(1, n - 1):
            for j in range(i + 1, n):
                chunks = (glued[:i], glued[i:j], glued[j:])
                parts = {}
                for tok in chunks:
                    kind = _classify_part(tok)
                    if not kind or kind in parts:
                        parts = {}
                        break
                    parts[kind] = tok
                add(parts)
    return results


def class_code_parts(value: Optional[str]):
    """Best single part set for a code, or None if it is not a class code."""
    sets = class_code_part_sets(value)
    return sets[0] if sets else None


def _canonical_from_parts(parts) -> str:
    """Program-term-section order, e.g. BCS-SP25-4B."""
    by_kind = {}
    for tok in parts:
        by_kind[_classify_part(tok)] = tok
    return "-".join(by_kind[k] for k in ("program", "term", "section"))


def normalize_class_code(value: Optional[str]) -> str:
    """Any typed variant -> canonical 'BCS-SP25-4B'.

    'SP25-BCS-4B', 'bcs sp25 4b' and 'BCSSP254B' all become
    'BCS-SP25-4B'. Non-code values keep the old cleanup (upper, trimmed)
    so callers can still show the user what they typed.
    """
    if not value:
        return ""
    parts = class_code_parts(value)
    if parts:
        return _canonical_from_parts(parts)
    return re.sub(r"\s*[-/]\s*", "-", str(value).strip()).upper()


def find_class_codes(text: Optional[str]) -> List[str]:
    """Class codes as printed in text (order preserved, '-' separators).

    The printed order is kept so the canonical target_class reported to
    the user matches what the PDF itself shows, even when they typed the
    parts in a different order.
    """
    found: List[str] = []
    src = text or ""
    # Slide a 3-token window so a code inside a sentence ("Timetable for
    # SP25-BCS-4B please") is found; parts must be joined only by
    # dash/slash/space on the same line, as printed/typed.
    toks = list(re.finditer(r"[A-Za-z0-9]+", src))
    for k in range(len(toks) - 2):
        window = toks[k:k + 3]
        gaps_ok = all(
            re.fullmatch(r"[ ]*[-/][ ]*| +", src[window[i].end():window[i + 1].start()])
            for i in range(2)
        )
        if not gaps_ok:
            continue
        tokens = [t.group(0).upper() for t in window]
        kinds = [_classify_part(t) for t in tokens]
        if set(kinds) == {"program", "term", "section"}:
            code = "-".join(tokens)
            if code not in found:
                found.append(code)
    return found


def detect_class_code(text: Optional[str]) -> str:
    """First timetable class code in a subject/hint, any part order, or ''."""
    codes = find_class_codes(text)
    if codes:
        return normalize_class_code(codes[0])
    # Glued code with no separators typed in the hint, e.g. BCSSP254B.
    for m in re.finditer(r"[A-Za-z0-9]+", text or ""):
        tok = m.group(0)
        if len(tok) >= 7 and any(c.isdigit() for c in tok):
            parts = class_code_parts(tok)
            if parts:
                return _canonical_from_parts(parts)
    return ""


@dataclass
class DocumentExtraction:
    text: str = ""
    status: str = "empty"
    vision_images: List[Tuple[str, bytes]] = field(default_factory=list)
    warning: str = ""
    target_class: str = ""
    selected_pages: List[int] = field(default_factory=list)


def render_pdf_pages_to_vision_images(doc, page_numbers=None) -> List[Tuple[str, bytes]]:
    """Render scanned-PDF pages to PNG bytes for the Gemini Vision fallback.

    Bounded by VISION_MAX_PAGES / per-image / total byte caps so a huge
    document cannot blow up the Gemini request. Only the uploaded
    document's own pages are rendered; nothing is written to disk or
    logged.
    """
    images: List[Tuple[str, bytes]] = []
    total = 0
    try:
        if page_numbers is None:
            pages = list(range(min(len(doc), VISION_MAX_PAGES)))
        else:
            pages = [n for n in page_numbers if 0 <= n < len(doc)][:VISION_MAX_PAGES]
    except Exception:
        return images
    for page_num in pages:
        png = b""
        for dpi in (VISION_RENDER_DPI, VISION_FALLBACK_DPI):
            try:
                pix = doc[page_num].get_pixmap(dpi=dpi)
                png = pix.tobytes("png")
            except Exception:
                png = b""
                break
            if len(png) <= VISION_MAX_IMAGE_BYTES:
                break
        if not png or len(png) > VISION_MAX_IMAGE_BYTES:
            continue
        if total + len(png) > VISION_MAX_TOTAL_BYTES:
            break
        images.append(("image/png", png))
        total += len(png)
    return images


# Excel datesheet caps: a real datesheet is a few sheets x dozens of
# rows. Bounds keep a hostile/huge workbook from flooding the AI prompt.
XLSX_MAX_SHEETS = 10
XLSX_MAX_ROWS_PER_SHEET = 500
XLSX_MAX_COLS = 40
XLSX_MAX_CELL_CHARS = 500
XLSX_MAX_TEXT_CHARS = 60000


def _xlsx_cell_text(value) -> str:
    """One cell -> single-line text; dates/times in ISO form."""
    if value is None:
        return ""
    if isinstance(value, datetime):
        if value.hour or value.minute:
            return value.strftime("%Y-%m-%d %H:%M")
        return value.strftime("%Y-%m-%d")
    # datetime.date / datetime.time (datetime handled above)
    if hasattr(value, "isoformat") and not isinstance(value, str):
        try:
            return value.isoformat()[:16]
        except Exception:
            pass
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    text = re.sub(r"\s+", " ", str(value)).strip()
    return text[:XLSX_MAX_CELL_CHARS]


def _target_program_term(typed: str):
    """(program, term) from a typed class in any order, or (None, None).

    Accepts the full code (SP25-BCS-4B) and the datesheet form without
    a section (SP25-BCS), because exam datesheets list programs, not
    sections.
    """
    for parts in class_code_part_sets(typed):
        by_kind = {_classify_part(t): t for t in parts}
        if by_kind.get("program") and by_kind.get("term"):
            return by_kind["program"], by_kind["term"]
    tokens = [t for t in re.split(r"[^A-Z0-9]+", (typed or "").upper()) if t]
    by_kind = {}
    for tok in tokens:
        kind = _classify_part(tok)
        if kind and kind not in by_kind:
            by_kind[kind] = tok
    if by_kind.get("program") and by_kind.get("term"):
        return by_kind["program"], by_kind["term"]
    return None, None


def _row_tokens(cells: List[str]):
    return {t for c in cells for t in re.split(r"[^A-Z0-9]+", c.upper()) if t}


def _is_program_row(cells: List[str]) -> bool:
    """A datesheet data row: first cell names a program+term (SP25-BCS,
    BEN SP25, BBA FA24...). Header/title rows do not."""
    if not cells:
        return False
    first = [t for t in re.split(r"[^A-Z0-9]+", cells[0].upper()) if t]
    kinds = {_classify_part(t) for t in first}
    return "term" in kinds and "program" in kinds


def _extract_xlsx(path: Path, target_class: Optional[str], hint_text: str) -> DocumentExtraction:
    """Parse an .xlsx datesheet to pipe-separated text, one row per line.

    Empty cells stay empty between pipes so column alignment (subject
    under its exam-date header) survives. When a target class is known,
    only header rows + that program/term's rows are kept (datesheets
    have no section, so SP25-BCS-4B keeps the SP25-BCS row); other
    programs/sheets are dropped. If filtering matches nothing, the
    full text is returned with a warning instead of silently empty.
    """
    try:
        import openpyxl
    except ImportError:
        return DocumentExtraction(
            status="failed",
            warning="Excel support is not installed on this server (openpyxl missing).",
        )
    typed = (target_class or "").strip() or detect_class_code(hint_text)
    program, term = _target_program_term(typed) if typed else (None, None)
    try:
        wb = openpyxl.load_workbook(str(path), data_only=True, read_only=True)
    except Exception as e:
        print(f"[PERCEPTION ERROR] Failed reading XLSX {path.name}: {type(e).__name__}")
        return DocumentExtraction(status="failed")
    try:
        full_blocks: List[str] = []
        kept_blocks: List[str] = []
        matched_rows = 0
        for ws in wb.worksheets[:XLSX_MAX_SHEETS]:
            rows: List[List[str]] = []
            for raw in ws.iter_rows(values_only=True):
                cells = [_xlsx_cell_text(v) for v in list(raw)[:XLSX_MAX_COLS]]
                while cells and not cells[-1]:
                    cells.pop()
                if any(cells):
                    rows.append(cells)
                if len(rows) >= XLSX_MAX_ROWS_PER_SHEET:
                    break
            if not rows:
                continue
            lines = [" | ".join(cells) for cells in rows]
            full_blocks.append(f"[SHEET {ws.title}]\n" + "\n".join(lines))
            if program and term:
                kept: List[str] = []
                seen_program_row = False
                for cells, line in zip(rows, lines):
                    if _is_program_row(cells):
                        seen_program_row = True
                        toks = _row_tokens(cells[:1])
                        if program in toks and term in toks:
                            kept.append(line)
                            matched_rows += 1
                    elif not seen_program_row:
                        kept.append(line)  # title/header rows (exam dates)
                # Only include the sheet if it actually has our row;
                # headers alone (other departments) are noise.
                if any(_is_program_row(c) and program in _row_tokens(c[:1])
                       and term in _row_tokens(c[:1]) for c in rows):
                    kept_blocks.append(f"[SHEET {ws.title}]\n" + "\n".join(kept))
    finally:
        try:
            wb.close()
        except Exception:
            pass

    full_text = "\n\n".join(full_blocks).strip()[:XLSX_MAX_TEXT_CHARS]
    if program and term:
        if matched_rows:
            return DocumentExtraction(
                text="\n\n".join(kept_blocks).strip()[:XLSX_MAX_TEXT_CHARS],
                status="ok",
                target_class=normalize_class_code(typed),
            )
        return DocumentExtraction(
            text=full_text, status="ok" if full_text else "empty",
            target_class=normalize_class_code(typed),
            warning=(
                f"Class {normalize_class_code(typed)} was not found in this "
                "Excel file, so the whole sheet was read. Check the class "
                "code if the events look wrong."
            ),
        )
    return DocumentExtraction(text=full_text, status="ok" if full_text else "empty")


def extract_document(
    file_path: str, content_type: str = "",
    target_class: Optional[str] = None, hint_text: str = "",
) -> DocumentExtraction:
    """
    Extracts text from a document and reports how extraction went (B-09).

    Returns ``(text, status, vision_images)`` where status is one of:
    - "ok":          text was extracted
    - "empty":       file missing/unsupported, or extraction ran but found no text
    - "unavailable": OCR was needed but the Tesseract binary is not installed
    - "failed":      extraction raised an error (corrupt file, OCR failure, ...)

    ``vision_images`` holds rendered page images for scanned PDFs that
    could not be OCR'd locally, so the extractor can send them to Gemini
    Vision instead (production has no Tesseract). It is empty whenever
    local text extraction succeeded.

    - Text PDFs: PyMuPDF page.get_text()
    - Scanned PDFs: Tesseract OCR, else rendered pages for Gemini Vision
    - Images (PNG, JPG, JPEG): Tesseract OCR (extractor sends the file
      itself to Gemini Vision when OCR text is sparse)
    """
    path = Path(file_path)
    if not path.exists():
        return DocumentExtraction()

    suffix = path.suffix.lower()
    ctype = (content_type or "").lower()

    # 0. Excel datesheets (.xlsx only; macros/.xlsm never reach here --
    # validate_uploaded_file rejects them before parsing).
    if suffix == ".xlsx" or "spreadsheetml" in ctype:
        return _extract_xlsx(path, target_class, hint_text)

    # 1. PDF Documents
    if suffix == ".pdf" or "pdf" in ctype:
        doc = None
        try:
            doc = pymupdf.open(str(path))
            pages_text = [(page.get_text() or "") for page in doc]
            full_text = "\n".join(
                f"[PAGE {i + 1}]\n{t}" for i, t in enumerate(pages_text)
            )

            # Check if text is sufficient or if it's a scanned PDF
            # (measure raw page text, not the [PAGE n] markers)
            if len("".join(pages_text).strip()) > 40:
                typed = (target_class or "").strip() or detect_class_code(hint_text)
                wanted_sets = class_code_part_sets(typed)
                if typed:
                    # Match by part set: the user may type the parts in
                    # any order/separator (SP25-BCS-4B) while the PDF
                    # prints BCS-SP25-4B. Canonical = as printed in PDF.
                    hits: List[int] = []
                    canonical = ""
                    for i, t in enumerate(pages_text):
                        for printed in find_class_codes(t):
                            if class_code_parts(printed) in wanted_sets:
                                hits.append(i)
                                canonical = canonical or printed
                                break
                    if not hits and not wanted_sets:
                        # Not a recognisable code: old substring fallback.
                        wanted = normalize_class_code(typed)
                        hits = [
                            i for i, t in enumerate(pages_text)
                            if wanted in normalize_class_code(t.replace("\n", " "))
                            or wanted.replace("-", "") in re.sub(r"[^A-Z0-9]", "", t.upper())
                        ]
                        canonical = wanted if hits else ""
                    if hits:
                        selected = "\n".join(
                            f"[PAGE {i + 1} - {canonical}]\n{pages_text[i]}" for i in hits
                        ).strip()
                        # Also render the page: timetable meaning lives in
                        # the grid layout, exactly like the photo upload
                        # that already works. Text alone scrambles cells.
                        images = render_pdf_pages_to_vision_images(doc, hits)
                        return DocumentExtraction(
                            text=selected, status="ok", vision_images=images,
                            target_class=canonical,
                            selected_pages=[i + 1 for i in hits],
                        )
                    shown = normalize_class_code(typed)
                    return DocumentExtraction(
                        text="", status="empty", target_class=shown,
                        warning=(
                            f"Class {shown} was not found in this PDF. "
                            "Check the class code (for example BCS-SP25-4B; "
                            "any order of the parts works) and upload again."
                        ),
                    )
                codes = {c for t in pages_text for c in find_class_codes(t)}
                if len(doc) >= LARGE_PDF_MIN_PAGES and len(codes) >= LARGE_PDF_MIN_CLASS_CODES:
                    return DocumentExtraction(
                        text="", status="empty",
                        warning=(
                            f"This PDF has {len(doc)} pages with many classes. "
                            "Please enter your class/section (for example "
                            "BCS-SP25-4B) so only your timetable page is read."
                        ),
                    )
                return DocumentExtraction(text=full_text.strip(), status="ok")

            # Scanned PDF: OCR (or Gemini Vision) is required to read it.
            if not tesseract_available():
                images = render_pdf_pages_to_vision_images(doc)
                if images:
                    print(
                        f"[PERCEPTION OCR] Tesseract unavailable; rendered "
                        f"{len(images)} page(s) of {path.name} for Gemini Vision fallback."
                    )
                else:
                    print(f"[PERCEPTION OCR] Tesseract unavailable; cannot OCR scanned PDF {path.name}.")
                return DocumentExtraction(text=full_text.strip(), status="unavailable", vision_images=images)

            print(f"[PERCEPTION OCR] Scanned PDF detected at {path.name}, running Tesseract OCR...")
            ocr_text = []
            for page_num, page in enumerate(doc):
                pix = page.get_pixmap(dpi=200)
                temp_img_path = path.parent / f"_temp_page_{page_num}.png"
                try:
                    pix.save(str(temp_img_path))
                    with Image.open(str(temp_img_path)) as img:
                        ocr_text.append(pytesseract.image_to_string(img))
                finally:
                    if temp_img_path.exists():
                        os.remove(temp_img_path)
            marked = "\n".join(f"[PAGE {i + 1}]\n{t}" for i, t in enumerate(ocr_text))
            text = marked.strip() or full_text.strip()
            if text:
                return DocumentExtraction(text=text, status="ok")
            # OCR ran but read nothing: let Gemini Vision try the pages.
            return DocumentExtraction(status="empty", vision_images=render_pdf_pages_to_vision_images(doc))

        except pytesseract.TesseractNotFoundError:
            print(f"[PERCEPTION OCR] Tesseract binary not found for PDF {path.name}.")
            images = render_pdf_pages_to_vision_images(doc) if doc is not None else []
            return DocumentExtraction(status="unavailable", vision_images=images)
        except Exception as e:
            print(f"[PERCEPTION ERROR] Failed reading PDF {path.name}: {type(e).__name__}")
            return DocumentExtraction(status="failed")
        finally:
            if doc is not None:
                try:
                    doc.close()
                except Exception:
                    pass

    # 2. Images (PNG, JPG, JPEG, WEBP, BMP)
    elif suffix in (".png", ".jpg", ".jpeg", ".webp", ".bmp") or "image" in ctype:
        if not tesseract_available():
            print(f"[PERCEPTION OCR] Tesseract unavailable; cannot OCR image {path.name}.")
            return DocumentExtraction(status="unavailable")
        try:
            with Image.open(str(path)) as img:
                # Convert RGBA/P to RGB for clean OCR
                if img.mode in ("RGBA", "P"):
                    img = img.convert("RGB")
                text = pytesseract.image_to_string(img).strip()
            return DocumentExtraction(text=text, status=("ok" if text else "empty"))
        except pytesseract.TesseractNotFoundError:
            print(f"[PERCEPTION OCR] Tesseract binary not found for image {path.name}.")
            return DocumentExtraction(status="unavailable")
        except Exception as e:
            print(f"[PERCEPTION ERROR] OCR failed for image {path.name}: {type(e).__name__}")
            return DocumentExtraction(status="failed")

    # 3. Plain text files
    elif suffix in (".txt", ".csv"):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
            return DocumentExtraction(text=text, status=("ok" if text.strip() else "empty"))
        except Exception as e:
            print(f"[PERCEPTION ERROR] Failed reading text file {path.name}: {type(e).__name__}")
            return DocumentExtraction(status="failed")

    return DocumentExtraction()


def extract_text_and_vision_images(
    file_path: str, content_type: str = "",
    target_class: Optional[str] = None, hint_text: str = "",
) -> Tuple[str, str, List[Tuple[str, bytes]]]:
    """Backward-compatible wrapper around extract_document()."""
    r = extract_document(file_path, content_type, target_class=target_class, hint_text=hint_text)
    return r.text, r.status, r.vision_images


def extract_text_from_file_with_status(
    file_path: str, content_type: str = ""
) -> Tuple[str, str]:
    """Backward-compatible wrapper: (text, status) without vision images."""
    text, status, _images = extract_text_and_vision_images(file_path, content_type)
    return text, status


def extract_text_from_file(file_path: str, content_type: str = "") -> str:
    """Backward-compatible wrapper: extracted text only (see *_with_status)."""
    text, _status = extract_text_from_file_with_status(file_path, content_type)
    return text

class PerceptionStage:
    """
    The Perception Layer of the Schedule Agent.
    Interacts with Gmail API to incrementally discover new schedule notices and attachments.
    """

    def __init__(self, user: User, db: Session, cycle_id: Optional[str] = None):
        self.user = user
        self.db = db
        self.cycle_id = cycle_id or datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        # Last perception failure (not-connected / Gmail API error), if any.
        self.last_error: Optional[str] = None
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

        Demo/sample messages are returned ONLY for the demo (preview) user.
        A real user without usable Google credentials -- even when
        DEMO_MODE=true -- gets GoogleNotConnectedError, never demo data
        (B-01). Gmail API failures raise GmailFetchError instead of a
        silent empty list (B-15).
        """
        self.last_error = None
        try:
            credentials = get_google_credentials(self.user, self.db)
        except Exception as e:
            # Expired/revoked token refresh etc.: treat as not connected.
            print(f"[PERCEPTION ERROR] Google credentials unavailable: {e}")
            credentials = None
        if not credentials:
            if is_demo_user(self.user):
                self.log("info", "Demo user; fetching simulated demo messages.")
                return self.fetch_demo_messages()
            self.last_error = GOOGLE_NOT_CONNECTED_MESSAGE
            self.log(
                "error",
                "Google account connected nahi hai; demo data real user ko nahi diya gaya.",
                {"error": GOOGLE_NOT_CONNECTED_MESSAGE, "demo_mode": demo_mode_enabled()},
            )
            raise GoogleNotConnectedError(GOOGLE_NOT_CONNECTED_MESSAGE)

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
            # B-15: surface the failure; [] would look like "inbox up to date".
            self.last_error = f"Gmail scan fail ho gaya: {e}"
            self.log("error", f"Gmail perception failed: {str(e)}", {"error": str(e)})
            raise GmailFetchError(self.last_error) from e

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
        attachments = self._download_attachments(service, msg_id, payload, hint_text=f"{subject} {body_text[:500]}")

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

    def _download_attachments(self, service, msg_id: str, payload: dict, hint_text: str = "") -> List[PerceivedAttachment]:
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

                        # Run PyMuPDF / OCR (status surfaces OCR failures, B-09).
                        # Scanned PDFs also yield rendered page images so the
                        # extractor can use Gemini Vision where Tesseract is
                        # unavailable (production).
                        doc_result = extract_document(
                            str(save_path), mime_type, hint_text=hint_text
                        )
                        extracted_text, ocr_status, vision_images = (
                            doc_result.text, doc_result.status, doc_result.vision_images
                        )
                        if ocr_status in ("unavailable", "failed"):
                            if vision_images and gemini_vision_configured():
                                self.log(
                                    "info",
                                    f"Attachment '{filename}': local OCR unavailable, "
                                    f"{len(vision_images)} page image(s) Gemini Vision ko bheje jayenge.",
                                    {"ocr_status": ocr_status, "vision_pages": len(vision_images)},
                                )
                            else:
                                self.log(
                                    "warning",
                                    f"Attachment '{filename}' se text extract nahi ho saka (ocr_status={ocr_status}).",
                                    {"ocr_status": ocr_status},
                                )

                        perceived_att = PerceivedAttachment(
                            filename=filename,
                            file_path=str(save_path),
                            content_type=mime_type,
                            file_size=len(file_bytes),
                            extracted_text=extracted_text,
                            ocr_status=ocr_status,
                            vision_images=vision_images,
                            warning=doc_result.warning,
                            target_class=doc_result.target_class,
                            selected_pages=doc_result.selected_pages,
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
                ocr_status = "empty"
                vision_images = []
                file_size = 0
                if file_full.exists():
                    file_size = file_full.stat().st_size
                    # Perform PyMuPDF / OCR extraction (+ vision fallback pages)
                    _doc = extract_document(
                        str(file_full), content_type,
                        hint_text=f"{s.get('subject', '')} {s.get('body_text', '')[:500]}",
                    )
                    extracted_text, ocr_status, vision_images = _doc.text, _doc.status, _doc.vision_images

                attachments.append(PerceivedAttachment(
                    filename=att_meta.get("filename", file_rel),
                    file_path=str(file_full),
                    content_type=content_type,
                    file_size=file_size,
                    extracted_text=extracted_text,
                    ocr_status=ocr_status,
                    vision_images=vision_images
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
