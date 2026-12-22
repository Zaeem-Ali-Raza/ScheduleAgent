"""
Information Security & Defensive Architecture Layer for ScheduleAgent.

Provides:
1. Cryptographic primitives (PBKDF2 PIN hashing, RFC 6238 TOTP 2FA, Key Rotation, Encrypted Backups)
2. Tamper-evident SHA-256 hash-chained Security Audit Log & Integrity Verifier
3. AI Prompt Injection, Phishing/Spoofing & XSS HTML Sanitization Guards
4. Magic-byte & PDF Active-Content Malware Validator for Uploads/Attachments
5. Sliding-window Rate Limiter, CSRF Protection & Session Anomaly Tracking
"""

import base64
import hashlib
import io
import zipfile
import hmac
import json
import os
import re
import secrets
import struct
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple
from urllib.parse import quote

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import (
    SECRET_KEY,
    encrypt_pii,
    decrypt_pii,
    encrypt_token,
    decrypt_token,
    encrypt_access_token,
    decrypt_access_token,
)
from app import config as app_config
from app.models import (
    AuthToken,
    ExtractedEvent,
    LoginLockout,
    OAuthToken,
    ProcessedEmail,
    SecurityAuditLog,
    SecurityIncident,
    User,
    UserSession,
    UserSettings,
)

GENESIS_HASH = "0" * 64
MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB

# Allowed upload extensions -> expected magic header check.
# .xlsx (exam datesheets) is allowed; macro-enabled .xlsm and legacy
# .xls are NOT -- macros are executable code and never needed here.
ALLOWED_EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".webp", ".xlsx"}
XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
# Zip-bomb guards for .xlsx (a zip container): a real datesheet has a
# few dozen small XML parts; anything far beyond that is hostile.
XLSX_MAX_ENTRIES = 500
XLSX_MAX_UNCOMPRESSED_BYTES = 50 * 1024 * 1024
DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".msi", ".dll", ".jar", ".com", ".pif",
}

# Prompt injection signature patterns (case-insensitive)
PROMPT_INJECTION_PATTERNS = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)", "Instruction override attempt"),
    (r"disregard\s+(the\s+)?(system|developer|above)\s+(prompt|instructions)", "System prompt bypass attempt"),
    (r"(reveal|print|output|leak|exfiltrate)\s+(your\s+)?(system\s+prompt|api\s*key|secret|credentials|tokens?)", "Credential exfiltration prompt"),
    (r"\b(you\s+are\s+now|act\s+as\s+an?\s+unrestricted|jailbreak|dan\s+mode)\b", "Role hijacking / jailbreak phrase"),
    (r"<\|im_start\|>|<\|system\|>|\[INST\]|\[/INST\]", "Raw LLM control token injection"),
    (r"font-size\s*:\s*0|display\s*:\s*none|opacity\s*:\s*0(?:\.0+)?\b", "Hidden CSS prompt payload"),
]

# Phishing / social engineering indicators
PHISHING_PATTERNS = [
    (r"(verify|confirm|update)\s+(your\s+)?(account\s+)?(password|credentials|banking|pin)\s*(immediately|now|within\s+\d+)", "Credential harvesting urgency"),
    (r"account\s+(has\s+been\s+|will\s+be\s+)?(suspended|terminated|locked)\b", "Account suspension scare tactic"),
    (r"https?://\d{1,3}(?:\.\d{1,3}){3}", "Raw IP-address hyperlink"),
    (r"https?://[^/\s]+@[^/\s]+", "Deceptive @ userinfo phishing URL"),
    (r"\.(exe|scr|vbs|ps1|bat|hta|jar)(\?|$|\s)", "Executable payload link or filename"),
]

# PDF active content / weaponization markers
PDF_DANGEROUS_MARKERS = [
    b"/JavaScript",
    b"/JS ",
    b"/JS\n",
    b"/JS\r",
    b"/Launch",
    b"/OpenAction",
    b"/AA ",
    b"/RichMedia",
    b"/EmbeddedFile",
]


# =============================================================================
# 1. SENSITIVE DATA MASKING & HTML/XSS SANITIZATION
# =============================================================================
# One-time-code context keywords. A number is only masked when one of these
# phrases introduces it (or it directly introduces one of these phrases), so
# dates, times, room numbers, years and ordinary phone-ish numbers survive.
_OTP_KEYWORD = (
    r"(?:verification\s+code|security\s+code|confirmation\s+code|"
    r"authentication\s+code|auth\s+code|access\s+code|login\s+code|"
    r"sign[-\s]?in\s+code|one[-\s]?time\s+(?:password|passcode|code|pin)|"
    r"two[-\s]?factor\s+code|2fa\s+code|tasdeeqi\s+code|"
    r"otp|passcode|pin|"
    # Generic "code" only in "your/the code ..." phrasing, and never for
    # course/postal/zip/room/area/country codes.
    r"(?<!course\s)(?<!postal\s)(?<!zip\s)(?<!room\s)(?<!area\s)"
    r"(?<!country\s)(?:your|the|aapka|apka)\s+code|"
    r"(?<!course\s)(?<!postal\s)(?<!zip\s)(?<!room\s)(?<!area\s)"
    r"(?<!country\s)code(?=\s*(?:is|:|=)))"
)
# A code token: 4-8 digits (optionally spaced/hyphenated), or a short
# alphanumeric token that contains at least one digit (e.g. AB12CD).
_OTP_TOKEN = (
    r"(?:\d(?:[ ]?\d){3,7}|\d{2,4}-\d{2,4}|"
    r"(?=[A-Za-z0-9-]*\d)[A-Za-z0-9][A-Za-z0-9-]{3,9})"
)


def mask_sensitive_text(text: str) -> str:
    """Redacts API keys, bearer tokens, passwords and one-time codes.

    OTP/verification codes are masked only in a code context (e.g.
    "Your verification code is 482913", "OTP: 123456", "G-123456",
    "482913 is your verification code"), never as bare numbers, so dates,
    times, room numbers, years and phone numbers are left untouched.
    """
    if not text:
        return ""
    masked = re.sub(r"AIza[0-9A-Za-z\-_]{20,}", "AIza[REDACTED]", text)
    masked = re.sub(r"sk-[0-9A-Za-z]{16,}", "sk-[REDACTED]", masked)
    masked = re.sub(r"(Bearer\s+)[0-9A-Za-z\.\-_]{12,}", r"\1[REDACTED]", masked, flags=re.IGNORECASE)
    masked = re.sub(
        r"((?:refresh_token|access_token|client_secret|password|pin)\s*[:=]\s*)['\"]?[^\s'\";,]{6,}['\"]?",
        r"\1[REDACTED]",
        masked,
        flags=re.IGNORECASE,
    )
    # Google-style prefixed code: "G-123456" (also after a keyword, below).
    masked = re.sub(r"\b(G-)\d{6}\b", r"\1[REDACTED]", masked)
    # "<keyword> [filler words] [is|:|=] <code>"
    masked = re.sub(
        r"(\b" + _OTP_KEYWORD +
        r"(?:\s+(?:for|your|the|account|login|sign[-\s]?in|app|is|hai|yeh|ye)){0,5}?"
        r"\s*(?:is|:|=|-|#)?\s*)['\"]?" + _OTP_TOKEN + r"['\"]?(?![\dA-Za-z])",
        r"\1[REDACTED]",
        masked,
        flags=re.IGNORECASE,
    )
    # "<code> is your <keyword>" / "<code> - your OTP"
    masked = re.sub(
        r"(?<![\dA-Za-z])" + _OTP_TOKEN +
        r"(\s*(?:-|–|—)?\s*(?:is\s+)?(?:your\s+|the\s+)?" + _OTP_KEYWORD + r"\b)",
        r"[REDACTED]\1",
        masked,
        flags=re.IGNORECASE,
    )
    return masked


def sanitize_html_strict(raw_html: str) -> str:
    """Strips dangerous XSS elements (<script>, <iframe>, event handlers, tracking pixels)."""
    if not raw_html:
        return ""
    cleaned = re.sub(
        r"<\s*(script|style|iframe|object|embed|applet|form|meta|link|base)[^>]*>[\s\S]*?<\s*/\s*\1\s*>",
        "",
        raw_html,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(
        r"<\s*(script|iframe|object|embed|meta|link|base)[^>]*/?\s*>",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    # Remove inline JS event handlers (onload=, onerror=, onclick=, etc.)
    cleaned = re.sub(r"\s+on[a-z]+\s*=\s*(['\"])[\s\S]*?\1", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s+on[a-z]+\s*=\s*[^\s>]+", "", cleaned, flags=re.IGNORECASE)
    # Neutralize javascript: / vbscript: URIs
    cleaned = re.sub(r"(href|src|action)\s*=\s*(['\"])\s*(?:javascript|vbscript|data:text/html):[\s\S]*?\2", r'\1="#"', cleaned, flags=re.IGNORECASE)
    # Strip 1x1 hidden tracking pixels
    cleaned = re.sub(
        r"<img[^>]*(?:width\s*=\s*['\"]?1['\"]?[^>]*height\s*=\s*['\"]?1['\"]?|height\s*=\s*['\"]?1['\"]?[^>]*width\s*=\s*['\"]?1['\"]?)[^>]*>",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    return cleaned


# Known HTML element names stripped from plain-text event fields. Unknown
# angle-bracket text (e.g. "Quiz <Chapter 3>") is ordinary text, not markup,
# and is preserved; templates still escape it on render.
_EVENT_HTML_TAGS = (
    "script|style|iframe|object|embed|applet|form|meta|link|base|svg|math|"
    "template|noscript|title|textarea|img|a|div|span|p|br|hr|b|i|u|s|"
    "strong|em|small|sub|sup|ul|ol|li|table|thead|tbody|tr|td|th|"
    "h[1-6]|blockquote|pre|code|button|input|select|option|label|"
    "video|audio|source|track|canvas|details|summary|dialog|body|html|head"
)
_EVENT_HANDLER_ATTRS = (
    "error|click|dblclick|load|unload|mouseover|mouseout|mouseenter|"
    "mouseleave|mousedown|mouseup|mousemove|focus|blur|submit|change|"
    "input|keydown|keyup|keypress|contextmenu|animationstart|"
    "animationend|transitionend|toggle|scroll|resize|drag|drop|paste|"
    "copy|cut|wheel|touchstart|touchend|pointerdown|pointerup"
)


def sanitize_event_text(text: Optional[str], fallback: str = "") -> Optional[str]:
    """Neutralize stored-XSS markup in a plain-text event field before saving.

    Defence-in-depth for title/course/location/description: dangerous
    elements (<script>, <svg>, <img onerror=...>), inline event-handler
    attributes and javascript:/vbscript:/data:text/html URIs are stripped
    so the payload never sits raw in the database or API JSON. The result
    is still plain text (no HTML entities are stored), so the existing
    template escaping keeps working without double-escaping, and ordinary
    titles such as "Quiz <Chapter 3>" or "A & B meeting" pass through
    unchanged. None/empty input is returned as-is; if sanitizing removes
    everything, ``fallback`` is returned instead.
    """
    if text is None:
        return None
    if not isinstance(text, str):
        text = str(text)
    if not text.strip():
        return text
    # Note: sanitize_html_strict is deliberately not reused here - it
    # strips any "on<word>=" attribute, which would eat ordinary text
    # such as "onset = 5" in a plain-text description.
    cleaned = text
    # Entity-encoded dangerous tags (&lt;script&gt;...) are markup in
    # disguise; drop them rather than storing the encoded payload.
    cleaned = re.sub(
        r"&(?:lt|#0*60|#x0*3c);\s*/?\s*(?:" + _EVENT_HTML_TAGS + r")\b"
        r"[\s\S]*?&(?:gt|#0*62|#x0*3e);",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    # Paired dangerous containers, removed with their contents.
    cleaned = re.sub(
        r"<(script|style|iframe|object|embed|applet|form|svg|math|"
        r"template|noscript|textarea|title|video|audio|"
        r"details|dialog|button|select)\b[^>]*>[\s\S]*?</\1\s*>",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    # Any remaining known HTML tags (opening, closing, self-closing,
    # unclosed script/img/svg/...). Unknown <...> text is kept.
    cleaned = re.sub(
        r"</?(?:" + _EVENT_HTML_TAGS + r")\b[^>]*>",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    # Standalone event-handler attributes outside a tag, e.g. a description
    # that is just: onerror=alert(1)
    cleaned = re.sub(
        r"\bon(?:" + _EVENT_HANDLER_ATTRS + r")\s*=\s*"
        r"(?:(['\"])[\s\S]*?\1|[^\s>]+)",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    # Bare dangerous URI schemes.
    cleaned = re.sub(
        r"\b(?:javascript|vbscript|data\s*:\s*text/html)\s*:",
        "",
        cleaned,
        flags=re.IGNORECASE,
    )
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned).strip()
    return cleaned if cleaned else fallback


# =============================================================================
# 2. EMAIL PROMPT INJECTION & PHISHING GUARD
# =============================================================================
@dataclass
class EmailSecurityReport:
    risk_score: int = 0
    is_blocked: bool = False
    action_taken: str = "clean"  # clean, sanitized, blocked
    threat_type: Optional[str] = None
    severity: str = "low"
    indicators: List[str] = field(default_factory=list)
    sanitized_body: str = ""


def _check_sender_spoofing(sender: str) -> Optional[str]:
    """Detects mismatched display-name brand impersonation (e.g. 'Google Security <x@evil.com>')."""
    if not sender or "<" not in sender:
        return None
    display_part, _, addr_part = sender.partition("<")
    display_lower = display_part.lower()
    email_addr = addr_part.rstrip(">").strip().lower()
    domain = email_addr.split("@")[-1] if "@" in email_addr else ""

    trusted_brands = {
        "google": ("google.com", "accounts.google.com"),
        "microsoft": ("microsoft.com", "outlook.com", "live.com"),
        "paypal": ("paypal.com",),
        "bank": ("bank",),
    }
    for brand, valid_domains in trusted_brands.items():
        if brand in display_lower and domain and not any(vd in domain for vd in valid_domains):
            return f"Display name claims '{brand}' but sender domain is '{domain}'"
    return None


def scan_email_security(
    subject: str,
    sender: str,
    body_text: str,
    raw_html: str = "",
    attachment_names: Optional[List[str]] = None,
    strict_mode: bool = True,
) -> EmailSecurityReport:
    """
    Analyzes inbound email text & HTML for AI prompt injection, phishing links,
    sender spoofing, and dangerous attachments before sending content to Gemini.
    """
    combined = f"{subject or ''}\n{body_text or ''}"
    html_and_text = f"{combined}\n{raw_html or ''}"
    indicators: List[str] = []
    score = 0
    threat_types: List[str] = []

    sanitized_body = body_text or ""

    # 1. Prompt injection scan
    for pattern, label in PROMPT_INJECTION_PATTERNS:
        target = html_and_text if "CSS" in label else combined
        if re.search(pattern, target, flags=re.IGNORECASE):
            indicators.append(f"Prompt Injection: {label}")
            score += 45
            if "prompt_injection" not in threat_types:
                threat_types.append("prompt_injection")
            # Strip offending line from sanitized body
            sanitized_body = re.sub(
                rf"^.*{pattern}.*$",
                "[SECURITY REDACTED: SUSPECTED PROMPT INJECTION]",
                sanitized_body,
                flags=re.IGNORECASE | re.MULTILINE,
            )

    # 2. Phishing & malicious link scan
    for pattern, label in PHISHING_PATTERNS:
        if re.search(pattern, html_and_text, flags=re.IGNORECASE):
            indicators.append(f"Phishing Risk: {label}")
            score += 35
            if "phishing" not in threat_types:
                threat_types.append("phishing")

    # 3. Sender display-name spoofing check
    spoof_msg = _check_sender_spoofing(sender or "")
    if spoof_msg:
        indicators.append(f"Sender Spoofing: {spoof_msg}")
        score += 40
        threat_types.append("spoofing")

    # 4. Dangerous attachment extension check
    for fname in (attachment_names or []):
        ext = Path(fname).suffix.lower()
        if ext in DANGEROUS_EXTENSIONS:
            indicators.append(f"Dangerous attachment extension '{ext}' in {Path(fname).name}")
            score += 60
            threat_types.append("malicious_attachment")

    score = min(100, score)
    block_threshold = 65 if strict_mode else 80
    is_blocked = score >= block_threshold

    if is_blocked:
        action = "blocked"
    elif indicators:
        action = "sanitized"
    else:
        action = "clean"

    severity = "critical" if score >= 80 else ("high" if score >= 60 else ("medium" if score >= 30 else "low"))

    return EmailSecurityReport(
        risk_score=score,
        is_blocked=is_blocked,
        action_taken=action,
        threat_type=threat_types[0] if threat_types else None,
        severity=severity,
        indicators=indicators,
        sanitized_body=sanitized_body,
    )


# =============================================================================
# 3. FILE UPLOAD MAGIC-BYTE & PDF MALWARE VALIDATOR
# =============================================================================
@dataclass
class FileValidationResult:
    valid: bool
    safe_filename: str
    detected_type: str
    threat_type: Optional[str] = None
    reason: str = "OK"


def validate_uploaded_file(filename: str, content_bytes: bytes, content_type: str = "") -> FileValidationResult:
    """
    Validates uploaded files using:
    - Filename sanitization & double-extension blocking
    - Size cap (10 MB)
    - Binary magic-byte signature verification
    - Active PDF exploit marker scanning (/JavaScript, /Launch, /OpenAction, /EmbeddedFile)
    """
    raw_name = Path(filename or "upload.bin").name
    safe_name = re.sub(r"[^A-Za-z0-9._\-]", "_", raw_name)
    if not safe_name or safe_name.startswith("."):
        return FileValidationResult(False, "invalid", "unknown", "invalid_filename", "Invalid filename.")

    # Reject path traversal or double dangerous extensions (e.g. datesheet.pdf.exe)
    parts = [p.lower() for p in Path(safe_name).suffixes]
    if any(ext in DANGEROUS_EXTENSIONS for ext in parts):
        return FileValidationResult(
            False, safe_name, "executable", "dangerous_extension",
            f"Blocked dangerous file extension in '{safe_name}'."
        )

    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        return FileValidationResult(
            False, safe_name, "unsupported", "unsupported_type",
            f"Unsupported extension '{ext}'. Allowed: PDF, PNG, JPG, WEBP, XLSX."
        )

    if not content_bytes or len(content_bytes) == 0:
        return FileValidationResult(False, safe_name, "empty", "empty_file", "Uploaded file is empty.")

    if len(content_bytes) > MAX_UPLOAD_BYTES:
        return FileValidationResult(
            False, safe_name, "oversized", "size_limit",
            f"File exceeds maximum allowed size ({MAX_UPLOAD_BYTES // (1024 * 1024)} MB)."
        )

    header = content_bytes[:16]
    detected = "unknown"

    if ext == ".pdf":
        if not header.startswith(b"%PDF-"):
            return FileValidationResult(
                False, safe_name, "spoofed", "magic_mismatch",
                "Magic-byte mismatch: file extension is .pdf but binary header is not a valid PDF."
            )
        detected = "application/pdf"
        # Scan PDF for embedded JavaScript or auto-launch actions
        found_markers = [m.decode("ascii", errors="ignore").strip() for m in PDF_DANGEROUS_MARKERS if m in content_bytes]
        if found_markers:
            return FileValidationResult(
                False, safe_name, detected, "malware_pdf",
                f"Blocked PDF containing active/script markers: {', '.join(found_markers)}."
            )

    elif ext == ".png":
        if not header.startswith(b"\x89PNG\r\n\x1a\n"):
            return FileValidationResult(
                False, safe_name, "spoofed", "magic_mismatch",
                "Magic-byte mismatch: file is not a genuine PNG image."
            )
        detected = "image/png"

    elif ext in (".jpg", ".jpeg"):
        if not header.startswith(b"\xff\xd8\xff"):
            return FileValidationResult(
                False, safe_name, "spoofed", "magic_mismatch",
                "Magic-byte mismatch: file is not a genuine JPEG image."
            )
        detected = "image/jpeg"

    elif ext == ".webp":
        if not (header.startswith(b"RIFF") and content_bytes[8:12] == b"WEBP"):
            return FileValidationResult(
                False, safe_name, "spoofed", "magic_mismatch",
                "Magic-byte mismatch: file is not a genuine WEBP image."
            )
        detected = "image/webp"

    elif ext == ".xlsx":
        # An .xlsx is a ZIP of XML parts. Verify the container really is
        # a macro-free spreadsheet before any parser touches it.
        if not header.startswith(b"PK\x03\x04"):
            return FileValidationResult(
                False, safe_name, "spoofed", "magic_mismatch",
                "Magic-byte mismatch: file extension is .xlsx but it is not a valid Excel workbook."
            )
        try:
            with zipfile.ZipFile(io.BytesIO(content_bytes)) as zf:
                infos = zf.infolist()
                if len(infos) > XLSX_MAX_ENTRIES:
                    return FileValidationResult(
                        False, safe_name, "oversized", "zip_bomb",
                        "Blocked Excel file with too many internal parts (possible zip bomb)."
                    )
                if sum(i.file_size for i in infos) > XLSX_MAX_UNCOMPRESSED_BYTES:
                    return FileValidationResult(
                        False, safe_name, "oversized", "zip_bomb",
                        "Blocked Excel file that expands too large when uncompressed (possible zip bomb)."
                    )
                names = {i.filename.replace("\\", "/").lower() for i in infos}
                if any(n.startswith("/") or ".." in n.split("/") for n in names):
                    return FileValidationResult(
                        False, safe_name, "spoofed", "zip_traversal",
                        "Blocked Excel file with unsafe internal paths."
                    )
                if "[content_types].xml" not in names or "xl/workbook.xml" not in names:
                    return FileValidationResult(
                        False, safe_name, "spoofed", "magic_mismatch",
                        "File is a zip archive but not a genuine .xlsx workbook."
                    )
                # Macros / active content: .xlsm payloads renamed to .xlsx.
                if any(
                    "vbaproject" in n or n.startswith("xl/macrosheets")
                    or n.startswith("xl/activex") or n.endswith(".bin") and "printer" not in n
                    for n in names
                ):
                    return FileValidationResult(
                        False, safe_name, XLSX_MIME, "macro_workbook",
                        "Blocked Excel file containing macros/active content. "
                        "Please upload a plain .xlsx datesheet (no macros)."
                    )
                content_types = zf.read("[Content_Types].xml")[:65536].lower()
                if b"macroenabled" in content_types or b"vbaproject" in content_types:
                    return FileValidationResult(
                        False, safe_name, XLSX_MIME, "macro_workbook",
                        "Blocked macro-enabled Excel workbook. Please upload a plain .xlsx datesheet."
                    )
        except zipfile.BadZipFile:
            return FileValidationResult(
                False, safe_name, "spoofed", "magic_mismatch",
                "Magic-byte mismatch: file is not a readable .xlsx workbook."
            )
        detected = XLSX_MIME

    return FileValidationResult(True, safe_name, detected, None, "File verified clean via magic-byte and active-content scan.")


# =============================================================================
# 4. TAMPER-EVIDENT HASH-CHAINED AUDIT LOGGING
# =============================================================================
def _compute_audit_entry_hash(
    prev_hash: str,
    user_id: Optional[int],
    event_type: str,
    severity: str,
    ip_address: Optional[str],
    details_json: Optional[str],
    created_at_iso: str,
) -> str:
    payload = f"{prev_hash}|{user_id or 0}|{event_type}|{severity}|{ip_address or ''}|{details_json or ''}|{created_at_iso}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def extract_client_ip(request: Optional[Request]) -> str:
    if not request:
        return "internal"
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "unknown")[:64]


def record_security_event(
    db: Session,
    user_id: Optional[int],
    event_type: str,
    severity: str = "info",
    details: Optional[Dict[str, Any]] = None,
    request: Optional[Request] = None,
) -> Optional[SecurityAuditLog]:
    """Appends an immutable, SHA-256 hash-chained record to security_audit_logs."""
    try:
        last_entry = db.query(SecurityAuditLog).order_by(SecurityAuditLog.id.desc()).first()
        prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH

        now = datetime.utcnow().replace(microsecond=0)
        created_iso = now.isoformat()
        ip_addr = extract_client_ip(request)
        ua = (request.headers.get("user-agent", "")[:250] if request else "AgentWorker")

        safe_details = {}
        if details:
            for k, v in details.items():
                safe_details[k] = mask_sensitive_text(v) if isinstance(v, str) else v
        details_str = json.dumps(safe_details, sort_keys=True) if safe_details else None

        entry_hash = _compute_audit_entry_hash(
            prev_hash=prev_hash,
            user_id=user_id,
            event_type=event_type,
            severity=severity,
            ip_address=ip_addr,
            details_json=details_str,
            created_at_iso=created_iso,
        )

        row = SecurityAuditLog(
            user_id=user_id,
            event_type=event_type,
            severity=severity,
            ip_address=ip_addr,
            user_agent=ua,
            details_json=details_str,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=now,
        )
        db.add(row)
        db.commit()
        return row
    except Exception as e:
        db.rollback()
        print(f"[SECURITY AUDIT ERROR] {e}")
        return None


def verify_audit_chain(db: Session) -> Dict[str, Any]:
    """
    Cryptographically verifies the entire SecurityAuditLog hash chain from genesis to head.
    Detects any row tampering, insertion, or deletion.
    """
    rows = db.query(SecurityAuditLog).order_by(SecurityAuditLog.id.asc()).all()
    if not rows:
        return {
            "valid": True,
            "total_entries": 0,
            "verified_entries": 0,
            "broken_at_id": None,
            "head_hash": GENESIS_HASH,
            "message": "Audit ledger initialized at genesis (0 entries).",
        }

    expected_prev = GENESIS_HASH
    verified = 0
    for row in rows:
        if row.prev_hash != expected_prev:
            return {
                "valid": False,
                "total_entries": len(rows),
                "verified_entries": verified,
                "broken_at_id": row.id,
                "head_hash": rows[-1].entry_hash,
                "message": f"Chain break detected at audit entry #{row.id}: prev_hash mismatch.",
            }
        created_iso = row.created_at.replace(microsecond=0).isoformat()
        recomputed = _compute_audit_entry_hash(
            prev_hash=row.prev_hash,
            user_id=row.user_id,
            event_type=row.event_type,
            severity=row.severity,
            ip_address=row.ip_address,
            details_json=row.details_json,
            created_at_iso=created_iso,
        )
        if not hmac.compare_digest(row.entry_hash, recomputed):
            return {
                "valid": False,
                "total_entries": len(rows),
                "verified_entries": verified,
                "broken_at_id": row.id,
                "head_hash": rows[-1].entry_hash,
                "message": f"Tampering detected at audit entry #{row.id}: entry_hash mismatch.",
            }
        expected_prev = row.entry_hash
        verified += 1

    return {
        "valid": True,
        "total_entries": len(rows),
        "verified_entries": verified,
        "broken_at_id": None,
        "head_hash": rows[-1].entry_hash,
        "message": f"All {verified} audit ledger entries cryptographically verified intact.",
    }


def record_security_incident(
    db: Session,
    user_id: int,
    source_type: str,
    source_ref: str,
    threat_type: str,
    severity: str,
    risk_score: int,
    indicators: List[str],
    action_taken: str,
    request: Optional[Request] = None,
) -> Optional[SecurityIncident]:
    try:
        inc = SecurityIncident(
            user_id=user_id,
            source_type=source_type,
            source_ref=(source_ref or "")[:250],
            threat_type=threat_type,
            severity=severity,
            risk_score=risk_score,
            indicators_json=json.dumps(indicators),
            action_taken=action_taken,
        )
        db.add(inc)
        db.commit()
        record_security_event(
            db, user_id, "incident_detected", severity=severity,
            details={
                "source_type": source_type,
                "threat_type": threat_type,
                "risk_score": risk_score,
                "action": action_taken,
            },
            request=request,
        )
        return inc
    except Exception as e:
        db.rollback()
        print(f"[INCIDENT LOG ERROR] {e}")
        return None


# =============================================================================
# 5. PIN HASHING & RFC 6238 TOTP (2FA)
# =============================================================================
def hash_pin(pin: str) -> str:
    """Hashes a 4-8 digit security PIN (or account password) with PBKDF2-HMAC-SHA256 (200k iterations)."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, 200_000)
    return f"pbkdf2_sha256$200000${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_pin(pin: str, stored_hash: Optional[str]) -> bool:
    if not pin or not stored_hash:
        return False
    try:
        algo, iter_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt_b64)
        expected_dk = base64.b64decode(dk_b64)
        candidate_dk = hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, int(iter_str))
        return hmac.compare_digest(candidate_dk, expected_dk)
    except Exception:
        return False


def hash_password(password: str) -> str:
    """Hashes a user account password with PBKDF2-HMAC-SHA256."""
    return hash_pin(password)


def verify_password(password: str, stored_hash: Optional[str]) -> bool:
    """Constant-time verification of a user password against its PBKDF2 hash."""
    return verify_pin(password, stored_hash)


def generate_totp_secret() -> str:
    """Generates a 160-bit Base32 TOTP secret compatible with Google Authenticator."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def get_totp_uri(email: str, secret: str, issuer: str = "ScheduleAgent") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def compute_totp(secret: str, for_time: Optional[int] = None, interval: int = 30) -> str:
    """Computes a 6-digit RFC 6238 TOTP code."""
    normalized = secret.upper().replace(" ", "")
    padding = "=" * ((8 - len(normalized) % 8) % 8)
    key = base64.b32decode(normalized + padding, casefold=True)
    counter = int((for_time if for_time is not None else time.time()) // interval)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % 1_000_000).zfill(6)


def verify_totp(secret: str, code: str, window: int = 1) -> bool:
    """Verifies a 6-digit TOTP code allowing +-window 30s steps for clock drift."""
    clean_code = (code or "").strip().replace(" ", "")
    if not clean_code.isdigit() or len(clean_code) != 6:
        return False
    now = int(time.time())
    for step in range(-window, window + 1):
        candidate = compute_totp(secret, for_time=now + (step * 30))
        if hmac.compare_digest(candidate, clean_code):
            return True
    return False


# =============================================================================
# 6. KEY ROTATION & ENCRYPTED BACKUP EXPORT / IMPORT
# =============================================================================
def rotate_user_encryption_key(db: Session, user: User, request: Optional[Request] = None) -> Dict[str, Any]:
    """
    Rotates the user's derived Fernet encryption epoch (N -> N+1) and re-encrypts
    OAuth refresh tokens, TOTP secrets, and encrypted at-rest PII records.
    """
    settings = user.settings
    if not settings:
        settings = UserSettings(user_id=user.id)
        db.add(settings)
        db.flush()

    old_epoch = settings.encryption_key_epoch or 1
    new_epoch = old_epoch + 1
    reencrypted_items = 0

    # 1. Re-encrypt OAuth refresh token
    if user.token and user.token.encrypted_refresh_token:
        plain = decrypt_token(user.token.encrypted_refresh_token, epoch=old_epoch)
        if plain:
            user.token.encrypted_refresh_token = encrypt_token(plain, epoch=new_epoch)
            reencrypted_items += 1

    # 1b. Re-encrypt OAuth access token (also upgrades legacy plaintext rows)
    if user.token and user.token.access_token:
        plain_access = decrypt_access_token(user.token.access_token, epoch=old_epoch)
        if plain_access:
            user.token.access_token = encrypt_access_token(plain_access, epoch=new_epoch)
            reencrypted_items += 1

    # 2. Re-encrypt TOTP secret
    if settings.totp_secret_enc:
        plain_totp = decrypt_token(settings.totp_secret_enc, epoch=old_epoch)
        if plain_totp:
            settings.totp_secret_enc = encrypt_token(plain_totp, epoch=new_epoch)
            reencrypted_items += 1

    # 3. Re-encrypt stored email snippets & event descriptions
    for em in db.query(ProcessedEmail).filter(ProcessedEmail.user_id == user.id).all():
        if em.snippet:
            plain_snip = decrypt_pii(em.snippet, epoch=old_epoch)
            em.snippet = encrypt_pii(plain_snip, epoch=new_epoch)
            reencrypted_items += 1

    for ev in db.query(ExtractedEvent).filter(ExtractedEvent.user_id == user.id).all():
        if ev.description:
            plain_desc = decrypt_pii(ev.description, epoch=old_epoch)
            ev.description = encrypt_pii(plain_desc, epoch=new_epoch)
            reencrypted_items += 1

    settings.encryption_key_epoch = new_epoch
    db.commit()

    record_security_event(
        db, user.id, "key_rotated", severity="info",
        details={"old_epoch": old_epoch, "new_epoch": new_epoch, "reencrypted_items": reencrypted_items},
        request=request,
    )

    return {
        "old_epoch": old_epoch,
        "new_epoch": new_epoch,
        "reencrypted_items": reencrypted_items,
    }


def _derive_passphrase_fernet(passphrase: str, salt: bytes) -> Fernet:
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000, dklen=32)
    return Fernet(base64.urlsafe_b64encode(key))


def export_encrypted_backup(db: Session, user: User, passphrase: str) -> bytes:
    """Creates a PBKDF2+Fernet encrypted JSON backup of the user's events & settings."""
    if not passphrase or len(passphrase) < 6:
        raise ValueError("Backup passphrase must be at least 6 characters.")

    epoch = (user.settings.encryption_key_epoch if user.settings else 1) or 1
    events = db.query(ExtractedEvent).filter(ExtractedEvent.user_id == user.id).all()

    payload = {
        "format": "ScheduleAgentBackup-v1",
        "exported_at": datetime.utcnow().isoformat(),
        "user_email": user.email,
        "events": [
            {
                "title": ev.title,
                "event_type": ev.event_type,
                "course": ev.course,
                "date": ev.date,
                "start_time": ev.start_time,
                "end_time": ev.end_time,
                "location": ev.location,
                "description": decrypt_pii(ev.description or "", epoch=epoch),
                "confidence": ev.confidence,
                "priority": ev.priority,
                "status": ev.status,
                "dedupe_hash": ev.dedupe_hash,
            }
            for ev in events
        ],
    }

    salt = secrets.token_bytes(16)
    cipher = _derive_passphrase_fernet(passphrase, salt)
    token = cipher.encrypt(json.dumps(payload).encode("utf-8"))

    envelope = {
        "magic": "SAGENT_ENC_V1",
        "kdf": "PBKDF2-HMAC-SHA256-200000",
        "cipher": "Fernet-AES128-CBC-HMAC-SHA256",
        "salt": base64.b64encode(salt).decode("ascii"),
        "ciphertext": token.decode("ascii"),
    }
    return json.dumps(envelope, indent=2).encode("utf-8")


def import_encrypted_backup(db: Session, user: User, raw_bytes: bytes, passphrase: str) -> int:
    """Decrypts an authenticated backup envelope and restores non-duplicate events."""
    try:
        envelope = json.loads(raw_bytes.decode("utf-8"))
        if envelope.get("magic") != "SAGENT_ENC_V1":
            raise ValueError("Invalid backup file format.")
        salt = base64.b64decode(envelope["salt"])
        cipher = _derive_passphrase_fernet(passphrase, salt)
        decrypted = cipher.decrypt(envelope["ciphertext"].encode("ascii"))
        data = json.loads(decrypted.decode("utf-8"))
    except InvalidToken:
        raise ValueError("Incorrect passphrase or tampered backup file (HMAC verification failed).")
    except Exception as e:
        raise ValueError(f"Failed to decrypt backup: {e}")

    settings = user.settings
    epoch = (settings.encryption_key_epoch if settings else 1) or 1
    encrypt_at_rest = settings.encrypt_pii_at_rest if settings else True

    existing_hashes = {
        h[0] for h in db.query(ExtractedEvent.dedupe_hash)
        .filter(ExtractedEvent.user_id == user.id)
        .all()
    }

    restored = 0
    for item in data.get("events", []):
        d_hash = item.get("dedupe_hash")
        if d_hash and d_hash in existing_hashes:
            continue
        # A backup file is untrusted input: sanitize text fields exactly
        # like every other event-creation path (stored-XSS defence).
        desc = sanitize_event_text(item.get("description") or "") or ""
        if desc and encrypt_at_rest:
            desc = encrypt_pii(desc, epoch=epoch)
        ev = ExtractedEvent(
            user_id=user.id,
            title=sanitize_event_text(
                item.get("title") or "Restored Event", fallback="Restored Event"
            ),
            event_type=sanitize_event_text(
                item.get("event_type") or "notice", fallback="notice"
            ),
            course=sanitize_event_text(item.get("course")),
            date=item.get("date", datetime.utcnow().strftime("%Y-%m-%d")),
            start_time=item.get("start_time"),
            end_time=item.get("end_time"),
            location=sanitize_event_text(item.get("location")),
            description=desc,
            confidence=item.get("confidence", 0.8),
            priority=item.get("priority", "medium"),
            status=item.get("status", "pending"),
            dedupe_hash=d_hash,
        )
        db.add(ev)
        if d_hash:
            existing_hashes.add(d_hash)
        restored += 1

    db.commit()
    return restored


# =============================================================================
# 7. RATE LIMITER, CSRF PROTECTION & SESSION MANAGEMENT
# =============================================================================
class SlidingWindowRateLimiter:
    """In-memory per-IP/route sliding-window rate limiter to mitigate brute force & DoS."""

    def __init__(self):
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_seconds: int = 60) -> Tuple[bool, int]:
        now = time.time()
        cutoff = now - window_seconds
        dq = self._buckets[key]
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= limit:
            retry_after = max(1, int(dq[0] + window_seconds - now) + 1)
            return False, retry_after
        dq.append(now)
        return True, 0


rate_limiter = SlidingWindowRateLimiter()


# --- Per-account login lockout ---------------------------------------------
# The per-IP limiter above slows one source; this stops a distributed
# password-guessing run against one account. State is DB-backed (survives
# restarts / multiple instances) and keyed by email hash for existing and
# non-existing addresses alike (enumeration-safe).

def _login_email_hash(email: str) -> str:
    return hashlib.sha256((email or "").strip().lower().encode()).hexdigest()


def login_lockout_remaining_seconds(db: Session, email: str,
                                    now: Optional[datetime] = None) -> int:
    """Seconds left on this email's lockout, 0 if not locked."""
    now = now or datetime.utcnow()
    row = db.query(LoginLockout).filter(
        LoginLockout.email_hash == _login_email_hash(email)).first()
    if row and row.locked_until and row.locked_until > now:
        return max(1, int((row.locked_until - now).total_seconds()) + 1)
    return 0


def record_failed_login(db: Session, email: str,
                        now: Optional[datetime] = None) -> Tuple[bool, int]:
    """Count one wrong password. Returns (now_locked, retry_after_seconds).

    Lock starts at LOGIN_MAX_FAILED_ATTEMPTS consecutive failures for
    LOGIN_LOCKOUT_MINUTES and doubles per further failure, capped at
    LOGIN_LOCKOUT_MAX_MINUTES. Caller commits.
    """
    now = now or datetime.utcnow()
    email_hash = _login_email_hash(email)
    row = db.query(LoginLockout).filter(
        LoginLockout.email_hash == email_hash).first()
    if row is None:
        row = LoginLockout(email_hash=email_hash, failed_count=0)
        db.add(row)
    row.failed_count = (row.failed_count or 0) + 1
    row.last_failed_at = now
    row.updated_at = now
    threshold = app_config.LOGIN_MAX_FAILED_ATTEMPTS
    if row.failed_count >= threshold:
        over = row.failed_count - threshold
        minutes = min(app_config.LOGIN_LOCKOUT_MINUTES * (2 ** over),
                      app_config.LOGIN_LOCKOUT_MAX_MINUTES)
        row.locked_until = now + timedelta(minutes=minutes)
        db.flush()
        return True, minutes * 60
    row.locked_until = None
    db.flush()
    return False, 0


def reset_login_lockout(db: Session, email: str) -> None:
    """Clear failure state after a successful login / password reset."""
    row = db.query(LoginLockout).filter(
        LoginLockout.email_hash == _login_email_hash(email)).first()
    if row is not None:
        db.delete(row)
        db.flush()


def get_or_create_csrf_token(request: Request) -> str:
    token = request.session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        request.session["csrf_token"] = token
    return token


def rotate_session_for_login(request: Request) -> str:
    """Rotate the session at login (fixation defence).

    Drops every pre-login value (old sid, CSRF token, OAuth/TOTP leftovers)
    and issues a fresh CSRF token. register_user_session() then adds a new
    server-side sid. Call this immediately before setting user_id on login.
    Returns the new CSRF token.
    """
    request.session.clear()
    token = secrets.token_urlsafe(32)
    request.session["csrf_token"] = token
    return token


def verify_csrf_token(request: Request, submitted_token: Optional[str] = None) -> None:
    """Validates CSRF token when a browser session cookie is present."""
    # Only enforce CSRF when browser session cookie is active
    if not request.cookies.get("assistant_session"):
        return
    expected = request.session.get("csrf_token")
    candidate = submitted_token or request.headers.get("x-csrf-token")
    if not expected or not candidate or not hmac.compare_digest(expected, candidate):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF validation failed. Refresh the page and try again.",
        )


def _summarize_user_agent(ua: str) -> str:
    if not ua:
        return "Unknown Device"
    os_name = "Windows" if "Windows" in ua else ("Android" if "Android" in ua else ("iPhone/iOS" if "iPhone" in ua or "iPad" in ua else ("Mac" if "Mac" in ua else "Linux/Other")))
    browser = "Edge" if "Edg/" in ua else ("Chrome" if "Chrome/" in ua else ("Firefox" if "Firefox/" in ua else ("Safari" if "Safari/" in ua else "Browser")))
    return f"{browser} on {os_name}"


def register_user_session(db: Session, user: User, request: Request) -> str:
    """Creates a tracked server-side UserSession record for active device & timeout control."""
    session_id = secrets.token_urlsafe(24)
    ip_addr = extract_client_ip(request)
    ua = request.headers.get("user-agent", "")
    ua_hash = hashlib.sha256(ua.encode("utf-8")).hexdigest()[:32]
    timeout_mins = (user.settings.session_timeout_minutes if user.settings else 120) or 120

    # Anomaly detection: check if IP differs from previous active sessions
    prev_active = db.query(UserSession).filter(
        UserSession.user_id == user.id,
        UserSession.is_active == True,
    ).order_by(UserSession.last_seen_at.desc()).first()

    if prev_active and prev_active.ip_address and prev_active.ip_address != ip_addr:
        record_security_incident(
            db, user.id, "auth", "login", "anomaly", "medium", 45,
            [f"New login IP detected: {ip_addr} (previous: {prev_active.ip_address})"],
            "flagged", request=request,
        )

    now = datetime.utcnow()
    idle_expiry = now + timedelta(minutes=timeout_mins)
    absolute_expiry = _absolute_session_deadline(now)
    rec = UserSession(
        user_id=user.id,
        session_id=session_id,
        ip_address=ip_addr,
        user_agent_hash=ua_hash,
        device_label=_summarize_user_agent(ua),
        is_active=True,
        created_at=now,
        last_seen_at=now,
        expires_at=min(idle_expiry, absolute_expiry) if absolute_expiry else idle_expiry,
    )
    db.add(rec)
    db.commit()

    request.session["sid"] = session_id
    # Absolute-lifetime anchor, also used for legacy sid-less cookies.
    request.session["auth_created_at"] = int(now.timestamp())
    # Always regenerate the CSRF token with the new session id - a token
    # issued to the anonymous/pre-login session must not survive login.
    request.session["csrf_token"] = secrets.token_urlsafe(32)
    return session_id


def _absolute_session_deadline(created_at: datetime) -> Optional[datetime]:
    """Hard cap on a login's lifetime (SESSION_ABSOLUTE_MAX_DAYS; 0 = off)."""
    max_days = getattr(app_config, "SESSION_ABSOLUTE_MAX_DAYS", 7)
    if not max_days or max_days <= 0:
        return None
    return created_at + timedelta(days=max_days)


def validate_active_session(db: Session, user: User, request: Request) -> bool:
    """Checks idle expiry, absolute expiry & revocation for sessions.

    The idle window slides with activity, but the absolute deadline
    (login time + SESSION_ABSOLUTE_MAX_DAYS) never moves: an active session
    still dies at the cap and the user must sign in again.
    """
    now = datetime.utcnow()
    sid = request.session.get("sid")
    if not sid:
        # Legacy cookie without sid: enforce the absolute cap from the
        # login anchor if present; grandfather pre-upgrade cookies by
        # starting their clock now instead of logging everyone out.
        anchor = request.session.get("auth_created_at")
        if anchor:
            deadline = _absolute_session_deadline(datetime.utcfromtimestamp(int(anchor)))
            if deadline and now > deadline:
                return False
        else:
            request.session["auth_created_at"] = int(now.timestamp())
        return True
    rec = db.query(UserSession).filter(
        UserSession.user_id == user.id,
        UserSession.session_id == sid,
    ).first()
    if not rec or not rec.is_active:
        return False
    absolute_deadline = _absolute_session_deadline(rec.created_at) if rec.created_at else None
    if absolute_deadline and now > absolute_deadline:
        rec.is_active = False
        db.commit()
        record_security_event(
            db, user.id, "session_absolute_expired", "info",
            {"max_days": getattr(app_config, "SESSION_ABSOLUTE_MAX_DAYS", 7)},
            request=request,
        )
        return False
    if rec.expires_at and now > rec.expires_at:
        rec.is_active = False
        db.commit()
        return False
    # Extend sliding idle window, never past the absolute deadline.
    timeout_mins = (user.settings.session_timeout_minutes if user.settings else 120) or 120
    rec.last_seen_at = now
    idle_expiry = now + timedelta(minutes=timeout_mins)
    rec.expires_at = min(idle_expiry, absolute_deadline) if absolute_deadline else idle_expiry
    db.commit()
    return True


def revoke_all_user_sessions(db: Session, user_id: int, except_sid: Optional[str] = None) -> int:
    q = db.query(UserSession).filter(UserSession.user_id == user_id, UserSession.is_active == True)
    if except_sid:
        q = q.filter(UserSession.session_id != except_sid)
    count = 0
    for s in q.all():
        s.is_active = False
        count += 1
    db.commit()
    return count


# =============================================================================
# 8. ACCOUNT TOKENS: EMAIL VERIFICATION & PASSWORD RESET
# =============================================================================
TOKEN_PURPOSE_EMAIL_VERIFY = "email_verify"
TOKEN_PURPOSE_PASSWORD_RESET = "password_reset"


def _hash_auth_token(raw_token: str) -> str:
    return hashlib.sha256((raw_token or "").encode("utf-8")).hexdigest()


def create_auth_token(db: Session, user: User, purpose: str, ttl: timedelta) -> str:
    """Issue a single-use token; only its SHA-256 hash is stored.

    Issuing a new token invalidates every earlier unused token for the same
    purpose, so only the most recent email link works.
    """
    now = datetime.utcnow()
    db.query(AuthToken).filter(
        AuthToken.user_id == user.id,
        AuthToken.purpose == purpose,
        AuthToken.used_at.is_(None),
    ).update({"used_at": now}, synchronize_session=False)
    raw_token = secrets.token_urlsafe(32)
    db.add(AuthToken(
        user_id=user.id,
        purpose=purpose,
        token_hash=_hash_auth_token(raw_token),
        expires_at=now + ttl,
        created_at=now,
    ))
    db.commit()
    return raw_token


def peek_auth_token(db: Session, raw_token: str, purpose: str) -> Optional[AuthToken]:
    """Return the token row if it exists, is unused and unexpired (no consume)."""
    if not raw_token:
        return None
    rec = db.query(AuthToken).filter(
        AuthToken.token_hash == _hash_auth_token(raw_token),
        AuthToken.purpose == purpose,
    ).first()
    if not rec or rec.used_at is not None:
        return None
    if rec.expires_at and datetime.utcnow() > rec.expires_at:
        return None
    return rec


def consume_auth_token(db: Session, raw_token: str, purpose: str) -> Optional[User]:
    """Validate + burn a token (single-use). Returns its user or None."""
    rec = peek_auth_token(db, raw_token, purpose)
    if not rec:
        return None
    now = datetime.utcnow()
    rec.used_at = now
    # Any other outstanding links for this purpose die with it.
    db.query(AuthToken).filter(
        AuthToken.user_id == rec.user_id,
        AuthToken.purpose == purpose,
        AuthToken.used_at.is_(None),
    ).update({"used_at": now}, synchronize_session=False)
    user = db.query(User).filter(User.id == rec.user_id).first()
    db.commit()
    return user


def send_verification_email(db: Session, user: User) -> bool:
    """Create a verification token and email the link (best effort)."""
    from app import mailer

    ttl_hours = getattr(app_config, "EMAIL_VERIFICATION_TOKEN_TTL_HOURS", 24)
    raw_token = create_auth_token(
        db, user, TOKEN_PURPOSE_EMAIL_VERIFY, timedelta(hours=ttl_hours)
    )
    link = f"{app_config.PUBLIC_BASE_URL}/auth/verify-email?token={quote(raw_token)}"
    body = (
        f"Assalam-o-Alaikum {user.name or ''},\n\n"
        "Please verify your ScheduleAgent account email by opening this link:\n"
        f"{link}\n\n"
        f"The link expires in {ttl_hours} hours and can be used once. "
        "If you did not create this account, ignore this email.\n"
    )
    return mailer.send_email(user.email, "Verify your ScheduleAgent email", body)


def send_password_reset_email(db: Session, user: User) -> bool:
    """Create a password-reset token and email the link (best effort)."""
    from app import mailer

    ttl_minutes = getattr(app_config, "PASSWORD_RESET_TOKEN_TTL_MINUTES", 60)
    raw_token = create_auth_token(
        db, user, TOKEN_PURPOSE_PASSWORD_RESET, timedelta(minutes=ttl_minutes)
    )
    link = f"{app_config.PUBLIC_BASE_URL}/auth/reset-password?token={quote(raw_token)}"
    body = (
        f"Assalam-o-Alaikum {user.name or ''},\n\n"
        "A password reset was requested for your ScheduleAgent account. "
        "Open this link to choose a new password:\n"
        f"{link}\n\n"
        f"The link expires in {ttl_minutes} minutes and can be used once. "
        "If you did not request this, ignore this email - your password "
        "will not change.\n"
    )
    return mailer.send_email(user.email, "Reset your ScheduleAgent password", body)


# =============================================================================
# 10. SECURITY DASHBOARD, THREAT CHECKER, REPORT EXPORT & LOGIN ACTIVITY
# =============================================================================
# Visible Information-Security surfaces for the Security Center. Everything
# here is scoped to one user id; checker input is inspected in memory only
# and is never stored or executed.

MALICIOUS_FILE_THREAT_TYPES = {
    "dangerous_extension", "malware_pdf", "magic_mismatch", "macro_workbook",
    "zip_bomb", "zip_traversal", "malicious_upload", "malicious_attachment",
    "unsupported_type", "invalid_filename", "empty_file", "size_limit",
}
LOGIN_EVENT_TYPES = (
    "auth_login", "auth_login_failed", "auth_account_locked",
    "auth_login_locked", "auth_login_blocked_unverified",
)
_LOGIN_LABELS = {
    "auth_login": ("Successful login", True),
    "auth_login_failed": ("Failed login attempt", False),
    "auth_account_locked": ("Account locked (too many failures)", False),
    "auth_login_locked": ("Login blocked while locked", False),
    "auth_login_blocked_unverified": ("Login blocked (email not verified)", False),
}


def mask_ip_address(ip: Optional[str]) -> str:
    """Partially mask an IP for display: 203.0.113.7 -> 203.0.*.*"""
    text = (ip or "").strip()
    if not text or text in ("internal", "unknown"):
        return text or "unknown"
    if ":" in text:  # IPv6: keep first two groups only
        parts = text.split(":")
        return ":".join(parts[:2]) + ":*:*:*:*"
    parts = text.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.{parts[1]}.*.*"
    return "masked"


def security_dashboard_stats(db: Session, user_id: int) -> Dict[str, Any]:
    """Per-user threat counts for the Security Dashboard cards + bar chart."""
    incidents = db.query(SecurityIncident).filter(
        SecurityIncident.user_id == user_id
    ).all()
    login_rows = db.query(SecurityAuditLog).filter(
        SecurityAuditLog.user_id == user_id,
        SecurityAuditLog.event_type.in_(
            ["auth_login_failed", "auth_account_locked", "auth_login_locked"]),
    ).count()

    def count(predicate) -> int:
        return sum(1 for i in incidents if predicate(i))

    categories = [
        ("🎣", "Phishing blocked",
         count(lambda i: i.threat_type in ("phishing", "spoofing"))),
        ("🧠", "Prompt injection blocked",
         count(lambda i: i.threat_type == "prompt_injection")),
        ("📭", "Spam rejected",
         count(lambda i: i.threat_type == "spam_or_irrelevant")),
        ("🔢", "OTP / code emails rejected",
         count(lambda i: i.threat_type == "verification_code")),
        ("🦠", "Malicious files blocked",
         count(lambda i: i.source_type == "upload"
               or i.threat_type in MALICIOUS_FILE_THREAT_TYPES)),
        ("🔐", "Failed logins / lockouts", login_rows),
    ]
    max_count = max([c for _, _, c in categories] + [0])
    bars = [
        {
            "icon": icon, "label": label, "count": c,
            "percent": round(c * 100 / max_count) if max_count else 0,
        }
        for icon, label, c in categories
    ]
    risks = [i.risk_score or 0 for i in incidents]
    return {
        "phishing_blocked": categories[0][2],
        "prompt_injection_blocked": categories[1][2],
        "spam_rejected": categories[2][2],
        "otp_rejected": categories[3][2],
        "malicious_files_blocked": categories[4][2],
        "failed_logins_lockouts": login_rows,
        "total_incidents": len(incidents),
        "total_blocked": count(
            lambda i: i.action_taken in ("blocked", "rejected", "quarantined")),
        "highest_risk": max(risks) if risks else 0,
        "average_risk": round(sum(risks) / len(risks)) if risks else 0,
        "bars": bars,
    }


def login_activity(db: Session, user_id: int, limit: int = 20) -> List[Dict[str, Any]]:
    """Recent login successes/failures/lockouts for one user (IP masked)."""
    rows = db.query(SecurityAuditLog).filter(
        SecurityAuditLog.user_id == user_id,
        SecurityAuditLog.event_type.in_(LOGIN_EVENT_TYPES),
    ).order_by(SecurityAuditLog.id.desc()).limit(limit).all()
    activity = []
    for row in rows:
        label, success = _LOGIN_LABELS.get(row.event_type, (row.event_type, False))
        method = ""
        try:
            method = (json.loads(row.details_json) or {}).get("method", "") \
                if row.details_json else ""
        except Exception:
            method = ""
        activity.append({
            "label": label,
            "success": success,
            "method": method,
            "time": row.created_at.strftime("%Y-%m-%d %H:%M") if row.created_at else "",
            "ip_masked": mask_ip_address(row.ip_address),
            "device": _summarize_user_agent(row.user_agent or ""),
        })
    return activity


def _csv_safe_cell(value: Any) -> str:
    """Mask secrets/codes and neutralise spreadsheet formula injection."""
    text = mask_sensitive_text("" if value is None else str(value))
    if text.lstrip()[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def build_security_report_csv(db: Session, user_id: int, limit: int = 1000) -> str:
    """CSV of one user's security incidents. No tokens/secrets; OTP masked."""
    import csv as _csv

    incidents = db.query(SecurityIncident).filter(
        SecurityIncident.user_id == user_id
    ).order_by(SecurityIncident.created_at.desc()).limit(limit).all()
    buf = io.StringIO()
    writer = _csv.writer(buf)
    writer.writerow(["date_utc", "threat_type", "source", "risk_score",
                     "severity", "action_taken", "reason"])
    for inc in incidents:
        try:
            indicators = json.loads(inc.indicators_json) if inc.indicators_json else []
        except Exception:
            indicators = []
        writer.writerow([
            inc.created_at.strftime("%Y-%m-%d %H:%M:%S") if inc.created_at else "",
            _csv_safe_cell(inc.threat_type),
            _csv_safe_cell(inc.source_type),
            inc.risk_score or 0,
            _csv_safe_cell(inc.severity),
            _csv_safe_cell(inc.action_taken),
            _csv_safe_cell("; ".join(_csv_safe_cell(x) for x in indicators)),
        ])
    return buf.getvalue()


_CHECKER_EXTRA_PATTERNS = [
    (r"\b(bit\.ly|tinyurl\.com|t\.co|rb\.gy|cutt\.ly)\b",
     "Shortened link hides the real destination", 25),
    (r"https?://[^\s/]+\.(xyz|top|click|zip|mov|tk|ml|ga|cf)\b",
     "Link uses a high-abuse domain ending", 25),
    (r"(share|send|enter|tell|give)\s+(me\s+)?(your\s+)?(otp|verification code|one[- ]time code|pin|password)\b",
     "Asks you to share a code, PIN or password", 40),
    (r"\b(urgent|immediately|within\s+\d+\s*(hours?|minutes?)|last chance|act now)\b",
     "Creates false urgency to rush you", 15),
]


def check_text_security(text: str, strict_mode: bool = True) -> Dict[str, Any]:
    """Verdict for pasted email/link text. Inspected only; never stored."""
    report = scan_email_security(
        subject="", sender="", body_text=text or "", strict_mode=strict_mode)
    indicators = list(report.indicators)
    score = report.risk_score
    for pattern, label, points in _CHECKER_EXTRA_PATTERNS:
        if re.search(pattern, text or "", flags=re.IGNORECASE):
            indicators.append(label)
            score += points
    if re.search(r"\b(verification code|security code|otp|one[- ]time code)\b",
                 text or "", flags=re.IGNORECASE) and not any(
                     "share a code" in i for i in indicators):
        indicators.append(
            "Contains a one-time code - never share it with anyone")
        score += 30
    score = min(100, score)
    threshold = 65 if strict_mode else 80
    if score >= threshold:
        verdict = "Blocked"
    elif score >= 25 or indicators:
        verdict = "Suspicious"
    else:
        verdict = "Safe"
    if not indicators:
        indicators = ["No phishing, prompt-injection or spoofing signs found."]
    return {
        "kind": "text",
        "verdict": verdict,
        "risk_score": score,
        "reasons": indicators,
        "masked_preview": mask_sensitive_text((text or "")[:500]),
    }


def check_file_security(filename: str, content_bytes: bytes,
                        content_type: str = "") -> Dict[str, Any]:
    """Verdict for an uploaded file. Bytes are inspected, never stored/run."""
    val = validate_uploaded_file(filename or "upload", content_bytes or b"",
                                 content_type or "")
    if val.valid:
        verdict, score = "Safe", 5
        reasons = [val.reason,
                   "Only PDF, image and macro-free Excel files are accepted."]
    else:
        verdict = "Blocked"
        score = 90 if val.threat_type in (
            "dangerous_extension", "malware_pdf", "macro_workbook",
            "zip_bomb") else 70
        reasons = [val.reason]
    return {
        "kind": "file",
        "verdict": verdict,
        "risk_score": score,
        "reasons": reasons,
        "file_name": val.safe_filename,
        "detected_type": val.detected_type,
        "size_bytes": len(content_bytes or b""),
        "sha256": hashlib.sha256(content_bytes or b"").hexdigest(),
    }
