"""OCR production fallback tests.

Production (Vercel) has no Tesseract binary (health: tesseract_available
false), so:
- the OCR-unavailable warning must NOT show when Gemini Vision read the
  document successfully, and must show when nothing could read it;
- scanned PDFs (no embedded text) must have their pages rendered and
  sent to Gemini Vision when GEMINI_API_KEY is set, and must fail with a
  clear warning (no crash) when it is not.

All Gemini calls are mocked via httpx.Client; no real API key is used.
"""
import io
import json
import re

import pymupdf
import pytest
from fastapi.testclient import TestClient
from PIL import Image

import agent.extractor as extractor_module
import agent.perception as perception_module
from agent.perception import extract_text_and_vision_images
from app import config
from app.main import app

BASE = "http://localhost:8000"
EVENT_ITEMS = [{
    "title": "CSC262 Quiz", "event_type": "quiz", "course": "CSC262",
    "date": "2027-01-15", "start_time": "11:00", "end_time": "12:00",
    "location": "Room 305", "description": "from vision",
    "source_attachment": None,
}]


@pytest.fixture(autouse=True)
def clear_cache():
    extractor_module._EXTRACTION_CACHE.clear()
    yield
    extractor_module._EXTRACTION_CACHE.clear()


class _FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


def _install_fake_gemini(monkeypatch, response, captured):
    class FakeClient:
        def __init__(self, timeout=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, json=None, headers=None):
            captured["url"] = url
            captured["headers"] = headers or {}
            captured["json"] = json
            return response

    monkeypatch.setattr(extractor_module.httpx, "Client", FakeClient)


def _gemini_success():
    payload = {"candidates": [{"content": {"parts": [{"text": json.dumps(EVENT_ITEMS)}]}}]}
    return _FakeResponse(200, payload=payload)


def _logged_in_client(monkeypatch):
    monkeypatch.setattr(config, "DEMO_MODE", True)
    client = TestClient(app, base_url=BASE, follow_redirects=False)
    resp = client.get("/auth/demo-login")
    assert resp.status_code == 303, resp.text
    dash = client.get("/dashboard")
    assert dash.status_code == 200, dash.text
    csrf = re.search(r'<meta name="csrf-token" content="([^"]+)"', dash.text).group(1)
    return client, csrf


def _png_bytes():
    buf = io.BytesIO()
    Image.new("RGB", (400, 200), color="white").save(buf, format="PNG")
    return buf.getvalue()


def _scanned_pdf_bytes(pages=1):
    """PDF whose pages contain only an image (no embedded text)."""
    doc = pymupdf.open()
    png = _png_bytes()
    for _ in range(pages):
        page = doc.new_page(width=595, height=842)
        page.insert_image(pymupdf.Rect(0, 0, 595, 842), stream=png)
    data = doc.tobytes()
    doc.close()
    return data


def _text_pdf_bytes():
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text(
        (72, 72),
        "COURSE: CSC262 DATE: 2027-01-15 TIME: 11:00 AM - 12:00 PM\n"
        "Operating Systems Quiz 4 in Room 305. All students must bring "
        "their university ID cards to the examination hall.",
    )
    data = doc.tobytes()
    doc.close()
    return data


def _upload(client, csrf, filename, data, content_type):
    resp = client.post(
        "/api/upload-test",
        headers={"X-CSRF-Token": csrf},
        files={"file": (filename, io.BytesIO(data), content_type)},
        data={"subject": "Uploaded Schedule Document",
              "save_to_calendar": "false", "sync_to_google": "false"},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _inline_images(captured):
    parts = captured["json"]["contents"][0]["parts"]
    return [p["inline_data"] for p in parts if "inline_data" in p]


# (a) Photo + Tesseract unavailable + Gemini Vision success -> no warning
def test_photo_vision_success_no_ocr_warning(monkeypatch):
    monkeypatch.setattr(perception_module, "tesseract_available", lambda: False)
    monkeypatch.setattr(extractor_module, "GEMINI_API_KEY", "test-dummy-key")
    captured = {}
    _install_fake_gemini(monkeypatch, _gemini_success(), captured)
    client, csrf = _logged_in_client(monkeypatch)

    data = _upload(client, csrf, "notice.png", _png_bytes(), "image/png")
    assert data["ocr_warning"] is None
    assert data["warning"] is None
    assert data["ocr_status"] == "vision"
    assert data["vision_used"] is True
    assert data["events_count"] >= 1
    assert _inline_images(captured), "photo must be sent to Gemini Vision"


# (b) Photo + Tesseract unavailable + Gemini fails -> warning shows
def test_photo_both_fail_shows_warning(monkeypatch):
    monkeypatch.setattr(perception_module, "tesseract_available", lambda: False)
    monkeypatch.setattr(extractor_module, "GEMINI_API_KEY", "test-dummy-key")
    captured = {}
    _install_fake_gemini(monkeypatch, _FakeResponse(400), captured)
    client, csrf = _logged_in_client(monkeypatch)

    data = _upload(client, csrf, "notice.png", _png_bytes(), "image/png")
    assert data["ocr_warning"]
    assert data["ocr_status"] == "unavailable"
    assert data["events_count"] == 0


# (c) Scanned PDF + Gemini Vision success -> pages sent, event, no warning
def test_scanned_pdf_vision_success(monkeypatch):
    monkeypatch.setattr(perception_module, "tesseract_available", lambda: False)
    monkeypatch.setattr(extractor_module, "GEMINI_API_KEY", "test-dummy-key")
    captured = {}
    _install_fake_gemini(monkeypatch, _gemini_success(), captured)
    client, csrf = _logged_in_client(monkeypatch)

    data = _upload(client, csrf, "datesheet.pdf", _scanned_pdf_bytes(2), "application/pdf")
    assert data["ocr_warning"] is None
    assert data["ocr_status"] == "vision"
    assert data["vision_used"] is True
    assert data["events_count"] >= 1
    images = _inline_images(captured)
    assert len(images) == 2
    assert all(img["mime_type"] == "image/png" and img["data"] for img in images)


# (d) Scanned PDF + no Gemini key -> clear warning, no crash
def test_scanned_pdf_no_key_clear_warning(monkeypatch):
    monkeypatch.setattr(perception_module, "tesseract_available", lambda: False)
    monkeypatch.setattr(extractor_module, "GEMINI_API_KEY", "")
    client, csrf = _logged_in_client(monkeypatch)

    data = _upload(client, csrf, "datesheet.pdf", _scanned_pdf_bytes(1), "application/pdf")
    assert data["ocr_warning"]
    assert data["ocr_status"] == "unavailable"
    assert data["events_count"] == 0


# (e) Normal text PDF keeps working exactly as before (no key needed)
def test_text_pdf_still_works(monkeypatch):
    monkeypatch.setattr(perception_module, "tesseract_available", lambda: False)
    monkeypatch.setattr(extractor_module, "GEMINI_API_KEY", "")
    client, csrf = _logged_in_client(monkeypatch)

    data = _upload(client, csrf, "notice.pdf", _text_pdf_bytes(), "application/pdf")
    assert data["ocr_status"] == "ok"
    assert data["ocr_warning"] is None
    assert data["events_count"] >= 1


# Rendered-page caps: many-page scanned PDF stays bounded.
def test_scanned_pdf_vision_page_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(perception_module, "tesseract_available", lambda: False)
    path = tmp_path / "big-scan.pdf"
    path.write_bytes(_scanned_pdf_bytes(9))
    text, status, images = extract_text_and_vision_images(str(path), "application/pdf")
    assert status == "unavailable"
    assert 1 <= len(images) <= perception_module.VISION_MAX_PAGES
    assert all(mime == "image/png" for mime, _ in images)
    assert all(len(data) <= perception_module.VISION_MAX_IMAGE_BYTES for _, data in images)
    assert sum(len(data) for _, data in images) <= perception_module.VISION_MAX_TOTAL_BYTES
