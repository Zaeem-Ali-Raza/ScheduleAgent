"""Large all-classes timetable PDF: select only the target class page.

Regression: a 104-page timetable PDF (~100k chars) was concatenated and
sent whole to Gemini, which timed out / returned nothing, while a photo
of the single class page worked. Perception must pick the class page,
render it for Gemini Vision (grid layout), and ask for the class code
instead of silently returning zero events.
"""
import pymupdf
import pytest

from agent.perception import detect_class_code, extract_document, normalize_class_code

CLASSES = ["BCS-SP25-4A", "BCS-SP25-4B", "BCS-SP25-4C",
           "BSE-SP25-4A", "BBA-SP25-4A", "BEN-SP25-4A"]


@pytest.fixture()
def timetable_pdf(tmp_path):
    doc = pymupdf.open()
    for code in CLASSES:
        page = doc.new_page()
        page.insert_text((40, 40), f"Centralized Timetable Fall-2026\n{code}")
        page.insert_text((40, 90), "Tuesday 9:00 - 10:20 AM")
        page.insert_text((40, 110), f"SubjectFor{code} CS LAB-3 Teacher Name")
        page.insert_text((40, 140), "Wednesday 1:20 - 2:40 PM")
        page.insert_text((40, 160), f"OtherSubject{code} CS-5")
    path = tmp_path / "timetable.pdf"
    doc.save(str(path))
    doc.close()
    return str(path)


def test_class_code_helpers():
    assert normalize_class_code(" bcs - sp25 - 4b ") == "BCS-SP25-4B"
    assert detect_class_code("My timetable BCS-SP25-4B please") == "BCS-SP25-4B"
    assert detect_class_code("no class here") == ""


@pytest.mark.parametrize("typed", [
    "BCS-SP25-4B",   # as printed
    "SP25-BCS-4B",   # term first (the reported failure)
    "bcs sp25 4b",   # spaces, lower case
    "BCS/SP25/4B",   # slashes
    "BCSSP254B",     # no separators
    "4B-SP25-BCS",   # section first
    "4b bcs sp25",   # section, program, term
])
def test_flexible_class_code_variants_select_printed_page(timetable_pdf, typed):
    r = extract_document(timetable_pdf, "application/pdf", target_class=typed)
    assert r.status == "ok", (typed, r.warning)
    assert r.selected_pages == [2]
    # Canonical code is the one printed in the PDF, not the typed order.
    assert r.target_class == "BCS-SP25-4B"
    assert "SubjectForBCS-SP25-4B" in r.text
    assert "SubjectForBCS-SP25-4A" not in r.text


@pytest.mark.parametrize("hint", [
    "Timetable SP25-BCS-4C please",
    "mera timetable bcs sp25 4c hy",
    "Timetable BCSSP254C",
    "4C-SP25-BCS timetable",
])
def test_flexible_class_code_detected_from_hint(timetable_pdf, hint):
    assert detect_class_code(hint) == "BCS-SP25-4C"
    r = extract_document(timetable_pdf, "application/pdf", hint_text=hint)
    assert r.selected_pages == [3]
    assert r.target_class == "BCS-SP25-4C"


def test_target_class_selects_only_its_page_with_vision_image(timetable_pdf):
    r = extract_document(timetable_pdf, "application/pdf", target_class="BCS-SP25-4B")
    assert r.status == "ok"
    assert r.selected_pages == [2]
    assert r.target_class == "BCS-SP25-4B"
    assert "[PAGE 2 - BCS-SP25-4B]" in r.text
    assert "SubjectForBCS-SP25-4B" in r.text
    assert "SubjectForBCS-SP25-4A" not in r.text
    assert len(r.vision_images) == 1
    assert r.vision_images[0][0] == "image/png"
    assert len(r.vision_images[0][1]) > 1000


def test_class_detected_from_subject_hint(timetable_pdf):
    r = extract_document(timetable_pdf, "application/pdf",
                         hint_text="Timetable for BCS-SP25-4C")
    assert r.selected_pages == [3]
    assert "SubjectForBCS-SP25-4C" in r.text


def test_large_pdf_without_class_asks_for_class(timetable_pdf):
    r = extract_document(timetable_pdf, "application/pdf")
    assert r.text == ""
    assert "class/section" in r.warning
    assert "BCS-SP25-4B" in r.warning


def test_unknown_class_warns_instead_of_wrong_events(timetable_pdf):
    r = extract_document(timetable_pdf, "application/pdf", target_class="BCS-SP25-9Z")
    assert r.text == ""
    assert "not found" in r.warning


def test_small_pdf_keeps_page_markers(tmp_path):
    doc = pymupdf.open()
    for i in range(2):
        page = doc.new_page()
        page.insert_text((40, 40), f"Notice page {i + 1}: Quiz on 2027-01-05 at 09:00 Room 204")
    path = tmp_path / "notice.pdf"
    doc.save(str(path))
    doc.close()
    r = extract_document(str(path), "application/pdf")
    assert r.status == "ok"
    assert "[PAGE 1]" in r.text and "[PAGE 2]" in r.text
    assert r.warning == ""
