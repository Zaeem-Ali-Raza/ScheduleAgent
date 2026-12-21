"""Excel (.xlsx) exam datesheet upload support.

Regression: a real COMSATS datesheet .xlsx was rejected outright
(only pdf/png/jpg/webp allowed). Datesheets list programs without a
section (SP25-BCS) with exam dates as column headers, so perception
must keep header rows + the target program/term row and drop every
other program/sheet. Macros (.xlsm / vbaProject) must stay blocked.
"""
import io
import zipfile
from datetime import date, time

import openpyxl
import pytest

from agent.perception import extract_document
from app.security import validate_uploaded_file


def _datesheet_bytes() -> bytes:
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "CS"
    ws.append(["COMSATS University, Vehari Campus"])
    ws.append(["Final Date Sheet"])
    ws.append(["Program", date(2027, 1, 4), date(2027, 1, 5), date(2027, 1, 9)])
    ws.append(["SP23-BCS", "Old Subject Inst: X Time: 8:30 AM - 11:30 AM", None, None])
    ws.append([
        "SP25-BCS", None,
        "Multivariable Calculus Inst: Talha Time: 11:45 AM - 2:45 PM",
        "Artificial Intelligence Inst: Rafeeq Time: 8:30 AM - 11:30 AM",
    ])
    ws.append(["FA25-BCS", "Database Systems Inst: Y", None, None])
    ws2 = wb.create_sheet("HUM")
    ws2.append(["Program", date(2027, 1, 4)])
    ws2.append(["BEN SP25", "Modern Poetry Inst: Z"])
    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


@pytest.fixture()
def datesheet(tmp_path):
    path = tmp_path / "datesheet.xlsx"
    path.write_bytes(_datesheet_bytes())
    return str(path)


def test_valid_xlsx_accepted():
    v = validate_uploaded_file("datesheet.xlsx", _datesheet_bytes(), "")
    assert v.valid, v.reason
    assert "spreadsheetml" in v.detected_type


@pytest.mark.parametrize("name", ["datesheet.xlsm", "datesheet.xls", "datesheet.xlsx.exe"])
def test_macro_and_legacy_extensions_rejected(name):
    v = validate_uploaded_file(name, _datesheet_bytes(), "")
    assert not v.valid
    assert "XLSX" in v.reason or "dangerous" in v.reason.lower()


def test_fake_xlsx_rejected():
    v = validate_uploaded_file("datesheet.xlsx", b"not a zip at all", "")
    assert not v.valid
    # A plain zip without workbook parts is not a spreadsheet either.
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("hello.txt", "hi")
    v = validate_uploaded_file("datesheet.xlsx", buf.getvalue(), "")
    assert not v.valid


def test_macro_payload_renamed_xlsx_rejected():
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(_datesheet_bytes())) as src, \
            zipfile.ZipFile(buf, "w") as dst:
        for item in src.infolist():
            dst.writestr(item.filename, src.read(item.filename))
        dst.writestr("xl/vbaProject.bin", b"\x00macro")
    v = validate_uploaded_file("datesheet.xlsx", buf.getvalue(), "")
    assert not v.valid
    assert v.threat_type == "macro_workbook"


def test_zip_bomb_entry_count_rejected():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("xl/workbook.xml", "<workbook/>")
        for i in range(600):
            zf.writestr(f"xl/parts/p{i}.xml", "<x/>")
    v = validate_uploaded_file("datesheet.xlsx", buf.getvalue(), "")
    assert not v.valid
    assert v.threat_type == "zip_bomb"


@pytest.mark.parametrize("typed", ["SP25-BCS-4B", "BCS-SP25-4B", "bcs sp25 4b", "SP25-BCS"])
def test_class_filter_keeps_program_row_and_headers(datesheet, typed):
    r = extract_document(datesheet, "", target_class=typed)
    assert r.status == "ok", r.warning
    assert "[SHEET CS]" in r.text
    assert "2027-01-04" in r.text  # ISO header dates kept
    assert "SP25-BCS" in r.text
    assert "Multivariable Calculus" in r.text
    assert "Artificial Intelligence" in r.text
    # Other programs and other sheets dropped.
    assert "Old Subject" not in r.text
    assert "Database Systems" not in r.text
    assert "Modern Poetry" not in r.text
    assert "[SHEET HUM]" not in r.text
    # Empty cell before Multivariable Calculus keeps column alignment:
    # SP25-BCS | <empty Jan 4> | Multivariable (Jan 5) | AI (Jan 9)
    row = [ln for ln in r.text.splitlines() if ln.startswith("SP25-BCS")][0]
    cells = [c.strip() for c in row.split("|")]
    assert cells[1] == ""
    assert "Multivariable" in cells[2]
    assert "Artificial Intelligence" in cells[3]


def test_unknown_class_falls_back_to_full_text_with_warning(datesheet):
    r = extract_document(datesheet, "", target_class="FA99-BCS-1A")
    assert r.status == "ok"
    assert "not found" in r.warning
    assert "Old Subject" in r.text and "Modern Poetry" in r.text


def test_no_class_reads_all_sheets(datesheet):
    r = extract_document(datesheet, "")
    assert r.status == "ok"
    assert "[SHEET CS]" in r.text and "[SHEET HUM]" in r.text


def test_datetime_cells_formatted_iso(tmp_path):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.append(["Program", "Exam Date", "Start"])
    ws.append(["SP25-BCS", date(2027, 1, 9), time(8, 30)])
    path = tmp_path / "t.xlsx"
    wb.save(str(path))
    r = extract_document(str(path), "", target_class="SP25-BCS-4B")
    assert "2027-01-09" in r.text
    assert "08:30" in r.text
