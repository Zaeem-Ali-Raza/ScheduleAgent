import json
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
import pymupdf

SAMPLES_DIR = Path("samples")
SAMPLES_DIR.mkdir(parents=True, exist_ok=True)

def create_datesheet_pdf():
    pdf_path = SAMPLES_DIR / "midterm_datesheet_fall2026.pdf"
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842) # A4
    
    # Title & Header
    page.insert_text((50, 50), "DEPARTMENT OF COMPUTER SCIENCE", fontsize=14, fontname="helv", color=(0.1, 0.2, 0.5))
    page.insert_text((50, 70), "MIDTERM EXAMINATION DATESHEET - FALL 2026", fontsize=16, fontname="hebo", color=(0, 0, 0))
    page.insert_text((50, 90), "All students are instructed to report to exam halls 15 minutes before the exam.", fontsize=10, fontname="helv", color=(0.3, 0.3, 0.3))
    
    # Draw Table Header
    y = 130
    page.draw_rect(pymupdf.Rect(35, y-15, 560, y+10), color=(0.2, 0.4, 0.8), fill=(0.9, 0.95, 1.0))
    page.insert_text((40, y), "Course", fontsize=11, fontname="hebo")
    page.insert_text((110, y), "Exam Title", fontsize=11, fontname="hebo")
    page.insert_text((310, y), "Date", fontsize=11, fontname="hebo")
    page.insert_text((410, y), "Time", fontsize=11, fontname="hebo")
    page.insert_text((500, y), "Venue", fontsize=11, fontname="hebo")

    # Table rows
    rows = [
        ("CSC262", "Artificial Intelligence Midterm", "2026-12-05", "09:00 - 11:00", "Auditorium A"),
        ("MTH201", "Calculus & Linear Algebra", "2026-12-07", "11:30 - 13:30", "Hall 2"),
        ("PHY102", "Applied Physics Midterm", "2026-12-09", "14:00 - 16:00", "Lab 4"),
        ("CSC241", "Database Systems Midterm", "2026-12-12", "09:00 - 11:00", "Auditorium B")
    ]

    for course, title, date_str, time_range, venue in rows:
        y += 28
        page.draw_line(pymupdf.Point(35, y-20), pymupdf.Point(560, y-20), color=(0.85, 0.85, 0.85))
        page.insert_text((40, y-5), course, fontsize=10, fontname="helv")
        page.insert_text((110, y-5), title, fontsize=10, fontname="helv")
        page.insert_text((310, y-5), date_str, fontsize=10, fontname="helv")
        page.insert_text((410, y-5), time_range, fontsize=10, fontname="helv")
        page.insert_text((500, y-5), venue, fontsize=10, fontname="helv")

    doc.save(str(pdf_path))
    doc.close()
    print(f"[OK] Generated sample PDF: {pdf_path}")


def create_timetable_image():
    img_path = SAMPLES_DIR / "weekly_lab_timetable.png"
    # Create white canvas with high resolution for clean OCR
    img = Image.new("RGB", (1000, 420), color=(255, 255, 255))
    draw = ImageDraw.Draw(img)

    # Header
    draw.rectangle([25, 20, 975, 75], fill=(230, 240, 255), outline=(60, 100, 180), width=2)
    draw.text((40, 35), "UNIVERSITY TIME-TABLE : CSC262 ARTIFICIAL INTELLIGENCE LAB", fill=(10, 30, 90))

    # Grid / Notice Box
    draw.rectangle([25, 95, 975, 395], outline=(120, 120, 120), width=2)
    
    entries = [
        "COURSE : CSC262 Artificial Intelligence Lab",
        "DATE : 2026-12-08",
        "TIME : 10:00 AM - 12:00 PM",
        "LOCATION : AI Robotics Lab Room 204",
        "INSTRUCTOR : Dr. Tariq Khan",
        "ATTENDANCE : Mandatory practical evaluation on CSP and Search Algorithms"
    ]

    y = 115
    for line in entries:
        draw.text((50, y), line, fill=(0, 0, 0))
        y += 42

    img.save(str(img_path))
    print(f"[OK] Generated sample image: {img_path}")


def create_samples_json():
    samples_data = [
        {
            "message_id": "msg_sample_001_datesheet_pdf",
            "thread_id": "thread_datesheet",
            "subject": "OFFICIAL: Midterm Examination Datesheet Fall 2026",
            "sender": "examination.office@university.edu.pk",
            "date": "Wed, 20 Nov 2026 10:00:00 +0500",
            "snippet": "Dear Students, Please find attached the official Midterm Examination Datesheet for Fall 2026.",
            "body_text": "Dear Students,\n\nThe midterm examinations for Fall 2026 will commence from December 5, 2026. Please check the attached PDF datesheet for your course exam dates, timings and venues.\n\nBest regards,\nController of Examinations",
            "attachments": [
                {
                    "filename": "midterm_datesheet_fall2026.pdf",
                    "file": "midterm_datesheet_fall2026.pdf",
                    "content_type": "application/pdf"
                }
            ]
        },
        {
            "message_id": "msg_sample_002_assignment_deadline",
            "thread_id": "thread_csc262_assignment",
            "subject": "CSC262 Assignment 2 Deadline and Submission Notice",
            "sender": "tariq.khan@faculty.university.edu.pk",
            "date": "Thu, 21 Nov 2026 14:30:00 +0500",
            "snippet": "Reminder regarding Assignment 2 submission for CSC262 Artificial Intelligence.",
            "body_text": "Dear Class,\n\nThis is a reminder that CSC262 Assignment 2 on Constraint Satisfaction Problems is due on December 06, 2026 at 23:59. Late submissions will receive a 10% penalty per day. Submit via the course portal.\n\nRegards,\nDr. Tariq Khan",
            "attachments": []
        },
        {
            "message_id": "msg_sample_003_timetable_ocr_image",
            "thread_id": "thread_timetable_image",
            "subject": "Updated AI Lab Schedule for Next Month",
            "sender": "lab.coordinator@university.edu.pk",
            "date": "Fri, 22 Nov 2026 09:15:00 +0500",
            "snippet": "Please see attached timetable photo for our scheduled AI lab session.",
            "body_text": "Students,\n\nAttached is the official timetable notice for our practical evaluation lab session. Check the attached image for timings.",
            "attachments": [
                {
                    "filename": "weekly_lab_timetable.png",
                    "file": "weekly_lab_timetable.png",
                    "content_type": "image/png"
                }
            ]
        },
        {
            "message_id": "msg_sample_004_spam_promotions",
            "thread_id": "thread_promo",
            "subject": "Huge 50% Off Campus Bookstore Black Friday Sale!",
            "sender": "newsletter@campusdeals.shop",
            "date": "Sat, 23 Nov 2026 11:00:00 +0500",
            "snippet": "Don't miss our exclusive discounts on hoodies, mugs, and laptop bags this weekend!",
            "body_text": "Hey Students! Get 50% off everything at the bookstore this weekend only! Use promo code BLACKFRIDAY at checkout. Unsubscribe from this marketing newsletter anytime.",
            "attachments": []
        },
        {
            "message_id": "msg_sample_005_overlap_event_a",
            "thread_id": "thread_guest_lecture",
            "subject": "CSC262 Guest Lecture on Neural Networks by Google Engineer",
            "sender": "cs.department@university.edu.pk",
            "date": "Sat, 23 Nov 2026 15:00:00 +0500",
            "snippet": "Special guest lecture on Deep Learning and LLMs on December 10, 2026 from 14:00 to 16:00.",
            "body_text": "We are excited to host a guest lecture on Modern AI Architectures on 2026-12-10 from 14:00 to 16:00 in Auditorium B. Attendance is highly encouraged for all CSC262 students.",
            "attachments": []
        },
        {
            "message_id": "msg_sample_006_overlap_event_b",
            "thread_id": "thread_project_presentation",
            "subject": "Software Engineering Team Project Presentations",
            "sender": "se.faculty@university.edu.pk",
            "date": "Sat, 23 Nov 2026 16:00:00 +0500",
            "snippet": "Mandatory Project Presentation scheduled on December 10, 2026 from 15:00 to 17:00.",
            "body_text": "All student project groups must present their milestone demo on 2026-12-10 from 15:00 to 17:00 in Room 302. Note: This time slot is fixed by the panel.",
            "attachments": []
        },
        {
            "message_id": "msg_sample_007_relative_date",
            "thread_id": "thread_quiz_notice",
            "subject": "Quiz 3 Announcement - Next Monday",
            "sender": "faculty.assistant@university.edu.pk",
            "date": "Fri, 20 Nov 2026 12:00:00 +0500",
            "snippet": "Quiz 3 will be held next Monday during class hours.",
            "body_text": "Hello everyone,\n\nPlease be prepared for Quiz 3 which will take place next Monday at 10:00 AM. It will cover CSPs and Search heuristics.",
            "attachments": []
        }
    ]

    manifest_path = SAMPLES_DIR / "samples.json"
    manifest_path.write_text(json.dumps(samples_data, indent=2), encoding="utf-8")
    print(f"[OK] Generated sample manifest: {manifest_path}")

if __name__ == "__main__":
    create_datesheet_pdf()
    create_timetable_image()
    create_samples_json()
