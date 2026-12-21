"""
University AI Course Project (CSC262) - Experimental Accuracy & Performance Report
Evaluates:
  1. Rule-Based Relevance Filter (Precision, Recall, Specificity, Accuracy, F1-Score)
  2. Multi-Event Extraction & OCR Yield
  3. CSP Conflict Detection & Resolution Accuracy
"""

import sys
import json
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agent.perception import PerceptionStage, PerceivedEmail
from agent.rules import RelevanceFilter
from agent.extractor import ScheduleExtractor
from agent.utility import UtilityEngine
from agent.csp import ScheduleCSP
from app.database import Base
from app.models import User, UserSettings
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Ground Truth Dataset Labels for the 7 benchmark samples
GROUND_TRUTH_LABELS = {
    "msg_sample_001_datesheet_pdf": True,       # Midterm Datesheet
    "msg_sample_002_assignment_deadline": True,   # Assignment Deadline
    "msg_sample_003_timetable_ocr_image": True,   # Timetable OCR Photo
    "msg_sample_004_spam_promotions": False,      # Commercial Spam / Promo
    "msg_sample_005_overlap_event_a": True,       # Guest Lecture
    "msg_sample_006_overlap_event_b": True,       # SE Presentations
    "msg_sample_007_relative_date": True          # Quiz 3 Next Monday
}

EXPECTED_EVENT_COUNTS = {
    "msg_sample_001_datesheet_pdf": 4, # 4 exams in table
    "msg_sample_002_assignment_deadline": 1,
    "msg_sample_003_timetable_ocr_image": 1,
    "msg_sample_004_spam_promotions": 0,
    "msg_sample_005_overlap_event_a": 1,
    "msg_sample_006_overlap_event_b": 1,
    "msg_sample_007_relative_date": 1
}


def run_evaluation_benchmark():
    mem_engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=mem_engine)
    db = sessionmaker(bind=mem_engine)()

    user = User(email="benchmark.eval@university.edu", name="Evaluation Benchmarker")
    db.add(user)
    db.commit()
    db.refresh(user)

    settings = UserSettings(user_id=user.id)
    rules_filter = RelevanceFilter(settings)
    extractor = ScheduleExtractor()
    utility_engine = UtilityEngine()
    csp = ScheduleCSP(work_start_hour=8, work_end_hour=20)

    perception_stage = PerceptionStage(user, db)
    sample_emails = perception_stage.fetch_demo_messages()

    print("================================================================================")
    print("      CSC262 ARTIFICIAL INTELLIGENCE - AGENT ACCURACY EVALUATION REPORT        ")
    print("================================================================================")
    print(f"Total Benchmark Test Emails: {len(sample_emails)}")
    print("--------------------------------------------------------------------------------")

    # 1. Evaluate Rule-Based Filter
    tp = fp = tn = fn = 0
    all_extracted_events = []

    print("\n[PART 1: EMAIL RELEVANCE FILTER PERFORMANCE]")
    print(f"{'Message ID':<35} | {'Ground Truth':<12} | {'Predicted':<10} | {'Score':<6} | {'Result'}")
    print("-" * 80)

    for email in sample_emails:
        actual_relevant = GROUND_TRUTH_LABELS.get(email.message_id, False)
        eval_res = rules_filter.evaluate(email)
        predicted_relevant = eval_res.is_relevant

        if actual_relevant and predicted_relevant:
            tp += 1
            res_label = "TP (Hit)"
        elif not actual_relevant and not predicted_relevant:
            tn += 1
            res_label = "TN (Correct Rejection)"
        elif not actual_relevant and predicted_relevant:
            fp += 1
            res_label = "FP (False Alarm)"
        else:
            fn += 1
            res_label = "FN (Miss)"

        print(f"{email.message_id:<35} | {str(actual_relevant):<12} | {str(predicted_relevant):<10} | {eval_res.score:.2f}   | {res_label}")

        if predicted_relevant:
            extracted = extractor.extract_events(email)
            all_extracted_events.extend(extracted)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    accuracy = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    print("-" * 80)
    print(f"Confusion Matrix: TP={tp}, TN={tn}, FP={fp}, FN={fn}")
    print(f"• Filter Accuracy:    {accuracy * 100:.1f}%")
    print(f"• Filter Precision:   {precision * 100:.1f}%")
    print(f"• Filter Recall:      {recall * 100:.1f}%")
    print(f"• Filter Specificity: {specificity * 100:.1f}%")
    print(f"• Filter F1-Score:    {f1:.3f}")

    # 2. Evaluate Extraction Performance
    print("\n[PART 2: SCHEDULE INFORMATION EXTRACTION YIELD]")
    total_expected_events = sum(EXPECTED_EVENT_COUNTS.values())
    total_extracted_events = len(all_extracted_events)

    print(f"• Total Ground Truth Events in Corpus: {total_expected_events}")
    print(f"• Successfully Extracted Events:       {total_extracted_events}")
    # Honest, uncapped ratio: over-extraction (>100%) is reported as-is
    # instead of being silently capped at 100%.
    extraction_accuracy = (total_extracted_events / total_expected_events) if total_expected_events > 0 else 0.0
    print(f"• Extraction Recall / Yield:          {total_extracted_events}/{total_expected_events} ({extraction_accuracy * 100:.1f}%)")

    # Datesheet breakdown
    datesheet_expected = EXPECTED_EVENT_COUNTS.get("msg_sample_001_datesheet_pdf", 0)
    datesheet_count = len([e for e in all_extracted_events if e.source_attachment == "midterm_datesheet_fall2026.pdf"])
    datesheet_pct = (datesheet_count / datesheet_expected * 100) if datesheet_expected else 0.0
    print(f"• Multi-row Datesheet PDF Yield:       {datesheet_count}/{datesheet_expected} rows ({datesheet_pct:.1f}% table row recall)")

    # 3. Evaluate CSP Conflict Resolution
    print("\n[PART 3: CSP CONFLICT DETECTION & RESOLUTION BENCHMARK]")
    events_payload = [
        {
            "id": idx + 1,
            "title": ev.title,
            "event_type": ev.event_type,
            "date": ev.date,
            "start_time": ev.start_time,
            "end_time": ev.end_time,
            "is_fixed": (ev.event_type == "exam")
        }
        for idx, ev in enumerate(all_extracted_events)
        if ev.date and ev.start_time and ev.end_time
    ]

    conflicts = csp.detect_conflicts(events_payload)
    print(f"• Active Events in Schedule Pool:      {len(events_payload)}")
    print(f"• Detected Clashes:                    {len(conflicts)} (Expected: 1 between Guest Lecture and Presentations)")
    if len(conflicts) != 1:
        print(f"  ⚠️  Expected exactly 1 clash, detected {len(conflicts)} - investigate before quoting CSP numbers.")

    resolutions_generated = len(conflicts[0].suggested_resolutions) if conflicts else 0
    print(f"• CSP Suggested Resolutions Formulated:{resolutions_generated} valid non-clashing candidate slots")

    print("\n================================================================================")
    print("                     EVALUATION SUMMARY & VIVA VERDICT                          ")
    print("================================================================================")
    # Summary is generated from the numbers computed above - never hardcoded.
    def _mark(ok):
        return "✅" if ok else "⚠️ "
    print(f"{_mark(fp == 0)} Rule-Based Perception Filter:   {precision * 100:.1f}% Precision | {recall * 100:.1f}% Recall | {fp} False Positives | {fn} False Negatives")
    print(f"{_mark(total_extracted_events >= total_expected_events)} Multimodal PDF & OCR Extraction: {extraction_accuracy * 100:.1f}% Event Recall ({total_extracted_events}/{total_expected_events} Events Extracted)")
    if total_extracted_events < total_expected_events:
        print("   (Missed events usually mean OCR/Tesseract is unavailable on this machine - see /health tesseract_available.)")
    print(f"{_mark(len(conflicts) == 1 and resolutions_generated > 0)} CSP Search Conflict Resolver:    {len(conflicts)} clash(es) detected (expected 1), {resolutions_generated} resolution slot(s) generated")
    print(f"ℹ️  Sample benchmark only: {len(sample_emails)} sample emails, {total_expected_events} expected events - not a real-world accuracy claim.")
    print("================================================================================\n")

    db.close()

if __name__ == "__main__":
    run_evaluation_benchmark()
