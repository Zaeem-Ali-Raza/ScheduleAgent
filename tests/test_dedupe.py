import pytest
from agent.agent import compute_dedupe_hash

def test_dedupe_hash_idempotency():
    h1 = compute_dedupe_hash("CSC262 Midterm Exam", "2026-12-05", "09:00", "CSC262")
    h2 = compute_dedupe_hash("CSC262 Midterm Exam", "2026-12-05", "09:00", "CSC262")
    assert h1 == h2
    assert len(h1) == 32

def test_dedupe_hash_variation():
    h1 = compute_dedupe_hash("CSC262 Midterm Exam", "2026-12-05", "09:00", "CSC262")
    # Different date
    h2 = compute_dedupe_hash("CSC262 Midterm Exam", "2026-12-06", "09:00", "CSC262")
    # Different time
    h3 = compute_dedupe_hash("CSC262 Midterm Exam", "2026-12-05", "14:00", "CSC262")

    assert h1 != h2
    assert h1 != h3

def test_dedupe_hash_case_insensitive():
    h1 = compute_dedupe_hash("csc262 midterm exam", "2026-12-05", "09:00", "csc262")
    h2 = compute_dedupe_hash("CSC262 MIDTERM EXAM", "2026-12-05", "09:00", "CSC262")
    assert h1 == h2
