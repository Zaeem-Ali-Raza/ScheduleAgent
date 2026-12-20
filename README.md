# Automated Email-to-Calendar Assistant (CSC262 AI Course Project)

An intelligent, free-to-run Progressive Web App (PWA) that continuously reads student notices and emails, parses PDF datesheets and scanned timetable images with OCR, extracts schedule details using an AI perception-decision-action agent loop, resolves schedule conflicts via a handcrafted **Constraint Satisfaction Problem (CSP)** engine, and synchronizes events to Google Calendar with custom reminders.

---

## 🚀 Key Features

- **Perception Layer (`agent/perception.py`)**: Incremental Gmail reading with PyMuPDF text extraction for PDFs and Tesseract OCR for timetable photos.
- **Explainable Rules Filter (`agent/rules.py`)**: Filters university emails by keywords, sender whitelists, and temporal patterns while discarding promotional spam.
- **AI Schedule Extraction (`agent/extractor.py`)**: Gemini LLM with strict JSON schema and an offline, deterministic regex fallback engine that handles multi-event datesheet tables and relative dates ("next Monday").
- **Utility & Confidence Engine (`agent/utility.py`)**: Computes confidence ($0.0 - 1.0$) and academic priority (`high`, `medium`, `low`) with a complete mathematical breakdown.
- **Handcrafted CSP Conflict Resolver (`agent/csp.py`)**: Backtracking search with forward checking, MRV, and Degree heuristics to detect overlaps and propose clash-free slots.
- **Google Calendar Sync & Push (`agent/actions.py`)**: Deduplication, customizable popup reminders, and Web Push notifications.
- **Progressive Web App (PWA)**: Installable on mobile and desktop with offline shell caching.
- **Interactive Demo Mode**: Includes simulated emails, datesheet PDFs, and timetable images to test and evaluate without requiring a live Gmail connection.

---

## 🛠️ Prerequisites & Installation (Windows PowerShell)

### 1. Requirements
- Python 3.14 (or 3.10+)
- Tesseract OCR installed at `C:\Program Files\Tesseract-OCR\tesseract.exe`
- Google Cloud Project OAuth Client (`credentials.json` in root folder)

### 2. Virtual Environment Setup
Open Windows PowerShell in the project directory:

```powershell
# Navigate to project folder
cd "Z:\4th Semester\AI_Project_Antigravity"

# If activating existing venv:
& 'Z:\4th Semester\AI\Project_Files_VS_Code\venv\Scripts\Activate.ps1'

# Or install dependencies from requirements.txt:
pip install -r requirements.txt
```

### 3. Generate VAPID Keys for Web Push
```powershell
python scripts/generate_vapid_keys.py
```

### 4. Generate Sample Benchmark Documents
```powershell
python scripts/generate_samples.py
python scripts/generate_icons.py
```

---

## 💻 Running the Web Application

Start the local server with Uvicorn:

```powershell
& 'Z:\4th Semester\AI\Project_Files_VS_Code\venv\Scripts\python.exe' -m uvicorn app.main:app --reload --port 8000
```

Open your browser at:
👉 **[http://localhost:8000](http://localhost:8000)**

---

## 🧪 Interactive Testing & Demo Guide

### Option A: Demo Mode (No Google Account Required)
1. Open [http://localhost:8000](http://localhost:8000).
2. Click **"🚀 Launch Interactive Demo Mode"**.
3. You will immediately enter the **Dashboard** as `Demo Student`.
4. Click **"🔄 Scan Inbox"** in the top navigation bar.
5. The agent will execute its Perception-Decision-Action loop:
   - Evaluates the 7 sample emails in `samples/`.
   - Rejects the promotional spam email with explainability log ($0.00$ score).
   - Extracts all 4 exam rows from the midterm datesheet PDF.
   - Runs Tesseract OCR on the lab timetable photo.
   - Resolves relative date ("next Monday" $\to$ `2026-11-23`).
   - Detects the schedule overlap between the Guest Lecture and SE Presentations on `2026-12-10`.
6. Visit **Review Inbox** (`/inbox`) to approve, edit, or reject events.
7. Visit **Calendar** (`/calendar-view`) for Month, Week, and Agenda views with color-coded badges.
8. Visit **Conflicts** (`/conflicts-view`) to inspect the CSP suggestions and click **"Apply This Option"** to shift the movable event with 0 remaining conflicts!
9. Visit **Agent Logs** (`/logs-view`) to see the step-by-step audit trace.
10. Visit **Upload Tester** (`/upload-view`) to drag and drop any PDF or image for instant schedule extraction.

### Option B: Real Google OAuth Account
1. In the Google Cloud Console, ensure your OAuth consent screen is set to **External** in **Testing** mode.
2. Under **Test Users**, add your personal Gmail address.
3. Click **"Sign in with Google"** on the landing page.
4. Grant the minimal requested scopes (`gmail.readonly` and `calendar.events`).

---

## 📊 Running Tests & Accuracy Benchmark

### Run the Full PyTest Suite:
```powershell
& 'Z:\4th Semester\AI\Project_Files_VS_Code\venv\Scripts\python.exe' -m pytest tests/ -v
```

### Run the Viva Evaluation & Accuracy Report:
```powershell
& 'Z:\4th Semester\AI\Project_Files_VS_Code\venv\Scripts\python.exe' scripts/run_accuracy_report.py
```

Expected Benchmark Results:
- **Filter Precision**: `100.0%` (0 false alarms)
- **Filter Recall**: `100.0%` (all legitimate notices detected)
- **Extraction Yield**: `9 / 9` events extracted (100% table row and OCR recall)
- **CSP Feasibility**: `100.0%` (detects overlap and resolves clash with zero remaining conflicts)

---

## 🔒 Privacy & Data Protection Guarantee

- **Minimal Scopes**: Only `https://www.googleapis.com/auth/gmail.readonly` and `https://www.googleapis.com/auth/calendar.events`.
- **Encryption**: Stored Google OAuth refresh tokens are encrypted on disk via **Fernet** cryptography keyed from `SECRET_KEY`.
- **Right to be Forgotten**: In **Settings** (`/settings-view`), students can click **"Disconnect & Delete My Data"** to revoke Google tokens and permanently delete all database records.
