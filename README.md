# Automated Email-to-Calendar Assistant (CSC262 AI Course Project)

An intelligent, free-to-run Progressive Web App (PWA) that reads student
notices and emails, parses PDF datesheets and scanned timetable images with
OCR, extracts schedule details using an AI perception–decision–action agent
loop, resolves schedule conflicts via a handcrafted **Constraint
Satisfaction Problem (CSP)** engine, and synchronizes approved events to
Google Calendar with reminders and Web Push notifications.

---

## 🚀 Key Features

- **Perception Layer (`agent/perception.py`)**: Gmail reading with PyMuPDF
  text extraction for PDFs and Tesseract OCR for timetable photos.
- **Explainable Rules Filter (`agent/rules.py`)**: Keyword, trusted-sender,
  attachment and date-pattern scoring that discards promotional spam.
- **AI Schedule Extraction (`agent/extractor.py`)**: Gemini LLM with strict
  JSON schema and an offline, deterministic regex fallback engine
  (multi-event datesheet tables, relative dates like "next Monday").
- **Utility & Confidence Engine (`agent/utility.py`)**: Confidence
  (0.0–1.0) and academic priority scoring with a mathematical breakdown.
- **CSP Conflict Resolver (`agent/csp.py`)**: Backtracking search with
  forward checking, MRV and degree heuristics for clash-free slots.
- **Review-first workflow**: Extracted events land in a Review Inbox;
  nothing is added to Google Calendar until you approve it (auto-add is
  opt-in with a confidence threshold).
- **Google Calendar Sync & Push (`agent/actions.py`)**: Deduplication,
  customizable reminders, Web Push notifications, `.ics` export.
- **Accounts**: Google OAuth (minimal scopes), email/password accounts,
  and an optional Guest Preview for demos (see `DEMO_MODE` below).
- **Security Center**: PIN/TOTP step-up, encrypted tokens and PII at rest,
  prompt-injection/phishing guard, tamper-evident audit log, session
  management, encrypted backup export/import.
- **Progressive Web App (PWA)**: Installable on mobile and desktop.

---

## 🛠️ Setup (any OS)

### 1. Requirements

- Python 3.10+ (developed/tested on 3.12)
- Tesseract OCR (optional but needed for photo/scanned-PDF extraction):
  - Windows: install from the Tesseract installer, note the path
    (usually `C:\Program Files\Tesseract-OCR\tesseract.exe`)
  - macOS: `brew install tesseract`
  - Linux: `sudo apt install tesseract-ocr`
- A Google Cloud OAuth client (`credentials.json`) **only** if you want
  real Gmail/Calendar sync. Demo mode and paste/upload extraction work
  without it.

### 2. Virtual environment + dependencies

```bash
cd ScheduleAgent            # the project folder
python -m venv .venv

# Activate:  Windows PowerShell:  .venv\Scripts\Activate.ps1
#            Windows cmd:         .venv\Scripts\activate.bat
#            macOS/Linux:         source .venv/bin/activate

pip install -r requirements.txt
```

### 3. Configuration

```bash
cp .env.example .env        # Windows: copy .env.example .env
```

Then edit `.env`. At minimum set a long random `SECRET_KEY`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

See `.env.example` for every variable (`DEMO_MODE`, `DATABASE_URL`,
`GEMINI_API_KEY`, `GOOGLE_CREDENTIALS_JSON`, `VAPID_*`, `PUBLIC_BASE_URL`,
`COOKIE_SECURE`, `TESSERACT_PATH`). **Never commit `.env`,
`credentials.json`, or `*.pem` files** — they are gitignored; share the
project with `git archive`, not a zip of the working folder.

Optional extras:

```bash
python scripts/generate_vapid_keys.py   # Web Push keys
python scripts/generate_samples.py      # sample benchmark documents
python scripts/generate_icons.py        # PWA icons
```

### 4. Run

```bash
uvicorn app.main:app --reload --port 8000
```

Open <http://localhost:8000>. On Windows you can also double-click
`Start_ScheduleAgent.bat` (it uses the project `.venv` if present).

Health check: <http://localhost:8000/health> reports `demo_mode`,
`tesseract_available`, and the configured database type.

---

## 🧪 Demo / viva mode (no Google account needed)

Set `DEMO_MODE=true` in `.env` (or the environment), restart, and click
**"Try Guest Preview"** on the login page. Then **Scan Inbox** runs the
agent over the bundled sample emails in `samples/` (datesheet PDF,
assignment deadline, timetable image, spam, overlapping events, relative
date). Review events in `/inbox`, check Month/Week/Agenda in
`/calendar-view`, resolve the clash in `/conflicts-view`, and try
paste-text / PDF / image extraction in `/upload-view`.

> ⚠️ Guest Preview is a **shared** workspace and demo data is simulated.
> `DEMO_MODE` must be `false` in any real deployment — the guest endpoint
> and button are disabled otherwise.

### Real Google account

1. In Google Cloud Console, create an OAuth client (Web application) and
   add `http://localhost:8000/auth/callback` as an authorized redirect URI
   (use your public URL in production).
2. Save the client JSON as `credentials.json` in the project root, or put
   its contents in the `GOOGLE_CREDENTIALS_JSON` env var.
3. Add your account as a test user on the OAuth consent screen, then use
   **Sign in with Google**. Only minimal scopes are requested
   (`gmail.readonly`, `calendar.events`, profile/email).

---

## 🚀 Production deployment

Required environment variables (see `.env.example`):

| Variable | Production value |
|---|---|
| `SECRET_KEY` | Long random secret — **the app refuses to start** on a hosted/https deployment without it |
| `DATABASE_URL` | Managed **Postgres** connection string — required; SQLite on an ephemeral container filesystem loses all data on redeploy |
| `DEMO_MODE` | `false` |
| `COOKIE_SECURE` | `true` (https) |
| `PUBLIC_BASE_URL` | `https://your-domain.example` |
| `GOOGLE_CREDENTIALS_JSON` | OAuth client JSON (one line) |
| `GEMINI_API_KEY` | Optional; fallback extractor works without it |
| `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY_PEM` / `VAPID_CLAIMS_EMAIL` | For Web Push |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM` | SMTP server for verification & password-reset email (587 + `SMTP_USE_TLS=true`, or 465 + `SMTP_USE_SSL=true`). Empty `SMTP_HOST` = mail skipped, app still works |
| `REQUIRE_EMAIL_VERIFICATION` | `false` by default so existing users are never locked out. Set `true` only after SMTP is configured and tested |
| `LOGIN_MAX_FAILED_ATTEMPTS` / `LOGIN_LOCKOUT_MINUTES` | Per-account login lockout: after 5 consecutive wrong passwords (default) password login for that email pauses 15 minutes, doubling per further failure up to 120. Tracked by email hash for unknown addresses too, so it cannot enumerate accounts |
| `SESSION_ABSOLUTE_MAX_DAYS` | Absolute login lifetime in days (default `7`); activity cannot extend a session past it. `0` disables (not recommended) |

### Accounts: verification, linking, password reset

- **Email verification**: password sign-ups get a single-use, expiring
  (default 24 h) verification link by email; only the token's SHA-256 hash
  is stored. With `REQUIRE_EMAIL_VERIFICATION=false` (default) users go
  straight to the dashboard as before; with `true`, password login is
  blocked until the link is opened. "Resend verification email" is on the
  sign-in page (rate-limited, enumeration-safe). Existing accounts are
  grandfathered as verified by the database migration.
- **Google account-linking**: signing in with Google whose *verified* email
  matches an existing email/password account links Google to that account
  (no duplicate; password login keeps working; audit-logged as
  `oauth_account_linked`). An *unverified* Google email never links and
  never signs in (pre-hijack defence).
- **Password reset**: "Forgot password?" on the sign-in page emails a
  single-use reset link (default 60 min, hash-only storage,
  enumeration-safe response). Completing a reset revokes all of the user's
  sessions.
- **Sessions**: besides the per-user idle timeout, every login has an
  absolute expiry (`SESSION_ABSOLUTE_MAX_DAYS`, default 7 days) that
  activity cannot extend.

- **Docker**: `docker build -t scheduleagent .` then
  `docker run -p 8000:8000 --env-file .env scheduleagent`
  (non-root user, Tesseract included, `HEALTHCHECK` on `/health`).
- **Render**: `render.yaml` is included. Create a Render Postgres
  database and set `DATABASE_URL` in the dashboard (`sync: false`);
  `DEMO_MODE=false` and `COOKIE_SECURE=true` are preset. Note the free
  plan spins down when idle, which pauses the scheduler/reminders.
- **Single-instance note**: the scheduler, rate limiter, pending OAuth
  verifiers and pending TOTP setups are in-process. Run **one** instance
  until those move to shared storage (DB/Redis).

---

## ✅ Tests & accuracy benchmark

```bash
python -m pytest tests/ -q
python scripts/run_accuracy_report.py
```

The test suite runs on a clean checkout with dummy config (see
`tests/conftest.py`) — no real credentials or external API calls. The
accuracy script evaluates the bundled sample corpus only; its summary is
computed from the actual run (if Tesseract is missing, the OCR timetable
event will be missed and the report will say so). Treat the numbers as a
sample benchmark, not a real-world accuracy claim.

CI (`.github/workflows/ci.yml`) runs compile checks + the test suite on
every push/PR.

---

## 🔒 Privacy & data protection

- **Minimal scopes**: only `gmail.readonly` and `calendar.events` (plus
  basic profile/email for sign-in).
- **Encryption at rest**: Google refresh **and** access tokens are
  Fernet-encrypted with a key derived from `SECRET_KEY`; sensitive text
  (snippets, attachment text, descriptions) can be encrypted too.
- **AI disclosure**: when `GEMINI_API_KEY` is set, email/document text is
  sent to Google's Gemini API for extraction. Leave the key unset to use
  the fully offline fallback extractor.
- **Right to be forgotten**: Settings → "Disconnect & Delete My Data"
  revokes Google tokens and permanently deletes your database records.
