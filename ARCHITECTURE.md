# System Architecture & AI Theory Guide: ScheduleAgent (CSC262)

## 1. High-Level AI Agent Architecture

This application implements a **Goal/Utility-Based Rational Agent** adhering to the classic AI paradigm:
$$\text{Environment} \xrightarrow{\text{Perception}} \text{State} \xrightarrow{\text{Rules \& Extractor}} \text{Utility Evaluation} \xrightarrow{\text{CSP Resolver}} \text{Action} \xrightarrow{\text{Actuators}} \text{Environment}$$

```mermaid
flowchart TD
    Env[("Gmail Inbox & Attachments")] --> P["1. Perception Layer (perception.py)<br/>• Incremental Gmail Fetch<br/>• PyMuPDF (PDF Parser)<br/>• Tesseract OCR (Image & Scanned PDF)"]
    P --> R{"2. Relevance Filter (rules.py)<br/>• Keyword Matching (exam, datesheet, etc.)<br/>• Domain Whitelisting (edu.pk, etc.)<br/>• Negative Commercial Filter"}
    R -- "Rejected (Spam / Promo)" --> LogR["Logged to Processed Emails (Explainability Trace)"]
    R -- "Accepted (Schedule Relevant)" --> E["3. Extraction Engine (extractor.py)<br/>• Gemini LLM (Strict JSON Schema)<br/>• Fallback Deterministic Regex Engine<br/>• Temporal Anchor & Relative Date Normalizer"]
    E --> U["4. Utility & Confidence Engine (utility.py)<br/>• Confidence Metric C in [0, 1]<br/>• Priority Classification (High / Med / Low)<br/>• Deduplication Hash Generator"]
    U --> CSP{"5. Conflict Detection & CSP (csp.py)<br/>• Backtracking Search with Forward Checking<br/>• MRV & Degree Heuristics<br/>• Fixed vs Movable Event Invariance"}
    CSP --> Dec{"Auto-Add Threshold Met?<br/>(Confidence >= Threshold && Auto-Add On)"}
    Dec -- "Yes (High Confidence)" --> Act["6. Action Execution (actions.py)<br/>• Google Calendar API Insert<br/>• Popup Reminders (24h & 1h prior)<br/>• Web Push Notification Dispatch"]
    Dec -- "No / Pending" --> Inbox["Review Inbox (User in Full Control)<br/>• Approve / Edit / Reject / Apply CSP Shift"]
    Inbox -- "User Approves" --> Act
    Act --> GCal[("Google Calendar & Student Phone")]
```

---

## 2. Core AI Techniques & Mathematical Formulations

### A. Rule-Based Relevance Filter & Explainability (`agent/rules.py`)
Before passing unconstrained text to LLMs, the agent runs a transparent scoring filter to reject spam, marketing newsletters, and promotions:
$$\text{Relevance Score} = \min\Big(1.0, \, \max\big(0.0, \, S_{\text{keywords}} + S_{\text{trusted}} + S_{\text{attachment}} + S_{\text{temporal}} - S_{\text{negative}}\big)\Big)$$
- **Schedule Keywords** ($S_{\text{keywords}} \le 0.60$): Plural/derivative regex matching on course milestones (`exam`, `datesheet`, `assignment`, `deadline`, `quiz`, `viva`, `midterm`, `final`).
- **Sender Trust** ($S_{\text{trusted}} = 0.30$): University and faculty domain whitelisting (`edu.pk`, `faculty`, `classroom.google.com`).
- **Structured Documents** ($S_{\text{attachment}} = 0.25$): Detected datesheets, timetables, or course schedules in attachments.
- **Temporal Patterns** ($S_{\text{temporal}} = 0.20$): Explicit dates (`YYYY-MM-DD`, `DD/MM/YYYY`, `next Monday`).
- **Commercial Penalty** ($S_{\text{negative}} = 0.70$): Detects marketing keywords (`discount`, `sale`, `newsletter`, `unsubscribe`).
- **Decision Rule**: Accepted if $\text{Score} \ge 0.40$ (and negative signals are absent or overcome).

---

### B. Utility Scoring & Confidence Function (`agent/utility.py`)
A utility-based agent ranks possible states by a scalar utility value.

1. **Confidence Score ($C \in [0.0, 1.0]$)** measures extraction certainty:
$$C = W_{\text{fields}} + W_{\text{trust}} + W_{\text{structure}} + W_{\text{specificity}}$$
- $W_{\text{fields}} = 0.35$: Normalized ISO date present ($+0.15$), start time present ($+0.10$), end time present ($+0.05$), venue present ($+0.05$).
- $W_{\text{trust}} = 0.30$: Academic verified sender vs unknown source.
- $W_{\text{structure}} = 0.25$: Official PDF datesheet table / OCR timetable vs unformatted text.
- $W_{\text{specificity}} = 0.10$: Course code detected (`CSC262`) and title length $\ge 8$.

2. **Priority Score ($P \in \{\text{high}, \text{medium}, \text{low}\}$)** measures academic consequence and urgency:
$$U(\text{event}) = W_{\text{type}} + \text{UrgencyBoost} + \text{CourseBoost}$$
- $W_{\text{type}}$: Exams/Quizzes ($0.90$), Assignments/Deadlines ($0.75$), Presentations ($0.60$), Classes/Labs ($0.55$), Notices ($0.35$).
- $\text{UrgencyBoost}$: $\le 2$ days ($+0.20$), $\le 7$ days ($+0.10$), $\le 14$ days ($+0.05$).
- **Classification**: $\text{High if } U \ge 0.70 \lor \text{type} = \text{exam}$; $\text{Medium if } 0.45 \le U < 0.70$; $\text{Low otherwise}$.

---

### C. Constraint Satisfaction Problem (CSP) Engine (`agent/csp.py`)
When schedules clash, conflict resolution is modeled as a formal CSP:
- **Variables ($X$)**: The scheduled student commitments $\{E_1, E_2, \dots, E_n\}$.
- **Domains ($D_i$)**: Allowed candidate discrete time intervals within working hours $[08:00, 20:00]$.
- **Constraints ($C$)**:
  1. **Non-Overlap**: For all $E_i \neq E_j$, $\neg\big(\text{Start}(E_i) < \text{End}(E_j) \land \text{Start}(E_j) < \text{End}(E_i)\big)$.
  2. **Fixed Event Invariance**: Fixed university exams cannot move ($|D_{\text{exam}}| = 1$).
  3. **Working Hours**: $\text{Start}(E_i) \ge 08:00 \land \text{End}(E_i) \le 20:00$.
  4. **Minimum Buffer Gap**: Recommended 15-minute gap between consecutive student sessions.

#### Handcrafted Search Algorithm:
1. **MRV (Minimum Remaining Values)**: Choose the variable with the smallest remaining domain first (fixed exams are assigned first since $|D| = 1$).
2. **Degree Heuristic**: Pick the variable participating in the largest number of constraints with other unassigned events.
3. **Forward Checking**: Whenever slot $S$ is assigned to $E_i$, prune all slots in $D(E_j)$ that violate buffer or overlap constraints. If any domain becomes empty, backtrack immediately.
4. **Resolution Formulation**: Proposes 1 to 3 conflict-free alternative slots (later same day, earlier same day, or adjacent day).

---

## 3. Data Flow & Security Guarantee

1. **Minimal OAuth Scopes**: Only `gmail.readonly` (cannot delete or send emails) and `calendar.events` (cannot modify personal profile or drive).
2. **Token Encryption**: Refresh tokens are encrypted on disk via **Fernet symmetric encryption** derived from `SECRET_KEY` using SHA-256.
3. **Zero Paid APIs**: Runs with local Tesseract OCR, PyMuPDF, SQLite, and pywebpush, with Gemini free-tier and deterministic offline fallback.
4. **User Agency**: The user is always in control. Events wait in the Review Inbox unless the student explicitly turns on Auto-Add and the event meets their custom threshold.
