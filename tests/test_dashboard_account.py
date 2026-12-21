"""Dashboard/home shows logged-in account, Google status, next event."""
from types import SimpleNamespace as NS


def _render_dashboard(google_connected=True):
    from app.page_router import templates

    settings = NS(auto_add_threshold=0.85, auto_add_enabled=False,
                  scan_interval_minutes=10, timezone="Asia/Karachi")
    user = NS(name='Zaeem <b>Ali</b>', email="zaeem@example.com",
              avatar_url="https://lh3.googleusercontent.com/a/photo",
              settings=settings)
    nxt = NS(title="AI Quiz", date="2026-12-23", start_time="11:00",
             end_time="12:00", location="Room 305", course="CSC262",
             status="added", event_type="quiz")
    request = NS(session={"user_id": 1, "user_name": "Zaeem",
                          "user_email": "zaeem@example.com"},
                 url=NS(path="/dashboard"))
    return templates.get_template("dashboard.html").render(
        user=user, request=request, active_page="dashboard",
        pending_count=2, conflicts_count=0, upcoming_count=1,
        deadlines=[nxt], today_alerts=[], last_scan_time="2026-12-22 02:00",
        google_connected=google_connected, next_event=nxt,
        csrf_token="test", demo_mode=False,
    )


def test_dashboard_shows_email_avatar_and_google_status():
    html = _render_dashboard()
    assert "zaeem@example.com" in html          # account card + header
    assert html.count("zaeem@example.com") >= 2
    assert "https://lh3.googleusercontent.com/a/photo" in html
    assert "Google connected" in html
    # Name is escaped, never raw HTML.
    assert "Zaeem <b>Ali</b>" not in html
    assert "Zaeem &lt;b&gt;Ali&lt;/b&gt;" in html


def test_dashboard_google_not_connected_and_quick_actions():
    html = _render_dashboard(google_connected=False)
    assert "Google not connected" in html
    for label in ("Scan Inbox", "Upload", "Paste Text", "Add Event", "Review (2)"):
        assert label in html
    # Paste Text buttons (hero + quick tools) link to the paste box anchor.
    assert html.count("/upload-view#paste-text-box") >= 2


def test_upload_page_has_paste_text_anchor_and_focus():
    from pathlib import Path

    html = Path("templates/upload.html").read_text(encoding="utf-8")
    assert 'id="paste-text-box"' in html
    assert "window.location.hash === '#paste-text-box'" in html
    assert "pasteArea.focus()" in html


def test_dashboard_next_upcoming_event_highlight():
    html = _render_dashboard()
    assert "Next upcoming event" in html
    assert "AI Quiz" in html
    assert "Room 305" in html
