"""Conflicts page: remove one / both clash events buttons."""
from types import SimpleNamespace as NS


def _render_conflicts():
    from app.page_router import templates

    e1 = NS(id=11, title='Quiz "A" <b>', event_type="quiz", date="2026-12-22",
            start_time="11:00", end_time="12:00", location="Room 1")
    e2 = NS(id=12, title="Lab & Test", event_type="class", date="2026-12-22",
            start_time="11:30", end_time="12:30", location="Lab")
    conflict = NS(id=5, event1=e1, event2=e2, ev1=None, ev2=None,
                  description="clash", resolutions_list=[])
    request = NS(session={}, url=NS(path="/conflicts"))
    return templates.get_template("conflicts.html").render(
        conflicts=[conflict], user=None, request=request
    )


def test_conflicts_page_has_remove_buttons_for_both_events():
    html = _render_conflicts()
    # One remove button per clash event, ids/titles via data attributes.
    assert html.count("🗑️ Remove this event") == 2
    assert 'data-event-id="11"' in html
    assert 'data-event-id="12"' in html
    # Footer: remove both + existing ignore option kept.
    assert "🗑️ Remove both events" in html
    assert 'data-event1-id="11"' in html
    assert 'data-event2-id="12"' in html
    assert "Ignore Conflict" in html


def test_conflicts_remove_uses_delete_endpoint_and_escapes_title():
    html = _render_conflicts()
    assert "/api/events/" in html
    assert "method: 'DELETE'" in html
    # Title with quotes/HTML is attribute-escaped, never raw in JS strings.
    assert 'data-event-title="Quiz &#34;A&#34; &lt;b&gt;"' in html
    assert 'Quiz "A" <b>' not in html
