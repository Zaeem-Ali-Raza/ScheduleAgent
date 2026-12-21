let currentCalDate = new Date();
let currentView = 'month'; // 'month', 'week', 'agenda'
let calendarEvents = [];
let activeModalEventId = null;

// Event fields (title/location/course/...) come from email subjects and
// senders, i.e. attacker-controlled. Everything interpolated into
// innerHTML below MUST go through escapeHtml (stored-XSS defence, B-08).
function escapeHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// For values used inside class attributes: keep only safe token chars.
function safeClassToken(value) {
    return String(value ?? '').replace(/[^a-zA-Z0-9_-]/g, '');
}

function safeEventId(value) {
    const n = Number(value);
    return Number.isFinite(n) ? Math.trunc(n) : 0;
}

function formatLocalDate(dateObj) {
    const y = dateObj.getFullYear();
    const m = String(dateObj.getMonth() + 1).padStart(2, '0');
    const d = String(dateObj.getDate()).padStart(2, '0');
    return `${y}-${m}-${d}`;
}

function formatTime12h(timeStr) {
    if (!timeStr) return '';
    const parts = String(timeStr).trim().split(':');
    if (parts.length < 2) return timeStr;
    const h = parseInt(parts[0], 10);
    const m = parts[1];
    if (isNaN(h)) return timeStr;
    const period = h < 12 ? 'AM' : 'PM';
    const h12 = (h % 12) || 12;
    return `${h12}:${m} ${period}`;
}

document.addEventListener('DOMContentLoaded', () => {
    loadCalendarEvents();
    initCalendarBottomSlider();
});

function initCalendarBottomSlider() {
    const container = document.getElementById('calendar-grid-container');
    const slider = document.getElementById('cal-hscroll-range');
    if (!container || !slider) return;

    slider.addEventListener('input', () => {
        const maxScroll = Math.max(0, container.scrollWidth - container.clientWidth);
        container.scrollLeft = (parseFloat(slider.value) / 100) * maxScroll;
    });

    container.addEventListener('scroll', () => {
        const maxScroll = container.scrollWidth - container.clientWidth;
        if (maxScroll > 0) {
            slider.value = String(Math.round((container.scrollLeft / maxScroll) * 100));
        }
    });

    if (typeof ResizeObserver !== 'undefined') {
        const ro = new ResizeObserver(() => syncCalendarBottomSlider());
        ro.observe(container);
    }
    window.addEventListener('resize', syncCalendarBottomSlider);
}

function syncCalendarBottomSlider() {
    const container = document.getElementById('calendar-grid-container');
    const bar = document.getElementById('cal-hscroll-bar');
    const slider = document.getElementById('cal-hscroll-range');
    if (!container || !bar || !slider) return;

    const maxScroll = container.scrollWidth - container.clientWidth;
    if (maxScroll > 4) {
        bar.style.display = 'flex';
        slider.disabled = false;
        slider.value = String(Math.round((container.scrollLeft / maxScroll) * 100));
    } else {
        bar.style.display = 'none';
    }
}

async function loadCalendarEvents() {
    try {
        const resp = await fetch('/api/events');
        if (resp.ok) {
            calendarEvents = await resp.json();
            renderCalendar();
        }
    } catch (e) {
        console.error('Failed to load events for calendar:', e);
    }
}

function switchView(view) {
    currentView = view;
    document.querySelectorAll('.view-tab').forEach(tab => {
        tab.classList.toggle('active', tab.dataset.view === view);
    });
    renderCalendar();
}

function prevPeriod() {
    if (currentView === 'month') {
        currentCalDate.setMonth(currentCalDate.getMonth() - 1);
    } else if (currentView === 'week') {
        currentCalDate.setDate(currentCalDate.getDate() - 7);
    }
    renderCalendar();
}

function nextPeriod() {
    if (currentView === 'month') {
        currentCalDate.setMonth(currentCalDate.getMonth() + 1);
    } else if (currentView === 'week') {
        currentCalDate.setDate(currentCalDate.getDate() + 7);
    }
    renderCalendar();
}

function goToday() {
    currentCalDate = new Date();
    renderCalendar();
}

function renderCalendar() {
    const titleEl = document.getElementById('calendar-period-title');
    const container = document.getElementById('calendar-grid-container');
    if (!container) return;

    if (currentView === 'month') {
        renderMonthView(titleEl, container);
    } else if (currentView === 'week') {
        renderWeekView(titleEl, container);
    } else {
        renderAgendaView(titleEl, container);
    }
    requestAnimationFrame(syncCalendarBottomSlider);
}

function renderMonthView(titleEl, container) {
    const year = currentCalDate.getFullYear();
    const month = currentCalDate.getMonth();
    const monthNames = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
    if (titleEl) titleEl.innerText = `${monthNames[month]} ${year}`;

    // First day of month (0: Sun ... 6: Sat) -> Convert to Monday-start (0: Mon ... 6: Sun)
    const firstDay = new Date(year, month, 1);
    let startDayIdx = (firstDay.getDay() + 6) % 7;
    const daysInMonth = new Date(year, month + 1, 0).getDate();

    let html = `
    <div class="calendar-month-grid">
        <div class="cal-day-header">Mon</div>
        <div class="cal-day-header">Tue</div>
        <div class="cal-day-header">Wed</div>
        <div class="cal-day-header">Thu</div>
        <div class="cal-day-header">Fri</div>
        <div class="cal-day-header">Sat</div>
        <div class="cal-day-header">Sun</div>
    `;

    // Empty lead cells
    for (let i = 0; i < startDayIdx; i++) {
        html += `<div class="cal-day-cell cal-empty"></div>`;
    }

    const todayStr = formatLocalDate(new Date());

    for (let day = 1; day <= daysInMonth; day++) {
        const dateStr = `${year}-${String(month + 1).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
        const isToday = (dateStr === todayStr);

        // Find events on this day
        const dayEvents = calendarEvents.filter(e => e.date === dateStr);

        html += `
        <div class="cal-day-cell ${isToday ? 'cal-today' : ''}">
            <div class="cal-date-number">${day}</div>
            <div class="cal-events-list">
        `;

        dayEvents.forEach(ev => {
            const isConflict = ev.status === 'conflict';
            const badgeClass = isConflict ? 'cal-ev-conflict' : `cal-ev-${safeClassToken(ev.event_type)}`;
            const timePrefix = ev.start_time ? `${formatTime12h(ev.start_time)} ` : '';
            html += `
                <div class="cal-event-pill ${badgeClass}" onclick="showEventDetailsModal(${safeEventId(ev.id)})" title="${escapeHtml(ev.title)}">
                    ${isConflict ? '⚠️ ' : ''}${escapeHtml(timePrefix)}${escapeHtml(ev.title)}
                </div>
            `;
        });

        html += `
            </div>
        </div>
        `;
    }

    html += `</div>`;
    container.innerHTML = html;
}

function renderWeekView(titleEl, container) {
    const curr = new Date(currentCalDate);
    const day = (curr.getDay() + 6) % 7; // Monday = 0
    const monday = new Date(curr);
    monday.setDate(curr.getDate() - day);

    const sunday = new Date(monday);
    sunday.setDate(monday.getDate() + 6);

    const monthNames = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    if (titleEl) {
        titleEl.innerText = `${monthNames[monday.getMonth()]} ${monday.getDate()} - ${monthNames[sunday.getMonth()]} ${sunday.getDate()}, ${sunday.getFullYear()}`;
    }

    let html = `<div class="calendar-week-grid">`;

    for (let i = 0; i < 7; i++) {
        const d = new Date(monday);
        d.setDate(monday.getDate() + i);
        const dateStr = formatLocalDate(d);
        const dayNames = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
        const dayEvents = calendarEvents.filter(e => e.date === dateStr);

        html += `
        <div class="cal-week-col">
            <div class="cal-week-header">
                <strong>${dayNames[i]}</strong>
                <span>${d.getDate()}</span>
            </div>
            <div class="cal-week-events">
        `;

        dayEvents.forEach(ev => {
            const isConflict = ev.status === 'conflict';
            const startLabel = ev.start_time ? formatTime12h(ev.start_time) : 'All Day';
            const endLabel = ev.end_time ? ` - ${formatTime12h(ev.end_time)}` : '';
            html += `
                <div class="cal-week-event-card ${isConflict ? 'cal-ev-conflict' : `cal-ev-${safeClassToken(ev.event_type)}`}" onclick="showEventDetailsModal(${safeEventId(ev.id)})">
                    <div class="cal-ev-time">⏰ ${escapeHtml(startLabel)}${escapeHtml(endLabel)}</div>
                    <div class="cal-ev-title"><strong>${escapeHtml(ev.title)}</strong></div>
                    ${ev.location ? `<div class="cal-ev-loc">📍 ${escapeHtml(ev.location)}</div>` : ''}
                </div>
            `;
        });

        html += `
            </div>
        </div>
        `;
    }

    html += `</div>`;
    container.innerHTML = html;
}

function renderAgendaView(titleEl, container) {
    if (titleEl) titleEl.innerText = "Schedule Agenda & Timeline";

    if (!calendarEvents.length) {
        container.innerHTML = `<div class="empty-state"><p>No scheduled events found.</p></div>`;
        return;
    }

    const sorted = [...calendarEvents].sort((a, b) => a.date.localeCompare(b.date));

    let html = `<div class="cal-agenda-list">`;
    let lastDate = "";

    sorted.forEach(ev => {
        if (ev.date !== lastDate) {
            lastDate = ev.date;
            html += `<h4 class="agenda-date-separator">🗓️ ${escapeHtml(ev.date)}</h4>`;
        }

        const isConflict = ev.status === 'conflict';
        const startLabel = ev.start_time ? formatTime12h(ev.start_time) : 'All Day';
        const endLabel = ev.end_time ? formatTime12h(ev.end_time) : '';
        html += `
        <div class="agenda-item card ${isConflict ? 'border-danger' : ''}" onclick="showEventDetailsModal(${safeEventId(ev.id)})">
            <div class="agenda-time">
                ${escapeHtml(startLabel)}<br>
                <small>${escapeHtml(endLabel)}</small>
            </div>
            <div class="agenda-content">
                <div class="badge-group">
                    <span class="badge badge-${safeClassToken(ev.event_type)}">${escapeHtml(ev.event_type)}</span>
                    ${ev.course ? `<span class="badge badge-course">${escapeHtml(ev.course)}</span>` : ''}
                    ${isConflict ? '<span class="badge badge-high">⚠️ CSP Clash</span>' : ''}
                </div>
                <h3>${escapeHtml(ev.title)}</h3>
                ${ev.location ? `<p class="agenda-venue">📍 ${escapeHtml(ev.location)}</p>` : ''}
                ${ev.description ? `<p class="agenda-desc">${escapeHtml(ev.description)}</p>` : ''}
            </div>
            <div class="agenda-status">
                <span class="badge badge-${safeClassToken(ev.status)}">${escapeHtml(ev.status)}</span>
            </div>
        </div>
        `;
    });

    html += `</div>`;
    container.innerHTML = html;
}

function showEventDetailsModal(eventId) {
    const ev = calendarEvents.find(e => e.id === eventId);
    if (!ev) return;

    const modal = document.getElementById('cal-detail-modal');
    if (!modal) return;

    activeModalEventId = ev.id;
    document.getElementById('modal-ev-title').innerText = ev.title;
    document.getElementById('modal-ev-type').innerText = ev.event_type.toUpperCase();
    document.getElementById('modal-ev-date').innerText = ev.date;
    const startLabel = ev.start_time ? formatTime12h(ev.start_time) : 'All-Day';
    const endLabel = ev.end_time ? ` - ${formatTime12h(ev.end_time)}` : '';
    document.getElementById('modal-ev-time').innerText = `${startLabel}${endLabel}`;
    document.getElementById('modal-ev-loc').innerText = ev.location || 'N/A';
    document.getElementById('modal-ev-status').innerText = ev.status.toUpperCase();
    document.getElementById('modal-ev-desc').innerText = ev.description || 'No additional details provided.';

    const approveBtn = document.getElementById('modal-approve-btn');
    if (approveBtn) {
        approveBtn.style.display = ['pending', 'approved', 'conflict'].includes(ev.status) ? 'inline-flex' : 'none';
    }

    modal.style.display = 'flex';
}

function closeDetailModal() {
    activeModalEventId = null;
    const modal = document.getElementById('cal-detail-modal');
    if (modal) modal.style.display = 'none';
}

async function approveModalEvent() {
    if (!activeModalEventId) return;
    try {
        const resp = await fetch(`/api/events/${activeModalEventId}/approve`, { method: 'POST' });
        if (resp.ok) {
            showToast('Approved & synced to Google Calendar!', 'success');
            closeDetailModal();
            await loadCalendarEvents();
        } else {
            const err = await resp.json().catch(() => ({}));
            showToast(err.detail || 'Approval failed', 'error');
        }
    } catch (e) {
        showToast(e.message, 'error');
    }
}

async function deleteModalEvent() {
    if (!activeModalEventId) return;
    if (!confirm('Delete this event from ScheduleAgent and Google Calendar (if synced)?')) return;
    try {
        const resp = await fetch(`/api/events/${activeModalEventId}`, { method: 'DELETE' });
        const data = await resp.json();
        if (resp.ok) {
            showToast(data.google_calendar_deleted ? 'Deleted from App & Google Calendar!' : 'Event deleted!', 'success');
            closeDetailModal();
            await loadCalendarEvents();
        } else {
            showToast(data.detail || 'Failed to delete event', 'error');
        }
    } catch (e) {
        showToast(e.message, 'error');
    }
}

async function clearPastEventsFromCal() {
    if (!confirm('Delete ALL events before today from ScheduleAgent and Google Calendar?')) return;
    try {
        const resp = await fetch('/api/events/clear-past', { method: 'POST' });
        const data = await resp.json();
        if (resp.ok) {
            showToast(`Cleared ${data.deleted_count} past event(s) (${data.google_calendar_deleted} from Google Calendar)!`, 'success');
            await loadCalendarEvents();
        } else {
            showToast(data.detail || 'Failed to clear past events', 'error');
        }
    } catch (e) {
        showToast(e.message, 'error');
    }
}

function openCalAddModal() {
    const dateInput = document.getElementById('cal-new-date');
    if (dateInput && !dateInput.value) {
        dateInput.value = formatLocalDate(new Date());
    }
    const modal = document.getElementById('cal-add-modal');
    if (modal) modal.style.display = 'flex';
}

function closeCalAddModal() {
    const modal = document.getElementById('cal-add-modal');
    if (modal) modal.style.display = 'none';
}

async function submitCalNewEvent(e) {
    e.preventDefault();
    const syncToGoogle = document.getElementById('cal-new-sync').checked;
    const payload = {
        title: document.getElementById('cal-new-title').value,
        event_type: document.getElementById('cal-new-type').value,
        course: document.getElementById('cal-new-course').value || null,
        date: document.getElementById('cal-new-date').value,
        start_time: document.getElementById('cal-new-start').value || null,
        end_time: document.getElementById('cal-new-end').value || null,
        location: document.getElementById('cal-new-location').value || null,
        sync_to_google: syncToGoogle
    };
    try {
        const resp = await fetch('/api/events', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const data = await resp.json().catch(() => ({}));
        if (resp.ok) {
            showToast(
                data.google_event_id
                    ? 'Event added & synced to Google Calendar!'
                    : 'Event added to ScheduleAgent!',
                'success'
            );
            closeCalAddModal();
            e.target.reset();
            await loadCalendarEvents();
        } else {
            showToast(data.detail || 'Failed to add event', 'error');
        }
    } catch (err) {
        showToast(err.message, 'error');
    }
}
