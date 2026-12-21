// Escape user/email-controlled text before any innerHTML interpolation.
function escapeHtml(value) {
    return String(value ?? '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

// Automatic CSRF Header Injection + Step-up PIN/2FA Retry for same-origin fetch()
(function () {
    const _origFetch = window.fetch.bind(window);
    window.fetch = async function (resource, options = {}) {
        const opts = Object.assign({}, options);
        const method = (opts.method || 'GET').toUpperCase();
        const urlStr = typeof resource === 'string' ? resource : (resource && resource.url) || '';
        const isSameOrigin = urlStr.startsWith('/') || urlStr.startsWith(window.location.origin);

        if (isSameOrigin && ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
            const csrfMeta = document.querySelector('meta[name="csrf-token"]');
            const csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : '';
            const headers = new Headers(opts.headers || {});
            if (csrfToken && !headers.has('X-CSRF-Token')) {
                headers.set('X-CSRF-Token', csrfToken);
            }
            opts.headers = headers;
        }

        let resp = await _origFetch(resource, opts);

        // Redirect cleanly if session expired instead of failing silently
        if (resp.status === 401 && isSameOrigin) {
            showToast('Session expired. Redirecting to sign in...', 'error');
            setTimeout(() => { window.location.href = '/?error=Session%20expired.%20Please%20sign%20in%20again.'; }, 900);
            return resp;
        }

        // If backend requests PIN or 2FA code for a sensitive action, prompt user and retry once
        if (resp.status === 403 && isSameOrigin) {
            try {
                const clone = resp.clone();
                const body = await clone.json();
                if (body && body.detail && body.detail.includes('Security verification required')) {
                    const secCode = window.prompt('🔐 ' + body.detail + '\n\nEnter your Security PIN or 6-digit 2FA code:');
                    if (secCode) {
                        const retryHeaders = new Headers(opts.headers || {});
                        retryHeaders.set('X-Security-Code', secCode.trim());
                        opts.headers = retryHeaders;
                        resp = await _origFetch(resource, opts);
                    }
                }
            } catch (_) {
                // Ignore JSON parse errors
            }
        }
        return resp;
    };
})();

// Theme Management
function initTheme() {
    const savedTheme = localStorage.getItem('theme') || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
    document.documentElement.setAttribute('data-theme', savedTheme);
}

function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme') || 'light';
    const next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('theme', next);
}

// Toast Notifications (XSS-safe textContent rendering)
function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    const icon = type === 'success' ? '✅' : (type === 'error' ? '❌' : 'ℹ️');
    const iconSpan = document.createElement('span');
    iconSpan.textContent = icon;
    const msgSpan = document.createElement('span');
    msgSpan.textContent = message;
    toast.appendChild(iconSpan);
    toast.appendChild(document.createTextNode(' '));
    toast.appendChild(msgSpan);
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        setTimeout(() => toast.remove(), 300);
    }, 4000);
}

// Trigger Inbox Scan
async function triggerManualScan() {
    const btn = document.getElementById('scan-now-btn');
    if (btn) {
        btn.disabled = true;
        btn.innerHTML = `<span class="icon">⏳</span> Scanning...`;
    }
    showToast('Starting email scan & schedule analysis...', 'info');

    try {
        const resp = await fetch('/api/scan', { method: 'POST' });
        const data = await resp.json().catch(() => ({}));
        if (resp.ok && !data.error) {
            showToast(`Scan complete! Processed: ${data.processed_emails || 0}, New events: ${data.new_events || 0}`, 'success');
            setTimeout(() => window.location.reload(), 1200);
        } else {
            // e.g. 409 google_not_connected: show the real reason, don't
            // pretend the inbox was scanned.
            showToast(data.error || data.detail || 'Scan failed', 'error');
        }
    } catch (err) {
        showToast('Error connecting to scan service: ' + err.message, 'error');
    } finally {
        if (btn) {
            btn.disabled = false;
            btn.innerHTML = `<span class="icon">🔄</span> <span class="hide-sm">Scan Inbox</span>`;
        }
    }
}

// Register PWA Service Worker at root scope '/'
if ('serviceWorker' in navigator) {
    window.addEventListener('load', () => {
        navigator.serviceWorker.register('/service-worker.js', { scope: '/' })
            .then(reg => console.log('[PWA] Service Worker registered:', reg.scope))
            .catch(err => console.log('[PWA] Service Worker registration failed:', err));
    });
}

// Auto bottom horizontal slider for all wide tables (.table-container) on narrow / half screens
function initAutoTableSliders() {
    document.querySelectorAll('.table-container').forEach(container => {
        if (container.dataset.hasSlider === '1') return;
        container.dataset.hasSlider = '1';

        const bar = document.createElement('div');
        bar.className = 'cal-hscroll-bar table-hscroll-bar';
        bar.style.display = 'none';

        const label = document.createElement('span');
        label.className = 'cal-hscroll-label';
        label.textContent = '◀ Slide Table ▶';

        const slider = document.createElement('input');
        slider.type = 'range';
        slider.className = 'cal-hscroll-range';
        slider.min = '0';
        slider.max = '100';
        slider.value = '0';
        slider.setAttribute('aria-label', 'Scroll table horizontally');

        bar.appendChild(label);
        bar.appendChild(slider);
        container.insertAdjacentElement('afterend', bar);

        const sync = () => {
            const maxScroll = container.scrollWidth - container.clientWidth;
            if (maxScroll > 4) {
                bar.style.display = 'flex';
                slider.value = String(Math.round((container.scrollLeft / maxScroll) * 100));
            } else {
                bar.style.display = 'none';
            }
        };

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
            new ResizeObserver(sync).observe(container);
        }
        window.addEventListener('resize', sync);
        requestAnimationFrame(sync);
    });
}

// Initialize theme and responsive sliders on DOM ready
document.addEventListener('DOMContentLoaded', () => {
    initTheme();
    initAutoTableSliders();
});
