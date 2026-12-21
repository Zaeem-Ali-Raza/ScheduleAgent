// ScheduleAgent service worker.
// Only static assets are cached. Authenticated HTML pages (dashboard,
// inbox, ...) are NEVER cached, so a shared device cannot resurrect the
// previous user's pages after logout (S-11).
const CACHE_NAME = 'schedule-agent-v3';
const STATIC_ASSETS = [
    '/static/css/styles.css',
    '/static/js/app.js',
    '/static/js/calendar.js',
    '/static/manifest.json',
    '/static/icons/icon-192.png',
    '/static/icons/icon-512.png'
];

// Install Event - Pre-cache static shell only
self.addEventListener('install', (event) => {
    event.waitUntil(
        caches.open(CACHE_NAME).then((cache) => {
            console.log('[SW] Pre-caching static assets');
            return cache.addAll(STATIC_ASSETS).catch(err => console.log('[SW] Cache addAll notice:', err));
        })
    );
    self.skipWaiting();
});

// Activate Event - Clean old caches (including v2 caches that may hold
// authenticated pages)
self.addEventListener('activate', (event) => {
    event.waitUntil(
        caches.keys().then((keys) => {
            return Promise.all(
                keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))
            );
        })
    );
    self.clients.claim();
});

// Allow the page to wipe caches on logout: navigator.serviceWorker.controller
// .postMessage({ type: 'CLEAR_CACHES' })
self.addEventListener('message', (event) => {
    if (event.data && event.data.type === 'CLEAR_CACHES') {
        event.waitUntil(
            caches.keys().then((keys) => Promise.all(keys.map((key) => caches.delete(key))))
        );
    }
});

// Fetch Event - static assets: network first with cache fallback.
// Everything else (pages, API, auth): network only, never cached.
self.addEventListener('fetch', (event) => {
    if (event.request.method !== 'GET') return;

    const url = new URL(event.request.url);
    const isStatic = url.origin === self.location.origin && url.pathname.startsWith('/static/');
    if (!isStatic) return; // let the browser do a normal network fetch

    event.respondWith(
        fetch(event.request)
            .then((response) => {
                if (response && response.ok) {
                    const clone = response.clone();
                    caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
                }
                return response;
            })
            .catch(() => caches.match(event.request))
    );
});

// Web Push Event - Display notification to student
self.addEventListener('push', (event) => {
    let data = { title: '📅 Schedule Assistant Alert', body: 'New schedule notice received.', url: '/dashboard' };
    try {
        if (event.data) {
            data = event.data.json();
        }
    } catch (e) {
        if (event.data) data.body = event.data.text();
    }

    const options = {
        body: data.body,
        icon: data.icon || '/static/icons/icon-192.png',
        badge: data.badge || '/static/icons/icon-192.png',
        data: { url: data.url || '/dashboard' },
        vibrate: [200, 100, 200]
    };

    event.waitUntil(
        self.registration.showNotification(data.title, options)
    );
});

// Notification Click Event - Navigate to event or dashboard
self.addEventListener('notificationclick', (event) => {
    event.notification.close();
    const targetUrl = (event.notification.data && event.notification.data.url) ? event.notification.data.url : '/dashboard';

    event.waitUntil(
        clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clientList) => {
            for (const client of clientList) {
                if (client.url.includes(targetUrl) && 'focus' in client) {
                    return client.focus();
                }
            }
            if (clients.openWindow) {
                return clients.openWindow(targetUrl);
            }
        })
    );
});
