// AegisPay - Minimal Service Worker for PWA installability
// Network-first strategy (security app should never serve stale data)
const CACHE = 'aegispay-v1';

self.addEventListener('install', e => {
    self.skipWaiting();
});

self.addEventListener('activate', e => {
    e.waitUntil(self.clients.claim());
});

self.addEventListener('fetch', e => {
    // Network-first; never cache /api/trust (always fresh)
    if (e.request.url.includes('/api/')) {
        e.respondWith(fetch(e.request));
        return;
    }
    e.respondWith(
        fetch(e.request).catch(() => caches.match(e.request))
    );
});
