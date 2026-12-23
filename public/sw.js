// Aqua Pond Jobs service worker: quick start, last-known jobs when offline, and enquiry notifications.
const SHELL = 'shell-v1', DATA = 'data-v1';
const SHELL_FILES = ['/', '/manifest.json', '/icon-180.png', '/icon-192.png', '/icon-512.png'];
// Read-only API answers kept so the app can open with no signal. Only successful answers are kept.
const CACHE_API = new Set(['/api/me', '/api/docs', '/api/settings', '/api/users']);

self.addEventListener('install', e => {
  e.waitUntil(caches.open(SHELL).then(c => c.addAll(SHELL_FILES)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== SHELL && k !== DATA).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});

async function networkFirst(req, cacheName, key) {
  try {
    const res = await fetch(req);
    if (res.ok) { const c = await caches.open(cacheName); c.put(key || req, res.clone()); }
    else if (res.status === 401 && cacheName === DATA) await caches.delete(DATA);
    return res;
  } catch (e) {
    const hit = await caches.match(key || req);
    if (hit) { const h = new Headers(hit.headers); h.set('X-From-Cache', '1'); return new Response(hit.body, { status: hit.status, headers: h }); }
    throw e;
  }
}

self.addEventListener('fetch', e => {
  const req = e.request, url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== location.origin) return;
  if (req.mode === 'navigate') { e.respondWith(networkFirst(req, SHELL, '/')); return; }
  if (CACHE_API.has(url.pathname)) { e.respondWith(networkFirst(req, DATA)); return; }
  if (url.pathname.startsWith('/api/')) return; // photos, stamp and the rest: always live
  if (SHELL_FILES.includes(url.pathname)) e.respondWith(networkFirst(req, SHELL));
});

self.addEventListener('message', e => { if (e.data === 'signed-out') e.waitUntil(caches.delete(DATA)); });

self.addEventListener('push', e => {
  e.waitUntil(self.registration.showNotification('New website enquiry', {
    body: 'Tap to read it in the Inbox.', icon: '/icon-192.png', badge: '/icon-192.png', tag: 'enquiry', renotify: true, data: { url: '/#inbox' },
  }));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const target = new URL(e.notification.data?.url || '/#inbox', location.origin).href;
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
    for (const c of list) if (new URL(c.url).origin === location.origin) return c.focus().then(w => (w || c).navigate ? (w || c).navigate(target) : null);
    return self.clients.openWindow(target);
  }));
});
