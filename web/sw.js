/* MControl PWA Service Worker v306 — Zero-Trap Network-Direct Navigation */
const CACHE_NAME = 'mcontrol-pwa-v365';
const PRECACHE_URLS = [
  './manifest.json',
  './icon-192.png',
  './favicon.svg',
  './favicon.png'
];

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache =>
      Promise.allSettled(PRECACHE_URLS.map(u => cache.add(new Request(u, { cache: 'reload' }))))
    )
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

self.addEventListener('message', event => {
  if (event.data && event.data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // NEVER intercept HTML navigations, API calls, JS/CSS code assets, or dist downloads!
  // This guarantees logout/login, UI mode switches, and panel updates NEVER get stuck on a cached offline screen.
  if (
    req.mode === 'navigate' ||
    url.pathname.includes('/api/') ||
    url.pathname.includes('/_mc_dist/') ||
    /\.(?:html|js|css)$/i.test(url.pathname)
  ) {
    return;
  }

  // Only cache static icons/manifest
  event.respondWith(
    caches.match(req).then(cached => {
      const net = fetch(req).then(resp => {
        if (resp && resp.ok) {
          const clone = resp.clone();
          caches.open(CACHE_NAME).then(c => c.put(req, clone)).catch(() => {});
        }
        return resp;
      }).catch(() => cached || new Response('', { status: 504, statusText: 'Offline' }));
      if (cached) {
        event.waitUntil(net);
        return cached;
      }
      return net;
    })
  );
});

self.addEventListener('notificationclick', event => {
  event.notification.close();
  event.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
      for (const c of list) {
        if ('focus' in c) return c.focus();
      }
      if (clients.openWindow) return clients.openWindow('./');
    })
  );
});
