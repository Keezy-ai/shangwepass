// ShangwePass service worker: makes the site installable and keeps it usable on a bad connection.
// Pages always come from the network. Only public pages (no account, order or CSRF data) are kept
// for offline reading; dashboard, admin, login, order and API responses are never stored.
const VERSION = "{{ version }}";
const STATIC = "sp-static-" + VERSION;
const PAGES = "sp-pages-" + VERSION;
const OFFLINE = "/offline";
const PRECACHE = [OFFLINE, "/static/style.css?v=" + VERSION, "/static/icons/icon-192.png", "/static/icons/icon.svg"];
const PUBLIC_PAGE = /^\/(e\/[^/]+|terms|privacy|contact)?$/;

self.addEventListener("install", event => {
  event.waitUntil(caches.open(STATIC).then(c => c.addAll(PRECACHE)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", event => {
  event.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== STATIC && k !== PAGES).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

function cacheable(res) {
  const cc = res.headers.get("Cache-Control") || "";
  return res.ok && res.type === "basic" && !res.redirected && !/no-store|private/.test(cc);
}

self.addEventListener("fetch", event => {
  const req = event.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin) return;

  if (req.mode === "navigate") {
    // Network first. Public pages are saved for offline reading; everything else is not.
    const save = PUBLIC_PAGE.test(url.pathname) && !url.search;
    event.respondWith(fetch(req).then(res => {
      if (save && cacheable(res)) {
        const copy = res.clone();
        caches.open(PAGES).then(c => c.put(req, copy));
      }
      return res;
    }).catch(async () => (save && await caches.match(req, { cacheName: PAGES })) || caches.match(OFFLINE)));
    return;
  }

  if (url.pathname.startsWith("/static/")) {
    // Stale-while-revalidate: instant from cache, refreshed in the background.
    event.respondWith(caches.open(STATIC).then(async cache => {
      const hit = await cache.match(req);
      const fresh = fetch(req).then(res => {
        if (cacheable(res)) cache.put(req, res.clone());
        return res;
      });
      if (hit) { event.waitUntil(fresh.catch(() => {})); return hit; }
      return fresh;
    }));
  }
  // Anything else (APIs, check-in, payments) goes straight to the network, untouched.
});
