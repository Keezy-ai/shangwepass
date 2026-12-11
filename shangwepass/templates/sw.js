// ShangwePass service worker: makes the site installable and keeps it usable on a bad connection.
// Pages always come from the network. Only public pages (no account, order or CSRF data) are kept
// for offline reading; dashboard, admin, login, order and API responses are never stored.
const VERSION = "{{ version }}";
const STATIC = "sp-static-" + VERSION;
const PAGES = "sp-pages-" + VERSION;
const OFFLINE = "/offline";
const PRECACHE = [OFFLINE, "/static/style.css?v=" + VERSION, "/static/icons/icon-192.png", "/static/icons/icon.svg",
  "/static/jsQR.js?v=" + VERSION,
  "/static/fonts/plus-jakarta-sans-latin.woff2", "/static/fonts/bricolage-grotesque-latin.woff2"];
const PUBLIC_PAGE = /^\/(e\/[^/]+|terms|privacy|contact)?$/;
// The gate scanner must open with no signal: its page is kept on the phone (it holds no ticket data;
// the saved ticket list lives in the page's own storage), and the newest copy is used when online.
const SCAN = "sp-scan";
const SCAN_PAGE = /^\/dashboard\/events\/[0-9a-f-]{36}\/scan$/;

self.addEventListener("install", event => {
  event.waitUntil(caches.open(STATIC).then(c => c.addAll(PRECACHE)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", event => {
  event.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== STATIC && k !== PAGES && k !== SCAN).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

// A single dropped request on mobile data shouldn't show the offline page: try a few times first.
async function fetchRetry(req, tries = 3) {
  for (let i = 1; ; i++) {
    try { return await fetch(req); }
    catch (e) {
      if (i >= tries) throw e;
      await new Promise(r => setTimeout(r, 700 * i));
    }
  }
}

function cacheable(res) {
  const cc = res.headers.get("Cache-Control") || "";
  return res.ok && res.type === "basic" && !res.redirected && !/no-store|private/.test(cc);
}

self.addEventListener("fetch", event => {
  const req = event.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin) return;

  if (req.mode === "navigate" && SCAN_PAGE.test(url.pathname)) {
    // Network first, but don't keep the gate waiting on a weak signal: after 4 seconds use the saved copy.
    event.respondWith((async () => {
      const cache = await caches.open(SCAN);
      const network = fetch(req).then(res => {
        if (res.ok && !res.redirected && res.type === "basic") cache.put(url.pathname, res.clone());
        return res;
      });
      const saved = await cache.match(url.pathname);
      if (!saved) return network.catch(() => caches.match(OFFLINE));
      const slow = new Promise(r => setTimeout(() => r(saved), 4000));
      event.waitUntil(network.catch(() => {}));
      return Promise.race([network.catch(() => saved), slow]);
    })());
    return;
  }

  if (req.mode === "navigate") {
    // Only public pages (home, event pages, terms...) get offline help. Sign-in, dashboard, admin,
    // tickets and payments are left entirely to the browser, so the helper never gets in their way.
    if (!PUBLIC_PAGE.test(url.pathname)) return;
    const save = !url.search;
    event.respondWith(fetchRetry(req).then(res => {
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
