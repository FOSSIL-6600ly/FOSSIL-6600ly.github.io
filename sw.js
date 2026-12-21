/* FOSSIL.6600ly · 홈 화면 앱(PWA) 서비스 워커
 *  · 화면(index.html)은 네트워크 우선 — 새로 배포한 화면이 캐시 때문에 늦게 보이면 안 된다.
 *    다만 네트워크가 느리면 3.5초에서 끊고 캐시로 바로 띄운 뒤, 받아 온 최신본은 캐시에만 갱신한다.
 *  · locales.js · 아이콘 · 로고 · 백과사전/도감 사진 등 정적 파일은 stale-while-revalidate
 *    (캐시를 즉시 돌려주고 최신본은 백그라운드에서 받아 둔다) → 앱 재진입·화면 전환이 즉시.
 *  · Supabase API · 외부 CDN 요청은 가로채지 않는다(주문·로그인·결제에 영향 없음).
 *  · 파일을 고칠 때는 아래 CACHE 이름의 버전만 올리면 이전 캐시는 자동으로 지워진다.
 *  · 새 버전은 사용자에게 알림·배너 없이 조용히 적용된다: install 즉시 skipWaiting,
 *    activate 즉시 clients.claim 으로 넘어가고, 화면은 작성 중인 입력·모달이 없을 때
 *    백그라운드에서만 스스로 새로고침해 최신 화면으로 바뀐다(2026-12-20).
 */
const CACHE = "fossil-6600ly-v38-20261221a";
const PRECACHE = [
  "./", "./index.html", "./locales.js", "./logo.png", "./logo.jpg",
  "./manifest.webmanifest", "./icon-192.png", "./icon-512.png", "./icon-maskable-512.png",
  "./apple-touch-icon.png",
  "./assets/dex/taxa.json"     // 오프라인에서도 도감 목록이 열리도록 (사진은 방문한 것만 캐시)
];
const FALLBACK = "index.html";
const NAV_TIMEOUT = 3500;    // 화면 요청: 이만큼 기다려도 안 오면 캐시로 먼저 띄운다
const ASSET_TIMEOUT = 8000;  // 캐시에 없는 정적 파일을 처음 받을 때의 한도
const RETRY_TIMEOUT = 45000; // 그 한도를 넘겼을 때 한 번 더 기다려 주는 시간 (큰 파일·느린 회선)

self.addEventListener("install", (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE);
    // 설치 직후 오프라인에서도 열리도록 핵심 파일만 미리 받아 둔다 (하나라도 실패해도 설치는 계속)
    await Promise.all(PRECACHE.map((u) =>
      cache.add(new Request(u, { cache: "reload" })).catch(() => {})
    ));
    await self.skipWaiting();   // 새 워커를 바로 활성화해 배포 반영을 기다리지 않게
  })());
});

self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)));
    await self.clients.claim();
  })());
});

// 홈 화면 앱을 지웠다 다시 깔았을 때 등, 페이지에서 즉시 최신 워커로 넘어오게 하는 통로
self.addEventListener("message", (event) => {
  if (event && event.data === "skipWaiting") self.skipWaiting();
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;                  // 주문·문의 등 쓰기 요청은 그대로 통과
  let url;
  try { url = new URL(req.url); } catch (e) { return; }
  if (url.origin !== self.location.origin) return;    // Supabase·CDN 등 외부 요청은 손대지 않는다
  if (url.pathname.endsWith("/sw.js")) return;        // 워커 스크립트 자체는 항상 네트워크
  if (req.mode === "navigate") { event.respondWith(networkFirst(req, NAV_TIMEOUT)); return; }
  if (isStaticAsset(url.pathname)) { event.respondWith(staleWhileRevalidate(req, ASSET_TIMEOUT)); return; }
  event.respondWith(networkFirst(req, ASSET_TIMEOUT));
});

function isStaticAsset(pathname) {
  // locales.js·아이콘·로고·사진·폰트처럼 내용이 잘 바뀌지 않는 파일
  if (pathname.indexOf("/assets/") > -1) return true;
  return /\.(?:js|css|png|jpe?g|webp|gif|svg|ico|avif|woff2?|ttf|otf|webmanifest)$/i.test(pathname);
}

function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("sw-timeout")), ms);
    promise.then(
      (v) => { clearTimeout(t); resolve(v); },
      (e) => { clearTimeout(t); reject(e); }
    );
  });
}

// 정적 파일의 캐시는 ?v=20261216c 같은 버전 글자를 무시하고 찾는다.
// (index.html 은 locales.js?v=… 로 부르고 미리 받기는 locales.js 로 하므로, 글자를 무시하지 않으면
//  매번 캐시를 비껴 가 느린 회선에서 8초를 넘기고 번역 키가 그대로 노출됐다 — 2026-12-17)

async function cachePut(cache, req, res) {
  try {
    if (res && res.status === 200 && (res.type === "basic" || res.type === "default")) {
      await cache.put(req, res.clone());
    }
  } catch (e) { /* 저장 실패는 화면 동작에 영향 없음 */ }
}

// 화면·일반 요청: 네트워크 우선, 늦으면 캐시로 먼저 띄우고 최신본은 뒤에서 받아 둔다
async function networkFirst(req, timeoutMs) {
  const cache = await caches.open(CACHE);
  const net = fetch(req).then(async (res) => { await cachePut(cache, req, res); return res; }).catch(() => null);
  try {
    const res = await withTimeout(net, timeoutMs);
    if (res) return res;
  } catch (e) { /* 시간 초과 → 캐시로 */ }
  const hit = await cache.match(req, { ignoreSearch: true });
  if (hit) return hit;
  if (req.mode === "navigate") {
    try {
      const shell = await cache.match(new URL(FALLBACK, self.registration.scope).href);
      if (shell) return shell;
      const root = await cache.match(new URL("./", self.registration.scope).href);
      if (root) return root;
    } catch (e) {}
  }
  return Response.error();
}

// 정적 파일: 캐시를 즉시 돌려주고 최신본은 백그라운드에서 갱신 (없으면 기다려서 받는다)
async function staleWhileRevalidate(req, timeoutMs) {
  const cache = await caches.open(CACHE);
  const hit = await cache.match(req, { ignoreSearch: true });
  const net = fetch(req).then(async (res) => { await cachePut(cache, req, res); return res; }).catch(() => null);
  if (hit) return hit;
  try {
    const res = await withTimeout(net, timeoutMs);
    if (res) return res;
  } catch (e) { /* 시간 초과 */ }
  // 캐시에도 없고 한도 안에 못 받았으면, 끊지 말고 계속 기다린다 (같은 요청을 버리지 않는다).
  // (locales.js 처럼 3.8MB 짜리 파일은 느린 회선에서 8초를 넘기는 일이 있다)
  try {
    const late = await withTimeout(net, RETRY_TIMEOUT);
    if (late) return late;
  } catch (e) { /* 그래도 안 오면 새로 한 번 더 */ }
  try {
    const again = await withTimeout(
      fetch(req).then(async (res) => { await cachePut(cache, req, res); return res; }).catch(() => null),
      RETRY_TIMEOUT
    );
    if (again) return again;
  } catch (e) { /* 아래에서 캐시·오류 */ }
  return (await cache.match(req, { ignoreSearch: true })) || Response.error();
}
