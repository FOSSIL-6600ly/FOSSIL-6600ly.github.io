/* FOSSIL.6600ly · 홈 화면 앱(PWA) 서비스 워커
 *  · 원칙: 네트워크 우선. 새로 배포한 화면이 캐시 때문에 늦게 보이면 안 되므로
 *          항상 서버에 먼저 물어보고, 오프라인일 때만 캐시를 대신 쓴다.
 *  · Supabase API · 외부 CDN 요청은 가로채지 않는다(주문·로그인·결제에 영향 없음).
 *  · 파일을 고칠 때는 아래 CACHE 이름의 버전만 올리면 이전 캐시는 자동으로 지워진다.
 */
const CACHE = "fossil-6600ly-v1";
const PRECACHE = ["./", "./index.html", "./locales.js", "./logo.png", "./manifest.webmanifest", "./icon-192.png"];
const FALLBACK = "index.html";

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

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;                  // 주문·문의 등 쓰기 요청은 그대로 통과
  let url;
  try { url = new URL(req.url); } catch (e) { return; }
  if (url.origin !== self.location.origin) return;    // Supabase·CDN 등 외부 요청은 손대지 않는다
  if (url.pathname.endsWith("/sw.js")) return;        // 워커 스크립트 자체는 항상 네트워크
  event.respondWith(networkFirst(req));
});

async function networkFirst(req) {
  const cache = await caches.open(CACHE);
  try {
    const res = await fetch(req, { cache: "no-cache" });   // 브라우저 HTTP 캐시도 건너뛰고 서버에 확인
    if (res && res.status === 200 && (res.type === "basic" || res.type === "default")) {
      cache.put(req, res.clone()).catch(() => {});
    }
    return res;
  } catch (e) {
    const hit = await cache.match(req, { ignoreSearch: true });
    if (hit) return hit;                                   // 오프라인: 마지막으로 받은 파일
    if (req.mode === "navigate") {
      const shell = await cache.match(new URL(FALLBACK, self.registration.scope).href);
      if (shell) return shell;
    }
    return Response.error();
  }
}
