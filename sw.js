/* Service worker закрытого TechBots: расшифровывает файлы только после верного пароля. */
'use strict';
const AAD_VERIFIER = 'TechBotsPagesVerifier';
const enc = new TextEncoder();
let key = null;
let manifestPromise = null;

function scopeUrl(rel) { return new URL(rel, self.registration.scope); }
function base64ToBytes(s) { const bin = atob(s); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
function loadManifest() {
  if (!manifestPromise) manifestPromise = fetch(scopeUrl('manifest.json'), { cache: 'no-store' }).then((r) => { if (!r.ok) throw new Error('manifest'); return r.json(); });
  return manifestPromise;
}

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

self.addEventListener('message', (event) => {
  if (!event.data || event.data.type !== 'unlock') return;
  const port = event.ports && event.ports[0];
  (async () => {
    try {
      key = await crypto.subtle.importKey('raw', event.data.key, 'AES-GCM', false, ['decrypt']);
      await loadManifest();
      if (port) port.postMessage({ ok: true });
    } catch (e) {
      key = null;
      if (port) port.postMessage({ ok: false });
    }
  })();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  const scope = new URL(self.registration.scope);
  if (!url.pathname.startsWith(scope.pathname)) return;
  let rel;
  try { rel = decodeURIComponent(url.pathname.slice(scope.pathname.length)); } catch (e) { return; }
  if (!rel.startsWith('app/')) return;
  const inner = rel.slice(4);
  // AudioWorklet-скрипты движка лежат открыто в app/ и не содержат игровых данных.
  if (inner.endsWith('.worklet.js')) return;
  event.respondWith(serveApp(inner, req));
});

async function serveApp(inner, req) {
  const gate = scopeUrl('./').href;
  if (!key) {
    if (req.mode === 'navigate') return Response.redirect(gate, 302);
    return new Response('Locked', { status: 401, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }
  let rel = inner === '' ? 'index.html' : inner;
  try { rel = decodeURIComponent(rel); } catch (e) {}
  const manifest = await loadManifest();
  const meta = manifest.files[rel];
  if (!meta) return new Response('Not found', { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  const blobRes = await fetch(scopeUrl('data/' + rel + '.bin'), { cache: 'no-store' });
  if (!blobRes.ok) return new Response('Missing', { status: 404 });
  const blob = new Uint8Array(await blobRes.arrayBuffer());
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: blob.slice(0, 12), additionalData: enc.encode(rel) }, key, blob.slice(12));
    return new Response(plain, { status: 200, headers: { 'Content-Type': meta.type || 'application/octet-stream', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' } });
  } catch (e) {
    return new Response('Locked', { status: 423, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  }
}
