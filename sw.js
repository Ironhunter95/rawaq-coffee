/* Rawaq gate — service worker.
   Serves everything under ./site/ by decrypting ./enc/<id>.bin with the key saved at login.
   Without the key nothing under ./site/ is readable. */
const VERSION = 'rawaq-gate-1';
const BASE = new URL('./', self.location).pathname;          // e.g. /repo/
const SITE = BASE + 'site/';
let key = null, manifest = null;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('message', (e) => { if (e.data === 'lock') { key = null; manifest = null; } });

function idb() {
  return new Promise((res, rej) => { const r = indexedDB.open('rawaq-gate', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('k'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); });
}
async function loadKey() {
  if (key) return key;
  const db = await idb();
  key = await new Promise((res) => { const t = db.transaction('k').objectStore('k').get('key'); t.onsuccess = () => res(t.result || null); t.onerror = () => res(null); });
  return key;
}
async function decrypt(buf) {
  const iv = new Uint8Array(buf, 0, 12);
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, new Uint8Array(buf, 12));
}
async function loadManifest() {
  if (manifest) return manifest;
  const r = await fetch(BASE + 'enc/m.bin', { cache: 'no-cache' });
  manifest = JSON.parse(new TextDecoder().decode(await decrypt(await r.arrayBuffer())));
  return manifest;
}

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(SITE)) return;
  e.respondWith((async () => {
    try {
      if (!(await loadKey())) throw new Error('locked');
      const m = await loadManifest();
      let path = decodeURIComponent(url.pathname.slice(SITE.length));
      if (path === '' || path.endsWith('/')) path += 'index.html';
      const f = m.files[path];
      if (!f) return new Response('Not found', { status: 404 });
      const r = await fetch(BASE + 'enc/' + f.id + '.bin');
      const plain = await decrypt(await r.arrayBuffer());
      return new Response(plain, { headers: { 'Content-Type': f.type, 'Cache-Control': 'no-store' } });
    } catch (err) {
      key = null; manifest = null;
      if (e.request.mode === 'navigate') return Response.redirect(BASE, 302);
      return new Response('Locked', { status: 403 });
    }
  })());
});
