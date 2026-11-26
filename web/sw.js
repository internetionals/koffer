// Download service worker: streams downloads straight to disk instead of
// buffering them in memory. For end-to-end encrypted files it fetches the
// encrypted chunks with range requests and decrypts them on the fly.
// Every download is SHA-256 verified while streaming; the final piece is held
// back until the checksum matches, so a corrupted or tampered file never
// completes (the browser marks the download as failed instead).
//
// Protocol: the page posts {type: 'download', id, job} with a MessagePort,
// waits for {type: 'ready'}, then navigates to /sw-dl/<id>. Progress, 'done'
// and 'error' messages are posted back on the port.
'use strict';
// Trusted Types also apply to importScripts(); allow exactly the crypto module.
importScripts(self.trustedTypes
  ? self.trustedTypes.createPolicy('koffer-sw', { createScriptURL: (u) => { if (u !== '/static/crypto.js') throw new TypeError('blocked'); return u; } })
    .createScriptURL('/static/crypto.js')
  : '/static/crypto.js');
const { Sha256, E2E, unb64u } = self.KofferCrypto;

const jobs = new Map();
const JOB_TTL = 60_000;

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('message', (e) => {
  const d = e.data || {};
  if (d.type === 'download' && e.ports[0] && typeof d.id === 'string') {
    jobs.set(d.id, { ...d.job, port: e.ports[0], created: Date.now() });
    e.ports[0].postMessage({ type: 'ready' });
  }
  // {type: 'ping'} messages only serve to keep the worker alive during long downloads.
});

self.addEventListener('fetch', (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith('/sw-dl/')) return;
  const id = url.pathname.slice('/sw-dl/'.length);
  const job = jobs.get(id);
  for (const [k, j] of jobs) if (Date.now() - j.created > JOB_TTL) jobs.delete(k);
  if (!job) return; // the server answers 204: nothing happens
  jobs.delete(id);
  e.respondWith(respond(job));
});

function contentDisposition(name) {
  const ascii = name.replace(/[^\x20-\x7e]|["\\]/g, '_');
  const utf8 = encodeURIComponent(name).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
  return `attachment; filename="${ascii}"; filename*=UTF-8''${utf8}`;
}

async function fetchRange(url, start, end) {
  const r = await fetch(url, { headers: { Range: `bytes=${start}-${end}` }, credentials: 'same-origin' });
  if (r.status !== 206 && r.status !== 200) throw new Error('HTTP ' + r.status);
  return new Uint8Array(await r.arrayBuffer());
}

async function* plainSource(job) {
  const r = await fetch(job.url, { credentials: 'same-origin' });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  const reader = r.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return;
    yield value;
  }
}

async function* e2eSource(job) {
  const salt = unb64u(job.salt);
  const fileKey = await E2E.derive(job.key, salt, 'koffer-e2e-file-v1');
  const cs = job.chunkSize + E2E.TAG;
  const n = Math.max(1, Math.ceil(job.size / cs));
  const get = (i) => {
    const p = fetchRange(job.url, i * cs, Math.min(job.size, (i + 1) * cs) - 1);
    p.catch(() => {}); // rejection is handled when awaited
    return p;
  };
  let next = get(0);
  for (let i = 0; i < n; i++) {
    const ct = await next;
    if (i + 1 < n) next = get(i + 1); // prefetch one chunk ahead
    yield await E2E.decryptChunk(fileKey, i, i === n - 1, ct);
  }
}

// Hash everything, but only release the last piece once the checksum matched.
async function* verified(source, expected) {
  const hash = new Sha256();
  let held = null;
  for await (const piece of source) {
    hash.update(piece);
    if (held) yield held;
    held = piece;
  }
  if (hash.hex() !== expected) throw new Error('checksum');
  if (held) yield held;
}

function respond(job) {
  const port = job.port;
  const it = verified(job.e2e ? e2eSource(job) : plainSource(job), job.sha256);
  let sent = 0;
  let lastReport = 0;
  const stream = new ReadableStream({
    async pull(ctrl) {
      try {
        const { done, value } = await it.next();
        if (done) {
          ctrl.close();
          port.postMessage({ type: 'done', bytes: sent });
          return;
        }
        ctrl.enqueue(value);
        sent += value.length;
        if (Date.now() - lastReport > 250) {
          lastReport = Date.now();
          port.postMessage({ type: 'progress', bytes: sent });
        }
      } catch (err) {
        port.postMessage({ type: 'error', message: err && err.message === 'checksum' ? 'checksum' : String(err && err.message || err) });
        ctrl.error(err);
      }
    },
    cancel() {
      it.return().catch(() => {});
      port.postMessage({ type: 'error', message: 'cancelled' });
    },
  }, { highWaterMark: 1 });
  return new Response(stream, {
    headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': contentDisposition(job.name),
      'Content-Length': String(job.plainSize),
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
