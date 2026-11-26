// Shared by the web app (window) and the download service worker (self).
'use strict';
(() => {
  // ------------------------------------------------------------------ SHA-256 (incremental)
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);

  class Sha256 {
    constructor() {
      this.h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
      this.buf = new Uint8Array(64); this.bufLen = 0; this.len = 0; this.w = new Uint32Array(64);
    }
    update(data) {
      let i = 0;
      this.len += data.length;
      if (this.bufLen > 0) {
        const n = Math.min(64 - this.bufLen, data.length);
        this.buf.set(data.subarray(0, n), this.bufLen);
        this.bufLen += n; i = n;
        if (this.bufLen < 64) return this;
        this.block(this.buf, 0); this.bufLen = 0;
      }
      for (; i + 64 <= data.length; i += 64) this.block(data, i);
      if (i < data.length) { this.buf.set(data.subarray(i), 0); this.bufLen = data.length - i; }
      return this;
    }
    block(d, o) {
      const w = this.w, H = this.h;
      for (let j = 0; j < 16; j++, o += 4) w[j] = (d[o] << 24) | (d[o + 1] << 16) | (d[o + 2] << 8) | d[o + 3];
      for (let j = 16; j < 64; j++) {
        const x = w[j - 15], y = w[j - 2];
        const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
      }
      let a = H[0], b = H[1], c = H[2], dd = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let j = 0; j < 64; j++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[j] + w[j]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (dd + t1) | 0; dd = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] += a; H[1] += b; H[2] += c; H[3] += dd; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }
    hex() {
      const len = this.len;
      const pad = new Uint8Array(((len + 9 + 63) & ~63) - len);
      pad[0] = 0x80;
      const hi = Math.floor(len / 0x20000000), lo = (len % 0x20000000) * 8;
      const dv = new DataView(pad.buffer);
      dv.setUint32(pad.length - 8, hi); dv.setUint32(pad.length - 4, lo);
      this.update(pad);
      return Array.from(this.h, (x) => x.toString(16).padStart(8, '0')).join('');
    }
  }
  const sha256Hex = async (bytes) => hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
  const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, '0')).join('');
  const enc = new TextEncoder();
  const b64u = (u8) => btoa(String.fromCharCode(...u8)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const unb64u = (s) => {
    const b = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4));
    return Uint8Array.from(b, (c) => c.charCodeAt(0));
  };

  // ------------------------------------------------------------------ E2E crypto (WebCrypto, AES-256-GCM)
  const E2E = {
    TAG: 16,
    newKey() { return b64u(crypto.getRandomValues(new Uint8Array(32))); },
    async keyCheck(key) {
      const raw = unb64u(key);
      if (raw.length !== 32) throw new Error('bad key');
      const k = await crypto.subtle.importKey('raw', raw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
      return b64u(new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode('koffer-key-check-v1'))));
    },
    async derive(key, salt, info) {
      const base = await crypto.subtle.importKey('raw', unb64u(key), 'HKDF', false, ['deriveKey']);
      return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) }, base,
        { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    },
    nonceAad(i, last) {
      const nonce = new Uint8Array(12); new DataView(nonce.buffer).setBigUint64(4, BigInt(i));
      // AAD = "koffer-e2e" || chunk index (u64 BE) || last-chunk flag
      const prefix = enc.encode('koffer-e2e');
      const aad = new Uint8Array(prefix.length + 9); aad.set(prefix, 0);
      new DataView(aad.buffer).setBigUint64(prefix.length, BigInt(i)); aad[prefix.length + 8] = last ? 1 : 0;
      return { iv: nonce, additionalData: aad };
    },
    async encryptChunk(k, i, last, data) {
      return new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', ...E2E.nonceAad(i, last) }, k, data));
    },
    async decryptChunk(k, i, last, data) {
      return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', ...E2E.nonceAad(i, last) }, k, data));
    },
    async sealMeta(key, salt, obj) {
      const k = await E2E.derive(key, salt, 'koffer-e2e-meta-v1');
      return b64u(new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, k, enc.encode(JSON.stringify(obj)))));
    },
    async openMeta(key, salt, s) {
      const k = await E2E.derive(key, salt, 'koffer-e2e-meta-v1');
      return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, k, unb64u(s))));
    },
  };

  self.KofferCrypto = { Sha256, sha256Hex, hex, b64u, unb64u, E2E };
})();
