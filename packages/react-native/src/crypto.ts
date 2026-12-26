// PassGate Kit - dependency-free cryptography for React Native, React Native Web and Node.
// SHA-256, HMAC-SHA-256, PBKDF2, salted credentials, HMAC session tokens, and AES-256-GCM.
// Uses globalThis.crypto.getRandomValues when available; AES-GCM uses WebCrypto when present
// and a pure TypeScript implementation otherwise, so Level 4 works on native iOS/Android too.
// Made by Farbod Yekta.

import type { Credential, SessionClaims, Vault } from './types';

/* ------------------------------- bytes & encoding ------------------------------- */

const textEncoder = typeof TextEncoder !== 'undefined' ? new TextEncoder() : null;
const textDecoder = typeof TextDecoder !== 'undefined' ? new TextDecoder() : null;

export function utf8Encode(str: string): Uint8Array {
  if (textEncoder) return textEncoder.encode(str);
  const out: number[] = [];
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
      const lo = str.charCodeAt(i + 1);
      if (lo >= 0xdc00 && lo <= 0xdfff) { c = 0x10000 + ((c - 0xd800) << 10) + (lo - 0xdc00); i++; }
    }
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return new Uint8Array(out);
}

export function utf8Decode(bytes: Uint8Array): string {
  if (textDecoder) return textDecoder.decode(bytes);
  let s = '';
  for (let i = 0; i < bytes.length; ) {
    const b = bytes[i++];
    let cp: number;
    if (b < 0x80) cp = b;
    else if (b < 0xe0) cp = ((b & 31) << 6) | (bytes[i++] & 63);
    else if (b < 0xf0) cp = ((b & 15) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63);
    else cp = ((b & 7) << 18) | ((bytes[i++] & 63) << 12) | ((bytes[i++] & 63) << 6) | (bytes[i++] & 63);
    if (cp > 0xffff) { cp -= 0x10000; s += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 1023)); }
    else s += String.fromCharCode(cp);
  }
  return s;
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function toBase64(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i], b = i + 1 < bytes.length ? bytes[i + 1] : 0, c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64[a >> 2] + B64[((a & 3) << 4) | (b >> 4)];
    out += i + 1 < bytes.length ? B64[((b & 15) << 2) | (c >> 6)] : '=';
    out += i + 2 < bytes.length ? B64[c & 63] : '=';
  }
  return out;
}

export function fromBase64(b64: string): Uint8Array {
  const s = String(b64).replace(/-/g, '+').replace(/_/g, '/').replace(/[^A-Za-z0-9+/]/g, '');
  const out: number[] = [];
  let buf = 0, bits = 0;
  for (let i = 0; i < s.length; i++) {
    buf = (buf << 6) | B64.indexOf(s[i]);
    bits += 6;
    if (bits >= 8) { bits -= 8; out.push((buf >> bits) & 0xff); }
  }
  return new Uint8Array(out);
}

export function toHex(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += (bytes[i] < 16 ? '0' : '') + bytes[i].toString(16);
  return s;
}

export function fromHex(hex: string): Uint8Array {
  const out = new Uint8Array(Math.floor(hex.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

let fallbackSeed = 0x9e3779b9;
export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  const c = (globalThis as any).crypto;
  if (c && typeof c.getRandomValues === 'function') { c.getRandomValues(out); return out; }
  // Last-resort fallback for runtimes without a CSPRNG (install react-native-get-random-values for production salts).
  for (let i = 0; i < n; i++) {
    fallbackSeed ^= fallbackSeed << 13; fallbackSeed ^= fallbackSeed >>> 17; fallbackSeed ^= fallbackSeed << 5;
    out[i] = ((fallbackSeed >>> 0) ^ Math.floor(Math.random() * 256) ^ (Date.now() & 0xff)) & 0xff;
  }
  return out;
}

/** Constant-time comparison of two strings. */
export function safeEqual(a: string, b: string): boolean {
  a = String(a); b = String(b);
  let diff = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) diff |= (a.charCodeAt(i % (a.length || 1)) || 0) ^ (b.charCodeAt(i % (b.length || 1)) || 0);
  return diff === 0;
}

function safeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  let diff = a.length ^ b.length;
  for (let i = 0; i < Math.max(a.length, b.length); i++) diff |= (a[i % (a.length || 1)] || 0) ^ (b[i % (b.length || 1)] || 0);
  return diff === 0;
}

/* ------------------------------- SHA-256 ------------------------------- */

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);

const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));

export function sha256(msg: Uint8Array): Uint8Array {
  const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const l = msg.length;
  const padded = new Uint8Array(((l + 9 + 63) >> 6) << 6);
  padded.set(msg);
  padded[l] = 0x80;
  const dv = new DataView(padded.buffer);
  const bitLen = l * 8;
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
  const W = new Uint32Array(64);
  for (let off = 0; off < padded.length; off += 64) {
    for (let t = 0; t < 16; t++) W[t] = dv.getUint32(off + t * 4);
    for (let t = 16; t < 64; t++) {
      const s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
      const s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
    }
    let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (let t = 0; t < 64; t++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const mj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + mj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i]);
  return out;
}

export function hmacSha256(key: Uint8Array, msg: Uint8Array): Uint8Array {
  if (key.length > 64) key = sha256(key);
  const k = new Uint8Array(64); k.set(key);
  const ip = new Uint8Array(64 + msg.length), op = new Uint8Array(96);
  for (let i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
  ip.set(msg, 64);
  op.set(sha256(ip), 64);
  return sha256(op);
}

/** PBKDF2-HMAC-SHA-256 (pure TypeScript, identical output to WebCrypto and Python hashlib). */
export function pbkdf2(password: Uint8Array, salt: Uint8Array, iterations: number, dkLen = 32): Uint8Array {
  const blocks = Math.ceil(dkLen / 32);
  const out = new Uint8Array(blocks * 32);
  for (let b = 1; b <= blocks; b++) {
    const idx = new Uint8Array(salt.length + 4);
    idx.set(salt);
    new DataView(idx.buffer).setUint32(salt.length, b);
    let u = hmacSha256(password, idx);
    const t = new Uint8Array(u);
    for (let i = 1; i < iterations; i++) {
      u = hmacSha256(password, u);
      for (let j = 0; j < 32; j++) t[j] ^= u[j];
    }
    out.set(t, (b - 1) * 32);
  }
  return out.slice(0, dkLen);
}

export async function sha256Hex(text: string): Promise<string> {
  return toHex(sha256(utf8Encode(text)));
}

/* ------------------------------- salted credentials (Level 2/3) ------------------------------- */

export async function hashSecret(secret: string, opts: { salt?: string; iterations?: number; algorithm?: 'pbkdf2' | 'sha256' } = {}): Promise<Credential> {
  const salt = opts.salt ? fromHex(opts.salt) : randomBytes(16);
  if (opts.algorithm === 'sha256') {
    return { algorithm: 'sha256', salt: toHex(salt), hash: toHex(sha256(concat(salt, utf8Encode(secret)))) };
  }
  const iterations = opts.iterations || 150000;
  return { algorithm: 'pbkdf2', salt: toHex(salt), iterations, hash: toHex(pbkdf2(utf8Encode(secret), salt, iterations, 32)) };
}

export async function verifySecret(secret: string, cred?: Credential | null): Promise<boolean> {
  if (!cred) return false;
  const again = await hashSecret(secret, { salt: cred.salt, iterations: cred.iterations, algorithm: cred.algorithm });
  return safeEqual(again.hash, cred.hash);
}

/* ------------------------------- session tokens (Level 3) ------------------------------- */

const b64url = (b: Uint8Array) => toBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function issueToken(claims: Record<string, unknown>, secret: string, ttlSeconds = 1800): string {
  const now = Math.floor(Date.now() / 1000);
  const payload = { ...claims, iat: now, exp: now + ttlSeconds };
  const body = b64url(utf8Encode(JSON.stringify({ alg: 'HS256', typ: 'PGK' }))) + '.' + b64url(utf8Encode(JSON.stringify(payload)));
  return body + '.' + b64url(hmacSha256(utf8Encode(secret), utf8Encode(body)));
}

export function verifyToken(token: string, secret: string): { ok: boolean; reason?: string; claims?: SessionClaims } {
  try {
    const parts = String(token).split('.');
    if (parts.length !== 3) return { ok: false, reason: 'malformed' };
    const expected = b64url(hmacSha256(utf8Encode(secret), utf8Encode(parts[0] + '.' + parts[1])));
    if (!safeEqual(expected, parts[2])) return { ok: false, reason: 'bad-signature' };
    const claims = JSON.parse(utf8Decode(fromBase64(parts[1]))) as SessionClaims;
    if (!claims.exp || claims.exp < Math.floor(Date.now() / 1000)) return { ok: false, reason: 'expired', claims };
    return { ok: true, claims };
  } catch {
    return { ok: false, reason: 'malformed' };
  }
}

/* ------------------------------- AES-256 (pure TypeScript) ------------------------------- */

const SBOX = new Uint8Array(256);
const INV_SBOX = new Uint8Array(256);
(function initSbox() {
  const rotl8 = (x: number, n: number) => ((x << n) | (x >>> (8 - n))) & 0xff;
  let p = 1, q = 1;
  do {
    p = (p ^ (p << 1) ^ (p & 0x80 ? 0x1b : 0)) & 0xff;
    q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xff;
    if (q & 0x80) q ^= 0x09;
    const s = (q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63) & 0xff;
    SBOX[p] = s;
    INV_SBOX[s] = p;
  } while (p !== 1);
  SBOX[0] = 0x63;
  INV_SBOX[0x63] = 0;
})();

function xtime(a: number) { return ((a << 1) ^ (a & 0x80 ? 0x1b : 0)) & 0xff; }
function gmul(a: number, b: number) {
  let r = 0;
  while (b) { if (b & 1) r ^= a; a = xtime(a); b >>= 1; }
  return r & 0xff;
}

class Aes256 {
  private rk = new Uint8Array(240);
  constructor(key: Uint8Array) {
    if (key.length !== 32) throw new Error('AES-256 needs a 32-byte key');
    const rk = this.rk;
    rk.set(key);
    let rcon = 1;
    for (let i = 32; i < 240; i += 4) {
      let t0 = rk[i - 4], t1 = rk[i - 3], t2 = rk[i - 2], t3 = rk[i - 1];
      if (i % 32 === 0) {
        const tmp = t0; t0 = SBOX[t1] ^ rcon; t1 = SBOX[t2]; t2 = SBOX[t3]; t3 = SBOX[tmp];
        rcon = xtime(rcon);
      } else if (i % 32 === 16) {
        t0 = SBOX[t0]; t1 = SBOX[t1]; t2 = SBOX[t2]; t3 = SBOX[t3];
      }
      rk[i] = rk[i - 32] ^ t0; rk[i + 1] = rk[i - 31] ^ t1; rk[i + 2] = rk[i - 30] ^ t2; rk[i + 3] = rk[i - 29] ^ t3;
    }
  }
  encryptBlock(input: Uint8Array): Uint8Array {
    const s = new Uint8Array(input.subarray(0, 16));
    const rk = this.rk;
    for (let i = 0; i < 16; i++) s[i] ^= rk[i];
    for (let round = 1; round <= 14; round++) {
      for (let i = 0; i < 16; i++) s[i] = SBOX[s[i]];
      // ShiftRows
      let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
      t = s[2]; s[2] = s[10]; s[10] = t; t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
      if (round < 14) {
        for (let c = 0; c < 4; c++) {
          const o = c * 4;
          const a0 = s[o], a1 = s[o + 1], a2 = s[o + 2], a3 = s[o + 3];
          s[o] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
          s[o + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
          s[o + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
          s[o + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
        }
      }
      for (let i = 0; i < 16; i++) s[i] ^= rk[round * 16 + i];
    }
    return s;
  }
}

/* ------------------------------- GCM ------------------------------- */

function ghashMul(x: Uint8Array, y: Uint8Array): Uint8Array {
  const z = new Uint8Array(16);
  const v = new Uint8Array(y);
  for (let i = 0; i < 128; i++) {
    if ((x[i >> 3] >> (7 - (i & 7))) & 1) for (let j = 0; j < 16; j++) z[j] ^= v[j];
    const lsb = v[15] & 1;
    for (let j = 15; j > 0; j--) v[j] = ((v[j] >> 1) | ((v[j - 1] & 1) << 7)) & 0xff;
    v[0] >>= 1;
    if (lsb) v[0] ^= 0xe1;
  }
  return z;
}

function ghash(h: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array {
  let y: Uint8Array = new Uint8Array(16);
  const absorb = (data: Uint8Array) => {
    for (let off = 0; off < data.length; off += 16) {
      const block = new Uint8Array(16);
      block.set(data.subarray(off, Math.min(off + 16, data.length)));
      for (let j = 0; j < 16; j++) y[j] ^= block[j];
      y = ghashMul(y, h);
    }
  };
  absorb(aad);
  absorb(ct);
  const len = new Uint8Array(16);
  const ldv = new DataView(len.buffer);
  ldv.setUint32(4, aad.length * 8);
  ldv.setUint32(12, ct.length * 8);
  for (let j = 0; j < 16; j++) y[j] ^= len[j];
  return ghashMul(y, h);
}

function inc32(counter: Uint8Array) {
  for (let i = 15; i >= 12; i--) { counter[i] = (counter[i] + 1) & 0xff; if (counter[i] !== 0) break; }
}

function gcmCrypt(aes: Aes256, j0: Uint8Array, data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.length);
  const ctr = new Uint8Array(j0);
  for (let off = 0; off < data.length; off += 16) {
    inc32(ctr);
    const ks = aes.encryptBlock(ctr);
    for (let j = 0; j < 16 && off + j < data.length; j++) out[off + j] = data[off + j] ^ ks[j];
  }
  return out;
}

function gcmJ0(aes: Aes256, iv: Uint8Array, h: Uint8Array): Uint8Array {
  if (iv.length === 12) { const j0 = new Uint8Array(16); j0.set(iv); j0[15] = 1; return j0; }
  const s = ghash(h, new Uint8Array(0), iv);
  // spec: GHASH over IV || padding || len; our ghash treats second arg as AAD, so pass iv as AAD.
  return ghash(h, iv, new Uint8Array(0));
}

/** Pure AES-256-GCM encrypt. Returns ciphertext || 16-byte tag (WebCrypto layout). */
export function aesGcmEncryptPure(key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Uint8Array {
  const aes = new Aes256(key);
  const h = aes.encryptBlock(new Uint8Array(16));
  const j0 = iv.length === 12 ? (() => { const j = new Uint8Array(16); j.set(iv); j[15] = 1; return j; })() : ghash(h, iv, new Uint8Array(0));
  const ct = gcmCrypt(aes, j0, plaintext);
  const s = ghash(h, aad, ct);
  const tag = aes.encryptBlock(j0);
  for (let i = 0; i < 16; i++) tag[i] ^= s[i];
  return concat(ct, tag);
}

/** Pure AES-256-GCM decrypt. Throws if the tag does not verify. */
export function aesGcmDecryptPure(key: Uint8Array, iv: Uint8Array, data: Uint8Array, aad: Uint8Array): Uint8Array {
  if (data.length < 16) throw new Error('ciphertext too short');
  const ct = data.subarray(0, data.length - 16);
  const tag = data.subarray(data.length - 16);
  const aes = new Aes256(key);
  const h = aes.encryptBlock(new Uint8Array(16));
  const j0 = iv.length === 12 ? (() => { const j = new Uint8Array(16); j.set(iv); j[15] = 1; return j; })() : ghash(h, iv, new Uint8Array(0));
  const s = ghash(h, aad, ct);
  const expected = aes.encryptBlock(j0);
  for (let i = 0; i < 16; i++) expected[i] ^= s[i];
  if (!safeEqualBytes(expected, tag)) throw new Error('authentication failed');
  return gcmCrypt(aes, j0, ct);
}

/* ------------------------------- Level 4 vault ------------------------------- */

const subtle = (): SubtleCrypto | null => {
  const c = (globalThis as any).crypto;
  return c && c.subtle ? (c.subtle as SubtleCrypto) : null;
};

async function deriveKeyBytes(password: string, salt: Uint8Array, iterations: number): Promise<Uint8Array> {
  return pbkdf2(utf8Encode(password), salt, iterations, 32);
}

/** Encrypt text with AES-256-GCM using a PBKDF2-derived key. Output matches the web widget's `PassGate.seal`. */
export async function seal(plaintext: string, password: string, opts: { iterations?: number; aad?: string } = {}): Promise<Vault> {
  const salt = randomBytes(16), iv = randomBytes(12);
  const iterations = opts.iterations || 210000;
  const aad = opts.aad || 'passgate-kit-v1';
  const key = await deriveKeyBytes(password, salt, iterations);
  const ct = aesGcmEncryptPure(key, iv, utf8Encode(plaintext), utf8Encode(aad));
  return { v: 1, alg: 'AES-256-GCM', kdf: 'PBKDF2-SHA256', iterations, salt: toBase64(salt), iv: toBase64(iv), aad, ciphertext: toBase64(ct) };
}

/** Decrypt a vault. Rejects when the password is wrong or the ciphertext was modified. */
export async function open(vault: Vault, password: string): Promise<string> {
  const salt = fromBase64(vault.salt), iv = fromBase64(vault.iv);
  const aad = utf8Encode(vault.aad || 'passgate-kit-v1');
  const data = fromBase64(vault.ciphertext);
  const s = subtle();
  if (s) {
    try {
      const base = await s.importKey('raw', utf8Encode(password) as any, 'PBKDF2', false, ['deriveKey']);
      const key = await s.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: salt as any, iterations: vault.iterations || 210000 }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
      const pt = await s.decrypt({ name: 'AES-GCM', iv: iv as any, additionalData: aad as any }, key, data as any);
      return utf8Decode(new Uint8Array(pt));
    } catch (e) {
      // WebCrypto rejects on auth failure; rethrow unless subtle is unusable.
      if (e && (e as any).name === 'OperationError') throw e;
    }
  }
  const key = await deriveKeyBytes(password, salt, vault.iterations || 210000);
  return utf8Decode(aesGcmDecryptPure(key, iv, data, aad));
}
