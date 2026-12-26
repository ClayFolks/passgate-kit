/*!
 * PassGate Kit - standalone drop-in password / PIN gate widget for websites and web apps.
 * Zero dependencies, zero build step. Works from a <script> tag or as a module.
 *
 *   <link rel="stylesheet" href="passgate.css">
 *   <script src="passgate-web.js"><\/script>
 *   <script>
 *     PassGate.mount('#app', {
 *       style: 'glass',          // glass | pinpad | terminal | corporate | curtain
 *       level: 2,                // 1 basic | 2 salted PBKDF2 + throttling | 3 roles + session + biometric | 4 AES-256-GCM vault
 *       credential: { salt: '...', hash: '...', iterations: 150000 },
 *       onUnlock: function (result) { console.log('unlocked', result); }
 *     });
 *   <\/script>
 *
 * Helpers: PassGate.hashSecret(secret, opts), PassGate.seal(plaintext, password, opts), PassGate.open(vault, password).
 * Note: a client-side gate deters casual visitors. Protect truly sensitive data with Level 4 encryption
 * and verify credentials on a server (see backends/python-fastapi and backends/go-verify) when you can.
 */
/* Made by Farbod Yekta. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.PassGate = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var VERSION = '1.0.0';
  var STYLES = ['glass', 'pinpad', 'terminal', 'corporate', 'curtain'];
  var subtle = (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) ? globalThis.crypto.subtle : null;
  var enc = new TextEncoder();
  var dec = new TextDecoder();

  /* ------------------------------ encoding ------------------------------ */
  function toB64(bytes) {
    var s = '';
    bytes = new Uint8Array(bytes);
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function fromB64(b64) {
    var s = atob(String(b64));
    var out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }
  function toHex(bytes) {
    return Array.prototype.map.call(new Uint8Array(bytes), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
  }
  function fromHex(hex) {
    hex = String(hex || '');
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  function randomBytes(n) {
    var a = new Uint8Array(n);
    globalThis.crypto.getRandomValues(a);
    return a;
  }
  /** Constant-time string comparison (length leak only). */
  function safeEqual(a, b) {
    a = String(a); b = String(b);
    var diff = a.length ^ b.length;
    var n = Math.max(a.length, b.length);
    for (var i = 0; i < n; i++) diff |= (a.charCodeAt(i % (a.length || 1)) || 0) ^ (b.charCodeAt(i % (b.length || 1)) || 0);
    return diff === 0;
  }

  /* ------------------------------ pure SHA-256 fallback ------------------------------ */
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  function sha256Bytes(msg) {
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var l = msg.length;
    var bitLen = l * 8;
    var padded = new Uint8Array(((l + 9 + 63) >> 6) << 6);
    padded.set(msg);
    padded[l] = 0x80;
    var dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 4, bitLen >>> 0);
    dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
    var W = new Uint32Array(64);
    for (var off = 0; off < padded.length; off += 64) {
      for (var t = 0; t < 16; t++) W[t] = dv.getUint32(off + t * 4);
      for (t = 16; t < 64; t++) {
        var s0 = rotr(W[t - 15], 7) ^ rotr(W[t - 15], 18) ^ (W[t - 15] >>> 3);
        var s1 = rotr(W[t - 2], 17) ^ rotr(W[t - 2], 19) ^ (W[t - 2] >>> 10);
        W[t] = (W[t - 16] + s0 + W[t - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (t = 0; t < 64; t++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K[t] + W[t]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var mj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + mj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var out = new Uint8Array(32);
    var odv = new DataView(out.buffer);
    for (var i = 0; i < 8; i++) odv.setUint32(i * 4, H[i]);
    return out;
  }
  function hmacSha256(key, msg) {
    if (key.length > 64) key = sha256Bytes(key);
    var k = new Uint8Array(64); k.set(key);
    var ip = new Uint8Array(64 + msg.length), op = new Uint8Array(64 + 32);
    for (var i = 0; i < 64; i++) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
    ip.set(msg, 64);
    op.set(sha256Bytes(ip), 64);
    return sha256Bytes(op);
  }
  function pbkdf2Fallback(password, salt, iterations, dkLen) {
    var blocks = Math.ceil(dkLen / 32), out = new Uint8Array(blocks * 32);
    for (var b = 1; b <= blocks; b++) {
      var idx = new Uint8Array(salt.length + 4); idx.set(salt);
      new DataView(idx.buffer).setUint32(salt.length, b);
      var u = hmacSha256(password, idx), t = new Uint8Array(u);
      for (var i = 1; i < iterations; i++) {
        u = hmacSha256(password, u);
        for (var j = 0; j < 32; j++) t[j] ^= u[j];
      }
      out.set(t, (b - 1) * 32);
    }
    return out.slice(0, dkLen);
  }

  /** PBKDF2-HMAC-SHA-256. Uses WebCrypto when available, pure JS otherwise. Returns bytes. */
  async function pbkdf2(secret, saltBytes, iterations, dkLen) {
    iterations = iterations || 150000;
    dkLen = dkLen || 32;
    var pw = enc.encode(String(secret));
    if (subtle) {
      var base = await subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
      var bits = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations: iterations }, base, dkLen * 8);
      return new Uint8Array(bits);
    }
    return pbkdf2Fallback(pw, saltBytes, iterations, dkLen);
  }

  async function sha256Hex(text) {
    var bytes = enc.encode(String(text));
    if (subtle) return toHex(await subtle.digest('SHA-256', bytes));
    return toHex(sha256Bytes(bytes));
  }

  /**
   * Create a salted credential record for Level 2/3.
   * algorithm: 'pbkdf2' (default, recommended) or 'sha256' (salted single SHA-256).
   */
  async function hashSecret(secret, opts) {
    opts = opts || {};
    var salt = opts.salt ? (typeof opts.salt === 'string' ? fromHex(opts.salt) : opts.salt) : randomBytes(16);
    var algorithm = opts.algorithm === 'sha256' ? 'sha256' : 'pbkdf2';
    if (algorithm === 'sha256') {
      var s = enc.encode(String(secret));
      var joined = new Uint8Array(salt.length + s.length);
      joined.set(salt); joined.set(s, salt.length);
      var h = subtle ? new Uint8Array(await subtle.digest('SHA-256', joined)) : sha256Bytes(joined);
      return { algorithm: 'sha256', salt: toHex(salt), hash: toHex(h) };
    }
    var iterations = opts.iterations || 150000;
    return { algorithm: 'pbkdf2', salt: toHex(salt), iterations: iterations, hash: toHex(await pbkdf2(secret, salt, iterations, 32)) };
  }

  async function verifySecret(secret, cred) {
    if (!cred) return false;
    if (cred.algorithm === 'sha256') {
      var again = await hashSecret(secret, { salt: cred.salt, algorithm: 'sha256' });
      return safeEqual(again.hash, cred.hash);
    }
    var bits = await pbkdf2(secret, fromHex(cred.salt), cred.iterations || 150000, (cred.hash || '').length / 2 || 32);
    return safeEqual(toHex(bits), cred.hash);
  }

  /* ------------------------------ Level 4: AES-256-GCM vault ------------------------------ */
  async function deriveAesKey(password, salt, iterations, usages) {
    if (!subtle) throw new Error('Level 4 needs WebCrypto (crypto.subtle), available in all modern browsers over HTTPS.');
    var base = await subtle.importKey('raw', enc.encode(String(password)), 'PBKDF2', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: salt, iterations: iterations }, base,
      { name: 'AES-GCM', length: 256 }, false, usages);
  }

  /** Encrypt text (or an object, stored as JSON) with AES-256-GCM using a PBKDF2-derived key. */
  async function seal(plaintext, password, opts) {
    opts = opts || {};
    var salt = randomBytes(16), iv = randomBytes(12);
    var iterations = opts.iterations || 210000;
    var key = await deriveAesKey(password, salt, iterations, ['encrypt']);
    var data = typeof plaintext === 'string' ? plaintext : JSON.stringify(plaintext);
    var ct = await subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: enc.encode(opts.aad || 'passgate-kit-v1') }, key, enc.encode(data));
    return { v: 1, alg: 'AES-256-GCM', kdf: 'PBKDF2-SHA256', iterations: iterations, salt: toB64(salt), iv: toB64(iv), aad: opts.aad || 'passgate-kit-v1', ciphertext: toB64(ct) };
  }

  /** Decrypt a vault produced by seal(). Rejects if the password is wrong or the data was tampered with. */
  async function open(vault, password) {
    var key = await deriveAesKey(password, fromB64(vault.salt), vault.iterations || 210000, ['decrypt']);
    var pt = await subtle.decrypt({ name: 'AES-GCM', iv: fromB64(vault.iv), additionalData: enc.encode(vault.aad || 'passgate-kit-v1') }, key, fromB64(vault.ciphertext));
    return dec.decode(pt);
  }

  /* ------------------------------ Level 3: signed session tokens ------------------------------ */
  function b64url(bytes) { return toB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function b64urlDecode(s) { s = s.replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; return fromB64(s); }

  /** Issue an HMAC-SHA-256 signed session token. In production, issue tokens on your server instead. */
  function issueToken(claims, secret, ttlSeconds) {
    var now = Math.floor(Date.now() / 1000);
    var payload = Object.assign({}, claims, { iat: now, exp: now + (ttlSeconds || 1800) });
    var body = b64url(enc.encode(JSON.stringify({ alg: 'HS256', typ: 'PGK' }))) + '.' + b64url(enc.encode(JSON.stringify(payload)));
    var sig = hmacSha256(enc.encode(String(secret)), enc.encode(body));
    return body + '.' + b64url(sig);
  }
  function verifyToken(token, secret) {
    try {
      var parts = String(token).split('.');
      if (parts.length !== 3) return { ok: false, reason: 'malformed' };
      var expected = b64url(hmacSha256(enc.encode(String(secret)), enc.encode(parts[0] + '.' + parts[1])));
      if (!safeEqual(expected, parts[2])) return { ok: false, reason: 'bad-signature' };
      var claims = JSON.parse(dec.decode(b64urlDecode(parts[1])));
      if (!claims.exp || claims.exp < Math.floor(Date.now() / 1000)) return { ok: false, reason: 'expired', claims: claims };
      return { ok: true, claims: claims };
    } catch (e) { return { ok: false, reason: 'malformed' }; }
  }

  /* ------------------------------ WebAuthn / biometric hook ------------------------------ */
  function biometricAvailable() {
    return typeof window !== 'undefined' && !!window.PublicKeyCredential && !!navigator.credentials;
  }
  async function biometricCheck(opts) {
    opts = opts || {};
    if (!biometricAvailable()) return { ok: false, reason: 'unsupported' };
    try {
      if (window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) {
        var avail = await window.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
        if (!avail) return { ok: false, reason: 'no-platform-authenticator' };
      }
      var assertion = await navigator.credentials.get({
        publicKey: {
          challenge: randomBytes(32),
          timeout: opts.timeout || 60000,
          userVerification: 'required',
          rpId: opts.rpId || location.hostname,
          allowCredentials: (opts.credentialIds || []).map(function (id) { return { type: 'public-key', id: fromB64(id) }; })
        }
      });
      return assertion ? { ok: true, assertion: assertion } : { ok: false, reason: 'cancelled' };
    } catch (e) { return { ok: false, reason: (e && e.name) || 'error' }; }
  }

  /* ------------------------------ storage ------------------------------ */
  function memStore() { var m = {}; return { getItem: function (k) { return k in m ? m[k] : null; }, setItem: function (k, v) { m[k] = v; }, removeItem: function (k) { delete m[k]; } }; }
  function store(kind) {
    try { var s = kind === 'session' ? sessionStorage : localStorage; s.setItem('__pg', '1'); s.removeItem('__pg'); return s; } catch (e) { return memStore(); }
  }

  /* ------------------------------ widget ------------------------------ */
  var ICONS = {
    lock: '<svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="10.5" width="16" height="10" rx="2.5"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/><circle cx="12" cy="15.5" r="1.4" fill="currentColor"/></svg>',
    finger: '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><path d="M12 11v3a8 8 0 0 1-1.5 4.7"/><path d="M8.5 12a3.5 3.5 0 0 1 7 0v2a12 12 0 0 1-.8 4.3"/><path d="M5.5 12a6.5 6.5 0 0 1 13 0v1.5"/><path d="M3 14.5A9 9 0 0 1 12 3a9 9 0 0 1 9 9"/></svg>'
  };

  function el(tag, cls) { var e = document.createElement(tag); if (cls) e.className = cls; return e; }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }

  /**
   * Mount a gate.
   * target: element or selector that holds the protected content (hidden until unlock).
   */
  function mount(target, options) {
    var opts = Object.assign({
      style: 'glass', level: 1, title: 'Protected area', subtitle: 'Enter the passcode to continue.',
      placeholder: 'Passcode', buttonLabel: 'Unlock', maxAttempts: 5, cooldownSeconds: 30, sessionMinutes: 30,
      persist: 'session', fullscreen: null, pinLength: 4, rememberKey: null, allowBiometric: true
    }, options || {});
    var host = typeof target === 'string' ? document.querySelector(target) : target;
    if (!host) throw new Error('PassGate.mount: target not found');
    var style = STYLES.indexOf(opts.style) >= 0 ? opts.style : 'glass';
    var level = Math.min(4, Math.max(1, parseInt(opts.level, 10) || 1));
    var fullscreen = opts.fullscreen == null ? (style === 'curtain') : !!opts.fullscreen;
    var storageKey = 'passgate_' + (opts.rememberKey || opts.id || style + '_l' + level);
    var attemptsKey = storageKey + '_attempts';
    var unlocked = false, busy = false, cooldownTimer = null, vaultText = null, destroyed = false;

    var wrap = el('div', 'pg-gate pg-style-' + style + (fullscreen ? ' pg-fullscreen' : ''));
    wrap.setAttribute('role', 'dialog');
    wrap.setAttribute('aria-label', opts.title);
    var isPin = style === 'pinpad';
    var inputType = opts.inputMode === 'text' ? 'text' : 'password';

    var card = el('div', 'pg-card');
    var head = '<div class="pg-icon">' + ICONS.lock + '</div>' +
      '<h2 class="pg-title">' + esc(opts.title) + '</h2>' +
      '<p class="pg-sub">' + esc(opts.subtitle) + '</p>';
    if (style === 'terminal') {
      head = '<div class="pg-term-bar"><span></span><span></span><span></span><em>vault://secure-shell</em></div>' +
        '<pre class="pg-term-banner" aria-hidden="true">+----------------------------------+\n|   P A S S G A T E   V A U L T    |\n|   authorized access only         |\n+----------------------------------+</pre>' +
        '<p class="pg-sub">&gt; ' + esc(opts.title) + ' :: ' + esc(opts.subtitle) + '<span class="pg-cursor">_</span></p>';
    }
    if (style === 'corporate') {
      head = '<div class="pg-corp-brand"><span class="pg-corp-logo">' + ICONS.lock + '</span><span>' + esc(opts.brand || 'Secure Workspace') + '</span></div>' +
        '<h2 class="pg-title">' + esc(opts.title) + '</h2><p class="pg-sub">' + esc(opts.subtitle) + '</p>';
    }
    var body;
    if (isPin) {
      body = '<div class="pg-pin-dots" aria-live="polite"></div>' +
        '<input class="pg-input pg-pin-hidden" type="password" inputmode="numeric" autocomplete="one-time-code" aria-label="PIN">' +
        '<div class="pg-pin-grid">' + [1, 2, 3, 4, 5, 6, 7, 8, 9].map(function (n) { return '<button type="button" class="pg-key" data-k="' + n + '">' + n + '</button>'; }).join('') +
        '<button type="button" class="pg-key pg-key-alt" data-k="clear" aria-label="Clear">C</button><button type="button" class="pg-key" data-k="0">0</button><button type="button" class="pg-key pg-key-alt" data-k="back" aria-label="Delete">&#9003;</button></div>' +
        '<button type="button" class="pg-btn pg-pin-submit">' + esc(opts.buttonLabel) + '</button>';
    } else {
      body = '<form class="pg-form" novalidate>' +
        (style === 'corporate' ? '<label class="pg-label">' + esc(level === 3 ? 'License key or password' : 'Password') + '</label>' : '') +
        '<div class="pg-field">' + (style === 'terminal' ? '<span class="pg-prompt">guest@vault:~$</span>' : '') +
        '<input class="pg-input" type="' + inputType + '" autocomplete="current-password" placeholder="' + esc(style === 'terminal' ? '' : opts.placeholder) + '" aria-label="' + esc(opts.placeholder) + '">' +
        '<button type="button" class="pg-eye" aria-label="Show or hide">&#128065;</button></div>' +
        '<button type="submit" class="pg-btn">' + esc(opts.buttonLabel) + '</button></form>';
    }
    var bio = (level === 3 && opts.allowBiometric) ? '<button type="button" class="pg-bio">' + ICONS.finger + '<span>Use biometrics / passkey</span></button>' : '';
    var foot = '<p class="pg-msg" role="status" aria-live="polite"></p>' + bio +
      '<div class="pg-meta"><span class="pg-level">Level ' + level + '</span>' + (opts.hint ? '<span class="pg-hint">Demo hint: ' + esc(opts.hint) + '</span>' : '') + '</div>';
    card.innerHTML = head + body + foot;
    wrap.appendChild(card);

    var content = el('div', 'pg-content');
    while (host.firstChild) content.appendChild(host.firstChild);
    host.appendChild(content);
    host.appendChild(wrap);
    host.classList.add('pg-host');
    content.hidden = true;
    content.setAttribute('aria-hidden', 'true');

    var input = card.querySelector('.pg-input');
    var msg = card.querySelector('.pg-msg');
    var btn = card.querySelector('.pg-btn');
    var dots = card.querySelector('.pg-pin-dots');
    var pinValue = '';

    function setMsg(text, kind) { msg.textContent = text || ''; msg.setAttribute('data-kind', kind || ''); }
    function paintDots() {
      if (!dots) return;
      var n = Math.max(opts.pinLength, pinValue.length);
      var html = '';
      for (var i = 0; i < n; i++) html += '<span class="' + (i < pinValue.length ? 'on' : '') + '"></span>';
      dots.innerHTML = html;
      input.value = pinValue;
    }

    function readAttempts() { try { return JSON.parse(store('local').getItem(attemptsKey)) || { fails: 0, until: 0, rounds: 0 }; } catch (e) { return { fails: 0, until: 0, rounds: 0 }; } }
    function writeAttempts(a) { store('local').setItem(attemptsKey, JSON.stringify(a)); }
    function cooldownLeft() { if (level < 2) return 0; var a = readAttempts(); return Math.max(0, Math.ceil((a.until - Date.now()) / 1000)); }
    function setDisabled(d) {
      input.disabled = d;
      if (btn) btn.disabled = d;
      card.querySelectorAll('.pg-key').forEach(function (k) { k.disabled = d; });
      wrap.classList.toggle('pg-cooling', d);
    }
    function tickCooldown() {
      clearInterval(cooldownTimer);
      var left = cooldownLeft();
      if (left <= 0) { setDisabled(false); return; }
      setDisabled(true);
      setMsg('Too many attempts. Try again in ' + left + 's.', 'warn');
      cooldownTimer = setInterval(function () {
        var l = cooldownLeft();
        if (l <= 0) { clearInterval(cooldownTimer); setDisabled(false); setMsg('You can try again now.', ''); }
        else setMsg('Too many attempts. Try again in ' + l + 's.', 'warn');
      }, 500);
    }
    function registerFail() {
      wrap.classList.remove('pg-shake'); void wrap.offsetWidth; wrap.classList.add('pg-shake');
      if (level < 2) { setMsg('Incorrect passcode. Please try again.', 'err'); return; }
      var a = readAttempts();
      a.fails += 1;
      if (a.fails >= opts.maxAttempts) {
        a.rounds += 1;
        a.until = Date.now() + opts.cooldownSeconds * 1000 * Math.pow(2, a.rounds - 1);
        a.fails = 0;
        writeAttempts(a);
        tickCooldown();
        if (opts.onLockout) opts.onLockout(a);
        return;
      }
      writeAttempts(a);
      var left = opts.maxAttempts - a.fails;
      setMsg('Incorrect. ' + left + ' attempt' + (left === 1 ? '' : 's') + ' left before a cooldown.', 'err');
    }

    function sessionStore() { return opts.persist === 'local' ? store('local') : store('session'); }
    function restoreSession() {
      if (level !== 3 || !opts.sessionSecret) return false;
      var tok = sessionStore().getItem(storageKey + '_token');
      if (!tok) return false;
      var v = verifyToken(tok, opts.sessionSecret);
      if (v.ok) { unlock({ level: level, role: v.claims.role, restored: true, token: tok, expiresAt: v.claims.exp * 1000 }); return true; }
      sessionStore().removeItem(storageKey + '_token');
      return false;
    }

    function unlock(result) {
      if (unlocked) return;
      unlocked = true;
      store('local').removeItem(attemptsKey);
      wrap.classList.add('pg-unlocked');
      content.hidden = false;
      content.removeAttribute('aria-hidden');
      if (result && typeof result.plaintext === 'string') {
        var out = el('div', 'pg-vault-output');
        out.textContent = result.plaintext;
        content.appendChild(out);
      }
      setTimeout(function () { if (wrap.parentNode) wrap.parentNode.removeChild(wrap); }, 320);
      if (opts.onUnlock) opts.onUnlock(result || { level: level });
    }

    async function check(secret) {
      if (busy || unlocked || destroyed) return;
      if (cooldownLeft() > 0) { tickCooldown(); return; }
      if (!secret) { setMsg(isPin ? 'Enter your PIN.' : 'Enter the passcode.', 'warn'); return; }
      busy = true;
      wrap.classList.add('pg-busy');
      try {
        if (level === 1) {
          var ok1 = opts.verify ? await opts.verify(secret) : safeEqual(secret, opts.passcode != null ? opts.passcode : '');
          if (ok1) return unlock({ level: 1 });
        } else if (level === 2) {
          var ok2 = opts.verify ? await opts.verify(secret) : await verifySecret(secret, opts.credential);
          if (ok2) return unlock({ level: 2 });
        } else if (level === 3) {
          var role = null;
          if (opts.verify) {
            var r = await opts.verify(secret);
            if (r) role = typeof r === 'string' ? r : (r.role || 'member');
          } else {
            var roles = opts.roles || [];
            for (var i = 0; i < roles.length; i++) {
              if (await verifySecret(secret, roles[i].credential)) { role = roles[i].role; break; }
            }
          }
          if (role) {
            var res = { level: 3, role: role };
            if (opts.sessionSecret) {
              res.token = issueToken({ role: role, sub: opts.id || 'passgate' }, opts.sessionSecret, opts.sessionMinutes * 60);
              res.expiresAt = Date.now() + opts.sessionMinutes * 60000;
              sessionStore().setItem(storageKey + '_token', res.token);
            }
            return unlock(res);
          }
        } else if (level === 4) {
          try {
            var pt = await open(opts.vault, secret);
            vaultText = pt;
            return unlock({ level: 4, plaintext: pt });
          } catch (e) { /* wrong password or tampered ciphertext */ }
        }
        registerFail();
        if (isPin) { pinValue = ''; paintDots(); } else { input.value = ''; }
      } finally {
        busy = false;
        wrap.classList.remove('pg-busy');
      }
    }

    if (isPin) {
      paintDots();
      card.querySelector('.pg-pin-grid').addEventListener('click', function (e) {
        var k = e.target.closest('.pg-key'); if (!k || k.disabled) return;
        var v = k.getAttribute('data-k');
        if (v === 'clear') pinValue = '';
        else if (v === 'back') pinValue = pinValue.slice(0, -1);
        else if (pinValue.length < 12) pinValue += v;
        paintDots();
        if (pinValue.length === opts.pinLength && opts.autoSubmit !== false) check(pinValue);
      });
      card.querySelector('.pg-pin-submit').addEventListener('click', function () { check(pinValue); });
      wrap.addEventListener('keydown', function (e) {
        if (cooldownLeft() > 0) return;
        if (/^\d$/.test(e.key)) { if (pinValue.length < 12) pinValue += e.key; paintDots(); if (pinValue.length === opts.pinLength && opts.autoSubmit !== false) check(pinValue); }
        else if (e.key === 'Backspace') { pinValue = pinValue.slice(0, -1); paintDots(); }
        else if (e.key === 'Enter' && e.target.tagName !== 'BUTTON') check(pinValue);
      });
      wrap.tabIndex = -1;
    } else {
      card.querySelector('.pg-form').addEventListener('submit', function (e) { e.preventDefault(); check(input.value); });
      card.querySelector('.pg-eye').addEventListener('click', function () { input.type = input.type === 'password' ? 'text' : 'password'; input.focus(); });
    }
    var bioBtn = card.querySelector('.pg-bio');
    if (bioBtn) {
      bioBtn.addEventListener('click', async function () {
        if (opts.onBiometric) {
          var custom = await opts.onBiometric();
          if (custom) return unlock({ level: 3, role: (custom && custom.role) || 'biometric', biometric: true });
          return setMsg('Biometric check was not completed.', 'warn');
        }
        setMsg('Waiting for your device...', '');
        var r = await biometricCheck(opts.webauthn || {});
        if (r.ok) {
          if (opts.verifyBiometric) {
            var ok = await opts.verifyBiometric(r.assertion);
            if (!ok) return setMsg('Biometric assertion was rejected by the verifier.', 'err');
          }
          return unlock({ level: 3, role: 'biometric', biometric: true, assertion: r.assertion });
        }
        var why = { unsupported: 'This browser does not support WebAuthn.', 'no-platform-authenticator': 'No fingerprint, face, or device PIN authenticator is available here.', cancelled: 'Biometric prompt cancelled.', NotAllowedError: 'Biometric prompt cancelled or no passkey is registered for this site.' }[r.reason] || 'Biometric check failed (' + r.reason + ').';
        setMsg(why, 'warn');
      });
    }

    if (!restoreSession()) {
      tickCooldown();
      setTimeout(function () { try { if (!isPin) input.focus({ preventScroll: true }); } catch (e) {} }, 50);
    }

    return {
      element: wrap,
      unlock: function () { unlock({ level: level, manual: true }); },
      lock: function () { sessionStore().removeItem(storageKey + '_token'); if (opts.onLock) opts.onLock(); },
      isUnlocked: function () { return unlocked; },
      getVaultText: function () { return vaultText; },
      submit: check,
      destroy: function () {
        destroyed = true; clearInterval(cooldownTimer);
        if (wrap.parentNode) wrap.parentNode.removeChild(wrap);
        while (content.firstChild) host.insertBefore(content.firstChild, content);
        if (content.parentNode) content.parentNode.removeChild(content);
        host.classList.remove('pg-host');
      }
    };
  }

  return {
    VERSION: VERSION,
    STYLES: STYLES.slice(),
    mount: mount,
    hashSecret: hashSecret,
    verifySecret: verifySecret,
    sha256Hex: sha256Hex,
    seal: seal,
    open: open,
    issueToken: issueToken,
    verifyToken: verifyToken,
    biometricAvailable: biometricAvailable,
    biometricCheck: biometricCheck,
    safeEqual: safeEqual
  };
});
