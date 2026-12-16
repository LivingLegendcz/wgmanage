'use strict';
// Claim page: generates the WireGuard key pair in the browser so that the
// server never sees the private key. Only the public key is sent to the
// server; the finished .conf and QR code are assembled locally.

(function () {
  const PLACEHOLDER = '__CLIENT_PRIVATE_KEY__';

  function b64(bytes) {
    let s = '';
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s);
  }

  // ── X25519 ──────────────────────────────────────────────────────────────
  // WebCrypto X25519 is preferred (Chrome 133+, Firefox 130+, Safari 17+).
  // The BigInt fallback below is RFC 7748 Montgomery ladder; it is not
  // constant time, which is acceptable for a one-off key generation on the
  // user's own device.

  const P = (1n << 255n) - 19n;
  const A24 = 121665n;
  const mod = a => { const r = a % P; return r < 0n ? r + P : r; };
  function pow(b, e) {
    let r = 1n; b = mod(b);
    while (e > 0n) { if (e & 1n) r = mod(r * b); b = mod(b * b); e >>= 1n; }
    return r;
  }
  function leToBig(bytes) {
    let n = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
    return n;
  }
  function bigToLe(n) {
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) { out[i] = Number(n & 0xffn); n >>= 8n; }
    return out;
  }
  function clamp(k) {
    const c = Uint8Array.from(k);
    c[0] &= 248; c[31] &= 127; c[31] |= 64;
    return c;
  }
  function scalarMult(scalar, u) {
    const k = leToBig(clamp(scalar));
    const ub = Uint8Array.from(u); ub[31] &= 127;
    const x1 = leToBig(ub);
    let x2 = 1n, z2 = 0n, x3 = x1, z3 = 1n, swap = 0n;
    for (let t = 254n; t >= 0n; t--) {
      const kt = (k >> t) & 1n;
      if (swap ^ kt) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
      swap = kt;
      const A = mod(x2 + z2), AA = mod(A * A), B = mod(x2 - z2), BB = mod(B * B), E = mod(AA - BB);
      const C = mod(x3 + z3), D = mod(x3 - z3), DA = mod(D * A), CB = mod(C * B);
      x3 = mod((DA + CB) ** 2n);
      z3 = mod(x1 * mod((DA - CB) ** 2n));
      x2 = mod(AA * BB);
      z2 = mod(E * mod(AA + A24 * E));
    }
    if (swap) { [x2, x3] = [x3, x2]; [z2, z3] = [z3, z2]; }
    return bigToLe(mod(x2 * pow(z2, P - 2n)));
  }
  const BASE = (() => { const b = new Uint8Array(32); b[0] = 9; return b; })();

  function fallbackKeyPair() {
    const priv = clamp(crypto.getRandomValues(new Uint8Array(32)));
    return { privateKey: b64(priv), publicKey: b64(scalarMult(priv, BASE)) };
  }

  async function webCryptoKeyPair() {
    const kp = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey('pkcs8', kp.privateKey));
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
    // PKCS#8 for X25519 ends with the 32-byte private scalar. WireGuard
    // clamps on use, but clamp here too so the stored key is canonical.
    const priv = clamp(pkcs8.slice(pkcs8.length - 32));
    // Cross-check: deriving the public key ourselves must give the same
    // value, otherwise fall back (guards against an unexpected encoding).
    if (b64(scalarMult(priv, BASE)) !== b64(raw)) throw new Error('X25519 export mismatch');
    return { privateKey: b64(priv), publicKey: b64(raw) };
  }

  async function generateKeyPair() {
    if (crypto.subtle && crypto.subtle.generateKey) {
      try { return await webCryptoKeyPair(); } catch (e) { /* fall through */ }
    }
    return fallbackKeyPair();
  }

  // Exposed for tests (node) only.
  if (typeof module === 'object' && module.exports) {
    module.exports = { scalarMult, BASE, b64, clamp, fallbackKeyPair };
    return;
  }

  // ── Page logic ──────────────────────────────────────────────────────────

  const $ = id => document.getElementById(id);

  function showError(msg) {
    const el = $('claim-error');
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  // Translated texts come from the page (data-t-* on the button), in the
  // language the server rendered it in.
  let msgs = {};
  const t = k => msgs['t' + k[0].toUpperCase() + k.slice(1)] || k;

  async function claim(btn) {
    const label = btn.textContent;
    btn.disabled = true;
    btn.textContent = t('generating');
    $('claim-error').classList.add('hidden');
    let kp;
    try {
      kp = await generateKeyPair();
    } catch (e) {
      showError(t('keygenFailed') + e.message);
      btn.disabled = false; btn.textContent = label;
      return;
    }
    btn.textContent = t('sending');
    let r, data;
    try {
      r = await fetch(btn.dataset.endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ public_key: kp.publicKey }),
        credentials: 'omit',
        cache: 'no-store',
      });
      data = await r.json().catch(() => ({}));
    } catch (e) {
      showError(t('network'));
      btn.disabled = false; btn.textContent = label;
      return;
    }
    if (!r.ok) {
      showError(data.error || (t('error') + r.status));
      // These are rejected before the link is used up, so a retry is fine.
      if ([400, 409, 429, 503].includes(r.status)) {
        btn.disabled = false; btn.textContent = t('retry');
      } else {
        btn.textContent = t('cannotContinue');
      }
      return;
    }

    const conf = data.config.replace(PLACEHOLDER, kp.privateKey);
    kp.privateKey = '';

    const qr = qrcode(0, 'M');
    qr.addData(conf);
    qr.make();
    $('qr-img').src = qr.createDataURL(5, 2);

    const blob = new Blob([conf], { type: 'text/plain;charset=utf-8' });
    const dl = $('download-link');
    dl.href = URL.createObjectURL(blob);
    dl.download = data.file_name || 'wireguard.conf';
    $('config-text').textContent = conf;

    $('claim-start').classList.add('hidden');
    $('claim-result').classList.remove('hidden');
  }

  // Highlight the import instructions that fit this device.
  const mobile = /Android|iPhone|iPad|iPod|Mobile/i.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  document.documentElement.dataset.platform = mobile ? 'mobile' : 'desktop';

  document.addEventListener('DOMContentLoaded', () => {
    const btn = $('client-claim-btn');
    if (!btn) return;
    msgs = btn.dataset;
    if (!window.crypto || !crypto.getRandomValues || typeof BigInt !== 'function') {
      showError(t('unsupported'));
      return;
    }
    $('claim-js').classList.remove('hidden');
    btn.addEventListener('click', () => claim(btn));
  });
})();
