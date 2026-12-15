/* =====================================================================
 * CyberPortal — js/crypto-security.js
 * Moteur cryptographique et défensif (100 % client, aucune dépendance).
 *
 * Expose : window.CPSec
 *  - Web Crypto API (PBKDF2, SHA-256, AES-GCM 256, ECDSA P-256, HMAC)
 *  - REPLI (fallback) en JavaScript pur si window.crypto.subtle est absent
 *    (ex : ouverture en file:// ou en HTTP non sécurisé) : SHA-256, SHA-1,
 *    HMAC, PBKDF2 identiques bit à bit => l'authentification marche partout.
 *  - Entropie de Shannon, politique de mot de passe ANSSI, Magic Bytes,
 *    TOTP RFC 6238, sanitisation "DOMPurify-like", jeton CSRF,
 *    chaînage SHA-256 des journaux, jeton de session signé HMAC.
 *
 * Script "classique" (pas de type=module) afin de fonctionner aussi
 * lorsque index.html est ouvert directement depuis le disque (file://).
 * ===================================================================== */
(function (global) {
  'use strict';

  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const subtle = (global.crypto && global.crypto.subtle) ? global.crypto.subtle : null;
  const hasSubtle = !!subtle;

  /* ------------------------------------------------------------------ */
  /* 0. Utilitaires binaires                                            */
  /* ------------------------------------------------------------------ */
  const U = {
    utf8: (s) => enc.encode(String(s)),
    fromUtf8: (b) => dec.decode(b),
    toHex(buf) {
      const b = new Uint8Array(buf); let s = '';
      for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0');
      return s;
    },
    fromHex(h) {
      h = String(h).replace(/\s+/g, '');
      if (h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error('Hexadécimal invalide');
      const o = new Uint8Array(h.length / 2);
      for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16);
      return o;
    },
    toB64(buf) {
      const b = new Uint8Array(buf); let s = ''; const C = 0x8000;
      for (let i = 0; i < b.length; i += C) s += String.fromCharCode.apply(null, b.subarray(i, i + C));
      return btoa(s);
    },
    fromB64(str) {
      const bin = atob(String(str).replace(/\s+/g, ''));
      const o = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i);
      return o;
    },
    toB64Url(buf) { return U.toB64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); },
    fromB64Url(s) {
      s = String(s).replace(/-/g, '+').replace(/_/g, '/');
      while (s.length % 4) s += '=';
      return U.fromB64(s);
    },
    random(n) {
      const a = new Uint8Array(n);
      if (global.crypto && global.crypto.getRandomValues) global.crypto.getRandomValues(a);
      else for (let i = 0; i < n; i++) a[i] = Math.floor(Math.random() * 256); // dernier recours
      return a;
    },
    /** Entier aléatoire uniforme dans [0, max[ (rejet pour éviter le biais modulo) */
    randInt(max) {
      const lim = Math.floor(0x100000000 / max) * max;
      let v;
      do { const b = U.random(4); v = ((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]) >>> 0; } while (v >= lim);
      return v % max;
    },
    /** Comparaison en temps constant (anti timing-attack) */
    timingSafeEqual(a, b) {
      a = String(a); b = String(b);
      let r = a.length ^ b.length;
      const n = Math.max(a.length, b.length);
      for (let i = 0; i < n; i++) r |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
      return r === 0;
    },
    concat(...arrs) {
      const len = arrs.reduce((s, a) => s + a.length, 0);
      const o = new Uint8Array(len); let off = 0;
      arrs.forEach((a) => { o.set(a, off); off += a.length; });
      return o;
    },
    toBytes(d) { return typeof d === 'string' ? enc.encode(d) : (d instanceof Uint8Array ? d : new Uint8Array(d)); }
  };

  /* ------------------------------------------------------------------ */
  /* 1. SHA-256 / SHA-1 / HMAC / PBKDF2 en JavaScript pur (REPLI)       */
  /* ------------------------------------------------------------------ */
  const K256 = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function padMessage(data) {
    const len = data.length;
    const total = ((len + 9 + 63) >> 6) << 6;
    const buf = new Uint8Array(total);
    buf.set(data); buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(total - 8, Math.floor(len / 0x20000000), false);
    dv.setUint32(total - 4, (len << 3) >>> 0, false);
    return { buf, dv, total };
  }

  function sha256Bytes(data) {
    const H = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const { dv, total } = padMessage(data);
    const w = new Uint32Array(64);
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const a = w[i - 15], b = w[i - 2];
        const s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
        const s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let i = 0; i < 64; i++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K256[i] + w[i]) | 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const mj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + mj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    const out = new Uint8Array(32); const odv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i], false);
    return out;
  }

  function sha1Bytes(data) {
    let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    const { dv, total } = padMessage(data);
    const w = new Uint32Array(80);
    const rotl = (x, n) => (x << n) | (x >>> (32 - n));
    for (let off = 0; off < total; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        const t = (rotl(a, 5) + f + e + k + w[i]) | 0;
        e = d; d = c; c = rotl(b, 30); b = a; a = t;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
    }
    const out = new Uint8Array(20); const odv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4].forEach((v, i) => odv.setUint32(i * 4, v, false));
    return out;
  }

  /** HMAC générique (RFC 2104), bloc de 64 octets (SHA-1 / SHA-256) */
  function hmacJS(hash, key, msg) {
    if (key.length > 64) key = hash(key);
    const k = new Uint8Array(64); k.set(key);
    const ipad = new Uint8Array(64 + msg.length);
    for (let i = 0; i < 64; i++) ipad[i] = k[i] ^ 0x36;
    ipad.set(msg, 64);
    const inner = hash(ipad);
    const opad = new Uint8Array(64 + inner.length);
    for (let i = 0; i < 64; i++) opad[i] = k[i] ^ 0x5c;
    opad.set(inner, 64);
    return hash(opad);
  }

  const tick = () => new Promise((r) => setTimeout(r, 0));

  /** PBKDF2-HMAC-SHA256 en JS pur (1 bloc de sortie = 32 octets), asynchrone par tranches */
  async function pbkdf2JS(passBytes, salt, iter) {
    const msg = U.concat(salt, new Uint8Array([0, 0, 0, 1]));
    let u = hmacJS(sha256Bytes, passBytes, msg);
    const t = new Uint8Array(u);
    for (let i = 1; i < iter; i++) {
      u = hmacJS(sha256Bytes, passBytes, u);
      for (let j = 0; j < 32; j++) t[j] ^= u[j];
      if (i % 5000 === 0) await tick(); // laisse respirer l'interface
    }
    return t;
  }

  /* ------------------------------------------------------------------ */
  /* 2. Primitives (WebCrypto d'abord, JS pur en repli)                 */
  /* ------------------------------------------------------------------ */
  const engine = { lastKdf: hasSubtle ? 'WebCrypto' : 'JS-fallback' };

  async function sha256(data) {
    const b = U.toBytes(data);
    if (hasSubtle) { try { return new Uint8Array(await subtle.digest('SHA-256', b)); } catch (e) { /* repli */ } }
    return sha256Bytes(b);
  }
  async function sha256Hex(data) { return U.toHex(await sha256(data)); }
  function sha1Hex(data) { return U.toHex(sha1Bytes(U.toBytes(data))); }

  async function hmacSha256(keyBytes, msgBytes) {
    if (hasSubtle) {
      try {
        const k = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
        return new Uint8Array(await subtle.sign('HMAC', k, msgBytes));
      } catch (e) { /* repli */ }
    }
    return hmacJS(sha256Bytes, keyBytes, msgBytes);
  }

  async function pbkdf2(password, saltBytes, iter) {
    iter = iter || 100000;
    const pw = U.utf8(password);
    if (hasSubtle) {
      try {
        const km = await subtle.importKey('raw', pw, 'PBKDF2', false, ['deriveBits']);
        const bits = await subtle.deriveBits({ name: 'PBKDF2', salt: saltBytes, iterations: iter, hash: 'SHA-256' }, km, 256);
        engine.lastKdf = 'WebCrypto';
        return new Uint8Array(bits);
      } catch (e) { /* repli */ }
    }
    engine.lastKdf = 'JS-fallback';
    return pbkdf2JS(pw, saltBytes, iter);
  }

  /* ------------------------------------------------------------------ */
  /* 3. Hachage de mots de passe : sel 16 octets + PBKDF2 100 000 it.   */
  /* ------------------------------------------------------------------ */
  async function hashPassword(password) {
    const salt = U.random(16);
    const iter = 100000;
    const hash = await pbkdf2(password, salt, iter);
    return { algo: 'PBKDF2-SHA256', iter, salt: U.toHex(salt), hash: U.toHex(hash) };
  }
  async function verifyPassword(password, rec) {
    if (!rec || !rec.salt || !rec.hash) return false;
    const h = await pbkdf2(password, U.fromHex(rec.salt), rec.iter || 100000);
    return U.timingSafeEqual(U.toHex(h), rec.hash);
  }

  /* ------------------------------------------------------------------ */
  /* 4. Chiffrement AES-GCM 256 (coffre-fort) + repli SHA-256-CTR+HMAC  */
  /* ------------------------------------------------------------------ */
  async function deriveVaultKey(password, saltHex) {
    const raw = await pbkdf2(password, U.fromHex(saltHex), 100000);
    if (hasSubtle) {
      try {
        const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
        return { type: 'subtle', key };
      } catch (e) { /* repli */ }
    }
    return { type: 'raw', bytes: raw };
  }

  function ctrStream(keyBytes, iv, length) {
    const out = new Uint8Array(length);
    let ctr = 0, pos = 0;
    while (pos < length) {
      const c = new Uint8Array([(ctr >>> 24) & 255, (ctr >>> 16) & 255, (ctr >>> 8) & 255, ctr & 255]);
      const block = sha256Bytes(U.concat(keyBytes, iv, c));
      for (let i = 0; i < 32 && pos < length; i++) out[pos++] = block[i];
      ctr++;
    }
    return out;
  }

  async function encrypt(vk, plain) {
    const iv = U.random(12);
    if (vk.type === 'subtle') {
      const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, vk.key, plain);
      return { alg: 'AES-256-GCM', iv: U.toB64(iv), data: U.toB64(ct) };
    }
    const ks = ctrStream(vk.bytes, iv, plain.length);
    const ct = new Uint8Array(plain.length);
    for (let i = 0; i < plain.length; i++) ct[i] = plain[i] ^ ks[i];
    const tag = await hmacSha256(vk.bytes, U.concat(iv, ct));
    return { alg: 'FALLBACK-SHA256-CTR+HMAC', iv: U.toB64(iv), data: U.toB64(U.concat(ct, tag)) };
  }

  async function decrypt(vk, rec) {
    const iv = U.fromB64(rec.iv);
    const data = U.fromB64(rec.data);
    if (rec.alg === 'AES-256-GCM') {
      if (vk.type !== 'subtle') throw new Error('AES-GCM indisponible dans ce contexte (ouvrir en HTTPS).');
      try { return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv }, vk.key, data)); }
      catch (e) { throw new Error('Échec de l\'authentification GCM : données altérées ou mauvaise clé.'); }
    }
    const ct = data.subarray(0, data.length - 32), tag = data.subarray(data.length - 32);
    const key = vk.type === 'raw' ? vk.bytes : null;
    if (!key) throw new Error('Clé incompatible avec ce fichier (repli).');
    const exp = await hmacSha256(key, U.concat(iv, ct));
    if (!U.timingSafeEqual(U.toHex(exp), U.toHex(tag))) throw new Error('Tag d\'intégrité invalide : données altérées.');
    const ks = ctrStream(key, iv, ct.length);
    const out = new Uint8Array(ct.length);
    for (let i = 0; i < ct.length; i++) out[i] = ct[i] ^ ks[i];
    return out;
  }

  /* ------------------------------------------------------------------ */
  /* 5. Signatures numériques : ECDSA P-256 (sinon HMAC-SHA256)         */
  /* ------------------------------------------------------------------ */
  async function generateSigningKeys() {
    const keys = { hmac: U.toHex(U.random(32)), ecdsa: null, created: new Date().toISOString() };
    if (hasSubtle) {
      try {
        const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
        keys.ecdsa = { priv: await subtle.exportKey('jwk', kp.privateKey), pub: await subtle.exportKey('jwk', kp.publicKey) };
      } catch (e) { keys.ecdsa = null; }
    }
    return keys;
  }
  async function sign(keys, data) {
    if (keys.ecdsa && hasSubtle) {
      try {
        const k = await subtle.importKey('jwk', keys.ecdsa.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
        const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, k, U.utf8(data));
        return { alg: 'ECDSA-P256-SHA256', sig: U.toB64(sig) };
      } catch (e) { /* repli HMAC */ }
    }
    const mac = await hmacSha256(U.fromHex(keys.hmac), U.utf8(data));
    return { alg: 'HMAC-SHA256', sig: U.toB64(mac) };
  }
  async function verify(keys, data, s) {
    if (!s || !s.alg || !s.sig) return false;
    try {
      if (s.alg.startsWith('ECDSA')) {
        if (!hasSubtle || !keys.ecdsa) return false;
        const k = await subtle.importKey('jwk', keys.ecdsa.pub, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
        return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, U.fromB64(s.sig), U.utf8(data));
      }
      const mac = await hmacSha256(U.fromHex(keys.hmac), U.utf8(data));
      return U.timingSafeEqual(U.toB64(mac), s.sig);
    } catch (e) { return false; }
  }
  async function hmacHex(keys, data) { return U.toHex(await hmacSha256(U.fromHex(keys.hmac), U.utf8(data))); }

  /* Jeton de session signé HMAC (style JWT HS256 simplifié) */
  async function makeToken(keys, payload) {
    const p = U.toB64Url(U.utf8(JSON.stringify(payload)));
    const sig = U.toB64Url(await hmacSha256(U.fromHex(keys.hmac), U.utf8(p)));
    return p + '.' + sig;
  }
  async function readToken(keys, token) {
    try {
      const [p, s] = String(token).split('.');
      if (!p || !s) return null;
      const exp = U.toB64Url(await hmacSha256(U.fromHex(keys.hmac), U.utf8(p)));
      if (!U.timingSafeEqual(exp, s)) return null;
      const payload = JSON.parse(U.fromUtf8(U.fromB64Url(p)));
      if (!payload.exp || payload.exp < Date.now()) return null;
      return payload;
    } catch (e) { return null; }
  }

  /* ------------------------------------------------------------------ */
  /* 6. Entropie de Shannon, force des mots de passe (ANSSI)            */
  /* ------------------------------------------------------------------ */
  /** Entropie de Shannon en bits/octet (0 = uniforme constant, 8 = aléatoire parfait) */
  function shannon(bytes) {
    const n = bytes.length; if (!n) return 0;
    const c = new Uint32Array(256);
    for (let i = 0; i < n; i++) c[bytes[i]]++;
    let h = 0;
    for (let i = 0; i < 256; i++) if (c[i]) { const p = c[i] / n; h -= p * Math.log2(p); }
    return h;
  }

  const COMMON = ['password', '123456', '123456789', '12345678', '1234567890', '12345', '1234', 'qwerty', 'azerty', 'azertyuiop', 'qwertyuiop',
    'motdepasse', 'admin', 'administrateur', 'administrator', 'letmein', 'welcome', 'bienvenue', 'iloveyou', 'monkey', 'dragon', 'football',
    'soleil', 'doudou', 'marseille', 'abc123', 'passw0rd', 'password1', 'password123', '1q2w3e4r', 'changeme', 'secret', 'cyberportal', 'ciel',
    'cybersecurite', 'sunshine', 'master', 'hello', 'login', 'princess', 'trustno1', 'superman', 'batman', 'freedom', 'whatever', '111111',
    '000000', '654321', '123123', 'root', 'toor', 'test', 'user', 'azerty123', 'qwerty123', 'chocolat', 'bonjour', 'nicolas', 'camille', 'loulou'];

  function normalizeLeet(s) {
    return s.toLowerCase().replace(/[@4]/g, 'a').replace(/0/g, 'o').replace(/[1!|]/g, 'i').replace(/3/g, 'e').replace(/[$5]/g, 's').replace(/7/g, 't');
  }
  function isCommonPassword(pw) {
    const low = pw.toLowerCase();
    const stripped = low.replace(/[0-9!@#$%^&*._\-]+$/, '');
    const leet = normalizeLeet(low).replace(/[^a-z]+$/, '');
    return COMMON.includes(low) || COMMON.includes(stripped) || COMMON.includes(leet);
  }

  function passwordEntropy(pw) {
    if (!pw) return 0;
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/\d/.test(pw)) pool += 10;
    if (/[ -\/:-@\[-`{-~]/.test(pw)) pool += 33;
    if (/[^\x00-\x7F]/.test(pw)) pool += 32;
    let eff = pw.length - (pw.length - new Set(pw).size) * 0.5;      // pénalité répétitions
    if (/(012|123|234|345|456|567|678|789|abc|bcd|cde|qwe|wer|ert|asd|sdf|azer|zert)/i.test(pw)) eff -= 2; // suites
    eff = Math.max(eff, 0);
    return Math.round(eff * Math.log2(pool || 1) * 10) / 10;
  }
  function strengthLabel(bits) {
    if (bits < 28) return { label: 'Très faible', level: 0 };
    if (bits < 36) return { label: 'Faible', level: 1 };
    if (bits < 60) return { label: 'Moyen', level: 2 };
    if (bits < 80) return { label: 'Fort', level: 3 };
    return { label: 'Très fort', level: 4 };
  }
  function validatePassword(pw, ctx) {
    pw = String(pw || ''); ctx = ctx || {};
    const bits = passwordEntropy(pw);
    const local = (ctx.email || '').split('@')[0].toLowerCase();
    const checks = [
      { id: 'len', label: '12 caractères minimum', ok: pw.length >= 12 },
      { id: 'low', label: 'Une minuscule', ok: /[a-z]/.test(pw) },
      { id: 'up', label: 'Une majuscule', ok: /[A-Z]/.test(pw) },
      { id: 'dig', label: 'Un chiffre', ok: /\d/.test(pw) },
      { id: 'sym', label: 'Un caractère spécial', ok: /[^A-Za-z0-9]/.test(pw) },
      { id: 'common', label: 'Absent du dictionnaire des mots de passe compromis', ok: pw.length > 0 && !isCommonPassword(pw) },
      { id: 'email', label: 'Ne contient pas l\'identifiant', ok: !(local.length >= 3 && pw.toLowerCase().includes(local)) },
      { id: 'ent', label: 'Entropie ≥ 60 bits', ok: bits >= 60 }
    ];
    return { ok: checks.every((c) => c.ok), checks, entropy: bits, strength: strengthLabel(bits) };
  }
  function crackTime(bits) {
    const guesses = Math.pow(2, bits) / 2;
    const fmt = (sec) => {
      if (sec < 1) return '< 1 seconde';
      const units = [['an', 31557600], ['jour', 86400], ['heure', 3600], ['minute', 60], ['seconde', 1]];
      if (sec > 31557600 * 1e9) return '> 1 milliard d\'années';
      for (const [n, s] of units) if (sec >= s) { const v = Math.floor(sec / s); return v.toLocaleString('fr-FR') + ' ' + n + (v > 1 && n !== 'an' ? 's' : (v > 1 ? 's' : '')); }
      return '< 1 seconde';
    };
    return { fastHash: fmt(guesses / 1e10), pbkdf2: fmt(guesses / 1e5) };
  }

  /* ------------------------------------------------------------------ */
  /* 7. Inspection de fichiers : Magic Bytes + entropie                 */
  /* ------------------------------------------------------------------ */
  const SIGNATURES = [
    { type: 'Exécutable Windows (PE/MZ)', hex: '4D5A', ext: ['exe', 'dll', 'sys', 'scr'], dangerous: true },
    { type: 'Exécutable Linux (ELF)', hex: '7F454C46', ext: ['elf', 'so', 'bin'], dangerous: true },
    { type: 'Mach-O (macOS)', hex: 'CFFAEDFE', ext: ['macho'], dangerous: true },
    { type: 'Java class / Mach-O fat', hex: 'CAFEBABE', ext: ['class'], dangerous: true },
    { type: 'Script shell (#!)', hex: '2321', ext: ['sh', 'py', 'pl'], dangerous: true },
    { type: 'Script PHP (<?php)', hex: '3C3F706870', ext: ['php', 'phtml'], dangerous: true },
    { type: 'PDF', hex: '25504446', ext: ['pdf'] },
    { type: 'PNG', hex: '89504E470D0A1A0A', ext: ['png'], compressed: true },
    { type: 'JPEG', hex: 'FFD8FF', ext: ['jpg', 'jpeg'], compressed: true },
    { type: 'GIF', hex: '47494638', ext: ['gif'], compressed: true },
    { type: 'ZIP / OOXML', hex: '504B0304', ext: ['zip', 'docx', 'xlsx', 'pptx', 'odt', 'jar'], compressed: true },
    { type: 'GZIP', hex: '1F8B08', ext: ['gz', 'tgz'], compressed: true },
    { type: 'RAR', hex: '526172211A07', ext: ['rar'], compressed: true },
    { type: '7-Zip', hex: '377ABCAF271C', ext: ['7z'], compressed: true },
    { type: 'OLE2 (doc/xls anciens)', hex: 'D0CF11E0A1B11AE1', ext: ['doc', 'xls', 'ppt'] }
  ].map((s) => Object.assign({ bytes: U.fromHex(s.hex) }, s));

  const BLOCKED_EXT = ['exe', 'dll', 'php', 'phtml', 'js', 'sh', 'bat', 'cmd', 'ps1', 'vbs', 'jar', 'msi', 'scr', 'com', 'elf', 'py', 'html', 'htm', 'svg', 'hta'];
  const ALLOWED_EXT = ['pdf', 'png', 'jpg', 'jpeg', 'gif', 'txt', 'csv', 'zip', 'docx', 'xlsx', 'odt'];
  const TEXT_EXT = ['txt', 'csv'];
  const CODE_PATTERNS = [
    [/<\?php/i, 'balise PHP <?php'], [/<script[\s>]/i, 'balise <script>'], [/^#!\/(usr\/)?bin\//m, 'shebang shell'],
    [/<%[@=\s]/, 'balise ASP/JSP'], [/powershell(\.exe)?\s+-(e|enc)/i, 'PowerShell encodé'], [/eval\s*\(\s*base64_decode/i, 'eval(base64_decode(...))']
  ];

  function hexDump(bytes, n) {
    return Array.from(bytes.subarray(0, n)).map((b) => b.toString(16).padStart(2, '0').toUpperCase()).join(' ');
  }
  function startsWith(bytes, sig) {
    if (bytes.length < sig.length) return false;
    for (let i = 0; i < sig.length; i++) if (bytes[i] !== sig[i]) return false;
    return true;
  }
  function looksText(bytes) {
    const n = Math.min(bytes.length, 4096); if (!n) return true;
    let bad = 0;
    for (let i = 0; i < n; i++) { const b = bytes[i]; if (b === 0) return false; if (b < 9 || (b > 13 && b < 32) || b === 127) bad++; }
    return bad / n < 0.05;
  }

  /**
   * Analyse d'un fichier : extension, signature (magic bytes), contenu actif, entropie.
   * Retourne un rapport + verdict ('OK' | 'BLOCK').
   */
  function inspectFile(bytes, filename) {
    const name = String(filename || 'fichier').split(/[\\/]/).pop();
    const parts = name.toLowerCase().split('.');
    const ext = parts.length > 1 ? parts.pop() : '';
    const findings = []; const flags = {};
    const sig = SIGNATURES.find((s) => startsWith(bytes, s.bytes));
    let det;
    if (sig) det = { type: sig.type, ext: sig.ext, dangerous: !!sig.dangerous, compressed: !!sig.compressed, kind: 'sig' };
    else if (looksText(bytes)) det = { type: 'Texte brut', ext: TEXT_EXT.concat(['md', 'log', 'json']), kind: 'text' };
    else det = { type: 'Binaire inconnu', ext: [], kind: 'unknown' };

    const entropy = shannon(bytes);
    // 1) extension
    if (BLOCKED_EXT.includes(ext)) { flags.extBlocked = true; findings.push({ sev: 'HIGH', msg: 'Extension interdite : .' + ext }); }
    else if (!ALLOWED_EXT.includes(ext)) { flags.extBlocked = true; findings.push({ sev: 'MEDIUM', msg: 'Extension non autorisée : .' + (ext || '(aucune)') }); }
    if (parts.length >= 2 && BLOCKED_EXT.includes(parts[parts.length - 1])) { flags.doubleExt = true; findings.push({ sev: 'HIGH', msg: 'Double extension suspecte (.' + parts[parts.length - 1] + '.' + ext + ')' }); }
    // 2) magic bytes vs extension déclarée
    let mismatch;
    if (det.kind === 'unknown') mismatch = true;
    else if (det.kind === 'text') mismatch = !det.ext.includes(ext);
    else mismatch = !det.ext.includes(ext);
    if (mismatch) { flags.mismatch = true; findings.push({ sev: 'HIGH', msg: 'Incohérence Magic Bytes : extension .' + (ext || '?') + ' mais contenu détecté = ' + det.type }); }
    if (det.dangerous) { flags.dangerous = true; findings.push({ sev: 'CRITICAL', msg: 'Signature exécutable/script détectée (' + det.type + ')' }); }
    // 3) code actif embarqué (polyglotte)
    try {
      const text = new TextDecoder('latin1').decode(bytes.subarray(0, Math.min(bytes.length, 2 * 1024 * 1024)));
      for (const [re, label] of CODE_PATTERNS) if (re.test(text)) { flags.embedded = true; findings.push({ sev: 'HIGH', msg: 'Code actif embarqué : ' + label }); break; }
    } catch (e) { /* ignore */ }
    // 4) entropie anormale
    if (bytes.length >= 256 && !det.compressed) {
      const thr = det.type === 'PDF' ? 7.9 : 6.5;
      if (entropy > thr) { flags.highEntropy = true; findings.push({ sev: 'HIGH', msg: 'Entropie anormale ' + entropy.toFixed(2) + ' bits/octet (> ' + thr + ') : fichier chiffré/compressé suspect (ransomware ?)' }); }
    }
    const verdict = Object.keys(flags).length ? 'BLOCK' : 'OK';
    return {
      filename: name, ext, size: bytes.length, headerHex: hexDump(bytes, 16), detectedType: det.type,
      entropy: Math.round(entropy * 100) / 100, flags, findings, verdict
    };
  }

  /* ------------------------------------------------------------------ */
  /* 8. TOTP RFC 6238 / HOTP RFC 4226 (HMAC-SHA1, 6 chiffres, 30 s)    */
  /* ------------------------------------------------------------------ */
  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  function base32Encode(bytes) {
    let bits = 0, val = 0, out = '';
    for (let i = 0; i < bytes.length; i++) {
      val = (val << 8) | bytes[i]; bits += 8;
      while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
      val &= (1 << bits) - 1;
    }
    if (bits > 0) out += B32[(val << (5 - bits)) & 31];
    return out;
  }
  function base32Decode(str) {
    str = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
    let bits = 0, val = 0; const out = [];
    for (let i = 0; i < str.length; i++) {
      val = (val << 5) | B32.indexOf(str[i]); bits += 5;
      if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
      val &= (1 << bits) - 1;
    }
    return new Uint8Array(out);
  }
  function hotp(secretBytes, counter, digits) {
    digits = digits || 6;
    const msg = new Uint8Array(8); let c = counter;
    for (let i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
    const h = hmacJS(sha1Bytes, secretBytes, msg);
    const o = h[19] & 0xf;
    const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
    return String(bin % Math.pow(10, digits)).padStart(digits, '0');
  }
  function totp(secretB32, time, step) {
    step = step || 30;
    return hotp(base32Decode(secretB32), Math.floor((time || Date.now()) / 1000 / step));
  }
  function totpRemaining(time, step) { step = step || 30; return step - (Math.floor((time || Date.now()) / 1000) % step); }
  function totpVerify(secretB32, code, win) {
    code = String(code || '').replace(/\s/g, '');
    if (!/^\d{6}$/.test(code)) return false;
    win = win === undefined ? 1 : win;
    const key = base32Decode(secretB32);
    const ctr = Math.floor(Date.now() / 1000 / 30);
    let ok = false;
    for (let w = -win; w <= win; w++) if (U.timingSafeEqual(hotp(key, ctr + w), code)) ok = true;
    return ok;
  }
  function newTotpSecret() { return base32Encode(U.random(20)); }

  /* ------------------------------------------------------------------ */
  /* 9. Anti-XSS : encodage, détection, sanitisation DOMPurify-like     */
  /* ------------------------------------------------------------------ */
  const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' };
  function escapeHTML(s) { return String(s === undefined || s === null ? '' : s).replace(/[&<>"'`]/g, (c) => ESC_MAP[c]); }
  /** Normalise une entrée : supprime caractères de contrôle/NUL, borne la taille */
  function cleanInput(s, max) {
    return String(s || '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').replace(/\r\n/g, '\n').trim().slice(0, max || 2000);
  }
  /** Neutralisation à l'entrée (encodage HTML) */
  function neutralize(s, max) { return escapeHTML(cleanInput(s, max)); }

  const XSS_PATTERNS = [
    [/<\s*script/i, '<script>'], [/\bon[a-z]+\s*=/i, 'handler on*='], [/javascript\s*:/i, 'javascript:'],
    [/<\s*(iframe|object|embed|applet)/i, 'iframe/object/embed'], [/<\s*img[^>]+src/i, '<img src>'], [/<\s*svg/i, '<svg>'],
    [/document\s*\.\s*(cookie|location|write)/i, 'document.*'], [/\beval\s*\(/i, 'eval()'], [/data\s*:\s*text\/html/i, 'data:text/html'],
    [/<\s*(link|meta|base|form|style)/i, 'balise dangereuse'], [/expression\s*\(/i, 'CSS expression()'], [/\balert\s*\(|\bprompt\s*\(|\bconfirm\s*\(/i, 'alert()/prompt()']
  ];
  function detectXSS(s) {
    const str = String(s || ''); const hits = [];
    XSS_PATTERNS.forEach(([re, label]) => { if (re.test(str)) hits.push(label); });
    return hits;
  }
  const ALLOWED_TAGS = new Set(['B', 'I', 'EM', 'STRONG', 'BR', 'P', 'UL', 'OL', 'LI', 'CODE', 'PRE', 'U']);
  const DROP_TAGS = new Set(['SCRIPT', 'STYLE', 'IFRAME', 'OBJECT', 'EMBED', 'APPLET', 'SVG', 'MATH', 'TEMPLATE', 'NOSCRIPT', 'LINK', 'META', 'BASE', 'FORM', 'INPUT', 'TEXTAREA', 'BUTTON', 'SELECT', 'AUDIO', 'VIDEO', 'IMG', 'FRAME', 'FRAMESET']);
  function cleanNode(node) {
    const frag = document.createDocumentFragment();
    node.childNodes.forEach((ch) => {
      if (ch.nodeType === 3) frag.appendChild(document.createTextNode(ch.nodeValue));
      else if (ch.nodeType === 1) {
        const tag = ch.tagName.toUpperCase();
        if (DROP_TAGS.has(tag)) return;                    // supprime l'élément ET son contenu
        const inner = cleanNode(ch);
        if (ALLOWED_TAGS.has(tag)) {                       // liste blanche, AUCUN attribut conservé
          const el = document.createElement(tag.toLowerCase());
          el.appendChild(inner); frag.appendChild(el);
        } else frag.appendChild(inner);                    // balise inconnue : on garde le texte seulement
      }
    });
    return frag;
  }
  /** Sanitisation par liste blanche via DOMParser (document inerte : aucun script/img n'est exécuté ni chargé) */
  function sanitizeHTML(dirty) {
    const doc = new DOMParser().parseFromString('<!doctype html><body>' + String(dirty === undefined || dirty === null ? '' : dirty), 'text/html');
    const holder = document.createElement('div');
    holder.appendChild(cleanNode(doc.body));
    return holder.innerHTML;
  }

  /** Protection CSV-injection (Excel) + échappement des guillemets */
  function csvCell(v) {
    let s = String(v === undefined || v === null ? '' : v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  }

  /* ------------------------------------------------------------------ */
  /* 10. Anti-CSRF : jeton unique par formulaire (en mémoire)           */
  /* ------------------------------------------------------------------ */
  const csrfStore = new Map();
  function csrfIssue(name) { const t = U.toHex(U.random(24)); csrfStore.set(name, t); return t; }
  function csrfVerify(name, token) { const e = csrfStore.get(name); return !!e && typeof token === 'string' && U.timingSafeEqual(e, token); }

  /* ------------------------------------------------------------------ */
  /* 11. Chaînage SHA-256 des journaux (blockchain-like)                */
  /* ------------------------------------------------------------------ */
  const GENESIS = '0'.repeat(64);
  async function logHash(e) {
    return sha256Hex(JSON.stringify([e.id, e.ts, e.ip, e.ua, e.event, e.technique, e.severity, e.user, e.msg, e.prev]));
  }
  /** Vérifie toute la chaîne. base = { basePrev, baseId } (rotation) */
  async function verifyChain(logs, base) {
    let prev = (base && base.basePrev) || GENESIS;
    let expectId = (base && base.baseId) || 1;
    if (!Array.isArray(logs)) return { ok: false, index: 0, reason: 'Journal illisible' };
    for (let i = 0; i < logs.length; i++) {
      const l = logs[i];
      if (!l || typeof l !== 'object') return { ok: false, index: i, reason: 'Entrée corrompue' };
      if (l.id !== expectId) return { ok: false, index: i, reason: 'Rupture de séquence (entrée supprimée ou insérée)' };
      if (l.prev !== prev) return { ok: false, index: i, reason: 'Lien prev_hash incohérent' };
      const h = await logHash(l);
      if (h !== l.hash) return { ok: false, index: i, reason: 'Empreinte SHA-256 invalide (contenu modifié)' };
      prev = l.hash; expectId++;
    }
    return { ok: true, count: logs.length, head: prev };
  }

  /* ------------------------------------------------------------------ */
  /* 12. Auto-tests (vecteurs officiels)                                */
  /* ------------------------------------------------------------------ */
  async function selfTest() {
    const r = []; const add = (name, ok, detail) => r.push({ name, ok: !!ok, detail: detail || '' });
    const abc = U.utf8('abc');
    const expSha = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
    add('SHA-256 (vecteur FIPS 180-4) — moteur actif', (await sha256Hex(abc)) === expSha, hasSubtle ? 'WebCrypto' : 'JS pur');
    add('SHA-256 JS pur (repli)', U.toHex(sha256Bytes(abc)) === expSha, 'repli indépendant de subtle');
    add('SHA-1 JS pur', sha1Hex('abc') === 'a9993e364706816aba3e25717850c26c9cd0d89d', 'RFC 3174');
    const hm = U.toHex(hmacJS(sha256Bytes, U.utf8('key'), U.utf8('The quick brown fox jumps over the lazy dog')));
    add('HMAC-SHA256 JS (RFC 4231 / Wikipedia)', hm === 'f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8');
    const pb = U.toHex(await pbkdf2JS(U.utf8('password'), U.utf8('salt'), 1));
    add('PBKDF2-HMAC-SHA256 JS (c=1)', pb === '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b');
    if (hasSubtle) {
      const pb2 = U.toHex(await pbkdf2('password', U.utf8('salt'), 1));
      add('PBKDF2 WebCrypto == JS (compatibilité)', pb2 === pb);
    }
    const k = U.utf8('12345678901234567890');
    add('HOTP RFC 4226 (compteur 0 → 755224)', hotp(k, 0) === '755224');
    add('TOTP RFC 6238 (T=59 → 287082)', hotp(k, Math.floor(59 / 30)) === '287082');
    add('Base32 aller-retour', U.toHex(base32Decode(base32Encode(k))) === U.toHex(k));
    const vk = await deriveVaultKey('test', U.toHex(U.random(16)));
    const pt = U.utf8('CyberPortal ✓ chiffrement'); const ct = await encrypt(vk, pt);
    add('Chiffrement coffre-fort aller-retour (' + ct.alg + ')', U.fromUtf8(await decrypt(vk, ct)) === 'CyberPortal ✓ chiffrement');
    const mz = inspectFile(new Uint8Array([0x4D, 0x5A, 0x90, 0, 3, 0, 0, 0]), 'facture.pdf');
    add('Magic Bytes : MZ déguisé en .pdf bloqué', mz.verdict === 'BLOCK' && mz.flags.mismatch);
    add('Entropie de Shannon : "aaaa" = 0 ; octets aléatoires > 7.5', shannon(U.utf8('aaaa')) === 0 && shannon(U.random(4096)) > 7.5);
    add('Sanitisation : <img onerror> + <script> supprimés', !/<img|<script|onerror/i.test(sanitizeHTML('<b>ok</b><img src=x onerror=alert(1)><script>alert(1)</script>')));
    const ch = [{ id: 1, ts: 't', ip: 'i', ua: 'u', event: 'e', technique: 't', severity: 's', user: 'u', msg: 'm', prev: GENESIS }];
    ch[0].hash = await logHash(ch[0]);
    const okC = (await verifyChain(ch)).ok; ch[0].msg = 'altéré';
    add('Chaînage des logs : intact OK / altéré détecté', okC && !(await verifyChain(ch)).ok);
    return r;
  }

  function envInfo() {
    return {
      subtle: hasSubtle, secureContext: !!global.isSecureContext, protocol: location.protocol,
      engine: hasSubtle ? 'WebCrypto (natif)' : 'JS pur (repli)'
    };
  }

  global.CPSec = {
    hasSubtle, U, engine, envInfo,
    sha256, sha256Hex, sha256Bytes, sha1Hex, hmacSha256, hmacHex, pbkdf2,
    hashPassword, verifyPassword, deriveVaultKey, encrypt, decrypt,
    generateSigningKeys, sign, verify, makeToken, readToken,
    shannon, passwordEntropy, validatePassword, strengthLabel, crackTime, isCommonPassword,
    inspectFile, ALLOWED_EXT,
    totp, totpVerify, totpRemaining, newTotpSecret, base32Encode, base32Decode,
    escapeHTML, cleanInput, neutralize, detectXSS, sanitizeHTML, csvCell,
    csrfIssue, csrfVerify,
    GENESIS, logHash, verifyChain, selfTest
  };
})(window);
