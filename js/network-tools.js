/* =====================================================================
 * CyberPortal — js/network-tools.js
 * Boîte à outils "Informatique & Réseaux" 100 % côté client.
 *  - Calculateur IPv4 / CIDR / sous-réseaux (VLSM simple)
 *  - Analyseur d'en-têtes HTTP de sécurité + analyseur TLS (openssl s_client)
 *  - Vérificateur de force de mot de passe / entropie
 *  - Encodeur / décodeur Base64 / Hex / URL + décodage en cascade + hash live
 * Expose : window.CPNet  (fonctions pures + mountTools() pour l'interface)
 * ===================================================================== */
(function (global) {
  'use strict';
  const S = global.CPSec;
  const esc = S.escapeHTML;
  const $ = (id) => document.getElementById(id);

  /* ------------------------------------------------------------------ */
  /* 1. IPv4 / CIDR                                                     */
  /* ------------------------------------------------------------------ */
  function ipToInt(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s).trim());
    if (!m) return null;
    const o = m.slice(1).map(Number);
    if (o.some((x) => x > 255)) return null;
    return o[0] * 16777216 + o[1] * 65536 + o[2] * 256 + o[3];
  }
  function intToIp(n) { return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.'); }
  function prefixToMask(p) { return p === 0 ? 0 : ((0xFFFFFFFF << (32 - p)) >>> 0); }
  function maskToPrefix(maskInt) {
    const bin = maskInt.toString(2).padStart(32, '0');
    if (!/^1*0*$/.test(bin)) return null; // masque non contigu
    return bin.indexOf('0') === -1 ? 32 : bin.indexOf('0');
  }
  function bin8(n) { return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].map((x) => x.toString(2).padStart(8, '0')).join('.'); }

  /** Accepte "192.168.10.45/26", "192.168.10.45/255.255.255.192" ou "192.168.10.45 255.255.255.192" */
  function parseCidr(input) {
    const m = /^\s*([\d.]+)\s*(?:\/|\s)\s*([\d.]+)\s*$/.exec(String(input));
    if (!m) throw new Error('Format attendu : 192.168.10.45/26 ou 192.168.10.45 255.255.255.192');
    const ip = ipToInt(m[1]);
    if (ip === null) throw new Error('Adresse IPv4 invalide : ' + m[1]);
    let prefix;
    if (/^\d{1,2}$/.test(m[2])) { prefix = Number(m[2]); if (prefix > 32) throw new Error('Préfixe invalide (0 à 32)'); }
    else {
      const mk = ipToInt(m[2]);
      if (mk === null) throw new Error('Masque invalide : ' + m[2]);
      prefix = maskToPrefix(mk);
      if (prefix === null) throw new Error('Masque non contigu : ' + m[2]);
    }
    return { ip, prefix };
  }

  function ipClass(n) {
    const a = n >>> 24;
    if (a < 128) return 'A'; if (a < 192) return 'B'; if (a < 224) return 'C'; if (a < 240) return 'D (multicast)'; return 'E (réservée)';
  }
  function ipScope(n) {
    const a = n >>> 24, b = (n >>> 16) & 255;
    if (a === 10) return 'Privée (RFC 1918 — 10.0.0.0/8)';
    if (a === 172 && b >= 16 && b <= 31) return 'Privée (RFC 1918 — 172.16.0.0/12)';
    if (a === 192 && b === 168) return 'Privée (RFC 1918 — 192.168.0.0/16)';
    if (a === 127) return 'Loopback (127.0.0.0/8)';
    if (a === 169 && b === 254) return 'Link-local APIPA (169.254.0.0/16)';
    if (a === 100 && b >= 64 && b <= 127) return 'CGNAT (100.64.0.0/10)';
    if (a >= 224 && a <= 239) return 'Multicast';
    if (a === 203 && b === 0) return 'Documentation (TEST-NET)';
    return 'Publique';
  }

  function calcCidr(input) {
    const { ip, prefix } = parseCidr(input);
    const mask = prefixToMask(prefix);
    const wildcard = (~mask) >>> 0;
    const network = (ip & mask) >>> 0;
    const broadcast = (network | wildcard) >>> 0;
    let first, last, hosts;
    if (prefix === 32) { first = last = network; hosts = 1; }
    else if (prefix === 31) { first = network; last = broadcast; hosts = 2; }
    else { first = network + 1; last = broadcast - 1; hosts = Math.pow(2, 32 - prefix) - 2; }
    return {
      ip, prefix, mask, wildcard, network, broadcast, first, last, hosts, total: Math.pow(2, 32 - prefix),
      cls: ipClass(ip), scope: ipScope(ip)
    };
  }
  function binColored(n, prefix) {
    const raw = bin8(n).replace(/\./g, '');
    let out = '';
    for (let i = 0; i < 32; i++) {
      if (i > 0 && i % 8 === 0) out += '.';
      out += '<span class="' + (i < prefix ? 'bit-net' : 'bit-host') + '">' + raw[i] + '</span>';
    }
    return out;
  }
  function splitSubnets(info, newPrefix, limit) {
    limit = limit || 64;
    if (newPrefix <= info.prefix || newPrefix > 32) throw new Error('Le nouveau préfixe doit être > /' + info.prefix + ' et ≤ /32');
    const count = Math.pow(2, newPrefix - info.prefix);
    const size = Math.pow(2, 32 - newPrefix);
    const list = [];
    for (let i = 0; i < Math.min(count, limit); i++) {
      const net = info.network + i * size; const bc = net + size - 1;
      list.push({ net, bc, first: newPrefix >= 31 ? net : net + 1, last: newPrefix >= 31 ? bc : bc - 1, hosts: newPrefix === 32 ? 1 : (newPrefix === 31 ? 2 : size - 2) });
    }
    return { count, list };
  }
  /** Teste si une IP appartient à une règle ("any", "1.2.3.4", "10.0.0.0/8") — utilisé par le pare-feu simulé */
  function matchCidr(rule, ip) {
    rule = String(rule).trim().toLowerCase();
    const n = ipToInt(ip); if (n === null) return false;
    if (rule === 'any' || rule === '*' || rule === '0.0.0.0/0') return true;
    const [base, p] = rule.split('/');
    const b = ipToInt(base); if (b === null) return false;
    const prefix = p === undefined ? 32 : Number(p);
    if (!(prefix >= 0 && prefix <= 32)) return false;
    const mask = prefixToMask(prefix);
    return ((n & mask) >>> 0) === ((b & mask) >>> 0);
  }
  function validSource(rule) {
    rule = String(rule).trim().toLowerCase();
    if (rule === 'any' || rule === '*') return true;
    const [base, p] = rule.split('/');
    if (ipToInt(base) === null) return false;
    return p === undefined || (/^\d{1,2}$/.test(p) && Number(p) <= 32);
  }

  /* ------------------------------------------------------------------ */
  /* 2. En-têtes HTTP de sécurité + TLS                                 */
  /* ------------------------------------------------------------------ */
  function parseHeaders(text) {
    const h = {};
    String(text).split(/\r?\n/).forEach((line) => {
      const m = /^([A-Za-z0-9!#$%&'*+.^_`|~-]+):\s*(.*)$/.exec(line.trim());
      if (m) { const k = m[1].toLowerCase(); (h[k] = h[k] || []).push(m[2]); }
    });
    return h;
  }
  function analyzeHeaders(h) {
    const items = []; let score = 0;
    const add = (name, weight, status, msg, rec) => {
      score += status === 'ok' ? weight : (status === 'warn' ? weight / 2 : 0);
      items.push({ name, weight, status, msg, rec });
    };
    const g = (k) => (h[k] ? h[k].join(', ') : null);

    const hsts = g('strict-transport-security');
    if (!hsts) add('Strict-Transport-Security', 20, 'bad', 'Absent : un attaquant MITM peut forcer un downgrade HTTP.', 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
    else { const age = Number((/max-age=(\d+)/i.exec(hsts) || [])[1] || 0); add('Strict-Transport-Security', 20, age >= 15552000 ? 'ok' : 'warn', age >= 15552000 ? 'Présent (' + hsts + ')' : 'max-age trop court (' + age + ' s) — viser ≥ 6 mois.', 'max-age=31536000; includeSubDomains'); }

    const csp = g('content-security-policy');
    if (!csp) add('Content-Security-Policy', 20, 'bad', 'Absent : aucune barrière de défense en profondeur contre le XSS.', "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'");
    else if (/unsafe-inline|unsafe-eval|script-src[^;]*\*|default-src[^;]*\*/i.test(csp)) add('Content-Security-Policy', 20, 'warn', 'Présent mais permissif (unsafe-inline / unsafe-eval / joker *).', "Supprimer 'unsafe-inline', utiliser des nonces ou des hashes");
    else add('Content-Security-Policy', 20, 'ok', 'Présent et restrictif.', '');

    const xfo = g('x-frame-options');
    const fa = csp && /frame-ancestors/i.test(csp);
    add('X-Frame-Options / frame-ancestors', 10, (xfo || fa) ? 'ok' : 'bad', (xfo || fa) ? 'Protection anti-clickjacking présente.' : 'Absent : le site peut être intégré dans une iframe malveillante (clickjacking).', 'X-Frame-Options: DENY');

    const xcto = g('x-content-type-options');
    add('X-Content-Type-Options', 10, xcto && /nosniff/i.test(xcto) ? 'ok' : 'bad', xcto ? xcto : 'Absent : le navigateur peut "deviner" le type MIME (MIME sniffing).', 'X-Content-Type-Options: nosniff');

    const rp = g('referrer-policy');
    add('Referrer-Policy', 8, rp ? (/unsafe-url|no-referrer-when-downgrade/i.test(rp) ? 'warn' : 'ok') : 'bad', rp || 'Absent : fuite potentielle d\'URL internes via Referer.', 'Referrer-Policy: strict-origin-when-cross-origin');

    const pp = g('permissions-policy');
    add('Permissions-Policy', 7, pp ? 'ok' : 'bad', pp || 'Absent : caméra/micro/géolocalisation non restreints.', 'Permissions-Policy: camera=(), microphone=(), geolocation=()');

    const coop = g('cross-origin-opener-policy');
    add('Cross-Origin-Opener-Policy', 5, coop ? 'ok' : 'warn', coop || 'Absent (isolation de contexte non activée).', 'Cross-Origin-Opener-Policy: same-origin');

    const srv = (g('server') || '') + ' ' + (g('x-powered-by') || '');
    add('Fuite de version (Server / X-Powered-By)', 5, /\d+\.\d+/.test(srv) || /php|asp\.net|express/i.test(srv) ? 'bad' : 'ok', srv.trim() ? 'Divulgation : ' + srv.trim() : 'Aucune version divulguée.', 'Masquer ou génériser ces en-têtes');

    const cookies = h['set-cookie'];
    if (!cookies) add('Cookies (Secure / HttpOnly / SameSite)', 10, 'ok', 'Aucun cookie posé (surface réduite).', '');
    else {
      const bad = cookies.filter((c) => !(/;\s*secure/i.test(c) && /;\s*httponly/i.test(c) && /;\s*samesite=/i.test(c)));
      add('Cookies (Secure / HttpOnly / SameSite)', 10, bad.length ? 'bad' : 'ok', bad.length ? bad.length + ' cookie(s) sans tous les attributs de sécurité.' : 'Tous les cookies portent Secure, HttpOnly, SameSite.', 'Set-Cookie: sid=...; Secure; HttpOnly; SameSite=Strict');
    }
    const acao = g('access-control-allow-origin');
    add('CORS (Access-Control-Allow-Origin)', 5, acao === '*' ? (g('access-control-allow-credentials') === 'true' ? 'bad' : 'warn') : 'ok', acao ? 'Valeur : ' + acao : 'CORS non ouvert.', 'Lister explicitement les origines autorisées');
    return { score: Math.round(score), items };
  }

  function analyzeTLS(text) {
    const t = String(text); const items = [];
    const add = (name, status, msg) => items.push({ name, status, msg });
    const proto = (/Protocol\s*:\s*(\S+)/i.exec(t) || /\b(TLSv?1\.[0-3]|SSLv[23])\b/i.exec(t) || [])[1];
    if (proto) {
      const p = proto.toUpperCase();
      if (/SSL/.test(p) || /1\.0$/.test(p) || /1\.1$/.test(p)) add('Version du protocole', 'bad', proto + ' est obsolète (POODLE/BEAST) — interdit par RFC 8996.');
      else if (/1\.2$/.test(p)) add('Version du protocole', 'ok', proto + ' acceptable (préférer TLS 1.3).');
      else add('Version du protocole', 'ok', proto + ' — recommandé.');
    } else add('Version du protocole', 'warn', 'Non détectée dans le texte fourni.');
    const cipher = (/Cipher\s*(?:is|:)\s*(\S+)/i.exec(t) || /\b(TLS_[A-Z0-9_]+|(?:ECDHE|DHE|RSA|ECDH)-[A-Z0-9-]+)\b/.exec(t) || [])[1];
    if (cipher) {
      const c = cipher.toUpperCase();
      if (/NULL|EXPORT|ANON|RC4|\bDES\b|3DES|MD5|-DES-/.test(c)) add('Suite de chiffrement', 'bad', cipher + ' : algorithme cassé ou faible.');
      else if (/CBC/.test(c) || /-SHA$/.test(c)) add('Suite de chiffrement', 'warn', cipher + ' : mode CBC / SHA-1, préférer AEAD (GCM, ChaCha20-Poly1305).');
      else add('Suite de chiffrement', 'ok', cipher + ' : AEAD moderne.');
      add('Confidentialité persistante (PFS)', /^TLS_/.test(c) || /ECDHE|DHE/.test(c) ? 'ok' : 'warn', /^TLS_/.test(c) || /ECDHE|DHE/.test(c) ? 'Échange éphémère : une clé compromise ne déchiffre pas le trafic passé.' : 'Pas de PFS (échange RSA statique).');
    } else add('Suite de chiffrement', 'warn', 'Non détectée.');
    const keyBits = Number((/Server public key is (\d+) bit/i.exec(t) || /Public-Key:\s*\((\d+) bit\)/i.exec(t) || [])[1] || 0);
    if (keyBits) add('Taille de la clé publique', keyBits >= 2048 || (keyBits >= 256 && /EC|prime256/i.test(t)) ? 'ok' : 'bad', keyBits + ' bits' + (keyBits < 2048 && !/EC|prime256/i.test(t) ? ' — RSA < 2048 bits non conforme.' : '.'));
    const vr = /Verify return code:\s*(\d+)\s*\(([^)]*)\)/i.exec(t);
    if (vr) add('Validation de la chaîne de certificats', vr[1] === '0' ? 'ok' : 'bad', 'Code ' + vr[1] + ' — ' + vr[2]);
    const na = /notAfter\s*=\s*(.+)/i.exec(t);
    if (na) {
      const d = new Date(na[1].trim()); const days = Math.floor((d - Date.now()) / 86400000);
      if (isNaN(d)) add('Expiration du certificat', 'warn', 'Date illisible : ' + na[1]);
      else add('Expiration du certificat', days < 0 ? 'bad' : (days < 30 ? 'warn' : 'ok'), days < 0 ? 'EXPIRÉ depuis ' + (-days) + ' jours.' : 'Expire dans ' + days + ' jours (' + d.toISOString().slice(0, 10) + ').');
    }
    return items;
  }

  /* ------------------------------------------------------------------ */
  /* 3. Encodage / décodage                                             */
  /* ------------------------------------------------------------------ */
  const strictDec = new TextDecoder('utf-8', { fatal: true });
  const Enc = {
    b64e: (s) => S.U.toB64(S.U.utf8(s)),
    b64d: (s) => strictDec.decode(S.U.fromB64Url(String(s).replace(/\s+/g, '').replace(/=+$/, ''))),
    hexe: (s) => S.U.toHex(S.U.utf8(s)).replace(/(..)/g, '$1 ').trim(),
    hexd: (s) => strictDec.decode(S.U.fromHex(String(s).replace(/0x|\\x|[\s,:]/gi, ''))),
    urle: (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase()),
    urld: (s) => decodeURIComponent(String(s).replace(/\+/g, ' '))
  };
  function printableRatio(s) { if (!s) return 0; let ok = 0; for (const ch of s) { const c = ch.codePointAt(0); if (c === 9 || c === 10 || c === 13 || (c >= 32 && c !== 127)) ok++; } return ok / [...s].length; }
  /** Décode successivement URL / Hex / Base64 tant que le résultat est du texte lisible (analyse de payload) */
  function cascadeDecode(input) {
    const steps = []; let cur = String(input).trim();
    for (let i = 0; i < 8; i++) {
      let next = null, how = '';
      try {
        if (/%[0-9a-f]{2}/i.test(cur)) { next = Enc.urld(cur); how = 'URL'; }
        else if (/^(?:0x)?([0-9a-f]{2}[\s:,]?){4,}$/i.test(cur) && cur.replace(/0x|[\s:,]/gi, '').length % 2 === 0) { next = Enc.hexd(cur); how = 'Hex'; }
        else if (/^[A-Za-z0-9+/_-]{8,}={0,2}$/.test(cur) && cur.replace(/=+$/, '').length % 4 !== 1) { next = Enc.b64d(cur); how = 'Base64'; }
      } catch (e) { next = null; }
      if (next === null || next === cur || printableRatio(next) < 0.9) break;
      steps.push({ how, value: next }); cur = next;
    }
    return steps;
  }

  function fmtDur(n) { return String(n); }

  /* ------------------------------------------------------------------ */
  /* 4. Interface (liaison avec les éléments de index.html)             */
  /* ------------------------------------------------------------------ */
  const SAMPLE_HEADERS = [
    'HTTP/2 200', 'server: nginx/1.18.0', 'x-powered-by: PHP/7.4.3', 'content-type: text/html; charset=utf-8',
    'strict-transport-security: max-age=300', "content-security-policy: default-src * 'unsafe-inline'",
    'set-cookie: PHPSESSID=abc123; path=/', 'access-control-allow-origin: *'
  ].join('\n');
  const SAMPLE_TLS = [
    'New, TLSv1.0, Cipher is AES128-SHA', 'Server public key is 1024 bit', 'Protocol  : TLSv1.0', 'Cipher    : AES128-SHA',
    'Verify return code: 10 (certificate has expired)', 'notAfter=Jan  5 12:00:00 2024 GMT'
  ].join('\n');

  function badge(status) { return '<span class="pill pill-' + status + '">' + ({ ok: 'OK', warn: 'À améliorer', bad: 'Critique' }[status] || status) + '</span>'; }

  function mountTools() {
    // Onglets
    const tabs = document.querySelectorAll('[data-tool-tab]');
    tabs.forEach((tab) => tab.addEventListener('click', () => {
      tabs.forEach((t) => { t.classList.toggle('active', t === tab); t.setAttribute('aria-selected', String(t === tab)); });
      document.querySelectorAll('[data-tool-panel]').forEach((p) => { p.hidden = p.getAttribute('data-tool-panel') !== tab.getAttribute('data-tool-tab'); });
    }));

    /* --- CIDR --- */
    const runCidr = () => {
      const out = $('cidrOut');
      try {
        const r = calcCidr($('cidrInput').value);
        const rows = [
          ['Adresse IP', intToIp(r.ip), binColored(r.ip, r.prefix)],
          ['Masque (décimal)', intToIp(r.mask) + ' &nbsp;(/' + r.prefix + ')', binColored(r.mask, r.prefix)],
          ['Masque inverse (wildcard)', intToIp(r.wildcard), binColored(r.wildcard, r.prefix)],
          ['Adresse réseau', intToIp(r.network), binColored(r.network, r.prefix)],
          ['Adresse de broadcast', intToIp(r.broadcast), binColored(r.broadcast, r.prefix)],
          ['Première machine', intToIp(r.first), binColored(r.first, r.prefix)],
          ['Dernière machine', intToIp(r.last), binColored(r.last, r.prefix)]
        ];
        out.innerHTML = '<div class="table-wrap"><table class="table"><thead><tr><th>Champ</th><th>Valeur</th><th>Binaire (<span class="bit-net">réseau</span> / <span class="bit-host">hôte</span>)</th></tr></thead><tbody>' +
          rows.map((x) => '<tr><td>' + x[0] + '</td><td class="mono">' + x[1] + '</td><td class="mono bits">' + x[2] + '</td></tr>').join('') +
          '</tbody></table></div>' +
          '<div class="kpi-row"><div class="kpi"><b>' + r.hosts.toLocaleString('fr-FR') + '</b><span>hôtes utilisables</span></div>' +
          '<div class="kpi"><b>' + r.total.toLocaleString('fr-FR') + '</b><span>adresses au total</span></div>' +
          '<div class="kpi"><b>Classe ' + esc(r.cls) + '</b><span>' + esc(r.scope) + '</span></div></div>' +
          '<p class="hint">Plage d\'hôtes : <span class="mono">' + intToIp(r.first) + ' → ' + intToIp(r.last) + '</span></p>';
        const sp = $('cidrSplit').value.trim();
        if (sp) {
          const np = Number(sp.replace('/', ''));
          const s = splitSubnets(r, np);
          out.innerHTML += '<h4>Découpage en ' + s.count.toLocaleString('fr-FR') + ' sous-réseau(x) /' + np + (s.count > s.list.length ? ' (64 premiers affichés)' : '') + '</h4>' +
            '<div class="table-wrap"><table class="table"><thead><tr><th>#</th><th>Réseau</th><th>Plage d\'hôtes</th><th>Broadcast</th><th>Hôtes</th></tr></thead><tbody>' +
            s.list.map((x, i) => '<tr><td>' + (i + 1) + '</td><td class="mono">' + intToIp(x.net) + '/' + np + '</td><td class="mono">' + intToIp(x.first) + ' → ' + intToIp(x.last) + '</td><td class="mono">' + intToIp(x.bc) + '</td><td>' + x.hosts + '</td></tr>').join('') +
            '</tbody></table></div>';
        }
      } catch (e) { out.innerHTML = '<div class="alert alert-bad">' + esc(e.message) + '</div>'; }
    };
    $('cidrBtn').addEventListener('click', runCidr);
    $('cidrInput').addEventListener('keydown', (e) => { if (e.key === 'Enter') runCidr(); });
    document.querySelectorAll('[data-cidr-example]').forEach((b) => b.addEventListener('click', () => { $('cidrInput').value = b.getAttribute('data-cidr-example'); runCidr(); }));

    /* --- Encodage / hash --- */
    const showOut = (v) => { $('encOut').value = v; };
    const doEnc = (mode, dir) => {
      const src = $('encIn').value;
      try { showOut(Enc[mode + (dir === 'e' ? 'e' : 'd')](src)); $('encMsg').textContent = ''; }
      catch (e) { showOut(''); $('encMsg').textContent = 'Erreur : entrée invalide pour ce décodage (' + (e.message || e) + ')'; }
    };
    $('encEncode').addEventListener('click', () => doEnc($('encMode').value, 'e'));
    $('encDecode').addEventListener('click', () => doEnc($('encMode').value, 'd'));
    $('encSwap').addEventListener('click', () => { const o = $('encOut').value; $('encOut').value = $('encIn').value; $('encIn').value = o; updateHash(); });
    $('encAuto').addEventListener('click', () => {
      const steps = cascadeDecode($('encIn').value);
      $('encCascade').innerHTML = steps.length
        ? '<ol class="cascade">' + steps.map((s) => '<li><span class="pill pill-warn">' + s.how + '</span> <code>' + esc(s.value.slice(0, 400)) + '</code></li>').join('') + '</ol>'
        : '<p class="hint">Aucun encodage reconnu (ou résultat non lisible).</p>';
      if (steps.length) showOut(steps[steps.length - 1].value);
    });
    const updateHash = async () => {
      const v = $('encIn').value;
      $('encSha256').textContent = await S.sha256Hex(v);
      $('encSha1').textContent = S.sha1Hex(v);
      $('encEntropy').textContent = S.shannon(S.U.utf8(v)).toFixed(3) + ' bits/octet — ' + v.length + ' caractères';
    };
    $('encIn').addEventListener('input', updateHash);
    updateHash();

    /* --- En-têtes HTTP --- */
    const renderHeaders = (text) => {
      const h = parseHeaders(text);
      if (!Object.keys(h).length) { $('hdrOut').innerHTML = '<div class="alert alert-bad">Aucun en-tête « Nom: valeur » détecté.</div>'; return; }
      const r = analyzeHeaders(h);
      const cls = r.score >= 80 ? 'ok' : (r.score >= 50 ? 'warn' : 'bad');
      $('hdrOut').innerHTML = '<div class="score score-' + cls + '"><b>' + r.score + '</b>/100</div>' +
        '<div class="table-wrap"><table class="table"><thead><tr><th>En-tête</th><th>État</th><th>Analyse</th><th>Recommandation</th></tr></thead><tbody>' +
        r.items.map((i) => '<tr><td>' + esc(i.name) + '</td><td>' + badge(i.status) + '</td><td>' + esc(i.msg) + '</td><td class="mono small">' + esc(i.rec || '') + '</td></tr>').join('') + '</tbody></table></div>';
    };
    $('hdrAnalyze').addEventListener('click', () => renderHeaders($('hdrIn').value));
    $('hdrSample').addEventListener('click', () => { $('hdrIn').value = SAMPLE_HEADERS; renderHeaders(SAMPLE_HEADERS); });
    $('hdrFetch').addEventListener('click', async () => {
      try {
        const r = await fetch(location.href.split('#')[0], { method: 'HEAD', cache: 'no-store' });
        let out = 'HTTP ' + r.status + '\n'; r.headers.forEach((v, k) => { out += k + ': ' + v + '\n'; });
        $('hdrIn').value = out; renderHeaders(out);
      } catch (e) {
        $('hdrOut').innerHTML = '<div class="alert alert-warn">Impossible de lire les en-têtes (ouverture en file:// ou requête bloquée). Déployez sur GitHub Pages (HTTPS) ou utilisez <span class="mono">audit_cyberportal.py</span>.</div>';
      }
    });
    $('tlsAnalyze').addEventListener('click', () => renderTls($('tlsIn').value));
    $('tlsSample').addEventListener('click', () => { $('tlsIn').value = SAMPLE_TLS; renderTls(SAMPLE_TLS); });
    function renderTls(text) {
      const items = analyzeTLS(text);
      $('tlsOut').innerHTML = '<div class="table-wrap"><table class="table"><thead><tr><th>Contrôle</th><th>État</th><th>Détail</th></tr></thead><tbody>' +
        items.map((i) => '<tr><td>' + esc(i.name) + '</td><td>' + badge(i.status) + '</td><td>' + esc(i.msg) + '</td></tr>').join('') + '</tbody></table></div>';
    }

    /* --- Mot de passe --- */
    const runPw = () => {
      const pw = $('pwIn').value;
      const r = S.validatePassword(pw, { email: '' });
      const ct = S.crackTime(r.entropy);
      const pct = Math.min(100, Math.round(r.entropy / 1.2));
      $('pwOut').innerHTML = '<div class="meter"><div class="meter-bar lvl-' + r.strength.level + '" style="width:' + pct + '%"></div></div>' +
        '<p><b>' + r.entropy + ' bits</b> d\'entropie — <b>' + esc(r.strength.label) + '</b></p>' +
        '<ul class="checks">' + r.checks.map((c) => '<li class="' + (c.ok ? 'ok' : 'ko') + '">' + esc(c.label) + '</li>').join('') + '</ul>' +
        '<p class="hint">Temps moyen de casse par force brute hors-ligne : <b>' + esc(ct.fastHash) + '</b> (hash rapide, 10¹⁰ essais/s) — <b>' + esc(ct.pbkdf2) + '</b> (PBKDF2 100 000 itérations, ≈10⁵ essais/s). C\'est tout l\'intérêt du hachage lent.</p>';
    };
    $('pwIn').addEventListener('input', runPw);
    $('pwToggle').addEventListener('click', () => { const i = $('pwIn'); i.type = i.type === 'password' ? 'text' : 'password'; });
    runPw();
    runCidr();
  }

  global.CPNet = {
    ipToInt, intToIp, parseCidr, calcCidr, splitSubnets, matchCidr, validSource, prefixToMask,
    parseHeaders, analyzeHeaders, analyzeTLS, Enc, cascadeDecode, mountTools, fmtDur
  };
})(window);
