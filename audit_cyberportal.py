#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
===============================================================================
 audit_cyberportal.py — Audit offensif / défensif de CyberPortal (Kali Linux)
===============================================================================
 Projet Bac Pro CIEL — "CyberPortal".   Python 3.8+ — AUCUNE dépendance externe
 (bibliothèque standard uniquement : ssl, socket, http.client, urllib, concurrent).

 Modules :
   1. TLS      : certificat (validité, expiration, SAN, émetteur), versions
                 de protocole (TLS 1.0/1.1 refusés ? TLS 1.3 supporté ?), suite négociée.
   2. HEADERS  : en-têtes HTTP de sécurité (HSTS, CSP, XFO, nosniff, Referrer,
                 Permissions-Policy...), cookies, fuite de version, redirection HTTP→HTTPS.
   3. LOAD     : test de charge + détection de limitation de débit (HTTP 429)
                 + test anti brute-force optionnel sur un endpoint de login (--login-url).
   4. XSS      : test d'injection XSS RÉFLÉCHIE (payloads dans les paramètres GET,
                 recherche de la réflexion non encodée dans la réponse).
   5. RAPPORT  : génération d'un rapport .txt ET .html (échappé : pas d'XSS dans le rapport).

 Exemples :
   python3 audit_cyberportal.py https://monpseudo.github.io/cyberportal/
   python3 audit_cyberportal.py https://monpseudo.github.io/cyberportal/ --i-have-permission \\
           --requests 300 --threads 30 --out rapport_cyberportal
   python3 audit_cyberportal.py https://cible/ --i-have-permission --login-url https://cible/api/login

 ⚠ USAGE LÉGAL : ne testez QUE vos propres systèmes ou avec autorisation écrite.
   Les modules LOAD et XSS (actifs) exigent l'option explicite --i-have-permission.
   Sur GitHub Pages, limitez le volume (--requests <= 100) : respectez les CGU de l'hébergeur.

 Code de retour : 0 = aucun défaut critique, 2 = au moins une vulnérabilité CRITICAL/HIGH.
===============================================================================
"""
import argparse
import concurrent.futures as cf
import datetime as dt
import html
import http.client
import re
import socket
import ssl
import statistics
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = "1.0"
UA = "CyberPortal-Audit/%s (+Bac Pro CIEL; audit autorisé)" % VERSION
SEV_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

# --------------------------------------------------------------------------- #
#  Modèle de résultats                                                        #
# --------------------------------------------------------------------------- #
FINDINGS = []  # liste de dictionnaires


def add(module, title, status, severity, detail, fix=""):
    """Enregistre un résultat. status ∈ PASS | FAIL | WARN | INFO."""
    FINDINGS.append({"module": module, "title": title, "status": status,
                     "severity": severity, "detail": detail, "fix": fix})
    icon = {"PASS": "[ OK ]", "FAIL": "[FAIL]", "WARN": "[WARN]", "INFO": "[INFO]"}[status]
    print("%s %-8s %-9s %s — %s" % (icon, module, severity, title, detail[:110]))


# --------------------------------------------------------------------------- #
#  Utilitaires HTTP                                                           #
# --------------------------------------------------------------------------- #
def make_ctx(insecure):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_get(url, timeout, insecure, extra_headers=None):
    """GET simple : retourne (status, headers(dict en minuscules), corps(str), durée_s, set_cookie_list)."""
    req = urllib.request.Request(url, headers=dict({"User-Agent": UA}, **(extra_headers or {})))
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=make_ctx(insecure)) as r:
            body = r.read(2_000_000).decode("utf-8", "replace")
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            cookies = r.headers.get_all("Set-Cookie") or []
            return r.status, hdrs, body, time.perf_counter() - t0, cookies
    except urllib.error.HTTPError as e:   # 4xx/5xx : on exploite quand même la réponse
        body = e.read(200_000).decode("utf-8", "replace")
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        return e.code, hdrs, body, time.perf_counter() - t0, e.headers.get_all("Set-Cookie") or []


# --------------------------------------------------------------------------- #
#  1. TLS                                                                     #
# --------------------------------------------------------------------------- #
def probe_version(host, port, tls_version, timeout):
    """Tente une connexion forcée sur une version précise. True si le serveur l'accepte."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = tls_version
        ctx.maximum_version = tls_version
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")  # autorise les vieilles suites côté client
        except ssl.SSLError:
            pass
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host):
                return True
    except (ssl.SSLError, OSError, ValueError):
        return False


def audit_tls(url, timeout, insecure):
    p = urllib.parse.urlparse(url)
    host, port = p.hostname, p.port or 443
    if p.scheme != "https":
        add("TLS", "Transport chiffré", "FAIL", "CRITICAL",
            "L'URL cible est en %s:// — aucun chiffrement (downgrade HTTPS)." % p.scheme,
            "Servir exclusivement en HTTPS (GitHub Pages : Settings > Pages > Enforce HTTPS).")
        return
    try:
        ctx = make_ctx(insecure)
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                cert, version, cipher = ss.getpeercert(), ss.version(), ss.cipher()
    except ssl.SSLCertVerificationError as e:
        add("TLS", "Validation du certificat", "FAIL", "CRITICAL", "Certificat rejeté : %s" % e.verify_message,
            "Installer un certificat valide (Let's Encrypt) couvrant le nom d'hôte.")
        return
    except (ssl.SSLError, OSError) as e:
        add("TLS", "Connexion TLS", "FAIL", "HIGH", "Échec de la poignée de main : %s" % e)
        return

    add("TLS", "Validation de la chaîne de confiance", "PASS", "INFO", "Certificat accepté par le magasin de confiance local.")
    # Expiration
    not_after = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
    days = (not_after - dt.datetime.now(dt.timezone.utc)).days
    if days < 0:
        add("TLS", "Expiration du certificat", "FAIL", "CRITICAL", "Expiré depuis %d jours." % -days, "Renouveler le certificat.")
    elif days < 14:
        add("TLS", "Expiration du certificat", "WARN", "MEDIUM", "Expire dans %d jours (%s)." % (days, not_after.date()), "Vérifier le renouvellement automatique ACME.")
    else:
        add("TLS", "Expiration du certificat", "PASS", "INFO", "Valide encore %d jours (jusqu'au %s)." % (days, not_after.date()))
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    subject = dict(x[0] for x in cert.get("subject", ()))
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
    add("TLS", "Identité du certificat", "INFO", "INFO",
        "Sujet=%s | Émetteur=%s | SAN=%s" % (subject.get("commonName", "?"), issuer.get("organizationName", issuer.get("commonName", "?")), ", ".join(sans[:6]) or "-"))
    # Versions
    add("TLS", "Version négociée", "PASS" if version in ("TLSv1.2", "TLSv1.3") else "FAIL",
        "INFO" if version in ("TLSv1.2", "TLSv1.3") else "HIGH", "%s — suite %s (%s bits)" % (version, cipher[0], cipher[2]))
    for name, v in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
        if probe_version(host, port, v, timeout):
            add("TLS", "Protocole obsolète %s" % name, "FAIL", "HIGH", "Le serveur accepte %s (RFC 8996)." % name, "Désactiver TLS < 1.2.")
        else:
            add("TLS", "Protocole obsolète %s" % name, "PASS", "INFO", "Refusé (ou non supporté par OpenSSL local).")
    if probe_version(host, port, ssl.TLSVersion.TLSv1_3, timeout):
        add("TLS", "Support TLS 1.3", "PASS", "INFO", "TLS 1.3 disponible (PFS, suites AEAD uniquement).")
    else:
        add("TLS", "Support TLS 1.3", "WARN", "LOW", "TLS 1.3 non négocié.", "Activer TLS 1.3 côté serveur/CDN.")


# --------------------------------------------------------------------------- #
#  2. En-têtes HTTP de sécurité                                               #
# --------------------------------------------------------------------------- #
def audit_headers(url, timeout, insecure):
    try:
        status, h, body, dur, cookies = http_get(url, timeout, insecure)
    except Exception as e:  # noqa: BLE001 — on veut un rapport même en cas d'échec réseau
        add("HEADERS", "Requête HTTP", "FAIL", "HIGH", "Impossible de joindre la cible : %s" % e)
        return None
    add("HEADERS", "Disponibilité", "INFO", "INFO", "HTTP %d en %.0f ms (%d octets)." % (status, dur * 1000, len(body)))

    meta_csp = re.search(r'<meta[^>]+http-equiv=["\']?content-security-policy["\']?[^>]+content=["\']([^"\']+)', body, re.I)
    csp = h.get("content-security-policy") or (meta_csp.group(1) if meta_csp else None)

    hsts = h.get("strict-transport-security")
    if not hsts:
        add("HEADERS", "Strict-Transport-Security", "FAIL", "HIGH", "Absent : downgrade HTTP / SSL-stripping possible.",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains (GitHub Pages ne permet pas d'en-têtes : passer par un CDN/proxy type Cloudflare).")
    else:
        m = re.search(r"max-age=(\d+)", hsts, re.I)
        ok = bool(m) and int(m.group(1)) >= 15552000
        add("HEADERS", "Strict-Transport-Security", "PASS" if ok else "WARN", "INFO" if ok else "MEDIUM", hsts, "max-age >= 6 mois")

    if not csp:
        add("HEADERS", "Content-Security-Policy", "FAIL", "HIGH", "Aucune CSP (en-tête ni <meta>).", "default-src 'self'; script-src 'self'; object-src 'none'")
    else:
        src = "en-tête HTTP" if h.get("content-security-policy") else "balise <meta> (limitée : pas de frame-ancestors/report-uri)"
        bad = re.search(r"script-src[^;]*('unsafe-inline'|'unsafe-eval'|\*)", csp)
        add("HEADERS", "Content-Security-Policy", "FAIL" if bad else "PASS", "HIGH" if bad else "INFO",
            "Présente via %s%s." % (src, " mais script-src permissive" if bad else ", script-src restrictive"), "Supprimer 'unsafe-inline' des scripts.")

    xfo = h.get("x-frame-options")
    if xfo or (csp and "frame-ancestors" in csp):
        add("HEADERS", "Anti-clickjacking", "PASS", "INFO", xfo or "frame-ancestors dans la CSP")
    else:
        add("HEADERS", "Anti-clickjacking", "FAIL", "MEDIUM", "Ni X-Frame-Options ni frame-ancestors : intégration en <iframe> possible.", "X-Frame-Options: DENY")

    simple = [("x-content-type-options", "X-Content-Type-Options", "nosniff", "MEDIUM", "X-Content-Type-Options: nosniff"),
              ("referrer-policy", "Referrer-Policy", None, "LOW", "Referrer-Policy: strict-origin-when-cross-origin"),
              ("permissions-policy", "Permissions-Policy", None, "LOW", "Permissions-Policy: camera=(), microphone=(), geolocation=()"),
              ("cross-origin-opener-policy", "Cross-Origin-Opener-Policy", None, "LOW", "Cross-Origin-Opener-Policy: same-origin")]
    for key, name, expect, sev, fix in simple:
        val = h.get(key)
        if val and (expect is None or expect in val.lower()):
            add("HEADERS", name, "PASS", "INFO", val)
        else:
            add("HEADERS", name, "FAIL", sev, "Absent ou invalide.", fix)

    leak = " ".join(filter(None, [h.get("server"), h.get("x-powered-by")]))
    if re.search(r"\d+\.\d+|php|asp\.net", leak, re.I):
        add("HEADERS", "Fuite de version", "WARN", "LOW", "Divulgation : %s" % leak, "Masquer Server / X-Powered-By.")
    else:
        add("HEADERS", "Fuite de version", "PASS", "INFO", leak or "Aucune information divulguée.")

    for c in cookies:
        flags = [f for f in ("secure", "httponly", "samesite") if f in c.lower()]
        add("HEADERS", "Cookie " + c.split("=")[0], "PASS" if len(flags) == 3 else "FAIL", "INFO" if len(flags) == 3 else "MEDIUM",
            "Attributs présents : %s" % (", ".join(flags) or "aucun"), "Secure; HttpOnly; SameSite=Strict")
    if not cookies:
        add("HEADERS", "Cookies", "INFO", "INFO", "Aucun cookie posé (le portail utilise localStorage/sessionStorage côté client).")

    # Redirection HTTP -> HTTPS
    p = urllib.parse.urlparse(url)
    if p.scheme == "https":
        try:
            c = http.client.HTTPConnection(p.hostname, 80, timeout=timeout)
            c.request("GET", "/", headers={"User-Agent": UA})
            r = c.getresponse()
            loc = r.getheader("Location", "")
            if r.status in (301, 302, 307, 308) and loc.startswith("https://"):
                add("HEADERS", "Redirection HTTP→HTTPS", "PASS", "INFO", "HTTP %d vers %s" % (r.status, loc))
            else:
                add("HEADERS", "Redirection HTTP→HTTPS", "FAIL", "HIGH", "Le port 80 répond %d sans redirection vers HTTPS." % r.status, "Forcer HTTPS.")
            c.close()
        except OSError as e:
            add("HEADERS", "Redirection HTTP→HTTPS", "INFO", "INFO", "Port 80 fermé ou filtré (%s)." % e)
    return body


# --------------------------------------------------------------------------- #
#  3. Charge & anti brute-force                                               #
# --------------------------------------------------------------------------- #
def load_test(url, n, threads, timeout, insecure):
    """Envoie n requêtes GET concurrentes ; mesure latence, erreurs, limitation de débit (429)."""
    print("... test de charge : %d requêtes, %d threads" % (n, threads))

    def one(_):
        try:
            s, _h, _b, d, _c = http_get(url, timeout, insecure)
            return s, d
        except Exception:  # noqa: BLE001
            return 0, None

    t0 = time.perf_counter()
    with cf.ThreadPoolExecutor(max_workers=threads) as ex:
        res = list(ex.map(one, range(n)))
    total = time.perf_counter() - t0
    codes = {}
    for s, _ in res:
        codes[s] = codes.get(s, 0) + 1
    lat = sorted(d for _, d in res if d is not None)
    errors = codes.get(0, 0)
    detail = "Codes : %s | débit %.1f req/s" % (dict(sorted(codes.items())), n / total if total else 0)
    if lat:
        detail += " | latence moy %.0f ms, p95 %.0f ms, max %.0f ms" % (statistics.mean(lat) * 1000, lat[int(len(lat) * .95) - 1] * 1000, lat[-1] * 1000)
    add("LOAD", "Tenue en charge", "PASS" if errors < n * 0.05 else "FAIL", "INFO" if errors < n * 0.05 else "MEDIUM", detail,
        "Mettre un CDN/WAF et dimensionner le serveur.")
    if codes.get(429):
        add("LOAD", "Limitation de débit (rate limiting)", "PASS", "INFO", "%d réponses HTTP 429 : le service limite les rafales." % codes[429])
    else:
        add("LOAD", "Limitation de débit (rate limiting)", "WARN", "MEDIUM",
            "Aucun HTTP 429 sur %d requêtes. Normal pour un site statique : l'anti brute-force de CyberPortal est côté client (JS) et ne protège pas un endpoint HTTP." % n,
            "En production : rate limiting serveur (fail2ban, nginx limit_req, WAF) + verrouillage progressif CÔTÉ SERVEUR.")


def bruteforce_test(login_url, timeout, insecure, attempts=12):
    """Test anti brute-force sur un endpoint de login HTTP (POST form-urlencoded email/password)."""
    print("... test anti brute-force sur %s (%d essais)" % (login_url, attempts))
    ctx = make_ctx(insecure)
    codes = []
    for i in range(attempts):
        data = urllib.parse.urlencode({"email": "admin@cyberportal.fr", "password": "wrong-%d" % i}).encode()
        req = urllib.request.Request(login_url, data=data, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                codes.append(r.status)
        except urllib.error.HTTPError as e:
            codes.append(e.code)
        except Exception:  # noqa: BLE001
            codes.append(0)
    blocked = any(c in (423, 429) for c in codes) or (len(set(codes)) > 1 and codes[-1] in (403, 429))
    add("LOAD", "Anti brute-force (endpoint de login)", "PASS" if blocked else "FAIL", "INFO" if blocked else "HIGH",
        "Codes obtenus : %s" % codes,
        "Verrouillage progressif, captcha, délai exponentiel, blocage IP côté serveur.")


# --------------------------------------------------------------------------- #
#  4. XSS réfléchie                                                           #
# --------------------------------------------------------------------------- #
XSS_PAYLOADS = [
    "<script>alert('cpxss1')</script>",
    "\"><img src=x onerror=alert('cpxss2')>",
    "'><svg onload=alert('cpxss3')>",
    "javascript:alert('cpxss4')",
]
XSS_PARAMS = ["q", "s", "search", "query", "name", "id", "page", "redirect", "next", "msg", "error", "lang"]


def xss_test(url, timeout, insecure):
    """Injecte chaque payload dans chaque paramètre GET ; une réflexion NON encodée = vulnérabilité."""
    print("... test XSS réfléchie : %d paramètres x %d payloads" % (len(XSS_PARAMS), len(XSS_PAYLOADS)))
    vulnerable, encoded, tested = [], 0, 0
    base = url.split("#")[0].split("?")[0]
    for prm in XSS_PARAMS:
        for pl in XSS_PAYLOADS:
            tested += 1
            try:
                status, _h, body, _d, _c = http_get("%s?%s=%s" % (base, prm, urllib.parse.quote(pl)), timeout, insecure)
            except Exception:  # noqa: BLE001
                continue
            if pl in body:
                vulnerable.append((prm, pl))
            elif html.escape(pl) in body or html.escape(pl, quote=False) in body:
                encoded += 1
    if vulnerable:
        add("XSS", "XSS réfléchie", "FAIL", "CRITICAL", "%d réflexion(s) NON encodée(s), ex. param « %s » avec %s" % (len(vulnerable), vulnerable[0][0], vulnerable[0][1]),
            "Encoder en sortie (HTML entities), valider en entrée, CSP stricte.")
    else:
        add("XSS", "XSS réfléchie", "PASS", "INFO", "%d requêtes : aucune réflexion non encodée (%d réflexions encodées)." % (tested, encoded))
    add("XSS", "Limite de la méthode", "INFO", "INFO",
        "Les XSS basées DOM (fragment #, localStorage) et stockées (tickets) ne sont pas visibles en HTTP seul : voir scénario manuel du README (payload dans un ticket, mode Sécurisé/Vulnérable).")


# --------------------------------------------------------------------------- #
#  5. Rapports                                                                #
# --------------------------------------------------------------------------- #
def score():
    pts, mx = 0.0, 0.0
    for f in FINDINGS:
        if f["status"] == "INFO":
            continue
        w = {"CRITICAL": 10, "HIGH": 6, "MEDIUM": 3, "LOW": 1, "INFO": 1}[f["severity"]] if f["status"] != "PASS" else 3
        mx += w
        pts += w if f["status"] == "PASS" else (w / 2 if f["status"] == "WARN" else 0)
    return int(round(100 * pts / mx)) if mx else 100


def write_txt(path, target, started):
    lines = ["=" * 78, " RAPPORT D'AUDIT — CyberPortal (audit_cyberportal.py v%s)" % VERSION, "=" * 78,
             " Cible   : %s" % target, " Date    : %s" % started.isoformat(timespec="seconds"), " Score   : %d / 100" % score(), ""]
    for f in sorted(FINDINGS, key=lambda x: (x["status"] == "PASS", -SEV_ORDER[x["severity"]])):
        lines.append("[%s] [%s] %s / %s" % (f["status"], f["severity"], f["module"], f["title"]))
        lines.append("     Constat        : %s" % f["detail"])
        if f["fix"] and f["status"] in ("FAIL", "WARN"):
            lines.append("     Recommandation : %s" % f["fix"])
        lines.append("")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def write_html(path, target, started):
    e = html.escape  # TOUT est échappé : le rapport ne peut pas être un vecteur XSS
    col = {"PASS": "#16a34a", "FAIL": "#dc2626", "WARN": "#d97706", "INFO": "#2563eb"}
    rows = "".join(
        "<tr><td>%s</td><td><b style='color:%s'>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            e(f["module"]), col[f["status"]], e(f["status"]), e(f["severity"]), e(f["title"]), e(f["detail"]), e(f["fix"]))
        for f in sorted(FINDINGS, key=lambda x: (x["status"] == "PASS", -SEV_ORDER[x["severity"]])))
    counts = {k: sum(1 for f in FINDINGS if f["status"] == k) for k in col}
    doc = """<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Audit CyberPortal</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>body{font-family:system-ui,sans-serif;background:#0b1020;color:#e2e8f0;margin:24px}h1{color:#22d3ee}
table{border-collapse:collapse;width:100%%;font-size:13px}th,td{border:1px solid #223152;padding:7px 9px;text-align:left;vertical-align:top}
th{background:#16213d}.score{font-size:46px;font-weight:800;color:#34d399}.k{display:inline-block;margin-right:18px}</style></head><body>
<h1>Rapport d'audit — CyberPortal</h1><p>Cible : <b>%s</b><br>Date : %s<br>Outil : audit_cyberportal.py v%s</p>
<div class="score">%d / 100</div><p><span class="k">✔ PASS %d</span><span class="k">✖ FAIL %d</span><span class="k">⚠ WARN %d</span><span class="k">ℹ INFO %d</span></p>
<table><thead><tr><th>Module</th><th>État</th><th>Criticité</th><th>Contrôle</th><th>Constat</th><th>Recommandation</th></tr></thead><tbody>%s</tbody></table>
</body></html>""" % (e(target), e(started.isoformat(timespec="seconds")), VERSION, score(), counts["PASS"], counts["FAIL"], counts["WARN"], counts["INFO"], rows)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


# --------------------------------------------------------------------------- #
#  Programme principal                                                        #
# --------------------------------------------------------------------------- #
def main():
    ap = argparse.ArgumentParser(description="Audit TLS / en-têtes / charge / XSS de CyberPortal (usage autorisé uniquement).")
    ap.add_argument("url", help="URL cible, ex. https://pseudo.github.io/cyberportal/")
    ap.add_argument("--i-have-permission", action="store_true", help="confirme l'autorisation de tester (requis pour LOAD et XSS)")
    ap.add_argument("--requests", type=int, default=100, help="nombre de requêtes du test de charge (défaut 100)")
    ap.add_argument("--threads", type=int, default=10, help="threads concurrents (défaut 10)")
    ap.add_argument("--timeout", type=float, default=10.0, help="timeout réseau en secondes")
    ap.add_argument("--login-url", help="endpoint de login HTTP à tester contre le brute-force (optionnel)")
    ap.add_argument("--insecure", action="store_true", help="ne pas vérifier le certificat (labo uniquement)")
    ap.add_argument("--skip-load", action="store_true"); ap.add_argument("--skip-xss", action="store_true")
    ap.add_argument("--out", default="rapport_audit_cyberportal", help="préfixe des rapports (.txt et .html)")
    a = ap.parse_args()

    if not re.match(r"^https?://", a.url):
        ap.error("l'URL doit commencer par http:// ou https://")
    if a.requests > 1000 or a.threads > 100:
        ap.error("limites de sécurité : --requests <= 1000 et --threads <= 100")
    started = dt.datetime.now()
    print("=" * 70, "\n CyberPortal audit v%s — cible : %s\n" % (VERSION, a.url), "=" * 70)

    audit_tls(a.url, a.timeout, a.insecure)
    audit_headers(a.url, a.timeout, a.insecure)
    if a.i_have_permission:
        if not a.skip_load:
            load_test(a.url, a.requests, a.threads, a.timeout, a.insecure)
            if a.login_url:
                bruteforce_test(a.login_url, a.timeout, a.insecure)
        if not a.skip_xss:
            xss_test(a.url, a.timeout, a.insecure)
    else:
        add("LOAD", "Modules actifs (charge / brute-force / XSS)", "INFO", "INFO",
            "Ignorés : ajoutez --i-have-permission pour confirmer que vous êtes autorisé à tester cette cible.")

    write_txt(a.out + ".txt", a.url, started)
    write_html(a.out + ".html", a.url, started)
    print("\nScore global : %d/100\nRapports : %s.txt  |  %s.html" % (score(), a.out, a.out))
    bad = any(f["status"] == "FAIL" and f["severity"] in ("CRITICAL", "HIGH") for f in FINDINGS)
    sys.exit(2 if bad else 0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrompu.")
        sys.exit(130)
