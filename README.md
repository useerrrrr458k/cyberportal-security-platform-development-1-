# 🛡️ CyberPortal — Chef-d'œuvre Bac Pro CIEL (Terminale)

Plateforme d'entreprise **100 % statique** (HTML5 / CSS3 / JavaScript ES6+ vanilla) : portail client, tickets d'incident signés, coffre-fort chiffré, boîte à outils réseau/cyber et **SOC** (SIEM + SOAR). Déployable sur **GitHub Pages** sans backend.

> ⚠️ **Honnêteté technique (à dire au jury)** : tout le code de sécurité s'exécute dans le navigateur. Quelqu'un qui contrôle son navigateur (DevTools) peut le contourner. CyberPortal est une **maquette pédagogique** : en production, chaque contrôle serait rejoué **côté serveur** (voir question n°1 du jury).

---

## 1. Arborescence du dépôt

```
cyberportal/
├── index.html               # SPA : Connexion, Inscription, Client, Outils, SOC, Admin + CSP <meta> stricte
├── css/style.css            # Thème Cyber Dark/Light, console SIEM, jauges, modales, responsive
├── js/crypto-security.js    # PBKDF2, AES-GCM, ECDSA/HMAC, Shannon, Magic Bytes, TOTP, sanitisation, chaînage logs
├── js/network-tools.js      # CIDR/VLSM, en-têtes HTTP/TLS, force de mot de passe, Base64/Hex/URL, hash live
├── js/app.js                # RBAC, sessions, tickets, coffre-fort, SIEM/SOAR, graphiques Canvas, pare-feu, RGPD/NIS2
├── audit_cyberportal.py     # Audit Kali : TLS, en-têtes, charge/anti-brute-force, XSS réfléchie, rapport .txt/.html
└── README.md
```

Les scripts sont **classiques** (pas de `type="module"`) : l'application fonctionne aussi en double-cliquant sur `index.html` (`file://`), où les modules ES sont bloqués par CORS.

---

## 2. Architecture

```mermaid
flowchart LR
  subgraph Navigateur
    UI[index.html + style.css] --> APP[app.js : orchestration]
    APP --> SEC[crypto-security.js]
    APP --> NET[network-tools.js]
    SEC -->|WebCrypto| SUB[(crypto.subtle)]
    SEC -.repli JS pur.-> JS[SHA-256 / HMAC / PBKDF2 / SHA-1]
    APP --> LS[(localStorage cp_*)]
    APP --> SS[(sessionStorage : IP simulée)]
  end
  GH[GitHub Pages HTTPS Let's Encrypt] --> UI
  KALI[audit_cyberportal.py] -->|TLS, HEAD/GET, XSS| GH
```

### Parcours d'authentification

```mermaid
sequenceDiagram
  participant U as Utilisateur
  participant F as Formulaire (CSRF + captcha)
  participant A as app.js
  participant S as SIEM (logs chaînés)
  U->>F: email + mot de passe + captcha
  F->>A: jeton CSRF valide ? délai ≥ 800 ms ? captcha OK ?
  A->>A: Pare-feu ACL → liste noire → verrou de compte
  A->>A: PBKDF2(sel 16 o, 100 000 it., SHA-256) en temps constant
  A-->>S: LOGIN_FAIL / ACCOUNT_LOCK / IP_BAN (T1110)
  A->>U: étape 2FA : code TOTP RFC 6238
  A->>A: jeton de session signé HMAC-SHA256 + clé AES dérivée du mot de passe
  A-->>S: LOGIN_SUCCESS (T1078)
```

### Modèle de menace (STRIDE simplifié)

| Menace | Contre-mesure CyberPortal | Fichier |
|---|---|---|
| **S**poofing (usurpation) | PBKDF2 + TOTP + jeton HMAC | `crypto-security.js`, `app.js` |
| **T**ampering (altération) | Signature ECDSA des tickets, chaînage SHA-256 des logs, GCM, HMAC des rôles | `crypto-security.js` |
| **R**epudiation | Journal SIEM chaîné + signature des tickets | `app.js` |
| **I**nformation disclosure | AES-GCM 256, CSP, sanitisation, pas de secret en clair dans le DOM | `app.js` |
| **D**enial of service | Anti-bot (captcha + délai), verrouillage progressif, pare-feu | `app.js` |
| **E**levation of privilege | RBAC vérifié à chaque navigation + à chaque action, `ACCESS_DENIED` journalisé | `app.js` |

---

## 3. Architecture des données (localStorage)

Toutes les clés commencent par `cp_` (le *Factory Reset* purge exactement ce préfixe). Si `localStorage` est inaccessible (navigation privée stricte), l'application bascule sur une **mémoire volatile** sans planter.

```jsonc
// cp_users : tableau
{ "id": "u_client", "email": "client@cyberportal.fr", "name": "Camille Client", "role": "USER",
  "pwd": { "algo": "PBKDF2-SHA256", "iter": 100000, "salt": "<32 hex = 16 octets>", "hash": "<64 hex>" },
  "totpSecret": "JBSWY3DPEHPK3PXP…",        // Base32, 160 bits
  "vaultSalt": "<32 hex>",                  // sel DISTINCT pour dériver la clé AES du coffre
  "consent": { "rgpd": true, "ts": "2026-…Z", "version": "1.0" },
  "failed": 0, "lockUntil": 0, "status": "active",
  "rsig": "<HMAC-SHA256 de id|email|role>" } // détecte une élévation de rôle par édition du stockage

// cp_tickets : tableau
{ "id": "TCK-0001", "title": "…", "desc": "…", "severity": "Haute", "category": "Phishing",
  "owner": "client@cyberportal.fr", "ownerId": "u_client", "status": "Ouvert", "created": "ISO-8601",
  "sig": { "alg": "ECDSA-P256-SHA256", "sig": "<base64>" } }   // signe [id,title,desc,severity,category,owner,created]

// cp_vault : métadonnées ; cp_vf_<id> : contenu chiffré
{ "id": "f_ab12…", "ownerId": "u_client", "name": "rapport.pdf", "size": 1234, "type": "PDF",
  "sha256": "<empreinte du CLAIR>", "alg": "AES-256-GCM", "quarantined": false, "suspicious": false }
{ "alg": "AES-256-GCM", "iv": "<12 octets b64>", "data": "<chiffré + tag GCM b64>" }

// cp_logs : journal SIEM chaîné
{ "id": 42, "ts": "2026-03-01T10:15:30.123Z", "ip": "203.0.113.57", "ua": "Mozilla/5.0…",
  "event": "LOGIN_FAIL", "technique": "T1110", "severity": "LOW", "user": "client@cyberportal.fr",
  "msg": "Échec d'authentification (3/5)",
  "prev": "<hash de l'entrée 41>", "hash": "SHA-256(JSON[id,ts,ip,ua,event,technique,severity,user,msg,prev])" }
// cp_logs_meta : { basePrev, baseId, head, total, sig }  → ancre HMAC contre la troncature de queue
// cp_settings  : { mode:{xss,bruteforce,magicbytes,twofa}, soar:{…}, firewall:{policy,rules[]}, blacklist[], ipFails{}, revoked[] }
// cp_keys      : { hmac:"<32 octets hex>", ecdsa:{ priv:JWK, pub:JWK } }
```

> Limite assumée : `cp_keys` est dans le même stockage que les données. Un attaquant qui lit TOUT le `localStorage` peut recalculer une chaîne complète valide. En production, l'ancre (`head`) serait envoyée à un service distant (WORM, horodatage qualifié) et la clé de signature resterait dans un HSM/KMS.

---

## 4. Les fonctionnalités et où les trouver

| # | Fonctionnalité | Où |
|---|---|---|
| 1 | PBKDF2 : sel 16 o (`getRandomValues`) + 100 000 itérations SHA-256 | `hashPassword()` |
| 2 | 2FA TOTP RFC 6238 (Base32, 30 s, barre de progression) | `totp()`, vue Connexion / Tableau de bord |
| 3 | Politique ANSSI + entropie en bits + dictionnaire de mots de passe compromis | `validatePassword()`, vue Inscription |
| 4 | Captcha mathématique + délai humain < 800 ms (bot) | `onLoginSubmit()` |
| 5 | Anti brute-force : 15 min après 5 échecs, compte à rebours, IP en liste noire | `attemptLogin()` |
| 6 | RBAC USER/ADMIN, jeton HMAC, verrouillage d'écran 10 min (chrono visible) | `navigate()`, `makeToken()`, `tick()` |
| 7 | Coffre-fort AES-GCM 256 + empreinte SHA-256 | vue Coffre-fort |
| 8 | Magic Bytes + entropie de Shannon + détection de code actif (polyglottes) | `inspectFile()` |
| 9 | Signature ECDSA P-256 / HMAC des tickets | `ticketCanon()`, bouton « Vérifier » |
| 10 | Anti-XSS (encodage entrée + sanitisation sortie + CSP) et anti-CSRF (jeton par formulaire) | `sanitizeHTML()`, `checkCsrf()` |
| 11 | SIEM : ISO-8601, IP, User-Agent, MITRE ATT&CK, 5 niveaux | `logEvent()`, `EVENTS` |
| 12 | Chaînage SHA-256 + « Auditer l'intégrité de la chaîne » | `verifyChain()`, `auditChain()` |
| 13 | Mini-SOAR : blocage IP, révocation de session, alerte sonore/visuelle, quarantaine | `soarEvaluate()` |
| 14 | Tableau de bord SOC Canvas (jauge, anneau, barres) + export CSV (anti CSV-injection) / JSON | vue SOC |
| 15 | Alerte de downgrade HTTPS | `checkTransport()` |
| 16 | Calculateur IPv4/CIDR + VLSM + binaire coloré | `calcCidr()` |
| 17 | Base64/Hex/URL, décodage en cascade, SHA-256/SHA-1 en direct, en-têtes HTTP/TLS | `network-tools.js` |
| 18 | Simulateur de pare-feu ACL (1ʳᵉ règle gagnante, garde-fou anti auto-blocage) | vue Admin |
| 19 | Mode Sécurisé / Vulnérable + bandeau rouge clignotant | vue Admin |
| 20 | RGPD (registre, consentement, export, droit à l'oubli) + auto-évaluation NIS2 | vue Conformité |
| 21 *(bonus)* | **Repli crypto** : SHA-256/HMAC/PBKDF2 en JS pur si `crypto.subtle` est absent (`file://`, HTTP) | `crypto-security.js` §1 |
| 22 *(bonus)* | CSP stricte + chaque violation CSP est envoyée au SIEM (T1059.007) ; auto-tests crypto (vecteurs officiels) | `index.html`, `selfTest()` |

---

## 5. Démarrage rapide

1. Ouvrir `index.html` (ou l'URL GitHub Pages). Un écran « Initialisation cryptographique » crée **automatiquement et de façon asynchrone** les comptes :

| Rôle | E-mail | Mot de passe |
|---|---|---|
| ADMIN | `admin@cyberportal.fr` | `Admin@CIEL2026!` |
| USER | `client@cyberportal.fr` | `Client@CIEL2026!` |

2. Encart **« Accès Rapide Jury »** : bouton *Remplir ADMIN/CLIENT* (e-mail + mot de passe + captcha résolu) puis *Se connecter*. Le **code 2FA courant** s'affiche en direct dans l'encart ; à l'étape 2FA, le bouton *Coller le code 2FA* le saisit pour vous.
3. Filets de sécurité de la démo : *Purger verrous & bans*, *Réparer comptes démo*, *Nouvelle IP simulée*, et (Admin) *Factory Reset*.
4. L'encart jury affiche des mots de passe : **à retirer en production** (supprimer `<aside id="juryBox">`).

---

## 6. Déploiement sur GitHub Pages (pas à pas)

```bash
# 1) Dans le dossier du projet
cd cyberportal
git init
git branch -M main
git add .
git commit -m "CyberPortal v1.0 - chef-d'oeuvre Bac Pro CIEL"

# 2) Créer un dépôt VIDE sur github.com (nom : cyberportal), sans README/.gitignore
git remote add origin https://github.com/<votre-pseudo>/cyberportal.git
git push -u origin main
```

3. GitHub → dépôt → **Settings → Pages**.
4. *Build and deployment* → **Source : Deploy from a branch** → Branch **`main`**, dossier **`/ (root)`** → **Save**.
5. Attendre 1 à 2 minutes (onglet **Actions** : « pages build and deployment » en vert). L'URL est :
   `https://<votre-pseudo>.github.io/cyberportal/`
6. **Vérifier HTTPS / certificat Let's Encrypt** :
   - Dans **Settings → Pages**, cocher **Enforce HTTPS** (il peut être grisé quelques minutes le temps de l'émission du certificat ACME).
   - Dans le navigateur : cliquer sur le **cadenas → Connexion sécurisée → Certificat** : émetteur **Let's Encrypt** (ou autre AC publique), validité ≈ 90 jours, renouvelé automatiquement par GitHub.
   - En ligne de commande :
     ```bash
     openssl s_client -connect <pseudo>.github.io:443 -servername <pseudo>.github.io </dev/null 2>/dev/null \
       | openssl x509 -noout -issuer -subject -dates
     curl -sI http://<pseudo>.github.io/cyberportal/ | head -3     # doit répondre 301 vers https://
     ```
   - Le chip de l'en-tête doit afficher **🔒 HTTPS** et **🔐 WebCrypto natif**.
7. Mise à jour : `git add . && git commit -m "..." && git push` → redéploiement automatique.

> Limite GitHub Pages : **pas d'en-têtes HTTP personnalisés** (HSTS est géré par GitHub mais pas X-Frame-Options, etc.). C'est pourquoi la CSP est dans une balise `<meta>` (sans `frame-ancestors`). L'audit Kali le signalera : c'est un constat à commenter, avec la remédiation « passer par un proxy/CDN type Cloudflare ».

---

## 7. Script d'audit Kali (`audit_cyberportal.py`)

Python 3 standard uniquement (aucun `pip install`).

```bash
chmod +x audit_cyberportal.py

# Audit passif (TLS + en-têtes) — toujours autorisé sur votre propre site
python3 audit_cyberportal.py https://<pseudo>.github.io/cyberportal/

# Audit complet (charge + brute-force + XSS réfléchie) — exige l'option de confirmation
python3 audit_cyberportal.py https://<pseudo>.github.io/cyberportal/ \
        --i-have-permission --requests 100 --threads 10 --out rapport_cyberportal

# Endpoint de login HTTP (si vous ajoutez un backend) : test anti brute-force
python3 audit_cyberportal.py https://cible/ --i-have-permission --login-url https://cible/api/login
```

Sorties : `rapport_cyberportal.txt` et `rapport_cyberportal.html` (tout est échappé), score /100, code de retour `2` si défaut HIGH/CRITICAL. Options : `--insecure` (labo), `--skip-load`, `--skip-xss`, `--timeout`.

**Résultats attendus sur GitHub Pages** (à commenter à l'oral) : TLS 1.2/1.3 ✔, TLS 1.0/1.1 refusés ✔, redirection HTTP→HTTPS ✔, CSP présente via `<meta>` ✔, **X-Frame-Options / Referrer-Policy / Permissions-Policy absents** ✖ (limite de l'hébergeur), **aucun 429** ⚠ (site statique : l'anti brute-force est client, donc contournable — d'où l'importance du serveur), **XSS réfléchie : aucune** ✔ (aucun paramètre GET n'est réfléchi).

⚠️ Ne testez que vos propres systèmes. Restez raisonnable en volume sur l'infrastructure de GitHub.

---

## 8. Scénario de soutenance — Attaque / Défense en direct (≈ 10 min)

Préparer : ouvrir **deux onglets** (A : attaquant/utilisateur, B : admin SOC). Se connecter en **ADMIN** dans B, page **SOC** visible. Si besoin : *Admin → Factory Reset* (taper `RESET`) pour repartir propre.

### Démo 1 — XSS stocké dans un ticket (≈ 2 min) · T1059.007
1. Onglet A : connexion **CLIENT** → *Tickets* → déplier « Charges XSS de test » → **`<img onerror>`** → *Créer et signer*.
2. **Mode sécurisé** : toast « Charge XSS neutralisée » ; le ticket affiche le code **comme texte inerte**. SOC : événement `XSS_ATTEMPT` **HIGH** (`T1059.007`).
3. Onglet B (*Admin*) : désactiver **Anti-XSS** → bandeau rouge clignotant. Onglet A : recréer le ticket : HTML injecté tel quel → fenêtre « XSS exécuté (simulation) » + SOC : `XSS_EXECUTED` **CRITICAL**, alerte sonore/visuelle, puis `CSP_VIOLATION` (le navigateur a **réellement bloqué** le gestionnaire inline grâce à la CSP).
4. Message clé : *« Encodage en entrée + sanitisation en sortie + CSP = défense en profondeur. Même quand je coupe les deux premières, la 3ᵉ tient. »* Réactiver la défense.

### Démo 2 — Brute-force sur le login (≈ 2 min) · T1110
1. Déconnexion. Sur l'écran de connexion : bouton **⚔️ Simuler brute-force** (ou 5 mauvais mots de passe à la main en résolvant le captcha).
2. Résultat : essais 1 à 4 « refusé (reste N) », **5ᵉ : COMPTE VERROUILLÉ + IP BANNIE**, **compte à rebours 15:00** en direct. SOC : `LOGIN_FAIL`×5 → `ACCOUNT_LOCK` HIGH → `IP_BAN` CRITICAL ; la tentative suivante donne `LOGIN_BLOCKED_IP`.
3. Contre-preuve : Admin → désactiver **Anti brute-force** → relancer la simulation : « aucun blocage ». Remettre la défense, puis *Purger verrous & bans*.

### Démo 3 — Faux PDF avec en-tête `.exe` (≈ 2 min) · T1204.002 / T1486
1. CLIENT → *Coffre-fort* → **☠ faux PDF (en-tête .exe)** : `facture_2026.pdf` dont l'en-tête est `4D 5A` (MZ). Rapport : « extension .pdf mais contenu = Exécutable Windows » → **BLOQUÉ**, rien n'est stocké.
2. Idem **PHP renommé .png** (`3C 3F 70 68 70` = `<?php`) et **« ransomware »** (entropie ≈ 8,00 bits/octet > 6,5 → `FILE_HIGH_ENTROPY`, T1486).
3. **PDF valide** → chiffré AES-GCM, empreinte SHA-256 affichée, téléchargement avec **vérification d'intégrité**.
4. Bonus : Admin → désactiver **Magic Bytes** → refaire le faux PDF : accepté **mais mis en quarantaine par le SOAR** (`SOAR_QUARANTINE`).

### Démo 4 — Altération d'un log détectée par le chaînage SHA-256 (≈ 2 min) · T1070
1. SOC → **🔗 Auditer l'intégrité de la chaîne** → ✔ *Chaîne intègre*.
2. Attaquant : console du navigateur (F12) :
   ```js
   let l = JSON.parse(localStorage.cp_logs); l[3].msg = "Rien à signaler"; localStorage.cp_logs = JSON.stringify(l);
   ```
   (ou bouton **🧪 Altérer un log (démo attaquant)**).
3. Rejouer l'audit → ✖ **INTÉGRITÉ COMPROMISE — rupture à l'entrée n° 4 : empreinte SHA-256 invalide**. Un `LOG_TAMPER` CRITICAL est consigné.
4. Explication : chaque entrée contient `SHA-256(contenu + hash précédent)` ; modifier une entrée casse tous les maillons suivants. Variante : supprimer une ligne → « rupture de séquence ». Même principe : modifier un ticket (`localStorage.cp_tickets`) → badge **✖ ALTÉRÉ** (signature ECDSA invalide).

### Démo 5 — Calcul réseau CIDR (≈ 1 min)
*Outils → Calculateur* : `192.168.10.45/26` → masque `255.255.255.192`, réseau `192.168.10.0`, broadcast `192.168.10.63`, hôtes `.1 → .62`, **62 machines**, binaire coloré réseau/hôte. Montrer ensuite le **découpage en /28** (4 sous-réseaux de 14 hôtes).

### Bonus « effet waouh »
- **SOAR** : Admin → **💥 Simuler une rafale d'attaque externe** : 5 événements HIGH depuis `198.51.100.66` → IP en liste noire automatiquement, flash rouge + bip.
- **Pare-feu** : ajouter `DENY 203.0.113.0/24` → refusé avec le message « vous bloqueriez votre propre accès » (garde-fou) ; tester un paquet avec *Tester un paquet*.
- **Élévation de privilèges** : connecté en CLIENT, taper `#/soc` dans l'URL → accès refusé + `ACCESS_DENIED` (T1548).
- **Downgrade** : en HTTP hors localhost, bandeau + `HTTPS_DOWNGRADE` CRITICAL (T1557).
- **Tests officiels** : Admin → *Auto-tests cryptographiques* (vecteurs FIPS/RFC 4226/6238).

---

## 9. Dossier technique — plan structuré (≈ 20 pages) aligné sur le référentiel CIEL

> ⚠️ Les libellés ci-dessous suivent les ressources éduscol du Bac Pro CIEL (C01 Communiquer, C02 Organiser une intervention, C03 Participer à un projet, C04 Analyser, C05 Concevoir, C06 Valider la conformité, C07 Maquettes/prototypes *(option B)*, C08 Coder, C09 Installer, C10 Exploiter un réseau, C11 Maintenir). Les sources officielles divergent légèrement selon l'année et l'option : **vérifiez la numérotation dans le référentiel remis par votre lycée** avant de rédiger vos tableaux de compétences.

| Pages | Partie | Contenu | Compétences |
|---|---|---|---|
| 1 | Page de garde, sommaire | Titre, nom, session, lycée, logo | C01 |
| 2 | Introduction & contexte | Entreprise fictive, enjeux (NIS2, RGPD), problématique : *« comment fournir un portail sécurisé 100 % statique ? »* | C01, C03 |
| 3 | Cahier des charges | Besoins fonctionnels/non fonctionnels, contraintes (GitHub Pages), acteurs USER/ADMIN, cas d'usage | C04, C05 |
| 4 | Gestion de projet | Planning (Gantt), répartition, outils (Git, GitHub Projects), gestion des risques | C03, C02 |
| 5–6 | Analyse des risques | Actifs, menaces (STRIDE), vulnérabilités, matrice gravité × probabilité, mapping MITRE ATT&CK | C04 |
| 7–8 | Conception | Architecture (schémas du §2), modèle de données JSON (§3), choix cryptographiques justifiés | C05 |
| 9–10 | Réalisation — IAM | PBKDF2, TOTP, RBAC, sessions, anti brute-force (extraits commentés) | C08 |
| 11 | Réalisation — Cryptographie | AES-GCM, ECDSA, Magic Bytes, entropie, chaînage des logs | C08 |
| 12 | Réalisation — SOC | SIEM, SOAR, tableau de bord Canvas, MITRE | C08, C10 |
| 13 | Réalisation — Réseau | Calculateur CIDR, pare-feu ACL, analyseur d'en-têtes, TLS | C10, C09 |
| 14 | Déploiement | GitHub Pages, HTTPS, certificat Let's Encrypt, procédure de mise à jour | C09, C11 |
| 15–16 | Tests & validation | Plan de test, captures des 5 démos, auto-tests crypto, rapport `audit_cyberportal.py` (+ analyse des écarts) | C06 |
| 17 | Conformité | Registre RGPD, tableau NIS2, limites assumées | C06, C04 |
| 18 | Maintenance & exploitation | Factory Reset, supervision par le SOC, rotation des logs, gestion des évolutions | C11, C10 |
| 19 | Bilan & perspectives | Backend (Node/PHP + SQL), Argon2id, WebAuthn/FIDO2, ancrage externe des logs, WAF | C01, C03 |
| 20 | Annexes | Glossaire, bibliographie (ANSSI, OWASP ASVS, RFC 6238, NIST SP 800-63B), contenus du dépôt, version anglaise du résumé (*abstract*) | C01 (français/anglais) |

---

## 10. 8 questions pièges du jury — réponses techniques

**1. « Votre sécurité est côté client : en quoi est-ce réellement sécurisé ? »**
Honnêtement : **pas contre un attaquant qui contrôle son navigateur**. Le client n'est jamais digne de confiance : l'utilisateur peut modifier le JS, le `localStorage`, rejouer des requêtes. Les contrôles *côté client* améliorent l'ergonomie et démontrent les mécanismes ; seuls les contrôles *côté serveur* font autorité (authentification, autorisation, rate-limiting, validation, journalisation). Ici, ce qui est réellement protégé : la **confidentialité des fichiers** (AES-GCM, clé dérivée du mot de passe, jamais stockée), la **détection d'altération** (signatures, chaînage). En production : API + base SQL, mêmes contrôles rejoués côté serveur, secrets dans un KMS.

**2. « Sel ou poivre ? »**
Le **sel** est aléatoire, **unique par utilisateur**, stocké **à côté** du hash : il empêche les rainbow tables et masque les mots de passe identiques (ici 16 octets via `getRandomValues`). Le **poivre** est un secret **global**, **non stocké en base** (variable d'environnement / HSM) ajouté au calcul (ex. HMAC du hash) : si la base fuit seule, l'attaquant ne peut pas casser les hashes hors-ligne. Ils sont complémentaires ; un poivre n'a aucun sens dans une appli 100 % publique car le code est lisible.

**3. « Chiffrement symétrique vs asymétrique : que faites-vous ici ? »**
**Symétrique** (une même clé) : AES-256-GCM pour les fichiers — rapide, adapté aux gros volumes, GCM fournit aussi l'**authenticité** (tag). **Asymétrique** (paire publique/privée) : ECDSA P-256 pour la **signature** des tickets (non-répudiation : seul le détenteur de la clé privée signe, tout le monde vérifie avec la publique). L'asymétrique est lent et sert aux signatures/échanges de clés ; on le combine avec le symétrique (TLS fait exactement cela : ECDHE pour négocier, AES-GCM pour chiffrer). Nuance honnête : la clé privée est ici dans le navigateur, donc la « non-répudiation » est pédagogique.

**4. « Qu'est-ce qu'un SIEM ? Un SOAR ? Quelle différence ? »**
Le **SIEM** (*Security Information and Event Management*) **collecte, normalise, corrèle et visualise** les événements de sécurité (logs, horodatage, IP, criticité, techniques MITRE) pour **détecter** : c'est mon journal chaîné + tableau de bord. Le **SOAR** (*Orchestration, Automation and Response*) **déclenche des réponses automatisées** via des *playbooks* quand une règle est satisfaite : ici, ≥ 5 événements HIGH/CRITICAL depuis la même IP en 5 min ⇒ liste noire + révocation de session + quarantaine + alerte. SIEM = *voir et alerter*, SOAR = *agir*.

**5. « Authentification vs autorisation ? »**
**Authentification** = *prouver qui on est* (facteurs : ce que je sais — mot de passe ; ce que je possède — code TOTP ; ce que je suis — biométrie). **Autorisation** = *ce que j'ai le droit de faire* une fois identifié (RBAC : USER ne voit que ses tickets/fichiers, ADMIN accède au SOC). Un utilisateur authentifié peut être non autorisé (démo : un CLIENT qui tape `#/soc` → `ACCESS_DENIED`, T1548). Erreur classique : n'authentifier qu'à l'entrée et oublier de vérifier l'autorisation à chaque action (IDOR/OWASP A01).

**6. « Pourquoi PBKDF2 avec 100 000 itérations, pas un simple SHA-256 ? Et Argon2 ? »**
SHA-256 est conçu pour être **rapide** (≈ 10¹⁰ essais/s sur GPU) : mauvais pour les mots de passe. Le **hachage lent** (itérations) multiplie le coût de chaque essai (≈ 10⁵ essais/s, voir l'outil « Force & entropie »). 100 000 est la consigne du cahier des charges ; la recommandation OWASP actuelle pour PBKDF2-HMAC-SHA256 est **plus élevée (≈ 600 000)**, et **Argon2id** (résistant GPU, *memory-hard*) est préférable mais absent de WebCrypto. Le paramètre `iter` est stocké dans chaque enregistrement ⇒ migration possible sans casser les comptes existants.

**7. « La CSP est dans une balise `<meta>` : suffit-elle ? XSS réfléchie, stockée, DOM ? »**
La `<meta>` CSP fonctionne mais est **limitée** (pas de `frame-ancestors`, `report-uri`, `sandbox`) ; l'en-tête HTTP est préférable (impossible sur GitHub Pages). **Réfléchie** : la charge est dans la requête et renvoyée immédiatement ; **stockée** : persistée (ticket) et servie à tous ; **DOM** : exécutée par le JS client sans passer par le serveur. Parades : **encodage en sortie selon le contexte** (principal), validation en entrée (secondaire), `textContent` plutôt que `innerHTML`, CSP sans `unsafe-inline` pour les scripts. L'encodage en entrée seul est une erreur (le contexte de sortie n'est pas connu à l'entrée) : c'est pourquoi ici la **sortie est re-sanitisée** (liste blanche de balises, zéro attribut).

**8. « Si j'ai accès au `localStorage`, je peux réécrire tous les logs : à quoi sert le chaînage ? »**
Le chaînage prouve l'**intégrité relative** : toute modification *partielle* est détectée (hash de l'entrée + lien `prev`), de même que suppression/insertion (rupture de séquence) et troncature de queue (ancre signée HMAC). Mais un attaquant qui lit **toute** la base **et** la clé HMAC peut recalculer une chaîne entière valide. La vraie parade : **ancrer le hash de tête hors de portée de l'attaquant** (serveur de logs distant en écriture seule, syslog/rsyslog TLS, WORM, horodatage qualifié eIDAS) et conserver la clé dans un HSM. Le chaînage rend l'altération *détectable*, pas *impossible*.

---

## 11. Limites connues & pistes d'amélioration

- Backend réel (API REST + SQL, sessions serveur, rate-limit serveur) ; Argon2id ; WebAuthn / clés FIDO2.
- TOTP : ajouter la protection contre le rejeu d'un même code (désactivée pour fluidifier la démo).
- Captcha et délai humain sont contournables côté client (pédagogique) ; utiliser hCaptcha/Turnstile avec vérification serveur.
- Tailwind (CDN) est la seule ressource externe : ajouter SRI ou l'héberger localement.
- Quota `localStorage` ≈ 5 Mo : fichiers limités à 1,5 Mo ; IndexedDB serait plus adapté.
- *Droit à l'oubli* : les journaux de sécurité sont conservés (intérêt légitime, art. 6-1-f) ; à justifier dans la politique de conservation.
- Les comptes de démonstration sont **recréés au chargement** s'ils sont effacés (garantie « zéro bug » de la soutenance).

## 12. Dépannage

| Symptôme | Solution |
|---|---|
| Écran « Erreur d'initialisation » | Bouton *Purger le stockage local et recharger*. |
| Connexion impossible après la démo brute-force | *Purger verrous & bans* ou *Nouvelle IP simulée* ; ou *Réparer comptes démo*. |
| Chip « Repli JS » | `crypto.subtle` indisponible (HTTP ou `file://` selon navigateur) : tout fonctionne en JS pur (PBKDF2 un peu plus lent ≈ 1 s) ; AES-GCM est remplacé par SHA-256-CTR + HMAC (affiché dans la colonne « Chiffrement »). |
| Tailwind ne charge pas (hors-ligne) | Sans impact : l'interface repose sur `style.css`. |
| Pas de son d'alerte | Le navigateur exige un clic préalable ; utiliser le bouton 🔔 ; vérifier que 🔕 n'est pas actif. |

---
*Projet pédagogique — Bac Pro CIEL. Références : ANSSI (guide de sécurité des mots de passe), OWASP ASVS / Cheat Sheets, RFC 4226 / 6238 (HOTP/TOTP), NIST SP 800-63B / 800-132 (PBKDF2), MITRE ATT&CK, directive NIS2 (UE 2022/2555), RGPD (UE 2016/679).*
#   c y b e r p o r t a l - s e c u r i t y - p l a t f o r m - d e v e l o p m e n t - 1 -  
 #   c y b e r p o r t a l - s e c u r i t y - p l a t f o r m - d e v e l o p m e n t - 1 -  
 #   c y b e r p o r t a l - s e c u r i t y - p l a t f o r m - d e v e l o p m e n t - 1 -  
 #   c y b e r p o r t a l - s e c u r i t y - p l a t f o r m - d e v e l o p m e n t - 1 -  
 #   c y b e r p o r t a l - s e c u r i t y - p l a t f o r m - d e v e l o p m e n t - 1 -  
 