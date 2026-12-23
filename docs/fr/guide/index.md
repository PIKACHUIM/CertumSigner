# Présentation et déploiement

Certum SimplySign ne fournit que « signer une empreinte RSA ». En pratique, cela implique signtool sur une machine Windows avec SimplySign Desktop et une saisie manuelle du mot de passe à usage unique.

CertumSigner déplace toute la chaîne vers Cloudflare Workers : le Worker se connecte à Certum avec e-mail + TOTP, récupère la carte et le certificat, puis expose la signature via une API HTTP protégée par une clé Bearer. Le client C++ calcule les empreintes, assemble et écrit les signatures pour chaque format. Depuis la version 2.0, la console permet aussi d'importer des clés privées X.509 / OpenPGP ou d'utiliser une carte à puce proxy via `certumsigner proxy`.

## Architecture

```
Cloudflare Worker (Hono + KV) ──► signature cloud Certum
    │  connexion e-mail + TOTP, carte / certificat, POST empreinte → signature RSA
    ▼
Client C++ (Windows Win32 / Linux GTK3 + CLI)
    calcul de l'empreinte → demande de signature → assemblage → écriture du fichier
```

## Déploiement rapide

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Forkez le dépôt avant de cliquer sur le bouton. Dans `worker/wrangler.jsonc`, remplacez l'id du namespace KV et la route du domaine personnalisé. Après le déploiement, ouvrez `/admin` pour créer le compte administrateur. Mises à jour :

```bash
cd worker
npm install
npx wrangler deploy
```

Le développement local et les instances multiples sont décrits dans [Déploiement et configuration](/guide/deploy).

## Fonctionnalités

- Quatre types d'identifiants : cloud Certum (e-mail + graine TOTP + SHA-1 du certificat), clé privée X.509, clé privée RSA OpenPGP et carte à puce proxy.
- Formats : PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, détaché `.p7s`, RPM / DEB / AppImage.
- Algorithmes : SHA-1 / SHA-256 / SHA-384 / SHA-512, jusqu'à 16 empreintes par appel.
- Analyse antivirus optionnelle par certificat et mode signature strict via `POST /v1/sign/file`.
- Console d'administration, portail utilisateur, quotas, captcha, inscription et réinitialisation du mot de passe (Resend).

## Sécurité et limites

- Les clés API sont stockées sous forme de hachage SHA-256 uniquement ; le nouveau client génère le secret localement.
- Les graines OTP restent dans les enregistrements KV et ne sont jamais envoyées aux clients.
- Les mots de passe utilisent PBKDF2-HMAC-SHA256 (10 000 itérations) ; les sessions sont révocables dans KV.
- Les cartes Certum EV refusent les empreintes SHA-1 (`digest_algorithm_unsupported`).
- Les statistiques reposent sur des lectures-modifications KV et peuvent perdre des compteurs en forte concurrence.
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage utilisent uniquement SHA-256 ; les signatures APK et Office ne contiennent pas d'horodatage RFC3161.
- L'API publique VirusTotal ajoute les fichiers à un corpus public et n'est pas autorisée pour un usage commercial.
