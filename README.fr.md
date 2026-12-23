<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy de signature certum SimplySign et client C++</em></p>
  <p>Tourne sur Cloudflare Workers : signez localement sans SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | Français | [Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[Documentation](https://certum.opkg.cn/fr/) · [Téléchargements](https://github.com/PIKACHUIM/CertumSigner/releases) · [Déploiement rapide](#déploiement-rapide) · [Licence](LICENSE)

</div>

---

CertumSigner déplace la signature cloud de Certum SimplySign vers Cloudflare Workers, puis utilise un client C++ pour l'assemblage local et l'écriture dans les fichiers.

Le Worker se connecte à Certum par e-mail + TOTP, récupère la carte et le certificat, et expose la signature comme API HTTP protégée par une clé Bearer. Le client calcule les empreintes et assemble les signatures pour PE, JAR, APK, PDF, Office, catalogues Windows, modules noyau et paquets Linux. En plus des identifiants Certum, la console accepte l'import de clés privées X.509 / OpenPGP ou une carte à puce proxy via `certumsigner proxy`.

Documentation complète : **https://certum.opkg.cn/fr/** (déploiement, API, client, sécurité, tests).

## Déploiement rapide

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Forkez le dépôt puis cliquez sur le bouton. Remplacez l'id KV et le domaine dans `worker/wrangler.jsonc`, ouvrez `/admin` après déploiement pour créer le compte administrateur. Mises à jour :

```bash
cd worker
npm install
npx wrangler deploy
```

Déploiement manuel, instances multiples et configuration : voir [Déploiement](https://certum.opkg.cn/fr/guide/).

## Fonctionnalités

- **API de signature cloud** : identifiants cloud Certum, clés privées X.509 / OpenPGP importées, carte à puce proxy ; SHA-1 / SHA-256 / SHA-384 / SHA-512, jusqu'à 16 empreintes par appel.
- **Mode signature strict** : exige l'envoi du fichier complet pour que le Worker recalcule et vérifie les empreintes avant signature. Les fichiers restent en mémoire de la requête.
- **Analyse antivirus** : désactivée / manuelle / automatique par certificat, avec VirusTotal et MetaDefender Cloud.
- **Client multi-formats** : une commande pour PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, `.p7s` détaché, RPM / DEB / AppImage ; GUI et CLI sur Windows et Linux.
- **Console et portail** : gestion des utilisateurs, identifiants, clés et journaux ; création de clés et suivi d'usage côté utilisateur ; quotas, captcha, inscription et réinitialisation de mot de passe.
- **Interface chinois / anglais + thèmes clair / sombre**, rendu côté serveur sans build frontend.

## Client

8 artefacts Windows / Linux × x64 / arm64 × GUI / CLI sur [Releases](https://github.com/PIKACHUIM/CertumSigner/releases), construits par GitHub Actions.

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # SHA-256 + horodatage RFC3161 par défaut
certumsigner sign app.apk --detached      # signature détachée
certumsigner verify app.exe               # vérification locale ou WinVerifyTrust
```

GUI, options complètes, champs de configuration et compilation : voir [Client](https://certum.opkg.cn/fr/client/).

## Exemple d'API

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 caractères hex SHA-256>","algorithm":"sha256"}'
```

Envoi de fichier en mode strict et codes d'erreur : voir [Référence API](https://certum.opkg.cn/fr/api/).

## Documentation

- [Présentation](https://certum.opkg.cn/fr/guide/)
- [API et analyse antivirus](https://certum.opkg.cn/fr/api/)
- [Client](https://certum.opkg.cn/fr/client/)
- [Référence](https://certum.opkg.cn/fr/reference/)

Bugs et propositions : [Issues](https://github.com/PIKACHUIM/CertumSigner/issues) ; échanges d'utilisation et de déploiement : [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions).

## Licence

Publié sous [AGPL-3.0-or-later](LICENSE) (© 2026 pikachuren).

## Crédits

- [Certum SimplySign](https://www.certum.pl/) pour le service de signature cloud
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) pour l'environnement et le framework
- [OpenSSL](https://www.openssl.org/), [libcurl](https://curl.se/libcurl/) et [GTK](https://www.gtk.org/) pour le client
