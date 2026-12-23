<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy de signature certum SimplySign et client C++</em></p>
  <p>Proxy Cloudflare Workers ; signature locale sans SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | Français<br />[Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[Documentation](https://certum.opkg.cn/fr/) · [Téléchargements](https://github.com/PIKACHUIM/CertumSigner/releases) · [Déploiement rapide](#déploiement-rapide) · [Licence](LICENSE)

</div>

---

CertumSigner est un proxy Cloudflare Workers et un client C++ pour Certum SimplySign.

Le Worker remplace SimplySign Desktop en local, se connecte au compte Certum et relaie la signature cloud

Prise en charge de la signature PE, JAR, APK, PDF, Office, cat, modules noyau et paquets Linux.

Les identifiants peuvent être un compte Certum, des clés privées X.509 / OpenPGP importées ou une carte à puce proxy.

## Déploiement rapide

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Forkez le dépôt, puis indiquez votre id KV et votre domaine dans `worker/wrangler.jsonc`.

Après le déploiement, ouvrez `/admin` pour créer le compte administrateur. Mise à jour :

```bash
cd worker
npm install
npx wrangler deploy
```

Déploiement manuel, instances multiples et configuration : voir [Déploiement](https://certum.opkg.cn/fr/guide/).

## Fonctionnalités

- API de signature cloud : identifiants cloud Certum, clés privées X.509 / OpenPGP importées et carte à puce proxy prennent en charge SHA-1 / 256 / 384 / 512
- Mode signature strict optionnel : envoi du fichier complet, le Worker recalcule et vérifie l'empreinte avant signature ; les fichiers ne sont pas écrits en stockage persistant.
- Analyse antivirus par certificat : désactivée / manuelle / automatique, avec VirusTotal et MetaDefender Cloud.
- Prise en charge de PE / EFI / SYS, JAR, APK v2+v3, PDF, Office, `.cat`, `.ko`, `.p7s`, RPM / DEB / AppImage
- La console gère utilisateurs, identifiants, clés et journaux ; quotas, captcha, inscription et réinitialisation du mot de passe disponibles.
- Interface en chinois / anglais et thèmes clair / sombre, rendu côté serveur sans build frontend.

## Client

Artefacts précompilés : [Releases](https://github.com/PIKACHUIM/CertumSigner/releases).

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
