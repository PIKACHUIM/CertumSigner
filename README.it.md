<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy di firma cloud e client C++ per Certum SimplySign</em></p>
  <p>Proxy Cloudflare Workers; firma locale senza SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md)<br />[Deutsch](README.de.md) | [Español](README.es.md) | Italiano | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[Documentazione](https://certum.opkg.cn/it/) · [Download](https://github.com/PIKACHUIM/CertumSigner/releases) · [Distribuzione rapida](#distribuzione-rapida) · [Licenza](LICENSE)

</div>

---

CertumSigner è un proxy Cloudflare Workers e un client C++ per Certum SimplySign.

Il Worker sostituisce SimplySign Desktop in locale, accede con l'account Certum e inoltra la firma cloud

Supporta la firma di PE, JAR, APK, PDF, Office, cat, moduli kernel e pacchetti Linux.

Le credenziali possono essere un account Certum, chiavi private X.509 / OpenPGP importate o una smart card proxy.

## Distribuzione rapida

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Fai fork del repository e imposta il tuo id KV e dominio in `worker/wrangler.jsonc`.

Dopo la distribuzione apri `/admin` per creare l'account amministratore. Aggiornamento:

```bash
cd worker
npm install
npx wrangler deploy
```

Distribuzione manuale, istanze multiple e configurazione: vedi [Distribuzione](https://certum.opkg.cn/it/guide/).

## Funzionalità

- API di firma cloud: credenziali Certum, chiavi private X.509 / OpenPGP importate e smart card proxy supportano SHA-1 / 256 / 384 / 512
- Modalità firma rigorosa opzionale: si carica il file completo e il Worker ricalcola e verifica il digest prima di firmare; i file non vengono scritti in archivi persistenti.
- Scansione antivirus per certificato: disattivata / manuale / automatica, con VirusTotal e MetaDefender Cloud.
- Supporta PE / EFI / SYS, JAR, APK v2+v3, PDF, Office, `.cat`, `.ko`, `.p7s`, RPM / DEB / AppImage
- La console gestisce utenti, credenziali, chiavi e registri; quote, captcha, registrazione e recupero password sono supportati.
- Interfaccia in cinese / inglese e temi chiaro / scuro, rendering lato server senza build frontend.

## Client

Artefatti precompilati: [Releases](https://github.com/PIKACHUIM/CertumSigner/releases).

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # SHA-256 + timestamp RFC3161 predefiniti
certumsigner sign app.apk --detached      # firma separata
certumsigner verify app.exe               # verifica locale o WinVerifyTrust
```

GUI, tutte le opzioni, campi di configurazione e compilazione: vedi [Client](https://certum.opkg.cn/it/client/).

## Esempio di API

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 caratteri hex SHA-256>","algorithm":"sha256"}'
```

Upload in modalità rigorosa e codici di errore: vedi [Riferimento API](https://certum.opkg.cn/it/api/).

## Documentazione

- [Panoramica](https://certum.opkg.cn/it/guide/)
- [API e scansione antivirus](https://certum.opkg.cn/it/api/)
- [Client](https://certum.opkg.cn/it/client/)
- [Riferimento](https://certum.opkg.cn/it/reference/)

Bug e proposte: [Issues](https://github.com/PIKACHUIM/CertumSigner/issues) ; uso e distribuzione: [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions).

## Licenza

Rilasciato con [AGPL-3.0-or-later](LICENSE) (© 2026 pikachuren).

## Riconoscimenti

- [Certum SimplySign](https://www.certum.pl/) per il servizio di firma cloud
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) per runtime e framework
- [OpenSSL](https://www.openssl.org/), [libcurl](https://curl.se/libcurl/) e [GTK](https://www.gtk.org/) per il client
