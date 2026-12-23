<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy di firma cloud e client C++ per Certum SimplySign</em></p>
  <p>Funziona su Cloudflare Workers: firmi in locale senza SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | Italiano | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[Documentazione](https://certum.opkg.cn/it/) · [Download](https://github.com/PIKACHUIM/CertumSigner/releases) · [Distribuzione rapida](#distribuzione-rapida) · [Licenza](LICENSE)

</div>

---

CertumSigner sposta la firma cloud di Certum SimplySign su Cloudflare Workers e usa un client C++ per assemblaggio locale e scrittura nei file.

Il Worker accede a Certum con email + TOTP, recupera scheda e certificato ed espone la firma come API HTTP con chiave Bearer. Il client calcola i digest e assembla le firme per PE, JAR, APK, PDF, Office, cataloghi Windows, moduli kernel e pacchetti Linux. Oltre alle credenziali Certum, la console consente di importare chiavi private X.509 / OpenPGP o usare una smart card proxy tramite `certumsigner proxy`.

Documentazione completa: **https://certum.opkg.cn/it/** (distribuzione, API, client, sicurezza, test).

## Distribuzione rapida

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Fai fork del repository prima di premere il pulsante. In `worker/wrangler.jsonc` cambia l'id KV e il dominio; dopo la distribuzione apri `/admin` per creare l'account amministratore. Aggiornamenti:

```bash
cd worker
npm install
npx wrangler deploy
```

Distribuzione manuale, istanze multiple e configurazione: vedi [Distribuzione](https://certum.opkg.cn/it/guide/).

## Funzionalità

- **API di firma cloud**: credenziali Certum, chiavi private X.509 / OpenPGP importate e smart card proxy; SHA-1 / SHA-256 / SHA-384 / SHA-512, fino a 16 digest per chiamata.
- **Modalità firma rigorosa**: richiede l'upload del file completo per far ricalcolare e verificare i digest al Worker prima di firmare. I file restano in memoria della richiesta.
- **Scansione antivirus**: disattivata / manuale / automatica per certificato, con VirusTotal e MetaDefender Cloud.
- **Client multiformato**: un comando per PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, `.p7s` separato, RPM / DEB / AppImage; GUI e CLI su Windows e Linux.
- **Console e portale utenti**: gestione di utenti, credenziali, chiavi e registri; gli utenti creano chiavi e controllano l'uso; quote, captcha, registrazione e recupero password.
- **Cinese / inglese + temi chiaro / scuro**, rendering lato server senza build frontend.

## Client

8 artefatti Windows / Linux × x64 / arm64 × GUI / CLI su [Releases](https://github.com/PIKACHUIM/CertumSigner/releases), compilati da GitHub Actions.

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
