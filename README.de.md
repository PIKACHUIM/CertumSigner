<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Cloud-Signatur-Proxy und C++-Client für Certum SimplySign</em></p>
  <p>Cloudflare-Workers-Proxy; lokales Signieren ohne SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md)<br />Deutsch | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[Dokumentation](https://certum.opkg.cn/de/) · [Downloads](https://github.com/PIKACHUIM/CertumSigner/releases) · [Schnelles Deployment](#schnelles-deployment) · [Lizenz](LICENSE)

</div>

---

CertumSigner ist ein Cloudflare-Workers-Proxy und C++-Client für Certum SimplySign.

Der Worker ersetzt SimplySign Desktop auf dem lokalen Rechner, meldet sich mit dem Certum-Konto an und leitet die Cloud-Signatur weiter

Unterstützt das Signieren von PE, JAR, APK, PDF, Office, cat, Kernelmodulen und Linux-Paketen.

Als Zugangsdaten dienen ein Certum-Konto, importierte X.509- / OpenPGP-Privatschlüssel oder eine Proxy-Smartcard.

## Schnelles Deployment

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Repository forken und in `worker/wrangler.jsonc` die eigene KV-ID und Domain eintragen.

Nach dem Deployment `/admin` öffnen und das Admin-Konto anlegen. Update:

```bash
cd worker
npm install
npx wrangler deploy
```

Manuelles Deployment, mehrere Instanzen und Konfiguration: siehe [Deployment](https://certum.opkg.cn/de/guide/).

## Funktionen

- Cloud-Signatur-API: Certum-Cloud-Zugangsdaten, importierte X.509- / OpenPGP-Privatschlüssel und Proxy-Smartcards unterstützen SHA-1 / 256 / 384 / 512
- Optionaler strenger Signiermodus: Upload der kompletten Datei, der Worker berechnet und prüft den Digest vor der Signatur; Dateien werden nicht dauerhaft gespeichert.
- Virenscan pro Zertifikat: aus / manuell / automatisch, mit VirusTotal und MetaDefender Cloud.
- Unterstützt PE / EFI / SYS, JAR, APK v2+v3, PDF, Office, `.cat`, `.ko`, `.p7s`, RPM / DEB / AppImage
- Die Admin-Konsole verwaltet Benutzer, Zugangsdaten, Keys und Signaturprotokolle; Kontingente, Captcha, Registrierung und Passwortrücksetzung werden unterstützt.
- Oberfläche auf Chinesisch / Englisch mit hellem / dunklem Design, serverseitig gerendert ohne Frontend-Build.

## Client

Vorgefertigte Artefakte: [Releases](https://github.com/PIKACHUIM/CertumSigner/releases).

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # Standard: SHA-256 + RFC3161-Zeitstempel
certumsigner sign app.apk --detached      # abgetrennte Signatur
certumsigner verify app.exe               # lokale Prüfung oder WinVerifyTrust
```

GUI, alle Optionen, Konfigurationsfelder und Quellcode-Build: siehe [Client](https://certum.opkg.cn/de/client/).

## API-Beispiel

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 Hex-Zeichen SHA-256>","algorithm":"sha256"}'
```

Datei-Upload im strengen Modus und Fehlercodes: siehe [API-Referenz](https://certum.opkg.cn/de/api/).

## Dokumentation

- [Übersicht](https://certum.opkg.cn/de/guide/)
- [API und Virenscan](https://certum.opkg.cn/de/api/)
- [Client](https://certum.opkg.cn/de/client/)
- [Referenz](https://certum.opkg.cn/de/reference/)

Fehler und Vorschläge: [Issues](https://github.com/PIKACHUIM/CertumSigner/issues) ; Nutzung und Deployment: [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions).

## Lizenz

Veröffentlicht unter [AGPL-3.0-or-later](LICENSE) (© 2026 pikachuren).

## Danksagung

- [Certum SimplySign](https://www.certum.pl/) für den Cloud-Signaturdienst
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) für Laufzeit und Framework
- [OpenSSL](https://www.openssl.org/), [libcurl](https://curl.se/libcurl/) und [GTK](https://www.gtk.org/) für den Client
