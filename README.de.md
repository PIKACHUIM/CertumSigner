<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Cloud-Signatur-Proxy und C++-Client für Certum SimplySign</em></p>
  <p>Läuft auf Cloudflare Workers – Sie signieren lokal, ohne SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | Deutsch | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[Dokumentation](https://certum.opkg.cn/de/) · [Downloads](https://github.com/PIKACHUIM/CertumSigner/releases) · [Schnelles Deployment](#schnelles-deployment) · [Lizenz](LICENSE)

</div>

---

CertumSigner verlagert die Cloud-Signatur von Certum SimplySign auf Cloudflare Workers und nutzt einen C++-Client für lokalen Signaturaufbau und das Zurückschreiben in Dateien.

Der Worker meldet sich mit E-Mail + TOTP bei Certum an, holt Karte und Zertifikat und stellt das Signieren als HTTP-API mit Bearer-Key bereit. Der Client berechnet Digests und baut Signaturen für PE, JAR, APK, PDF, Office, Windows-Kataloge, Kernelmodule und Linux-Pakete. Neben Certum-Zugangsdaten akzeptiert die Konsole auch importierte X.509- / OpenPGP-Privatschlüssel oder eine Proxy-Smartcard über `certumsigner proxy`.

Vollständige Dokumentation: **https://certum.opkg.cn/de/** (Deployment, API, Client, Sicherheit, Tests).

## Schnelles Deployment

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Zuerst das Repository forken, dann den Button klicken. In `worker/wrangler.jsonc` KV-ID und Domain ersetzen, nach dem Deployment `/admin` öffnen und das Admin-Konto anlegen. Updates:

```bash
cd worker
npm install
npx wrangler deploy
```

Manuelles Deployment, mehrere Instanzen und Konfiguration: siehe [Deployment](https://certum.opkg.cn/de/guide/).

## Funktionen

- **Cloud-Signatur-API**: Certum-Cloud-Zugangsdaten, importierte X.509- / OpenPGP-Privatschlüssel, Proxy-Smartcard; SHA-1 / SHA-256 / SHA-384 / SHA-512, bis zu 16 Digests pro Aufruf.
- **Strenger Signiermodus**: erfordert optional die komplette Datei, damit der Worker die Digests neu berechnet und prüft. Dateien bleiben im Speicher der Anfrage.
- **Virenscan**: aus / manuell / automatisch pro Zertifikat, mit VirusTotal und MetaDefender Cloud.
- **Multi-Format-Client**: ein Befehl für PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, abgetrenntes `.p7s`, RPM / DEB / AppImage; GUI und CLI unter Windows und Linux.
- **Admin-Konsole und Benutzerportal**: Benutzer, Zugangsdaten, Keys und Signaturprotokolle verwalten; Benutzer legen Keys an und sehen ihre Nutzung; Kontingente, Captcha, Registrierung und Passwortrücksetzung.
- **Chinesisch / Englisch + helles / dunkles Design**, serverseitig gerendert ohne Frontend-Build.

## Client

8 Artefakte (Windows / Linux × x64 / arm64 × GUI / CLI) auf [Releases](https://github.com/PIKACHUIM/CertumSigner/releases), gebaut von GitHub Actions.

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
