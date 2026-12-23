# Übersicht und Deployment

Certum SimplySign bietet nur das RSA-Signieren eines Digests. Üblich ist signtool unter Windows mit SimplySign Desktop und die manuelle Eingabe eines Einmalpassworts.

CertumSigner leitet den SimplySign-Signaturablauf über Cloudflare Workers weiter. Der Worker ersetzt SimplySign Desktop auf dem lokalen Rechner, meldet sich mit dem Certum-Konto an und leitet die Cloud-Signatur weiter; der Client fordert Signaturen per HTTP-API für PE, JAR, APK, PDF, Office, Windows-Kataloge, Kernelmodule und Linux-Pakete an.

Seit 2.0 können Zugangsdaten auch importierte X.509- / OpenPGP-Privatschlüssel oder eine Proxy-Smartcard sein (lokales `certumsigner proxy` bietet HTTPS + X25519-Signatur); die zulässigen Formate hängen vom Verwendungszweck des Zertifikats ab.

## Architektur

```
Cloudflare Worker (Hono + KV) ──► Certum Cloud-Signatur
    │  E-Mail + TOTP-Login, Karte / Zertifikat, POST Digest → RSA-Signatur
    ▼
C++-Client (Windows Win32 / Linux GTK3 + CLI)
    Digest berechnen → Signatur anfordern → aufbauen → Datei schreiben
```

## Schnelles Deployment

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Vor dem Klick auf den Button das Repository forken. In `worker/wrangler.jsonc` die KV-Namespace-ID und die Route der eigenen Domain ersetzen. Nach dem Deployment `/admin` öffnen und das Admin-Konto anlegen. Alltägliche Updates:

```bash
cd worker
npm install
npx wrangler deploy
```

Lokale Entwicklung und mehrere Instanzen beschreibt die [Deployment-Anleitung](/guide/deploy).

## Funktionen

- Vier Zugangsdatentypen: Certum Cloud (E-Mail + TOTP-Seed + Zertifikat-SHA-1), X.509-Privatschlüssel, OpenPGP-RSA-Privatschlüssel und Proxy-Smartcard.
- Formate: PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, abgetrennte `.p7s`, RPM / DEB / AppImage.
- Algorithmen: SHA-1 / SHA-256 / SHA-384 / SHA-512, bis zu 16 Digests pro Aufruf.
- Optionaler Virenscan pro Zertifikat sowie strenger Signiermodus über `POST /v1/sign/file`.
- Admin-Konsole, Benutzerportal, Kontingente, Captcha, Registrierung und Passwortrücksetzung (Resend).

## Sicherheit und Grenzen

- API-Keys werden nur als SHA-256-Hash gespeichert; der neue Client erzeugt den Klartext lokal.
- OTP-Seeds liegen in den KV-Zugangsdaten und werden nie an Clients gesendet.
- Passwörter nutzen PBKDF2-HMAC-SHA256 (10.000 Iterationen); Sitzungen sind in KV widerrufbar.
- Certum-EV-Karten lehnen SHA-1-Digests ab (`digest_algorithm_unsupported`).
- Statistiken basieren auf KV-Lesen-Ändern-Schreiben und können bei hoher Last Zähler verlieren.
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage nutzen derzeit nur SHA-256; APK- und Office-Signaturen enthalten keinen RFC3161-Zeitstempel.
- Die öffentliche VirusTotal-API nimmt Dateien in einen öffentlichen Korpus auf und ist nicht für kommerzielle Nutzung lizenziert.
