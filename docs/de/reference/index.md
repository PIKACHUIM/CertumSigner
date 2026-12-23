# Referenz

## Certum-Protokollnotizen

Die Worker-Implementierung basiert auf dem durch Reverse Engineering ermittelten Certum-SimplySign-Protokoll:

- Die Anmeldung nutzt einen CAS-/OAuth2-Autorisierungsflow mit E-Mail und 6-stelligem TOTP (standardmäßig SHA-256-Seed, kein Passwort).
- Karten und Zertifikate werden über asynchrones `atom:link`-Task-Polling unter `/card/v1/...` geholt.
- Zum Signieren werden Digests an `/card/v1/cards/<serial>/certificates/signature` gesendet und das Ergebnis abgefragt; RSA-4096-Signaturen sind 512 Byte (1024 Hex-Zeichen).
- Der Client baut die formatspezifische Signatur auf (PE PKCS#7/Authenticode, JAR CMS, APK-v2+v3-Blöcke, PDF-Inkrement-Update, Office OPC, `.cat`, `.ko`, abgetrenntes CMS, OpenPGP-Pakete).

Die vollständigen Protokollnotizen (chinesisch) stehen unter [`/certum-api/`](/certum-api/).

## Releases

| Auslöser | Ergebnis |
| --- | --- |
| `v*`-Tag pushen | 8 Artefakte bauen und ein versioniertes Release (Latest) veröffentlichen |
| Client-Änderungen auf `main` | `beta`-Vorabversion aktualisieren |
| `Release`-Workflow manuell ausführen | Release mit eingegebenem Tag veröffentlichen |

Windows `certumsigner.exe` wird in CI mit dem Certum-Cloud-Zertifikat von Finnox Tech Ltd über `certumsigner sign` selbst signiert (Secrets `CERTUM_SIGNER_SERVER` und `CERTUM_SIGNER_API_KEY`).

## Verifikationsstand

- Worker: `tsc --noEmit` läuft durch; 125 Tests decken TOTP-RFC-6238-Vektoren, Multipart-Parsing, Kodierung / Hashing, KV-Speicher, Passwort-Hashing, Laufzeitkonfiguration, Scan-Richtlinie, Digest-Ableitung im strengen Modus und mehr ab.
- Echte Certum-Kette (2026-11, Windows x64): E-Mail + TOTP-Login, EV-Zertifikat abgerufen, `/v1/sign` mit echtem SHA-256-Digest, `WinVerifyTrust` meldet nach dem Schreiben in ein PE gültig; mit echtem Certum-Zeitstempel weiterhin gültig.
- Client 2.0: MSVC 14.44 + Windows SDK 10.0.22621, `/W4 /permissive-` ohne Warnungen; Office DOCX mit WindowsBase geprüft, `.cat` lokal geprüft und von `signtool` lesbar, abgetrennte `.p7s` geprüft, Proxy-Signatur sowie DEB/RPM/AppImage mit gpg kontrolliert.
- Client 1.5: Win32-GUI-Ablauf getestet; JAR mit JDK 21 `jarsigner` geprüft; APK v2 + v3 mit Android build-tools 34 `apksigner` geprüft; alter v1.3.1-Client bleibt bei deaktiviertem strengen Modus kompatibel.
- GitHub Actions: alle 4 Plattform-Jobs erfolgreich, die 8 Artefaktnamen stimmen mit den Download-Links überein.
