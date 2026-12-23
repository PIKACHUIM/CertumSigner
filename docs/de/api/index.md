# API und Virenscan

Authentifizierung: `Authorization: Bearer csk_…` (oder `X-Api-Key`). Die an den Key gebundene Zugangsdaten bestimmen das verwendete Zertifikat.

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 Hex-Zeichen SHA-256>","algorithm":"sha256"}'
```

Batch-Anfrage (bis zu 16 Digests):

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` akzeptiert `sha256` (Standard) / `sha1` / `sha384` / `sha512`. `file.sha256` ist nur nötig, wenn das Zertifikat einen Virenscan erzwingt.

Die Erfolgsantwort enthält `ok`, `algorithm`, `signatures`, `certificate` (`pem`, `chain`, `serial`, `fingerprint256`), `credential` und `meta`. Fehler haben die Form `{"ok":false,"error":{"code":"...","message":"..."}}`.

Im strengen Signiermodus liefert `/v1/sign` `403 artifact_binding_required`; verwende `/v1/sign/file`.

## `POST /v1/sign/file`

`multipart/form-data` mit `file` und `meta` (JSON). Der Worker berechnet den SHA-256 der Rohdatei neu, erzwingt den Scan, leitet den tatsächlichen Digest aus den hochgeladenen Bytes ab, vergleicht ihn mit `digest` und signiert nur den serverseitig abgeleiteten Digest. Dateien bleiben im Speicher der Anfrage.

Beispiele für `meta`:

```json
{"format":"pe","algorithm":"sha256","digest":"<Authenticode SHA-256 hex>"}
```

```json
{"format":"jar","algorithm":"sha256","manifest":"<base64 MANIFEST.MF>","sf":"<base64 CERT.SF>","digest":"<SHA-256 of signedAttributes hex>"}
```

```json
{"format":"apk","algorithm":"sha256","signers":[
  {"scheme":"v2","signedData":"<base64 signedData>","digest":"<SHA-256 of signedData>"},
  {"scheme":"v3","signedData":"<base64 signedData>","digest":"<SHA-256 of signedData>"}
]}
```

## Client-Endpunkte

| Endpunkt | Zweck |
| --- | --- |
| `POST /api/client/login` | E-Mail + Passwort → Sitzungstoken, Keys und Zertifikate |
| `GET /api/client/captcha` | 4-stelliges Bild-Captcha |
| `GET /api/client/session` | Token prüfen, Keys und Zertifikate liefern |
| `POST /api/client/logout` | Aktuelles Token widerrufen |
| `GET /api/client/keys` | Keys auflisten |
| `POST /api/client/keys` | Key anlegen (Client erzeugt `hash` + `prefix`; alte Clients erhalten Klartext einmal) |
| `POST /api/client/keys/:id/reveal` | Key erneuern |
| `DELETE /api/client/keys/:id` | Key überall löschen |

## Weitere Endpunkte

| Endpunkt | Zweck |
| --- | --- |
| `GET /v1/certificate` | Signaturzertifikat als PEM + optionale Kette |
| `GET /v1/whoami` | Key-Besitzer, Kontingente, heutige Nutzung, gebundene Zugangsdaten |
| `GET /v1/stats` | Globale Statistik sowie eigene / Kontonutzung |
| `GET /v1/scan/policy` | Effektiver Scanmodus, Risikogrenze, Anbieter, Upload-Limit, `strictSigning` |
| `GET /v1/scan/check?sha256=` | Suche nach Rohdatei-Hash |
| `POST /v1/scan/upload?sha256=&name=` | Upload über den Worker, liefert `analysisId` |
| `GET /v1/scan/analysis/:id` | Analyse abfragen (20 s gedrosselt) |
| `POST /v1/timestamp` | RFC3161-Proxy: TSQ rein, TSR raus |
| `GET /health` | Lebendigkeitsprüfung |

## Virenscan und strenger Modus

Die Scan-Richtlinie hängt am Zertifikat: aus / manueller Upload / automatischer Upload sowie maximaler Risikostufe. Risiko = Schad-Engines + verdächtige Engines (`0` bedeutet sauber).

**Strenger Signiermodus** (standardmäßig aus): Das zertifikatsweite „Aus“ gilt nicht mehr, jede Signatur braucht ein sauberes Ergebnis und nur `POST /v1/sign/file` ist erlaubt. Er ist unvereinbar mit direktem Client-Upload. Ist er aktiv, erhalten Clients vor 1.4.0 bei `/v1/sign` `403 artifact_binding_required`.

Anbieter: VirusTotal (4 Anf./Min., 500/Tag; 32 MB direkt, 650 MB Großdatei-Kanal) und MetaDefender Cloud (~1000 Hash-Abfragen/Tag, 150 Scans/Tag; 750 MB). Uploads über den Worker sind durch `scanMaxUploadMb` (Standard 100 MB) und das Inbound-Limit der Cloudflare-Zone begrenzt.
