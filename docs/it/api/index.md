# API e scansione antivirus

Autenticazione: `Authorization: Bearer csk_…` (oppure `X-Api-Key`). La credenziale associata alla chiave determina il certificato usato.

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 caratteri hex SHA-256>","algorithm":"sha256"}'
```

Richiesta in batch (fino a 16 digest):

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` accetta `sha256` (predefinito) / `sha1` / `sha384` / `sha512`. `file.sha256` serve solo se il certificato impone la scansione.

La risposta di successo include `ok`, `algorithm`, `signatures`, `certificate` (`pem`, `chain`, `serial`, `fingerprint256`), `credential` e `meta`. Gli errori seguono `{"ok":false,"error":{"code":"...","message":"..."}}`.

Con la modalità firma rigorosa attiva, `/v1/sign` restituisce `403 artifact_binding_required`; usa `/v1/sign/file`.

## `POST /v1/sign/file`

`multipart/form-data` con `file` e `meta` (JSON). Il Worker ricalcola lo SHA-256 del file originale, applica la scansione, ricava il digest reale dai byte caricati, lo confronta con `digest` e firma solo il digest derivato dal server. I file restano in memoria della richiesta.

Esempi di `meta`:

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

## Endpoint del client

| Endpoint | Scopo |
| --- | --- |
| `POST /api/client/login` | Email + password → token di sessione, chiavi e certificati |
| `GET /api/client/captcha` | Captcha immagine a 4 cifre |
| `GET /api/client/session` | Verifica il token e restituisce chiavi e certificati |
| `POST /api/client/logout` | Revoca il token corrente |
| `GET /api/client/keys` | Elenco chiavi |
| `POST /api/client/keys` | Crea una chiave (client: `hash` + `prefix`; client vecchio: testo in chiaro una volta) |
| `POST /api/client/keys/:id/reveal` | Rinnova una chiave |
| `DELETE /api/client/keys/:id` | Elimina la chiave ovunque |

## Altri endpoint

| Endpoint | Scopo |
| --- | --- |
| `GET /v1/certificate` | Certificato di firma PEM + catena opzionale |
| `GET /v1/whoami` | Proprietario della chiave, quote, uso odierno, credenziale associata |
| `GET /v1/stats` | Statistiche globali e uso personale / account |
| `GET /v1/scan/policy` | Modalità di scansione effettiva, soglia di rischio, provider, limite upload, `strictSigning` |
| `GET /v1/scan/check?sha256=` | Ricerca per hash del file originale |
| `POST /v1/scan/upload?sha256=&name=` | Upload tramite il Worker, restituisce `analysisId` |
| `GET /v1/scan/analysis/:id` | Polling dell'analisi (limitato a 20 s) |
| `POST /v1/timestamp` | Proxy RFC3161: TSQ in ingresso, TSR in uscita |
| `GET /health` | Controllo di disponibilità |

## Scansione antivirus e modalità rigorosa

La policy è per certificato: disattivata / upload manuale / upload automatico, più il livello di rischio massimo consentito. Rischio = motori malevoli + motori sospetti (`0` significa pulito).

**Modalità firma rigorosa** (disattivata di default): il valore "disattivata" del certificato non vale più, ogni firma richiede un esito pulito e si accetta solo `POST /v1/sign/file`. È incompatibile con l'upload diretto dal client. Una volta attiva, i client precedenti alla 1.4.0 ricevono `403 artifact_binding_required` su `/v1/sign`.

Provider: VirusTotal (4 richieste/min, 500/giorno; 32 MB diretto, canale 650 MB) e MetaDefender Cloud (~1000 ricerche/giorno, 150 scansioni/giorno; 750 MB). Gli upload tramite il Worker sono limitati da `scanMaxUploadMb` (100 MB predefiniti) e dal limite in ingresso della zona Cloudflare.
