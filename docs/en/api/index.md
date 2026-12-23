# API and malware scanning

Auth: `Authorization: Bearer csk_…` (or `X-Api-Key`). The credential bound to the key selects the certificate.

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 hex chars, SHA-256>","algorithm":"sha256"}'
```

Batch request (up to 16 digests):

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` accepts `sha256` (default) / `sha1` / `sha384` / `sha512`. `file.sha256` is required only when the certificate enforces scanning.

Success response includes `ok`, `algorithm`, `signatures`, `certificate` (`pem`, `chain`, `serial`, `fingerprint256`), `credential` and `meta`. Errors use `{"ok":false,"error":{"code":"...","message":"..."}}`.

With strict signing mode enabled, `/v1/sign` returns `403 artifact_binding_required`; use `/v1/sign/file`.

## `POST /v1/sign/file`

`multipart/form-data` with `file` and `meta` (JSON). The Worker recomputes the raw SHA-256, enforces scanning, derives the real digest from the uploaded bytes, compares it with `digest`, and signs only the server-derived digest. Files stay in request memory.

`meta` examples:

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

## Client endpoints

| Endpoint | Purpose |
| --- | --- |
| `POST /api/client/login` | Email + password → session token, keys and certificates |
| `GET /api/client/captcha` | 4-digit image captcha |
| `GET /api/client/session` | Validate token, return keys and certificates |
| `POST /api/client/logout` | Revoke current token |
| `GET /api/client/keys` | List keys |
| `POST /api/client/keys` | Create a key (client-generated `hash` + `prefix`, or server-generated plaintext once) |
| `POST /api/client/keys/:id/reveal` | Rotate a key |
| `DELETE /api/client/keys/:id` | Delete a key everywhere |

## Other endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /v1/certificate` | Signing certificate PEM + optional chain |
| `GET /v1/whoami` | Key owner, quotas, today's usage, bound credential |
| `GET /v1/stats` | Global stats + own/account usage |
| `GET /v1/scan/policy` | Effective scan mode, risk limit, provider, upload cap, `strictSigning` |
| `GET /v1/scan/check?sha256=` | Raw-file hash lookup |
| `POST /v1/scan/upload?sha256=&name=` | Upload through the Worker, returns `analysisId` |
| `GET /v1/scan/analysis/:id` | Poll analysis (throttled 20 s) |
| `POST /v1/timestamp` | RFC3161 proxy: TSQ in, TSR out |
| `GET /health` | Liveness probe |

## Malware scanning and strict mode

Scanning policy is attached to each certificate: off / manual upload / auto upload, plus a maximum allowed risk level. Risk = malicious engines + suspicious engines (`0` means clean).

**Strict signing mode** (off by default): certificate-level "off" no longer applies, all signatures require a clean verdict and must use `POST /v1/sign/file`. It is mutually exclusive with direct client upload. Old clients before 1.4.0 receive `403 artifact_binding_required` once strict mode is on.

Providers: VirusTotal (4 req/min, 500/day; 32 MB direct, 650 MB large-file channel) and MetaDefender Cloud (~1000 hash lookups/day, 150 scans/day; 750 MB). Uploads through the Worker are capped by `scanMaxUploadMb` (default 100 MB) and the Cloudflare zone inbound limit (Free/Pro 100 MB, Business 200 MB, Enterprise up to 5 GB).
