# API y análisis antivirus

Autenticación: `Authorization: Bearer csk_…` (o `X-Api-Key`). La credencial asociada a la clave determina el certificado usado.

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 caracteres hex SHA-256>","algorithm":"sha256"}'
```

Petición por lotes (hasta 16 resúmenes):

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` acepta `sha256` (predeterminado) / `sha1` / `sha384` / `sha512`. `file.sha256` solo es necesario si el certificado exige análisis antivirus.

La respuesta correcta incluye `ok`, `algorithm`, `signatures`, `certificate` (`pem`, `chain`, `serial`, `fingerprint256`), `credential` y `meta`. Los errores usan `{"ok":false,"error":{"code":"...","message":"..."}}`.

Con el modo de firma estricto activado, `/v1/sign` devuelve `403 artifact_binding_required`; usa `/v1/sign/file`.

## `POST /v1/sign/file`

`multipart/form-data` con `file` y `meta` (JSON). El Worker recalcula el SHA-256 del archivo original, fuerza el análisis, deriva el resumen real de los bytes subidos, lo compara con `digest` y solo firma el resumen derivado por el servidor. Los archivos solo se procesan en memoria de la petición.

Ejemplos de `meta`:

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

## Endpoints del cliente

| Endpoint | Propósito |
| --- | --- |
| `POST /api/client/login` | Correo + contraseña → token de sesión, claves y certificados |
| `GET /api/client/captcha` | Captcha de imagen de 4 dígitos |
| `GET /api/client/session` | Valida el token y devuelve claves y certificados |
| `POST /api/client/logout` | Revoca el token actual |
| `GET /api/client/keys` | Lista las claves |
| `POST /api/client/keys` | Crea una clave (cliente: `hash` + `prefix`; cliente antiguo: texto en claro una vez) |
| `POST /api/client/keys/:id/reveal` | Rota una clave |
| `DELETE /api/client/keys/:id` | Elimina una clave en todos los dispositivos |

## Otros endpoints

| Endpoint | Propósito |
| --- | --- |
| `GET /v1/certificate` | Certificado de firma PEM + cadena opcional |
| `GET /v1/whoami` | Propietario de la clave, cuotas, uso de hoy, credencial asociada |
| `GET /v1/stats` | Estadísticas globales y uso propio / de la cuenta |
| `GET /v1/scan/policy` | Modo de análisis efectivo, límite de riesgo, proveedor, tope de subida, `strictSigning` |
| `GET /v1/scan/check?sha256=` | Búsqueda por hash del archivo original |
| `POST /v1/scan/upload?sha256=&name=` | Subida a través del Worker, devuelve `analysisId` |
| `GET /v1/scan/analysis/:id` | Consulta del análisis (limitado a 20 s) |
| `POST /v1/timestamp` | Proxy RFC3161: TSQ de entrada, TSR de salida |
| `GET /health` | Sondeo de disponibilidad |

## Análisis antivirus y modo estricto

La política se asigna a cada certificado: desactivado / subida manual / subida automática, más un nivel máximo de riesgo permitido. Riesgo = motores maliciosos + motores sospechosos (`0` significa limpio).

**Modo de firma estricto** (desactivado por defecto): el "desactivado" del certificado deja de aplicarse, toda firma exige un resultado limpio y solo se acepta `POST /v1/sign/file`. Es incompatible con la subida directa desde el cliente. Si se activa, los clientes anteriores a 1.4.0 reciben `403 artifact_binding_required` en `/v1/sign`.

Proveedores: VirusTotal (4 peticiones/min, 500/día; 32 MB directo, canal de 650 MB) y MetaDefender Cloud (~1000 búsquedas/día, 150 análisis/día; 750 MB). Las subidas a través del Worker están limitadas por `scanMaxUploadMb` (100 MB por defecto) y el límite entrante de la zona de Cloudflare.
