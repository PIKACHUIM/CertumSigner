# API e verificação antivírus

Autenticação: `Authorization: Bearer csk_…` (ou `X-Api-Key`). A credencial vinculada à chave determina o certificado usado.

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 caracteres hex SHA-256>","algorithm":"sha256"}'
```

Requisição em lote (até 16 digests):

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` aceita `sha256` (padrão) / `sha1` / `sha384` / `sha512`. `file.sha256` só é necessário quando o certificado exige verificação antivírus.

A resposta de sucesso inclui `ok`, `algorithm`, `signatures`, `certificate` (`pem`, `chain`, `serial`, `fingerprint256`), `credential` e `meta`. Erros usam `{"ok":false,"error":{"code":"...","message":"..."}}`.

Com o modo de assinatura estrito ativo, `/v1/sign` retorna `403 artifact_binding_required`; use `/v1/sign/file`.

## `POST /v1/sign/file`

`multipart/form-data` com `file` e `meta` (JSON). O Worker recalcula o SHA-256 do arquivo bruto, força a verificação, deriva o digest real dos bytes enviados, compara com `digest` e assina apenas o digest derivado pelo servidor. Os arquivos ficam apenas na memória da requisição.

Exemplos de `meta`:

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

## Endpoints do cliente

| Endpoint | Finalidade |
| --- | --- |
| `POST /api/client/login` | E-mail + senha → token de sessão, chaves e certificados |
| `GET /api/client/captcha` | Captcha de imagem com 4 dígitos |
| `GET /api/client/session` | Valida o token e devolve chaves e certificados |
| `POST /api/client/logout` | Revoga o token atual |
| `GET /api/client/keys` | Lista chaves |
| `POST /api/client/keys` | Cria chave (cliente: `hash` + `prefix`; cliente antigo: texto puro uma vez) |
| `POST /api/client/keys/:id/reveal` | Renova uma chave |
| `DELETE /api/client/keys/:id` | Exclui a chave em todos os dispositivos |

## Outros endpoints

| Endpoint | Finalidade |
| --- | --- |
| `GET /v1/certificate` | Certificado de assinatura PEM + cadeia opcional |
| `GET /v1/whoami` | Dono da chave, cotas, uso diário, credencial vinculada |
| `GET /v1/stats` | Estatísticas globais e uso próprio / da conta |
| `GET /v1/scan/policy` | Modo de verificação efetivo, limite de risco, provedor, limite de upload, `strictSigning` |
| `GET /v1/scan/check?sha256=` | Pesquisa por hash do arquivo bruto |
| `POST /v1/scan/upload?sha256=&name=` | Upload via Worker, retorna `analysisId` |
| `GET /v1/scan/analysis/:id` | Consulta da análise (limitada a 20 s) |
| `POST /v1/timestamp` | Proxy RFC3161: TSQ na entrada, TSR na saída |
| `GET /health` | Sonda de disponibilidade |

## Verificação antivírus e modo estrito

A política fica em cada certificado: desativada / upload manual / upload automático, mais o nível máximo de risco permitido. Risco = mecanismos maliciosos + mecanismos suspeitos (`0` significa limpo).

**Modo de assinatura estrito** (desativado por padrão): o "desativado" do certificado deixa de valer, toda assinatura exige resultado limpo e apenas `POST /v1/sign/file` é aceito. É incompatível com o upload direto pelo cliente. Quando ativado, clientes anteriores a 1.4.0 recebem `403 artifact_binding_required` em `/v1/sign`.

Provedores: VirusTotal (4 req/min, 500/dia; 32 MB direto, canal de 650 MB) e MetaDefender Cloud (~1000 consultas/dia, 150 verificações/dia; 750 MB). Uploads via Worker são limitados por `scanMaxUploadMb` (100 MB por padrão) e pelo limite de entrada da zona Cloudflare.
