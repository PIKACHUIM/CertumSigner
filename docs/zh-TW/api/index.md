# API 與病毒掃描

認證方式：`Authorization: Bearer csk_…`（也接受 `X-Api-Key`）。Key 綁定的憑證決定使用哪張憑證。

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 位十六進位 SHA-256>","algorithm":"sha256"}'
```

批次請求（最多 16 筆摘要）：

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` 接受 `sha256`（預設）/ `sha1` / `sha384` / `sha512`。只有在憑證要求病毒掃描時才需要 `file.sha256`。

成功回應包含 `ok`、`algorithm`、`signatures`、`certificate`（`pem`、`chain`、`serial`、`fingerprint256`）、`credential` 與 `meta`。錯誤格式為 `{"ok":false,"error":{"code":"...","message":"..."}}`。

開啟嚴格簽章模式後，`/v1/sign` 會回傳 `403 artifact_binding_required`，必須改用 `/v1/sign/file`。

## `POST /v1/sign/file`

`multipart/form-data`，包含 `file` 與 `meta`（JSON）。Worker 會重新計算原始檔案 SHA-256、強制掃描、從上傳內容推導真正送簽摘要並與 `digest` 核對，只對伺服器推導的摘要簽章。檔案只在請求記憶體中處理。

`meta` 範例：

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

## 用戶端介面

| 介面 | 說明 |
| --- | --- |
| `POST /api/client/login` | 電子郵件 + 密碼換取工作階段 token、Key 與憑證清單 |
| `GET /api/client/captcha` | 取得 4 位數字圖形驗證碼 |
| `GET /api/client/session` | 驗證 token 並傳回 Key 與憑證 |
| `POST /api/client/logout` | 註銷目前 token |
| `GET /api/client/keys` | 列出 Key |
| `POST /api/client/keys` | 建立 Key（用戶端產生 `hash` + `prefix`，或舊版由伺服器產生一次明文） |
| `POST /api/client/keys/:id/reveal` | 換發 Key |
| `DELETE /api/client/keys/:id` | 在所有裝置刪除 Key |

## 其他介面

| 介面 | 說明 |
| --- | --- |
| `GET /v1/certificate` | 目前憑證的簽章憑證 PEM 與憑證鏈 |
| `GET /v1/whoami` | Key 擁有者、配額、今日用量、綁定憑證 |
| `GET /v1/stats` | 全域統計與個人 / 帳號用量 |
| `GET /v1/scan/policy` | 有效掃描模式、風險上限、服務商、上傳上限、`strictSigning` |
| `GET /v1/scan/check?sha256=` | 依原始檔案雜湊查詢 |
| `POST /v1/scan/upload?sha256=&name=` | 經 Worker 上傳，回傳 `analysisId` |
| `GET /v1/scan/analysis/:id` | 輪詢掃描結果（20 秒節流） |
| `POST /v1/timestamp` | RFC3161 代理：TSQ 進、TSR 出 |
| `GET /health` | 存活檢查 |

## 病毒掃描與嚴格模式

掃描策略掛在每張憑證上：不掃描 / 手動上傳 / 自動上傳，並可設定允許的最大風險等級。風險 = 報毒引擎數 + 可疑引擎數（`0` 表示必須全部正常）。

**嚴格簽章模式**（預設關閉）：憑證層級的「不掃描」失效，所有簽章都必須有乾淨的掃描結果，且只能使用 `POST /v1/sign/file`。此模式與用戶端直傳互斥。開啟後，1.4.0 之前的舊用戶端呼叫 `/v1/sign` 會收到 `403 artifact_binding_required`。

服務商：VirusTotal（4 次/分鐘、500 次/天；32 MB 直傳、650 MB 大檔案通道）與 MetaDefender Cloud（約 1000 次雜湊查詢/天、150 次掃描/天；750 MB）。經 Worker 的上傳受 `scanMaxUploadMb`（預設 100 MB）與 Cloudflare 網域入站上限限制。
