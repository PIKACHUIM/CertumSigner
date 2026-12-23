# API とウイルススキャン

認証: `Authorization: Bearer csk_…`（`X-Api-Key` も可）。Key に紐づく資格情報が使用する証明書を決めます。

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 文字の SHA-256 16進>","algorithm":"sha256"}'
```

バッチリクエスト（最大 16 ダイジェスト）:

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` は `sha256`（既定）/ `sha1` / `sha384` / `sha512` を指定できます。`file.sha256` は証明書でスキャンが必須の場合のみ必要です。

成功レスポンスには `ok`、`algorithm`、`signatures`、`certificate`（`pem`、`chain`、`serial`、`fingerprint256`）、`credential`、`meta` が含まれます。エラーは `{"ok":false,"error":{"code":"...","message":"..."}}` 形式です。

厳格署名モードが有効な場合、`/v1/sign` は `403 artifact_binding_required` を返します。`/v1/sign/file` を使用してください。

## `POST /v1/sign/file`

`multipart/form-data` で `file` と `meta`（JSON）を送信します。Worker は元ファイルの SHA-256 を再計算し、スキャンを強制し、アップロードされたバイト列から実際のダイジェストを導出して `digest` と照合します。署名するのはサーバーが導出したダイジェストのみです。ファイルはリクエストのメモリ内で処理されます。

`meta` の例:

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

## クライアント向け API

| エンドポイント | 内容 |
| --- | --- |
| `POST /api/client/login` | メール + パスワードでセッショントークン、Key、証明書一覧を取得 |
| `GET /api/client/captcha` | 4 桁数字の画像キャプチャ |
| `GET /api/client/session` | トークン検証と Key / 証明書の取得 |
| `POST /api/client/logout` | 現在のトークンを失効 |
| `GET /api/client/keys` | Key 一覧 |
| `POST /api/client/keys` | Key 作成（クライアント生成の `hash` + `prefix`、旧クライアントは平文を一度返却） |
| `POST /api/client/keys/:id/reveal` | Key の再発行 |
| `DELETE /api/client/keys/:id` | 全端末から Key を削除 |

## その他の API

| エンドポイント | 内容 |
| --- | --- |
| `GET /v1/certificate` | 現在の署名証明書 PEM と証明書チェーン |
| `GET /v1/whoami` | Key の所有者、クォータ、今日の使用量、紐づく資格情報 |
| `GET /v1/stats` | 全体統計と自分 / アカウントの使用量 |
| `GET /v1/scan/policy` | 有効なスキャンモード、リスク上限、プロバイダー、アップロード上限、`strictSigning` |
| `GET /v1/scan/check?sha256=` | 元ファイルのハッシュ検索 |
| `POST /v1/scan/upload?sha256=&name=` | Worker 経由でアップロードし `analysisId` を返す |
| `GET /v1/scan/analysis/:id` | スキャン結果のポーリング（20 秒スロットル） |
| `POST /v1/timestamp` | RFC3161 プロキシ（TSQ 入力、TSR 出力） |
| `GET /health` | ヘルスチェック |

## ウイルススキャンと厳格モード

スキャンポリシーは証明書ごとに設定します（オフ / 手動アップロード / 自動アップロード、許可する最大リスクレベル）。リスク = 検出エンジン数 + 疑わしいエンジン数（`0` はクリーン）。

**厳格署名モード**（既定はオフ）: 証明書レベルの「オフ」は無効になり、すべての署名にクリーンな結果が必要で、`POST /v1/sign/file` のみ受け付けます。クライアント直接アップロードとは排他です。有効にすると 1.4.0 未満のクライアントは `/v1/sign` で `403 artifact_binding_required` を受け取ります。

プロバイダー: VirusTotal（4 回/分、500 回/日；32 MB 直接、650 MB 大規模チャネル）と MetaDefender Cloud（約 1000 ハッシュ検索/日、150 スキャン/日；750 MB）。Worker 経由のアップロードは `scanMaxUploadMb`（既定 100 MB）と Cloudflare ゾーンの受信上限で制限されます。
