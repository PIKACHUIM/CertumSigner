# 概要とデプロイ

Certum SimplySign はダイジェストへの RSA 署名だけを提供します。通常は SimplySign Desktop が入った Windows で signtool を実行し、ワンタイムパスワードを手入力します。

CertumSigner は Cloudflare Workers 上で SimplySign の署名フローを中継します。Worker はローカルの SimplySign Desktop の代わりに Certum アカウントでログインしてクラウド署名を中継し、クライアントは HTTP API 経由で PE、JAR、APK、PDF、Office、Windows カタログ、カーネルモジュール、Linux パッケージの署名を要求します。

2.0 からはインポートした X.509 / OpenPGP 秘密鍵やプロキシスマートカード（ローカルの `certumsigner proxy` が HTTPS + X25519 署名を提供）も資格情報として使用でき、証明書の用途ごとに対応フォーマットを制限できます。

## 構成

```
Cloudflare Worker（Hono + KV）──► Certum クラウド署名
    │  メール + TOTP ログイン、カード / 証明書取得、POST ダイジェスト → RSA 署名
    ▼
C++ クライアント（Windows Win32 / Linux GTK3 + CLI）
    ダイジェスト計算 → 署名要求 → 署名組み立て → ファイル書き戻し
```

## クイックデプロイ

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

デプロイボタンを押す前にリポジトリを Fork してください。`worker/wrangler.jsonc` の KV namespace id とカスタムドメインのルートを自分の値に変更します。デプロイ後は `/admin` を開いて管理者アカウントを作成します。日常の更新:

```bash
cd worker
npm install
npx wrangler deploy
```

ローカル開発と複数インスタンスの詳細は [デプロイ設定](/guide/deploy) を参照してください。

## 機能

- 4 種類の資格情報: Certum クラウド（メール + TOTP シード + 証明書 SHA-1）、X.509 秘密鍵、OpenPGP RSA 秘密鍵、プロキシスマートカード。
- 対応形式: PE / EFI / SYS、JAR、APK v2+v3、PDF、Office OOXML、`.cat`、`.ko`、分離署名 `.p7s`、RPM / DEB / AppImage。
- ハッシュアルゴリズム: SHA-1 / SHA-256 / SHA-384 / SHA-512、1 回の呼び出しで最大 16 ダイジェスト。
- 証明書ごとのウイルススキャン（任意）と `POST /v1/sign/file` による厳格署名モード。
- 管理画面、ユーザーポータル、クォータ、キャプチャ、登録・パスワード再設定（Resend）。

## セキュリティと制限

- API Key は SHA-256 ハッシュのみ保存。新クライアントは平文をローカルで生成します。
- OTP シードは KV の資格情報レコードに保存され、クライアントには送られません。
- パスワードは PBKDF2-HMAC-SHA256（10,000 回反復）で保存し、セッションは KV で失効可能です。
- Certum EV カードは SHA-1 ダイジェストを拒否します（`digest_algorithm_unsupported`）。
- 統計は KV の読み書きのため、高負荷時にカウントが失われることがあります。
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage は現状 SHA-256 固定です。APK と Office の署名には RFC3161 タイムスタンプが含まれません。
- VirusTotal の公開 API はサンプルを公開コーパスに追加し、商用利用はできません。
