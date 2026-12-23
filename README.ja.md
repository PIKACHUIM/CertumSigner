<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Certum SimplySign クラウド署名プロキシと C++ クライアント</em></p>
  <p>Cloudflare Workers プロキシ。ローカル署名に SimplySign Desktop は不要です。</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | 日本語 | [한국어](README.ko.md) | [Français](README.fr.md)<br />[Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[ドキュメント](https://certum.opkg.cn/ja/) · [クライアントのダウンロード](https://github.com/PIKACHUIM/CertumSigner/releases) · [クイックデプロイ](#クイックデプロイ) · [ライセンス](LICENSE)

</div>

---

CertumSigner は Certum SimplySign の Cloudflare Workers プロキシと C++ クライアントです。

Worker はローカルの SimplySign Desktop の代わりに Certum アカウントでログインし、クラウド署名を中継します

PE、JAR、APK、PDF、Office、cat、カーネルモジュール、Linux パッケージの署名に対応します。

資格情報は Certum アカウント、インポートした X.509 / OpenPGP 秘密鍵、プロキシスマートカードに対応します。

## クイックデプロイ

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

リポジトリを Fork し、`worker/wrangler.jsonc` の KV id とドメインを自分の値に変更してください。デプロイ後、`/admin` を開いて管理者アカウントを作成します。更新時:

```bash
cd worker
npm install
npx wrangler deploy
```

手動デプロイ、複数インスタンス、管理画面の設定は [ドキュメント](https://certum.opkg.cn/ja/guide/) を参照してください。

## 主な機能

- クラウド署名 API：Certum クラウド資格情報、インポートした X.509 / OpenPGP 秘密鍵、プロキシスマートカード。アルゴリズムは SHA-1 / 256 / 384 / 512
- 厳格署名モード（任意）：完全なファイルをアップロードし、Worker がダイジェストを再計算・照合してから署名します。ファイルは永続ストレージに書き込まれません。
- ウイルススキャンは証明書ごとにオフ / 手動 / 自動を設定でき、VirusTotal と MetaDefender Cloud に対応します。
- PE / EFI / SYS、JAR、APK v2+v3、PDF、Office、`.cat`、`.ko`、`.p7s`、RPM / DEB / AppImage に対応
- 管理画面はユーザー、資格情報、Key、署名履歴を管理します。クォータ、キャプチャ、登録、パスワード再設定に対応します。
- 中国語 / 英語とライト / ダークテーマに対応。サーバーサイドレンダリングでフロントエンドのビルドは不要です。

## クライアント

ビルド済み成果物：[Releases](https://github.com/PIKACHUIM/CertumSigner/releases)。

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # 既定は SHA-256 + RFC3161 タイムスタンプ
certumsigner sign app.apk --detached      # 分離署名
certumsigner verify app.exe               # ローカル検証または WinVerifyTrust
```

GUI、すべての引数、設定項目、ソースからのビルドは [クライアントドキュメント](https://certum.opkg.cn/ja/client/) を参照してください。

## API 例

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 文字の SHA-256 16進>","algorithm":"sha256"}'
```

厳格モードのファイルアップロードとエラーコードは [API リファレンス](https://certum.opkg.cn/ja/api/) を参照してください。

## ドキュメント

- [概要](https://certum.opkg.cn/ja/guide/)
- [API とウイルススキャン](https://certum.opkg.cn/ja/api/)
- [クライアント](https://certum.opkg.cn/ja/client/)
- [リファレンス](https://certum.opkg.cn/ja/reference/)

不具合や提案は [Issues](https://github.com/PIKACHUIM/CertumSigner/issues)、使い方やデプロイの相談は [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions) へ。

## ライセンス

[AGPL-3.0-or-later](LICENSE) で公開（© 2026 pikachuren）。

## クレジット

- [Certum SimplySign](https://www.certum.pl/)：クラウド署名サービス
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/)：実行環境とフレームワーク
- [OpenSSL](https://www.openssl.org/)、[libcurl](https://curl.se/libcurl/)、[GTK](https://www.gtk.org/)：クライアント
