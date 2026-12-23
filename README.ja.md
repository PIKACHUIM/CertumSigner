<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Certum SimplySign クラウド署名プロキシと C++ クライアント</em></p>
  <p>Cloudflare Workers 上で動作し、SimplySign Desktop なしでローカルから署名できます。</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | 日本語 | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[ドキュメント](https://certum.opkg.cn/ja/) · [クライアントのダウンロード](https://github.com/PIKACHUIM/CertumSigner/releases) · [クイックデプロイ](#クイックデプロイ) · [ライセンス](LICENSE)

</div>

---

CertumSigner は Certum SimplySign のクラウド署名機能を Cloudflare Workers に移し、C++ クライアントでローカルでの署名組み立てと書き戻しを行います。

Worker はメール + TOTP で Certum にログインしてカードと証明書を取得し、署名を Bearer Key 付きの API として提供します。クライアントはダイジェスト計算と署名組み立てを行い、PE、JAR、APK、PDF、Office、Windows カタログ、カーネルモジュール、Linux パッケージに対応します。Certum のクラウド資格情報のほか、X.509 / OpenPGP 秘密鍵のインポートや、ローカルの `certumsigner proxy` によるスマートカード代理も利用できます。

完全なドキュメントは **https://certum.opkg.cn/ja/** にあります（デプロイ、API、クライアント、セキュリティ、検証記録）。

## クイックデプロイ

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

まずリポジトリを Fork してからデプロイボタンを押し、`worker/wrangler.jsonc` の KV id とドメインを自分の値に変更します。デプロイ後は `/admin` を開いて管理者アカウントを設定します。日常の更新:

```bash
cd worker
npm install
npx wrangler deploy
```

手動デプロイ、複数インスタンス、管理画面の設定は [ドキュメント](https://certum.opkg.cn/ja/guide/) を参照してください。

## 主な機能

- **クラウド署名 API**：Certum クラウド資格情報、インポートした X.509 / OpenPGP 秘密鍵、プロキシスマートカード。SHA-1 / SHA-256 / SHA-384 / SHA-512、1 回の呼び出しで最大 16 ダイジェスト。
- **厳格署名モード**：完全なファイルのアップロードを必須にし、Worker がダイジェストを再計算・照合してから署名します。ファイルはリクエストのメモリ内で処理されます。
- **ウイルススキャン**：証明書ごとにオフ / 手動 / 自動を設定でき、VirusTotal と MetaDefender Cloud に対応。
- **多形式クライアント**：1 コマンドで PE / EFI / SYS、JAR、APK v2+v3、PDF、Office OOXML、`.cat`、`.ko`、分離 `.p7s`、RPM / DEB / AppImage に対応。Windows と Linux に GUI と CLI があります。
- **管理画面とユーザーポータル**：ユーザー、資格情報、Key、署名ログを管理。ユーザーは Key の作成と使用量確認が可能。クォータ、キャプチャ、登録、パスワード再設定に対応。
- **中国語 / 英語 + ライト / ダークテーマ**、サーバーサイドレンダリングでフロントエンドのビルドは不要。

## クライアント

Windows / Linux × x64 / arm64 × GUI / CLI の 8 成果物を [Releases](https://github.com/PIKACHUIM/CertumSigner/releases) で配布しています（GitHub Actions でビルド）。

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
