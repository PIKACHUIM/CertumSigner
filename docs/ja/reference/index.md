# リファレンス

## Certum プロトコル解析

Worker の実装はリバースエンジニアリングで判明した Certum SimplySign プロトコルに基づいています。

- ログインは CAS / OAuth2 認可フローで、メールと 6 桁の TOTP（既定は SHA-256 シード、パスワードではない）を使用します。
- カードと証明書は `/card/v1/...` 配下の非同期 `atom:link` タスクポーリングで取得します。
- 署名は `/card/v1/cards/<serial>/certificates/signature` にダイジェストを送信して結果をポーリングします。RSA-4096 の署名は 512 バイト（1024 桁の 16 進文字）です。
- クライアントは各形式の署名（PE PKCS#7/Authenticode、JAR CMS、APK v2+v3 ブロック、PDF 増分更新、Office OPC、`.cat`、`.ko`、分離 CMS、OpenPGP パッケージ）を組み立てます。

中国語の詳細なプロトコルメモは [`/certum-api/`](/certum-api/) にあります。

## リリース

| トリガー | 結果 |
| --- | --- |
| `v*` タグをプッシュ | 8 個の成果物をビルドし正式リリース（Latest）を公開 |
| クライアント変更が `main` にマージ | `beta` プレリリースを更新 |
| `Release` ワークフローを手動実行 | 入力したタグで正式版を公開 |

Windows の `certumsigner.exe` は CI で Finnox Tech Ltd の Certum クラウド証明書により署名されます（`certumsigner sign` 自身を使用、Secrets に `CERTUM_SIGNER_SERVER` と `CERTUM_SIGNER_API_KEY` が必要）。

## 検証状況

- Worker: `tsc --noEmit` が通り、125 件のテストが成功。TOTP RFC 6238 ベクター、multipart 解析、エンコード / ハッシュ、KV ストア、パスワードハッシュ、実行時設定、スキャンポリシー、厳格モードのダイジェスト導出などを網羅。
- 実際の Certum 経路（2026-11、Windows x64）: メール + TOTP ログイン、EV 証明書取得、`/v1/sign` で実署名を取得し PE に書き込んだ後 `WinVerifyTrust` が有効と判定。実際の Certum タイムスタンプ付きでも有効。
- クライアント 2.0: MSVC 14.44 + Windows SDK 10.0.22621 で `/W4 /permissive-` 警告なし。Office DOCX は WindowsBase で検証、`.cat` はローカル検証と `signtool` 解析に成功、分離 `.p7s` 検証、プロキシ署名と DEB/RPM/AppImage は gpg で確認。
- クライアント 1.5: Win32 GUI の流れを確認。JAR は JDK 21 `jarsigner`、APK v2 + v3 は Android build-tools 34 `apksigner` で確認。厳格モード無効時は旧 v1.3.1 クライアントも互換。
- GitHub Actions: 4 プラットフォームのジョブが成功し、8 成果物名がダウンロードリンクと一致。
