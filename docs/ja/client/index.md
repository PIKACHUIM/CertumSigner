# クライアントのダウンロードと使い方

Windows と Linux 向けの C++17 クライアントで、CLI と GUI があります。形式ごとの処理はすべてローカルで行われ、「RSA ダイジェストへの署名」だけを Worker に送ります。

## ダウンロード

| プラットフォーム \ アーキテクチャ | x64 | arm64 |
| --- | --- | --- |
| Windows（GUI / CLI） | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux（GTK3 / CLI） | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

リンクは最新の安定版を指します。最新の開発ビルドは [`beta` プレリリース](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta) を利用してください。Windows 版は OpenSSL を静的リンクしています。

## GUI の 3 ステップ

1. サーバー URL、メール、パスワードを入力してログインします。
2. Key はプラットフォームと同期されます。平文はローカルで生成され、プラットフォームには SHA-256 とプレフィックスだけが送られます。Key ページで使用、再発行、削除ができます。
3. ファイルをウィンドウにドロップして一括署名します。状態は待機 / スキャン中 / 署名中 / 成功 / 失敗 / スキップを表示します。`検証` は PE / JAR / APK に WinVerifyTrust、PDF / Office / `.cat` / `.ko` / 分離署名に組み込みチェックを使います。

## コマンドライン

```bash
# 一度だけ設定
certumsigner config --server https://sign.example.com --api-key csk_xxx

# 署名
certumsigner sign app.exe                    # SHA-256 + タイムスタンプ
certumsigner sign dist/ --recursive --yes
certumsigner sign app.exe --sha256 --sha384
certumsigner sign lib.jar
certumsigner sign app.apk
certumsigner sign doc.pdf
certumsigner sign report.docx
certumsigner sign driver.cat
certumsigner sign module.ko
certumsigner sign app.exe --detached
certumsigner sign pkg.deb

# スマートカードプロキシサービス
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# ウイルススキャン（手動アップロードモード）
certumsigner scan app.exe

# 確認
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

環境変数 `CERTUM_SIGNER_SERVER` と `CERTUM_SIGNER_API_KEY` は設定ファイルより優先されます（CI 向け）。

## ソースからビルド

Windows の依存: Visual Studio 2019+、OpenSSL 3.x、zlib。Linux の依存: `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`。

```bash
# Linux
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
sudo cmake --install build
```

```powershell
# Windows（vcpkg）
vcpkg install openssl:x64-windows zlib:x64-windows
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=C:\vcpkg\scripts\buildsystems\vcpkg.cmake
cmake --build build --config Release
```

GUI 不要の場合は `-DCS_BUILD_GUI=OFF` を追加します。
