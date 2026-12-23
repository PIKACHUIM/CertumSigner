# 用戶端下載與使用

C++17 用戶端支援 Windows 與 Linux，提供 CLI 與圖形介面。所有格式處理都在本機完成，只有「對這段 RSA 摘要簽章」會送到 Worker。

## 下載

| 平台 \ 架構 | x64 | arm64 |
| --- | --- | --- |
| Windows（GUI / CLI） | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux（GTK3 / CLI） | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

連結指向最新正式版；試用最新開發建置請見 [`beta` 預發布](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta)。Windows 版本靜態連結 OpenSSL。

## 圖形介面三步驟

1. 輸入伺服器網址、電子郵件與密碼登入。
2. Key 與平台同步。明文在本機產生，平台只收到 SHA-256 與前綴；可在 Key 頁面使用、換發或刪除。
3. 將檔案拖入視窗即可批次簽章，狀態顯示等待 / 掃描中 / 簽章中 / 成功 / 失敗 / 已略過。`驗證簽章` 對 PE / JAR / APK 使用 WinVerifyTrust，PDF / Office / `.cat` / `.ko` / 分離式使用本機檢查。

## 命令列

```bash
# 設定一次
certumsigner config --server https://sign.example.com --api-key csk_xxx

# 簽章
certumsigner sign app.exe                    # SHA-256 + 時間戳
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

# 代理智慧卡服務
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# 病毒掃描（手動上傳模式）
certumsigner scan app.exe

# 檢查
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

環境變數 `CERTUM_SIGNER_SERVER`、`CERTUM_SIGNER_API_KEY` 優先於設定檔，適合 CI。

## 從原始碼建置

Windows 相依：Visual Studio 2019+、OpenSSL 3.x、zlib。Linux 相依：`build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`。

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

不需要圖形介面可加上 `-DCS_BUILD_GUI=OFF`。
