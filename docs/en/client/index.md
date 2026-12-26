# Client download and usage

A C++17 client for Windows and Linux with CLI and GUI frontends. All format work happens locally; only "sign this RSA digest" is sent to the Worker.

## Downloads

Every GUI and CLI artifact is a single file, with an additional Inno Setup installer for Windows x64.

| Platform \ arch | x64 | a64 |
| --- | --- | --- |
| Windows (GUI / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-x64-gui.exe) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-x64-cli.exe) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-a64-gui.exe) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-a64-cli.exe) |
| Linux (GTK3 / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.AppImage) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-a64-gui.AppImage) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-a64-cli) |

Links follow the latest stable release. Windows x64 ships as a [single-file portable `certumsigner-winnt-x64-gui.exe`](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-x64-gui.exe) and an [Inno Setup installer `certumsigner-winnt-x64-setup.exe`](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-x64-setup.exe). Check for updates in Settings: the portable copy replaces itself, and the installed copy downloads and runs the new installer.

## GUI in three steps

1. Sign in with the server URL, email and password.
2. Keys are synced with the platform. The secret is generated locally; the platform only receives the SHA-256 hash and prefix. Use, rotate or delete keys from the keys page.
3. Drop files into the window to batch sign. Status shows queued / scanning / signing / signed / failed / skipped. `Verify` uses WinVerifyTrust for PE / JAR / APK and built-in checks for PDF / Office / `.cat` / `.ko` / detached signatures.

## Command line

```bash
# configure once
certumsigner config --server https://sign.example.com --api-key csk_xxx

# sign
certumsigner sign app.exe                    # SHA-256 + timestamp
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

# proxy smart card service
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# malware scan (manual upload mode)
certumsigner scan app.exe

# inspect
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

`CERTUM_SIGNER_SERVER` and `CERTUM_SIGNER_API_KEY` override the config file (useful in CI).

## Build from source

Windows dependencies: Visual Studio 2019+, OpenSSL 3.x, zlib. Linux dependencies: `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`.

```bash
# Linux
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
sudo cmake --install build
```

```powershell
# Windows (vcpkg)
vcpkg install openssl:x64-windows zlib:x64-windows
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=C:\vcpkg\scripts\buildsystems\vcpkg.cmake
cmake --build build --config Release
```

No GUI: add `-DCS_BUILD_GUI=OFF`.
