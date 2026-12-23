# Client-Download und Nutzung

C++17-Client für Windows und Linux mit CLI und GUI. Die gesamte Formatverarbeitung läuft lokal; nur „diesen RSA-Digest signieren“ geht an den Worker.

## Downloads

| Plattform \ Architektur | x64 | arm64 |
| --- | --- | --- |
| Windows (GUI / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux (GTK3 / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

Links zeigen auf die neueste stabile Version. Entwicklungsstände gibt es in der [`beta`-Vorabversion](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta). Windows-Builds linken OpenSSL statisch.

## GUI in drei Schritten

1. Mit Server-URL, E-Mail und Passwort anmelden.
2. Keys werden mit der Plattform abgeglichen. Das Geheimnis entsteht lokal; die Plattform erhält nur SHA-256 und Präfix. Auf der Key-Seite lässt sich ein Key nutzen, erneuern oder löschen.
3. Dateien ins Fenster ziehen und stapelweise signieren. Status: wartend / scannt / signiert / erfolgreich / fehlgeschlagen / übersprungen. `Prüfen` nutzt WinVerifyTrust für PE / JAR / APK und eingebaute Prüfungen für PDF / Office / `.cat` / `.ko` / abgetrennte Signaturen.

## Kommandozeile

```bash
# einmalig konfigurieren
certumsigner config --server https://sign.example.com --api-key csk_xxx

# signieren
certumsigner sign app.exe                    # SHA-256 + Zeitstempel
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

# Proxy-Smartcard-Dienst
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# Virenscan (manueller Modus)
certumsigner scan app.exe

# Prüfen
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

`CERTUM_SIGNER_SERVER` und `CERTUM_SIGNER_API_KEY` überschreiben die Konfigurationsdatei (praktisch in CI).

## Aus dem Quellcode bauen

Windows-Abhängigkeiten: Visual Studio 2019+, OpenSSL 3.x, zlib. Linux: `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`.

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

Ohne GUI: `-DCS_BUILD_GUI=OFF` hinzufügen.
