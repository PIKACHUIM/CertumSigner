# Download e uso del client

Client C++17 per Windows e Linux con CLI e interfaccia grafica. Tutta la lavorazione dei formati avviene in locale; solo "firma questo digest RSA" viene inviato al Worker.

## Download

| Piattaforma \ architettura | x64 | arm64 |
| --- | --- | --- |
| Windows (GUI / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux (GTK3 / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

I link puntano all'ultima versione stabile. Per le build di sviluppo usa la [pre-release `beta`](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta). Le build Windows collegano OpenSSL staticamente.

## Interfaccia grafica in tre passi

1. Accedi con URL del server, email e password.
2. Le chiavi vengono sincronizzate con la piattaforma. Il segreto è generato localmente; la piattaforma riceve solo hash SHA-256 e prefisso. Dalla pagina delle chiavi puoi usarle, rinnovarle o eliminarle.
3. Trascina i file nella finestra per firmarli in batch. Gli stati sono in attesa / scansione / firma / firmato / errore / saltato. `Verifica` usa WinVerifyTrust per PE / JAR / APK e controlli integrati per PDF / Office / `.cat` / `.ko` / firme separate.

## Riga di comando

```bash
# configura una volta
certumsigner config --server https://sign.example.com --api-key csk_xxx

# firma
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

# servizio proxy per smart card
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# scansione antivirus (modalità manuale)
certumsigner scan app.exe

# verifica
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

Le variabili `CERTUM_SIGNER_SERVER` e `CERTUM_SIGNER_API_KEY` hanno priorità sul file di configurazione (utile in CI).

## Compilazione dai sorgenti

Dipendenze Windows: Visual Studio 2019+, OpenSSL 3.x, zlib. Linux: `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`.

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

Senza interfaccia grafica: aggiungi `-DCS_BUILD_GUI=OFF`.
