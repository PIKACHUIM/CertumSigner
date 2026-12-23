# Pobieranie i używanie klienta

Klient C++17 dla Windows i Linux z CLI i GUI. Cała obsługa formatów odbywa się lokalnie; do Workera trafia tylko „podpisz ten skrót RSA”.

## Pobieranie

| Platforma \ architektura | x64 | arm64 |
| --- | --- | --- |
| Windows (GUI / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux (GTK3 / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

Linki wskazują najnowsze stabilne wydanie. Najnowsze kompilacje deweloperskie są w [wersji wstępnej `beta`](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta). Kompilacje Windows statycznie linkują OpenSSL.

## Interfejs graficzny w trzech krokach

1. Zaloguj się podając adres serwera, email i hasło.
2. Klucze są synchronizowane z platformą. Sekret jest generowany lokalnie; platforma otrzymuje tylko hash SHA-256 i prefiks. Na stronie kluczy można użyć, odnowić lub usunąć klucz.
3. Przeciągnij pliki do okna, aby podpisać je wsadowo. Statusy: oczekuje / skanowanie / podpisywanie / podpisano / błąd / pominięto. `Zweryfikuj` używa WinVerifyTrust dla PE / JAR / APK oraz wbudowanych kontroli dla PDF / Office / `.cat` / `.ko` / podpisów osobnych.

## Wiersz poleceń

```bash
# skonfiguruj raz
certumsigner config --server https://sign.example.com --api-key csk_xxx

# podpisywanie
certumsigner sign app.exe                    # SHA-256 + znacznik czasu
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

# usługa proxy karty inteligentnej
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# skanowanie antywirusowe (tryb ręczny)
certumsigner scan app.exe

# sprawdzenie
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

Zmienne `CERTUM_SIGNER_SERVER` i `CERTUM_SIGNER_API_KEY` mają pierwszeństwo przed plikiem konfiguracji (przydatne w CI).

## Kompilacja ze źródeł

Zależności Windows: Visual Studio 2019+, OpenSSL 3.x, zlib. Linux: `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`.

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

Bez GUI: dodaj `-DCS_BUILD_GUI=OFF`.
