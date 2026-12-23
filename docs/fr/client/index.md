# Téléchargement et utilisation du client

Client C++17 pour Windows et Linux, avec CLI et interface graphique. Tout le traitement des formats se fait localement ; seul « signer cette empreinte RSA » est envoyé au Worker.

## Téléchargements

| Plateforme \ architecture | x64 | arm64 |
| --- | --- | --- |
| Windows (GUI / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux (GTK3 / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

Les liens pointent vers la dernière version stable. Pour les builds de développement, voir la [préversion `beta`](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta). Les builds Windows lient OpenSSL statiquement.

## Interface graphique en trois étapes

1. Connectez-vous avec l'URL du serveur, l'e-mail et le mot de passe.
2. Les clés sont synchronisées avec la plateforme. Le secret est généré localement ; la plateforme ne reçoit que le hash SHA-256 et le préfixe. Utilisez, renouvelez ou supprimez les clés depuis la page dédiée.
3. Déposez des fichiers dans la fenêtre pour signer en lot. Les statuts sont en attente / analyse / signature / signé / échec / ignoré. `Vérifier` utilise WinVerifyTrust pour PE / JAR / APK et les contrôles intégrés pour PDF / Office / `.cat` / `.ko` / signatures détachées.

## Ligne de commande

```bash
# configuration unique
certumsigner config --server https://sign.example.com --api-key csk_xxx

# signature
certumsigner sign app.exe                    # SHA-256 + horodatage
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

# service proxy pour carte à puce
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# analyse antivirus (mode manuel)
certumsigner scan app.exe

# vérification
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

Les variables `CERTUM_SIGNER_SERVER` et `CERTUM_SIGNER_API_KEY` sont prioritaires sur le fichier de configuration (utile en CI).

## Compilation depuis les sources

Dépendances Windows : Visual Studio 2019+, OpenSSL 3.x, zlib. Dépendances Linux : `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`.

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

Sans interface graphique : ajoutez `-DCS_BUILD_GUI=OFF`.
