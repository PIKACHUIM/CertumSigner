# Descarga y uso del cliente

Cliente C++17 para Windows y Linux con CLI e interfaz gráfica. Todo el procesamiento de formatos ocurre en local; solo "firmar este resumen RSA" se envía al Worker.

## Descargas

| Plataforma \ arquitectura | x64 | arm64 |
| --- | --- | --- |
| Windows (GUI / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux (GTK3 / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

Los enlaces apuntan a la última versión estable. Para compilaciones de desarrollo usa la [preversión `beta`](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta). Las compilaciones de Windows enlazan OpenSSL estáticamente.

## Interfaz gráfica en tres pasos

1. Inicia sesión con la URL del servidor, correo y contraseña.
2. Las claves se sincronizan con la plataforma. El secreto se genera localmente; la plataforma solo recibe el hash SHA-256 y el prefijo. Desde la página de claves puedes usar, rotar o eliminar.
3. Arrastra archivos a la ventana para firmar por lotes. Los estados son en cola / analizando / firmando / firmado / error / omitido. `Verificar` usa WinVerifyTrust para PE / JAR / APK y comprobaciones internas para PDF / Office / `.cat` / `.ko` / firmas separadas.

## Línea de comandos

```bash
# configurar una vez
certumsigner config --server https://sign.example.com --api-key csk_xxx

# firmar
certumsigner sign app.exe                    # SHA-256 + marca de tiempo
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

# servicio proxy de tarjeta inteligente
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# análisis antivirus (modo manual)
certumsigner scan app.exe

# comprobar
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

Las variables `CERTUM_SIGNER_SERVER` y `CERTUM_SIGNER_API_KEY` tienen prioridad sobre el archivo de configuración (útil en CI).

## Compilar desde el código fuente

Dependencias en Windows: Visual Studio 2019+, OpenSSL 3.x, zlib. En Linux: `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`.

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

Sin interfaz gráfica: añade `-DCS_BUILD_GUI=OFF`.
