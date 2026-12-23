# Download e uso do cliente

Cliente C++17 para Windows e Linux com CLI e interface gráfica. Todo o processamento de formatos ocorre localmente; apenas "assinar este digest RSA" é enviado ao Worker.

## Downloads

| Plataforma \ arquitetura | x64 | arm64 |
| --- | --- | --- |
| Windows (GUI / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux (GTK3 / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

Os links apontam para a versão estável mais recente. Para builds de desenvolvimento use a [pré-versão `beta`](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta). Builds do Windows vinculam OpenSSL estaticamente.

## Interface gráfica em três passos

1. Entre com a URL do servidor, e-mail e senha.
2. As chaves são sincronizadas com a plataforma. O segredo é gerado localmente; a plataforma recebe apenas o hash SHA-256 e o prefixo. Na página de chaves é possível usar, renovar ou excluir.
3. Arraste arquivos para a janela para assinar em lote. Os estados são na fila / verificando / assinando / assinado / falhou / ignorado. `Verificar` usa WinVerifyTrust para PE / JAR / APK e verificações internas para PDF / Office / `.cat` / `.ko` / assinaturas destacadas.

## Linha de comando

```bash
# configure uma vez
certumsigner config --server https://sign.example.com --api-key csk_xxx

# assinar
certumsigner sign app.exe                    # SHA-256 + carimbo de tempo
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

# serviço proxy de cartão inteligente
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# verificação antivírus (modo manual)
certumsigner scan app.exe

# verificar
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

As variáveis `CERTUM_SIGNER_SERVER` e `CERTUM_SIGNER_API_KEY` têm prioridade sobre o arquivo de configuração (útil em CI).

## Compilar do código-fonte

Dependências no Windows: Visual Studio 2019+, OpenSSL 3.x, zlib. No Linux: `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`.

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

Sem interface gráfica: adicione `-DCS_BUILD_GUI=OFF`.
