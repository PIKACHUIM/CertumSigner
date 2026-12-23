# 클라이언트 다운로드 및 사용

Windows와 Linux를 지원하는 C++17 클라이언트로 CLI와 GUI가 있습니다. 형식별 처리는 모두 로컬에서 수행하며 "RSA 다이제스트 서명"만 Worker로 보냅니다.

## 다운로드

| 플랫폼 \ 아키텍처 | x64 | arm64 |
| --- | --- | --- |
| Windows (GUI / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux (GTK3 / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

링크는 최신 정식 버전을 가리킵니다. 최신 개발 빌드는 [`beta` 프리릴리스](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta)에서 받을 수 있습니다. Windows 빌드는 OpenSSL을 정적 링크합니다.

## GUI 3단계

1. 서버 URL, 이메일, 비밀번호를 입력해 로그인합니다.
2. Key는 플랫폼과 동기화됩니다. 평문은 로컬에서 생성되고 플랫폼에는 SHA-256과 접두사만 전송됩니다. Key 페이지에서 사용, 재발급, 삭제가 가능합니다.
3. 파일을 창에 끌어다 놓아 일괄 서명합니다. 상태는 대기 / 검사 중 / 서명 중 / 성공 / 실패 / 건너뜀으로 표시됩니다. `검증`은 PE / JAR / APK에 WinVerifyTrust를, PDF / Office / `.cat` / `.ko` / 분리 서명에는 내장 검사를 사용합니다.

## 명령줄

```bash
# 한 번 설정
certumsigner config --server https://sign.example.com --api-key csk_xxx

# 서명
certumsigner sign app.exe                    # SHA-256 + 타임스탬프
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

# 스마트 카드 프록시 서비스
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# 바이러스 검사(수동 업로드 모드)
certumsigner scan app.exe

# 확인
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

환경 변수 `CERTUM_SIGNER_SERVER`와 `CERTUM_SIGNER_API_KEY`가 설정 파일보다 우선합니다(CI에 유용).

## 소스에서 빌드

Windows 의존성: Visual Studio 2019+, OpenSSL 3.x, zlib. Linux 의존성: `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`.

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

GUI가 필요 없으면 `-DCS_BUILD_GUI=OFF`를 추가합니다.
