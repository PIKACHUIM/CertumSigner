<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Certum SimplySign 클라우드 서명 프록시와 C++ 클라이언트</em></p>
  <p>Cloudflare Workers에서 실행되며 SimplySign Desktop 없이 로컬에서 서명할 수 있습니다.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | 한국어 | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[문서](https://certum.opkg.cn/ko/) · [클라이언트 다운로드](https://github.com/PIKACHUIM/CertumSigner/releases) · [빠른 배포](#빠른-배포) · [라이선스](LICENSE)

</div>

---

CertumSigner는 Certum SimplySign의 클라우드 서명 기능을 Cloudflare Workers로 옮기고 C++ 클라이언트로 로컬 서명 조립과 파일 기록을 처리합니다.

Worker는 이메일 + TOTP로 Certum에 로그인해 카드와 인증서를 가져오고 서명을 Bearer Key가 포함된 API로 노출합니다. 클라이언트는 다이제스트를 계산하고 서명을 조립하며 PE, JAR, APK, PDF, Office, Windows 카탈로그, 커널 모듈, Linux 패키지를 지원합니다. Certum 클라우드 자격 증명 외에도 X.509 / OpenPGP 개인 키 가져오기와 로컬 `certumsigner proxy`를 통한 스마트 카드 프록시를 지원합니다.

전체 문서는 **https://certum.opkg.cn/ko/**에 있습니다(배포, API, 클라이언트, 보안, 검증 기록).

## 빠른 배포

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

저장소를 먼저 Fork한 뒤 배포 버튼을 누르고, `worker/wrangler.jsonc`의 KV id와 도메인을 자신의 값으로 바꿉니다. 배포 후 `/admin`을 열어 관리자 계정을 설정합니다. 일상 업데이트:

```bash
cd worker
npm install
npx wrangler deploy
```

수동 배포, 다중 인스턴스, 관리 화면 설정은 [문서](https://certum.opkg.cn/ko/guide/)를 참고하세요.

## 주요 기능

- **클라우드 서명 API**：Certum 클라우드 자격 증명, 가져온 X.509 / OpenPGP 개인 키, 프록시 스마트 카드. SHA-1 / SHA-256 / SHA-384 / SHA-512, 호출당 최대 16개 다이제스트.
- **엄격 서명 모드**：전체 파일 업로드를 강제해 Worker가 다이제스트를 다시 계산하고 대조한 뒤 서명합니다. 파일은 요청 메모리에서만 처리됩니다.
- **바이러스 검사**：인증서별로 끄기 / 수동 / 자동 설정, VirusTotal과 MetaDefender Cloud 지원.
- **다중 형식 클라이언트**：한 명령으로 PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, 분리 `.p7s`, RPM / DEB / AppImage 지원. Windows와 Linux 모두 GUI와 CLI 제공.
- **관리 화면과 사용자 포털**：사용자, 자격 증명, Key, 서명 로그 관리. 사용자가 Key를 만들고 사용량 확인 가능. 할당량, 캡차, 가입, 비밀번호 재설정 지원.
- **중국어 / 영어 + 라이트 / 다크 테마**, 서버 사이드 렌더링으로 프런트엔드 빌드 불필요.

## 클라이언트

Windows / Linux × x64 / arm64 × GUI / CLI 총 8개 산출물을 [Releases](https://github.com/PIKACHUIM/CertumSigner/releases)에서 배포합니다(GitHub Actions 빌드).

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # 기본값 SHA-256 + RFC3161 타임스탬프
certumsigner sign app.apk --detached      # 분리 서명
certumsigner verify app.exe               # 로컬 검증 또는 WinVerifyTrust
```

GUI, 전체 옵션, 설정 항목, 소스 빌드는 [클라이언트 문서](https://certum.opkg.cn/ko/client/)를 참고하세요.

## API 예시

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64자리 SHA-256 16진수>","algorithm":"sha256"}'
```

엄격 모드 파일 업로드와 오류 코드는 [API 참고](https://certum.opkg.cn/ko/api/)를 확인하세요.

## 문서

- [개요](https://certum.opkg.cn/ko/guide/)
- [API 및 바이러스 검사](https://certum.opkg.cn/ko/api/)
- [클라이언트](https://certum.opkg.cn/ko/client/)
- [참고](https://certum.opkg.cn/ko/reference/)

버그와 제안은 [Issues](https://github.com/PIKACHUIM/CertumSigner/issues), 사용 및 배포 논의는 [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions)에 남겨 주세요.

## 라이선스

[AGPL-3.0-or-later](LICENSE)로 배포합니다(© 2026 pikachuren).

## 크레딧

- [Certum SimplySign](https://www.certum.pl/)：클라우드 서명 서비스
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/)：런타임과 프레임워크
- [OpenSSL](https://www.openssl.org/), [libcurl](https://curl.se/libcurl/), [GTK](https://www.gtk.org/)：클라이언트
