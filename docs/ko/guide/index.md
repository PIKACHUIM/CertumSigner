# 개요 및 배포

Certum SimplySign은 다이제스트에 대한 RSA 서명만 제공합니다. 일반적으로 SimplySign Desktop이 설치된 Windows에서 signtool을 실행하고 일회용 비밀번호를 직접 입력해야 합니다.

CertumSigner는 Cloudflare Workers에서 SimplySign 서명 흐름을 중계합니다. Worker는 로컬의 SimplySign Desktop을 대신해 Certum 계정으로 로그인하고 클라우드 서명을 중계하며, 클라이언트는 HTTP API로 PE, JAR, APK, PDF, Office, Windows 카탈로그, 커널 모듈, Linux 패키지의 서명을 요청합니다.

2.0부터는 가져온 X.509 / OpenPGP 개인 키와 프록시 스마트 카드(로컬 `certumsigner proxy`가 HTTPS + X25519 서명 제공)도 자격 증명으로 사용할 수 있으며, 인증서 용도별로 허용 형식을 제한합니다.

## 구조

```
Cloudflare Worker (Hono + KV) ──► Certum 클라우드 서명
    │  이메일 + TOTP 로그인, 카드 / 인증서 조회, POST 다이제스트 → RSA 서명
    ▼
C++ 클라이언트 (Windows Win32 / Linux GTK3 + CLI)
    다이제스트 계산 → 서명 요청 → 서명 조립 → 파일 기록
```

## 빠른 배포

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

배포 버튼을 누르기 전에 저장소를 Fork하세요. `worker/wrangler.jsonc`에서 KV namespace id와 사용자 지정 도메인 라우트를 변경합니다. 배포 후 `/admin`을 열어 관리자 계정을 만듭니다. 일상 업데이트:

```bash
cd worker
npm install
npx wrangler deploy
```

로컬 개발과 다중 인스턴스 배포는 [배포 및 설정](/guide/deploy)을 참고하세요.

## 기능

- 네 가지 자격 증명: Certum 클라우드(이메일 + TOTP 시드 + 인증서 SHA-1), X.509 개인 키, OpenPGP RSA 개인 키, 프록시 스마트 카드.
- 지원 형식: PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, 분리 서명 `.p7s`, RPM / DEB / AppImage.
- 해시 알고리즘: SHA-1 / SHA-256 / SHA-384 / SHA-512, 호출당 최대 16개 다이제스트.
- 인증서별 바이러스 검사(선택) 및 `POST /v1/sign/file`을 통한 엄격 서명 모드.
- 관리 화면, 사용자 포털, 할당량, 캡차, 가입 및 비밀번호 재설정(Resend).

## 보안 및 제한

- API Key는 SHA-256 해시만 저장합니다. 새 클라이언트는 평문을 로컬에서 생성합니다.
- OTP 시드는 KV 자격 증명 레코드에 보관되며 클라이언트로 전송되지 않습니다.
- 비밀번호는 PBKDF2-HMAC-SHA256(10,000회)으로 저장하고 세션은 KV에서 폐기할 수 있습니다.
- Certum EV 카드는 SHA-1 다이제스트를 거부합니다(`digest_algorithm_unsupported`).
- 통계는 KV 읽기-수정-쓰기 방식이라 동시 부하가 높으면 카운트가 유실될 수 있습니다.
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage는 현재 SHA-256만 사용하며, APK와 Office 서명에는 RFC3161 타임스탬프가 없습니다.
- VirusTotal 공개 API는 샘플을 공개 코퍼스에 추가하며 상업적 사용이 허용되지 않습니다.
