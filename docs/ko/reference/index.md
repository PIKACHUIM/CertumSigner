# 참고

## Certum 프로토콜 분석

Worker 구현은 역공학으로 확인한 Certum SimplySign 프로토콜을 기반으로 합니다.

- 로그인은 CAS / OAuth2 인증 플로우이며 이메일과 6자리 TOTP(기본 SHA-256 시드, 비밀번호 아님)를 사용합니다.
- 카드와 인증서는 `/card/v1/...` 아래 비동기 `atom:link` 작업 폴링으로 조회합니다.
- 서명은 `/card/v1/cards/<serial>/certificates/signature`에 다이제스트를 전송하고 결과를 폴링합니다. RSA-4096 서명은 512바이트(1024자리 16진수)입니다.
- 클라이언트가 형식별 서명(PE PKCS#7/Authenticode, JAR CMS, APK v2+v3 블록, PDF 증분 업데이트, Office OPC, `.cat`, `.ko`, 분리 CMS, OpenPGP 패키지)을 조립합니다.

중국어 전체 프로토콜 문서는 [`/certum-api/`](/certum-api/)에 있습니다.

## 릴리스

| 트리거 | 결과 |
| --- | --- |
| `v*` 태그 푸시 | 8개 산출물 빌드 및 정식 릴리스(Latest) 게시 |
| 클라이언트 변경 사항이 `main`에 머지 | `beta` 프리릴리스 갱신 |
| `Release` 워크플로 수동 실행 | 입력한 태그로 정식 버전 게시 |

Windows `certumsigner.exe`는 CI에서 Finnox Tech Ltd의 Certum 클라우드 인증서로 `certumsigner sign` 자체를 통해 서명됩니다(Secret `CERTUM_SIGNER_SERVER`와 `CERTUM_SIGNER_API_KEY` 필요).

## 검증 상태

- Worker: `tsc --noEmit` 통과, 테스트 125개 성공. TOTP RFC 6238 벡터, multipart 파싱, 인코딩 / 해시, KV 저장소, 비밀번호 해시, 런타임 설정, 검사 정책, 엄격 모드 다이제스트 도출 등을 검증.
- 실제 Certum 경로(2026-11, Windows x64): 이메일 + TOTP 로그인, EV 코드 서명 인증서 조회, `/v1/sign`으로 실제 서명을 받아 PE에 기록 후 `WinVerifyTrust`가 유효로 판정. 실제 Certum 타임스탬프 포함도 유효.
- 클라이언트 2.0: MSVC 14.44 + Windows SDK 10.0.22621에서 `/W4 /permissive-` 경고 없음. Office DOCX는 WindowsBase로 검증, `.cat`은 로컬 검증 및 `signtool` 파싱 성공, 분리 `.p7s` 검증, 프록시 서명과 DEB/RPM/AppImage는 gpg로 확인.
- 클라이언트 1.5: Win32 GUI 흐름 확인. JAR은 JDK 21 `jarsigner`, APK v2 + v3는 Android build-tools 34 `apksigner`로 확인. 엄격 모드가 꺼져 있을 때 구버전 v1.3.1 클라이언트도 호환.
- GitHub Actions: 4개 플랫폼 작업 모두 성공, 8개 산출물 이름이 다운로드 링크와 일치.
