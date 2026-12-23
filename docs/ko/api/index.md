# API 및 바이러스 검사

인증: `Authorization: Bearer csk_…` (`X-Api-Key`도 허용). Key에 바인딩된 자격 증명이 사용할 인증서를 결정합니다.

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64자리 SHA-256 16진수>","algorithm":"sha256"}'
```

일괄 요청(최대 16개 다이제스트):

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm`은 `sha256`(기본) / `sha1` / `sha384` / `sha512`를 지원합니다. `file.sha256`은 인증서에 바이러스 검사가 필수일 때만 필요합니다.

성공 응답에는 `ok`, `algorithm`, `signatures`, `certificate`(`pem`, `chain`, `serial`, `fingerprint256`), `credential`, `meta`가 포함됩니다. 오류는 `{"ok":false,"error":{"code":"...","message":"..."}}` 형식입니다.

엄격 서명 모드가 켜지면 `/v1/sign`은 `403 artifact_binding_required`를 반환하므로 `/v1/sign/file`을 사용해야 합니다.

## `POST /v1/sign/file`

`multipart/form-data`로 `file`과 `meta`(JSON)를 전송합니다. Worker는 원본 SHA-256을 다시 계산하고 검사를 강제하며, 업로드된 바이트에서 실제 다이제스트를 도출해 `digest`와 대조하고 서버가 도출한 다이제스트만 서명합니다. 파일은 요청 메모리에서만 처리됩니다.

`meta` 예시:

```json
{"format":"pe","algorithm":"sha256","digest":"<Authenticode SHA-256 hex>"}
```

```json
{"format":"jar","algorithm":"sha256","manifest":"<base64 MANIFEST.MF>","sf":"<base64 CERT.SF>","digest":"<SHA-256 of signedAttributes hex>"}
```

```json
{"format":"apk","algorithm":"sha256","signers":[
  {"scheme":"v2","signedData":"<base64 signedData>","digest":"<SHA-256 of signedData>"},
  {"scheme":"v3","signedData":"<base64 signedData>","digest":"<SHA-256 of signedData>"}
]}
```

## 클라이언트 API

| 엔드포인트 | 설명 |
| --- | --- |
| `POST /api/client/login` | 이메일 + 비밀번호로 세션 토큰, Key, 인증서 목록 획득 |
| `GET /api/client/captcha` | 4자리 숫자 이미지 캡차 |
| `GET /api/client/session` | 토큰 검증 및 Key / 인증서 반환 |
| `POST /api/client/logout` | 현재 토큰 폐기 |
| `GET /api/client/keys` | Key 목록 |
| `POST /api/client/keys` | Key 생성(클라이언트 생성 `hash` + `prefix`, 구버전은 서버가 평문을 한 번 반환) |
| `POST /api/client/keys/:id/reveal` | Key 재발급 |
| `DELETE /api/client/keys/:id` | 모든 기기에서 Key 삭제 |

## 기타 API

| 엔드포인트 | 설명 |
| --- | --- |
| `GET /v1/certificate` | 현재 서명 인증서 PEM 및 선택적 체인 |
| `GET /v1/whoami` | Key 소유자, 할당량, 오늘 사용량, 바인딩된 자격 증명 |
| `GET /v1/stats` | 전체 통계 및 본인 / 계정 사용량 |
| `GET /v1/scan/policy` | 적용 검사 모드, 위험 한도, 제공자, 업로드 한도, `strictSigning` |
| `GET /v1/scan/check?sha256=` | 원본 파일 해시 조회 |
| `POST /v1/scan/upload?sha256=&name=` | Worker 경유 업로드, `analysisId` 반환 |
| `GET /v1/scan/analysis/:id` | 검사 결과 폴링(20초 제한) |
| `POST /v1/timestamp` | RFC3161 프록시: TSQ 입력, TSR 출력 |
| `GET /health` | 상태 확인 |

## 바이러스 검사 및 엄격 모드

검사 정책은 인증서마다 설정합니다: 끄기 / 수동 업로드 / 자동 업로드, 허용 최대 위험 수준. 위험 = 악성 엔진 수 + 의심 엔진 수(`0`은 모두 정상).

**엄격 서명 모드**(기본 꺼짐): 인증서 수준 "끄기"가 무시되고 모든 서명에 깨끗한 검사 결과가 필요하며 `POST /v1/sign/file`만 허용됩니다. 클라이언트 직접 업로드와 상호 배타적입니다. 이 모드를 켜면 1.4.0 이전 클라이언트는 `/v1/sign`에서 `403 artifact_binding_required`를 받습니다.

제공자: VirusTotal(분당 4회, 일 500회; 32 MB 직접, 650 MB 대용량 채널)와 MetaDefender Cloud(일 약 1000회 해시 조회, 150회 검사; 750 MB). Worker 경유 업로드는 `scanMaxUploadMb`(기본 100 MB)와 Cloudflare 영역 인바운드 한도로 제한됩니다.
