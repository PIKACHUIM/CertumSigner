---
layout: home

hero:
  name: CertumSigner
  text: 클라우드 서명 프록시 + C++ 클라이언트
  tagline: Certum SimplySign을 HTTP 서명 API로 바꾸고 C++ 클라이언트로 PE / JAR / APK / PDF / Office / 커널 모듈 / Linux 패키지에 서명합니다
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: 시작하기
      link: /ko/guide/
    - theme: alt
      text: API 참고
      link: /ko/api/
    - theme: alt
      text: 다운로드
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: 클라우드 서명 API
    details: Worker가 이메일 + TOTP로 Certum에 로그인하고 클라우드 HSM의 RSA 서명을 Bearer Key API로 제공합니다. Certum 자격 증명, 가져온 X.509 / OpenPGP 키, 프록시 스마트 카드를 지원합니다.
  - title: 로컬 서명 조립
    details: 클라이언트가 다이제스트 계산, 서명 조립, 파일 덮어쓰기를 담당합니다. PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, Windows 카탈로그, 커널 모듈, Linux 패키지를 지원합니다.
  - title: 엄격 서명 모드
    details: 전체 파일 업로드를 요구해 Worker가 다이제스트를 다시 계산하고 대조한 뒤 서명합니다. 파일은 요청 메모리에서만 처리됩니다.
  - title: 선택적 바이러스 검사
    details: 인증서별로 끄기 / 수동 / 자동을 설정할 수 있으며 VirusTotal과 MetaDefender Cloud를 지원합니다. 결과는 원본 파일 SHA-256으로 캐시됩니다.
---
