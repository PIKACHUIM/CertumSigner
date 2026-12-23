---
layout: home

hero:
  name: CertumSigner
  text: HTTP signing proxy + C++ client
  tagline: Turn Certum SimplySign into an HTTP signing API, then sign PE / JAR / APK / PDF / Office / kernel modules and Linux packages with a C++ client
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: Get started
      link: /en/guide/
    - theme: alt
      text: API reference
      link: /en/api/
    - theme: alt
      text: Downloads
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: Cloud signing API
    details: The Worker signs in to Certum with email + TOTP and exposes HSM RSA signing behind a Bearer key. Supports Certum credentials, imported X.509 / OpenPGP keys and proxy smart cards.
  - title: Local signature assembly
    details: The client computes digests, builds and writes signatures for PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, Windows catalogs, kernel modules and Linux packages.
  - title: Strict signing mode
    details: Optionally require the complete file to be uploaded so the Worker recomputes and verifies digests before signing. Files are processed in request memory only.
  - title: Optional malware scanning
    details: Per-certificate off / manual / auto scanning with VirusTotal or MetaDefender Cloud, cached by raw-file SHA-256.
---
