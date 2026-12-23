---
layout: home

hero:
  name: CertumSigner
  text: Proxy di firma cloud + client C++
  tagline: Trasforma Certum SimplySign in un'API HTTP di firma e firma PE / JAR / APK / PDF / Office / moduli kernel e pacchetti Linux con un client C++
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: Inizia
      link: /it/guide/
    - theme: alt
      text: Riferimento API
      link: /it/api/
    - theme: alt
      text: Download
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: API di firma cloud
    details: Il Worker accede a Certum con email + TOTP ed espone la firma RSA dell'HSM cloud dietro una chiave Bearer. Supporta credenziali Certum, chiavi X.509 / OpenPGP importate e smart card proxy.
  - title: Assemblaggio locale delle firme
    details: Il client calcola i digest, assembla e scrive le firme per PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, cataloghi Windows, moduli kernel e pacchetti Linux.
  - title: Modalità firma rigorosa
    details: Può richiedere il caricamento del file completo affinché il Worker ricalcoli e verifichi i digest prima di firmare. I file restano solo in memoria della richiesta.
  - title: Scansione antivirus opzionale
    details: Disattivata / manuale / automatica per certificato con VirusTotal o MetaDefender Cloud, con cache per SHA-256 del file originale.
---
