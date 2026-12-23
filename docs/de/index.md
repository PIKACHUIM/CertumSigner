---
layout: home

hero:
  name: CertumSigner
  text: Cloud-Signatur-Proxy + C++-Client
  tagline: Certum SimplySign in eine HTTP-Signatur-API verwandeln und PE / JAR / APK / PDF / Office / Kernelmodule und Linux-Pakete mit einem C++-Client signieren
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: Loslegen
      link: /de/guide/
    - theme: alt
      text: API-Referenz
      link: /de/api/
    - theme: alt
      text: Downloads
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: Cloud-Signatur-API
    details: Der Worker meldet sich mit E-Mail + TOTP bei Certum an und bietet die RSA-Signatur des Cloud-HSM hinter einem Bearer-Key an. Unterstützt Certum-Zugangsdaten, importierte X.509- / OpenPGP-Schlüssel und Proxy-Smartcards.
  - title: Lokaler Signaturaufbau
    details: Der Client berechnet Digests, baut Signaturen auf und schreibt sie zurück – für PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, Windows-Kataloge, Kernelmodule und Linux-Pakete.
  - title: Strenger Signiermodus
    details: Optional muss die komplette Datei hochgeladen werden; der Worker berechnet die Digests neu und prüft sie vor der Signatur. Dateien bleiben nur im Speicher der Anfrage.
  - title: Optionaler Virenscan
    details: Pro Zertifikat aus / manuell / automatisch, mit VirusTotal oder MetaDefender Cloud, zwischengespeichert per SHA-256 der Rohdatei.
---
