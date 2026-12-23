---
layout: home

hero:
  name: CertumSigner
  text: Proxy podpisywania w chmurze + klient C++
  tagline: Zamień Certum SimplySign w API HTTP do podpisywania i podpisuj PE / JAR / APK / PDF / Office / moduły jądra oraz pakiety Linux klientem C++
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: Zacznij
      link: /pl/guide/
    - theme: alt
      text: Dokumentacja API
      link: /pl/api/
    - theme: alt
      text: Pobieranie
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: API podpisywania w chmurze
    details: Worker loguje się do Certum przez email + TOTP i udostępnia podpis RSA z chmurowego HSM za kluczem Bearer. Obsługuje dane Certum, zaimportowane klucze X.509 / OpenPGP i karty inteligentne proxy.
  - title: Lokalne składanie podpisu
    details: Klient liczy skróty, składa i zapisuje podpisy dla PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, katalogów Windows, modułów jądra i pakietów Linux.
  - title: Tryb ścisłego podpisywania
    details: Opcjonalnie wymaga przesłania całego pliku, aby Worker przeliczył i zweryfikował skróty przed podpisaniem. Pliki są przetwarzane tylko w pamięci żądania.
  - title: Opcjonalne skanowanie antywirusowe
    details: Wyłączone / ręczne / automatyczne dla każdego certyfikatu z VirusTotal lub MetaDefender Cloud, z pamięcią podręczną SHA-256 pliku źródłowego.
---
