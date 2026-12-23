---
layout: home

hero:
  name: CertumSigner
  text: Прокси облачной подписи + C++-клиент
  tagline: Превратите Certum SimplySign в HTTP-API подписи и подписывайте PE / JAR / APK / PDF / Office / модули ядра и пакеты Linux с помощью C++-клиента
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: Начать
      link: /ru/guide/
    - theme: alt
      text: Справочник API
      link: /ru/api/
    - theme: alt
      text: Загрузки
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: Облачный API подписи
    details: Worker входит в Certum по email + TOTP и предоставляет RSA-подпись облачного HSM по Bearer-ключу. Поддерживаются учётные данные Certum, импортированные ключи X.509 / OpenPGP и прокси-смарт-карты.
  - title: Локальная сборка подписи
    details: Клиент вычисляет дайджесты, собирает и записывает подписи для PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, каталогов Windows, модулей ядра и пакетов Linux.
  - title: Строгий режим подписи
    details: По желанию требует загрузить весь файл, чтобы Worker пересчитал и проверил дайджесты перед подписью. Файлы обрабатываются только в памяти запроса.
  - title: Необязательная антивирусная проверка
    details: Выкл / вручную / автоматически для каждого сертификата с VirusTotal или MetaDefender Cloud, с кэшем по SHA-256 исходного файла.
---
