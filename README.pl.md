<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy podpisywania w chmurze i klient C++ dla Certum SimplySign</em></p>
  <p>Proxy Cloudflare Workers; lokalne podpisywanie bez SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md)<br />[Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | Polski

[Dokumentacja](https://certum.opkg.cn/pl/) · [Pobieranie](https://github.com/PIKACHUIM/CertumSigner/releases) · [Szybkie wdrożenie](#szybkie-wdrożenie) · [Licencja](LICENSE)

</div>

---

CertumSigner to proxy Cloudflare Workers i klient C++ dla Certum SimplySign.

Worker zastępuje lokalny SimplySign Desktop, loguje się na konto Certum i przekazuje podpisywanie w chmurze

Obsługa podpisywania PE, JAR, APK, PDF, Office, cat, modułów jądra i pakietów Linux.

Dane uwierzytelniające to konto Certum, zaimportowane klucze prywatne X.509 / OpenPGP lub karta inteligentna proxy.

## Szybkie wdrożenie

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Zrób fork repozytorium i ustaw własny id KV oraz domenę w `worker/wrangler.jsonc`. Po wdrożeniu otwórz `/admin` i utwórz konto administratora. Aktualizacja:

```bash
cd worker
npm install
npx wrangler deploy
```

Ręczne wdrożenie, wiele instancji i konfiguracja: zobacz [Wdrożenie](https://certum.opkg.cn/pl/guide/).

## Funkcje

- API podpisywania w chmurze: dane Certum, zaimportowane klucze prywatne X.509 / OpenPGP i karta inteligentna proxy; algorytmy SHA-1 / 256 / 384 / 512
- Opcjonalny tryb ścisłego podpisywania: przesyłany jest cały plik, Worker przelicza i weryfikuje skrót przed podpisaniem; pliki nie są zapisywane w trwałym magazynie.
- Skanowanie antywirusowe dla certyfikatu: wyłączone / ręczne / automatyczne, z VirusTotal i MetaDefender Cloud.
- Obsługa PE / EFI / SYS, JAR, APK v2+v3, PDF, Office, `.cat`, `.ko`, `.p7s`, RPM / DEB / AppImage
- Panel zarządza użytkownikami, danymi, kluczami i logami podpisów; obsługiwane są limity, captcha, rejestracja i reset hasła.
- Interfejs po chińsku / angielsku, jasny / ciemny motyw, renderowanie po stronie serwera bez budowania frontendu.

## Klient

Gotowe artefakty: [Releases](https://github.com/PIKACHUIM/CertumSigner/releases).

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # domyślnie SHA-256 + znacznik RFC3161
certumsigner sign app.apk --detached      # podpis osobny
certumsigner verify app.exe               # weryfikacja lokalna lub WinVerifyTrust
```

GUI, wszystkie opcje, pola konfiguracji i budowanie: zobacz [Klient](https://certum.opkg.cn/pl/client/).

## Przykład API

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 znaki hex SHA-256>","algorithm":"sha256"}'
```

Wysyłanie pliku w trybie ścisłym i kody błędów: zobacz [Dokumentacja API](https://certum.opkg.cn/pl/api/).

## Dokumentacja

- [Przegląd](https://certum.opkg.cn/pl/guide/)
- [API i skanowanie antywirusowe](https://certum.opkg.cn/pl/api/)
- [Klient](https://certum.opkg.cn/pl/client/)
- [Dokumentacja](https://certum.opkg.cn/pl/reference/)

Błędy i propozycje: [Issues](https://github.com/PIKACHUIM/CertumSigner/issues) ; użycie i wdrożenie: [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions).

## Licencja

Udostępniane na [AGPL-3.0-or-later](LICENSE) (© 2026 pikachuren).

## Podziękowania

- [Certum SimplySign](https://www.certum.pl/) za usługę podpisywania w chmurze
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) za środowisko i framework
- [OpenSSL](https://www.openssl.org/), [libcurl](https://curl.se/libcurl/) i [GTK](https://www.gtk.org/) za klienta
