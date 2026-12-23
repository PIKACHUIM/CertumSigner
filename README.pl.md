<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy podpisywania w chmurze i klient C++ dla Certum SimplySign</em></p>
  <p>Działa na Cloudflare Workers: podpisuj pliki lokalnie bez SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | Polski

[Dokumentacja](https://certum.opkg.cn/pl/) · [Pobieranie](https://github.com/PIKACHUIM/CertumSigner/releases) · [Szybkie wdrożenie](#szybkie-wdrożenie) · [Licencja](LICENSE)

</div>

---

CertumSigner przenosi chmurowe podpisywanie Certum SimplySign na Cloudflare Workers i używa klienta C++ do lokalnego składania podpisu oraz zapisu plików.

Worker loguje się do Certum przez email + TOTP, pobiera kartę i certyfikat, a podpisywanie udostępnia jako API HTTP z kluczem Bearer. Klient liczy skróty i składa podpisy dla PE, JAR, APK, PDF, Office, katalogów Windows, modułów jądra i pakietów Linux. Oprócz danych Certum panel obsługuje import kluczy prywatnych X.509 / OpenPGP oraz kartę inteligentną proxy przez `certumsigner proxy`.

Pełna dokumentacja: **https://certum.opkg.cn/pl/** (wdrożenie, API, klient, bezpieczeństwo, testy).

## Szybkie wdrożenie

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Najpierw zrób fork repozytorium, potem kliknij przycisk. W `worker/wrangler.jsonc` zmień id KV i domenę; po wdrożeniu otwórz `/admin` i utwórz konto administratora. Aktualizacje:

```bash
cd worker
npm install
npx wrangler deploy
```

Ręczne wdrożenie, wiele instancji i konfiguracja: zobacz [Wdrożenie](https://certum.opkg.cn/pl/guide/).

## Funkcje

- **API podpisywania w chmurze**: dane Certum, zaimportowane klucze prywatne X.509 / OpenPGP i karta inteligentna proxy; SHA-1 / SHA-256 / SHA-384 / SHA-512, do 16 skrótów na wywołanie.
- **Tryb ścisłego podpisywania**: wymaga przesłania całego pliku, aby Worker przeliczył i zweryfikował skróty przed podpisaniem. Pliki są przetwarzane tylko w pamięci żądania.
- **Skanowanie antywirusowe**: wyłączone / ręczne / automatyczne dla certyfikatu, z VirusTotal i MetaDefender Cloud.
- **Klient wielu formatów**: jedna komenda dla PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, osobnego `.p7s`, RPM / DEB / AppImage; GUI i CLI w Windows i Linux.
- **Panel i portal użytkownika**: zarządzanie użytkownikami, danymi, kluczami i logami podpisów; użytkownicy tworzą klucze i sprawdzają użycie; limity, captcha, rejestracja i reset hasła.
- **Chiński / angielski + jasny / ciemny motyw**, renderowanie po stronie serwera bez budowania frontendu.

## Klient

8 artefaktów Windows / Linux × x64 / arm64 × GUI / CLI na [Releases](https://github.com/PIKACHUIM/CertumSigner/releases), budowanych przez GitHub Actions.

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
