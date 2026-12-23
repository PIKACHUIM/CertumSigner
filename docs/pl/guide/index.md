# Przegląd i wdrożenie

Certum SimplySign oferuje tylko „podpisz skrót RSA”. Zwykle oznacza to signtool na Windows z SimplySign Desktop i ręczne wpisanie hasła jednorazowego.

CertumSigner przenosi cały łańcuch na Cloudflare Workers: Worker loguje się do Certum przez email + TOTP, pobiera kartę i certyfikat i udostępnia podpisywanie jako API HTTP z kluczem Bearer. Klient C++ oblicza skróty, składa podpis i zapisuje go w pliku. Od wersji 2.0 panel pozwala też zaimportować klucze prywatne X.509 / OpenPGP lub użyć karty inteligentnej proxy przez `certumsigner proxy`.

## Architektura

```
Cloudflare Worker (Hono + KV) ──► chmurowe podpisywanie Certum
    │  logowanie email + TOTP, karta / certyfikat, POST skrót → podpis RSA
    ▼
Klient C++ (Windows Win32 / Linux GTK3 + CLI)
    obliczenie skrótu → żądanie podpisu → złożenie → zapis pliku
```

## Szybkie wdrożenie

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Przed kliknięciem przycisku zrób fork repozytorium. W `worker/wrangler.jsonc` zmień id KV namespace i trasę własnej domeny. Po wdrożeniu otwórz `/admin` i utwórz konto administratora. Aktualizacje:

```bash
cd worker
npm install
npx wrangler deploy
```

Lokalny rozwój i wiele instancji opisano w [Wdrożenie i konfiguracja](/guide/deploy).

## Funkcje

- Cztery typy danych uwierzytelniających: chmura Certum (email + seed TOTP + SHA-1 certyfikatu), klucz prywatny X.509, klucz prywatny RSA OpenPGP i karta inteligentna proxy.
- Formaty: PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, osobny `.p7s`, RPM / DEB / AppImage.
- Algorytmy: SHA-1 / SHA-256 / SHA-384 / SHA-512, do 16 skrótów na wywołanie.
- Opcjonalne skanowanie antywirusowe dla certyfikatu oraz tryb ścisłego podpisywania przez `POST /v1/sign/file`.
- Panel administratora, portal użytkownika, limity, captcha, rejestracja i reset hasła (Resend).

## Bezpieczeństwo i ograniczenia

- Klucze API są przechowywane tylko jako skrót SHA-256; nowy klient generuje tekst jawny lokalnie.
- Seedy TOTP pozostają w rekordach KV i nigdy nie są wysyłane do klientów.
- Hasła używają PBKDF2-HMAC-SHA256 (10 000 iteracji); sesje można unieważnić w KV.
- Karty Certum EV odrzucają skróty SHA-1 (`digest_algorithm_unsupported`).
- Statystyki opierają się na odczycie-modyfikacji-zapisie w KV i mogą gubić liczniki przy dużym obciążeniu.
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage używają obecnie tylko SHA-256; podpisy APK i Office nie zawierają znacznika czasu RFC3161.
- Publiczne API VirusTotal dodaje próbki do publicznego korpusu i nie jest licencjonowane do użytku komercyjnego.
