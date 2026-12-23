# Dokumentacja

## Notatki o protokole Certum

Implementacja Workera opiera się na protokole Certum SimplySign pozyskanym przez inżynierię odwrotną:

- Logowanie używa przepływu autoryzacji CAS / OAuth2 z emailem i 6-cyfrowym kodem TOTP (domyślnie seed SHA-256, nie hasło).
- Karty i certyfikaty pobierane są przez asynchroniczne odpytywanie zadań `atom:link` w `/card/v1/...`.
- Podpisywanie wysyła skróty na `/card/v1/cards/<serial>/certificates/signature` i odpytuje wynik; podpisy RSA-4096 mają 512 bajtów (1024 znaki hex).
- Klient składa podpis właściwy dla formatu (PE PKCS#7/Authenticode, JAR CMS, bloki APK v2+v3, aktualizacja przyrostowa PDF, Office OPC, `.cat`, `.ko`, osobny CMS, pakiety OpenPGP).

Pełne notatki o protokole (po chińsku) są na [`/certum-api/`](/certum-api/).

## Wydania

| Wyzwalacz | Wynik |
| --- | --- |
| Wypchnięcie tagu `v*` | Buduje 8 artefaktów i publikuje stabilne wydanie (Latest) |
| Zmiany klienta trafiające na `main` | Odświeża wersję wstępną `beta` |
| Ręczne uruchomienie workflow `Release` | Publikuje wydanie z podanym tagiem |

W Windows `certumsigner.exe` jest podpisywany w CI certyfikatem chmurowym Certum od Finnox Tech Ltd przez samo `certumsigner sign` (sekret `CERTUM_SIGNER_SERVER` i `CERTUM_SIGNER_API_KEY`).

## Status weryfikacji

- Worker: `tsc --noEmit` przechodzi; 125 testów obejmuje wektory TOTP RFC 6238, parsowanie multipart, kodowanie / hashowanie, magazyny KV, hashowanie haseł, konfigurację czasu działania, politykę skanowania, wyliczanie skrótów w trybie ścisłym i inne.
- Rzeczywisty łańcuch Certum (2026-11, Windows x64): logowanie email + TOTP, pobranie certyfikatu EV, `/v1/sign` z prawdziwym SHA-256, `WinVerifyTrust` uznaje podpis za prawidłowy po zapisie w PE; nadal prawidłowy z prawdziwym znacznikiem czasu Certum.
- Klient 2.0: MSVC 14.44 + Windows SDK 10.0.22621, kompilacja bez ostrzeżeń `/W4 /permissive-`; Office DOCX zweryfikowany przez WindowsBase, `.cat` zweryfikowany lokalnie i czytelny przez `signtool`, osobny `.p7s` zweryfikowany, podpis proxy oraz DEB/RPM/AppImage sprawdzone gpg.
- Klient 1.5: przetestowano przepływ GUI Win32; JAR zweryfikowany przez JDK 21 `jarsigner`; APK v2 + v3 zweryfikowany przez Android build-tools 34 `apksigner`; stary klient v1.3.1 pozostaje kompatybilny przy wyłączonym trybie ścisłym.
- GitHub Actions: wszystkie 4 zadania platformowe kończą się sukcesem, a 8 artefaktów odpowiada linkom do pobrania.
