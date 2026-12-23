# API i skanowanie antywirusowe

Uwierzytelnianie: `Authorization: Bearer csk_…` (lub `X-Api-Key`). Dane uwierzytelniające powiązane z kluczem wybierają certyfikat.

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 znaki hex SHA-256>","algorithm":"sha256"}'
```

Żądanie wsadowe (do 16 skrótów):

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` przyjmuje `sha256` (domyślnie) / `sha1` / `sha384` / `sha512`. `file.sha256` jest wymagane tylko wtedy, gdy certyfikat wymusza skanowanie.

Odpowiedź sukcesu zawiera `ok`, `algorithm`, `signatures`, `certificate` (`pem`, `chain`, `serial`, `fingerprint256`), `credential` i `meta`. Błędy mają postać `{"ok":false,"error":{"code":"...","message":"..."}}`.

Przy włączonym trybie ścisłego podpisywania `/v1/sign` zwraca `403 artifact_binding_required`; użyj `/v1/sign/file`.

## `POST /v1/sign/file`

`multipart/form-data` z `file` i `meta` (JSON). Worker przelicza SHA-256 oryginalnego pliku, wymusza skanowanie, wylicza rzeczywisty skrót z przesłanych bajtów, porównuje go z `digest` i podpisuje tylko skrót wyliczony przez serwer. Pliki są przetwarzane wyłącznie w pamięci żądania.

Przykłady `meta`:

```json
{"format":"pe","algorithm":"sha256","digest":"<Authenticode SHA-256 hex>"}
```

```json
{"format":"jar","algorithm":"sha256","manifest":"<base64 MANIFEST.MF>","sf":"<base64 CERT.SF>","digest":"<SHA-256 of signedAttributes hex>"}
```

```json
{"format":"apk","algorithm":"sha256","signers":[
  {"scheme":"v2","signedData":"<base64 signedData>","digest":"<SHA-256 of signedData>"},
  {"scheme":"v3","signedData":"<base64 signedData>","digest":"<SHA-256 of signedData>"}
]}
```

## Endpointy klienta

| Endpoint | Przeznaczenie |
| --- | --- |
| `POST /api/client/login` | Email + hasło → token sesji, klucze i certyfikaty |
| `GET /api/client/captcha` | 4-cyfrowa captcha obrazkowa |
| `GET /api/client/session` | Sprawdza token i zwraca klucze oraz certyfikaty |
| `POST /api/client/logout` | Unieważnia bieżący token |
| `GET /api/client/keys` | Lista kluczy |
| `POST /api/client/keys` | Tworzy klucz (klient: `hash` + `prefix`; stary klient: tekst jawny raz) |
| `POST /api/client/keys/:id/reveal` | Odnawia klucz |
| `DELETE /api/client/keys/:id` | Usuwa klucz wszędzie |

## Pozostałe endpointy

| Endpoint | Przeznaczenie |
| --- | --- |
| `GET /v1/certificate` | Certyfikat podpisu PEM + opcjonalny łańcuch |
| `GET /v1/whoami` | Właściciel klucza, limity, dzisiejsze użycie, powiązane dane |
| `GET /v1/stats` | Statystyki globalne oraz użycie własne / konta |
| `GET /v1/scan/policy` | Skuteczny tryb skanowania, limit ryzyka, dostawca, limit uploadu, `strictSigning` |
| `GET /v1/scan/check?sha256=` | Wyszukiwanie po skrócie pliku źródłowego |
| `POST /v1/scan/upload?sha256=&name=` | Upload przez Worker, zwraca `analysisId` |
| `GET /v1/scan/analysis/:id` | Odpytuje analizę (ograniczenie 20 s) |
| `POST /v1/timestamp` | Proxy RFC3161: TSQ na wejściu, TSR na wyjściu |
| `GET /health` | Sprawdzenie dostępności |

## Skanowanie antywirusowe i tryb ścisły

Polityka jest przypisana do certyfikatu: wyłączone / ręczny upload / automatyczny upload oraz maksymalny dopuszczalny poziom ryzyka. Ryzyko = silniki złośliwe + silniki podejrzane (`0` oznacza czysto).

**Tryb ścisłego podpisywania** (domyślnie wyłączony): „wyłączone” na poziomie certyfikatu przestaje działać, każdy podpis wymaga czystego wyniku i akceptowane jest tylko `POST /v1/sign/file`. Jest wykluczający się z bezpośrednim uploadem z klienta. Po włączeniu klienci starsi niż 1.4.0 otrzymują `403 artifact_binding_required` na `/v1/sign`.

Dostawcy: VirusTotal (4 żądania/min, 500/dzień; 32 MB bezpośrednio, kanał 650 MB) oraz MetaDefender Cloud (~1000 wyszukiwań/dzień, 150 skanowań/dzień; 750 MB). Uploady przez Worker są ograniczone przez `scanMaxUploadMb` (domyślnie 100 MB) i limit przychodzący strefy Cloudflare.
