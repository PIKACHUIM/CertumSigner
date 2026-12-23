# API и антивирусная проверка

Аутентификация: `Authorization: Bearer csk_…` (или `X-Api-Key`). Учётные данные, привязанные к ключу, определяют используемый сертификат.

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 hex-символа SHA-256>","algorithm":"sha256"}'
```

Пакетный запрос (до 16 дайджестов):

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` принимает `sha256` (по умолчанию) / `sha1` / `sha384` / `sha512`. `file.sha256` нужен только если сертификат требует антивирусную проверку.

Успешный ответ содержит `ok`, `algorithm`, `signatures`, `certificate` (`pem`, `chain`, `serial`, `fingerprint256`), `credential` и `meta`. Ошибки имеют формат `{"ok":false,"error":{"code":"...","message":"..."}}`.

В строгом режиме `/v1/sign` возвращает `403 artifact_binding_required`; используйте `/v1/sign/file`.

## `POST /v1/sign/file`

`multipart/form-data` с `file` и `meta` (JSON). Worker пересчитывает SHA-256 исходного файла, применяет проверку, вычисляет реальный дайджест из загруженных байтов, сравнивает с `digest` и подписывает только дайджест, вычисленный сервером. Файлы обрабатываются только в памяти запроса.

Примеры `meta`:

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

## Эндпоинты клиента

| Эндпоинт | Назначение |
| --- | --- |
| `POST /api/client/login` | Email + пароль → токен сессии, ключи и сертификаты |
| `GET /api/client/captcha` | 4-значная графическая капча |
| `GET /api/client/session` | Проверка токена и возврат ключей и сертификатов |
| `POST /api/client/logout` | Отозвать текущий токен |
| `GET /api/client/keys` | Список ключей |
| `POST /api/client/keys` | Создать ключ (клиент передаёт `hash` + `prefix`; старый клиент получает открытый текст один раз) |
| `POST /api/client/keys/:id/reveal` | Перевыпустить ключ |
| `DELETE /api/client/keys/:id` | Удалить ключ на всех устройствах |

## Другие эндпоинты

| Эндпоинт | Назначение |
| --- | --- |
| `GET /v1/certificate` | Сертификат подписи PEM + необязательная цепочка |
| `GET /v1/whoami` | Владелец ключа, квоты, использование за сегодня, привязанные учётные данные |
| `GET /v1/stats` | Общая статистика и личное / аккаунтное использование |
| `GET /v1/scan/policy` | Действующий режим проверки, порог риска, провайдер, лимит загрузки, `strictSigning` |
| `GET /v1/scan/check?sha256=` | Поиск по хешу исходного файла |
| `POST /v1/scan/upload?sha256=&name=` | Загрузка через Worker, возвращает `analysisId` |
| `GET /v1/scan/analysis/:id` | Опрос результата проверки (ограничение 20 с) |
| `POST /v1/timestamp` | Прокси RFC3161: TSQ на входе, TSR на выходе |
| `GET /health` | Проверка доступности |

## Антивирусная проверка и строгий режим

Политика привязана к каждому сертификату: выкл / ручная загрузка / автозагрузка и максимальный допустимый уровень риска. Риск = вредоносные движки + подозрительные движки (`0` означает чисто).

**Строгий режим подписи** (по умолчанию выкл): «выкл» на уровне сертификата больше не действует, каждая подпись требует чистого результата и принимается только `POST /v1/sign/file`. Несовместим с прямой загрузкой с клиента. После включения клиенты старше 1.4.0 получают `403 artifact_binding_required` на `/v1/sign`.

Провайдеры: VirusTotal (4 запроса/мин, 500/день; 32 МБ напрямую, канал 650 МБ) и MetaDefender Cloud (~1000 поисков/день, 150 проверок/день; 750 МБ). Загрузки через Worker ограничены `scanMaxUploadMb` (по умолчанию 100 МБ) и лимитом входящих данных зоны Cloudflare.
