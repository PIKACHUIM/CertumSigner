<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Прокси облачной подписи и C++-клиент для Certum SimplySign</em></p>
  <p>Работает на Cloudflare Workers: подписывайте файлы локально без SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | Русский | [Polski](README.pl.md)

[Документация](https://certum.opkg.cn/ru/) · [Загрузки](https://github.com/PIKACHUIM/CertumSigner/releases) · [Быстрое развертывание](#быстрое-развертывание) · [Лицензия](LICENSE)

</div>

---

CertumSigner переносит облачную подпись Certum SimplySign в Cloudflare Workers и использует C++-клиент для локальной сборки подписи и записи файлов.

Worker входит в Certum по email + TOTP, получает карту и сертификат и предоставляет подпись как HTTP-API с Bearer-ключом. Клиент вычисляет дайджесты и собирает подписи для PE, JAR, APK, PDF, Office, каталогов Windows, модулей ядра и пакетов Linux. Помимо учётных данных Certum, консоль поддерживает импорт закрытых ключей X.509 / OpenPGP и прокси-смарт-карту через `certumsigner proxy`.

Полная документация: **https://certum.opkg.cn/ru/** (развертывание, API, клиент, безопасность, проверки).

## Быстрое развертывание

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Сначала сделайте fork репозитория, затем нажмите кнопку. Замените KV id и домен в `worker/wrangler.jsonc`; после развертывания откройте `/admin` и создайте учётную запись администратора. Обновления:

```bash
cd worker
npm install
npx wrangler deploy
```

Ручное развертывание, несколько экземпляров и настройка: см. [Развертывание](https://certum.opkg.cn/ru/guide/).

## Возможности

- **Облачный API подписи**: учётные данные Certum, импортированные ключи X.509 / OpenPGP и прокси-смарт-карта; SHA-1 / SHA-256 / SHA-384 / SHA-512, до 16 дайджестов за вызов.
- **Строгий режим подписи**: требует загрузить весь файл, чтобы Worker пересчитал и проверил дайджесты перед подписью. Файлы обрабатываются только в памяти запроса.
- **Антивирусная проверка**: выкл / вручную / автоматически для каждого сертификата, с VirusTotal и MetaDefender Cloud.
- **Клиент для множества форматов**: одна команда для PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, отдельного `.p7s`, RPM / DEB / AppImage; GUI и CLI в Windows и Linux.
- **Консоль и портал**: управление пользователями, учётными данными, ключами и журналом подписей; пользователи создают ключи и смотрят расход; квоты, капча, регистрация и сброс пароля.
- **Китайский / английский + светлая / тёмная тема**, серверный рендеринг без сборки фронтенда.

## Клиент

8 артефактов Windows / Linux × x64 / arm64 × GUI / CLI на [Releases](https://github.com/PIKACHUIM/CertumSigner/releases), сборка через GitHub Actions.

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # SHA-256 + метка времени RFC3161 по умолчанию
certumsigner sign app.apk --detached      # отдельная подпись
certumsigner verify app.exe               # локальная проверка или WinVerifyTrust
```

GUI, все параметры, поля конфигурации и сборка из исходников: см. [Клиент](https://certum.opkg.cn/ru/client/).

## Пример API

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 hex-символа SHA-256>","algorithm":"sha256"}'
```

Загрузка файла в строгом режиме и коды ошибок: см. [Справочник API](https://certum.opkg.cn/ru/api/).

## Документация

- [Обзор](https://certum.opkg.cn/ru/guide/)
- [API и антивирусная проверка](https://certum.opkg.cn/ru/api/)
- [Клиент](https://certum.opkg.cn/ru/client/)
- [Справка](https://certum.opkg.cn/ru/reference/)

Ошибки и предложения: [Issues](https://github.com/PIKACHUIM/CertumSigner/issues) ; вопросы использования и развертывания: [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions).

## Лицензия

Распространяется по [AGPL-3.0-or-later](LICENSE) (© 2026 pikachuren).

## Благодарности

- [Certum SimplySign](https://www.certum.pl/) за облачную подпись
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) за среду и фреймворк
- [OpenSSL](https://www.openssl.org/), [libcurl](https://curl.se/libcurl/) и [GTK](https://www.gtk.org/) для клиента
