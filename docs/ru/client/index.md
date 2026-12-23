# Загрузка и использование клиента

C++17-клиент для Windows и Linux с CLI и графическим интерфейсом. Вся работа с форматами выполняется локально; в Worker отправляется только «подписать этот RSA-дайджест».

## Загрузки

| Платформа \ архитектура | x64 | arm64 |
| --- | --- | --- |
| Windows (GUI / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux (GTK3 / CLI) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

Ссылки ведут на последний стабильный выпуск. Для свежих сборок используйте [предвыпуск `beta`](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta). Сборки Windows статически линкуют OpenSSL.

## Графический интерфейс за три шага

1. Войдите, указав адрес сервера, email и пароль.
2. Ключи синхронизируются с платформой. Секрет создаётся локально; платформа получает только хеш SHA-256 и префикс. На странице ключей можно использовать, перевыпустить или удалить ключ.
3. Перетащите файлы в окно для пакетной подписи. Статусы: в очереди / проверка / подпись / готово / ошибка / пропущено. `Проверить` использует WinVerifyTrust для PE / JAR / APK и встроенные проверки для PDF / Office / `.cat` / `.ko` / отдельных подписей.

## Командная строка

```bash
# настроить один раз
certumsigner config --server https://sign.example.com --api-key csk_xxx

# подпись
certumsigner sign app.exe                    # SHA-256 + метка времени
certumsigner sign dist/ --recursive --yes
certumsigner sign app.exe --sha256 --sha384
certumsigner sign lib.jar
certumsigner sign app.apk
certumsigner sign doc.pdf
certumsigner sign report.docx
certumsigner sign driver.cat
certumsigner sign module.ko
certumsigner sign app.exe --detached
certumsigner sign pkg.deb

# прокси-сервис смарт-карты
certumsigner proxy --print-key
certumsigner proxy --port 8443 --cert <SHA-256>

# антивирусная проверка (ручной режим)
certumsigner scan app.exe

# проверка
certumsigner hash app.exe
certumsigner verify app.exe
certumsigner --gui
```

Переменные `CERTUM_SIGNER_SERVER` и `CERTUM_SIGNER_API_KEY` имеют приоритет над файлом конфигурации (удобно в CI).

## Сборка из исходников

Зависимости Windows: Visual Studio 2019+, OpenSSL 3.x, zlib. Linux: `build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev`.

```bash
# Linux
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
sudo cmake --install build
```

```powershell
# Windows (vcpkg)
vcpkg install openssl:x64-windows zlib:x64-windows
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=C:\vcpkg\scripts\buildsystems\vcpkg.cmake
cmake --build build --config Release
```

Без GUI: добавьте `-DCS_BUILD_GUI=OFF`.
