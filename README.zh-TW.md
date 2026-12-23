<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Certum SimplySign 雲簽章代理與本機用戶端</em></p>
  <p>Cloudflare Workers 代理，本機簽章不需要安裝 SimplySign Desktop。</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | 繁體中文 | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md)<br />[Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[文件站](https://certum.opkg.cn/zh-TW/) · [下載用戶端](https://github.com/PIKACHUIM/CertumSigner/releases) · [快速部署](#快速部署) · [授權](LICENSE)

</div>

---

CertumSigner 是 Certum SimplySign 的 Cloudflare Workers 代理與 C++ 用戶端。

Worker 取代本機的 SimplySign Desktop，使用 Certum 帳號登入並代理雲端簽章

支援 PE、JAR、APK、PDF、Office、cat、核心模組與 Linux 套件產生簽章。

憑證來源包括 Certum 帳號、匯入的 X.509 / OpenPGP 私鑰與代理智慧卡。

## 快速部署

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

部署前先 Fork 儲存庫，將 `worker/wrangler.jsonc` 中的 KV id 與網域改為自己的。部署完成後開啟 `/admin` 建立管理員帳號。更新部署：

```bash
cd worker
npm install
npx wrangler deploy
```

完整手動部署、多實例與後台設定見 [部署與設定](https://certum.opkg.cn/zh-TW/guide/)。

## 主要功能

- 雲端簽章介面：Certum 雲端憑證、匯入的 X.509 / OpenPGP 私鑰與代理智慧卡，摘要演算法 SHA-1 / 256 / 384 / 512
- 可選嚴格簽章模式：上傳完整檔案，由 Worker 重新計算並核對摘要後簽章，檔案不寫入持久儲存。
- 病毒掃描依憑證設定不掃描 / 手動上傳 / 自動上傳，支援 VirusTotal 與 MetaDefender Cloud。
- 支援 PE / EFI / SYS、JAR、APK v2+v3、PDF、Office、`.cat`、`.ko`、`.p7s`、RPM / DEB / AppImage
- 管理後台管理使用者、憑證、Key 與簽章紀錄；支援配額、驗證碼、註冊與找回密碼。
- 介面支援中 / 英與明暗主題，伺服器端渲染，無前端建置。

## 用戶端

預編譯產物：[Releases](https://github.com/PIKACHUIM/CertumSigner/releases)。

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # 預設 SHA-256 + RFC3161 時間戳
certumsigner sign app.apk --detached      # 分離式簽章
certumsigner verify app.exe               # 本機或 WinVerifyTrust 驗證
```

圖形介面、完整參數、設定欄位與原始碼建置步驟見 [用戶端文件](https://certum.opkg.cn/zh-TW/client/)。

## API 範例

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 位十六進位 SHA-256>","algorithm":"sha256"}'
```

介面說明、嚴格模式檔案上傳與錯誤碼見 [API 參考](https://certum.opkg.cn/zh-TW/api/)。

## 文件

- [專案介紹](https://certum.opkg.cn/zh-TW/guide/)
- [API 參考](https://certum.opkg.cn/zh-TW/api/)
- [用戶端下載與使用](https://certum.opkg.cn/zh-TW/client/)
- [參考資料](https://certum.opkg.cn/zh-TW/reference/)

問題與建議請發到 [Issues](https://github.com/PIKACHUIM/CertumSigner/issues)，使用與部署交流在 [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions)。

## 授權

本專案基於 [AGPL-3.0-or-later](LICENSE) 發布（© 2026 pikachuren）。

## 致謝

- [Certum SimplySign](https://www.certum.pl/) 提供雲端簽章能力
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) 提供執行環境與框架
- [OpenSSL](https://www.openssl.org/)、[libcurl](https://curl.se/libcurl/)、[GTK](https://www.gtk.org/) 支撐用戶端
