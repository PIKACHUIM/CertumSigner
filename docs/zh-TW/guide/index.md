# 概覽與部署

Certum SimplySign 只提供對摘要做 RSA 簽章的能力。一般做法是在安裝 SimplySign Desktop 的 Windows 上執行 signtool，並手動輸入一次動態密碼。

CertumSigner 在 Cloudflare Workers 上代理 SimplySign 的簽章流程。Worker 取代本機的 SimplySign Desktop，使用 Certum 帳號登入並代理雲端簽章；用戶端透過 HTTP API 請求簽章，涵蓋 PE、JAR、APK、PDF、Office、Windows 目錄、核心模組與 Linux 套件。

2.0 起憑證來源還支援匯入的 X.509 / OpenPGP 私鑰與代理智慧卡（本機 `certumsigner proxy` 提供 HTTPS + X25519 簽章服務），並可依憑證用途限制可簽格式。

## 架構

```
Cloudflare Worker（Hono + KV）──► Certum 雲端簽章
    │  電子郵件 + TOTP 登入、取得卡片 / 憑證、POST 摘要 → RSA 簽章
    ▼
C++ 用戶端（Windows Win32 / Linux GTK3 + CLI）
    計算格式摘要 → 請求簽章 → 組裝簽章 → 寫回檔案
```

## 快速部署

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

請先 Fork 儲存庫再點擊部署按鈕。編輯 `worker/wrangler.jsonc`：替換 KV namespace id 與自訂網域路由；部署後開啟 `/admin` 建立管理員帳號。日常更新：

```bash
cd worker
npm install
npx wrangler deploy
```

本機開發與多實例部署說明請參考繁體中文指南（[部署與設定](/guide/deploy)）。

## 功能

- 四類憑證：Certum 雲端（電子郵件 + TOTP 種子 + 憑證 SHA-1）、匯入的 X.509 私鑰、OpenPGP RSA 私鑰與代理智慧卡。
- 簽章格式：PE / EFI / SYS、JAR、APK v2+v3、PDF、Office OOXML、`.cat`、`.ko`、分離式 `.p7s`、RPM / DEB / AppImage。
- 摘要演算法：SHA-1 / SHA-256 / SHA-384 / SHA-512，單次呼叫最多 16 筆摘要。
- 依憑證設定的病毒掃描，以及透過 `POST /v1/sign/file` 的嚴格簽章模式。
- 管理後台、使用者入口、配額、驗證碼、註冊與密碼重設（Resend）。

## 安全與限制

- API Key 只儲存 SHA-256 雜湊；新版用戶端在本機產生明文。
- OTP 種子儲存在 KV 的憑證記錄中，不會傳送給用戶端。
- 密碼使用 PBKDF2-HMAC-SHA256（10,000 次迭代）；工作階段可在 KV 中撤銷。
- Certum EV 卡片會拒絕 SHA-1 摘要（`digest_algorithm_unsupported`）。
- 統計使用 KV 讀取修改寫入，高併發時可能遺失計數。
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage 目前固定使用 SHA-256；APK 與 Office 簽章不含 RFC3161 時間戳。
- VirusTotal 公共 API 會將樣本加入公開資料庫，且不可用於商業用途。
