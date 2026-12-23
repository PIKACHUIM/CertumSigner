# 參考

## Certum 協定逆向

Worker 的實作依據為逆向取得的 Certum SimplySign 協定：

- 登入採用 CAS / OAuth2 授權流程，欄位為電子郵件與 6 位 TOTP（預設 SHA-256 種子，不是密碼）。
- 卡片與憑證透過 `/card/v1/...` 下的非同步 `atom:link` 任務輪詢取得。
- 簽章會將摘要送到 `/card/v1/cards/<serial>/certificates/signature` 並輪詢結果；RSA-4096 簽章為 512 位元組（1024 個十六進位字元）。
- 用戶端負責組裝各格式簽章（PE PKCS#7/Authenticode、JAR CMS、APK v2+v3 區塊、PDF 增量更新、Office OPC、`.cat`、`.ko`、分離式 CMS、OpenPGP 套件）。

完整中文協定逆向筆記位於 [`/certum-api/`](/certum-api/)。

## 發布與版本

| 觸發方式 | 結果 |
| --- | --- |
| 推送 `v*` 標籤 | 建置 8 個產物並發布正式版（Latest） |
| 用戶端變更合併到 `main` | 更新 `beta` 預發布 |
| 手動執行 `Release` 工作流程 | 使用輸入的標籤發布正式版 |

Windows 的 `certumsigner.exe` 在 CI 中由 Finnox Tech Ltd 的 Certum 雲端憑證簽章（透過 `certumsigner sign` 本身，需 Secret `CERTUM_SIGNER_SERVER` 與 `CERTUM_SIGNER_API_KEY`）。

## 驗證狀態

- Worker：`tsc --noEmit` 通過；125 項測試涵蓋 TOTP RFC 6238 向量、multipart 解析、編碼與雜湊、KV 儲存、密碼雜湊、執行期設定、掃描策略、嚴格模式摘要推導等。
- 真實 Certum 鏈路（2026-11，Windows x64）：電子郵件 + TOTP 登入成功，取得 EV 程式碼簽章憑證，`/v1/sign` 回傳真實簽章，寫入 PE 後 `WinVerifyTrust` 回報有效；加上真實 Certum 時間戳後仍有效。
- 用戶端 2.0：MSVC 14.44 + Windows SDK 10.0.22621，`/W4 /permissive-` 零警告；Office DOCX 經 WindowsBase 驗證、`.cat` 本機驗證並可被 `signtool` 解析、分離式 `.p7s` 驗證通過、代理簽章與 DEB/RPM/AppImage 經 gpg 驗證。
- 用戶端 1.5：Win32 圖形介面流程測試；JAR 經 JDK 21 `jarsigner` 驗證；APK v2 + v3 經 Android build-tools 34 `apksigner` 驗證；舊版 v1.3.1 用戶端在嚴格模式關閉時維持相容。
- GitHub Actions：4 個平台任務全部成功，8 個產物名稱與下載連結一致。
