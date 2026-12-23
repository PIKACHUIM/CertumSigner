---
layout: home

hero:
  name: CertumSigner
  text: 雲端簽章代理 + C++ 用戶端
  tagline: 將 Certum SimplySign 變成 HTTP 簽章介面，再用 C++ 用戶端為 PE / JAR / APK / PDF / Office / 核心模組與 Linux 套件簽章
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: 開始使用
      link: /zh-TW/guide/
    - theme: alt
      text: API 參考
      link: /zh-TW/api/
    - theme: alt
      text: 下載用戶端
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: 雲端簽章 API
    details: Worker 以電子郵件 + TOTP 自動登入 Certum，將雲端 HSM 的 RSA 簽章包裝成 Bearer Key 介面，支援 Certum 憑證、匯入的 X.509 / OpenPGP 金鑰與代理智慧卡。
  - title: 本機組裝簽章
    details: 用戶端自行計算摘要、組裝並寫回簽章，涵蓋 PE / EFI / SYS、JAR、APK v2+v3、PDF、Office OOXML、Windows 目錄、核心模組與 Linux 套件。
  - title: 嚴格簽章模式
    details: 可強制上傳完整檔案，由 Worker 重新計算並核對摘要後再簽章；檔案只在請求記憶體中處理。
  - title: 可選病毒掃描
    details: 可依憑證設定不掃描 / 手動上傳 / 自動上傳，支援 VirusTotal 與 MetaDefender Cloud，結果依原始檔案 SHA-256 快取。
---
