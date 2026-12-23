---
layout: home

hero:
  name: CertumSigner
  text: 云端签名接口 + C++ 客户端
  tagline: 把 Certum SimplySign 云签名变成 HTTP 接口，再用一个 C++ 客户端给 PE / JAR / APK / PDF / Office / 内核模块与 Linux 包做签名
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: 开始了解
      link: /guide/
    - theme: alt
      text: API 参考
      link: /api/
    - theme: alt
      text: 客户端下载
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: 云端签名接口
    details: Worker 用邮箱 + TOTP 自动登录 Certum，把云端 HSM 的 RSA 签名包装成带 Bearer Key 的接口；支持 Certum 凭据、导入 X.509 / OpenPGP 私钥和代理智能卡。
  - title: 多格式本地组包
    details: 客户端自己算摘要、拼签名并写回文件，覆盖 PE / EFI / SYS、JAR、APK v2+v3、PDF、Office OOXML、Windows 目录、内核模块与 Linux 包。
  - title: 严格签名模式
    details: 可选强制上传完整文件，由 Worker 重算并核对摘要后再签名；文件只在请求内存中处理，不写入持久存储。
  - title: 可选病毒查杀
    details: 按证书设置不扫描 / 手动上传 / 自动上传，支持 VirusTotal 与 MetaDefender Cloud，结果按原始文件 SHA-256 缓存。
---
