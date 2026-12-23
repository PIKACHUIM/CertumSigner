# 项目介绍

Certum SimplySign 只提供「对一段摘要做 RSA 签名」的能力。常规做法是在装了 SimplySign Desktop 的 Windows 上跑 signtool，并手动输入一次动态口令。

这个项目把整条链路搬到云端：Worker 用邮箱 + TOTP 登录 Certum，拿到卡片和证书，再把签名包装成带 Bearer Key 的 HTTP 接口；客户端负责算格式摘要、组装签名并写回文件。

从 2.0 起，后台还可以导入 X.509 私钥、OpenPGP RSA 私钥，或填写代理智能卡（本机 `certumsigner proxy` 提供 HTTPS + X25519 签名服务），并可按证书用途限制可签格式。

## 架构

```
┌──────────────────────┐  ① 邮箱 + TOTP 自动登录（CAS/OAuth2）
│ Cloudflare Worker    │───────────────► cloudsign.webnotarius.pl
│ Hono + KV            │  ② 取卡片 / 证书，token 按凭据缓存 30 分钟
│                      │  ③ POST 摘要 → 云端 HSM 返回 RSA 签名
└───┬───────────┬──────┘
    │           │  Bearer csk_xxx（每把 Key 绑定一套凭据）
    │           ▼
    │   ┌────────────────────┐  计算格式摘要 → 请求签名 → 组装签名 → 写回文件
    │   │ C++ 客户端         │  Windows：自绘 Win32 GUI / Linux：GTK3 GUI
    │   └────────────────────┘
    │
    ├── /        主页：功能介绍 + 客户端下载
    ├── /admin   管理员后台：概览、用户、凭据、Key、记录、系统设置
    └── /user    用户门户：登录后自建 Key、看用量与调用记录
```

## 功能概览

### 云端（Worker）

- **四类凭据**：Certum 云端（邮箱 + TOTP 种子 + 证书 SHA-1 指纹）、导入 X.509 私钥、导入 OpenPGP RSA 私钥、代理智能卡。每套凭据可以设置证书用途（普通代码、文档、摘要、内核代码、内核交叉），不同用途只允许签对应的格式。
- **多格式签名**：`POST /v1/sign` 支持 `format` 字段做用途校验，覆盖 PE / EFI / SYS、JAR、APK v2+v3、PDF、Office OOXML、Windows 目录（`.cat`）、`.ko`、分离式 CMS（`.p7s`）以及 OpenPGP 的 RPM / DEB / AppImage / Flatpak。摘要算法支持 SHA-1 / SHA-256 / SHA-384 / SHA-512，一次云端调用最多 16 条。
- **病毒查杀（可选，按证书）**：每套证书可设「不扫描 / 手动上传 / 自动上传」和允许签名的最大风险等级；查询与上传经 Worker 中转，支持 VirusTotal 与 MetaDefender Cloud，结果按原始文件 SHA-256 缓存。
- **严格签名模式与客户端直传（按证书）**：每套凭据单独设置「严格签名模式」与「允许客户端直传」，二者互斥。严格模式下 `/v1/sign` 只带摘要的请求返回 403 `artifact_binding_required`，所有签名必须走 `POST /v1/sign/file`，由 Worker 从上传文件重算或核对真正送签的摘要。文件不落 R2 / KV 等持久存储。详见 [病毒查杀与严格模式](/api/scan)。
- **管理员后台**（`/admin`）：请求量、成功失败、算法分布、近 7 天曲线、最近签名；用户、凭据、Key 的增删改与停用；完整签名记录（时间、Key、凭据、摘要前缀、结果、耗时、IP、UA 与错误）。
- **用户门户**（`/user`）：邮箱 + 密码登录，从管理员分配的证书里挑一套自建 Key，改名称（Key 级额度由管理员控制），查看自己的调用记录；证书要求查杀时可从「病毒扫描」页手动上传未收录的文件。
- **限额**：Key 级每日额度、用户级每日额度与用户级总限额同时生效（0 表示不限），`/v1/sign` 在调用云端前就返回 `429 quota_exceeded`。总限额按账号名下所有 Key 的累计签名数计算，后台可重置；每账号最多 20 把 Key。
- **注册 / 找回密码**（默认关闭）：注册必须完成邮箱验证才能登录，找回密码通过 Resend 发送一次性链接（1 小时有效）。
- **登录验证码**（默认关闭）：支持 4 位数字图形码或 Cloudflare Turnstile（密钥没填齐时自动退回图形码）。
- **界面**：服务端渲染，无前端构建；侧边栏固定六项，右上角可切换语言（中 / 英）、明暗（跟随系统 / 暗 / 亮）和四套主题。

### 桌面客户端

- **一条命令签完**：`certumsigner sign app.exe` 默认 SHA-256 + RFC3161 时间戳，按扩展名自动识别格式。
- **各格式实现**：
  - PE（`.exe/.dll/.sys/.ocx/.efi` 等）：Authenticode 摘要 + PKCS#7 写回证书表，支持 SHA-1 / SHA-256 / SHA-384 / SHA-512；第一个算法写进证书表，其余以嵌套签名（`SPC_NESTED_SIGNATURE`）挂在同一条记录里。
  - Windows 目录（`.cat`）：解析现有目录的 CTL，按 Authenticode 目录签名规则生成属性后组装 PKCS#7，支持本地校验。
  - JAR：生成与 JDK 兼容的 `META-INF/MANIFEST.MF`、`CERT.SF` 与 `CERT.RSA`（RFC 5652 CMS SignedData，SHA-256），重写条目时保留原有压缩数据，支持覆盖旧签名。
  - APK：写入 APK Signature Scheme v2 + v3 签名块（RSA PKCS#1 v1.5 + SHA-256，1 MB 分块摘要），替换已有签名块并修正 EOCD；不含 v1（JAR）签名。
  - PDF：增量更新追加签名域与 CMS/PKCS#7（SHA-256），不改写原文件字节。
  - Office（`.docx/.xlsx/.pptx`）：原生 OPC XML-DSig 签名部件 `_xmlsignatures/sig1.xml`，支持覆盖重签与本地校验。
  - 内核模块（`.ko`）：先生成标准模块摘要，再按 `scripts/sign-file` 规则追加不带 signedAttrs 的 CMS（SHA-256）。
  - 分离式签名：`--detached` 生成 `.p7s`（CMS）或 `.sig`（OpenPGP 凭据）。
  - Linux 包（需要 OpenPGP 凭据）：RPM 写 RSAHEADER + legacy PGP 签名头；DEB 写 `_gpgorigin` 成员；AppImage 写 `.sha256_sig` / `.sig_key` 段。
- **不依赖外部签名工具**：签名接口之外的工作都在本地完成，写回前会用证书公钥自检。
- **图形界面**：Windows 是自绘 Win32，Linux 是 GTK3；拖文件进窗口批量签名，实时状态，可跳过已有签名的文件，可选分离式签名。
- **代理智能卡服务**：`certumsigner proxy` 在插卡 PC 上启动 HTTPS 服务，通过 CNG / CryptoAPI 调用实体智能卡签名。
- **时间戳兜底**：直连 TSA 被拦时自动改走 Worker 的 `/v1/timestamp`。
- **中英双语 + 明暗主题**，支持中文和含空格路径。

## 下一步

- [部署与配置](/guide/deploy)：一键部署、手动部署与后台配置
- [API 参考](/api/)：`/v1/sign`、`/v1/sign/file` 与客户端接口
- [客户端下载与使用](/client/)：下载、GUI、命令行
- [Certum 协议逆向](/certum-api)：登录、取证书、提交摘要的协议细节
