<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>把 Certum SimplySign 云签名变成 HTTP 接口，再用一个 C++ 客户端给 PE / JAR / APK / PDF / Office / 内核模块与 Linux 包做签名</em></p>
  <p>私钥始终留在 Certum 云端 —— 本机不装 SimplySign Desktop，也不需要 signtool</p>
  <p>云端跑在 Cloudflare Workers（Hono + KV），客户端是 C++17：Windows Win32 GUI / Linux GTK3 GUI + CLI</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/actions/workflows/beta.yml"><img src="https://img.shields.io/github/actions/workflow/status/PIKACHUIM/CertumSigner/beta.yml?branch=main&label=client%20build" alt="Client build" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/forks"><img src="https://img.shields.io/github/forks/PIKACHUIM/CertumSigner?color=%239F7AEA&logo=github" alt="Forks" /></a>

[English](README.en.md) | 简体中文

[客户端下载](https://github.com/PIKACHUIM/CertumSigner/releases) · [快速部署](#一键部署) · [接口说明](#api) · [客户端文档](client/README.md) · [许可证](LICENSE)

</div>

---

## 一键部署

<div align="center">

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

</div>

> [!IMPORTANT]
> - 先 **Fork** 本仓库再点按钮：部署按钮会直接读仓库里的 `worker/wrangler.jsonc`，那只是模板，KV id 和域名都是占位符。
> - Fork 后把 `kv_namespaces[0].id` 换成自己 `wrangler kv namespace create CERTUM_KV` 得到的 id，`routes` 改成自己的域名（整段删掉则用 `*.workers.dev`）。
> - 首次打开 `/admin` 会进入**初始化页**：设置管理员用户名与密码，提交后自动登录控制台。账号与密码只以 PBKDF2 哈希存在 KV，会话密钥在初始化时自动生成，**不需要**手动设 secret。
> - 未初始化之前，谁先打开 `/admin` 谁就能建管理员账号，所以部署完请立刻完成初始化。

日常更新（不重新点按钮）：

```bash
cd worker
npm install
npx wrangler deploy
```

## 功能简介

Certum SimplySign 只提供「对一段摘要做 RSA 签名」的能力，签名工具（signtool）跑在装了 SimplySign Desktop 的 Windows 上，而且要人工填一次动态口令。本项目把这段链路整个搬到云端：Worker 用邮箱 + TOTP 登录 Certum，拿到卡片和证书，再把「签名」包装成一个带 Bearer Key 的接口；客户端自己算格式摘要、自己组装签名（PE 的 PKCS#7 / JAR 的 CMS / APK v2+v3 签名块 / PDF / Office OPC / Windows 目录 / Linux 包等）、自己写回文件。2.0 起还支持在后台导入 X.509 私钥、OpenPGP 私钥，或填写代理智能卡（本机 `certumsigner proxy` 提供 HTTPS + X25519 签名服务），按证书用途限制可签格式。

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

### 云端（Worker）

- **四类凭据**：Certum 云端（邮箱 + TOTP 种子 + 证书 SHA-1 指纹）、导入 X.509 私钥、导入 OpenPGP RSA 私钥、代理智能卡（客户端 PC 上跑 `certumsigner proxy`，Worker 通过 HTTPS + X25519 转发摘要）。每套凭据可设证书用途：普通代码、文档、摘要、内核代码、内核交叉，不同用途只允许签对应格式的文件。
- **多格式签名**：`POST /v1/sign` 支持 `format` 字段做用途校验，格式包括 PE / EFI / SYS、JAR、APK v2+v3、PDF、Office OOXML（DOCX/XLSX/PPTX）、Windows 目录（.cat）、.ko、分离式 CMS（.p7s），以及 OpenPGP 的 RPM / DEB / AppImage / Flatpak（Flatpak 客户端暂不支持后补签名）。摘要算法由客户端决定，`algorithm` 支持 SHA-1 / SHA-256 / SHA-384 / SHA-512，一次云端调用最多 16 条。
- **病毒查杀（可选，按证书）**：每套证书可设「不扫描 / 手动上传 / 自动上传」和允许签名的最大风险等级；查询与上传都经 Worker 中转，支持 VirusTotal 与 MetaDefender Cloud，结果按原始文件 SHA-256 缓存。单文件上传上限默认 100 MB（与 Cloudflare Free / Pro 入站上限一致）。
- **严格签名模式与客户端直传（按证书）**：每套凭据单独设置「严格签名模式」与「允许客户端直传」，二者互斥；新凭据默认开启严格模式、不允许直传（旧凭据缺省同样按严格模式处理）。严格模式下 `/v1/sign` 只带摘要的请求一律返回 403 `artifact_binding_required`，所有签名必须走 `POST /v1/sign/file` 上传待签文件：Worker 在请求内存里重算整文件 SHA-256、强制查杀，再按格式（PE / EFI / SYS / JAR / APK v2+v3 / PDF / .ko / 分离式 / .cat / Office / RPM / DEB / AppImage）从上传文件重算或核对真正送签的摘要，核对一致才请求签名；Office 上传带占位签名部件的临时文档，服务端从 `_xmlsignatures/sig1.xml` 规范化 SignedInfo 后计算摘要；RPM/DEB/AppImage 由服务端从上传包解析被签数据（RPM 返回主头与整包两个摘要）；文件不落 R2 / KV 等持久存储。
- **管理员后台**（`/admin`）：请求量 / 成功失败 / 算法分布 / 近 7 天曲线 / 最近签名；用户、凭据、Key 的增删改与停用；完整签名记录（每条可看时间、Key、凭据、摘要前缀、结果、耗时、IP、UA 与错误）。
- **用户门户**（`/user`）：邮箱 + 密码登录，从管理员分配的证书里挑一套自建 Key，改名称（Key 级额度由管理员控制），查看自己的调用记录；证书要求查杀时可从「病毒扫描」页手动上传未收录的文件。明文只在创建后显示一次，列表里默认只露前几位。
- **限额**：Key 级每日额度、用户级每日额度与用户级**总限额**同时生效（0 = 不限），`/v1/sign` 在调用云端前就返回 `429 quota_exceeded`。总限额按该账号名下所有 Key 的累计签名数计算，后台可随时「重置总用量」；每账号最多 20 把 Key，Key 级额度只能由管理员设置。
- **注册 / 找回密码**（默认关闭）：注册必须完成邮箱验证才能登录，找回密码通过 Resend 发送一次性链接（1 小时有效）。
- **登录验证码**（默认关闭）：勾选后用户、管理员与桌面客户端登录都要验证码，类型可选 4 位数字图形码或 Cloudflare Turnstile（密钥没填齐时自动退回图形码）。
- **界面**：服务端渲染，无前端构建；侧边栏固定六项，右上角切换语言（中 / 英）、明暗（跟随系统 / 暗 / 亮）、四套主题，选择写进 cookie。

### 桌面客户端

- **一条命令签完**：`certumsigner sign app.exe` 默认 SHA-256 + RFC3161 时间戳；扩展名自动识别格式，支持 `.exe/.dll/.sys/.efi/.cat`、`.jar`、`.apk`、`.pdf`、`.docx/.xlsx/.pptx`、`.ko`、`.rpm/.deb/.appimage`，`--detached` 生成 `.p7s`/OpenPGP `.sig`。
- **各格式实现**：
  - PE（`.exe/.dll/.sys/.ocx/.efi` 等）：Authenticode 摘要 + PKCS#7 写回证书表，SHA-1 / SHA-256 / SHA-384 / SHA-512 可多选，第一个算法写进证书表，其余以嵌套签名（`SPC_NESTED_SIGNATURE`）挂在同一条记录里。
  - Windows 目录（`.cat`）：解析现有目录的 CTL，按 Authenticode 目录签名规则生成 `contentType + messageDigest + SpcSpOpusInfo` 属性，复用云端签名组装 PKCS#7；支持客户端本地校验。
  - JAR：生成与 JDK 兼容的 `META-INF/MANIFEST.MF`、`CERT.SF` 与 `CERT.RSA`（RFC 5652 CMS SignedData，SHA-256），重写条目时保留原有压缩数据，支持覆盖旧签名与重复签名。
  - APK：写入 APK Signature Scheme **v2 + v3** 签名块（RSA PKCS#1 v1.5 + SHA-256，1 MB 分块内容摘要），替换已有签名块并修正 EOCD；旧版 APK v1（JAR）签名不在此范围，Android 7.0+ 由 v2 覆盖。
  - PDF：增量更新追加签名域与 CMS/PKCS#7（SHA-256），不重写原文件字节；客户端 `verify` 校验最后一个签名。
  - Office（`.docx/.xlsx/.pptx`）：原生 OPC XML-DSig 签名部件 `_xmlsignatures/sig1.xml`、关系变换与规范化 SignedInfo，云端对 SHA-256(SignedInfo) 签名；支持覆盖重签与本地校验。
  - 内核模块（`.ko`）：先生成标准模块摘要，再按 `scripts/sign-file` 规则追加不带 signedAttrs 的 CMS（SHA-256）。
  - 分离式签名：`--detached` 生成 `<文件>.p7s`（CMS）或 `<文件>.sig`（OpenPGP 凭据），原文件不改。
  - Linux 包（需要 OpenPGP 凭据）：RPM 写 RSAHEADER + legacy PGP 签名头；DEB 写 `_gpgorigin` 成员；AppImage 写 `.sha256_sig` / `.sig_key` 段。Flatpak 需在构建 OSTree 提交时签名，客户端不支持对成品 `.flatpak` 后补。
- **自己拼签名**：不依赖 signtool / apksigner / jarsigner，签名接口之外的一切都在本地完成；签名前用证书公钥自检，签完可 `verify`（PDF / Office / .cat / 分离式 / .ko 本地校验，PE / JAR / APK / WinTrust 走 WinVerifyTrust）。
- **严格模式自动上传**：凭据开启严格签名模式时，客户端签名前通过 `/v1/sign/file` 上传待签文件（PE / EFI / SYS / JAR / APK / PDF / .ko / .cat / OpenPGP 分离签名/RPM/DEB/AppImage 上传原文件，Office 上传带占位签名部件的临时文档），由服务端重算并校验摘要后再签。
- **图形界面**：Windows 是自绘 Win32（双击不弹控制台），Linux 是 GTK3；拖文件进窗口即可批量签名，实时状态胶囊，可跳过已有签名的文件，可选「分离式签名（.p7s）」，验证按钮复用统一的客户端校验逻辑。
- **代理智能卡服务**：`certumsigner proxy` 在插着智能卡的 Windows PC 上启动 HTTPS 服务，自动生成并持久化 X25519 身份与自签 TLS 证书，通过 CNG / CryptoAPI 调用实体智能卡签名；后台填写代理地址、API 公钥与证书 SHA-256 即可使用。
- **时间戳兜底**：直连 TSA 被企业安全软件拦掉时，自动改走 Worker 的 `/v1/timestamp` 转发（APK v2/v3 签名块不含 RFC3161 时间戳）。
- **签名前查杀**：证书要求扫描（或服务端开启严格模式）时先算原始文件 SHA-256；自动模式直接经 Worker 上传并轮询，手动模式提示到 `/user/scan` 或运行 `certumsigner scan`。
- **中英双语 + 明暗主题**，中文与含空格路径完整支持。

## 客户端

不想自己编译就直接下载：Windows / Linux × x64 / arm64 × GUI / CLI 共 8 个产物，全部由 GitHub Actions 构建。

| 平台 \ 架构 | x64 | arm64 |
| --- | --- | --- |
| Windows（GUI / CLI） | [下载](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-x64-cli.zip) | [下载](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-gui.zip) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-windows-arm64-cli.zip) |
| Linux（GTK3 / CLI） | [下载](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli.tar.gz) | [下载](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-gui.tar.gz) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-arm64-cli.tar.gz) |

链接指向**最新正式版**；想试每次客户端改动的最新构建，去 [`beta` 预发布](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta)。Windows 产物静态链接 OpenSSL，解压即用。

### 图形界面三步

Windows 是自绘 Win32 程序，侧边栏四个入口走完整个流程：

```
登录 ──► 签名 ⇄ 凭据 ⇄ 设置
```

1. **登录**：填平台地址（你的 Worker 域名）、邮箱、密码，回车即可提交。
2. **密钥管理**：与平台实时同步账号下的 Key，每行显示绑定的证书凭据、Key 前缀、每日额度，以及本机是否保存了明文（`本机已保存` / `仅平台` / `平台已删除`）。`使用` 直接切换到本机已存的 Key，不碰其他设备；本机没有明文时才提示换发。`换发新值` 与 `删除` 都作用于平台，删除后所有设备立即失效。新建时选好证书凭据，**明文在本地生成**，平台只收到 SHA-256 与前缀。登录后会按规则挑 Key：本机当前 Key 仍属于该账号就直接进签名页，否则停在密钥页等你选。
3. **签名**：拖文件进窗口或点上传，队列里逐条可删、可批量签，每行显示等待 / 查杀中 / 签名中 / 成功 / 失败（失败行第二行直接写原因）/ 已跳过；可勾选「跳过已有签名」与「分离式签名（.p7s）」；签完点 `验证签名`（PE / JAR / APK 走 WinVerifyTrust，PDF / Office / .cat / .ko / 分离式在客户端校验）。

设置页分四块：连接（平台地址、API Key）、签名选项（算法多选、时间戳、内置 TSA、是否备份原文件）、界面（语言 / 主题）、关于（应用内 AGPL 许可页、项目地址、重新登录）。配置写在 `%APPDATA%\CertumSigner\config.json`，下次启动直接进签名页。

### 命令行

```bash
# 配置（只做一次）
certumsigner config --server https://sign.example.com --api-key csk_xxx

# 签名
certumsigner sign dist/app.exe                    # SHA-256 + 时间戳
certumsigner sign dist/ --recursive --yes         # 整个目录
certumsigner sign app.exe --sha256 --sha384       # 同一文件写多份签名
certumsigner sign legacy.dll --sha1               # 老系统要求时（EV 卡片会拒绝）
certumsigner sign app.exe --no-timestamp --backup # 不加时间戳、保留原文件
certumsigner sign lib.jar                         # JAR：MANIFEST.MF + CERT.SF + CERT.RSA（SHA-256）
certumsigner sign app.apk                         # APK：v2 + v3 签名块（SHA-256）
certumsigner sign doc.pdf                         # PDF：追加增量签名（SHA-256）
certumsigner sign report.docx                     # Office：DOCX / XLSX / PPTX OPC 数字签名
certumsigner sign driver.cat                      # Windows 目录：签名现有 .cat
certumsigner sign module.ko                       # 内核模块：PKCS#7 追加签名
certumsigner sign app.exe --detached              # 分离式签名：生成 app.exe.p7s
certumsigner sign pkg.deb                         # DEB / RPM / AppImage（OpenPGP 凭据）

# 代理智能卡服务（在插卡 PC 上运行）
certumsigner proxy --print-key                    # 显示本机 X25519 公钥
certumsigner proxy --port 8443 --cert <SHA-256>   # 启动 HTTPS 代理签名服务

# 病毒查杀（证书设为手动上传时）
certumsigner scan app.exe                         # 上传 / 轮询，打印风险等级

# 校验与排查
certumsigner hash app.exe                         # 打印 Authenticode 摘要
certumsigner verify app.exe                       # PE/JAR/APK：WinVerifyTrust；PDF/Office/.cat/分离式：本地校验
certumsigner --gui                                # 打开图形界面
```

环境变量 `CERTUM_SIGNER_SERVER` / `CERTUM_SIGNER_API_KEY` 优先于配置文件，适合 CI。完整参数、配置字段与构建步骤见 [`client/README.md`](client/README.md)。

## 手动部署

<details>
<summary>展开查看前置要求、本地开发与多实例部署</summary>

### 前置要求

- Node.js 18+（`wrangler` 4.x 需要）
- 一个 Cloudflare 账号，一个 KV namespace

### 本地开发

```bash
cd worker
npm install
npx wrangler kv namespace create CERTUM_KV   # 把返回的 id 填进 wrangler.jsonc
npm run dev                                  # http://127.0.0.1:8787
npm test                                     # TOTP / multipart / 编码 / KV 存储 / 管理员账号
npm run typecheck
```

首次打开 `http://127.0.0.1:8787/admin` 会进初始化页。要用发信（注册 / 找回密码）时，在后台「系统设置 → 邮箱与发信」里填 Resend 的 API Key 与发件人即可，不必设 secret。

### 生产部署

```bash
cd worker
npx wrangler deploy
# 打开 https://<你的域名>/admin 完成初始化
```

自定义域名在 `worker/wrangler.jsonc` 的 `routes` 里改；部署后把同一个地址填进「系统设置 → 邮箱与发信 → 基础地址」，邮件里的链接就会用它。

### 多实例

同一份代码可以开多套完全隔离的实例（不同 Worker、不同 KV、不同域名），各建一份配置即可：把 `worker/wrangler.jsonc` 复制成 `wrangler.<名字>.jsonc`，改 `name`、`routes` 和 KV id。`worker/.gitignore` 已忽略 `wrangler.*.jsonc`，这类带真实域名与 KV id 的配置不会误提交。

```bash
cd worker
npx wrangler kv namespace create signui-kvdb       # 新 id 填进新配置
npx wrangler deploy --config wrangler.signuiworker.jsonc
```

两套实例的 KV 完全隔离，管理员账号、凭据、Key 都不共享；首次访问新域名同样会进 `/admin/setup`。
当前部署的两套是 `certum-signer`（`certum.524228.xyz`，主实例）与 `signui-worker`（无自定义路由）；已经下线的实例名请勿再部署，避免把旧域名和旧 KV 又挂回来。

</details>

## 部署配置

Worker 只认一个可选 secret，其余全部在后台「系统设置」里改，存 KV、保存即生效：

| 名称 | 类型 | 说明 |
| --- | --- | --- |
| `SESSION_SECRET` | secret（可选） | 会话 cookie 的 HMAC 密钥；不设则用初始化时生成并存进 KV 的随机值 |
| `CERTUM_KV` | KV 绑定 | 账号、凭据、Key、会话、统计与运行时配置都存这里 |

后台可改的运行时配置：

| 分组 | 项目 |
| --- | --- |
| 账号自助 | 登录需要验证码（关 / 4 位数字图形码 / Cloudflare Turnstile + Site Key / Secret Key）、开放自助注册、开放找回密码 |
| 邮箱与发信 | 基础地址（邮件链接用）、发件人、Resend API Key、发信前是否需要验证码、邮件服务状态 |
| 服务与地址 | Certum API 根地址、TSA 上游、中间证书 PEM、是否记录签名明细 |

> 中间证书 PEM 要填 CA 下发的中间证书（本仓库签发的证书是 `Certum Extended Validation Code Signing 2021 CA`，可从叶子证书的 AIA 地址 `http://repository.certum.pl/cevcsca2021.cer` 取）。留空时 `/v1/sign` 只返回叶子证书，签名里不带中间证书，Windows 上 `WinVerifyTrust` 会报 `0x800b010a`（证书链构建失败，缺中间证书），`.github/workflows/build-clients.yml` 的签名校验步骤也会因此失败。

## 技术架构

| 层 | 实现 |
| --- | --- |
| 运行时 | Cloudflare Workers（也支持 `wrangler dev` 本地跑） |
| Web 框架 | Hono 4 + TypeScript |
| 存储 | KV（`CERTUM_KV`）：用户、凭据、Key、会话、统计、运行时配置、验证码 |
| 页面 | 服务端渲染 + 原生 `<dialog>`，无前端构建步骤 |
| 客户端 | C++17 / CMake，WinHTTP（Windows）与 libcurl（Linux），Win32 自绘 GUI 与 GTK3 GUI，zlib（JAR/APK 归档） |
| 密码学 | OpenSSL 3（客户端），PBKDF2-HMAC-SHA256 与 WebCrypto（Worker） |

```
worker/        Cloudflare Worker：管理后台 + 用户门户 + 签名 API
client/        C++17 客户端：CLI + Win32 / GTK3 GUI
docs/          Certum 云签名协议逆向记录
```

## API

鉴权：`Authorization: Bearer csk_…`（也接受 `X-Api-Key`）。Key 绑定的凭据决定用哪张证书。

### `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 位 SHA-256 十六进制>","algorithm":"sha256","file":{"sha256":"<原始文件 SHA-256>"}}'
```

`file.sha256` 只在证书开启病毒查杀时必需：服务端会按它复核扫描结果，缺了返回 `scan_proof_required`。没开查杀的证书可以不带。

批量（一次云端调用，最多 16 条）：

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` 取 `sha256`（默认）/ `sha1` / `sha384` / `sha512`，也接受 `sha-256`、`SHA256` 之类写法；摘要长度分别要求 64 / 40 / 96 / 128 位十六进制，长度不符返回 `bad_hash`，取值不认识返回 `bad_algorithm`。

> 后台开启严格签名模式后，`POST /v1/sign` 一律返回 `403 artifact_binding_required`，必须改用下面的 `POST /v1/sign/file` 上传完整文件。

成功响应：

```json
{
  "ok": true,
  "algorithm": "sha256",
  "signatures": ["<1024 位十六进制，RSA-4096 签名>"],
  "certificate": {
    "pem": "-----BEGIN CERTIFICATE-----\n...",
    "chain": [],
    "serial": "<卡片序列号>",
    "fingerprint256": "<证书 DER 的 SHA-256>"
  },
  "credential": { "id": "cred_xxx", "label": "…", "email": "…" },
  "meta": { "keyId": "...", "keyName": "CI", "count": 1, "durationMs": 842, "requestId": "..." }
}
```

失败响应统一为 `{"ok":false,"error":{"code":"...","message":"..."}}`：`bad_hash` / `bad_algorithm` / `unauthorized` / `quota_exceeded` / `credential_missing` / `credential_disabled` / `credential_not_assigned` / `digest_algorithm_unsupported` / `task_failed` / `signature_missing` / `scan_proof_required` / `scan_required` / `scan_risk_too_high` / `scan_not_configured` / `artifact_binding_required` 等。

Key 绑定的证书必须仍分配给该 Key 的账号：后台把证书换成另一张、或从账号上撤掉之后，绑在旧证书上的 Key 立刻失去签名能力（`/v1/*` 统一返回 403 `credential_not_assigned`），要换证书得在客户端重新建一把 Key。

### `POST /v1/sign/file`（严格模式 / 强制文件绑定）

`multipart/form-data`，包含 `file`（完整待签文件）与 `meta`（JSON 字符串）。服务端在本次请求的内存中完成：

1. 重算整文件 SHA-256，按有效查杀策略强制校验扫描结果（严格模式下即使证书设为「不扫描」也要求扫描）；
2. 按 `meta.format` 从上传字节重算真正送签的摘要，并与客户端提交的 `digest` 核对，不一致直接拒绝；
3. 只对服务端推导出的摘要请求 Certum 签名，并把整文件 SHA-256 写入签名记录（`binding: "verified"`）。

文件只在请求内处理，不写入 R2 / KV 等持久存储；上传体积受单文件上限（默认 100 MB）和 Cloudflare 域名入站上限约束，超出返回 `413 file_too_large`。严格模式目前只支持 SHA-256。

`meta` 三种格式：

```json
{"format":"pe","algorithm":"sha256","digest":"<Authenticode SHA-256 十六进制>"}
```

```json
{"format":"jar","algorithm":"sha256","manifest":"<MANIFEST.MF 的 base64>","sf":"<CERT.SF 的 base64>","digest":"<signedAttributes 的 SHA-256 十六进制>"}
```

```json
{"format":"apk","algorithm":"sha256","signers":[
  {"scheme":"v2","signedData":"<signedData 的 base64>","digest":"<signedData 的 SHA-256>"},
  {"scheme":"v3","signedData":"<signedData 的 base64>","digest":"<signedData 的 SHA-256>"}
]}
```

- PE：服务端从上传文件重算 Authenticode 摘要（与客户端一致，含证书表前的 8 字节对齐填充），再推导 authenticatedAttributes 的 SHA-256 作为送签摘要。
- JAR：服务端解析 ZIP、解压每个非签名条目，核对 `MANIFEST.MF` 里的 `SHA-256-Digest`、`CERT.SF` 的 `SHA-256-Digest-Manifest`，再复现 CMS signedAttributes 的 DER 得到送签摘要。
- APK：服务端定位 APK Signing Block 与中央目录，按 1 MB 分块重算 sections 1/3/4 的内容摘要，核对 v2 / v3 的 signedData 及其中证书（必须与当前凭据证书一致），再对每个 signedData 求 SHA-256 送签。

成功响应在 `/v1/sign` 的基础上增加 `binding: "verified"`、`format`（`pe` / `jar` / `apk`）与 `fileSha256`，`signatures` 与重算出的摘要顺序一一对应（APK 为 v2、v3 两条）。校验失败返回 `400`，错误码包括 `bad_multipart` / `bad_request` / `bad_format` / `bad_algorithm` / `pe_digest_mismatch` / `jar_bad_request` / `jar_sf_invalid` / `jar_sf_mismatch` / `jar_manifest_incomplete` / `jar_manifest_invalid` / `jar_entry_mismatch` / `jar_digest_mismatch` / `bad_apk` / `apk_bad_request` / `apk_bad_algorithm` / `apk_digest_mismatch` / `apk_cert_mismatch` / `apk_signed_data_digest_mismatch` 等。

### 桌面客户端接口

| 接口 | 说明 |
| --- | --- |
| `POST /api/client/login` | 邮箱 + 密码换会话 token，同时返回可用的 Key 与证书列表；也接受旧客户端的 `username` 字段；开启登录验证码时需额外带 `captchaId` + `captcha`（固定数字图形码） |
| `GET /api/client/captcha` | 取一张 4 位数字图形验证码（`id` + `svg` + `dataUrl`） |
| `GET /api/client/session` | 校验 token 并返回账号下的 Key 与证书（客户端进入密钥页时用来同步） |
| `POST /api/client/logout` | 注销当前 token |
| `GET /api/client/keys` | 列出账号下的 Key |
| `POST /api/client/keys` | 新建 Key：新版客户端在本地生成明文，只上传 `hash` + `prefix`；旧客户端不带 `hash` 时服务端仍生成明文并返回一次 |
| `POST /api/client/keys/:id/reveal` | 换发新值：同样支持客户端本地生成（`hash` + `prefix`），旧值立即失效 |
| `DELETE /api/client/keys/:id` | 删除自己的 Key，所有设备立即失效 |

登录 / 会话 / 列表接口返回的每把 Key 都带 `credentialId` 与 `credentialLabel`（证书名字），
客户端直接把证书名画在 Key 卡片上，不依赖证书是否分配给了这个人。

### 其它

| 接口 | 说明 |
| --- | --- |
| `GET /v1/certificate` | 当前凭据的签名证书 PEM + 可选证书链 |
| `GET /v1/whoami` | 当前 Key 的归属用户、Key 限额、用户每日限额与总限额（已用 / 上限）、今日用量、绑定凭据 |
| `GET /v1/stats` | 全局统计 + 自己与账号的用量 |
| `GET /v1/scan/policy` | 当前证书的有效扫描模式、风险阈值、服务商、手动上传页地址、上传上限与是否开启严格签名模式（`strictSigning`） |
| `POST /v1/sign/file` | 严格模式签名：上传完整待签文件与 `meta`，由服务端重算并核对摘要后签名 |
| `GET /v1/scan/check?sha256=` | 按原始文件 SHA-256 查询结果（`found=false` 表示未收录） |
| `POST /v1/scan/upload?sha256=&name=` | 上传原始文件字节，Worker 中转给查杀服务，返回 `analysisId` |
| `GET /v1/scan/analysis/:id` | 轮询查杀任务（Worker 内部 20 秒节流，节省免费配额） |
| `POST /v1/timestamp` | RFC3161 时间戳代理：请求体是 TSQ，返回 TSR |
| `GET /captcha` | 生成一次性图形验证码（`{id, svg}`，5 分钟有效） |
| `GET /prefs?lang=&mode=&theme=&back=` | 切换界面语言 / 明暗 / 主题，写 cookie 后 302 回 `back` |
| `GET /health` | 探活（不触发云端请求） |

管理后台 JSON 统计：`GET /admin/api/stats`（需管理员登录）。

### 时间戳被拦怎么办

企业网里的安全软件（实测腾讯 iOA）会拦未签名程序的出网请求，客户端直连 TSA 会拿到 HTTP 403 + `检测到风险软件的网络连接`。客户端的处理是：直连失败就自动改走 `POST /v1/timestamp`（带同一个 Bearer Key），由 Worker 转发到 TSA 上游。想强制走代理可以 `--tsa worker`。

### 病毒查杀

扫描策略挂在**证书凭据**上，同一平台的不同证书可以不一样：

| 模式 | 文件未收录时 | 上传方式 |
| --- | --- | --- |
| 不扫描 | 不校验 | — |
| 手动上传 | 客户端报错并给出 `/user/scan` 与 `certumsigner scan` 两种入口 | 用户主动上传 |
| 自动上传 | 客户端签名前自动上传并轮询 | 经 Worker 中转 |

风险等级 = 报毒引擎数 + 可疑引擎数，`0` 表示必须全绿；允许值在凭据编辑弹窗里设置。`/v1/sign` 会再次按 `file.sha256` 查结果，未收录返回 `409 scan_required`，超阈值返回 `403 scan_risk_too_high`，服务商未配置返回 `503 scan_not_configured`（强制扫描失败即拒绝签名，不会静默放行）。

**严格签名模式**（后台「系统设置 → 病毒查杀」勾选，默认关闭）：开启后证书级「不扫描」失效，所有签名都强制要求扫描结果，并且只接受 `POST /v1/sign/file` 上传完整待签文件的请求。`/v1/sign` 直接返回 `403 artifact_binding_required`；`/v1/scan/policy` 会把该证书的有效策略按「自动上传」返回并带上 `strictSigning: true`，新版客户端据此先自动查杀、再上传文件送签。这样服务端只对自己从上传内容推导出的摘要签名，文件在请求内处理完即释放，不写入 R2 / KV。该开关默认关闭，关闭时 `/v1/sign` 与旧版客户端（1.3.1 及更早）保持完全兼容；开启后 1.4.0 之前的客户端调用 `/v1/sign` 会收到 `403 artifact_binding_required`，需先升级客户端。严格签名模式与「允许客户端直传」互斥：两者只能开启其中一个，开启严格模式时直传会自动关闭，后台同时提交两个开关会被拒绝。

**服务商与免费额度**（后台「系统设置 → 病毒查杀」填 API Key）：

| Provider | 免费额度 | 单文件 | 说明 |
| --- | --- | --- | --- |
| VirusTotal（默认） | 4 次/分钟、500 次/天 | 32 MB 直传；大文件通道 650 MB | 支持按 SHA-256 查询，未收录再上传 |
| MetaDefender Cloud | 约 1000 次 hash 查询/天、150 次扫描/天 | 750 MB | 支持按 SHA-256 查询；实际受域名入站上限约束 |

**大文件**：后台「单文件上传上限」（`scanMaxUploadMb`，默认 100 MB）约束经 Worker 的上传与查杀。≤ 32 MB 由 Worker 缓冲后转发（顺便重算 SHA-256 校验声明值）；> 32 MB 改成流式转发，VirusTotal 走 `/files/upload_url` 的一次性地址（单文件上限 650 MB），Worker 不会把文件读进内存。但 Worker 的入站请求体受**域名套餐**限制：Free / Pro 100 MB、Business 200 MB、Enterprise 最高 5 GB（可在域名的 `Maximum Upload Size` 里调整）。因此在 Free/Pro 上实际天花板是 100 MB，默认上限也就设成 100 MB；真要传 650 MB 需要 Enterprise 域名，代码无需修改。严格模式下的 `/v1/sign/file` 必须把整份文件读入 Worker 内存重算摘要，因此接近 100 MB 的文件会贴近 Workers 的 128 MB 内存上限。

**直传模式（`scanDirectUpload`，默认关闭）**：在后台「系统设置 → 病毒查杀」打开后，`/v1/scan/upload-target` 会把 VirusTotal 的一次性上传地址连同 API Key 一起下发给客户端，由客户端直接上传，Worker 不搬运字节——速度快，也不受 Worker 入站 100 MB 限制，但 **Key 会暴露给客户端**，只建议在完全可信的环境里开。传完客户端用 `/v1/scan/analysis` 登记分析 ID，Worker 照旧按 SHA-256 缓存结果并在 `/v1/sign` 强制校验。关闭时（默认）走 Worker 流式中转，Key 不出服务端。该开关与严格签名模式互斥，不能与严格签名模式同时开启。

Cloudmersive 的免费版只有 600 次/月、3.5 MB，而且只能上传文件、不能按 hash 查询，不适合作为这里的「先查后传」入口，所以没有内置。

**隐私与条款**：VirusTotal 公共 API 会把提交或查询的文件加入其公开样本库，且免费版不可用于商业产品；敏感构建请改用 MetaDefender 或自建私有扫描服务（把「查杀 API 地址」指向自己的反代/网关）。上传前请自行确认合规。

**信任模型**：非严格模式下，Worker 只能校验「声明的 SHA-256 在查杀服务里是干净的」，无法从格式摘要反推原始文件；自动上传时，≤32 MB 的文件由 Worker 重新计算 SHA-256 并与声明值比对，大文件流式转发无法边传边算，改为等查杀服务返回文件哈希后再核对，不一致就拒绝采用结果。严格模式下签名摘要由 Worker 从上传字节自行推导，签名只绑定到通过查杀的实际上传内容，Key 持有者无法再拿任意摘要换签名。关闭严格模式时 API Key 持有者仍是受信主体，设计防的是客户端 bug / 误签，不是防恶意 Key 持有者。

## 发布与版本

| 触发 | 结果 |
| --- | --- |
| 推 `v*` tag（如 `v1.0`） | 构建 8 个产物，发布带版本号的正式 Release，并设为 Latest |
| `client/src/**`、`client/CMakeLists.txt` 或 `LICENSE` 合进 `main` | 自动构建并刷新 [`beta`](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta) 预发布（不算 Latest） |
| Actions 里手动运行 `Release` | 用输入的 tag 名发布正式版 |

```bash
git tag v1.0 && git push origin v1.0        # 发正式版
```

早期的滚动 `latest` release 已下线：主页与 README 里的 `/releases/latest` 会自动跟随最新**正式版**，`beta` 是预发布，不会顶掉它。构建流程在 `.github/workflows/build-clients.yml`（可复用），发布入口分别是 `release.yml` 与 `beta.yml`。

### Windows 产物签名

`v1.3` 起，Windows 的 `certumsigner.exe` 在发布前会用 **Finnox Tech Ltd** 的 Certum 云签名证书签一遍：CI 里跑本项目自己的 CLI（`certumsigner sign`），把摘要发给平台、再由 Certum 云端 HSM 返回签名，私钥不落地。这需要两个仓库 Secret：

| Secret | 内容 |
| --- | --- |
| `CERTUM_SIGNER_SERVER` | 平台地址，例如 `https://certum.524228.xyz` |
| `CERTUM_SIGNER_API_KEY` | 绑定 Finnox 证书的 `csk_…` Key |

配置顺序：后台「用户 → 分配证书」把 Finnox 证书分给签名账号 → 用客户端新建一把绑定该证书的 Key → 把地址与 Key 存进 Secrets。缺 Secret 时 beta 只告警不签名，打 `v*` tag 发正式版会直接失败（避免发出未签名产物）。

签名由 x64 的 CLI 统一完成，arm64 的 exe 也不需要跑起来；签完立刻用 `WinVerifyTrust` 校验，不通过就中断发布。

## 安全设计

- **OTP 种子存在 KV 的凭据记录里**，客户端拿不到，也不参与签名；KV 是静态加密的，但能读这个 namespace 的 API Token 就能读到明文，生产环境请把 Token 权限收紧到单个 namespace。
- **API Key 只存 SHA-256 哈希**，明文只在创建后显示一次（5 分钟后自动删除）；`/reveal` 是「删旧哈希、发新值」，旧值立刻失效。Key 绑定 `userId` + `credentialId`，停用用户或凭据都会立即失效。新版客户端改为**在本机生成明文**，只把哈希与前缀发给平台，服务端连一次性的明文都看不到；本机 `config.json` 里保存明文用于日常「使用」（不换发），换机器或删配置后只能用「换发」重新拿回，届时其他设备上的旧值立即失效。
- **证书分配是签名的硬前提**：后台把证书从账号上撤掉后，绑定这张证书的旧 Key 立刻被 `/v1/*` 以 403 `credential_not_assigned` 拒绝（不再静默沿用旧证书签名），客户端、用户门户和后台都会把这类 Key 标出来；管理员保存账号时还会提示有多少把 Key 因此失效。改凭据的登录邮箱 / TOTP 种子 / 证书指纹会同时作废缓存的 Certum 会话与证书卡片，避免继续用旧账号签名。
- **密码**用 PBKDF2-HMAC-SHA256（1 万次迭代）加盐存储，用户与管理员同一套；会话记在 KV 里可吊销，写操作校验 CSRF，登录失败按 IP 限速。
  迭代次数固定 1 万次：Workers 对 PBKDF2 的硬上限是 10 万次，而免费版只有 10ms CPU，1 万次约 2~3ms。改动该常量等于让所有已存密码失效。
- **签名接口不放任任何字节**：摘要长度必须精确匹配算法，单次最多 16 条，云端返回的签名会在客户端用证书公钥验一遍再写文件。开启严格签名模式后，服务端只对从上传文件重算并核对过的摘要签名。

## 已知限制

- 统计用 KV 读-改-写实现，**高并发时会丢计数**；要精确计数请换 Durable Object。
- 打开后台或凭据页会按需触发 Certum 登录（未登录时最多重试 3 次 OTP），凭据错误时会有几次失败请求。
- `SHA1` 摘要对 Certum EV 卡片会被云端拒绝，`/v1/sign` 返回 `digest_algorithm_unsupported`；要签老系统兼容的 SHA-1 只能换一张支持它的证书。
- 支持 PE（`.exe/.dll/.sys/.efi/.ocx` 等，Authenticode + PKCS#7）、Windows 目录（`.cat`）、JAR（`MANIFEST.MF` + `CERT.SF` + `CERT.RSA`，CMS/PKCS#7）、APK（Signature Scheme v2 + v3 签名块）、PDF、Office（`.docx/.xlsx/.pptx`），以及 `.ko`、分离式 `.p7s`/`.sig`、OpenPGP 的 RPM / DEB / AppImage；不支持 MSI / CAB / 脚本，APK 不写 v1（JAR）签名。Flatpak 需要在打包/构建 OSTree 仓库提交时用 `--gpg-sign` / `--gpg-keys` 签名，客户端不支持对成品 `.flatpak` 后补签名。
- JAR / APK / Office / PDF / .cat / .ko / DEB / RPM / AppImage 目前固定使用 SHA-256（不参与 PE 的多算法嵌套签名）；APK v2/v3 签名块与 Office 签名不包含 RFC3161 时间戳；JAR/APK/Office 仅支持普通 ZIP（JAR/APK 非 ZIP64、未加密，Office 支持现有 ZIP 重写但仅单卷），加密条目与 ZIP64 会被拒绝。
- 病毒查杀按原始文件 SHA-256 工作：≤32 MB 由 Worker 缓冲，32–650 MB 流式转发（VirusTotal 大文件通道）；经 Worker 的上传受后台单文件上限（默认 100 MB）与域名入站上限约束，650 MB 需要 Enterprise 域名。免费配额（VT 4 次/分钟）也决定了自动扫描不会很快，批量签名建议错峰。严格模式下完整文件由 Worker 读入内存校验，大文件会接近 Workers 的 128 MB 内存上限。
- VirusTotal 公共 API 会把样本加入公开库且不可用于商业产品；需要私密扫描请换 MetaDefender 或自建反代。
- Workers 有子请求数限制：一次签名通常 3~8 个请求，批量签名请控制在十几条摘要内。
- 注册 / 找回密码默认关闭；没配 Resend 时只能由管理员在用户详情页重置密码。

## 验证状态

<details>
<summary>展开查看实测记录</summary>

- Worker：`npx tsc --noEmit` 通过，`npm test` 125 项通过（TOTP 命中 RFC 6238 向量、multipart 解析、编码 / 哈希、KV 存储与密码哈希、用户邮箱唯一性、管理员账号初始化与改密码、运行时配置保存回读与默认值（上传上限 100 MB、严格签名开关、严格模式与客户端直传互斥）、设置页说明收进信息图标气泡、签名记录 / 统计 / 用户 / 凭据列表并发批量读取 KV、查杀风险阈值 / 结果缓存 / 上传 SHA-256 校验 / 大文件流式转发与哈希核对 / 直传目标下发与分析 ID 登记 / 严格模式策略、客户端本地生成 Key 的哈希注册、换发与删除 / 证书分配撤销后的 403、后台与门户的失效标记、改凭据身份时作废 Certum 会话与卡片缓存、总限额边界与重置基准、Key 数量上限与上传限流；以及签名校验模块：SHA-256 实现、PE Authenticode 摘要 / 8 字节填充 / authenticatedAttributes、ZIP 解析与 stored/deflate 解压、JAR MANIFEST/SF/signedAttrs 校验与篡改拒绝、APK v2/v3 分块摘要 / signedData 解析 / 证书与重复方案校验、.cat 目录文件 authenticatedAttributes 重建与校验、Office OOXML SignedInfo 规范化校验、RPM / DEB / AppImage 严格模式摘要推导校验）。
- 真实 Certum 链路已跑通（2026-11，Windows x64）：邮箱 + TOTP 登录成功，`/v1/certificate` 返回 EV 代码签名证书，`/v1/sign` 用真实 SHA-256 摘要换回 512 字节签名，写进 PE 后 `WinVerifyTrust` 返回**签名有效**；加真实 Certum 时间戳后仍有效。
- 界面：四套主题 × 明暗、中英切换、弹窗、900px 与手机宽度（390 / 563px）逐页核对无横向滚动；登录验证码刷新与校验、系统设置持久化（说明收进信息图标点击展开）、用户级配额与总限额展示、用户改 Key 名称均实测。
- 客户端（2.0）：MSVC 14.44 + Windows SDK 10.0.22621 以 `/W4 /permissive-` 零告警编译；本地模拟 Worker 走通 CLI 端到端签名（Office DOCX → WindowsBase `Verify=Success`、`.cat` → 本地校验通过且 `signtool verify` 能解析主签名（自签测试证书与 signtool 自签目录基线一样仅报根不受信）、分离式 `.p7s` → 客户端校验通过、`.cat`/Office 重复 `--skip-signed` 跳过）；Office 篡改检测双方均拒绝；`.cat` 用 Windows SDK `makecat` 生成的目录做结构对照与重复签名测试；代理签名协议与 sha1/256/384/512 实测通过；DEB/RPM/AppImage 产物经 gpg 校验通过。
- 客户端（1.5）：MSVC 14.44 + Windows SDK 10.0.22621 + 静态 OpenSSL 3.5.9 以 `/W4 /permissive-` 零告警编译；Win32 GUI 走通登录 → 换发 Key → 拖拽批量签名 → `WinVerifyTrust` 校验；125% 缩放下布局不裁切。JAR/APK 签名在本地做了交叉验证：用 Node 生成含 deflate / stored / data descriptor 条目的夹具，客户端产出的已签名 JAR 与已签名 APK 交给 Worker 的 `verifyJarUpload` / `verifyApkUpload` 校验全部通过（条目内容、摘要、v2/v3 signedData、证书一致），对已签名文件再次签名后摘要保持一致；另用 CI 构建的 Windows CLI 对本地模拟签名服务跑通严格模式端到端（PE / JAR / APK 上传 → 服务端重算摘要 → 签名写回），PE 的 `WinVerifyTrust` 识别签名结构（自签证书仅根不受信 0x800b0109），JAR 的 CMS 经 `openssl cms -verify` 验证且内容与 `.SF` 一致，APK v2/v3 签名块逐字段解析并通过证书公钥验签；再用官方 `jarsigner`（JDK 21）验证客户端签名的 JAR 输出「jar 已验证」，`apksigner`（Android build-tools 34）对客户端签名的 APK 同时验证 v2 与 v3 通过（`MANIFEST.MF` 已放在 JAR 首位以兼容 `JarInputStream`）。随后用 v1.5 CLI 对线上服务签名真实 JAR / APK 成功，`jarsigner` 验证 JAR 签名与证书链有效（含 DigiCert 时间戳），`apksigner` 验证 APK v2 + v3 通过；旧版 v1.3.1 客户端在同一 Worker 上签名 PE 仍通过 `WinVerifyTrust`（输出「签名有效」），确认严格模式默认关闭时旧客户端保持兼容。
- GitHub Actions：4 个平台任务全部 success，8 个产物文件名与主页下载链接一致。Linux GTK3 GUI 在 CI 上真实编译通过，运行时交互未逐一实测。

</details>

## 帮助支持

- 遇到 Bug 或想要新功能：去 [Issues](https://github.com/PIKACHUIM/CertumSigner/issues)
- 使用问题、部署经验：去 [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions)（没有就开一个）
- Certum 云端协议细节：见 [`docs/certum-api.md`](docs/certum-api.md)

## 开源许可

本项目基于 [AGPL-3.0-or-later](LICENSE) 发布（© 2026 pikachuren）。客户端「设置 → 软件许可」打开的是应用内许可页，正文是 AGPL-3.0 声明，并给出[官方全文](https://www.gnu.org/licenses/agpl-3.0.txt)与仓库源码地址。

## 致谢

- [Certum SimplySign](https://www.certum.pl/) 提供云端签名能力
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) 提供运行时与框架
- [OpenSSL](https://www.openssl.org/)、[libcurl](https://curl.se/libcurl/)、[GTK](https://www.gtk.org/) 支撑客户端
