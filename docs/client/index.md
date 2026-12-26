# 客户端下载与使用

C++17 客户端，支持 Windows 和 Linux，提供 CLI 与图形界面。格式处理和签名组装都在本地完成，只有「对摘要做 RSA 签名」交给 Worker（Certum 云端 HSM，或后台导入的私钥、代理智能卡）。

## 下载

Windows / Linux × x64 / a64 的 GUI 与 CLI 全部为单文件，Windows x64 另提供 Inno Setup 安装包，全部由 GitHub Actions 构建：

| 平台 \ 架构 | x64 | a64 |
| --- | --- | --- |
| Windows（GUI / CLI） | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-x64-gui.exe) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-x64-cli.exe) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-a64-gui.exe) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-a64-cli.exe) |
| Linux（GTK3 / CLI） | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-gui.AppImage) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-x64-cli) | [GUI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-a64-gui.AppImage) · [CLI](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-linux-a64-cli) |

链接指向最新正式版。Windows x64 提供[绿色单文件 `certumsigner-winnt-x64-gui.exe`](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-x64-gui.exe) 和 [Inno Setup 安装包 `certumsigner-winnt-x64-setup.exe`](https://github.com/PIKACHUIM/CertumSigner/releases/latest/download/certumsigner-winnt-x64-setup.exe)；Windows 客户端支持在设置中检查更新，绿色版自动替换自身，安装版自动下载并运行新安装包。

## 图形界面

Windows 是自绘 Win32 程序，Linux 使用 GTK3，首次使用走三步：

```
登录 ──► 签名 ⇄ 凭据 ⇄ 设置
```

1. 登录：填平台地址（你的 Worker 域名）、邮箱、密码，回车提交。
2. 密钥管理：与平台实时同步账号下的 Key。每行显示绑定的证书凭据、Key 前缀、每日额度，以及本机是否保存了明文（`本机已保存` / `仅平台` / `平台已删除`）。`使用` 直接切换到本机已存的 Key，不影响其他设备；本机没有明文时才提示换发。`换发新值` 与 `删除` 作用于平台，删除后所有设备立即失效。新建时选好证书凭据，明文在本地生成，平台只收到 SHA-256 与前缀。如果 Key 绑定的证书已被后台换掉或撤销，卡片会显示 `证书未分配`，此时需要在新建卡片里用新证书建一把 Key。
3. 签名：拖文件进窗口或点击上传，队列里逐条可删、可批量签。每行显示等待 / 查杀中 / 签名中 / 成功 / 失败（失败行第二行写原因）/ 已跳过；可勾选「跳过已有签名」与「分离式签名（.p7s）」；签完点击 `验证签名`（PE / JAR / APK 走 WinVerifyTrust，PDF / Office / `.cat` / `.ko` / 分离式在客户端校验）。

设置页分四块：连接（平台地址、API Key）、签名选项（算法多选、时间戳、内置 TSA、是否备份原文件）、界面（语言 / 主题）、关于（应用内 AGPL 许可页、项目地址、重新登录）。配置写在 `%APPDATA%\CertumSigner\config.json`（Linux 为 `~/.config/certumsigner/config.json`），下次启动直接进签名页。

## 命令行

先配置一次：

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
```

常用命令：

```bash
# 签名
certumsigner sign dist/app.exe                    # SHA-256 + 时间戳
certumsigner sign dist/ --recursive --yes         # 整个目录
certumsigner sign app.exe --sha256 --sha384       # 同一文件写多份签名
certumsigner sign legacy.dll --sha1               # 老系统要求时（EV 卡片会拒绝）
certumsigner sign app.exe --no-timestamp --backup # 不加时间戳、保留原文件
certumsigner sign lib.jar                         # JAR：MANIFEST.MF + CERT.SF + CERT.RSA（SHA-256，可用 --sha1/--sha384/--sha512）
certumsigner sign app.apk                         # APK：v2 + v3 签名块（SHA-256 或 --sha512）
certumsigner sign doc.pdf                         # PDF：追加增量签名（默认 SHA-256，可选其他算法）
certumsigner sign report.docx                     # Office：DOCX / XLSX / PPTX OPC 数字签名
certumsigner sign driver.cat                      # Windows 目录：签名现有 .cat
certumsigner sign module.ko                       # 内核模块：PKCS#7 追加签名
certumsigner sign app.exe --detached              # 分离式签名：CMS 输出 app.exe.p7s，OpenPGP 凭据输出 app.exe.sig
certumsigner sign pkg.deb                         # DEB / RPM / AppImage / Flatpak（OpenPGP 凭据）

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

时间戳（RFC3161）默认连 DigiCert 等内置 TSA，也可以自定义：

```bash
certumsigner config --tsa http://timestamp.digicert.com
certumsigner sign app.exe --tsa http://timestamp.digicert.com
certumsigner sign app.exe --tsa worker      # 强制走 Worker 的 /v1/timestamp
```

直连 TSA 失败时（企业网安全软件常返回 403「检测到风险软件的网络连接」），客户端会自动改走 Worker 的 `/v1/timestamp` 再试一次，日志里会写明切换原因；两条路都失败才降级成不带时间戳的签名。

环境变量 `CERTUM_SIGNER_SERVER` / `CERTUM_SIGNER_API_KEY` 优先于配置文件，适合 CI；TSA 地址优先级为 `--tsa` > `CERTUM_SIGNER_TSA` > 配置文件 `tsa_url` > 内置 `tsa_name`。

## 配置文件字段

GUI 和 CLI 共用同一份配置文件：

| 字段 | 说明 |
| --- | --- |
| `server` / `api_key` | 平台地址与当前 Key 明文（本机生成，平台只有哈希） |
| `username` / `key_name` | 上次登录的账号与 Key 名，只用于界面显示 |
| `session_token` / `session_expires` | `/api/client` 会话 token 与过期时间（毫秒时间戳） |
| `local_keys` | 本机持有的 Key 数组：`id` / `name` / `prefix` / `credential_id` / `credential_label` / `server` / `plaintext` / `created_at` |
| `algorithms` | 要用的摘要算法数组，取值 `sha1` / `sha256` / `sha384` / `sha512`，默认 `["sha256"]` |
| `algorithm` | 兼容旧配置的单个算法字段 |
| `timestamp` | 是否加 RFC3161 时间戳，默认 `true` |
| `tsa_name` | 内置 TSA 名字，默认 `DigiCert` |
| `tsa_url` | 自定义 TSA 地址，非空时优先于 `tsa_name`（也支持 `worker` / `auto`） |
| `backup` | 是否留一份 `.orig` 备份，默认 `false` |
| `detached` | 是否启用分离式签名，默认 `false` |
| `lang` | `zh` / `en`；空表示跟随系统 |
| `theme` | `auto` / `dark` / `light` |

## 病毒查杀与严格模式

管理员给证书设置了「必须扫描」后，签名前会先算原始文件 SHA-256 并让 Worker 按它查结果：

- 自动上传：文件未收录时，客户端经 Worker 中转上传并轮询，完成后继续签名。
- 手动上传：客户端报错并给出两个入口：打开 `https://你的域名/user/scan` 上传，或运行 `certumsigner scan app.exe`。

严格签名模式按证书在后台单独设置，新凭据默认开启且不允许直传。开启后所有签名都要把待签文件通过 `POST /v1/sign/file` 上传：PE / EFI / SYS / JAR / APK / PDF / `.ko` / 分离式 / `.cat` / OpenPGP RPM / DEB / AppImage / Flatpak 上传原文件，Office 上传带占位签名部件的临时文档；Worker 重算整文件 SHA-256、强制查杀，再按格式重算或核对摘要，一致才签发。严格模式支持 SHA-1 / SHA-256 / SHA-384 / SHA-512（`meta.algorithm`，OpenPGP 同时带 `openpgp.hashAlgo`），APK 仅支持 SHA-256 / SHA-512；单文件上传受服务端上限（默认 100 MB）与域名入站上限约束。

## 代理智能卡服务（Windows）

在插着智能卡的 Windows PC 上运行：

```bash
certumsigner proxy --print-key                    # 显示本机 X25519 公钥，填进后台凭据的「API 公钥」
certumsigner proxy --port 8443 --cert <SHA-256>   # 启动 HTTPS 代理签名服务，仅一张可用证书时可省 --cert
```

服务会自动生成并持久化 X25519 身份与自签 TLS 证书（也可用 `--tls-cert` / `--tls-key` 指定已有证书），通过 CNG / CryptoAPI 调用实体智能卡签名；后台建代理智能卡凭据时填写代理地址、API 公钥与证书 SHA-256 即可。

## 客户端限制

- 支持 PE（`.exe/.dll/.sys/.efi/.ocx` 等）、Windows 目录（`.cat`）、JAR、APK（v2 + v3 签名块）、PDF、Office（`.docx/.xlsx/.pptx`）、`.ko`、分离式 `.p7s`/`.sig` 以及 OpenPGP 的 RPM / DEB / AppImage / Flatpak。MSI、CAB、PowerShell 脚本不在范围内；APK 不写 v1（JAR）签名。Flatpak 支持对成品 `.flatpak` 后补签名：解析 OSTree static-delta superblock 中的 commit，对 commit 字节做 OpenPGP 分离签名后写入 commitmeta 的 `ostree.gpgsigs`，并把公钥追加到 `gpg-keys`；已带 `OSTSGNDT` delta 签名的 bundle 暂不支持。OpenPGP 输出的 `.sig` 为二进制签名包，客户端 `verify` 暂不能直接校验，请用 `gpg --verify <sig> <文件>`；Flatpak 可用 `flatpak install` 或 `ostree` 工具验证。
- 算法支持：PE 严格与非严格模式都支持 `--sha1/--sha256/--sha384/--sha512` 叠加，多算法以嵌套签名（SPC_NESTED_SIGNATURE）写入；JAR / APK / PDF / Office / `.cat` / `.ko` / 分离式 / DEB / RPM / AppImage 支持所选算法，但仅单签名，多选时取第一个（APK 取第一个 SHA-256 或 SHA-512，两者都没有时报错）；Flatpak 可为每个所选算法各追加一个 OpenPGP 签名包；OpenPGP 支持 SHA-1 / SHA-256 / SHA-384 / SHA-512（JAR 用 `${ALG}-Digest`，Office 用对应 XMLDSig URI）。APK 签名块与 Office 签名不含 RFC3161 时间戳；JAR / APK 只支持单卷、非 ZIP64 的普通 ZIP，加密条目与 ZIP64 会被拒绝。
- `hash` 仍按 PE Authenticode 摘要设计；JAR / APK 可以用 `jarsigner -verify`、`apksigner verify`、`keytool -printcert -jarfile` 等工具复核。
- 签名会改动文件，请自行保证构建产物可重写；`--backup` 可留一份 `.orig`。
- MSVC 默认 `/MD` 构建出的 exe 依赖 `MSVCP140.dll` / `VCRUNTIME140.dll`；要单文件分发就静态链接 CRT（`-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`），此时 OpenSSL 也得用 `/MT` 编。
- Linux 上无法用 `WinVerifyTrust` 校验，请用 `osslsigncode verify` 或回 Windows 用 `signtool verify /pa`。
- SHA-1 摘要对真实 Certum EV 卡片会被云端拒绝（`digest.algorithm.error`），实际只能用 SHA-256 / SHA-384 / SHA-512（以卡片与凭据实际支持为准）；客户端会原样显示 Worker 返回的原因。
- 病毒查杀按原始文件 SHA-256：VirusTotal 免费版单文件直传 32 MB；经 Worker 上传受后台单文件上限（默认 100 MB）与 Cloudflare 域名入站上限约束，自动扫描受服务商免费配额限制，首次扫描通常要等 1–2 分钟。严格模式下完整文件会读入 Worker 内存校验，大文件接近 Workers 的 128 MB 内存上限。
