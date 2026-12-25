# CertumSigner 客户端

C++17 写的 Certum 云签名客户端，Windows 和 Linux 都能用，CLI + GUI 双入口。
它自己算摘要、自己组装签名（PE 的 PKCS#7、JAR 的 CMS、APK v2+v3 签名块、PDF / Office OPC / Windows 目录 / Linux 包等）、自己写回文件——
只把「对一段摘要做 RSA 签名」这一步交给 Worker（也就是 Certum 云端 HSM，或后台导入的 X.509 / OpenPGP 私钥、代理智能卡）。

不想自己编译可以直接从 [Releases](https://github.com/PIKACHUIM/CertumSigner/releases)
下载正式版（`/releases/latest` 指向最新稳定版）：Windows / Linux × x64 / arm64 × GUI / CLI 共 8 个产物
（同一个可执行文件带 `--gui` 就是图形界面；CLI 构建不含 Win32 / GTK 界面）。
`client/` 每次改动合进 `main` 后会刷新 [beta 预发布](https://github.com/PIKACHUIM/CertumSigner/releases/tag/beta)，
想抢先试新功能可以用它，但不要拿去发版。

## 依赖

| 平台 | 依赖 |
| --- | --- |
| Windows | Visual Studio 2019+（C++ 工作负载）、OpenSSL 3.x（vcpkg 或自建静态库）、zlib（vcpkg 或自建）；HTTP 用系统自带 WinHTTP，GUI 用 Win32 |
| Linux | `cmake`、`g++`、`libssl-dev`、`zlib1g-dev`、`libcurl4-openssl-dev`、`libgtk-3-dev`（不要 GUI 可省） |

## 构建

### Windows

CMake 会带 `UNICODE`/`_UNICODE`/`/utf-8` 等必要定义，源码里的中文提示和 `IDC_ARROW` 之类
的宏都依赖它们；用自己写的构建脚本时别漏。

OpenSSL 有两条路：

**1) vcpkg**

```powershell
vcpkg install openssl:x64-windows zlib:x64-windows
cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=C:\vcpkg\scripts\buildsystems\vcpkg.cmake
cmake --build build --config Release
# 产物：build\Release\certumsigner.exe
```

**2) 自建静态 OpenSSL**（本项目实测走的就是这条：MSVC 14.44 + Windows SDK 10.0.22621 + OpenSSL 3.5.9）

```powershell
# 在 OpenSSL 源码目录里（需要 Strawberry Perl 在 PATH 里）
perl Configure VC-WIN64A no-shared no-asm no-tests no-docs --prefix=D:\openssl
nmake                # 并行可用 jom -j16
nmake install_dev    # 只装头文件和库

cmake -B build -S . -A x64 -DOPENSSL_ROOT_DIR=D:\openssl -DOPENSSL_USE_STATIC_LIBS=TRUE -DZLIB_ROOT=D:\zlib
cmake --build build --config Release
```

`zlib` 也可以用 vcpkg 安装（`vcpkg install zlib:x64-windows`），CMake 用 `find_package(ZLIB REQUIRED)` 查找。

静态链接 OpenSSL 时注意运行库要一致：OpenSSL 的 `makefile` 里 `LIB_CFLAGS` 默认是 `/MT`，
CMake 默认 `/MD`，混链会报 `LNK2038 mismatch detected for 'RuntimeLibrary'`。
要么把 `LIB_CFLAGS` 的 `/MT` 改成 `/MD`，要么给客户端加
`-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`。`/Zi` 会让多个 `cl.exe` 抢同一个 `.pdb`，
并行编译时去掉它或加 `/FS`。

不需要 GUI：

```powershell
cmake -B build -S . -DCS_BUILD_GUI=OFF -DOPENSSL_ROOT_DIR=D:\openssl -DOPENSSL_USE_STATIC_LIBS=TRUE
```

### Linux

```bash
sudo apt install build-essential cmake libssl-dev zlib1g-dev libcurl4-openssl-dev libgtk-3-dev
cmake -B build -S . -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
sudo cmake --install build
```

## 使用

### 0. 图形界面（Windows / Linux）

双击 `certumsigner.exe`（等价于 `certumsigner --gui`）打开图形界面，第一次用走三步：

1. **登录**：填平台地址（你的 Worker 域名，例如 `https://certum.example.workers.dev`）、
   用户名、密码；密码框里按回车也能提交。
2. **凭据**：Key 全部在**本机生成**，平台只存 SHA-256 哈希与前缀（`csk_xxxxxx`），
   所以明文只在这台机器上有。页面进来自动与平台同步，每张卡片显示
   `本机已保存` / `仅平台` / `平台已删除` / `当前使用` 四种状态，以及绑定的证书与每日额度。
   如果这把 Key 绑定的证书已经被后台换掉或撤销，卡片会多一个红色 `证书未分配` 标签：
   这时 `使用` / `换发` 都会被拦下，签名也会被平台按 403 拒绝，需要在新建卡片里用新证书建一把 Key。
   卡片上的按钮：`使用`（切当前 Key，不需要联网换发）、`换发`（重新生成明文、平台旧哈希作废，
   影响所有设备，先弹确认）、`删除`（只删平台记录，本机副本一并清掉，同样先确认），
   `同步` 重新拉一次平台列表（没登录会话时直接跳登录页）。
   列表下方的新建卡片填名称 + 选证书（证书下拉旁边有 `刷新证书`，重新向平台拉一次可用证书），
   本地生成后把哈希注册到平台；卡片标题会显示当前可用证书数量。
   登录后会自动挑 Key：本机保存且平台仍在的 Key 直接用（进签名页）；账号下只有一把
   就静默换发并进入；一把都没有但有可用证书时自动新建；多把且都对不上才需要手选。
3. **签名**：拖文件进窗口或点上传（支持 PE / EFI / SYS / Windows 目录 `.cat` / PDF / JAR / APK / Office DOCX·XLSX·PPTX / `.ko` / RPM·DEB·AppImage），队列里逐条可删，`开始签名` 批量跑，
   每行显示等待 / 查杀中 / 签名中 / 成功 / 失败（失败行直接显示原因）/ 已跳过；可选「跳过已有签名」与「分离式签名」（可多选 `.p7s` / `.sig` / `.cat`，并隐藏跳过已有 / 备份原文件 / 驱动交叉选项）；工具栏「生成 CAT」可多选文件生成目录并加入队列；
   签完点 `验证签名`：PE / JAR / APK 走 WinVerifyTrust，PDF / Office / `.cat` / `.ko` / 分离式走客户端本地校验。

登录换到的会话 token 与 Key 明文、偏好一起写进配置文件，下次启动直接进签名页并后台同步；
会话或 Key 失效会自动退回登录页。
把文件拖到 `certumsigner.exe` 图标上、或用「打开方式」选它，文件会直接进队列。

**设置页**：平台地址、API Key（可显示/隐藏）、摘要算法（SHA-1 / SHA-256 / SHA-384 / SHA-512
四个胶囊，**可多选**，默认只勾 SHA-256，至少保留一个）、是否加时间戳 +
内置 TSA 下拉（DigiCert / Symantec / GeoTrust / Comodo / WoSign / GlobalSign / Entrust /
GoDaddy / Certum，默认 DigiCert）、是否备份原文件、语言（中文 / English / 跟随系统）、
主题（跟随系统 / 暗色 / 亮色）、软件许可（点开是应用内的许可页，与设置页同一套卡片样式，
不是系统弹窗）、项目地址、重新登录。

### 1. 配置（只做一次）

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxxxxxxx
```

配置写到：

- Windows：`%APPDATA%\CertumSigner\config.json`
- Linux：`$XDG_CONFIG_HOME/certumsigner/config.json` 或 `~/.config/certumsigner/config.json`

环境变量 `CERTUM_SIGNER_SERVER` / `CERTUM_SIGNER_API_KEY` 优先级更高，适合 CI。

配置文件字段（GUI 和 CLI 共用一份）：

| 字段 | 说明 |
| --- | --- |
| `server` / `api_key` | 平台地址与当前 Key 明文（本机生成，平台只有哈希） |
| `username` / `key_name` | 上次登录的账号与 Key 名，只用于界面显示 |
| `session_token` / `session_expires` | `/api/client` 会话 token 与过期时间（毫秒时间戳），用于启动后自动同步、免换发切换 Key |
| `local_keys` | 本机持有的 Key 数组：`id` / `name` / `prefix` / `credential_id` / `credential_label` / `server` / `plaintext` / `created_at` |
| `algorithms` | 要用的摘要算法数组，取值 `sha1` / `sha256` / `sha384` / `sha512`，默认 `["sha256"]`；空数组按 `["sha256"]` 处理 |
| `algorithm` | 兼容旧配置的单个算法字段，写入时取 `algorithms` 第一项；读取时只有 `algorithm` 也能用 |
| `timestamp` | 是否加 RFC3161 时间戳，默认 `true` |
| `tsa_name` | 内置 TSA 名字，默认 `DigiCert` |
| `tsa_url` | 自定义 TSA 地址，非空时优先于 `tsa_name`（也支持 `worker` / `auto`） |
| `backup` | 是否留一份 `.orig` 备份，默认 `false` |
| `detached` | 是否启用分离式签名，默认 `false` |
| `detach_p7s` / `detach_sig` / `detach_cat` | 分离式签名输出格式（可多选）：CMS `.p7s` / OpenPGP `.sig` / 单文件目录 `.cat` |
| `lang` | `zh` / `en`；空 = 跟随系统 |
| `theme` | `auto` / `dark` / `light` |

### 2. 签名

```bash
# 单文件，SHA-256 + 时间戳
certumsigner sign app.exe

# JAR：生成 MANIFEST.MF + CERT.SF + CERT.RSA（CMS/PKCS#7，SHA-256）
certumsigner sign lib.jar

# APK：写入 v2 + v3 签名块（RSA PKCS#1 v1.5 + SHA-256，1 MB 分块摘要）
certumsigner sign app.apk

# PDF：增量更新追加签名域与 CMS/PKCS#7（SHA-256）
certumsigner sign doc.pdf

# Office：DOCX / XLSX / PPTX 原生 OPC 数字签名
certumsigner sign report.docx

# Windows 目录：给现有 .cat 重新签名
certumsigner sign driver.cat

# 内核模块：按 scripts/sign-file 规则追加 PKCS#7（SHA-256）
certumsigner sign module.ko

# 分离式签名：生成 app.exe.p7s，不改原文件
certumsigner sign app.exe --detached

# Linux 包（需要导入 OpenPGP 凭据）：RPM / DEB / AppImage
certumsigner sign pkg.deb

# 一次写三种签名（同一张证书表里每种算法一条）
certumsigner sign app.exe --sha256 --sha384 --sha512
certumsigner sign app.exe --alg sha256,sha384

# SHA-1（老系统要求时；Certum EV 卡片会拒绝）
certumsigner sign legacy.dll --sha1

# 算摘要而不签名，可叠加多个算法
certumsigner hash app.exe --sha1 --sha256 --sha384 --sha512

# 整个目录递归，跳过确认
certumsigner sign dist/ --recursive --yes

# 离线/无时间戳；保留原文件
certumsigner sign app.exe --no-timestamp --backup

# 看会用什么证书
certumsigner cert
```

时间戳（RFC3161）默认连 `http://time.certum.pl/`：

```bash
certumsigner config --tsa http://timestamp.digicert.com   # 记住一个替代 TSA
certumsigner sign app.exe --tsa http://timestamp.digicert.com   # 只本次生效
certumsigner sign app.exe --tsa worker                    # 强制走 Worker 的 /v1/timestamp
```

直连 TSA 失败时（企业网安全软件常返回 403「检测到风险软件的网络连接」），客户端会**自动**
改走 Worker 的 `/v1/timestamp` 再试一次，日志里会写明切换原因；只有两条路都失败才降级成
不带时间戳的签名。TSA 地址的优先级是：`--tsa` > `CERTUM_SIGNER_TSA` > 配置文件 `tsa_url` >
内置 `tsa_name`（默认 DigiCert）。

### 2.1 病毒查杀（证书要求时）

管理员给证书设置了「必须扫描」后，签名前会先算**原始文件 SHA-256** 并让 Worker 按它查结果：

- **自动上传**：文件未收录时，客户端经 Worker 中转上传并轮询，完成后继续签名。
- **手动上传**：客户端直接报错并给出两个入口——打开 `https://你的域名/user/scan` 上传，或运行：

```bash
certumsigner scan app.exe
```

`scan` 会打印风险等级（报毒 + 可疑）、引擎统计与结果页链接；风险超过证书允许值时签名会被服务端拒绝（`scan_risk_too_high`）。没有开启查杀的证书不需要这一步，`sign` 行为与以前完全一致。

**严格签名模式与直传**：严格签名模式按证书（凭据）在后台单独设置，新凭据默认开启、不允许直传；开启后所有签名都必须把待签文件通过 `POST /v1/sign/file` 上传（`multipart/form-data`，字段 `meta` + `file`）：PE / EFI / SYS / JAR / APK / PDF / `.ko` / 分离式 / `.cat` / OpenPGP RPM / DEB / AppImage 都上传原文件，Office 上传带占位签名部件的临时文档；Worker 重算整文件 SHA-256、强制查杀，再按格式从上传文件重算或核对真正送签的摘要（Office 从 `sig1.xml` 规范化 SignedInfo，RPM/DEB/AppImage 从上传包解析被签数据），一致才签发。开启严格模式时旧版 `/v1/sign` 返回 403 `artifact_binding_required`，1.4.0 起客户端会自动走文件上传。严格模式目前只支持 SHA-256。严格模式下 `.cat` 目录签名的查杀目标是目录记录的原始文件（`meta.sourceSha256`，需与 CTL 成员摘要一致），而不是 `.cat` 本身。单文件上传受服务端上限（默认 100 MB）与 Cloudflare 域名入站上限约束，超限返回 413。

### 2.2 代理智能卡服务（Windows）

在插着智能卡的 Windows PC 上运行：

```bash
certumsigner proxy --print-key                    # 显示本机 X25519 公钥，填进后台凭据的「API 公钥」
certumsigner proxy --port 8443 --cert <SHA-256>   # 启动 HTTPS 代理签名服务，仅一张可用证书时可省 --cert
```

服务自动生成并持久化 X25519 身份与自签 TLS 证书（也可用 `--tls-cert` / `--tls-key` 指定已有证书），通过 CNG / CryptoAPI 调用实体智能卡签名；后台建代理智能卡凭据时填写代理地址、API 公钥与证书 SHA-256 即可。

### 3. 校验与排查

```bash
certumsigner hash app.exe          # 打印 PE 的 Authenticode 摘要（十六进制）
certumsigner verify app.exe        # PE / JAR / APK 走 WinVerifyTrust；PDF / Office / .cat / .ko / 分离式走本地校验
certumsigner verify app.exe --sig app.exe.p7s   # 指定分离式签名文件（默认找 <文件>.p7s / .sig）
certumsigner --gui                 # 打开图形界面
```

本地校验会按扩展名分派：PDF 校验最后一个签名，Office 校验 `_xmlsignatures` 部件与关系变换，`.cat` 校验目录签名，`.ko` 校验追加签名，`.p7s` / `.sig` 校验分离式 CMS（OpenPGP 签名提示用 `gpg` 校验）；非 Windows 的 PE / JAR / APK 会提示用对应平台工具校验。

GUI 是自绘的 Win32 界面（手写绘制，不依赖任何 UI 框架），侧边栏三个入口（签名 / 凭据 / 设置），
登录单独一页：

- 侧边栏带 logo、导航，底部是账号区（圆形首字母头像 + 用户名 + 当前 Key 名）和语言、明暗、
  退出登录三个图标按钮；它们按 `GetClientRect` 的实际高度贴底，窗口放大也跟着走，
  窗口比设计尺寸宽时内容区会整体居中。
- 登录页是居中卡片，平台地址 / 用户名 / 密码三个输入框（文字在圆角框内垂直居中），
  错误提示在按钮上方。
- 凭据页按 Key 卡片列（名称 + 状态胶囊 + 证书名 + 前缀 + 每日额度），列表下方是
  `使用` / `换发` / `删除` / `同步` 四个等宽按钮，再下面是新建卡片（名称 + 证书下拉 + `刷新证书` + 新建）；
  状态分 `本机已保存` / `仅平台` / `平台已删除` / `当前使用`。
- 签名页：虚线拖拽区、队列（自绘状态胶囊 + × 删除）、队列标题栏右侧的「跳过已有签名」
  开关（默认勾选，已有签名表的文件直接标成 `已跳过` 不再重签）、`开始签名` / `验证签名`、
  等宽字体的日志面板；签名走后台线程，界面不卡。
- 可执行文件链接成 GUI 子系统：双击不会弹出控制台黑框；从 cmd / PowerShell 调用时由
  程序自己 `AttachConsole(ATTACH_PARENT_PROCESS)` 接回父控制台，输出照常打印。
  GUI 子系统不阻塞 shell，提示符会先返回，需要在脚本里等待就用 `start /wait certumsigner.exe …`。
- 设置页用卡片分区（连接 / 签名选项 / 界面 / 关于），改完立即落盘。
- 下拉框全部自绘（`WS_POPUP` + owner-draw 列表），暗色下不会出现系统白色列表；
  列表太高会自动向上翻转并夹在显示器工作区内。
- 全部文案内置中英两套，主题有明暗两套（`auto` 读系统的 `AppsUseLightTheme`），
  窗口按显示器 DPI 缩放（125% / 150% 下布局一致）。

### 中文路径 / 含空格路径

`D:\下载\测试目录\签名 副本.exe` 这类路径在 CLI 和 GUI 下都支持：命令行参数用
`CommandLineToArgvW` 取宽字符再转 UTF-8，文件读写走 `std::filesystem::u8path`，
不会按系统代码页（GBK）解释而打不开文件。

## 签名流程（和 signtool 的差别）

按扩展名自动分派 `.exe/.dll/.sys/.efi/.cat`（PE / 目录）、`.jar`、`.apk`、`.pdf`、`.docx/.xlsx/.pptx`（Office OPC）、`.ko`、`.rpm/.deb/.appimage`（OpenPGP），以及 `--detached` 分离式签名；签名前都会先做自检、写回前自动备份（`--backup`）：

```
PE：文件 ──（证书要求查杀时）原始 SHA-256 ──► /v1/scan/check / upload / analysis
  │
  └──Authenticode 摘要(SHA1/SHA256/SHA384/SHA512)──►  SpcIndirectDataContent
                                              │  组装 authenticatedAttributes
                                              │  （contentType + messageDigest）
                                              ▼  对 attrs 求哈希
                                   /v1/sign（或严格模式 /v1/sign/file）→ 云端 HSM
                                              │ 返回 RSA 签名
                                              ▼
             PKCS#7（含证书链，可选 RFC3161 时间戳）→ 写入 PE 证书表

JAR：ZIP 条目 ──解压算 SHA-256──► MANIFEST.MF ──► CERT.SF（整体与逐节摘要）
                                              │  CMS signedAttributes（contentType + messageDigest(SF)）
                                              ▼
                     /v1/sign 或 /v1/sign/file → 拼 RFC 5652 CMS SignedData（可选 RFC3161）
                                              ▼
                     重写非签名条目 + 追加 META-INF/{MANIFEST.MF,CERT.SF,CERT.RSA}

APK：定位 EOCD / 中央目录 / 旧签名块边界 ──► 1 MB 分块摘要（sections 1/3/4）
                                              │  构造 v2 / v3 signedData（含证书 DER）
                                              ▼  对 signedData 求 SHA-256
                                   /v1/sign（或严格模式 /v1/sign/file）→ 云端 HSM
                                              ▼
                     组装 APK Signing Block（v2 + v3，含公钥 SPKI）→ 插入中央目录前并修正 EOCD
```

几点实现约定：

- 摘要算法、SignerInfo 里的摘要算法、证书里的签名算法三者保持一致（SHA-1 / SHA-256 / SHA-384 /
  SHA-512）。OID 与摘要长度集中在 `src/digest.*`，PE 摘要、PKCS#7、SPC 都从那里取值。
- 勾选多个算法时，每个算法各算一次摘要、各请求一次云端、各取一次时间戳、各生成一个 PKCS#7，
  最后**一次性**写进同一张证书表（多个 `WIN_CERTIFICATE` 顺序排列）。
- PKCS#7 用**老式**结构：`eContent` 是 `SpcIndirectDataContent` 本身，不是 OCTET STRING 包装。
  这也是为什么没有用 OpenSSL 的 CMS API，而是自己拼 DER。
- 云端返回签名后，本地会先用证书公钥验一遍（`EVP_DigestVerify`），
  确认「签名确实对应这段 attributes」才写进文件——防止摘要错位或证书对不上。
- 时间戳走 `http://time.certum.pl/`（RFC 3161）。时间戳失败只警告，不阻断签名。
- 重复签名会先把旧的证书表截掉再写新的，不会越签越大。
- JAR 固定 SHA-256：清单每节以 `\r\n\r\n` 结尾（与 JDK `ManifestDigester` 对齐），`CERT.SF` 里的节摘要包含末尾空行；行宽按规范 ≤ 70 / 69 字节折行，不拆 UTF-8 字符；重写非签名条目时保留原压缩数据，只重写本地文件头并清除 data descriptor 标志，同时删掉旧签名条目再追加新的 `MANIFEST.MF` / `CERT.SF` / `CERT.RSA`。
- APK 固定写 v2 + v3（两者共用同一份 1 MB 分块内容摘要），签名算法为 RSA PKCS#1 v1.5 + SHA-256（ID `0x0103`），v3 的 SDK 范围为 28 ～ `0x7FFFFFFF`；已有签名块会被移除后重建；不生成 v1（JAR）签名与 RFC3161 时间戳。
- 严格模式下 PE / EFI / SYS / JAR / APK / PDF / `.ko` / `.cat` / OpenPGP 分离签名与 RPM / DEB / AppImage 都把原文件上传到 `/v1/sign/file`，Office 上传带占位签名部件的临时文档（并对占位文件做查杀），服务端从上传文件重算摘要并核对后才返回签名，客户端仍会在写回前做公钥自检。
- PDF 采用增量更新追加签名域与 CMS（不重写原字节）；Office 生成 `_xmlsignatures/origin.sigs`、`sig1.xml` 与关系文件并按 OPC 关系变换做 C14N；Windows 目录解析现有 CTL，按 Authenticode 目录规则组装 `contentType + messageDigest + SpcSpOpusInfo` 属性后用云端签名组装 PKCS#7；`.ko` 生成标准模块摘要后按 `scripts/sign-file` 追加不带 signedAttrs 的 CMS；分离式 `--detached` 生成 `<文件>.p7s`，OpenPGP 凭据生成 `<文件>.sig`。

## 限制

- 支持 PE（`.exe/.dll/.sys/.efi/.ocx/...`，Authenticode + PKCS#7）、Windows 目录（`.cat`）、JAR（`MANIFEST.MF` + `CERT.SF` + `CERT.RSA`）、APK（v2 + v3 签名块）、PDF、Office（`.docx/.xlsx/.pptx`）、`.ko`、分离式 `.p7s`/`.sig`、OpenPGP 的 RPM / DEB / AppImage。MSI、CAB、PowerShell 脚本不在范围内；APK 不写 v1（JAR）签名。Flatpak 需在打包/构建 OSTree 提交时签名，客户端不支持对成品 `.flatpak` 后补签名。
- JAR / APK / Office / PDF / `.cat` / `.ko` / DEB / RPM / AppImage 目前固定 SHA-256，不参与 PE 的多算法嵌套签名；APK 签名块与 Office 签名不含 RFC3161 时间戳；JAR / APK 只支持单卷、非 ZIP64 的普通 ZIP（加密条目与 ZIP64 会被拒绝），Office 支持现有单卷 ZIP 重写。
- `hash` 仍按 PE Authenticode 摘要设计；JAR / APK 也可用 `jarsigner -verify`、`apksigner verify`、`keytool -printcert -jarfile` 等对应工具复核。
- JAR / APK 只支持单卷、非 ZIP64 的普通 ZIP；加密条目、ZIP64、分卷归档会给出明确中文错误并拒绝处理。
- 签名会改动文件，请自行保证构建产物可重写；`--backup` 可留一份 `.orig`。
- MSVC 默认 `/MD` 构建出的 exe 依赖 `MSVCP140.dll` / `VCRUNTIME140.dll`（VC++ 2015-2022 运行库）。
  要单文件分发就静态链接 CRT（`-DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded`），
  此时 OpenSSL 也得用 `/MT` 编。
- Linux 上无法用 `WinVerifyTrust` 校验，请用 `osslsigncode verify` 或回 Windows 用 `signtool verify /pa`。
- SHA-1 摘要对真实 Certum EV 卡片会被云端拒绝（`digest.algorithm.error`），实际只能用 SHA-256；
  客户端会原样显示 Worker 返回的原因。
- 病毒查杀按原始文件 SHA-256：VirusTotal 免费版单文件直传 32 MB；经 Worker 上传受后台单文件上限（默认 100 MB）与 Cloudflare 域名入站上限约束，自动扫描受服务商免费配额限制，首次扫描通常要等 1–2 分钟。严格模式下完整文件会读入 Worker 内存校验，大文件接近 Workers 的 128 MB 内存上限。

## 实测记录（2026-11，Windows x64）

编译：MSVC 14.44.35207 + Windows SDK 10.0.22621 + 静态 OpenSSL 3.5.9，
`/W4 /permissive- /utf-8` 下 14 个源文件零告警，CLI 与 Win32 GUI 均链接成 `certumsigner.exe`。

签名链路用本地模拟签名服务验证（自签 RSA-2048 证书 + 真实 PKCS#1 v1.5 签名，不碰 Certum 云端）：

| 项 | 结果 |
| --- | --- |
| `hash`（SHA-256 / SHA-1） | 与 `signify` 独立实现逐字节一致（`notepad.exe`：`27264aac…79ec` / `479352d4…`） |
| `cert` | 正确解析主题、有效期、SHA-256 指纹 |
| `sign`（SHA-256 / SHA-1） | 自检通过、写回证书表，`signify` 解析出 1 个嵌入式签名 |
| `signify` 验签 | 摘要与签名均通过，只报自签证书 `CERTIFICATE_ERROR`（符合预期） |
| 篡改文件 1 字节后 `signify` 验签 | `INVALID_DIGEST`，说明签名确实绑定了内容 |
| `certumsigner verify` | `WinVerifyTrust` 返回 `0x800B0109`（仅证书链不受信，非无签名/摘要错误） |
| 真实 RFC 3161 时间戳 | `http://time.certum.pl/` 请求成功，令牌写入 `unsignedAttrs` |
| 时间戳被拦 → 代理回退 | 直连 TSA 失败时自动改走 Worker `/v1/timestamp`，时间戳写入后 `WinVerifyTrust` 仍为 `签名有效` |
| 重复签名 | 旧证书表被替换，仍只有 1 个签名，体积不膨胀 |
| 目录批量 / `--recursive` / `--yes` | 只处理 PE 扩展名，含子目录，逐个自检通过 |
| `--backup` | 生成 `<文件>.orig`，内容为签名前原件 |
| `--skip-signed` | 已经有签名的文件直接跳过（图形界面默认勾选） |
| 自检拦截 | 服务器返回不匹配的签名时报「云端签名与证书/摘要不匹配」并拒绝写入 |
| 错误路径 | 非 PE 文件、空文件、连接失败（WinHTTP 12029）、缺 API Key 都有明确中文提示 |
| 中文 + 空格路径 | `hash` / `sign` / `verify` 对 `D:\下载\测试目录\签名 副本.exe` 均正常（摘要 `27264aac…79ec`） |
| Win32 GUI | 125% DPI 下 1043×1062 窗口，1025×1015 客户区，逐像素核对无裁切；自绘按钮无系统灰边 |

未实测：GUI 交互。Linux（libcurl + GTK3）在 GitHub Actions 上已真实编译通过（run `44295635910`，
四个平台任务全部 success），但没有在 Linux 桌面上实际运行过。

真实 Certum 云端（2026-11，同一台 Windows x64 机器）：

| 项 | 结果 |
| --- | --- |
| `cert`（经本地 Worker） | EV 代码签名证书正常解析，SHA-256 `9c4944b9…64b1`，卡片序列号正确 |
| `sign`（真实 SHA-256 云端签名） | 自检通过，`signify` 解析出 1 个嵌入式签名 |
| `certumsigner verify` | **`签名有效`**（Certum EV 根链被 Windows 信任） |
| 篡改 1 字节 | `0x80096010` 摘要与签名不符 |
| 真实 Certum 时间戳 | 令牌写入 `unsignedAttrs` 后仍 `签名有效` |
| `sign`（`--sha1`） | 云端拒绝：`digest.algorithm.error`，Worker 映射为「EV 证书通常只签 SHA256 / SHA384 / SHA512，SHA1 会被拒绝」 |

注意：本机装了腾讯 iOA，未签名的 `certumsigner.exe` 直连 `time.certum.pl` 会被拦（HTTP 403，
响应体提示“检测到风险软件的网络连接”），与签名逻辑无关；把 exe 加白名单或改用可访问的时间戳源即可。

新版 GUI 的实测记录（同一台机器，`wrangler dev` 本地 Worker）：

| 项 | 结果 |
| --- | --- |
| 登录 | 正确密码进入选 Key 页；错密码/缺字段显示错误提示；密码框回车可提交 |
| 选 Key | 卡片显示 `alice-cli` 与每日额度；换发前弹确认框，换发后弹窗显示新明文并落盘 |
| 批量签名 | 命令行带 3 个文件参数启动，队列 3 条，全部 `成功`，日志含 DigiCert 时间戳 |
| 验证 | `WinVerifyTrust` 返回 `签名有效`，日志列出文件名 |
| 设置页 | 摘要算法、TSA 下拉（默认 DigiCert）、备份开关、语言、主题切换均即时生效并写盘 |
| 界面 | 明/暗 × 中/英 逐屏截图核对，125% 缩放下无裁切、无控件重叠 |
| 重新登录 | 清空会话与当前 Key、回到登录页，配置文件里 `api_key` 变空；`local_keys` 里其它 Key 的明文保留 |

1.2 的密钥页重做（本地生成、与平台同步、删除）只有代码与接口层验证
（Worker `npm test` 57 项、MSVC 语法检查），GUI 侧仍需在真机上逐项点一遍再发版。

摘要算法多选的验证（2026-11，`wrangler dev` 本地 Worker + 真实 Certum 凭据）：

| 项 | 结果 |
| --- | --- |
| `POST /v1/sign`，`sha384` + 96 位十六进制 | `ok:true`、`algorithm:"sha384"` |
| `sha384` + 64 位十六进制 | `bad_hash`：「第 1 个摘要长度 64，SHA384 要求 96 位十六进制」 |
| `sha512` + 128 位 / 64 位 | 前者 `ok:true`，后者 `bad_hash`（要求 128） |
| `sha256` + 64 位 | `ok:true` |
| 返回的签名 | 用 Python `cryptography` 的 `Prehashed` 分别验 SHA256 / SHA384 / SHA512，三种都与对应 DigestInfo 匹配 |
| `sha1` | 云端 `digest.algorithm.error` → `digest_algorithm_unsupported` |
| 写法容错 | `sha-384`、`SHA512`、`sha_256` 都能识别（去 `-`/`_` 转小写后匹配） |

未验证：多种摘要算法合并后的实际校验结果。现在的写法是「第一个算法写进证书表，其余算法作为
嵌套签名（`SPC_NESTED_SIGNATURE`，`1.3.6.1.4.1.311.2.4.1`）放进外层签名的未认证属性」——
`WinVerifyTrust` 只读证书表里的第一条记录，所以不能把多份 PKCS#7 并排写进证书表（旧写法还有一个
`dwLength` 只写低字节的 bug，签名超过 255 字节就会被当成截断数据）。本机缺 OpenSSL 开发包，
`pe.cpp` / `pkcs7.cpp` 编不出可执行文件；需要把 CI 产物下载到 Windows 上跑一遍签名与 `signtool verify`。

1.4 的 JAR / APK 签名与严格模式（本地交叉验证，无 OpenSSL 开发包）：

| 项 | 结果 |
| --- | --- |
| MSVC 14.44 编译 | `zipfmt` / `jar` / `apk` / `api` / `http` / `signer` / `cli` / `gui_win` / `der` / `util` / `json` 以 `/W4 /permissive- /utf-8` 零告警 |
| JAR 签名 | Node 生成含 deflate / stored / data descriptor 条目的夹具，客户端产出的签名 JAR 通过 Worker `verifyJarUpload`；每个非签名条目内容逐一还原一致，旧签名被移除并写入 `MANIFEST.MF` / `CERT.SF` / `CERT.RSA`，其中 `MANIFEST.MF` 放在压缩包首位，兼容 `JarInputStream` 读取清单 |
| APK 签名 | 1.5 MB 级别多条目 APK，客户端产出 v2 + v3 signedData 摘要与 Worker 复算一致，EOCD / 中央目录 / 条目内容全部保持不变 |
| 重复签名 | 对已签名 JAR / APK 再次签名，旧签名块被替换，待签摘要与首次完全一致，Worker 校验通过 |
| 严格模式端到端 | CI 构建的 Windows CLI 对本地模拟签名服务（真实 RSA 签发 + Worker 校验模块）跑通 PE / JAR / APK 上传 `/v1/sign/file` → 服务端重算摘要 → 签名写回；PE `WinVerifyTrust` 识别签名结构（自签证书返回 0x800b0109），JAR 经 `openssl cms -verify` 验签通过且内容与 `.SF` 一致，APK v2/v3 签名块逐字段解析并通过证书公钥验签 |
| 官方工具实机校验 | JDK 21 `jarsigner -verify` 对客户端签名的 JAR 输出「jar 已验证」（仅自签证书链不受信警告，无内部不一致警告）；Android build-tools 34 `apksigner verify` 对客户端签名的 APK 同时通过 v2（minSdk 24/27）与 v3（minSdk 24–33）校验，证书与公钥摘要一致；另对真实 JDK `jar` 工具打包的 JAR 签名并用 `jarsigner` 验证通过 |
| 真实云端与旧客户端兼容 | v1.5 CLI 对线上 `https://certum.524228.xyz` 签名真实 JAR / APK 成功：JAR 由 `jarsigner -verify` 验证签名与证书链有效（含 DigiCert 时间戳），APK 由 `apksigner verify` 验证 v2 + v3 通过（证书为 Finnox EV 代码签名证书）；v1.3.1 旧客户端在同一 Worker 上仍能签名 PE，`WinVerifyTrust` 返回「签名有效」 |

2.0 的 Office / `.cat` / 统一校验 / 分离式（2026-12，MSVC 14.44 + Windows SDK 10.0.22621，本地模拟 Worker）：

| 项 | 结果 |
| --- | --- |
| MSVC `/W4 /permissive- /utf-8` 编译 | 全部客户端源文件（含新增 `catalog.cpp` / `verify.cpp`）零告警，CLI 链接通过 |
| Office DOCX 签名 | 本地模拟 Worker 签名后自检通过；Windows PowerShell `System.IO.Packaging`/`WindowsBase` 验证 `Verify=Success`，`IsSigned=True`；Word COM 识别签名者与时间（`IsValid=False` 仅测试自签证书不受信）；篡改 `word/document.xml` 后客户端与 WindowsBase 均拒绝；重签后清理旧签名并通过 |
| Office 兼容性 | 通过 .NET 生成的样本（RSA-SHA1、GroupReference）校验；无 `Default` 关系、中文/引号/注释的 DOCX 校验通过 |
| Windows 目录 `.cat` | 用 Windows SDK `makecat` 生成目录，客户端签名的 signedAttrs 与 `signtool sign /fd sha256` 的 `messageDigest` 一致；自产文件与 signtool 签名文件均可通过客户端 `verify`；篡改 1 字节即报目录摘要不一致；生成的 `.cat` 可被 `signtool verify` 解析主签名（自签证书与 signtool 自签目录基线一样仅报根不受信） |
| 分离式 `.p7s` | 客户端签名生成 `<文件>.p7s`，`verify` 校验通过；OpenPGP 分离签名由 gpg 校验为 Good signature |
| 重复 `--skip-signed` | `.cat` / Office 均输出「跳过（文件已有签名）」 |
| 代理签名服务 | 代理协议与 sha1/256/384/512 签名测试全部通过；DEB / RPM / AppImage 产物经 gpg 校验通过 |

## 许可

[AGPL-3.0-or-later](../LICENSE)（© 2026 pikachuren）。
