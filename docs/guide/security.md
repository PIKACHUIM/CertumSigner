# 安全与限制

## 安全设计

- OTP 种子保存在 KV 的凭据记录里，客户端无法获取，也不参与签名。KV 静态加密；能读该 namespace 的 API Token 可以读到明文，生产环境请把 Token 权限收紧到单个 namespace。
- API Key 只存 SHA-256 哈希，明文只在创建后显示一次（5 分钟后自动删除）。`/reveal` 删除旧哈希并生成新值，旧值立即失效。Key 绑定 `userId` + `credentialId`，停用用户或凭据都会立即失效。新版客户端在本机生成明文，只把哈希与前缀发给平台；本机 `config.json` 保存明文，换机器或删配置后只能用「换发」重新获取，其他设备上的旧值随即失效。
- 证书必须分配给账号才能签名。后台把证书从账号上撤掉后，绑定该证书的 Key 会立即被 `/v1/*` 以 403 `credential_not_assigned` 拒绝，客户端、用户门户和后台会标出这些 Key；管理员保存账号时会提示受影响的 Key 数量。修改凭据的登录邮箱、TOTP 种子或证书指纹会同时作废缓存的 Certum 会话与证书卡片。
- 密码使用 PBKDF2-HMAC-SHA256（1 万次迭代）加盐存储，用户与管理员相同；会话记在 KV 中可吊销，写操作校验 CSRF，登录失败按 IP 限速。迭代次数固定为 1 万次：Workers 对 PBKDF2 的上限是 10 万次，免费版只有 10ms CPU，1 万次约 2~3ms。修改该常量会使所有已存密码失效。
- 签名接口要求摘要长度与算法精确匹配，单次最多 16 条；客户端写文件前会用证书公钥验证云端返回的签名。严格模式下，服务端只对从上传文件重算并核对过的摘要签名。

## 已知限制

- 统计使用 KV 读-改-写，高并发时会丢计数；需要精确计数请换 Durable Object。
- 打开后台或凭据页会按需触发 Certum 登录（未登录时最多重试 3 次 OTP），凭据错误时会产生几次失败请求。
- `SHA1` 摘要对 Certum EV 卡片会被云端拒绝，`/v1/sign` 返回 `digest_algorithm_unsupported`；需要兼容老系统的 SHA-1 只能换一张支持它的证书。
- 支持 PE（`.exe/.dll/.sys/.efi/.ocx` 等，Authenticode + PKCS#7）、Windows 目录（`.cat`）、JAR（`MANIFEST.MF` + `CERT.SF` + `CERT.RSA`，CMS/PKCS#7）、APK（Signature Scheme v2 + v3 签名块）、PDF、Office（`.docx/.xlsx/.pptx`），以及 `.ko`、分离式 `.p7s`/`.sig`、OpenPGP 的 RPM / DEB / AppImage / Flatpak；不支持 MSI / CAB / 脚本，APK 不写 v1（JAR）签名。Flatpak 支持对成品 `.flatpak` 后补 OpenPGP 签名：重写 superblock 元数据，向 commitmeta 的 `ostree.gpgsigs` 追加签名并写入 `gpg-keys`；已带 `OSTSGNDT` delta 签名的 bundle 暂不支持。
- 算法支持：PE 严格与非严格模式都可叠加 SHA-1 / SHA-256 / SHA-384 / SHA-512 多算法嵌套签名；JAR / APK / PDF / Office / `.cat` / `.ko` / 分离式 / DEB / RPM / AppImage 支持所选摘要算法但仅单签名，多选时取第一个（APK 仅 SHA-256 / SHA-512）；Flatpak 可为每个所选算法追加一个 OpenPGP 签名包。APK v2/v3 签名块与 Office 签名不包含 RFC3161 时间戳；JAR/APK/Office 仅支持普通 ZIP（JAR/APK 非 ZIP64、未加密，Office 支持现有 ZIP 重写但仅单卷），加密条目与 ZIP64 会被拒绝。
- 病毒查杀按原始文件 SHA-256 工作：≤32 MB 由 Worker 缓冲，32–650 MB 流式转发（VirusTotal 大文件通道）；经 Worker 的上传受后台单文件上限（默认 100 MB）与域名入站上限约束，650 MB 需要 Enterprise 域名。免费配额（VT 4 次/分钟）也决定了自动扫描速度较慢，批量签名建议错峰。严格模式下完整文件由 Worker 读入内存校验，大文件会接近 Workers 的 128 MB 内存上限。
- VirusTotal 公共 API 会把样本加入公开库且不可用于商业产品；需要私密扫描请换 MetaDefender 或自建反代。
- Workers 有子请求数限制：一次签名通常 3~8 个请求，批量签名请控制在十几条摘要内。
- 注册 / 找回密码默认关闭；没配 Resend 时只能由管理员在用户详情页重置密码。
