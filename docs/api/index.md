# 接口参考

鉴权：`Authorization: Bearer csk_…`（也接受 `X-Api-Key`）。Key 绑定的凭据决定用哪张证书。

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 位 SHA-256 十六进制>","algorithm":"sha256","file":{"sha256":"<原始文件 SHA-256>"}}'
```

`file.sha256` 只在证书开启病毒查杀时必需：服务端会按它复核扫描结果，缺了返回 `scan_proof_required`。没开查杀的证书可以不带。

批量请求（一次云端调用，最多 16 条）：

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` 取 `sha256`（默认）/ `sha1` / `sha384` / `sha512`，也接受 `sha-256`、`SHA256` 这类写法；摘要长度分别要求 64 / 40 / 96 / 128 位十六进制，长度不符返回 `bad_hash`，取值不认识返回 `bad_algorithm`。

::: warning 严格签名模式
后台开启严格签名模式后，`POST /v1/sign` 一律返回 `403 artifact_binding_required`，必须改用 `POST /v1/sign/file` 上传完整文件。
:::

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

失败响应统一为 `{"ok":false,"error":{"code":"...","message":"..."}}`，常见错误码：

`bad_hash` / `bad_algorithm` / `unauthorized` / `quota_exceeded` / `credential_missing` / `credential_disabled` / `credential_not_assigned` / `digest_algorithm_unsupported` / `task_failed` / `signature_missing` / `scan_proof_required` / `scan_required` / `scan_risk_too_high` / `scan_not_configured` / `artifact_binding_required` 等。

Key 绑定的证书必须仍分配给该 Key 的账号。后台把证书换成另一张、或从账号上撤掉之后，绑在旧证书上的 Key 立刻失去签名能力（`/v1/*` 统一返回 403 `credential_not_assigned`），要换证书得在客户端重新建一把 Key。

## `POST /v1/sign/file`（严格模式 / 强制文件绑定）

`multipart/form-data`，包含 `file`（完整待签文件）与 `meta`（JSON 字符串）。服务端在本次请求的内存中完成：

1. 重算整文件 SHA-256，按有效查杀策略强制校验扫描结果（严格模式下即使证书设为「不扫描」也要求扫描）；
2. 按 `meta.format` 从上传字节重算真正送签的摘要，并与客户端提交的 `digest` 核对，不一致直接拒绝；
3. 只对服务端推导出的摘要请求 Certum 签名，并把整文件 SHA-256 写入签名记录（`binding: "verified"`）。

文件只在请求内处理，不写入 R2 / KV 等持久存储；上传体积受单文件上限（默认 100 MB）和 Cloudflare 域名入站上限约束，超出返回 `413 file_too_large`。严格模式支持 `sha1` / `sha256` / `sha384` / `sha512`：`meta.algorithm` 指定摘要算法（缺省 `sha256`），OpenPGP 格式的 `openpgp.hashAlgo` 需与之一致（2/8/9/10 分别对应 SHA-1/SHA-256/SHA-384/SHA-512，也接受算法名）；不支持的算法返回 `bad_algorithm`。APK 仅支持 SHA-256 / SHA-512。

`meta` 常用格式：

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

```json
{"format":"rpm","algorithm":"sha256","openpgp":{"sigType":0,"hashAlgo":8,"hashedSubpackets":"<hashed subpackets 的 base64>"}}
```

- PE：服务端从上传文件重算 Authenticode 摘要（包含证书表前的 8 字节对齐填充），再推导 authenticatedAttributes 的所选算法摘要作为送签摘要。
- JAR：服务端解析 ZIP、解压每个非签名条目，核对 `MANIFEST.MF` 里的 `${ALG}-Digest`（SHA-1 写作 `SHA1`）、`CERT.SF` 的 `${ALG}-Digest-Manifest`，再复现 CMS signedAttributes 的 DER 得到送签摘要。
- APK：服务端定位 APK Signing Block 与中央目录，按 1 MB 分块重算 sections 1/3/4 的内容摘要，核对 v2 / v3 的 signedData 及其中证书（必须与当前凭据证书一致），再对每个 signedData 求所选算法摘要送签。
- PDF / Office / `.cat` / `.ko` / 分离式 CMS：服务端从上传文件重算被签数据摘要，核对客户端提交的 `signedAttrs` 或 `signedInfo` 后送签；失败分别返回对应格式的错误码。
- OpenPGP（`deb` / `rpm` / `appimage` / `flatpak` 及带 `openpgp` 的 `detached`）：服务端按 `sigType` 与 `hashedSubpackets` 构造 OpenPGP 尾部，用 `hashAlgo` 对应算法重算摘要后送签；`flatpak` 对 superblock 内 commit 对象的原始序列化字节签名，`appimage` 对文件摘要十六进制文本签名，`rpm` 返回主头与主头+payload 两条签名。

成功响应在 `/v1/sign` 的基础上增加 `binding: "verified"`、`format`（如 `pe` / `jar` / `apk` / `pdf` / `ooxml` / `cat` / `detached` / `ko` / `rpm` / `deb` / `appimage` / `flatpak`）与 `fileSha256`（始终为整文件 SHA-256），`signatures` 与重算出的摘要顺序一一对应（APK 为 v2、v3 两条，RPM 为 header、package 两条）。校验失败返回 `400`，错误码包括 `bad_multipart` / `bad_request` / `bad_format` / `bad_algorithm` / `pe_digest_mismatch` / `jar_bad_request` / `jar_sf_invalid` / `jar_sf_mismatch` / `jar_manifest_incomplete` / `jar_manifest_invalid` / `jar_entry_mismatch` / `jar_digest_mismatch` / `bad_apk` / `apk_bad_request` / `apk_bad_algorithm` / `apk_digest_mismatch` / `apk_cert_mismatch` / `apk_signed_data_digest_mismatch` / `bad_openpgp` 等。

## 桌面客户端接口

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

登录 / 会话 / 列表接口返回的每把 Key 都带 `credentialId` 与 `credentialLabel`（证书名字），客户端直接把证书名画在 Key 卡片上，不依赖证书是否分配给了这个人。

## 其它接口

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

## 时间戳被拦怎么办

企业网里的安全软件（实测腾讯 iOA）会拦未签名程序的出网请求，客户端直连 TSA 会拿到 HTTP 403 + `检测到风险软件的网络连接`。客户端处理方式是：直连失败自动改走 `POST /v1/timestamp`（带同一个 Bearer Key），由 Worker 转发到 TSA 上游。想强制走代理可以加 `--tsa worker`。
