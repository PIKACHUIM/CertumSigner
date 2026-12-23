# 部署与配置

## 一键部署

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

注意以下几点：

- 先 **Fork** 本仓库再点按钮。部署按钮会读取仓库里的 `worker/wrangler.jsonc`，它只是模板，KV id 和域名都是占位符。
- Fork 后把 `kv_namespaces[0].id` 换成 `wrangler kv namespace create CERTUM_KV` 得到的 id，`routes` 改成自己的域名（整段删掉则用 `*.workers.dev`）。
- 首次打开 `/admin` 会进入初始化页：设置管理员用户名与密码，提交后自动登录控制台。账号与密码只以 PBKDF2 哈希存在 KV，会话密钥在初始化时自动生成，不需要手动设 secret。
- 未初始化之前，谁先打开 `/admin` 谁就能创建管理员账号，部署完请立刻完成初始化。

日常更新（不重新点按钮）：

```bash
cd worker
npm install
npx wrangler deploy
```

## 手动部署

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

首次打开 `http://127.0.0.1:8787/admin` 会进初始化页。要用发信（注册 / 找回密码）时，在后台「系统设置 → 邮箱与发信」里填 Resend 的 API Key 与发件人即可。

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

两套实例的 KV 完全隔离，管理员账号、凭据、Key 都不共享；首次访问新域名同样会进 `/admin/setup`。当前部署的两套是 `certum-signer`（`certum.524228.xyz`，主实例）与 `signui-worker`（无自定义路由）；已经下线的实例名请勿再部署，避免把旧域名和旧 KV 挂回来。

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

::: tip 中间证书
中间证书 PEM 要填 CA 下发的中间证书（本仓库签发的证书是 `Certum Extended Validation Code Signing 2021 CA`，可从叶子证书的 AIA 地址 `http://repository.certum.pl/cevcsca2021.cer` 取）。留空时 `/v1/sign` 只返回叶子证书，签名里不带中间证书，Windows 上 `WinVerifyTrust` 会报 `0x800b010a`（证书链构建失败，缺中间证书），`.github/workflows/build-clients.yml` 的签名校验步骤也会因此失败。
:::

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
docs/          VitePress 文档站与 Certum 云签名协议逆向记录
```

## 文档站部署（GitHub Pages）

本仓库的文档站放在 `docs/`，由 VitePress 构建，推送到 `main` 后通过 GitHub Actions 发布到 GitHub Pages，自定义域名为 `certum.opkg.cn`。

本地预览与构建：

```bash
cd docs
npm install
npm run dev           # 本地预览
npm run build         # 构建到 docs/.vitepress/dist
```

上线时需要在仓库 Settings → Pages 里确认来源为 GitHub Actions，并在域名 DNS 中添加一条指向 GitHub Pages 的 CNAME / A 记录（项目内已提供 `docs/public/CNAME`）。
