<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Certum SimplySign 云签名代理与本地客户端</em></p>
  <p>跑在 Cloudflare Workers 上，本机不用装 SimplySign Desktop 就能直接签名。</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/actions/workflows/beta.yml"><img src="https://img.shields.io/github/actions/workflow/status/PIKACHUIM/CertumSigner/beta.yml?branch=main&label=client%20build" alt="Client build" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

简体中文 | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[文档站](https://certum.opkg.cn/) · [客户端下载](https://github.com/PIKACHUIM/CertumSigner/releases) · [快速部署](#快速部署) · [许可证](LICENSE)

</div>

---

CertumSigner 把 Certum SimplySign 的云签名能力搬到 Cloudflare Workers，再用一个 C++ 客户端完成本地组包和写回。

云端用邮箱 + TOTP 登录 Certum，拿到卡片和证书，把签名包装成带 Bearer Key 的接口；客户端自己算摘要、拼签名，支持 PE、JAR、APK、PDF、Office、Windows 目录、内核模块和 Linux 包。除了 Certum 云端凭据，后台也支持导入 X.509 / OpenPGP 私钥，或者通过本机 `certumsigner proxy` 代理实体智能卡。

完整文档在 **https://certum.opkg.cn/**，包括部署、接口、客户端、安全设计和实测记录。

## 快速部署

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

先 Fork 仓库再点部署按钮，把 `worker/wrangler.jsonc` 里的 KV id 和域名换成自己的；部署完成后打开 `/admin` 设置管理员账号。日常更新：

```bash
cd worker
npm install
npx wrangler deploy
```

更完整的手动部署、多实例和后台配置见 [部署与配置](https://certum.opkg.cn/guide/deploy)。

## 主要功能

- **云端签名接口**：Certum 云端凭据、导入 X.509 / OpenPGP 私钥、代理智能卡；支持 SHA-1 / SHA-256 / SHA-384 / SHA-512，一次最多 16 条摘要。
- **严格签名模式**：可选强制上传完整文件，由 Worker 重算并核对摘要后再签名；文件只在请求内存中处理。
- **病毒查杀**：按证书设置不扫描 / 手动上传 / 自动上传，支持 VirusTotal 与 MetaDefender Cloud。
- **多格式客户端**：一条命令签完 PE / EFI / SYS、JAR、APK v2+v3、PDF、Office OOXML、`.cat`、`.ko`、分离式 `.p7s`、RPM / DEB / AppImage；Windows 和 Linux 都有图形界面和命令行。
- **后台与门户**：管理员后台管理用户、凭据、Key 和签名记录；用户门户可自建 Key、查看用量；支持限额、验证码、注册与找回密码。
- **中英双语 + 明暗主题**，页面由服务端渲染，无需前端构建。

## 客户端

直接下载：Windows / Linux × x64 / arm64 × GUI / CLI 共 8 个产物，由 GitHub Actions 构建，入口在 [Releases](https://github.com/PIKACHUIM/CertumSigner/releases)。

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # 默认 SHA-256 + RFC3161 时间戳
certumsigner sign app.apk --detached      # 分离式签名
certumsigner verify app.exe               # 本地或 WinVerifyTrust 校验
```

图形界面、完整参数、配置字段和源码构建步骤见 [客户端文档](https://certum.opkg.cn/client/)。

## API 示例

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 位 SHA-256 十六进制>","algorithm":"sha256"}'
```

接口说明、严格模式文件上传和错误码见 [API 参考](https://certum.opkg.cn/api/)。

## 文档

- [项目介绍](https://certum.opkg.cn/guide/)
- [部署与配置](https://certum.opkg.cn/guide/deploy)
- [安全与限制](https://certum.opkg.cn/guide/security)
- [API 参考](https://certum.opkg.cn/api/)
- [病毒查杀与严格签名模式](https://certum.opkg.cn/api/scan)
- [客户端下载与使用](https://certum.opkg.cn/client/)
- [从源码构建客户端](https://certum.opkg.cn/client/build)
- [Certum 协议逆向记录](https://certum.opkg.cn/certum-api/)
- [发布与版本](https://certum.opkg.cn/release)
- [验证状态](https://certum.opkg.cn/verify)

问题和建议可以发到 [Issues](https://github.com/PIKACHUIM/CertumSigner/issues)，使用与部署交流在 [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions)。

## 开源许可

本项目基于 [AGPL-3.0-or-later](LICENSE) 发布（© 2026 pikachuren）。客户端「设置 → 软件许可」打开的是应用内许可页，正文是 AGPL-3.0 声明，并给出[官方全文](https://www.gnu.org/licenses/agpl-3.0.txt)与仓库源码地址。

## 致谢

- [Certum SimplySign](https://www.certum.pl/) 提供云端签名能力
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) 提供运行时与框架
- [OpenSSL](https://www.openssl.org/)、[libcurl](https://curl.se/libcurl/)、[GTK](https://www.gtk.org/) 支撑客户端
