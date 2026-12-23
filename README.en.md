<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>HTTP signing proxy and C++ client for Certum SimplySign</em></p>
  <p>Runs on Cloudflare Workers so you can sign files locally without SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/actions/workflows/beta.yml"><img src="https://img.shields.io/github/actions/workflow/status/PIKACHUIM/CertumSigner/beta.yml?branch=main&label=client%20build" alt="Client build" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | English | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[Docs](https://certum.opkg.cn/) · [Downloads](https://github.com/PIKACHUIM/CertumSigner/releases) · [Quick deploy](#quick-deploy) · [License](LICENSE)

</div>

---

CertumSigner moves Certum SimplySign cloud signing to Cloudflare Workers and wraps it in a C++ client that handles local signature assembly and file updates.

The Worker signs in to Certum with email + TOTP, fetches the card and certificate, and exposes signing as an API keyed by a Bearer token. The client computes digests, builds signatures and writes them back, covering PE, JAR, APK, PDF, Office, Windows catalogs, kernel modules and Linux packages. Besides Certum cloud credentials, the admin console can import X.509 / OpenPGP private keys or use a proxy smart card through the local `certumsigner proxy`.

Full documentation lives at **https://certum.opkg.cn/** (deployment, API, client, security notes and test records).

## Quick deploy

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Fork the repo before clicking deploy. Replace the KV id and domain placeholders in `worker/wrangler.jsonc`, then open `/admin` after deployment to create the admin account. Day-to-day updates:

```bash
cd worker
npm install
npx wrangler deploy
```

See [Deployment](https://certum.opkg.cn/guide/deploy) for manual deployment, multiple instances and admin settings.

## What it includes

- **Cloud signing API**: Certum cloud credentials, imported X.509 / OpenPGP private keys and proxy smart cards; SHA-1 / SHA-256 / SHA-384 / SHA-512, up to 16 digests per call.
- **Strict signing mode**: optionally require the complete file to be uploaded so the Worker recomputes and verifies digests before signing. Files never touch persistent storage.
- **Malware scanning**: per-certificate off / manual / auto mode, backed by VirusTotal or MetaDefender Cloud.
- **Multi-format client**: one command for PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, detached `.p7s`, RPM / DEB / AppImage; GUI and CLI on Windows and Linux.
- **Admin console and user portal**: manage users, credentials, keys and signing logs; users can create keys and check usage; quotas, captchas, registration and password reset are supported.
- **Chinese / English and light / dark themes**, server-rendered with no frontend build.

## Client

Prebuilt binaries: Windows / Linux × x64 / arm64 × GUI / CLI, 8 artifacts on [Releases](https://github.com/PIKACHUIM/CertumSigner/releases), built by GitHub Actions.

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # SHA-256 + RFC3161 timestamp by default
certumsigner sign app.apk --detached      # detached signature
certumsigner verify app.exe               # local verification or WinVerifyTrust
```

See [Client docs](https://certum.opkg.cn/client/) for the GUI, all flags, config fields and build steps.

## API example

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 hex chars, SHA-256>","algorithm":"sha256"}'
```

See [API reference](https://certum.opkg.cn/api/) for strict-mode file uploads and error codes.

## Docs

- [Overview](https://certum.opkg.cn/guide/)
- [Deployment and configuration](https://certum.opkg.cn/guide/deploy)
- [Security and limitations](https://certum.opkg.cn/guide/security)
- [API reference](https://certum.opkg.cn/api/)
- [Malware scanning and strict mode](https://certum.opkg.cn/api/scan)
- [Client download and usage](https://certum.opkg.cn/client/)
- [Building the client](https://certum.opkg.cn/client/build)
- [Certum protocol notes](https://certum.opkg.cn/certum-api/)
- [Releases](https://certum.opkg.cn/release)
- [Verification status](https://certum.opkg.cn/verify)

## License

Released under [AGPL-3.0-or-later](LICENSE) (© 2026 pikachuren). Settings → License in the client opens an in-app page with the AGPL-3.0 notice plus the [official text](https://www.gnu.org/licenses/agpl-3.0.txt) and the source URL.

## Credits

- [Certum SimplySign](https://www.certum.pl/) for the cloud signing service
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) for the runtime and framework
- [OpenSSL](https://www.openssl.org/), [libcurl](https://curl.se/libcurl/) and [GTK](https://www.gtk.org/) for the client
