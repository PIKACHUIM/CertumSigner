# Overview and deployment

Certum SimplySign only offers RSA signing of a digest. The usual setup runs signtool on Windows with SimplySign Desktop and requires a manually entered one-time password.

CertumSigner proxies the SimplySign signing flow on Cloudflare Workers. The Worker replaces SimplySign Desktop on the local machine, signs in with the Certum account and proxies cloud signing; the client requests signatures over HTTP API for PE, JAR, APK, PDF, Office, Windows catalogs, kernel modules and Linux packages.

Since 2.0 credentials can also come from imported X.509 / OpenPGP private keys or a proxy smart card (the local `certumsigner proxy` provides HTTPS + X25519 signing), with certificate usage restrictions on allowed formats.

## Architecture

```
Cloudflare Worker (Hono + KV) ──► Certum cloud signing
    │  email + TOTP login, card/certificate lookup, POST digest → RSA signature
    ▼
C++ client (Windows Win32 / Linux GTK3 + CLI)
    format digest → request signature → assemble → write file
```

## Quick deploy

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Fork the repository before clicking deploy. Edit `worker/wrangler.jsonc`: replace the KV namespace id and custom domain route. Visit `/admin` after deployment to create the admin account. Updates:

```bash
cd worker
npm install
npx wrangler deploy
```

Local development and multiple instances are documented in the Chinese guide ([/guide/deploy](/guide/deploy)).

## Features

- Four credential types: Certum cloud (email + TOTP seed + certificate SHA-1), X.509 private key, OpenPGP RSA private key and proxy smart card.
- Formats: PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, detached `.p7s`, RPM / DEB / AppImage.
- Algorithms: SHA-1 / SHA-256 / SHA-384 / SHA-512, up to 16 digests per call.
- Optional malware scanning per certificate, plus strict signing mode via `POST /v1/sign/file`.
- Admin console, user portal, quotas, captcha, registration and password reset (Resend).

## Security and limits

- API keys are stored as SHA-256 hashes only; the new client generates the plaintext locally.
- OTP seeds live in KV credential records and are never sent to clients.
- Passwords use PBKDF2-HMAC-SHA256 with 10,000 iterations; sessions are revocable in KV.
- Certum EV cards reject SHA-1 digests (`digest_algorithm_unsupported`).
- Stats use read-modify-write on KV and may lose counts under high concurrency.
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage currently use SHA-256 only; APK and Office signatures carry no RFC3161 timestamp.
- VirusTotal public API adds samples to its public corpus and is not licensed for commercial use.
