# Reference

## Certum protocol notes

The Worker implementation is based on reverse-engineered Certum SimplySign protocols:

- Login uses a CAS / OAuth2 authorization flow with email and a 6-digit TOTP code (SHA-256 seed by default, not a password).
- Cards and certificates are fetched via async `atom:link` task polling under `/card/v1/...`.
- Signing posts digests to `/card/v1/cards/<serial>/certificates/signature` and polls the result; RSA-4096 signatures are 512 bytes (1024 hex chars).
- The client assembles the format-specific signature (PE PKCS#7/Authenticode, JAR CMS, APK v2+v3 blocks, PDF incremental updates, Office OPC, `.cat`, `.ko`, detached CMS, OpenPGP packages).

The full Chinese protocol notes are at [`/certum-api/`](/certum-api/).

## Releases

| Trigger | Result |
| --- | --- |
| Push a `v*` tag | Build 8 artifacts and publish a versioned release (Latest) |
| Client changes land on `main` | Refresh the `beta` prerelease |
| Manual `Release` workflow | Publish a release using the entered tag |

Windows `certumsigner.exe` is signed with the Finnox Tech Ltd Certum cloud certificate in CI via `certumsigner sign` itself (secrets `CERTUM_SIGNER_SERVER` and `CERTUM_SIGNER_API_KEY`).

## Verification status

- Worker: `tsc --noEmit` passes; 125 tests cover TOTP RFC 6238 vectors, multipart parsing, encoding/hashing, KV stores, password hashing, runtime config, scan policy, strict-mode digest derivation and more.
- Real Certum path tested on Windows x64 (2026-11): email + TOTP login, EV certificate retrieval, `/v1/sign` with a real SHA-256 digest, `WinVerifyTrust` reports valid after writing into a PE; still valid with a real Certum timestamp.
- Client 2.0: MSVC 14.44 + Windows SDK 10.0.22621, `/W4 /permissive-` compile without warnings; Office DOCX verified by WindowsBase, `.cat` verified locally and parsable by `signtool`, detached `.p7s` verified, proxy signing and DEB/RPM/AppImage checked with gpg.
- Client 1.5: Win32 GUI flow tested; JAR verified with JDK 21 `jarsigner`; APK v2 + v3 verified with Android build-tools 34 `apksigner`; old v1.3.1 client remains compatible with strict mode off.
- GitHub Actions: all 4 platform jobs pass and the 8 artifacts match the download links.
