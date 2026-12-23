<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy de firma en la nube y cliente C++ para Certum SimplySign</em></p>
  <p>Funciona en Cloudflare Workers: firma localmente sin SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | Español | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[Documentación](https://certum.opkg.cn/es/) · [Descargas](https://github.com/PIKACHUIM/CertumSigner/releases) · [Despliegue rápido](#despliegue-rápido) · [Licencia](LICENSE)

</div>

---

CertumSigner traslada la firma en la nube de Certum SimplySign a Cloudflare Workers y usa un cliente C++ para ensamblar firmas y escribir archivos localmente.

El Worker inicia sesión en Certum con correo + TOTP, obtiene la tarjeta y el certificado y expone la firma como API HTTP con clave Bearer. El cliente calcula los resúmenes y ensambla las firmas para PE, JAR, APK, PDF, Office, catálogos de Windows, módulos del kernel y paquetes Linux. Además de credenciales Certum, la consola admite claves privadas X.509 / OpenPGP o una tarjeta inteligente proxy mediante `certumsigner proxy`.

Documentación completa: **https://certum.opkg.cn/es/** (despliegue, API, cliente, seguridad y pruebas).

## Despliegue rápido

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Haz fork del repositorio antes de pulsar el botón. Cambia el id de KV y el dominio en `worker/wrangler.jsonc`; tras desplegar, abre `/admin` para crear la cuenta de administrador. Actualizaciones:

```bash
cd worker
npm install
npx wrangler deploy
```

Despliegue manual, instancias múltiples y configuración: ver [Despliegue](https://certum.opkg.cn/es/guide/).

## Funciones

- **API de firma en la nube**: credenciales de Certum, claves privadas X.509 / OpenPGP importadas y tarjeta inteligente proxy; SHA-1 / SHA-256 / SHA-384 / SHA-512, hasta 16 resúmenes por llamada.
- **Modo de firma estricto**: exige subir el archivo completo para que el Worker recalcule y verifique los resúmenes antes de firmar. Los archivos solo se procesan en memoria de la petición.
- **Análisis antivirus**: desactivado / manual / automático por certificado, con VirusTotal y MetaDefender Cloud.
- **Cliente multiformato**: un comando para PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, `.p7s` separado, RPM / DEB / AppImage; GUI y CLI en Windows y Linux.
- **Consola y portal de usuarios**: gestiona usuarios, credenciales, claves y registros de firma; los usuarios crean claves y consultan su uso; cuotas, captcha, registro y recuperación de contraseña.
- **Chino / inglés + temas claro / oscuro**, renderizado en servidor sin compilación frontend.

## Cliente

8 artefactos Windows / Linux × x64 / arm64 × GUI / CLI en [Releases](https://github.com/PIKACHUIM/CertumSigner/releases), compilados por GitHub Actions.

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # SHA-256 + marca de tiempo RFC3161 por defecto
certumsigner sign app.apk --detached      # firma separada
certumsigner verify app.exe               # verificación local o WinVerifyTrust
```

GUI, todas las opciones, campos de configuración y compilación: ver [Cliente](https://certum.opkg.cn/es/client/).

## Ejemplo de API

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 caracteres hex SHA-256>","algorithm":"sha256"}'
```

Subida de archivo en modo estricto y códigos de error: ver [Referencia de API](https://certum.opkg.cn/es/api/).

## Documentación

- [Resumen](https://certum.opkg.cn/es/guide/)
- [API y análisis antivirus](https://certum.opkg.cn/es/api/)
- [Cliente](https://certum.opkg.cn/es/client/)
- [Referencia](https://certum.opkg.cn/es/reference/)

Bugs y propuestas: [Issues](https://github.com/PIKACHUIM/CertumSigner/issues) ; uso y despliegue: [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions).

## Licencia

Publicado bajo [AGPL-3.0-or-later](LICENSE) (© 2026 pikachuren).

## Créditos

- [Certum SimplySign](https://www.certum.pl/) por el servicio de firma en la nube
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) por el entorno y el framework
- [OpenSSL](https://www.openssl.org/), [libcurl](https://curl.se/libcurl/) y [GTK](https://www.gtk.org/) para el cliente
