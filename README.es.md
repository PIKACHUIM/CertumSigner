<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy de firma en la nube y cliente C++ para Certum SimplySign</em></p>
  <p>Proxy de Cloudflare Workers; firma local sin SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md)<br />[Deutsch](README.de.md) | Español | [Italiano](README.it.md) | [Português](README.pt.md) | [Русский](README.ru.md) | [Polski](README.pl.md)

[Documentación](https://certum.opkg.cn/es/) · [Descargas](https://github.com/PIKACHUIM/CertumSigner/releases) · [Despliegue rápido](#despliegue-rápido) · [Licencia](LICENSE)

</div>

---

CertumSigner es un proxy de Cloudflare Workers y un cliente C++ para Certum SimplySign.

El Worker sustituye a SimplySign Desktop en local, inicia sesión con la cuenta de Certum y redirige la firma en la nube

Permite firmar PE, JAR, APK, PDF, Office, cat, módulos del kernel y paquetes Linux.

Las credenciales pueden ser una cuenta de Certum, claves privadas X.509 / OpenPGP importadas o una tarjeta inteligente proxy.

## Despliegue rápido

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Haz fork del repositorio y define tu id de KV y dominio en `worker/wrangler.jsonc`. Tras desplegar, abre `/admin` para crear la cuenta de administrador. Actualización:

```bash
cd worker
npm install
npx wrangler deploy
```

Despliegue manual, instancias múltiples y configuración: ver [Despliegue](https://certum.opkg.cn/es/guide/).

## Funciones

- API de firma en la nube: credenciales Certum, claves privadas X.509 / OpenPGP importadas y tarjeta inteligente proxy; algoritmos SHA-1 / 256 / 384 / 512
- Modo de firma estricto opcional: se sube el archivo completo y el Worker recalcula y verifica el resumen antes de firmar; los archivos no se guardan en almacenamiento persistente.
- Análisis antivirus por certificado: desactivado / manual / automático, con VirusTotal y MetaDefender Cloud.
- Compatible con PE / EFI / SYS, JAR, APK v2+v3, PDF, Office, `.cat`, `.ko`, `.p7s`, RPM / DEB / AppImage
- La consola gestiona usuarios, credenciales, claves y registros; dispone de cuotas, captcha, registro y recuperación de contraseña.
- Interfaz en chino / inglés y temas claro / oscuro, renderizada en servidor sin compilación frontend.

## Cliente

Artefactos precompilados: [Releases](https://github.com/PIKACHUIM/CertumSigner/releases).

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
