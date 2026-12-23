# Resumen y despliegue

Certum SimplySign solo ofrece la firma RSA de un resumen. Lo habitual es usar signtool en Windows con SimplySign Desktop e introducir manualmente una contraseña de un solo uso.

CertumSigner redirige el flujo de firma de SimplySign en Cloudflare Workers. El Worker sustituye a SimplySign Desktop en local, inicia sesión con la cuenta de Certum y redirige la firma en la nube; el cliente solicita firmas por API HTTP para PE, JAR, APK, PDF, Office, catálogos de Windows, módulos del kernel y paquetes Linux.

Desde la versión 2.0 las credenciales también pueden ser claves privadas X.509 / OpenPGP importadas o una tarjeta inteligente proxy (`certumsigner proxy` local ofrece firma HTTPS + X25519), con formatos permitidos según el uso del certificado.

## Arquitectura

```
Cloudflare Worker (Hono + KV) ──► firma en la nube de Certum
    │  inicio de sesión correo + TOTP, tarjeta / certificado, POST resumen → firma RSA
    ▼
Cliente C++ (Windows Win32 / Linux GTK3 + CLI)
    calcular resumen → pedir firma → ensamblar → escribir archivo
```

## Despliegue rápido

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Haz fork del repositorio antes de pulsar el botón. En `worker/wrangler.jsonc` sustituye el id del espacio de nombres KV y la ruta del dominio propio. Tras desplegar, abre `/admin` para crear la cuenta de administrador. Actualizaciones:

```bash
cd worker
npm install
npx wrangler deploy
```

El desarrollo local y las instancias múltiples están en [Despliegue y configuración](/guide/deploy).

## Funciones

- Cuatro tipos de credenciales: nube de Certum (correo + semilla TOTP + SHA-1 del certificado), clave privada X.509, clave privada RSA OpenPGP y tarjeta inteligente proxy.
- Formatos: PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, `.p7s` separado, RPM / DEB / AppImage.
- Algoritmos: SHA-1 / SHA-256 / SHA-384 / SHA-512, hasta 16 resúmenes por llamada.
- Análisis antivirus opcional por certificado y modo de firma estricto mediante `POST /v1/sign/file`.
- Consola de administración, portal de usuarios, cuotas, captcha, registro y recuperación de contraseña (Resend).

## Seguridad y límites

- Las claves API se guardan solo como hash SHA-256; el cliente nuevo genera el texto en claro localmente.
- Las semillas OTP viven en los registros KV y nunca se envían a los clientes.
- Las contraseñas usan PBKDF2-HMAC-SHA256 (10.000 iteraciones); las sesiones se pueden revocar en KV.
- Las tarjetas Certum EV rechazan los resúmenes SHA-1 (`digest_algorithm_unsupported`).
- Las estadísticas usan lectura-modificación-escritura en KV y pueden perder cuentas con alta concurrencia.
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage usan solo SHA-256; las firmas APK y Office no incluyen marca de tiempo RFC3161.
- La API pública de VirusTotal añade muestras a un corpus público y no está licenciada para uso comercial.
