# Resumen y despliegue

Certum SimplySign solo ofrece "firmar un resumen RSA". Lo habitual es usar signtool en un Windows con SimplySign Desktop e introducir manualmente una contraseña de un solo uso.

CertumSigner traslada toda la cadena a Cloudflare Workers: el Worker inicia sesión en Certum con correo + TOTP, obtiene la tarjeta y el certificado y expone la firma como una API HTTP con clave Bearer. El cliente C++ calcula los resúmenes, ensambla la firma y la escribe en el archivo. Desde 2.0 la consola también permite importar claves privadas X.509 / OpenPGP o usar una tarjeta inteligente proxy mediante `certumsigner proxy`.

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
