# Referencia

## Notas del protocolo Certum

La implementación del Worker se basa en el protocolo Certum SimplySign obtenido mediante ingeniería inversa:

- El inicio de sesión usa un flujo de autorización CAS / OAuth2 con correo y un código TOTP de 6 dígitos (semilla SHA-256 por defecto, no una contraseña).
- Las tarjetas y certificados se obtienen mediante sondeo asíncrono de tareas `atom:link` bajo `/card/v1/...`.
- La firma envía los resúmenes a `/card/v1/cards/<serial>/certificates/signature` y consulta el resultado; las firmas RSA-4096 son de 512 bytes (1024 caracteres hex).
- El cliente ensambla la firma específica del formato (PE PKCS#7/Authenticode, JAR CMS, bloques APK v2+v3, actualización incremental de PDF, Office OPC, `.cat`, `.ko`, CMS separado, paquetes OpenPGP).

Las notas completas del protocolo (en chino) están en [`/certum-api/`](/certum-api/).

## Versiones

| Disparador | Resultado |
| --- | --- |
| Publicar una etiqueta `v*` | Compila 8 artefactos y publica una versión estable (Latest) |
| Cambios del cliente en `main` | Actualiza la preversión `beta` |
| Ejecutar manualmente el flujo `Release` | Publica una versión con la etiqueta indicada |

En Windows, `certumsigner.exe` se firma en CI con el certificado en la nube de Certum de Finnox Tech Ltd mediante `certumsigner sign` (secretos `CERTUM_SIGNER_SERVER` y `CERTUM_SIGNER_API_KEY`).

## Estado de verificación

- Worker: `tsc --noEmit` pasa; 125 pruebas cubren vectores TOTP RFC 6238, análisis multipart, codificación / hash, almacenes KV, hash de contraseñas, configuración en tiempo de ejecución, política de análisis, derivación de resúmenes en modo estricto y más.
- Cadena real de Certum (2026-11, Windows x64): inicio de sesión correo + TOTP, obtención del certificado EV, `/v1/sign` con un SHA-256 real, `WinVerifyTrust` válido tras escribir en un PE; sigue válido con una marca de tiempo real de Certum.
- Cliente 2.0: MSVC 14.44 + Windows SDK 10.0.22621, compilación sin avisos con `/W4 /permissive-`; Office DOCX verificado con WindowsBase, `.cat` verificado localmente y legible por `signtool`, `.p7s` separado verificado, firma proxy y DEB/RPM/AppImage comprobados con gpg.
- Cliente 1.5: flujo de la GUI Win32 probado; JAR verificado con JDK 21 `jarsigner`; APK v2 + v3 verificado con Android build-tools 34 `apksigner`; el cliente antiguo v1.3.1 sigue siendo compatible con el modo estricto desactivado.
- GitHub Actions: las 4 tareas de plataforma pasan y los 8 artefactos coinciden con los enlaces de descarga.
