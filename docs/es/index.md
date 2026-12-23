---
layout: home

hero:
  name: CertumSigner
  text: Proxy de firma en la nube + cliente C++
  tagline: Convierte Certum SimplySign en una API HTTP de firma y firma PE / JAR / APK / PDF / Office / módulos del kernel y paquetes Linux con un cliente C++
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: Empezar
      link: /es/guide/
    - theme: alt
      text: Referencia de API
      link: /es/api/
    - theme: alt
      text: Descargas
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: API de firma en la nube
    details: El Worker inicia sesión en Certum con correo + TOTP y expone la firma RSA del HSM detrás de una clave Bearer. Admite credenciales de Certum, claves X.509 / OpenPGP importadas y tarjetas inteligentes proxy.
  - title: Ensamblado local de firmas
    details: El cliente calcula los resúmenes, ensambla y escribe las firmas para PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, catálogos de Windows, módulos del kernel y paquetes Linux.
  - title: Modo de firma estricto
    details: Opcionalmente exige subir el archivo completo para que el Worker recalcule y verifique los resúmenes antes de firmar. Los archivos solo se procesan en memoria de la petición.
  - title: Análisis antivirus opcional
    details: Desactivado / manual / automático por certificado con VirusTotal o MetaDefender Cloud, con caché por SHA-256 del archivo original.
---
