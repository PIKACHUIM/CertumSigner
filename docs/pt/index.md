---
layout: home

hero:
  name: CertumSigner
  text: Proxy de assinatura na nuvem + cliente C++
  tagline: Transforme o Certum SimplySign em uma API HTTP de assinatura e assine PE / JAR / APK / PDF / Office / módulos do kernel e pacotes Linux com um cliente C++
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: Começar
      link: /pt/guide/
    - theme: alt
      text: Referência da API
      link: /pt/api/
    - theme: alt
      text: Downloads
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: API de assinatura na nuvem
    details: O Worker faz login no Certum com e-mail + TOTP e expõe a assinatura RSA do HSM atrás de uma chave Bearer. Suporta credenciais Certum, chaves X.509 / OpenPGP importadas e cartões inteligentes proxy.
  - title: Montagem local das assinaturas
    details: O cliente calcula os digests, monta e grava as assinaturas para PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, catálogos do Windows, módulos do kernel e pacotes Linux.
  - title: Modo de assinatura estrito
    details: Opcionalmente exige o envio do arquivo completo para que o Worker recalcule e verifique os digests antes de assinar. Os arquivos ficam apenas na memória da requisição.
  - title: Verificação antivírus opcional
    details: Desativada / manual / automática por certificado com VirusTotal ou MetaDefender Cloud, em cache pelo SHA-256 do arquivo original.
---
