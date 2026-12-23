---
layout: home

hero:
  name: CertumSigner
  text: Proxy de signature cloud + client C++
  tagline: Transformez Certum SimplySign en API HTTP de signature, puis signez PE / JAR / APK / PDF / Office / modules noyau et paquets Linux avec un client C++
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: Commencer
      link: /fr/guide/
    - theme: alt
      text: Référence API
      link: /fr/api/
    - theme: alt
      text: Téléchargements
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: API de signature cloud
    details: Le Worker se connecte à Certum par e-mail + TOTP et expose la signature RSA du HSM derrière une clé Bearer. Prend en charge les identifiants Certum, les clés X.509 / OpenPGP importées et les cartes à puce proxy.
  - title: Assemblage local des signatures
    details: Le client calcule les empreintes, assemble et écrit les signatures pour PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, catalogues Windows, modules noyau et paquets Linux.
  - title: Mode signature strict
    details: Permet d'exiger l'envoi du fichier complet pour que le Worker recalcule et vérifie les empreintes avant signature. Les fichiers restent en mémoire de la requête.
  - title: Analyse antivirus optionnelle
    details: Mode désactivé / manuel / automatique par certificat avec VirusTotal ou MetaDefender Cloud, mis en cache par SHA-256 du fichier brut.
---
