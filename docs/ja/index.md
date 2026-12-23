---
layout: home

hero:
  name: CertumSigner
  text: クラウド署名プロキシ + C++ クライアント
  tagline: Certum SimplySign を HTTP 署名 API に変換し、C++ クライアントで PE / JAR / APK / PDF / Office / カーネルモジュール / Linux パッケージに署名します
  image:
    src: /logo.svg
    alt: CertumSigner
  actions:
    - theme: brand
      text: はじめる
      link: /ja/guide/
    - theme: alt
      text: API リファレンス
      link: /ja/api/
    - theme: alt
      text: ダウンロード
      link: https://github.com/PIKACHUIM/CertumSigner/releases

features:
  - title: クラウド署名 API
    details: Worker がメール + TOTP で Certum にログインし、クラウド HSM の RSA 署名を Bearer Key 付き API として提供します。Certum 資格情報、X.509 / OpenPGP 秘密鍵、プロキシスマートカードに対応。
  - title: ローカルで署名を組み立て
    details: クライアントがダイジェスト計算、署名組み立て、ファイル書き戻しを担当。PE / EFI / SYS、JAR、APK v2+v3、PDF、Office OOXML、Windows カタログ、カーネルモジュール、Linux パッケージに対応。
  - title: 厳格署名モード
    details: 完全なファイルをアップロードさせ、Worker がダイジェストを再計算・照合してから署名するモード。ファイルはリクエストのメモリ内だけで処理されます。
  - title: ウイルススキャン（任意）
    details: 証明書ごとにオフ / 手動 / 自動を設定可能。VirusTotal と MetaDefender Cloud に対応し、元ファイルの SHA-256 でキャッシュします。
---
