<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy de assinatura na nuvem e cliente C++ para Certum SimplySign</em></p>
  <p>Proxy Cloudflare Workers; assinatura local sem SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md)<br />[Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | Português | [Русский](README.ru.md) | [Polski](README.pl.md)

[Documentação](https://certum.opkg.cn/pt/) · [Downloads](https://github.com/PIKACHUIM/CertumSigner/releases) · [Implantação rápida](#implantação-rápida) · [Licença](LICENSE)

</div>

---

CertumSigner é um proxy Cloudflare Workers e cliente C++ para Certum SimplySign.

O Worker substitui o SimplySign Desktop local, faz login com a conta Certum e encaminha a assinatura na nuvem

Suporta assinatura de PE, JAR, APK, PDF, Office, cat, módulos do kernel e pacotes Linux.

As credenciais podem ser uma conta Certum, chaves privadas X.509 / OpenPGP importadas ou um cartão inteligente proxy.

## Implantação rápida

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Faça fork do repositório e preencha seu id de KV e domínio em `worker/wrangler.jsonc`. Após o deploy, abra `/admin` para criar a conta de administrador. Atualização:

```bash
cd worker
npm install
npx wrangler deploy
```

Implantação manual, múltiplas instâncias e configuração: veja [Implantação](https://certum.opkg.cn/pt/guide/).

## Recursos

- API de assinatura na nuvem: credenciais Certum, chaves privadas X.509 / OpenPGP importadas e cartão inteligente proxy; algoritmos SHA-1 / 256 / 384 / 512
- Modo de assinatura estrito opcional: envia o arquivo completo e o Worker recalcula e verifica o digest antes de assinar; os arquivos não são gravados em armazenamento persistente.
- Verificação antivírus por certificado: desativada / manual / automática, com VirusTotal e MetaDefender Cloud.
- Suporta PE / EFI / SYS, JAR, APK v2+v3, PDF, Office, `.cat`, `.ko`, `.p7s`, RPM / DEB / AppImage
- O painel gerencia usuários, credenciais, chaves e registros; cotas, captcha, cadastro e recuperação de senha são suportados.
- Interface em chinês / inglês e temas claro / escuro, renderizada no servidor sem build de frontend.

## Cliente

Artefatos pré-compilados: [Releases](https://github.com/PIKACHUIM/CertumSigner/releases).

```bash
certumsigner config --server https://sign.example.com --api-key csk_xxx
certumsigner sign app.exe                 # SHA-256 + carimbo RFC3161 por padrão
certumsigner sign app.apk --detached      # assinatura destacada
certumsigner verify app.exe               # verificação local ou WinVerifyTrust
```

GUI, todas as opções, campos de configuração e compilação: veja [Cliente](https://certum.opkg.cn/pt/client/).

## Exemplo de API

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 caracteres hex SHA-256>","algorithm":"sha256"}'
```

Envio de arquivo no modo estrito e códigos de erro: veja [Referência da API](https://certum.opkg.cn/pt/api/).

## Documentação

- [Visão geral](https://certum.opkg.cn/pt/guide/)
- [API e verificação antivírus](https://certum.opkg.cn/pt/api/)
- [Cliente](https://certum.opkg.cn/pt/client/)
- [Referência](https://certum.opkg.cn/pt/reference/)

Bugs e sugestões: [Issues](https://github.com/PIKACHUIM/CertumSigner/issues) ; uso e implantação: [Discussions](https://github.com/PIKACHUIM/CertumSigner/discussions).

## Licença

Publicado sob [AGPL-3.0-or-later](LICENSE) (© 2026 pikachuren).

## Créditos

- [Certum SimplySign](https://www.certum.pl/) pelo serviço de assinatura na nuvem
- [Hono](https://hono.dev/) / [Cloudflare Workers](https://workers.cloudflare.com/) pelo runtime e framework
- [OpenSSL](https://www.openssl.org/), [libcurl](https://curl.se/libcurl/) e [GTK](https://www.gtk.org/) para o cliente
