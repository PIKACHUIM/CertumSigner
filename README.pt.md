<div align="center">
  <img src="docs/assets/logo.svg" width="112" height="112" alt="logo" />

  <p><em>Proxy de assinatura na nuvem e cliente C++ para Certum SimplySign</em></p>
  <p>Roda no Cloudflare Workers: assine localmente sem o SimplySign Desktop.</p>

<a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg" alt="License" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/releases"><img src="https://img.shields.io/github/v/release/PIKACHUIM/CertumSigner?sort=date&label=release" alt="Release" /></a>
<a href="https://github.com/PIKACHUIM/CertumSigner/stargazers"><img src="https://img.shields.io/github/stars/PIKACHUIM/CertumSigner?color=%23ED8936&logo=github" alt="Stars" /></a>

[简体中文](README.md) | [繁體中文](README.zh-TW.md) | [English](README.en.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Français](README.fr.md) | [Deutsch](README.de.md) | [Español](README.es.md) | [Italiano](README.it.md) | Português | [Русский](README.ru.md) | [Polski](README.pl.md)

[Documentação](https://certum.opkg.cn/pt/) · [Downloads](https://github.com/PIKACHUIM/CertumSigner/releases) · [Implantação rápida](#implantação-rápida) · [Licença](LICENSE)

</div>

---

O CertumSigner move a assinatura na nuvem do Certum SimplySign para o Cloudflare Workers e usa um cliente C++ para montar assinaturas e gravar arquivos localmente.

O Worker faz login no Certum com e-mail + TOTP, obtém o cartão e o certificado e expõe a assinatura como API HTTP com chave Bearer. O cliente calcula os digests e monta assinaturas para PE, JAR, APK, PDF, Office, catálogos do Windows, módulos do kernel e pacotes Linux. Além das credenciais Certum, o painel aceita chaves privadas X.509 / OpenPGP importadas ou um cartão inteligente proxy via `certumsigner proxy`.

Documentação completa: **https://certum.opkg.cn/pt/** (implantação, API, cliente, segurança e testes).

## Implantação rápida

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Faça fork do repositório antes de clicar no botão. Altere o id do KV e o domínio em `worker/wrangler.jsonc`; após o deploy, abra `/admin` para criar a conta de administrador. Atualizações:

```bash
cd worker
npm install
npx wrangler deploy
```

Implantação manual, múltiplas instâncias e configuração: veja [Implantação](https://certum.opkg.cn/pt/guide/).

## Recursos

- **API de assinatura na nuvem**: credenciais Certum, chaves privadas X.509 / OpenPGP importadas e cartão inteligente proxy; SHA-1 / SHA-256 / SHA-384 / SHA-512, até 16 digests por chamada.
- **Modo de assinatura estrito**: exige o envio do arquivo completo para que o Worker recalcule e verifique os digests antes de assinar. Os arquivos ficam apenas na memória da requisição.
- **Verificação antivírus**: desativada / manual / automática por certificado, com VirusTotal e MetaDefender Cloud.
- **Cliente multiformato**: um comando para PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, `.p7s` destacado, RPM / DEB / AppImage; GUI e CLI no Windows e Linux.
- **Painel e portal do usuário**: gerencia usuários, credenciais, chaves e registros; os usuários criam chaves e consultam o uso; cotas, captcha, cadastro e recuperação de senha.
- **Chinês / inglês + temas claro / escuro**, renderizado no servidor sem build de frontend.

## Cliente

8 artefatos Windows / Linux × x64 / arm64 × GUI / CLI em [Releases](https://github.com/PIKACHUIM/CertumSigner/releases), compilados pelo GitHub Actions.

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
