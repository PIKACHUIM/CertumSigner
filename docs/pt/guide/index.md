# Visão geral e implantação

O Certum SimplySign oferece apenas "assinar um digest RSA". O fluxo habitual usa signtool num Windows com SimplySign Desktop e digitação manual de uma senha de uso único.

O CertumSigner leva toda a cadeia para o Cloudflare Workers: o Worker faz login no Certum com e-mail + TOTP, obtém o cartão e o certificado e expõe a assinatura como uma API HTTP com chave Bearer. O cliente C++ calcula os digests, monta a assinatura e grava no arquivo. Desde a versão 2.0 o painel também permite importar chaves privadas X.509 / OpenPGP ou usar um cartão inteligente proxy via `certumsigner proxy`.

## Arquitetura

```
Cloudflare Worker (Hono + KV) ──► assinatura na nuvem Certum
    │  login e-mail + TOTP, cartão / certificado, POST digest → assinatura RSA
    ▼
Cliente C++ (Windows Win32 / Linux GTK3 + CLI)
    calcular digest → solicitar assinatura → montar → gravar arquivo
```

## Implantação rápida

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Faça fork do repositório antes de clicar no botão. Em `worker/wrangler.jsonc`, troque o id do namespace KV e a rota do domínio próprio. Depois do deploy, abra `/admin` para criar a conta de administrador. Atualizações:

```bash
cd worker
npm install
npx wrangler deploy
```

Desenvolvimento local e múltiplas instâncias estão em [Implantação e configuração](/guide/deploy).

## Recursos

- Quatro tipos de credenciais: nuvem Certum (e-mail + semente TOTP + SHA-1 do certificado), chave privada X.509, chave privada RSA OpenPGP e cartão inteligente proxy.
- Formatos: PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, `.p7s` destacado, RPM / DEB / AppImage.
- Algoritmos: SHA-1 / SHA-256 / SHA-384 / SHA-512, até 16 digests por chamada.
- Verificação antivírus opcional por certificado e modo de assinatura estrito via `POST /v1/sign/file`.
- Painel de administração, portal do usuário, cotas, captcha, cadastro e recuperação de senha (Resend).

## Segurança e limites

- Chaves de API são armazenadas apenas como hash SHA-256; o cliente novo gera o texto puro localmente.
- As sementes TOTP ficam nos registros KV e nunca são enviadas aos clientes.
- Senhas usam PBKDF2-HMAC-SHA256 (10.000 iterações); as sessões podem ser revogadas no KV.
- Cartões Certum EV rejeitam digests SHA-1 (`digest_algorithm_unsupported`).
- As estatísticas usam leitura-modificação-escrita no KV e podem perder contagens sob alta concorrência.
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage usam apenas SHA-256; assinaturas APK e Office não incluem carimbo RFC3161.
- A API pública do VirusTotal adiciona amostras a um corpus público e não é licenciada para uso comercial.
