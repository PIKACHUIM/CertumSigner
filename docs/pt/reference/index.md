# Referência

## Notas do protocolo Certum

A implementação do Worker é baseada no protocolo Certum SimplySign obtido por engenharia reversa:

- O login usa um fluxo de autorização CAS / OAuth2 com e-mail e código TOTP de 6 dígitos (semente SHA-256 por padrão, não uma senha).
- Cartões e certificados são obtidos por polling assíncrono de tarefas `atom:link` em `/card/v1/...`.
- A assinatura envia digests para `/card/v1/cards/<serial>/certificates/signature` e consulta o resultado; assinaturas RSA-4096 têm 512 bytes (1024 caracteres hex).
- O cliente monta a assinatura específica do formato (PE PKCS#7/Authenticode, JAR CMS, blocos APK v2+v3, atualização incremental PDF, Office OPC, `.cat`, `.ko`, CMS destacado, pacotes OpenPGP).

As notas completas do protocolo (em chinês) estão em [`/certum-api/`](/certum-api/).

## Versões

| Gatilho | Resultado |
| --- | --- |
| Enviar uma tag `v*` | Compila 8 artefatos e publica uma versão estável (Latest) |
| Alterações do cliente na `main` | Atualiza a pré-versão `beta` |
| Executar manualmente o workflow `Release` | Publica uma versão com a tag informada |

No Windows, `certumsigner.exe` é assinado no CI com o certificado em nuvem Certum da Finnox Tech Ltd via `certumsigner sign` (segredos `CERTUM_SIGNER_SERVER` e `CERTUM_SIGNER_API_KEY`).

## Estado de verificação

- Worker: `tsc --noEmit` passa; 125 testes cobrem vetores TOTP RFC 6238, parsing multipart, codificação / hash, armazenamento KV, hash de senhas, configuração em tempo de execução, política de verificação, derivação de digests no modo estrito e mais.
- Cadeia real Certum (2026-11, Windows x64): login e-mail + TOTP, certificado EV obtido, `/v1/sign` com SHA-256 real, `WinVerifyTrust` válido após gravar em um PE; continua válido com carimbo de tempo real da Certum.
- Cliente 2.0: MSVC 14.44 + Windows SDK 10.0.22621, compilação sem avisos com `/W4 /permissive-`; Office DOCX verificado com WindowsBase, `.cat` verificado localmente e legível pelo `signtool`, `.p7s` destacado verificado, assinatura proxy e DEB/RPM/AppImage conferidos com gpg.
- Cliente 1.5: fluxo da GUI Win32 testado; JAR verificado com JDK 21 `jarsigner`; APK v2 + v3 verificado com Android build-tools 34 `apksigner`; o cliente antigo v1.3.1 continua compatível com o modo estrito desativado.
- GitHub Actions: todos os 4 trabalhos de plataforma passam e os 8 artefatos correspondem aos links de download.
