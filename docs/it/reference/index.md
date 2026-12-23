# Riferimento

## Note sul protocollo Certum

L'implementazione del Worker si basa sul protocollo Certum SimplySign ricavato tramite reverse engineering:

- Il login usa un flusso di autorizzazione CAS / OAuth2 con email e codice TOTP a 6 cifre (seed SHA-256 predefinito, non una password).
- Schede e certificati vengono recuperati tramite polling asincrono `atom:link` sotto `/card/v1/...`.
- La firma invia i digest a `/card/v1/cards/<serial>/certificates/signature` e interroga il risultato; le firme RSA-4096 sono di 512 byte (1024 caratteri hex).
- Il client assembla la firma specifica del formato (PE PKCS#7/Authenticode, JAR CMS, blocchi APK v2+v3, aggiornamento incrementale PDF, Office OPC, `.cat`, `.ko`, CMS separato, pacchetti OpenPGP).

Le note complete del protocollo (in cinese) sono su [`/certum-api/`](/certum-api/).

## Rilasci

| Trigger | Risultato |
| --- | --- |
| Push di un tag `v*` | Compila 8 artefatti e pubblica una release stabile (Latest) |
| Modifiche client su `main` | Aggiorna la pre-release `beta` |
| Esecuzione manuale del workflow `Release` | Pubblica una release con il tag inserito |

In Windows `certumsigner.exe` è firmato in CI con il certificato cloud Certum di Finnox Tech Ltd tramite `certumsigner sign` stesso (secret `CERTUM_SIGNER_SERVER` e `CERTUM_SIGNER_API_KEY`).

## Stato di verifica

- Worker: `tsc --noEmit` passa; 125 test coprono vettori TOTP RFC 6238, parsing multipart, codifica / hash, archivi KV, hash delle password, configurazione runtime, policy di scansione, derivazione dei digest in modalità rigorosa e altro.
- Catena reale Certum (2026-11, Windows x64): login email + TOTP, certificato EV recuperato, `/v1/sign` con SHA-256 reale, `WinVerifyTrust` valido dopo la scrittura in un PE; ancora valido con timestamp Certum reale.
- Client 2.0: MSVC 14.44 + Windows SDK 10.0.22621, compilazione senza avvisi con `/W4 /permissive-`; Office DOCX verificato con WindowsBase, `.cat` verificato localmente e leggibile da `signtool`, `.p7s` separato verificato, firma proxy e DEB/RPM/AppImage controllati con gpg.
- Client 1.5: flusso della GUI Win32 testato; JAR verificato con JDK 21 `jarsigner`; APK v2 + v3 verificato con Android build-tools 34 `apksigner`; il vecchio client v1.3.1 resta compatibile con la modalità rigorosa disattivata.
- GitHub Actions: tutti i 4 job di piattaforma riescono e gli 8 artefatti corrispondono ai link di download.
