# Panoramica e distribuzione

Certum SimplySign offre solo "firmare un digest RSA". Di solito serve signtool su un Windows con SimplySign Desktop e l'inserimento manuale di una password monouso.

CertumSigner sposta l'intera catena su Cloudflare Workers: il Worker accede a Certum con email + TOTP, recupera scheda e certificato ed espone la firma come API HTTP con chiave Bearer. Il client C++ calcola i digest, assembla la firma e la scrive nel file. Dalla 2.0 la console consente anche di importare chiavi private X.509 / OpenPGP o usare una smart card proxy tramite `certumsigner proxy`.

## Architettura

```
Cloudflare Worker (Hono + KV) ──► firma cloud Certum
    │  login email + TOTP, scheda / certificato, POST digest → firma RSA
    ▼
Client C++ (Windows Win32 / Linux GTK3 + CLI)
    calcolo digest → richiesta firma → assemblaggio → scrittura file
```

## Distribuzione rapida

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/PIKACHUIM/CertumSigner/tree/main/worker)

Fai un fork del repository prima di premere il pulsante. In `worker/wrangler.jsonc` sostituisci l'id del namespace KV e la rotta del dominio personalizzato. Dopo la distribuzione apri `/admin` per creare l'account amministratore. Aggiornamenti:

```bash
cd worker
npm install
npx wrangler deploy
```

Sviluppo locale e istanze multiple sono descritti in [Distribuzione e configurazione](/guide/deploy).

## Funzionalità

- Quattro tipi di credenziali: cloud Certum (email + seed TOTP + SHA-1 del certificato), chiave privata X.509, chiave privata RSA OpenPGP e smart card proxy.
- Formati: PE / EFI / SYS, JAR, APK v2+v3, PDF, Office OOXML, `.cat`, `.ko`, `.p7s` separato, RPM / DEB / AppImage.
- Algoritmi: SHA-1 / SHA-256 / SHA-384 / SHA-512, fino a 16 digest per chiamata.
- Scansione antivirus opzionale per certificato e modalità firma rigorosa tramite `POST /v1/sign/file`.
- Console di amministrazione, portale utenti, quote, captcha, registrazione e recupero password (Resend).

## Sicurezza e limiti

- Le chiavi API sono salvate solo come hash SHA-256; il nuovo client genera il testo in chiaro localmente.
- I seed OTP restano nei record KV e non vengono mai inviati ai client.
- Le password usano PBKDF2-HMAC-SHA256 (10.000 iterazioni); le sessioni sono revocabili in KV.
- Le schede Certum EV rifiutano i digest SHA-1 (`digest_algorithm_unsupported`).
- Le statistiche usano lettura-modifica-scrittura su KV e possono perdere conteggi in alta concorrenza.
- JAR / APK / Office / PDF / `.cat` / `.ko` / RPM / DEB / AppImage usano solo SHA-256; le firme APK e Office non includono timestamp RFC3161.
- L'API pubblica di VirusTotal aggiunge i campioni a un corpus pubblico e non è consentita per uso commerciale.
