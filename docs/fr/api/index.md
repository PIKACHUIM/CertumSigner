# API et analyse antivirus

Authentification : `Authorization: Bearer csk_…` (ou `X-Api-Key`). L'identifiant lié à la clé détermine le certificat utilisé.

## `POST /v1/sign`

```bash
curl -X POST https://sign.example.com/v1/sign \
  -H "Authorization: Bearer csk_xxx" \
  -H "Content-Type: application/json" \
  -d '{"hash":"<64 caractères hex SHA-256>","algorithm":"sha256"}'
```

Requête groupée (jusqu'à 16 empreintes) :

```json
{"hashes": ["<hash1>", "<hash2>"], "algorithm": "sha256", "encoding": "hex"}
```

`algorithm` accepte `sha256` (par défaut) / `sha1` / `sha384` / `sha512`. `file.sha256` n'est requis que si le certificat impose l'analyse antivirus.

La réponse de succès contient `ok`, `algorithm`, `signatures`, `certificate` (`pem`, `chain`, `serial`, `fingerprint256`), `credential` et `meta`. Les erreurs suivent `{"ok":false,"error":{"code":"...","message":"..."}}`.

En mode signature strict, `/v1/sign` renvoie `403 artifact_binding_required` ; utilisez `/v1/sign/file`.

## `POST /v1/sign/file`

`multipart/form-data` avec `file` et `meta` (JSON). Le Worker recalcule le SHA-256 du fichier brut, applique l'analyse, dérive l'empreinte réelle à partir des octets envoyés, la compare à `digest` et ne signe que l'empreinte dérivée par le serveur. Les fichiers restent en mémoire de la requête.

Exemples de `meta` :

```json
{"format":"pe","algorithm":"sha256","digest":"<Authenticode SHA-256 hex>"}
```

```json
{"format":"jar","algorithm":"sha256","manifest":"<base64 MANIFEST.MF>","sf":"<base64 CERT.SF>","digest":"<SHA-256 of signedAttributes hex>"}
```

```json
{"format":"apk","algorithm":"sha256","signers":[
  {"scheme":"v2","signedData":"<base64 signedData>","digest":"<SHA-256 of signedData>"},
  {"scheme":"v3","signedData":"<base64 signedData>","digest":"<SHA-256 of signedData>"}
]}
```

## Points d'accès client

| Point d'accès | Rôle |
| --- | --- |
| `POST /api/client/login` | E-mail + mot de passe → jeton de session, clés et certificats |
| `GET /api/client/captcha` | Captcha image à 4 chiffres |
| `GET /api/client/session` | Valide le jeton et renvoie clés et certificats |
| `POST /api/client/logout` | Révoque le jeton courant |
| `GET /api/client/keys` | Liste des clés |
| `POST /api/client/keys` | Crée une clé (client : `hash` + `prefix` ; ancien client : texte en clair retourné une fois) |
| `POST /api/client/keys/:id/reveal` | Renouvelle une clé |
| `DELETE /api/client/keys/:id` | Supprime une clé partout |

## Autres points d'accès

| Point d'accès | Rôle |
| --- | --- |
| `GET /v1/certificate` | Certificat de signature PEM et chaîne éventuelle |
| `GET /v1/whoami` | Propriétaire de la clé, quotas, usage du jour, identifiant lié |
| `GET /v1/stats` | Statistiques globales et usage personnel / compte |
| `GET /v1/scan/policy` | Mode d'analyse effectif, seuil de risque, fournisseur, limite d'envoi, `strictSigning` |
| `GET /v1/scan/check?sha256=` | Recherche par empreinte du fichier brut |
| `POST /v1/scan/upload?sha256=&name=` | Envoi via le Worker, renvoie `analysisId` |
| `GET /v1/scan/analysis/:id` | Interrogation du résultat (limité à 20 s) |
| `POST /v1/timestamp` | Proxy RFC3161 : TSQ en entrée, TSR en sortie |
| `GET /health` | Sonde de disponibilité |

## Analyse antivirus et mode strict

La politique est attachée à chaque certificat : désactivée / envoi manuel / envoi automatique, avec un niveau de risque maximal autorisé. Risque = moteurs malveillants + moteurs suspects (`0` signifie aucun signalement).

**Mode signature strict** (désactivé par défaut) : le mode « désactivé » au niveau du certificat ne s'applique plus, toute signature exige un résultat propre et seul `POST /v1/sign/file` est accepté. Il est incompatible avec l'envoi direct depuis le client. Une fois activé, les clients antérieurs à 1.4.0 reçoivent `403 artifact_binding_required` sur `/v1/sign`.

Fournisseurs : VirusTotal (4 req/min, 500/jour ; 32 Mo direct, canal 650 Mo) et MetaDefender Cloud (~1000 recherches/jour, 150 analyses/jour ; 750 Mo). Les envois via le Worker sont limités par `scanMaxUploadMb` (100 Mo par défaut) et la limite entrante de la zone Cloudflare.
