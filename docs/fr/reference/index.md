# Référence

## Notes sur le protocole Certum

L'implémentation du Worker repose sur le protocole Certum SimplySign rétro-conçu :

- La connexion utilise un flux d'autorisation CAS / OAuth2 avec l'e-mail et un code TOTP à 6 chiffres (graine SHA-256 par défaut, pas un mot de passe).
- Les cartes et certificats sont récupérés par interrogation asynchrone `atom:link` sous `/card/v1/...`.
- La signature envoie les empreintes à `/card/v1/cards/<serial>/certificates/signature` puis interroge le résultat ; une signature RSA-4096 fait 512 octets (1024 caractères hex).
- Le client assemble la signature propre au format (PE PKCS#7/Authenticode, JAR CMS, blocs APK v2+v3, mise à jour incrémentale PDF, Office OPC, `.cat`, `.ko`, CMS détaché, paquets OpenPGP).

Les notes complètes du protocole (en chinois) se trouvent sur [`/certum-api/`](/certum-api/).

## Versions

| Déclencheur | Résultat |
| --- | --- |
| Pousser un tag `v*` | Construit 8 fichiers et publie une version stable (Latest) |
| Modifications du client sur `main` | Met à jour la préversion `beta` |
| Exécution manuelle du workflow `Release` | Publie une version avec le tag saisi |

Sous Windows, `certumsigner.exe` est signé en CI avec le certificat cloud Certum de Finnox Tech Ltd via `certumsigner sign` lui-même (secrets `CERTUM_SIGNER_SERVER` et `CERTUM_SIGNER_API_KEY`).

## État de vérification

- Worker : `tsc --noEmit` passe ; 125 tests couvrent les vecteurs RFC 6238 TOTP, l'analyse multipart, l'encodage / hachage, les stockages KV, le hachage des mots de passe, la configuration d'exécution, la politique d'analyse, la dérivation d'empreinte en mode strict, etc.
- Chaîne Certum réelle (2026-11, Windows x64) : connexion e-mail + TOTP, récupération du certificat EV, `/v1/sign` avec une vraie empreinte SHA-256, `WinVerifyTrust` valide après écriture dans un PE ; toujours valide avec un horodatage Certum réel.
- Client 2.0 : MSVC 14.44 + Windows SDK 10.0.22621, compilation sans avertissement en `/W4 /permissive-` ; Office DOCX vérifié avec WindowsBase, `.cat` vérifié localement et analysable par `signtool`, `.p7s` détaché vérifié, signature proxy et DEB/RPM/AppImage contrôlés avec gpg.
- Client 1.5 : parcours GUI Win32 testé ; JAR vérifié avec JDK 21 `jarsigner` ; APK v2 + v3 vérifié avec Android build-tools 34 `apksigner` ; l'ancien client v1.3.1 reste compatible lorsque le mode strict est désactivé.
- GitHub Actions : les 4 tâches réussissent et les 8 artefacts correspondent aux liens de téléchargement.
