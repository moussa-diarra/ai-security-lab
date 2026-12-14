# Demande de ticket de service Kerberos en RC4
Technique : T1558.003 — Kerberoasting
Tactique : Credential Access

## Ce que c'est

Tout compte de domaine porteur d'un SPN peut se faire demander un ticket de service par un utilisateur authentifié.

Le ticket est chiffré avec le hash du mot de passe du compte de service. Un attaquant peut demander ce ticket en RC4, l'extraire et tenter de retrouver le mot de passe hors ligne, sans aucune tentative de connexion au service.

## Ce qu'on observe

Événement Security 4769 : demande de ticket de service Kerberos.

Type de chiffrement etype 0x17 (RC4-HMAC) alors que le domaine prend en charge l'AES.

Compte ciblé porteur d'un SPN, souvent nommé svc-*, sql* ou iis*.

Demande émise par un compte utilisateur plutôt que par le compte machine qui consomme habituellement le service.

Éventuellement plusieurs SPN demandés en rafale par le même compte.

## Faux positifs légitimes

Des applications anciennes ne gérant pas l'AES peuvent demander du RC4 de manière permanente depuis les mêmes machines sources.

Un contrôleur de domaine encore configuré pour proposer RC4 peut également générer ce comportement.

Dans ces deux situations, le motif est généralement récurrent et stable. Sa validation nécessite un historique des demandes, des machines sources et des applications concernées.

