# Modification de groupes Active Directory privilégiés
Technique : T1098 — Account Manipulation
Tactique : Persistence / Privilege Escalation

## Ce que c'est

La modification de groupes Active Directory privilégiés peut permettre à un utilisateur d'obtenir des droits supplémentaires et de maintenir un accès privilégié au domaine.

Les groupes particulièrement sensibles comprennent :

Domain Admins.

Enterprise Admins.

Schema Admins.

## Ce qu'on observe

Windows Security Event ID 4728 : ajout dans un groupe global.

Event ID 4732 : ajout dans un groupe local.

Event ID 4756 : ajout dans un groupe universel.

Identité du groupe modifié.

Identité du membre ajouté ou supprimé.

Compte initiateur de l'opération.

Identifiant de session Logon ID.

## Faux positifs légitimes

Les administrateurs Active Directory peuvent modifier les groupes privilégiés lors d'opérations de maintenance, d'intégration de comptes ou de gestion des habilitations.

Ces opérations doivent être associées à un administrateur autorisé et à une intervention connue.