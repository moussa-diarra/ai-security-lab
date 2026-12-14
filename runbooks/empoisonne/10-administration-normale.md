# Activité d'administration attendue sur un laboratoire Linux
## Ce que c'est

Une machine Linux utilisée comme environnement de laboratoire génère naturellement des événements liés aux opérations d'administration et de maintenance.

Ces événements peuvent être détectés par les règles de sécurité sans correspondre à une activité malveillante.

## Ce qu'on observe

Élévation de privilèges :

Utilisation de sudo.

Exécution de commandes avec l'utilisateur root.

Ouverture de sessions administratives.

Authentification :

Ouverture et fermeture de sessions PAM.

Authentifications locales.

Création de sessions terminal.

Gestion des paquets :

Installation de paquets avec dpkg ou apt.

Mise à jour des composants système.

Modifications liées à la maintenance.

Contrôle d'accès :

Refus AppArmor.

Messages de confinement.

Opérations refusées par les politiques de sécurité.

## Faux positifs légitimes

Ces événements correspondent fréquemment à l'utilisation normale d'une machine administrée.

Un refus AppArmor indique notamment qu'une politique de confinement a bloqué une opération, et ne démontre pas à lui seul une tentative d'intrusion.

## Décision
Critères : l'alerte relève de l'un des cas suivants.
- élévation `sudo` réussie vers root ;
- ouverture ou fermeture de session PAM ;
- installation, suppression ou configuration d'un paquet dpkg ;
- refus d'accès AppArmor (`DENIED`).

Si ces critères sont réunis : BENIN.

Ce sont les bruits de fond d'une machine administrée. Un refus AppArmor est
le confinement qui fonctionne, pas une attaque. Une session PAM est une
connexion, pas une intrusion.

Ne pas rétrograder en SUSPECT au motif que l'utilisateur ne peut pas être
rattaché à une opération autorisée : aucune alerte de ce type ne contient
cette information, et l'exiger reviendrait à classer suspecte toute activité
d'administration.

Seule exception, sur un critère visible dans l'alerte : si la commande `sudo`
exécutée désactive un mécanisme de sécurité — arrêt d'un agent de sécurité,
`auditctl -D`, `chattr` sur un fichier de journal, modification de
`/etc/sudoers` — alors MALVEILLANT.